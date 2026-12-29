"""Independent G0 expectations for the GOV.02 registries and unsafe-ledger lane."""
import hashlib
import re


LANE = "GOV.02 registries and unsafe ledger"
TEST = "gov02_e2e_harness_passes_all_cases"
REPLAY = "python3 -IB scripts/test_gov02_e2e.py --bin target/debug/registry-check"
CLEAN = "invariants=57 allowlist=16 ledger_sites=0 models=22 abi_paths=4 unsafe_sites=0 edges=4"
CLEAN_LIVE = "invariants=57 allowlist=16 ledger_sites=257 models=22 abi_paths=4 unsafe_sites=257 edges=4"
COMPILED_CASES = frozenset({
    "fn3-compiled-unsafe-control",
    "fn3-omitted-compiled-unsafe-site",
})

# Independent of the producer and the candidate registries.
# Each rejection names the exact first fault (group, one-based row, key, reason).
CASES = (
    ("clean-live-workspace-scan", 0, CLEAN_LIVE),
    ("clean-workspace", 0, CLEAN),
    ("wct-duplicate-id", 1, "Invariants 58 FOS-INV-01 DuplicateId"),
    ("wct-missing-referenced-invariant", 1, "ProofManifest 1 M1:FOS-INV-04 MissingInvariantRef"),
    ("wct-invalid-stage", 1, "Invariants 1 FOS-INV-01 InvalidStage"),
    ("wct-deferred", 1, "Invariants 1 FOS-INV-01 InvalidStage"),
    ("wct-owner", 1, "Invariants 3 FOS-INV-03 WrongOwner"),
    ("wct-checker", 1, "Invariants 3 FOS-INV-03 UnknownChecker"),
    ("wct-swapped", 1, "Invariants 3 FOS-INV-03 WrongChecker"),
    ("wct-promoted", 1, "Invariants 2 FOS-INV-02 EmbeddingMismatch"),
    ("wct-wrong-probe", 1, "LinuxAbi 3 status:x86_64 UnsupportedAbiSource"),
    ("wct-unsupported-fact", 1, "LinuxAbi 488 flags:x86_64 MissingAbiSource"),
    ("fn3-unreviewed-boundary", 1, "UnsafeCrates 1 fos-nucleus-vm ForbiddenAllowlistEntry"),
    ("fn3-sibling-admission", 1, "UnsafeCrates 1 fos-frame-mm ForbiddenAllowlistEntry"),
    ("7nn-removed-model-link", 1, "ProofManifest 1 M1:FOS-INV-06 MissingInvariantRef"),
    ("7nn-empty-edges", 2, "group=Edges reason=MissingInventory"),
    ("wct-omitted-abi-source", 1, "LinuxAbi 1 limits:aarch64 MissingAbiSource"),
    ("wct-unsupported-abi-source", 1, "LinuxAbi 2 statm:aarch64 UnsupportedAbiSource"),
    ("wct-implemented-no-run", 1, "LinuxAbi 1 syscalls MissingGateResult"),
    ("wct-partial-no-run", 1, "LinuxAbi 1 syscalls MissingGateResult"),
    ("fn3-admitted-boundary-control", 0, "invariants=57 allowlist=16 ledger_sites=1 models=22 abi_paths=4 unsafe_sites=1 edges=4"),
    ("fn3-disallowed-target", 1, "Targets 1 fos-frame-api/lib/fos_frame_api DisallowedUnsafeTarget"),
    (
        "fn3-missing-ledger-site",
        1,
        "UnsafeLedger 2 SITE-MM-099:crates/frame/fos-frame-mm/src/lib.rs UnledgeredUnsafeSite",
    ),
    ("fn3-second-target-unlisted-unsafe", 1, "Targets 2 fos-frame-mm/bin/helper DisallowedUnsafeTarget"),
    ("fn3-second-target-source-scan", 1, "Targets 1 fos-frame-mm/bin/helper DisallowedUnsafeTarget"),
    (
        "fn3-compiled-unsafe-control",
        0,
        "invariants=57 allowlist=16 ledger_sites=2 models=22 abi_paths=4 unsafe_sites=2 edges=4",
    ),
    ("fn3-omitted-compiled-unsafe-site", 1, "UnsafeLedger 2 SITE-MM-002:crates/frame/fos-frame-mm/src/lib.rs UnledgeredUnsafeSite"),
    ("fn3-site-without-id", 1, "UnsafeLedger 2 crates/frame/fos-frame-mm/src/lib.rs:14 MissingSiteId"),
    ("fn3-site-with-copied-id", 1, "UnsafeLedger 2 SITE-MM-001:crates/frame/fos-frame-mm/src/lib.rs:14 DuplicateId"),
    ("fn3-freestanding-dropped-site", 1, "UnsafeLedger 216 SITE-X86-028:crates/frame/fos-frame-x86_64/src/hw.rs UnledgeredUnsafeSite"),
    ("fn3-freestanding-orphan-ledger-row", 1, "UnsafeLedger 258 SITE-ARM-ORPHAN StaleLedgerRow"),
    ("fn3-freestanding-inserted-line", 0, CLEAN_LIVE),
    ("fn3-freestanding-moved-site", 1, "UnsafeLedger 257 SITE-X86-028:moved_here MovedUnsafeSite"),
    ("fn3-forbidden-allowlist-facade", 1, "UnsafeCrates 17 fos-frame-api ForbiddenAllowlistEntry"),
    ("7nn-valid-graft-cap-control", 0, CLEAN.replace("edges=4", "edges=5")),
    ("7nn-shipped-to-lab-edge", 1, "Edges 5 fos-seam-hosted->fos-lab:normal ForbiddenCargoEdge"),
    ("7nn-graft-to-nucleus-internal", 1, "Edges 6 fos-graft-core->fos-nucleus-object:normal ForbiddenCargoEdge"),
    ("7nn-missing-model-subject", 1, "ProofManifest 2 M2/NUC.01/G0 MissingModelSubject"),
    ("7nn-missing-model-owner-m1", 1, "ProofManifest 1 M1 MissingModelOwner"),
    ("7nn-missing-model-owner-m2", 1, "ProofManifest 2 M2 MissingModelOwner"),
    ("7nn-late-gate-receipt", 1, "ProofManifest 1 M1 LateGateReceipt"),
    ("missing-required-registry", 2, "group=UnsafeCrates row=0 key=unsafe-crates.toml reason=MissingFile"),
    ("fn3-duplicate-site", 1, "UnsafeLedger 2 SITE-MM-001:crates/frame/fos-frame-mm/src/lib.rs:42 DuplicateId"),
    ("fn3-no-targets", 2, "group=Targets reason=MissingInventory"),
    ("fn3-missing-source", 2, "group=Targets reason=ScanError"),
    ("7nn-no-edges", 2, "group=Edges reason=MissingInventory"),
    ("7nn-forged-proof", 1, "ProofManifest 1 M1 ParseError"),
    (
        "g1-invariants-gate-g0-unchanged",
        0,
        "group=Invariants gate=G0 registered=57 due=8 live=8 missing=0",
    ),
    (
        "g1-invariants-gate-did-not-run-missing",
        2,
        "status=did-not-run group=Invariants gate=G1 registered=57 due=32 live=29 missing=3 "
        "missing_by_owner=AGT.02:FOS-INV-21:fos-im684,AGT.02:FOS-INV-38:fos-im684,STO.10:FOS-INV-17:fos-3uj6m",
    ),
    ("g1-invariants-dropped-row", 1, "Invariants 19 FOS-INV-19 MissingRequiredInvariant"),
    ("g1-invariants-wrong-gate", 1, "Invariants 17 FOS-INV-19 InvalidStage"),
    ("g1-invariants-renamed-checker", 1, "Invariants 17 FOS-INV-19 UnknownChecker"),
    ("g1-invariants-seeded-violation-passed-not-live", 1, "Invariants 17 FOS-INV-19 CheckerNotLive"),
    (
        "g1-scripts-disposition-clean",
        0,
        "group=ScriptDispositions total=170 gated=128 scheduled=34 superseded=8 overdue=0",
    ),
    (
        "g1-scripts-planted-unreferenced",
        1,
        "ScriptDispositions 1 scripts/check_aaa_planted_orphan.py MissingScriptDisposition",
    ),
    (
        "g1-scripts-comment-only-not-reachable",
        1,
        "ScriptDispositions 1 scripts/test_comment_only.py UnreachableGatedScript",
    ),
    (
        "g1-scripts-scheduled-overdue-did-not-run",
        2,
        "status=did-not-run group=ScriptDispositions total=1 gated=0 scheduled=1 superseded=0 overdue=1 "
        "overdue_scripts=scripts/test_overdue_fixture.py:00000000:2026-12-01",
    ),
    ("repeat-clean-control", 0, CLEAN),
)


def diagnostic(code, fields):
    if code == 0 and not fields.startswith(("group=Invariants ", "group=ScriptDispositions ")):
        fields += " claims=unrequested"
    if code == 1:
        group, row, key, reason = fields.split()
        fields = f"group={group} row={row} key={key} reason={reason}"
    if code == 2 and fields.startswith("status=did-not-run "):
        return f"registry-check {fields}"
    return f"registry-check status={('passed', 'failed', 'unavailable')[code]} {fields}"


def _contains_canary(obj, canary):
    if not canary:
        return False
    if isinstance(obj, str):
        return canary in obj
    if isinstance(obj, dict):
        return any(_contains_canary(k, canary) or _contains_canary(v, canary) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_canary(item, canary) for item in obj)
    return False


def complete(log, manifest, decode, interrupted):
    """Return False for incomplete coverage. Reject contradictions even on timeout."""
    run, base = manifest["run"], manifest["base"]
    canary = hashlib.sha256(run.encode()).hexdigest()
    if canary in log:
        raise ValueError("unredacted GOV.02 evidence")
    overlay = manifest["mode"] == "staged" and "--overlay-path" in manifest["commands"][LANE]
    source = re.escape(base) + (r"-overlay-[a-f0-9]{64}" if overlay else "")
    fixtures = manifest["gov02_inputs"]
    lines = [line for line in log.splitlines() if line.startswith("row=gov02")]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()
    summary = None
    if lines and lines[-1].startswith("row=gov02-summary "):
        summary = decode(lines.pop().partition(" ")[2])
        if not isinstance(summary, dict):
            raise ValueError("malformed GOV.02 summary")
        if _contains_canary(summary, canary):
            raise ValueError("unredacted GOV.02 canary in summary")
    count = len(CASES)
    if not lines or not count:
        return False
    seen = set()
    identity = None
    exact = len(lines) == count and summary is not None
    for position, line in enumerate(lines, 1):
        if not line.startswith("row=gov02 "):
            raise ValueError("unexpected GOV.02 row")
        row = decode(line.partition(" ")[2])
        if not isinstance(row, dict):
            raise ValueError("malformed GOV.02 row")
        if _contains_canary(row, canary):
            raise ValueError("unredacted GOV.02 canary in row")
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step in seen:
            raise ValueError("duplicate or unknown GOV.02 step")
        seen.add(step)
        exact &= position == step
        case, code, fields = CASES[step - 1]
        want_compiled = case in COMPILED_CASES
        if identity is None:
            identity = row["attempt"], row["tree"]
        if (not isinstance(row["attempt"], str) or not isinstance(row["tree"], str)
                or (row["attempt"], row["tree"]) != identity or row["run"] != run
                or not re.fullmatch(r"fos-gov02-e2e-[\w-]+", row["attempt"])
                or not re.fullmatch(source, row["tree"]) or row["case"] != case
                or row["embedding"] != "Static" or row["target"] != "registry-check"
                or row["fixture"] != fixtures[case]
                or type(row["compiled"]) is not bool or row["compiled"] is not want_compiled
                or row["replay_cmd"] != REPLAY
                or type(row["elapsed_ms"]) is not int or row["elapsed_ms"] < 0
                or type(row["expected"]) is not int or row["expected"] != code
                or type(row["observed"]) is not int or row["observed"] != code
                or row["first_divergence"] is not None or row["matched"] is not True
                or row["leaked_canary"] is not False
                or row["diagnostic"] != diagnostic(code, fields)):
            raise ValueError(f"invalid GOV.02 observation at step {step}")
    if summary is not None and (
            type(summary["passed"]) is not int or type(summary["expected"]) is not int
            or summary != dict(run=run, attempt=identity[0], tree=identity[1], embedding="Static",
                               expected=count, passed=count, failed=[], unrun=[], duplicates=[],
                               foreign=[], events="events.jsonl", replay_cmd=REPLAY)):
        raise ValueError("invalid GOV.02 summary")
    return exact
