"""Independent G0 expectations for the isolated GOV.09 compiler probe."""
from collections import Counter
import hashlib
import re
import uuid


LANE = "GOV.09 MIR verification"
G2_LANE = "GOV.09 G2 GenMC verification"
TEST = "gov09_e2e_harness_passes_all_cases"
G1_TEST = "gov09_g1_e2e_harness_passes_all_cases"
REPLAY = "python3 -IB scripts/test_gov09_e2e.py --bin crates/lab/fos-mir-gate/target/debug/fos-mir-gate"
G1_REPLAY = "python3 -IB scripts/test_gov09_g1_e2e.py --bin crates/lab/fos-mir-gate/target/debug/fos-mir-gate"
HOST = "portable_service_entry->dispatch<sneaky_fs_helper>->sneaky_fs_helper"
IRQ = "irq_handler->dispatch<sneaky_alloc_helper>->sneaky_alloc_helper"
CALLBACK = "path_ba_via_callback->with_lock_b->path_ba_via_callback::{closure#0}"

# Reviewed independently of the producer's exit status and matched flag.
# The two stale cases must reject the actual output of a specific earlier case.
CASES = (
    ("safe-control", 0, "unsafe_sites=0 lock_edges=1"),
    ("ffp-hidden-macro-unsafe", 1, "rule=HIDDEN_UNSAFE owner=clean_looking_caller macro=stealth_read! ledger=disallowed_target"),
    ("ffp-unledgered-admitted-target", 1, "rule=HIDDEN_UNSAFE target=fos-frame-mm/lib/subject ledger=missing_row"),
    ("ffp-ledgered-macro-unsafe-control", 0, "unsafe_sites=1"),
    ("ffp-changed-expanded-body-invalidates-receipt", 1, "rule=STALE_RECEIPT target=fos-frame-mm/lib/subject"),
    ("xql-generic-hosted-escape", 1, f"rule=HOSTED_API_ESCAPE {HOST} std::fs::read"),
    ("xql-hosted-seam-exception-control", 0, "unsafe_sites=0"),
    ("xql-generic-irq-allocation", 1, f"rule=IRQ_ALLOCATION {IRQ}"),
    ("xql-dual-generic-hosted-and-irq", 1, f"rule=HOSTED_API_ESCAPE {HOST} rule=IRQ_ALLOCATION {IRQ}"),
    ("xql-preallocated-irq-control", 0, "unsafe_sites=0"),
    ("xql-unresolved-indirect-fails-closed", 1, "rule=UNRESOLVED_OPAQUE_EDGE kind=IndirectCall"),
    ("xql-unresolved-ffi-fails-closed", 1, "rule=UNRESOLVED_OPAQUE_EDGE kind=FfiCall callee=foreign_symbol"),
    ("xql-unresolved-asm-fails-closed", 1, "rule=UNRESOLVED_OPAQUE_EDGE kind=InlineAsm"),
    ("xql-explicit-summary-admits-ffi", 0, "unsafe_sites=2"),
    ("xql-summary-with-alloc-still-rejected-in-irq", 1, "rule=IRQ_ALLOCATION via_summary=FfiCall"),
    ("2d8-callback-lock-order-inversion", 1, f"rule=LOCK_ORDER_INVERSION {CALLBACK} LockA@ >LockB@ LockB@ >LockA@"),
    ("2d8-error-path-lock-inversion", 1, "rule=LOCK_ORDER_INVERSION LockA@ >LockB@ LockB@ >LockA@"),
    ("2d8-leaked-lock-guard", 1, "rule=LOCK_NOT_RELEASED lock=LockA owner=leaks_guard"),
    ("2d8-disjoint-locks-after-drop-control", 0, "lock_edges=1"),
    ("gov05-changed-compiler-digest-invalidates-receipt", 1, "rule=STALE_RECEIPT target=fos-service-demo/lib/subject"),
    ("missing-source-unavailable", 2, "reason=MissingSourceFile"),
    ("repeat-safe-control", 0, "unsafe_sites=0 lock_edges=1"),
)
PRIOR = {
    "ffp-changed-expanded-body-invalidates-receipt": "ffp-ledgered-macro-unsafe-control",
    "gov05-changed-compiler-digest-invalidates-receipt": "safe-control",
    "repeat-safe-control": "safe-control",
}

# Compare whole findings. A rule in one diagnostic and an owner in another
# cannot jointly witness a violation. Source offsets may move in a fixture.
SERVICE = "fos-service-demo"
FRAME = "fos-frame-mm"
FFI = "fos-seam-hosted-ffi"
LOCK = "fos-nucleus-lock"
HOST_FINDINGS = [
    ("HOSTED_API_ESCAPE", SERVICE, owner, "callee=std::fs::read::<str>")
    for owner in (HOST, "sneaky_fs_helper")
]
IRQ_FINDINGS = [("IRQ_ALLOCATION", SERVICE, IRQ, "callee=std::vec::Vec::<u8>::push")]


def inversion(owner):
    cycle = f"LockA@src>LockB@src(via:path_ab)_vs_LockB@src>LockA@src(via:{owner})"
    return ("LOCK_ORDER_INVERSION", LOCK, owner, f"cycle={cycle}")


FINDINGS = {
    "ffp-hidden-macro-unsafe": [
        ("HIDDEN_UNSAFE", SERVICE, "clean_looking_caller", "expanded=src macro=stealth_read! ledger=disallowed_target")],
    "ffp-unledgered-admitted-target": [
        ("HIDDEN_UNSAFE", FRAME, "clean_looking_caller", "expanded=src macro=stealth_read! ledger=missing_row")],
    "xql-generic-hosted-escape": HOST_FINDINGS,
    "xql-generic-irq-allocation": IRQ_FINDINGS,
    "xql-dual-generic-hosted-and-irq": HOST_FINDINGS + IRQ_FINDINGS,
    "xql-unresolved-indirect-fails-closed": [
        ("UNRESOLVED_OPAQUE_EDGE", SERVICE, "indirect_entry", "kind=IndirectCall callee=fn()")],
    "xql-unresolved-ffi-fails-closed": [
        ("UNRESOLVED_OPAQUE_EDGE", FFI, "irq_ffi_entry", "kind=FfiCall callee=foreign_symbol")],
    "xql-unresolved-asm-fails-closed": [
        ("UNRESOLVED_OPAQUE_EDGE", FRAME, "asm_entry", "kind=InlineAsm callee=inline_asm")],
    "xql-summary-with-alloc-still-rejected-in-irq": [
        ("IRQ_ALLOCATION", FFI, "irq_ffi_entry", "callee=foreign_symbol via_summary=FfiCall")],
    "2d8-callback-lock-order-inversion": [inversion(CALLBACK)],
    "2d8-error-path-lock-inversion": [inversion("error_branch_ba")],
    "2d8-leaked-lock-guard": [("LOCK_NOT_RELEASED", LOCK, "leaks_guard", "lock=LockA acquired=src")],
}
SPAN = r"subject\.rs:[1-9][0-9]*:[1-9][0-9]*"


def diagnostic(case, code, tokens, output, receipts):
    """Check the verifier's observation, including links between executions."""
    if not isinstance(output, str):
        return False
    if code == 2:
        return output == f"fos-mir-gate status=unavailable {tokens}"
    if code == 0:
        match = re.fullmatch(
            r"fos-mir-gate status=passed functions=[1-9][0-9]* unsafe_sites=([0-9]+) "
            r"lock_edges=([0-9]+) yield_points=[0-9]+ conflict_ranges=([0-9]+) "
            r"trace_events=\3 receipt=([a-f0-9]{64})", output)
        if not match or not set(tokens.split()) <= set(output.split()):
            return False
        if case in PRIOR and PRIOR[case] in receipts and match[4] != receipts[PRIOR[case]]:
            return False
        receipts[case] = match[4]
        return True
    if case in PRIOR:
        stale = re.fullmatch(
            f"fos-mir-gate status=failed {re.escape(tokens)} owner=<crate> span=receipt "
            r"detail=expected=([a-f0-9]{64}) observed=([a-f0-9]{64})", output)
        # A missing earlier observation makes the campaign incomplete. Still
        # check the later event for independent evidence of a failed control.
        prior = receipts.get(PRIOR[case])
        return bool(stale and stale[1] != stale[2] and (prior is None or stale[1] == prior))
    found = []
    for entry in output.split(" ; "):
        match = re.fullmatch(
            r"fos-mir-gate status=failed rule=(\w+) target=([\w-]+)/lib/subject "
            rf"owner=(\S+) span={SPAN} detail=(.+)", entry)
        if not match:
            return False
        if "src" in match[4]:
            return False  # Internal offset marker can never come from the worker.
        detail = re.sub(rf"(?<=[=@]){SPAN}(?=[ >(]|$)", "src", match[4])
        found.append((match[1], match[2], match[3], detail))
    return Counter(found) == Counter(FINDINGS[case])


def _contains_canary(obj: object, canary: str) -> bool:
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
        raise ValueError("unredacted MIR evidence")
    overlay = manifest["mode"] == "staged" and "--overlay-path" in manifest["commands"][LANE]
    source = re.escape(base) + (r"-overlay-[a-f0-9]{64}" if overlay else "")
    fixtures = manifest["mir_inputs"]
    lines = [line for line in log.splitlines()
             if line.startswith(("row=gov09 ", "row=gov09-summary "))]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()
    summary = None
    if lines and lines[-1].startswith("row=gov09-summary "):
        summary = decode(lines.pop().partition(" ")[2])
        if _contains_canary(summary, canary):
            raise ValueError("unredacted MIR evidence")
    count = len(CASES)
    if not lines or not count:
        if summary is not None:
            expected_unrun = [case for case, _, _ in CASES]
            if (
                not isinstance(summary, dict)
                or set(summary.keys()) != {
                    "run", "attempt", "tree", "embedding", "expected", "passed",
                    "failed", "unrun", "duplicates", "foreign", "events", "replay_cmd",
                }
                or summary.get("run") != run
                or not isinstance(summary.get("attempt"), str)
                or not re.fullmatch(r"fos-gov09-e2e-[\w-]+", summary["attempt"])
                or not isinstance(summary.get("tree"), str)
                or not re.fullmatch(source, summary["tree"])
                or summary.get("embedding") != "Static"
                or type(summary.get("passed")) is not int
                or summary.get("passed") != 0
                or type(summary.get("expected")) is not int
                or summary.get("expected") != count
                or summary.get("failed") != []
                or summary.get("unrun") != expected_unrun
                or summary.get("duplicates") != []
                or summary.get("foreign") != []
                or summary.get("events") != "events.jsonl"
                or summary.get("replay_cmd") != REPLAY
            ):
                raise ValueError("forged MIR summary for zero rows")
        return False
    receipts, seen = {}, set()
    deferred_prior = []
    identity = None
    exact = len(lines) == count and summary is not None
    for position, line in enumerate(lines, 1):
        if not line.startswith("row=gov09 "):
            raise ValueError("unexpected MIR row")
        row = decode(line.partition(" ")[2])
        if _contains_canary(row, canary):
            raise ValueError("unredacted MIR evidence")
        if not isinstance(row, dict):
            raise ValueError("malformed MIR row")
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step in seen:
            raise ValueError("duplicate or unknown MIR step")
        seen.add(step)
        exact &= position == step
        case, code, tokens = CASES[step - 1]
        if identity is None:
            identity = row["attempt"], row["tree"]
        if ((row["attempt"], row["tree"]) != identity or row["run"] != run
                or not isinstance(row["attempt"], str)
                or not isinstance(row["tree"], str)
                or not isinstance(row["reason"], str)
                or not re.fullmatch(r"fos-gov09-e2e-[\w-]+", row["attempt"])
                or not re.fullmatch(source, row["tree"]) or row["case"] != case
                or row["embedding"] != "Static" or row["target"] != "fos-mir-gate"
                or row["fixture"] != fixtures[case] or row["replay_cmd"] != REPLAY
                or type(row["elapsed_ms"]) is not int or row["elapsed_ms"] < 0
                or type(row["expected"]) is not int or row["expected"] != code
                or type(row["observed"]) is not int or row["observed"] != code
                or row["first_divergence"] is not None or row["matched"] is not True
                or row["leaked_canary"] is not False
                or not set(tokens.split()) <= set(row["reason"].split(","))
                or not diagnostic(case, code, tokens, row["diagnostic"], receipts)):
            raise ValueError(f"invalid MIR observation at step {step}")
        if case in PRIOR and PRIOR[case] not in receipts:
            deferred_prior.append((step, case, code, tokens, row["diagnostic"]))
    for step, case, code, tokens, diag in deferred_prior:
        if PRIOR[case] in receipts and not diagnostic(case, code, tokens, diag, receipts):
            raise ValueError(f"invalid MIR observation at step {step}")
    if summary is not None and (
            not exact
            or not isinstance(summary, dict)
            or type(summary.get("passed")) is not int or type(summary.get("expected")) is not int
            or summary != dict(run=run, attempt=identity[0], tree=identity[1], embedding="Static",
                               expected=count, passed=count, failed=[], unrun=[], duplicates=[],
                               foreign=[], events="events.jsonl", replay_cmd=REPLAY)):
        raise ValueError("invalid MIR summary")
    return exact


# Independently frozen G1 (19 cases) and G2 GenMC (16 cases) inventories.
G1_CASES = (
    ("g1-clean-atomic-and-unsafecell-control", 0, ("status=passed", "conflict_ranges=7", "trace_events=7", "receipt=")),
    ("g1-summarized-opaque-ffi-conflict-range", 0, ("status=passed", "conflict_ranges=1", "trace_events=1", "receipt=")),
    ("g1-summarized-opaque-asm-wildcard-range", 0, ("status=passed", "conflict_ranges=1", "trace_events=1", "receipt=")),
    ("g1-unresolved-opaque-ffi-emits-conservative-and-fails", 1, ("status=failed", "rule=UNRESOLVED_OPAQUE_EDGE", "kind=FfiCall", "callee=mmio_kick")),
    ("g1-seeded-relaxed-load-for-acquire-rejected", 1, ("status=failed", "rule=TRACE_MISMATCH", "owner=publish_and_read", "expected=AtomicLoad/Acquire/Read/flag", "observed=AtomicLoad/Relaxed/Read/flag")),
    ("g1-seeded-relaxed-store-for-release-rejected", 1, ("status=failed", "rule=TRACE_MISMATCH", "owner=publish_and_read", "expected=AtomicStore/Release/Write/flag", "observed=AtomicStore/Relaxed/Write/flag")),
    ("g1-seeded-missing-expected-fence-rejected", 1, ("status=failed", "rule=TRACE_MISMATCH", "owner=publish_and_read", "expected=AtomicFence/SeqCst/ReadWrite/*")),
    ("g1-seeded-unannotated-volatile-write-rejected", 1, ("status=failed", "rule=TRACE_MISMATCH", "owner=publish_and_read", "unexpected_observed=VolatileWrite/None/Write/*")),
    ("g1-seeded-region-under-approximation-rejected", 1, ("status=failed", "rule=TRACE_MISMATCH", "owner=kick_device", "expected=OpaqueFfi/Opaque/ReadWrite/*", "observed=OpaqueFfi/Opaque/Write/narrow_buf")),
    ("g1-ordering-mutation-invalidates-receipt", 1, ("status=failed", "rule=STALE_RECEIPT", "target=fos-frame-sync/lib/subject")),
    ("g1-empty-annotations-rejected", 2, ("status=unavailable", "reason=InvalidAnnotations")),
    ("g1-missing-annotations-unavailable", 2, ("status=unavailable", "reason=MissingAnnotations")),
    ("g1-malformed-summary-memory-range-rejected", 2, ("status=unavailable", "reason=InvalidOpaqueSummaries")),
    ("g1-unresolved-branch-alias-preserves-wildcard", 0, ("status=passed", "conflict_ranges=2", "trace_events=2", "receipt=")),
    ("g1-multi-defect-trace-reports-earliest-divergence", 1, ("status=failed", "rule=TRACE_MISMATCH", "owner=publish_two", "step=2_", "expected=AtomicStore/Release/Write/flag", "observed=AtomicStore/Release/Write/other")),
    ("g1-conflicts-preserve-annotations", 2, ("reason=ConflictWriteFailed",)),
    ("g1-trace-preserves-annotations", 2, ("reason=TraceWriteFailed",)),
    ("g1-receipt-preserves-annotations", 2, ("reason=ReceiptWriteFailed",)),
    ("g1-repeat-clean-determinism-control", 0, ("status=passed", "conflict_ranges=7", "trace_events=7", "receipt=")),
)

G2_CASES = (
    ("control-bounded-clean", 0, ("status=passed", "mode=genmc", "executions=2", "blocked=0", "coverage=bounded", "record=")),
    ("repeat-control-same-record", 0, ("status=passed", "mode=genmc", "executions=2", "coverage=bounded", "record=")),
    ("missing-release-violation", 1, ("status=failed", "rule=GENMC_VIOLATION", "event=(0,4)", "first_divergent_read=(0,_3)_Rrlx_value=0_rf=INIT")),
    ("cfg-split-trace-divergence", 1, ("status=failed", "rule=TRACE_DIVERGENCE", "executions=2", "divergent=Wrel")),
    ("unsupported-uncovered", 2, ("status=unavailable", "reason=GenmcInternalFailure", "coverage=uncovered")),
    ("hosted-escape-rejected", 1, ("status=failed", "rule=HOSTED_API_ESCAPE")),
    ("wrong-llvm-proof-rustc", 2, ("status=unavailable", "reason=ProofLlvmMismatch")),
    ("forged-replay-foreign-ir", 2, ("status=unavailable", "reason=ForeignHarnessIr", "coverage=uncovered")),
    ("forged-success-without-ir", 2, ("status=unavailable", "reason=MissingCheckedIr", "coverage=uncovered")),
    ("stored-record-current", 0, ("status=passed", "mode=genmc", "executions=2", "coverage=bounded", "record=")),
    ("compiler-change-stale", 1, ("status=failed", "rule=STALE_GENMC_RECORD", "field=compiler", "stale=compiler,subject_receipt")),
    ("mir-change-stale", 1, ("status=failed", "rule=STALE_GENMC_RECORD", "field=subject_receipt")),
    ("forged-stored-digest-stale", 1, ("status=failed", "rule=STALE_GENMC_RECORD", "field=digest", "stale=digest")),
    ("malformed-stored-record", 2, ("status=unavailable", "reason=MalformedExpectedRecord")),
    ("missing-subject-unavailable", 2, ("status=unavailable", "reason=MissingSourceFile")),
    ("expected-record-without-spec", 2, ("status=unavailable", "reason=ExpectedRecordWithoutSpec")),
)


G1_EXACT_PREFIXES = (
    "status=",
    "rule=",
    "reason=",
    "conflict_ranges=",
    "trace_events=",
    "owner=",
    "target=",
)


def _extract_hex_token(output, key):
    if not isinstance(output, str):
        return None
    prefix = f"{key}="
    vals = [f[len(prefix):] for f in output.split() if f.startswith(prefix)]
    if len(vals) != 1 or not re.fullmatch("[a-f0-9]{64}", vals[0]) or vals[0] == "0" * 64:
        return None
    return vals[0]


def _g1_tokens_ok(output, required, code):
    if not isinstance(output, str):
        return False
    fields = set(output.split())
    if code != 0 and "status=passed" in fields:
        return False
    expanded = set(output.replace(" detail=", " ").split())
    detail_vals = [f[len("detail="):] for f in output.split() if f.startswith("detail=")]
    for tok in required:
        if tok == "receipt=":
            if _extract_hex_token(output, "receipt") is None:
                return False
        elif tok.startswith(G1_EXACT_PREFIXES):
            if tok not in fields:
                return False
        elif tok.startswith(("kind=", "callee=")):
            if tok not in expanded:
                return False
        elif tok == "step=2_":
            if not (
                tok in fields
                or any(d.startswith("step=2_") for d in detail_vals)
            ):
                return False
        elif tok.startswith(("expected=", "observed=", "unexpected_observed=")):
            pat = (
                r"(?:^|_)"
                + re.escape(tok)
                + r"(?:$|_(?:expected|observed|unexpected_observed)=)"
            )
            if not (tok in fields or any(re.search(pat, d) for d in detail_vals)):
                return False
        elif tok not in expanded:
            return False
    return True


def _check_g1_header_canaries(log, manifest):
    manifest_run = manifest.get("run")
    if isinstance(manifest_run, str) and manifest_run:
        if hashlib.sha256(manifest_run.encode()).hexdigest() in log:
            raise ValueError("unredacted G1 canary")
    for line in log.splitlines():
        m = re.match(r"^run=([0-9a-fA-F-]{36})\b", line)
        if m:
            try:
                hdr_run = str(uuid.UUID(m.group(1)))
            except ValueError:
                continue
            if hashlib.sha256(hdr_run.encode()).hexdigest() in log:
                raise ValueError("unredacted G1 canary")


def complete_g1(log, manifest, decode, interrupted):
    """Independently verify all 19 GOV.09 G1 rows and summary inside a fos-mir-gate log."""
    _check_g1_header_canaries(log, manifest)
    manifest_run = manifest.get("run")
    manifest_canary = (
        hashlib.sha256(manifest_run.encode()).hexdigest()
        if isinstance(manifest_run, str) and manifest_run
        else ""
    )
    base = manifest["base"]
    overlay = manifest["mode"] == "staged" and "--overlay-path" in manifest["commands"][LANE]
    source = re.escape(base) + (r"-overlay-[a-f0-9]{64}" if overlay else "")
    lines = [line for line in log.splitlines()
             if line.startswith(("row=gov09-g1 ", "row=gov09-g1-summary "))]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()
    summary = None
    if lines and lines[-1].startswith("row=gov09-g1-summary "):
        summary = decode(lines.pop().partition(" ")[2])
        if _contains_canary(summary, manifest_canary):
            raise ValueError("unredacted G1 canary")
    count = len(G1_CASES)
    if not lines or not count:
        if summary is not None:
            expected_unrun = [case for case, _, _ in G1_CASES]
            if not isinstance(summary, dict):
                raise ValueError("forged G1 summary for zero rows")
            s_run = summary.get("run")
            if not isinstance(s_run, str):
                raise ValueError("forged G1 summary for zero rows")
            s_run_norm = str(uuid.UUID(s_run))
            s_canary = hashlib.sha256(s_run_norm.encode()).hexdigest()
            if s_canary in log or _contains_canary(summary, s_canary):
                raise ValueError("unredacted G1 canary")
            if (
                set(summary.keys()) != {
                    "run", "tree", "embedding", "expected", "passed", "failed",
                    "unrun", "duplicates", "foreign", "events", "replay_cmd",
                }
                or s_run != s_run_norm
                or not isinstance(summary.get("tree"), str)
                or not re.fullmatch(source, summary["tree"])
                or summary.get("embedding") != "Static"
                or type(summary.get("passed")) is not int
                or summary.get("passed") != 0
                or type(summary.get("expected")) is not int
                or summary.get("expected") != count
                or summary.get("failed") != []
                or summary.get("unrun") != expected_unrun
                or summary.get("duplicates") != []
                or summary.get("foreign") != []
                or summary.get("events") != "events.jsonl"
                or summary.get("replay_cmd") != G1_REPLAY
            ):
                raise ValueError("forged G1 summary for zero rows")
        return False
    seen = set()
    identity = None
    clean_receipt = None
    stale_receipt_diag = None
    exact = len(lines) == count and summary is not None
    for position, line in enumerate(lines, 1):
        if not line.startswith("row=gov09-g1 "):
            raise ValueError("unexpected G1 row")
        row = decode(line.partition(" ")[2])
        if _contains_canary(row, manifest_canary):
            raise ValueError("unredacted G1 canary")
        if not isinstance(row, dict):
            raise ValueError("malformed G1 row")
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step in seen:
            raise ValueError("duplicate or unknown G1 step")
        seen.add(step)
        exact &= position == step
        case, code, tokens = G1_CASES[step - 1]
        if identity is None:
            raw_run = row.get("run")
            if not isinstance(raw_run, str):
                raise ValueError(f"malformed G1 run at step {step}")
            run = str(uuid.UUID(raw_run))
            identity = run, row["attempt"], row["tree"]
            g1_run_canary = hashlib.sha256(run.encode()).hexdigest()
            if g1_run_canary in log or _contains_canary(summary, g1_run_canary):
                raise ValueError("unredacted G1 canary")
        if _contains_canary(row, hashlib.sha256(identity[0].encode()).hexdigest()):
            raise ValueError("unredacted G1 canary")
        if ((row["run"], row["attempt"], row["tree"]) != identity
                or not isinstance(row["attempt"], str)
                or not re.fullmatch(r"fos-gov09-g1-e2e-[\w-]+", row["attempt"])
                or not isinstance(row["tree"], str)
                or not re.fullmatch(source, row["tree"]) or row["case"] != case
                or row["embedding"] != "Static" or row["target"] != "fos-mir-gate-g1"
                or not isinstance(row["fixture"], str)
                or not re.fullmatch("[a-f0-9]{64}", row["fixture"])
                or row["replay_cmd"] != G1_REPLAY
                or type(row["elapsed_ms"]) is not int or row["elapsed_ms"] < 0
                or type(row["expected"]) is not int or row["expected"] != code
                or type(row["observed"]) is not int or row["observed"] != code
                or row["first_divergence"] is not None or row["matched"] is not True
                or row["leaked_canary"] is not False
                or row["reason"] != ",".join(tokens)
                or not _g1_tokens_ok(row["diagnostic"], tokens, code)):
            raise ValueError(f"invalid G1 observation at step {step}")
        if case == "g1-multi-defect-trace-reports-earliest-divergence" and "step=3_" in row["diagnostic"]:
            raise ValueError(f"G1 multi-defect reported later step at step {step}")
        if case == "g1-clean-atomic-and-unsafecell-control":
            clean_receipt = _extract_hex_token(row["diagnostic"], "receipt")
        elif case == "g1-ordering-mutation-invalidates-receipt":
            stale_receipt_diag = (step, row["diagnostic"])
        elif case == "g1-repeat-clean-determinism-control":
            repeat_receipt = _extract_hex_token(row["diagnostic"], "receipt")
            if clean_receipt is None or repeat_receipt != clean_receipt:
                raise ValueError(f"G1 repeat receipt mismatch at step {step}")
    if stale_receipt_diag is not None:
        s_step, s_diag = stale_receipt_diag
        if "detail=" in s_diag:
            m = re.search(r"detail=expected=([a-f0-9]{64}) observed=([a-f0-9]{64})\b", s_diag)
            if (
                not m
                or m.group(1) == "0" * 64
                or m.group(2) == "0" * 64
                or m.group(1) == m.group(2)
                or (clean_receipt is not None and m.group(1) != clean_receipt)
            ):
                raise ValueError(f"G1 stale receipt detail mismatch at step {s_step}")
    if summary is not None and (
            not exact
            or not isinstance(summary, dict)
            or type(summary.get("passed")) is not int or type(summary.get("expected")) is not int
            or summary != dict(run=identity[0], tree=identity[2], embedding="Static",
                               expected=count, passed=count, failed=[], unrun=[], duplicates=[],
                               foreign=[], events="events.jsonl", replay_cmd=G1_REPLAY)):
        raise ValueError("invalid G1 summary")
    return exact


def _g2_tokens_ok(output, required, code=None):
    if not isinstance(output, str):
        return False
    fields = set(output.split())
    if code is not None:
        if code != 0 and "status=passed" in fields:
            return False
        if code == 0 and ("status=failed" in fields or "status=unavailable" in fields):
            return False
    for tok in required:
        if tok == "record=":
            if _extract_hex_token(output, "record") is None:
                return False
        elif tok not in fields:
            return False
    return True


def judge_g2(log, rc, manifest, decode, interrupted):
    """Three-state verdict for the separate GOV.09 G2 GenMC lane (`scripts/test_gov09_g2_e2e.py`)."""
    run, tree = manifest["run"], manifest["tree"]
    canary = hashlib.sha256(run.encode()).hexdigest()
    if canary in log:
        return "failed"
    if (rc is not None and type(rc) is not int) or (rc not in (0, 1, 2) and not interrupted):
        return "failed"
    lines = [line for line in log.splitlines()
             if line.startswith(("row=gov09-g2 ", "row=gov09-g2-summary "))]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()
    summary = None
    if lines and lines[-1].startswith("row=gov09-g2-summary "):
        try:
            summary = decode(lines.pop().partition(" ")[2])
        except (ValueError, KeyError, TypeError):
            return "failed"
        if _contains_canary(summary, canary):
            return "failed"
        if not isinstance(summary, dict):
            return "failed"
    # The replay names the binary this lane actually ran (fos-486xw).
    command = manifest.get("commands", {}).get(G2_LANE)
    if not isinstance(command, (list, tuple)) or "--bin" not in command:
        return "failed"
    bin_idx = command.index("--bin") + 1
    if bin_idx >= len(command) or not isinstance(command[bin_idx], str) or not command[bin_idx]:
        return "failed"
    binary = command[bin_idx]
    replay = f"FOS_GENMC_RUN={run} python3 -IB scripts/test_gov09_g2_e2e.py --bin {binary}"
    count = len(G2_CASES)
    if not lines:
        if rc == 1 or rc == 0:
            return "failed"
        if summary is not None:
            expected_unrun = [case for case, _, _ in G2_CASES]
            if (
                set(summary.keys()) != {
                    "run", "attempt", "tree", "embedding", "expected", "passed",
                    "failed", "unrun", "duplicates", "foreign", "events", "replay_cmd",
                }
                or summary.get("run") != run
                or not isinstance(summary.get("attempt"), str)
                or not re.fullmatch(r"fos-gov09-g2-e2e-[\w-]+", summary["attempt"])
                or summary.get("tree") != tree
                or summary.get("embedding") != "Static"
                or type(summary.get("passed")) is not int
                or summary.get("passed") != 0
                or type(summary.get("expected")) is not int
                or summary.get("expected") != count
                or summary.get("failed") != []
                or summary.get("unrun") != expected_unrun
                or summary.get("duplicates") != []
                or summary.get("foreign") != []
                or summary.get("events") != "events.jsonl"
                or summary.get("replay_cmd") != replay
            ):
                return "failed"
        return "did not run"
    seen = set()
    attempt = None
    control_record = None
    matched_cases = 0
    unrun_cases = []
    for position, line in enumerate(lines, 1):
        if not line.startswith("row=gov09-g2 "):
            return "failed"
        try:
            row = decode(line.partition(" ")[2])
        except (ValueError, KeyError, TypeError):
            return "failed"
        if _contains_canary(row, canary):
            return "failed"
        if not isinstance(row, dict):
            return "failed"
        step = row.get("step")
        if type(step) is not int or not 1 <= step <= count or step in seen:
            return "failed"
        seen.add(step)
        case, code, tokens = G2_CASES[step - 1]
        if attempt is None:
            attempt = row.get("attempt")
        if (row.get("run") != run or row.get("attempt") != attempt
                or not isinstance(attempt, str)
                or not re.fullmatch(r"fos-gov09-g2-e2e-[\w-]+", attempt)
                or row.get("tree") != tree or row.get("case") != case
                or row.get("target") != "fos-mir-gate" or row.get("embedding") != "Static"
                or row.get("replay_cmd") != replay
                or type(row.get("expected")) is not int or row.get("expected") != code
                or row.get("reason") != ",".join(tokens)
                or row.get("leaked_canary") is not False
                or row.get("first_divergence") is not None
                or type(row.get("elapsed_ms")) is not int or row.get("elapsed_ms") < 0):
            return "failed"
        status = row.get("status")
        if status == "did-not-run":
            if (row.get("matched") is not False or row.get("observed") is not None
                    or row.get("fixture") is not None
                    or not isinstance(row.get("diagnostic"), str)
                    or not row["diagnostic"].startswith("missing=")):
                return "failed"
            unrun_cases.append(case)
        elif status == "matched":
            if (row.get("matched") is not True
                    or type(row.get("observed")) is not int or row.get("observed") != code
                    or not isinstance(row.get("fixture"), str)
                    or not re.fullmatch("[a-f0-9]{64}", row["fixture"])
                    or not isinstance(row.get("diagnostic"), str)
                    or not _g2_tokens_ok(row["diagnostic"], tokens, code)):
                return "failed"
            if case == "control-bounded-clean":
                control_record = _extract_hex_token(row["diagnostic"], "record")
            elif case in ("repeat-control-same-record", "stored-record-current"):
                rec_val = _extract_hex_token(row["diagnostic"], "record")
                if control_record is None or rec_val != control_record:
                    return "failed"
            matched_cases += 1
        else:
            return "failed"
        if position != step:
            return "failed"
    if rc == 1:
        return "failed"
    if summary is not None:
        absent = [case for case, _, _ in G2_CASES if case not in {G2_CASES[s - 1][0] for s in seen}]
        expected_summary = dict(
            run=run, attempt=attempt, tree=tree, embedding="Static", expected=count,
            passed=matched_cases, failed=[], unrun=unrun_cases + absent,
            duplicates=[], foreign=[], events="events.jsonl", replay_cmd=replay,
        )
        if (type(summary.get("passed")) is not int
                or type(summary.get("expected")) is not int
                or summary != expected_summary):
            return "failed"
    if rc == 0:
        if summary is not None and len(seen) == count and matched_cases == count and not unrun_cases:
            return "passed"
        return "failed"
    return "did not run"


if __name__ == "__main__":
    import argparse
    import json
    import sys
    import unittest

    def _strict_decode(text):
        def _unique(pairs):
            if len(pairs) != len(dict(pairs)):
                raise ValueError("duplicate JSON key")
            return dict(pairs)

        def _reject(tok):
            raise ValueError(f"non-finite JSON constant: {tok!r}")

        try:
            return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON: {exc}") from exc

    class MirEvidenceTests(unittest.TestCase):
        def test_g2_rejects_contradictory_status_zero_record_bool_rc_and_missing_bin(self):
            run = str(uuid.uuid4())
            tree = "c" * 40
            binary = "target/fos-mir-gate"
            replay = f"FOS_GENMC_RUN={run} python3 -IB scripts/test_gov09_g2_e2e.py --bin {binary}"
            manifest = dict(
                run=run,
                tree=tree,
                base=tree,
                mode="committed",
                commands={G2_LANE: ["python3", "-IB", "scripts/test_gov09_g2_e2e.py", "--bin", binary]},
            )
            lines = []
            for step, (case, code, tokens) in enumerate(G2_CASES, 1):
                diag = " ".join((t + "a" * 64 if t == "record=" else t) for t in tokens)
                ev = dict(
                    run=run, attempt="fos-gov09-g2-e2e-unit", case=case, step=step,
                    tree=tree, target="fos-mir-gate", embedding="Static",
                    expected=code, reason=",".join(tokens), units=[], replay_cmd=replay,
                    status="matched", observed=code, matched=True, fixture="e" * 64,
                    diagnostic=diag, leaked_canary=False, elapsed_ms=1, first_divergence=None,
                )
                lines.append("row=gov09-g2 " + json.dumps(ev, sort_keys=True, separators=(",", ":")))
            summary = dict(
                run=run, attempt="fos-gov09-g2-e2e-unit", tree=tree, embedding="Static",
                expected=len(G2_CASES), passed=len(G2_CASES), failed=[], unrun=[],
                duplicates=[], foreign=[], events="events.jsonl", replay_cmd=replay,
            )
            lines.append("row=gov09-g2-summary " + json.dumps(summary, sort_keys=True))
            full_log = "\n".join(lines)

            self.assertEqual(judge_g2(full_log, 0, manifest, _strict_decode, False), "passed")
            # Bool/float/str rc must NOT pass as rc=0!
            for bad_rc in (False, True, 0.0, "0"):
                self.assertEqual(judge_g2(full_log, bad_rc, manifest, _strict_decode, False), "failed")
            # JSON-escaped canary in G2 row or summary must fail closed!
            canary = hashlib.sha256(run.encode()).hexdigest()
            esc_canary = canary[:32] + ("\\u%04x" % ord(canary[32])) + canary[33:]
            esc_g2_row = full_log.replace("fos-gov09-g2-e2e-unit", esc_canary, 1)
            self.assertNotIn(canary, esc_g2_row)
            self.assertEqual(judge_g2(esc_g2_row, 0, manifest, _strict_decode, False), "failed")
            esc_g2_sum = "\n".join(
                lines[:-1] + [lines[-1].replace("fos-gov09-g2-e2e-unit", esc_canary, 1)]
            )
            self.assertNotIn(canary, esc_g2_sum)
            self.assertEqual(judge_g2(esc_g2_sum, 0, manifest, _strict_decode, False), "failed")
            # Missing or trailing --bin in command fails closed instead of raising ValueError/IndexError!
            for bad_cmd in (["python3", "scripts/test_gov09_g2_e2e.py"], ["python3", "--bin"]):
                bad_m = dict(manifest, commands={G2_LANE: bad_cmd})
                self.assertEqual(judge_g2(full_log, 0, bad_m, _strict_decode, False), "failed")
            # All-zero record digest must be rejected!
            zero_log = full_log.replace("a" * 64, "0" * 64)
            self.assertEqual(judge_g2(zero_log, 0, manifest, _strict_decode, False), "failed")
            # Contradictory status=passed on non-zero failure case must be rejected!
            contradictory = full_log.replace("status=failed rule=GENMC_VIOLATION", "status=passed status=failed rule=GENMC_VIOLATION", 1)
            self.assertEqual(judge_g2(contradictory, 0, manifest, _strict_decode, False), "failed")
            # Contradictory status=failed on rc=0 case must be rejected!
            contradictory0 = full_log.replace("status=passed mode=genmc", "status=passed status=failed mode=genmc", 1)
            self.assertEqual(judge_g2(contradictory0, 0, manifest, _strict_decode, False), "failed")

        def test_g0_non_string_fields_raise_value_error(self):
            run = str(uuid.uuid4())
            manifest = dict(
                run=run, base="a" * 40, mode="committed",
                commands={LANE: ["--no-overlay"]},
                mir_inputs={case: "f" * 64 for case, _, _ in CASES},
            )
            bad_row = dict(
                run=run, attempt=123, tree="a" * 40, step=1, case=CASES[0][0],
                target="fos-mir-gate", embedding="Static", fixture="f" * 64,
                expected=0, observed=0, reason=123, diagnostic="status=passed",
                matched=True, leaked_canary=False, elapsed_ms=1, first_divergence=None,
                replay_cmd=REPLAY,
            )
            with self.assertRaises(ValueError):
                complete("row=gov09 " + json.dumps(bad_row), manifest, _strict_decode, False)
            canary = hashlib.sha256(run.encode()).hexdigest()
            esc_canary = canary[:32] + ("\\u%04x" % ord(canary[32])) + canary[33:]
            esc_row = dict(bad_row, attempt="fos-gov09-e2e-ok", reason="unsafe_sites=0", diagnostic="X")
            esc_line = ("row=gov09 " + json.dumps(esc_row)).replace('"X"', f'"{esc_canary}"')
            self.assertNotIn(canary, esc_line)
            with self.assertRaisesRegex(ValueError, "unredacted MIR evidence"):
                complete(esc_line, manifest, _strict_decode, False)

    parser = argparse.ArgumentParser(description="GOV.09 MIR verification contract self-test.")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(MirEvidenceTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        sys.exit(0 if res.wasSuccessful() else 1)
    parser.error("use --self-test")
