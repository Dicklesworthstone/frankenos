"""Independent G0 expectations for the isolated GOV.09 compiler probe."""
from collections import Counter
import hashlib
import re


LANE = "GOV.09 MIR verification"
TEST = "gov09_e2e_harness_passes_all_cases"
REPLAY = "python3 -IB scripts/test_gov09_e2e.py --bin crates/lab/fos-mir-gate/target/debug/fos-mir-gate"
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
IRQ_FINDINGS = [("IRQ_ALLOCATION", SERVICE, IRQ, "callee=Vec::<u8>::push")]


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


def complete(log, manifest, decode, interrupted):
    """Return False for incomplete coverage. Reject contradictions even on timeout."""
    run, base = manifest["run"], manifest["base"]
    if hashlib.sha256(run.encode()).hexdigest() in log:
        raise ValueError("unredacted MIR evidence")
    overlay = manifest["mode"] == "staged" and "--overlay-path" in manifest["commands"][LANE]
    source = re.escape(base) + (r"-overlay-[a-f0-9]{64}" if overlay else "")
    fixtures = manifest["mir_inputs"]
    lines = [line for line in log.splitlines() if line.startswith("row=gov09")]
    if interrupted and lines and not lines[-1].endswith("}"):
        lines.pop()
    summary = None
    if lines and lines[-1].startswith("row=gov09-summary "):
        summary = decode(lines.pop().partition(" ")[2])
    count = len(CASES)
    if not lines or not count:
        return False
    receipts, seen = {}, set()
    identity = None
    exact = len(lines) == count and summary is not None
    for position, line in enumerate(lines, 1):
        if not line.startswith("row=gov09 "):
            raise ValueError("unexpected MIR row")
        row = decode(line.partition(" ")[2])
        step = row["step"]
        if type(step) is not int or not 1 <= step <= count or step in seen:
            raise ValueError("duplicate or unknown MIR step")
        seen.add(step)
        exact &= position == step
        case, code, tokens = CASES[step - 1]
        if identity is None:
            identity = row["attempt"], row["tree"]
        if ((row["attempt"], row["tree"]) != identity or row["run"] != run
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
    if summary is not None and (
            type(summary["passed"]) is not int or type(summary["expected"]) is not int
            or summary != dict(run=run, attempt=identity[0], tree=identity[1], embedding="Static",
                               expected=count, passed=count, failed=[], unrun=[], duplicates=[],
                               foreign=[], events="events.jsonl", replay_cmd=REPLAY)):
        raise ValueError("invalid MIR summary")
    return exact
