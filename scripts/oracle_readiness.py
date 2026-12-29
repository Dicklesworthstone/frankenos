"""Independent LAB.11/LAB.04 expectations and runner for fos-oracle-readiness."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time
import uuid

PAGES = (4096, 16384)
ORIGINAL = "Handle { slot: 0, generation: 1 }"
ALIAS = "Handle { slot: 1, generation: 1 }"
ZERO_TRAFFIC = "Traffic { io_bytes: 0, io_ops: 0, network_bytes: 0, audit_bytes: 0 }"
VECTOR = (
    ("CarveBudget(0, Budget { cost: 5, cpu: 5, traffic: " + ZERO_TRAFFIC +
     ", memory_guarantee: 2, memory_limit: 4, priority_ceiling: 9, deadline: 70 })", "Ok(Child(1))"),
    ("CarveBudget(0, Budget { cost: 8, cpu: 2, traffic: " + ZERO_TRAFFIC +
     ", memory_guarantee: 0, memory_limit: 18446744073709551615, priority_ceiling: 255, "
     "deadline: 18446744073709551615 })", "Err(Exhausted)"),
    ("Spend(1, 2)", "Ok(Done)"),
    ("Reserve(1, 1)", "Ok(Permit(0))"),
    ("Create(1, 42)", f"Ok(Handle({ORIGINAL}))"),
    (f"Duplicate({ORIGINAL}, Rights(1))", f"Ok(Handle({ALIAS}))"),
    (f"Write({ALIAS}, 99)", "Err(Denied)"),
    (f"Read({ALIAS})", "Ok(Value(42))"),
    ("Cancel(1)", "Ok(Done)"),
    ("Drain(1)", "Ok(Done)"),
    ("Abort(0)", "Ok(Done)"),
    ("Finalize(1)", "Ok(Done)"),
    ("Close(1)", "Ok(Done)"),
    (f"Read({ORIGINAL})", "Err(Stale)"),
    (f"Read({ALIAS})", "Err(Stale)"),
)
PHASES = ("Open",) * 8 + ("Closing", "Draining", "Draining", "Finalizing") + ("Closed",) * 3


class Invalid(ValueError):
    def __init__(self, reason, step=0):
        super().__init__(reason)
        self.step = step


class Unavailable(Exception):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise Invalid("duplicate JSON key")
    return dict(pairs)


def _reject_constant(token):
    raise Invalid(f"non-finite JSON constant {token!r}")


def _enforce_json_depth(raw: str, max_depth: int = 128) -> None:
    if raw.count("{") + raw.count("[") <= max_depth:
        return
    depth = 0
    in_str = False
    escaped = False
    for ch in raw:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise Invalid(f"JSON nesting depth exceeded {max_depth}")
        elif ch in "}]" and depth > 0:
            depth -= 1


def decode(raw):
    if len(raw) > 65536:
        raise Invalid("report exceeds 64 KiB")
    if not raw.strip():
        raise Unavailable("no observations")
    try:
        text = raw.decode("utf-8")
        _enforce_json_depth(text)
        return json.loads(text, object_pairs_hook=unique, parse_constant=_reject_constant)
    except Invalid:
        raise
    except (ValueError, RecursionError) as exc:
        raise Invalid("invalid or ambiguous JSON") from exc


def trace_digest(page, steps):
    lines = [f"lab11-hand-worked|page_size={page}|root_cost=12"]
    for row in steps:
        lines.append(f"step={row['step']}|page={page}|op={row['op']}|reply={row['reply']}|"
                     f"root_free={row['root_free']}|root_spent={row['root_spent']}|"
                     f"child_phase={row['child_phase']}")
    return digest("\n".join(lines).encode())


def expected_trace(page):
    steps = [dict(step=i, op=op, reply=reply, oracle="ok", child_phase=phase,
                  root_free=10 if phase == "Closed" else 7,
                  root_spent=2 if phase == "Closed" else 0)
             for i, ((op, reply), phase) in enumerate(zip(VECTOR, PHASES, strict=True), 1)]
    return dict(status="passed", evidence_class="Simulated", page_size=page, step_count=15,
                root_free=10, root_spent=2, root_escrow=0, child_live_resources=0,
                child_tombstone_verified=True, closed_tombstones=1, steps=steps,
                trace_sha256=trace_digest(page, steps))


def check_fields(row, expected, step=0, deferred=()):
    if not isinstance(row, dict) or row.keys() != expected.keys():
        raise Invalid("missing or foreign fields", step)
    for key, value in expected.items():
        if key in deferred:
            continue
        # Python accepts True == 1 and 0.0 == 0. JSON control fields do not.
        actual = row[key]
        if (not isinstance(actual, type(value)) or actual != value
                or (isinstance(actual, bool) and not isinstance(value, bool))):
            if type(actual) is int and type(value) is int and actual in range(16385):
                raise Invalid(f"unexpected {key}: expected {value}, observed {actual}", step)
            raise Invalid(f"unexpected {key}", step)


def validate_trace(report, page, *, model_checks_state=False):
    """Only bounded balances and a known phase may be deferred to TLC."""
    if type(page) is not int or page not in PAGES or not isinstance(report, dict):
        raise Invalid("invalid LAB.11 report or page")
    steps = report.get("steps")
    if report.get("status") == "passed" and (steps is None or steps == []):
        raise Unavailable("missing LAB.11 observations")
    if not isinstance(steps, list):
        raise Invalid("expected LAB.11 steps")
    expected = expected_trace(page)
    for i, target in enumerate(expected["steps"], 1):
        if len(steps) < i:
            raise Invalid("missing step", i)
        row = steps[i - 1]
        check_fields(row, target, i, ("root_free", "root_spent", "child_phase")
                     if model_checks_state else ())
        if (any(type(row[k]) is not int or row[k] not in range(13)
                for k in ("root_free", "root_spent")) or row["child_phase"] not in PHASES):
            raise Invalid("state outside LAB.11 bounds", i)
    if len(steps) != 15:
        raise Invalid("extra step", 16)
    check_fields(report, expected, deferred=("steps", "trace_sha256"))
    if report["trace_sha256"] != trace_digest(page, steps):
        raise Invalid("trace digest mismatch")


# (control identity, digest tag, first failing step, allowed verdicts).
CONTROLS = {
    "fos-vfw": (("omitted-retained-mapping-census", "", 4, "Budget"),),
    "fos-1iq": (("double-refund-after-cancel", "double-refund", 7, "Budget"),),
    "fos-lt0": (("revived-rights-on-attenuated-handle", "revived-rights", 5, "Rights"),
                ("obsolete-generation-accepted-after-reuse", "obsolete-gen", 9, "Authority")),
    "fos-ofj": (("obligation-retained-past-closed", "past-closed", 7, "Settlement|Quiescence"),
                ("duplicate-obligation-settlement", "dup-settle", 4, "Settlement"),
                ("premature-finalize-with-active-guest", "active-guest", 5, "Quiescence")),
}


def validate_controls(report, unit, page):
    if type(page) is not int or page not in PAGES or not isinstance(report, dict):
        raise Invalid("invalid LAB.04 report or page")
    base = dict(status="passed", evidence_class="Simulated", unit=unit, page_size=page)
    if unit == "fos-vfw-pos":
        check_fields(report, dict(base, unit="fos-vfw", control="foreign-reference-survival"))
        return
    if unit not in CONTROLS:
        raise Invalid("unknown control unit")
    specs = CONTROLS[unit]
    rows = [report]
    if len(specs) > 1:
        check_fields(report, dict(base, controls=[]), deferred=("controls",))
        rows = report["controls"]
        if rows == []:
            raise Unavailable("no controls")
        if not isinstance(rows, list) or len(rows) != len(specs):
            raise Invalid("control count mismatch")
    for row, (name, tag, step, faults) in zip(rows, specs, strict=True):
        observed = row.get("observed_fault") if isinstance(row, dict) else None
        if observed not in faults.split("|"):
            raise Invalid("wrong fault", step)
        prefix = f"{unit}|{tag}" if tag else unit
        owner = "|owner=Some(2)" if unit == "fos-vfw" else ""
        trace = f"{prefix}|page={page}|step={step}{owner}|fault={observed}"
        check_fields(row, dict(base, control=name, failing_step=step, detected=True,
                               expected_fault=faults, observed_fault=observed,
                               missing_owner=2 if owner else None, trace_sha256=digest(trace.encode())), step)


def _contains_canary_obj(obj, needles):
    active = tuple(n for n in needles if n)
    if not active:
        return False
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if any(n in cur for n in active):
                return True
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _blob_contains_canary(blob, str_needles):
    active = tuple(n for n in str_needles if n)
    if not blob or not active:
        return False
    if isinstance(blob, bytes):
        if any(n.encode("utf-8") in blob for n in active):
            return True
        text = blob.decode("utf-8", errors="replace")
    else:
        text = blob
    if any(n in text for n in active):
        return True
    if "\\u" in text or "\\U" in text or "\\/" in text:
        try:
            if _contains_canary_obj(json.loads(text), active):
                return True
        except (ValueError, RecursionError):
            for line in io.StringIO(text):
                stripped = line.strip()
                if not stripped:
                    continue
                starts = [i for i in (stripped.find("{"), stripped.find("[")) if i != -1]
                if not starts:
                    continue
                try:
                    if _contains_canary_obj(json.loads(stripped[min(starts):]), active):
                        return True
                except (ValueError, RecursionError):
                    pass
    return False


def inspect_output(rc, stdout, stderr, canary, unit, page, replays, extra_canaries=()):
    str_needles = tuple(n for n in (canary.decode("utf-8", errors="replace"), *extra_canaries) if n)
    if _blob_contains_canary(stdout, str_needles) or _blob_contains_canary(stderr, str_needles):
        raise Invalid("canary leaked")
    expected_exit = 2 if page == 8192 else 0
    if rc == 2 and expected_exit == 0:
        raise Unavailable("reporter unavailable")
    if rc != expected_exit:
        if rc == 1 and unit == "lab11-trace" and stdout.strip():
            failure = decode(stdout)
            if _contains_canary_obj(failure, str_needles):
                raise Invalid("canary leaked")
            if isinstance(failure, dict) and isinstance(failure.get("message"), str):
                step = re.match(r"step ([1-9]|1[0-5])[: ]", failure["message"])
                if step:
                    raise Invalid("reporter rejected transition", int(step[1]))
        raise Invalid("unexpected exit")
    report = decode(stdout)
    if _contains_canary_obj(report, str_needles):
        raise Invalid("canary leaked")
    if page == 8192:
        check_fields(report, dict(status="unavailable", code="INVALID_ARG",
                                  message="unsupported --page-size `8192` (expected 4096 or 16384)"))
    elif unit == "lab11-trace":
        validate_trace(report, page)
        if replays.setdefault(page, stdout) != stdout:
            raise Invalid("fresh process replay changed stdout")
    else:
        validate_controls(report, unit, page)
    return report


def _raw_contains(blob, needle: bytes) -> bool:
    if not blob:
        return False
    if isinstance(blob, str):
        blob = blob.encode("utf-8", errors="replace")
    return needle in blob


def execute_case(binary, unit, page, replays, event, gate_canary=None):
    args = [unit] if unit == "lab11-trace" else ["lab04-row", unit]
    command = [str(binary), *args, "--page-size", str(page)]
    canary = f"CANARY_{uuid.uuid4().hex}"
    str_needles = (canary, gate_canary) if gate_canary else (canary,)
    child_env = dict(os.environ)
    child_env.pop("FOS_LAB04_RUN", None)
    child_env["FOS_LAB11_CANARY_TOKEN"] = canary
    child_env["FOS_LAB04_CANARY_TOKEN"] = canary
    event.update(replay_cmd=shlex.join(command), first_divergence=None,
                 expected=dict(exit=2 if page == 8192 else 0, unit=unit, page_size=page),
                 observed={}, leaked_canary=False)
    if unit == "lab11-trace" and page in PAGES:
        event["expected"]["steps"] = expected_trace(page)["steps"]
    elif unit in CONTROLS:
        event["expected"]["controls"] = [dict(control=name, failing_step=step, expected_fault=fault)
                                         for name, _, step, fault in CONTROLS[unit]]
    event["fixture"] = digest(json.dumps(event["expected"], sort_keys=True).encode())
    start = time.monotonic()
    try:
        result = subprocess.run(command, capture_output=True, timeout=30, env=child_env, check=False)
        leaked = _blob_contains_canary(result.stdout, str_needles) or _blob_contains_canary(result.stderr, str_needles)
        event["leaked_canary"] = leaked
        event["observed"].update(exit=result.returncode, stdout_sha256=digest(result.stdout))
        if leaked:
            raise Invalid("canary leaked")
        extra_str = (gate_canary,) if gate_canary else ()
        report = inspect_output(result.returncode, result.stdout, result.stderr, canary.encode(),
                                unit, page, replays, extra_canaries=extra_str)
        # Only a report checked against the closed vocabulary may reach the log.
        event["observed"].update(report)
        event["status"] = "passed"
    except Invalid as exc:
        if str(exc) == "canary leaked":
            event["leaked_canary"] = True
        event.update(status="failed", first_divergence=str(exc), first_mismatch_step=exc.step or None)
    except Unavailable as exc:
        event.update(status="did-not-run", first_divergence=str(exc))
    except subprocess.TimeoutExpired as exc:
        leaked = _blob_contains_canary(exc.stdout, str_needles) or _blob_contains_canary(exc.stderr, str_needles)
        event["leaked_canary"] = leaked
        if leaked:
            event.update(status="failed", first_divergence="canary leaked")
        else:
            event.update(status="did-not-run", first_divergence="reporter unavailable or timed out")
    except OSError:
        event.update(status="did-not-run", first_divergence="reporter unavailable or timed out")
    event["elapsed_ms"] = int((time.monotonic() - start) * 1000)


def run_suite(lab, cases, args):
    run_id = f"{lab}-{uuid.uuid4().hex}"
    binary = args.bin.resolve()
    binary_hash = digest(binary.read_bytes()) if binary.is_file() else None
    raw_lab04_run = os.getenv("FOS_LAB04_RUN") if lab == "lab04" else None
    try:
        gate_run = str(uuid.UUID(raw_lab04_run)) if raw_lab04_run else None
    except ValueError as exc:
        raise Invalid("invalid FOS_LAB04_RUN") from exc
    gate_canary = hashlib.sha256(gate_run.encode("utf-8")).hexdigest() if gate_run else None
    events, replays = [], {}
    for i, (name, unit, page) in enumerate(cases, 1):
        event = dict(run=run_id, attempt=1, case=name, step=i, tree=args.tree,
                     binary_sha256=binary_hash, embedding="Simulated")
        execute_case(binary, unit, page, replays, event, gate_canary=gate_canary)
        events.append(event)

    refinements = []
    if args.tlc:
        from fos_refine import run_lab11
        for page in PAGES:
            if page in replays:
                result = run_lab11(decode(replays[page]), os.getenv("FOS_TLC_JAR"))
            else:
                result = dict(status="did-not-run", reason="no verified trace")
            refinements.append(dict(result, page_size=page))
    if binary_hash:
        try:
            after_hash = digest(binary.read_bytes())
        except OSError as exc:
            raise Invalid("reporter vanished during run") from exc
        if after_hash != binary_hash:
            raise Invalid("reporter changed during run")
    if gate_canary:
        for ev in events:
            if _contains_canary_obj(ev, (gate_canary,)) or _blob_contains_canary(json.dumps(ev), (gate_canary,)):
                ev["leaked_canary"] = True
                ev["status"] = "failed"
                if not ev.get("first_divergence"):
                    ev["first_divergence"] = "canary leaked"
    statuses = [e["status"] for e in events]
    all_statuses = statuses + [r["status"] for r in refinements]
    if "failed" in all_statuses or not all(s in ("passed", "did-not-run") for s in all_statuses):
        status = "failed"
    elif "did-not-run" in all_statuses:
        status = "did-not-run"
    else:
        status = "passed"
    events_path = args.events
    try:
        if events_path is None:
            scratch = tempfile.mkdtemp(prefix=f"{lab}-e2e-", dir=os.environ.get("BIG_SCRATCH") or None)
            events_path = Path(scratch) / "events.jsonl"
        events_path.parent.mkdir(parents=True, exist_ok=True)
        with events_path.open("x", encoding="utf-8") as out:
            for event in events:
                print(json.dumps(event, sort_keys=True), file=out)
    except OSError:
        if status == "failed":
            raise Invalid("failed run could not write events")
        raise
    if gate_run:
        import lab04_evidence as lab04_ev
        gate_tree = os.getenv("RCH_BUILD_SOURCE") or args.tree
        gate_fixture = lab04_ev.fixture_digest()
        gate_attempt = f"fos-lab04-{uuid.uuid4().hex[:12]}"
        sens_passed = 0
        for idx, ((name, unit, page), ev) in enumerate(zip(cases, events, strict=True), 1):
            is_sens = unit in CONTROLS
            obs_rep = ev.get("observed", {})
            if is_sens:
                if "controls" in obs_rep and isinstance(obs_rep["controls"], list):
                    faults = [str(c.get("observed_fault", "")) for c in obs_rep["controls"]]
                elif "observed_fault" in obs_rep:
                    faults = [str(obs_rep["observed_fault"])]
                else:
                    faults = []
            else:
                faults = []
            leaked = bool(ev.get("leaked_canary", False)) or (
                gate_canary is not None and gate_canary in json.dumps(ev)
            )
            matched = ev["status"] == "passed" and not leaked
            if is_sens and matched:
                sens_passed += 1
            row = dict(
                run=gate_run,
                attempt=gate_attempt,
                tree=gate_tree,
                step=idx,
                case=name,
                unit=unit,
                page_size=page,
                is_sensitivity=is_sens,
                detected_faults=faults,
                embedding="Simulated",
                target=lab04_ev.TARGET,
                fixture=gate_fixture,
                expected=0,
                observed=obs_rep.get("exit") if type(obs_rep.get("exit")) is int else 2,
                matched=matched,
                first_divergence=ev.get("first_divergence"),
                leaked_canary=leaked,
                elapsed_ms=int(ev.get("elapsed_ms", 0)),
                replay_cmd=lab04_ev.REPLAY_CMD,
            )
            print(lab04_ev.ROW_PREFIX + json.dumps(row, sort_keys=True), flush=True)
        gate_summary = dict(
            run=gate_run,
            attempt=gate_attempt,
            tree=gate_tree,
            embedding="Simulated",
            target=lab04_ev.TARGET,
            fixture=gate_fixture,
            expected=len(cases),
            passed=sum(1 for e in events if e["status"] == "passed" and not e.get("leaked_canary", False)),
            sensitivity_passed=sens_passed,
            failed=[e["case"] for e in events if e["status"] == "failed" or e.get("leaked_canary", False)],
            unrun=[e["case"] for e in events if e["status"] == "did-not-run" and not e.get("leaked_canary", False)],
            duplicates=[],
            foreign=[],
            replay_cmd=lab04_ev.REPLAY_CMD,
        )
        print(lab04_ev.SUMMARY_PREFIX + json.dumps(gate_summary, sort_keys=True), flush=True)
    summary = dict(run=run_id, tree=args.tree, binary_sha256=binary_hash, status=status,
                   cases_total=len(cases), cases_passed=statuses.count("passed"),
                   cases_failed=statuses.count("failed"), cases_unrun=statuses.count("did-not-run"),
                   events_path=str(events_path), refinements=refinements,
                   failures=[f"{e['case']}: {e['first_divergence']}" for e in events if e["status"] == "failed"],
                   unrun=[e["case"] for e in events if e["status"] == "did-not-run"])
    print(json.dumps(summary, indent=2, sort_keys=True))
    return {"passed": 0, "failed": 1, "did-not-run": 2}[status]


def main(lab, cases, count, argv=None):
    parser = argparse.ArgumentParser(description=f"{lab} G0 oracle readiness")
    parser.add_argument("--bin", type=Path, default=Path(__file__).resolve().parents[1]
                        / "target/debug/fos-oracle-readiness")
    parser.add_argument("--events", type=Path, help="New JSONL events file")
    parser.add_argument("--tree", default="unbound", help="Harness tree label, not binary provenance")
    parser.set_defaults(tlc=False)
    if lab == "lab11":
        parser.add_argument("--tlc", action="store_true", help="Require M1/M2 replay at both page sizes")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"(unbound|[0-9a-f]{40}|[0-9a-f]{64})", args.tree):
        parser.error("expected a full tree id")
    try:
        if not count or len(cases) != count or len({name for name, _, _ in cases}) != count:
            raise Invalid("missing or duplicate case")
        return run_suite(lab, cases, args)
    except Invalid as exc:
        print(json.dumps(dict(status="failed", reason=str(exc))))
        return 1
    except OSError:
        print(json.dumps(dict(status="did-not-run", reason="unavailable binary, scratch or output")))
        return 2
