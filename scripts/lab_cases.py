"""Run and account for the fixed LAB.03 and LAB.09 simulation cases."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import tempfile
import time
import uuid

from oracle_readiness import Invalid, Unavailable, decode, digest


def reconcile(cases, events):
    """A missing observation cannot compensate for a duplicate or a foreign one."""
    counts = Counter(row["case"] for row in events)
    invalid = (not cases or len(set(cases)) != len(cases) or any(
        name not in cases or count != 1 for name, count in counts.items()
    ) or any(row["status"] not in ("passed", "failed", "did-not-run") for row in events))
    gaps = [name for name in cases if name not in counts]
    failures = []
    for row in events:
        if row["status"] == "failed":
            failures.append(f'{row["case"]}: {row["first_divergence"]}')
        elif row["status"] == "did-not-run":
            gaps.append(row["case"])
    code = 1 if invalid or failures else 2 if gaps else 0
    return code, dict(status=("passed", "failed", "did-not-run")[code],
                      cases_total=len(cases), cases_unrun=len(gaps), unrun=gaps,
                      cases_passed=sum(row["status"] == "passed" and counts[row["case"]] == 1
                                       and row["case"] in cases for row in events),
                      cases_failed=len(failures), failures=failures, invalid_terminals=invalid)


def check_fields(expected, observed):
    for key, value in expected.items():
        # JSON booleans, integers and floats are distinct on this interface.
        if key not in observed:
            return f"incorrect or missing {key}"
        try:
            obs_json = json.dumps(observed[key], sort_keys=True, allow_nan=False)
            exp_json = json.dumps(value, sort_keys=True, allow_nan=False)
        except ValueError:
            return f"incorrect or missing {key}"
        if obs_json != exp_json:
            return f"incorrect or missing {key}"
    return None


class Cases:
    def __init__(self, lab, script, args):
        self.lab = lab
        self.binary = args.bin.resolve()
        self.scratch = Path(tempfile.mkdtemp(prefix=f"{lab}-e2e-", dir=os.getenv("BIG_SCRATCH")))
        self.events = []
        self._payload_meta = []
        self.meta = {
            "run": f"{lab}-{uuid.uuid4().hex}", "tree": args.tree,
            "runner_sha256": digest(Path(script).read_bytes()),
            "checker_sha256": digest(Path(__file__).read_bytes()),
            "subject_sha256": digest(self.binary.read_bytes()),
            "target": f"{platform.machine()}-{platform.system()}", "embedding": "Simulated",
        }

    def case(self, name, args, fixture, expected_exit, expected, validate=None, *, attempt=1):
        command = [str(self.binary), *args]
        canary = f"CANARY_{self.lab.upper()}_{uuid.uuid4().hex}"
        start = time.monotonic()
        observed = {}
        status, reason, leaked = "did-not-run", None, False
        payload_meta = dict(
            parser_target=None, error_code=None, replay_digest=None,
            input_sha256=None, minimized_sha256=None,
        )
        try:
            result = subprocess.run(command, capture_output=True, timeout=30, check=False,
                                    env={**os.environ, f"FOS_{self.lab.upper()}_CANARY_TOKEN": canary})
            observed = dict(exit=result.returncode, stdout_sha256=digest(result.stdout))
            leaked = canary.encode() in result.stdout or canary.encode() in result.stderr
            if leaked:
                raise Invalid("canary leaked")
            if result.returncode != expected_exit:
                if result.returncode == 2 and not result.stdout.strip():
                    raise Unavailable("subject unavailable")
                raise Invalid("unexpected process exit")
            payload = decode(result.stdout)
            if not isinstance(payload, dict):
                raise Invalid("expected a JSON object")
            if payload.get("status") in ("passed", "failed", "faulted", "unavailable"):
                observed["status"] = payload["status"]
            payload_meta = dict(
                parser_target=payload.get("target") if isinstance(payload.get("target"), str) else None,
                error_code=payload.get("error_code") if isinstance(payload.get("error_code"), str) else None,
                replay_digest=payload.get("replay_digest") if isinstance(payload.get("replay_digest"), str) else None,
                input_sha256=payload.get("input_sha256") if isinstance(payload.get("input_sha256"), str) else None,
                minimized_sha256=payload.get("minimized_sha256") if isinstance(payload.get("minimized_sha256"), str) else None,
            )
            if validate:
                reason = validate(payload)
            reason = reason or check_fields(expected, payload)
            status = "failed" if reason else "passed"
        except Invalid as exc:
            status, reason = "failed", str(exc)
        except Unavailable as exc:
            reason = str(exc)
        except (subprocess.TimeoutExpired, OSError):
            reason = "subject or fixture unavailable"
        self._payload_meta.append(payload_meta)
        self.events.append(dict(
            self.meta, case=name, attempt=attempt, step=len(self.events) + 1,
            status=status, first_divergence=reason, leaked_canary=leaked,
            expected={"exit": expected_exit, **expected}, observed=observed,
            fixture=digest(fixture), elapsed_ms=int((time.monotonic() - start) * 1000),
            replay_cmd=shlex.join(command),
        ))


def main(lab, script, binary, cases, run_suite, argv=None):
    parser = argparse.ArgumentParser(description=f"{lab} G0 simulation")
    parser.add_argument("--bin", type=Path, default=Path(script).resolve().parents[1]
                        / "crates" / "lab" / binary / "target" / "debug" / binary)
    parser.add_argument("--events", type=Path, help="New JSONL file for redacted results")
    parser.add_argument("--tree", default=os.getenv("FOS_SOURCE_TREE", "unbound"),
                        help="Exported harness tree ID. The executable is identified separately.")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"unbound|[0-9a-f]{40}|[0-9a-f]{64}", args.tree):
        parser.error("expected the full tree ID")
    try:
        run = Cases(lab, script, args)
        run_suite(run)
        code, summary = reconcile(cases, run.events)
        path = args.events or run.scratch / "events.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as out:
            for event in run.events:
                print(json.dumps(event, sort_keys=True), file=out)
        raw_lab09_run = os.getenv("FOS_LAB09_RUN") if lab == "lab09" else None
        if raw_lab09_run:
            import hashlib
            import lab09_evidence as lab09_ev
            gate_run = str(uuid.UUID(raw_lab09_run))
            gate_tree = os.getenv("RCH_BUILD_SOURCE") or args.tree
            gate_fixture = lab09_ev.fixture_digest()
            gate_attempt = f"fos-lab09-{uuid.uuid4().hex[:12]}"
            gate_canary = hashlib.sha256(gate_run.encode("utf-8")).hexdigest()
            for idx, (ev, pmeta) in enumerate(zip(run.events, run._payload_meta, strict=True), 1):
                leaked = bool(ev.get("leaked_canary", False)) or (gate_canary in json.dumps(ev))
                obs_exit = ev.get("observed", {}).get("exit")
                exp_exit = ev.get("expected", {}).get("exit")
                row = dict(
                    run=gate_run,
                    attempt=gate_attempt,
                    tree=gate_tree,
                    step=idx,
                    case=ev["case"],
                    embedding="Simulated",
                    target=lab09_ev.TARGET,
                    fixture=gate_fixture,
                    expected=exp_exit if type(exp_exit) is int else 0,
                    observed=obs_exit if type(obs_exit) is int else 2,
                    parser_target=pmeta["parser_target"],
                    error_code=pmeta["error_code"],
                    replay_digest=pmeta["replay_digest"],
                    input_sha256=pmeta["input_sha256"],
                    minimized_sha256=pmeta["minimized_sha256"],
                    matched=(ev["status"] == "passed") and not leaked,
                    first_divergence=ev.get("first_divergence"),
                    leaked_canary=leaked,
                    elapsed_ms=int(ev.get("elapsed_ms", 0)),
                    replay_cmd=lab09_ev.REPLAY_CMD,
                )
                print(lab09_ev.ROW_PREFIX + json.dumps(row, sort_keys=True), flush=True)
            gate_summary = dict(
                run=gate_run,
                attempt=gate_attempt,
                tree=gate_tree,
                embedding="Simulated",
                target=lab09_ev.TARGET,
                fixture=gate_fixture,
                expected=len(cases),
                passed=summary["cases_passed"],
                failed=[e["case"] for e in run.events if e["status"] == "failed"],
                unrun=summary["unrun"],
                duplicates=[],
                foreign=[],
                replay_cmd=lab09_ev.REPLAY_CMD,
            )
            print(lab09_ev.SUMMARY_PREFIX + json.dumps(gate_summary, sort_keys=True), flush=True)
        print(json.dumps(dict(run.meta, events_path=str(path), **summary), sort_keys=True, indent=2))
        return code
    except OSError:
        print(json.dumps(dict(status="did-not-run", reason="binary, scratch or output unavailable",
                              cases_total=len(cases), cases_passed=0, cases_failed=0,
                              cases_unrun=len(cases), unrun=cases)))
        return 2
