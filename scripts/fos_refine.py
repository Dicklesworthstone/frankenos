"""LAB.10 bounded M1/M2 trace queries (fos-czq). Python 3.11+, Java and TLC.

Set FOS_TLC_JAR to the archive named in registries/deps.toml. Run
python3 -IB scripts/fos_refine.py [--history FILE] with a JSON array of
events, or omit FILE for the independent hand-worked LAB.10 history.
Use --lab11 FILE for one complete fos-oracle-readiness lab11-trace report.
Use --lt0 clean, --lt0 rights or --lt0 stale for the independent LAB.04 slot-reuse vector.
The private scratch directory retains the exact query and TLC transcript.
Exit 0 covers this history only, 1 rejects it, 2 means no complete run.
"""
import argparse
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_lab10 import canonical_valid_history
import oracle_readiness as oracle
from oracle_readiness import Invalid, Unavailable, digest

JAR_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
MODELS = ("M1_regions.tla", "M2_handles.tla")
RIGHTS = ("READ", "WRITE", "DUPLICATE", "REVOKE", "TRANSFER")
REQUIRED = frozenset({"CarveChild", "ReserveObligation", "CreateHandle", "DuplicateHandle",
                      "TransferHandle", "ReleaseHandle", "RejectStaleAccess", "CloseRegion"})
M1 = {
    "CarveChild": ("parent", "child", "cost"),
    "Spend": ("region", "cost"),
    "ReserveObligation": ("region", "ticket", "cost"),
    "CommitObligation": ("ticket",),
    "AbortObligation": ("ticket",),
    "ForcedFinalizeStep": ("region", "ticket"),
    **{op: ("region",) for op in ("EnterGuest", "LeaveGuest", "RequestCancel", "EnterDrain",
                                   "EnterFinalize", "CloseRegion")},
}
OBSERVATIONS = {
    "RejectOvercarve": ("cost",),
    "ObserveBudget": ("account", "free", "spent", "escrow"),
}
M2 = {
    "CreateHandle": ("region", "obj", "slot", "gen", "rights"),
    "DuplicateHandle": ("src_slot", "dst_slot", "gen", "rights"),
    "TransferHandle": ("src_slot", "dst_slot", "target_region", "gen", "rights"),
    "ReleaseHandle": ("slot", "gen"),
    "RevokeHandle": ("slot", "gen"),
    "ReadHandle": ("slot", "gen"),
    "RejectRevokedAccess": ("slot", "gen"),
    "RejectStaleAccess": ("slot", "attempted_gen", "live_gen"),
}
DOMAINS = {
    "parent": (0,), "child": (1,), "region": (1, 2), "target_region": (1, 2),
    "ticket": (0, 1), "obj": (0, 1), "cost": range(1, 1 << 31), "rights": range(32),
    "account": (0, 1), "free": range(13), "spent": range(13), "escrow": range(13),
    **{key: range(3) for key in ("slot", "src_slot", "dst_slot")},
    **{key: range(1, 4) for key in ("gen", "attempted_gen", "live_gen")},
}

# Instantiate the actual modules. A projection stutters while its peer
# executes. The cursor participates in state identity even on a yield.
# M2 keeps only <<slot, gen>> tokens. Record notes the rights each token
# was issued with on every step, whatever term caused the issuance.
HEADER = r"""---- MODULE Refine ----
EXTENDS Integers, TLC
CONSTANTS Challenge, MaxObject
VARIABLES cursor, phase, parent, freeCost, spentCost, escrowCost, cleanupLeft,
          oblState, oblOwner, oblCost, oblSettleCount, activeGuests,
          objLive, objRevoked, objHome, slotLive, slotGen, slotOwner,
          slotObj, slotRights, maxGranted, issuedLog, badAccess, granted
RV == <<phase, parent, freeCost, spentCost, escrowCost, cleanupLeft,
        oblState, oblOwner, oblCost, oblSettleCount, activeGuests>>
HV == <<objLive, objRevoked, objHome, slotLive, slotGen, slotOwner,
        slotObj, slotRights, maxGranted, issuedLog, badAccess>>
R == INSTANCE M1_regions WITH Regions <- {0,1,2}, Obligations <- {0,1},
                              RootBudget <- 12, CleanupReserve <- 2
H == INSTANCE M2_handles WITH Regions <- {1,2}, Slots <- {0,1,2},
                              Objects <- 0..MaxObject, MaxGen <- 3
Start == cursor = 0 /\ R!Init /\ H!Init /\ granted = {} /\ PrintT(Challenge)
Lifetime == R!TypeOK /\ R!InvQuiescenceAtClose /\ R!InvObligationLinearity
            /\ R!InvBudgetConservation /\ R!InvCleanupBounded
Handles == H!TypeOK /\ H!InvRightsNeverGrow /\ H!InvNoStaleOrRevokedAccess
Issued(s, g) == {h \in issuedLog : h[1] = s /\ h[2] = g}
Readable(s, g) == \E h \in Issued(s, g) : ENABLED H!Access(h, "READ")
Record == granted' = granted \union {<<s, slotGen'[s], slotRights'[s]>> :
                                      s \in {t \in DOMAIN slotGen : slotGen'[t] # slotGen[t]}}
"""
CONFIG = "INIT Start\nNEXT Advance\nINVARIANTS Lifetime Handles\n"


def action(op, args):
    """Only validated integers and fixed vocabulary enter the TLA+ module."""
    if op == "Stutter":
        return "UNCHANGED <<RV, HV>>"
    if op == "RejectOvercarve":
        cost, = args
        return (rf'phase[0] = "Open" /\ phase[2] = "Unallocated" /\ freeCost[0] < {cost} '
                rf'/\ ~ENABLED R!CarveChild(0, 2, {cost}) /\ UNCHANGED <<RV, HV>>')
    if op == "ObserveBudget":
        account, free, spent, escrow = args
        return (rf"freeCost[{account}] = {free} /\ spentCost[{account}] = {spent} "
                rf"/\ escrowCost[{account}] = {escrow} /\ UNCHANGED <<RV, HV>>")
    if op in M1:
        term = f"R!{op}({', '.join(map(str, args))})"
        return term + r" /\ UNCHANGED HV"
    if op in ("CreateHandle", "DuplicateHandle", "TransferHandle"):
        *params, gen, mask = args
        rights = "{" + ", ".join(f'"{r}"' for i, r in enumerate(RIGHTS) if mask & (1 << i)) + "}"
        if op == "CreateHandle":
            owner, obj, dst = params
            term = f"H!Create({owner}, {obj}, {dst})"
            if owner == 1:
                term = r'phase[1] = "Open" /\ ' + term
            term += rf" /\ slotObj'[{dst}] = {obj} /\ slotOwner'[{dst}] = {owner}"
        elif op == "DuplicateHandle":
            src, dst = params
            term = f"H!Duplicate({src}, {dst}, {rights})"
            term += rf" /\ slotOwner'[{dst}] = slotOwner[{src}] /\ slotObj'[{dst}] = slotObj[{src}]"
        else:
            src, dst, owner = params
            term = f"H!Transfer({src}, {dst}, {owner})"
            term += (rf" /\ ~slotLive'[{src}] /\ slotOwner'[{dst}] = {owner}"
                     rf" /\ slotObj'[{dst}] = slotObj[{src}] /\ slotRights'[{dst}] = slotRights[{src}]")
        term += rf" /\ slotGen'[{dst}] = {gen} /\ slotRights'[{dst}] = {rights}"
    elif op == "ReadHandle":
        s, gen = args
        # Ask the model itself whether this token can still operate.
        term = rf"Readable({s}, {gen}) /\ UNCHANGED HV"
    elif op == "RejectStaleAccess":
        s, prior, live = args
        term = (rf"slotLive[{s}] /\ slotGen[{s}] = {live} /\ {prior} < {live} "
                rf'/\ (\E h \in granted : h[1] = {s} /\ h[2] = {prior} /\ "READ" \in h[3]) '
                rf"/\ Readable({s}, {live}) /\ ~Readable({s}, {prior}) /\ UNCHANGED HV")
    else:
        s, gen = args
        term = rf"slotLive[{s}] /\ slotGen[{s}] = {gen} /\ "
        if op == "ReleaseHandle":
            term += f"H!ReleaseEntry({s})"
        elif op == "RevokeHandle":
            term += f"H!RevokeObject({s})"
        elif op == "RejectRevokedAccess":
            term += (rf'objRevoked[slotObj[{s}]] /\ "READ" \in slotRights[{s}] '
                     rf"/\ Issued({s}, {gen}) # {{}} /\ ~Readable({s}, {gen}) /\ UNCHANGED HV")
        else:
            raise Invalid("unknown action")
    return term + r" /\ UNCHANGED RV"


def query(history):
    if not isinstance(history, list) or not 1 <= len(history) <= 64:
        raise Invalid("expected 1 to 64 events")
    seen, yields = set(), 0
    actions = []
    for i, event in enumerate(history, 1):
        if not isinstance(event, dict) or type(event.get("step")) is not int or event["step"] != i:
            raise Invalid("missing or out-of-order step", i)
        op = event.get("kind")
        if not isinstance(op, str):
            raise Invalid("missing event kind", i)
        if "CloseRegion" in seen and op != "ObserveBudget":
            raise Invalid("only budget observations can follow close", i)
        if op == "Stutter":
            yields += 1
            if event != dict(step=i, kind=op, note="scheduler_yield") or yields > 2:
                raise Invalid("unchecked or excessive stutter", i)
            args = ()
        else:
            yields = 0
            keys = M1.get(op) or M2.get(op) or OBSERVATIONS.get(op)
            if not keys or set(event) != {"kind", "step", *keys}:
                raise Invalid("unknown event or fields", i)
            if any(type(event[k]) is not int or event[k] not in DOMAINS[k] for k in keys):
                raise Invalid("event outside bounds", i)
            if op in M1 and event.get("region", 1) != 1:
                raise Invalid("M1 follows child 1", i)
            args = tuple(event[k] for k in keys)
            seen.add(op)
        actions.append(action(op, args))
    if not REQUIRED <= seen:
        raise Invalid("incomplete M1/M2 projection", len(history))
    return module(actions)


def module(actions):
    lines = [HEADER, "Advance =="]
    for i, term in enumerate(actions, 1):
        lines.append(rf"  \/ cursor = {i-1} /\ {term} /\ Record /\ cursor' = {i}")
    lines.append(rf"  \/ cursor = {len(actions)} /\ UNCHANGED <<cursor, RV, HV, granted>>")
    return "\n".join(lines) + "\n====\n"


def lab11_query(report):
    """Project the fixed LAB.11 operations after validating every argument and reply."""
    page = report.get("page_size") if isinstance(report, dict) else None
    oracle.validate_trace(report, page, model_checks_state=True)
    denied = (r'Readable(1, 1) /\ ~(\E h \in Issued(1, 1) : ENABLED H!Access(h, "WRITE")) '
              r'/\ UNCHANGED <<RV, HV>>')

    def stale(slot):
        return (rf'~slotLive[{slot}] /\ slotGen[{slot}] = 1 /\ Issued({slot}, 1) # {{}} '
                rf'/\ ~Readable({slot}, 1) /\ UNCHANGED <<RV, HV>>')

    # Object ids are allocated in creation order. The value 42 is checked
    # against the read reply by the fixture, outside M2's rights projection.
    terms = [
        action("CarveChild", (0, 1, 5)), action("RejectOvercarve", (8,)),
        action("Spend", (1, 2)), action("ReserveObligation", (1, 0, 1)),
        action("CreateHandle", (1, 0, 0, 1, 31)), action("DuplicateHandle", (0, 1, 1, 1)),
        denied, action("ReadHandle", (1, 1)),
        action("RequestCancel", (1,)), action("EnterDrain", (1,)),
        action("AbortObligation", (0,)), action("EnterFinalize", (1,)),
        action("CloseRegion", (1,)), stale(0), stale(1),
    ]
    actions, boundaries = [], []
    for row, term in zip(report["steps"], terms, strict=True):
        if row["step"] == 13:
            # Close is atomic to the observer. M2 needs a live entry to
            # revoke, so revoke first, then release both, with no interleaving.
            actions.extend([r"objHome[0] = 1 /\ " + action("RevokeHandle", (0, 1)),
                            action("ReleaseHandle", (0, 1)), action("ReleaseHandle", (1, 1))])
            term += r" /\ objRevoked'[0] /\ (\A s \in {0,1,2} : ~slotLive'[s])"
            term += r""" /\ oblState'[0] = "Aborted" /\ oblSettleCount'[0] = 1"""
        phase = "CancelRequested" if row["child_phase"] == "Closing" else row["child_phase"]
        term += rf""" /\ phase'[1] = "{phase}" /\ freeCost'[0] = {row['root_free']}"""
        term += rf" /\ spentCost'[0] = {row['root_spent']}"
        if row["step"] == 15:
            term += rf" /\ escrowCost'[0] = {report['root_escrow']}"
        actions.append(term)
        boundaries.append(len(actions))
    return module(actions), boundaries


def check_tool(ledger, jar):
    rows = [r for r in tomllib.loads(ledger)["decisions"]
            if r.get("id") == "DEP-TOOL-TLC" or r.get("tool") == "tlc"]
    if len(rows) != 1:
        raise Invalid("missing or duplicate TLC decision")
    row = rows[0]
    pin = row.get("jar_sha256")
    if (row.get("id") != "DEP-TOOL-TLC" or row.get("area") != "dev-tool"
            or row.get("tool") != "tlc" or row.get("pin") != "v1.7.4 5a47802"
            or row.get("source") != "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
            or row.get("scope") != "tool" or row.get("ships") is not False
            or row.get("status") not in ("open", "decided") or "llvm" in row
            or row.get("admitted_crates") != [] or row.get("transitive_closure") != []
            or not isinstance(pin, str) or not pin.isascii()
            or not hmac.compare_digest(pin, JAR_SHA256)
            or not hmac.compare_digest(digest(jar), JAR_SHA256)):
        raise Invalid("TLC archive or development tool decision mismatch")
    return row["status"]


def judge(log, code, challenge, size):
    """Read TLC 2.19 machine messages. A prefix with no successor ends at cursor i-1."""
    if code == 0 and not log.strip():
        return dict(status="did-not-run", reason="empty TLC transcript")
    if not 1 <= size <= 64 or not re.fullmatch("[0-9a-f]{64}", challenge):
        raise Invalid("invalid challenge or denominator")
    if code not in (0, 11):
        raise Invalid("TLC reported a model or tool error")
    messages = re.findall(r"(?ms)^@!@!@STARTMSG (\d+):(\d+) @!@!@\n(.*?)\n@!@!@ENDMSG \1 @!@!@$", log)
    codes = [int(number) for number, _, _ in messages]
    if (len(messages) != log.count("@!@!@STARTMSG") or len(messages) != log.count("@!@!@ENDMSG")
            or codes[-1:] != [2186] or codes.count(2186) != 1
            or not log.rstrip().endswith("@!@!@ENDMSG 2186 @!@!@")):
        raise Invalid("incomplete TLC transcript")
    # TLC recomputes Start when reconstructing a non-initial deadlock.
    # Require the same challenge at both exact boundaries in that case.
    markers = re.findall(r'(?m)^"[0-9a-f]{64}"$', log)
    marker = f'"{challenge}"'
    if (f"@!@!@ENDMSG 2189 @!@!@\n{marker}\n@!@!@STARTMSG 2190:0" not in log
            or any(log.splitlines().count("Semantic processing of module " + name) != 1
                   for name in ("M1_regions", "M2_handles", "Refine"))):
        raise Invalid("foreign TLC run or modules")

    def message(key):
        if codes.count(key) != 1:
            raise Invalid("missing or duplicate TLC message")
        return messages[codes.index(key)][2]

    if (message(2262) != "TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)"
            or not message(2190).startswith("Finished computing initial states: 1 distinct state generated at ")
            or not message(2186).startswith("Finished in ")):
        raise Invalid("unexpected TLC version or initialization")
    errors = [int(n) for n, severity, _ in messages if severity != "0" and n != "2217"]
    stats = re.fullmatch(r"(\d+) states generated, (\d+) distinct states found, 0 states left on queue\.",
                         message(2199))
    if not stats:
        raise Invalid("missing complete search counts")
    generated, distinct = map(int, stats.groups())
    reconstruct = code == 11 and distinct > 1
    if markers != [marker] * (2 if reconstruct else 1) or (
            reconstruct and f"@!@!@ENDMSG 2114 @!@!@\n{marker}\n@!@!@STARTMSG 2121:1" not in log):
        raise Invalid("unexpected TLC reconstruction")
    if message(2194) != f"The depth of the complete state graph search is {distinct}.":
        raise Invalid("nonlinear trace")
    if code == 0:
        if (errors or 2217 in codes or not message(2193).startswith(
                "Model checking completed. No error has been found.")
                or (generated, distinct) != (size + 2, size + 1)):
            raise Invalid("TLC did not cover the exact history")
        return dict(status="passed", steps=size, states=distinct)
    cursors = re.findall(r"(?m)^/\\ cursor = (\d+)$", log)
    if (errors != [2114, 2121] or message(2114) != "Deadlock reached." or 2193 in codes
            or not 1 <= distinct <= size or generated != distinct or codes.count(2217) != distinct
            or list(map(int, cursors)) != list(range(distinct))):
        raise Invalid("incomplete TLC counterexample")
    return dict(status="failed", reason="no successor", steps=distinct - 1,
                states=distinct, first_mismatch_step=distinct)


def run(history, jar_path):
    return execute("LAB.10", history, jar_path, query(history), list(range(1, len(history) + 1)))


def run_lt0(case, jar_path):
    """Two carves, three distinct objects and both vacant slots reused in order."""
    if case not in ("clean", "rights", "stale"):
        raise Invalid("unknown LAB.04 case")
    held = 17  # READ and TRANSFER
    events = [
        ("CarveChild", (0, 1, 5)), ("CarveChild", (0, 2, 5)),
        ("CreateHandle", (1, 0, 0, 1, 31)), ("DuplicateHandle", (0, 1, 1, held)),
        ("TransferHandle", (1, 2, 2, 1, 31 if case == "rights" else held)),
        ("ReleaseHandle", (2, 1)), ("CreateHandle", (2, 1, 1, 2, 31)),
        ("CreateHandle", (2, 2, 2, 2, 31)),
        ("ReadHandle", (2, 1)) if case == "stale" else ("RejectStaleAccess", (2, 1, 2)),
    ]
    history = [dict(step=i, kind=op, **dict(zip(M1.get(op) or M2[op], args, strict=True)))
               for i, (op, args) in enumerate(events, 1)]
    source = module([action(op, args) for op, args in events])
    return execute("LAB.04", history, jar_path, source, list(range(1, len(history) + 1)))


def run_lab11(report, jar_path):
    source, boundaries = lab11_query(report)
    result = execute("LAB.11", report, jar_path, source, boundaries)
    if result["status"] in ("passed", "did-not-run"):
        # Agreement with a changed model (or an unavailable TLC tool) cannot override
        # the hand-worked vector: invalid traces must always fail closed.
        try:
            oracle.validate_trace(report, report["page_size"])
        except Invalid as exc:
            result.update(status="failed", reason=str(exc), first_mismatch_step=exc.step)
    return result


def execute(profile, history, jar_path, source, boundaries):
    lab11 = profile == "LAB.11"
    events = history["steps"] if lab11 else history
    java = shutil.which("java")
    if not java or not jar_path or not Path(jar_path).is_file():
        return dict(status="did-not-run", reason="provide Java and FOS_TLC_JAR")
    jar = Path(jar_path).read_bytes()
    ledger = (ROOT / "registries/deps.toml").read_text()
    decision = check_tool(ledger, jar)
    models = {name: (ROOT / "models" / name).read_bytes() for name in MODELS}
    trace = json.dumps(history, sort_keys=True, separators=(",", ":")).encode()
    run_id = str(uuid.uuid4())
    evidence = dict(run=run_id, scope="M1+M2 bounded trace", embedding="Simulated", tool_decision=decision,
                    profile=profile, expected_steps=len(events), objects=3 if profile == "LAB.04" else 2,
                    model_boundaries=boundaries, decoder_sha256=digest(Path(oracle.__file__).read_bytes()),
                    ledger_sha256=digest(ledger.encode()),
                    history_sha256=digest(trace), jar_sha256=JAR_SHA256,
                    mapper_sha256=digest(Path(__file__).read_bytes()),
                    query_sha256=digest(source.encode()),
                    models={k: digest(v) for k, v in models.items()})
    if lab11:
        evidence.update(page_size=history["page_size"], trace_sha256=history["trace_sha256"])
    challenge = digest(json.dumps(evidence, sort_keys=True).encode())
    config = CONFIG + f'CONSTANT Challenge = "{challenge}"\n' + f"CONSTANT MaxObject = {evidence['objects'] - 1}\n"
    # No model search path, adjacent jars or JVM startup flags from the caller.
    work = Path(tempfile.mkdtemp(prefix="fos-refine-", dir=os.getenv("BIG_SCRATCH"))).resolve()
    inputs = {**models, "Refine.tla": source.encode(), "Refine.cfg": config.encode(),
              "tla2tools.jar": jar, "history.json": trace}
    for name, data in inputs.items():
        with (work / name).open("xb") as out:
            out.write(data)
    command = [java, "-Djava.io.tmpdir=.", "-XX:+UseParallelGC", "-XX:ActiveProcessorCount=2",
               "-Xmx256m", "-jar", "tla2tools.jar", "-workers", "1", "-tool", "-seed", "17",
               "-fp", "0", "-config", "Refine.cfg", "Refine.tla"]
    evidence.update(directory=str(work), command=command, challenge=challenge,
                    config_sha256=digest(config.encode()))
    try:
        result = subprocess.run(command, cwd=work, env={"HOME": str(work), "LANG": "C"},
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return dict(evidence, status="did-not-run", reason="TLC unavailable or timed out")
    with (work / "tlc.log").open("xb") as out:
        out.write(result.stdout)
    evidence.update(exit=result.returncode, log_sha256=digest(result.stdout))
    if any((work / name).read_bytes() != data for name, data in inputs.items()):
        return dict(evidence, status="failed", reason="changed input")
    try:
        evidence.update(judge(result.stdout.decode(errors="replace"), result.returncode,
                              challenge, boundaries[-1]))
    except Invalid as exc:
        return dict(evidence, status="failed", reason=str(exc))
    if "steps" in evidence:
        evidence["model_steps"] = evidence["steps"]
        evidence["steps"] = sum(cursor <= evidence["model_steps"] for cursor in boundaries)
    if "first_mismatch_step" in evidence:
        evidence["first_mismatch_cursor"] = evidence["first_mismatch_step"]
        evidence["first_mismatch_step"] = evidence["steps"] + 1
        evidence["event"] = events[evidence["steps"]]
    return evidence


def read_history(path):
    with path.open("rb") as stream:
        raw = stream.read(65537)
    return oracle.decode(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--history", type=Path)
    inputs.add_argument("--lab11", type=Path)
    inputs.add_argument("--lt0", choices=("clean", "rights", "stale"))
    parser.add_argument("--jar", type=Path, default=os.getenv("FOS_TLC_JAR"))
    args = parser.parse_args()
    try:
        if args.lt0:
            result = run_lt0(args.lt0, args.jar)
        elif args.lab11:
            result = run_lab11(read_history(args.lab11), args.jar)
        else:
            history = read_history(args.history) if args.history else canonical_valid_history()
            result = run(history, args.jar)
    except Unavailable as exc:
        result = dict(status="did-not-run", reason=str(exc))
    except Invalid as exc:
        result = dict(status="failed", reason=str(exc), first_mismatch_step=exc.step)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        result = dict(status="failed", reason="malformed input")
    except OSError:
        result = dict(status="did-not-run", reason="unavailable input or scratch")
    print(json.dumps(dict(result, schema=1), sort_keys=True))
    return {"passed": 0, "failed": 1, "did-not-run": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
