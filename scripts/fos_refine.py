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
          objLive, objRevoked, objHome, objWrites, writesAtRevoke, slotLive,
          slotGen, slotOwner, slotObj, slotRights, maxGranted, issuedLog,
          activeOp, granted
RV == <<phase, parent, freeCost, spentCost, escrowCost, cleanupLeft,
        oblState, oblOwner, oblCost, oblSettleCount, activeGuests>>
HV == <<objLive, objRevoked, objHome, objWrites, writesAtRevoke, slotLive,
        slotGen, slotOwner, slotObj, slotRights, maxGranted, issuedLog,
        activeOp>>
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
    work = Path(tempfile.mkdtemp(prefix="fos-refine-", dir=os.getenv("BIG_SCRATCH") or None)).resolve()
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
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30,
                                check=False)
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


# ---------------------------------------------------------------------------
# Standalone TLC model checking, per-invariant .tla mutants, action coverage,
# Python-twin state comparison, and stale-digest receipt verification (fos-encgl.1)
# ---------------------------------------------------------------------------

PRE_E7195625_M2_SHA256 = "5a227457bd67fb1aa3c6d1c8a9d0c2587c8213c451a8f9a7d3e379d347ee71f8"

STANDALONE_MODELS = {
    "M1": {
        "stem": "M1_regions",
        "due_gate": "G0",
        "owner": "NUC.02",
        "bounds": {"Regions": [0, 1, 2], "Obligations": [0, 1], "RootBudget": 6, "CleanupReserve": 2},
        "invariants": (
            "TypeOK",
            "InvQuiescenceAtClose",
            "InvObligationLinearity",
            "InvBudgetConservation",
            "InvCleanupBounded",
        ),
        "actions": (
            "CarveChild",
            "Spend",
            "EnterGuest",
            "LeaveGuest",
            "ReserveObligation",
            "CommitObligation",
            "AbortObligation",
            "RequestCancel",
            "EnterDrain",
            "EnterFinalize",
            "ForcedFinalizeStep",
            "CloseRegion",
        ),
        "python_twin": "g0_depth_capped",
        "python_note": (
            "check_lab10.check_m1 runs depth-capped BFS (max_depth=8) with fixed region/cost "
            "subset transitions; standalone TLC exhaustively checks all M1_regions.cfg constants."
        ),
        "mutants": (
            (
                "m1-typeok-negative-guests",
                "TypeOK",
                (
                    (
                        'LeaveGuest(r) ==\n    /\\ r \\in Regions /\\ r # 0 /\\ phase[r] \\in {"Open", "CancelRequested", "Draining"}\n    /\\ activeGuests[r] > 0',
                        'LeaveGuest(r) ==\n    /\\ r \\in Regions /\\ r # 0 /\\ phase[r] \\in {"Open", "CancelRequested", "Draining"}\n    /\\ activeGuests[r] = 0',
                    ),
                ),
            ),
            (
                "m1-close-with-reserved-obligation",
                "InvQuiescenceAtClose",
                (
                    (
                        '    /\\ \\A c \\in Regions : (parent[c] = r /\\ c # r) => phase[c] \\in {"Unallocated", "Closed"}\n'
                        '    /\\ \\A o \\in Obligations : oblOwner[o] = r => oblState[o] # "Reserved"\n'
                        '    /\\ LET p == parent[r]',
                        '    /\\ \\A c \\in Regions : (parent[c] = r /\\ c # r) => phase[c] \\in {"Unallocated", "Closed"}\n'
                        '    /\\ TRUE\n'
                        '    /\\ LET p == parent[r]',
                    ),
                ),
            ),
            (
                "m1-double-settle-obligation",
                "InvObligationLinearity",
                (
                    (
                        '          /\\ oblState\'       = [oblState EXCEPT ![o] = "Aborted"]\n'
                        '          /\\ oblSettleCount\' = [oblSettleCount EXCEPT ![o] = @ + 1]\n'
                        '          /\\ UNCHANGED <<phase, parent, spentCost, cleanupLeft, oblOwner, oblCost, activeGuests>>',
                        '          /\\ oblState\'       = [oblState EXCEPT ![o] = "Aborted"]\n'
                        '          /\\ oblSettleCount\' = [oblSettleCount EXCEPT ![o] = @ + 2]\n'
                        '          /\\ UNCHANGED <<phase, parent, spentCost, cleanupLeft, oblOwner, oblCost, activeGuests>>',
                    ),
                ),
            ),
            (
                "m1-spend-creates-budget",
                "InvBudgetConservation",
                (
                    (
                        "    /\\ spentCost' = [spentCost EXCEPT ![r] = @ + amt]",
                        "    /\\ spentCost' = [spentCost EXCEPT ![r] = @ + amt + 1]",
                    ),
                ),
            ),
            (
                "m1-cleanup-reserve-overflow",
                "InvCleanupBounded",
                (
                    (
                        "    /\\ cleanupLeft' = [cleanupLeft EXCEPT ![c] = CleanupReserve]",
                        "    /\\ cleanupLeft' = [cleanupLeft EXCEPT ![c] = CleanupReserve + 1]",
                    ),
                ),
            ),
        ),
    },
    "M2": {
        "stem": "M2_handles",
        "due_gate": "G0",
        "owner": "NUC.01",
        "bounds": {"Regions": [1, 2], "Slots": [0, 1], "Objects": [0, 1], "MaxGen": 3},
        "invariants": ("TypeOK", "InvRightsNeverGrow", "InvNoStaleOrRevokedAccess"),
        "actions": (
            "Create",
            "Duplicate",
            "Transfer",
            "ReleaseEntry",
            "RevokeObject",
            "Access",
            "CompleteAccess",
            "RefuseReleased",
            "RefuseStaleGen",
            "RefuseRevoked",
            "RefuseInsufficientRights",
        ),
        "python_twin": "g0_depth_capped",
        "python_note": (
            "check_lab10.check_m2 runs depth-capped BFS (max_depth=7) over a reduced mask "
            "subset; standalone TLC exhaustively checks M2_handles.cfg with TOCTOU fencing, "
            "post-revoke mutation tracking, and all four refusal paths."
        ),
        "mutants": (
            (
                "m2-typeok-gen-overflow",
                "TypeOK",
                (
                    (
                        "    /\\ ~objLive[o] /\\ ~slotLive[s] /\\ slotGen[s] < MaxGen\n    /\\ LET g == slotGen[s] + 1",
                        "    /\\ ~objLive[o] /\\ ~slotLive[s] /\\ slotGen[s] < MaxGen\n    /\\ LET g == MaxGen + 1",
                    ),
                ),
            ),
            (
                "m2-amplify-rights-on-duplicate",
                "InvRightsNeverGrow",
                (
                    (
                        "    /\\ mask \\subseteq slotRights[src]",
                        "    /\\ TRUE",
                    ),
                ),
            ),
            (
                "m2-access-skip-revoked-check",
                "InvNoStaleOrRevokedAccess",
                (
                    (
                        "KernelAdmitsAccess(s, g, reqRight) ==\n    /\\ slotLive[s]\n    /\\ slotGen[s] = g\n    /\\ ~objRevoked[slotObj[s]]\n    /\\ reqRight \\in slotRights[s]",
                        "KernelAdmitsAccess(s, g, reqRight) ==\n    /\\ slotLive[s]\n    /\\ slotGen[s] = g\n    /\\ TRUE\n    /\\ reqRight \\in slotRights[s]",
                    ),
                ),
            ),
            (
                "m2-access-skip-stale-gen-check",
                "InvNoStaleOrRevokedAccess",
                (
                    (
                        "KernelAdmitsAccess(s, g, reqRight) ==\n    /\\ slotLive[s]\n    /\\ slotGen[s] = g\n    /\\ ~objRevoked[slotObj[s]]\n    /\\ reqRight \\in slotRights[s]",
                        "KernelAdmitsAccess(s, g, reqRight) ==\n    /\\ slotLive[s]\n    /\\ TRUE\n    /\\ ~objRevoked[slotObj[s]]\n    /\\ reqRight \\in slotRights[s]",
                    ),
                ),
            ),
            (
                "m2-access-skip-live-check",
                "InvNoStaleOrRevokedAccess",
                (
                    (
                        "KernelAdmitsAccess(s, g, reqRight) ==\n    /\\ slotLive[s]\n    /\\ slotGen[s] = g\n    /\\ ~objRevoked[slotObj[s]]\n    /\\ reqRight \\in slotRights[s]",
                        "KernelAdmitsAccess(s, g, reqRight) ==\n    /\\ TRUE\n    /\\ slotGen[s] = g\n    /\\ ~objRevoked[slotObj[s]]\n    /\\ reqRight \\in slotRights[s]",
                    ),
                    (
                        "    /\\ slotRights' = [slotRights EXCEPT ![s] = {}]\n    /\\ maxGranted' = [maxGranted EXCEPT ![s] = {}]",
                        "    /\\ slotRights' = slotRights\n    /\\ maxGranted' = maxGranted",
                    ),
                ),
            ),
            (
                "m2-release-without-inflight-fence",
                "InvNoStaleOrRevokedAccess",
                (
                    (
                        "ReleaseEntry(s) ==\n    /\\ s \\in Slots /\\ slotLive[s]\n    /\\ ~(activeOp.active /\\ activeOp.slot = s)",
                        "ReleaseEntry(s) ==\n    /\\ s \\in Slots /\\ slotLive[s]\n    /\\ TRUE",
                    ),
                ),
            ),
            (
                "m2-access-skip-rights-check",
                "InvNoStaleOrRevokedAccess",
                (
                    (
                        "KernelAdmitsAccess(s, g, reqRight) ==\n    /\\ slotLive[s]\n    /\\ slotGen[s] = g\n    /\\ ~objRevoked[slotObj[s]]\n    /\\ reqRight \\in slotRights[s]",
                        "KernelAdmitsAccess(s, g, reqRight) ==\n    /\\ slotLive[s]\n    /\\ slotGen[s] = g\n    /\\ ~objRevoked[slotObj[s]]\n    /\\ TRUE",
                    ),
                ),
            ),
            (
                "m2-revoke-without-inflight-fence",
                "InvNoStaleOrRevokedAccess",
                (
                    (
                        "          /\\ ~(activeOp.active /\\ activeOp.obj = o)",
                        "          /\\ TRUE",
                    ),
                ),
            ),
        ),
    },
    "M3": {
        "stem": "M3_rings",
        "due_gate": "G1",
        "owner": "NUC.07/NUC.08",
        "bounds": {"Ops": [0, 1, 2], "Sizes": [4, 5], "MaxCredits": 2},
        "invariants": (
            "TypeOK",
            "InvNoLostWake",
            "InvSingleTerminalReply",
            "InvNoCompletionAfterClose",
            "InvBufferReturnBeforeReuse",
            "InvNoHole",
            "InvRoom",
            "InvPollerSeesEntries",
            "InvTakenEventHasRecord",
            "InvUnitWhole",
            "InvLinkFollowsOk",
            "InvCancelReaches",
            "InvNoStaleActivation",
            "InvOneAnswer",
        ),
        "actions": (
            "WriteEntry",
            "WriteChain",
            "LookAtFlag",
            "PollerShowsFlag",
            "PollerLooksAgain",
            "TakeEntry",
            "TakeChain",
            "BeginEvent",
            "PublishEvent",
            "NoEvent",
            "FinishOk",
            "FinishErr",
            "Cancel",
            "RefuseLateCancel",
            "AddCredit",
            "ArmWait",
            "LookBeforeSleep",
            "ReadRecord",
            "ReturnBuffer",
            "RefuseOldReturn",
            "EndCall",
            "RefuseLateAnswer",
            "StopRing",
            "CloseRing",
        ),
        "python_twin": "g1_exact",
        "mutants": (
            (
                "m3-credit-without-a-bound",
                "TypeOK",
                (("    /\\ credits + taken < MaxCredits\n", "    /\\ TRUE\n"),),
            ),
            (
                "m3-sleep-past-wake",
                "InvNoLostWake",
                (
                    (
                        '    /\\ owner\' = IF Unread > 0 THEN "Runs" ELSE "Sleeps"',
                        '    /\\ owner\' = "Sleeps"',
                    ),
                ),
            ),
            (
                "m3-late-cancel-emits-second-record",
                "InvSingleTerminalReply",
                (("    /\\ ends' = ends\n", "    /\\ ends' = [ends EXCEPT ![op] = @ + 1]\n"),),
            ),
            (
                "m3-close-with-a-live-operation",
                "InvNoCompletionAfterClose",
                (
                    (
                        "    /\\ \\A op \\in Ops : ~Live(op)\n    /\\ closed' = TRUE",
                        "    /\\ closed' = TRUE",
                    ),
                ),
            ),
            (
                "m3-reuse-buffer-before-return",
                "InvBufferReturnBeforeReuse",
                (
                    (
                        '    /\\ buffer = "Kernel"\n    /\\ stage\'   = [stage EXCEPT ![0] = "Acting"]',
                        '    /\\ stage\'   = [stage EXCEPT ![0] = "Acting"]',
                    ),
                ),
            ),
            (
                "m3-old-return-frees-the-buffer",
                "InvBufferReturnBeforeReuse",
                (("    /\\ buffer' = buffer\n", "    /\\ buffer' = \"Kernel\"\n"),),
            ),
            (
                "m3-reserved-index-hole",
                "InvNoHole",
                (
                    (
                        "NewIndexes(op, n) == (cqTail + 1)..(cqTail + n)",
                        "NewIndexes(op, n) == IF n = 0 THEN {} ELSE {op + 1}",
                    ),
                ),
            ),
            (
                "m3-units-use-up-the-reserve",
                "InvRoom",
                (
                    (
                        "    THEN Used + Width(op) <= places - 1 /\\ Promised + Width(op) <= places - 2",
                        "    THEN Used + Width(op) <= places - 1",
                    ),
                ),
            ),
            (
                "m3-poller-sleeps-past-an-entry",
                "InvPollerSeesEntries",
                (
                    (
                        '    /\\ poller\' = IF HeadFits THEN "Runs" ELSE "Rests"',
                        '    /\\ poller\' = "Rests"',
                    ),
                ),
            ),
            (
                "m3-owner-ignores-the-flag",
                "InvPollerSeesEntries",
                (
                    (
                        "    /\\ owesLook\n    /\\ owesLook' = FALSE\n    /\\ poller'   = \"Runs\"\n",
                        "    /\\ owesLook\n    /\\ owesLook' = FALSE\n    /\\ poller'   = poller\n",
                    ),
                ),
            ),
            (
                "m3-room-without-a-wake",
                "InvPollerSeesEntries",
                (
                    (
                        "GoOn == poller' = IF poller = \"Rests\" /\\ HeadFits' THEN \"Runs\" ELSE poller",
                        "GoOn == poller' = poller",
                    ),
                ),
            ),
            (
                "m3-cancel-drops-a-taken-event",
                "InvTakenEventHasRecord",
                (
                    (
                        '    /\\ \\/ /\\ stage[op] \\in {"Linked", "Resting"}\n',
                        "    /\\ \\/ /\\ Live(op)\n",
                    ),
                ),
            ),
            (
                "m3-split-unit",
                "InvUnitWhole",
                (
                    (
                        "TakeChain == IsHead(1) /\\ Take(1, {1, 2}, ",
                        "TakeChain == IsHead(1) /\\ Take(1, {1}, ",
                    ),
                ),
            ),
            (
                "m3-linked-operation-forgotten",
                "InvLinkFollowsOk",
                (
                    (
                        'FinishErr(op) == stage[op] = "Resting" /\\ EndOperation(op, FALSE, {op} \\cup Follower(op), {})',
                        'FinishErr(op) == stage[op] = "Resting" /\\ EndOperation(op, FALSE, {op}, {})',
                    ),
                ),
            ),
            (
                "m3-successor-starts-after-an-error",
                "InvLinkFollowsOk",
                (
                    (
                        'FinishErr(op) == stage[op] = "Resting" /\\ EndOperation(op, FALSE, {op} \\cup Follower(op), {})',
                        'FinishErr(op) == stage[op] = "Resting" /\\ EndOperation(op, FALSE, {op}, Follower(op))',
                    ),
                ),
            ),
            (
                "m3-cancel-behind-a-blocked-head",
                "InvCancelReaches",
                (
                    (
                        "    /\\ ~closed /\\ ~asked[op]\n",
                        "    /\\ ~closed /\\ ~asked[op]\n    /\\ ~\\E head \\in Ops : IsHead(head) /\\ ~Fits(head)\n",
                    ),
                ),
            ),
            (
                "m3-stale-activation-takes-an-entry",
                "InvNoStaleActivation",
                (
                    (
                        "    /\\ answers' = answers + 1\n    /\\ Stop\n",
                        "    /\\ answers' = answers + 1\n    /\\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead,\n                   written, buffer, reader, owner, poller, owesLook, stale, stopped, closed>>\n",
                    ),
                ),
            ),
            (
                "m3-late-answer-counts",
                "InvOneAnswer",
                (("    /\\ answers' = answers\n", "    /\\ answers' = answers + 1\n"),),
            ),
        ),
    },
    "M4": {
        "stem": "M4_pager",
        "due_gate": "G1",
        "owner": "NUC.09",
        "bounds": {"MaxChanges": 2, "MaxFailures": 1, "MaxRestarts": 1},
        "invariants": (
            "TypeOK",
            "InvNoFalseSync",
            "InvCutAlone",
            "InvCutIsOwed",
            "InvFailureStays",
            "InvGoesOn",
        ),
        "actions": (
            "ChangePage",
            "ChangeBoth",
            "CutPage",
            "CutAbove",
            "TakePage",
            "TakeNode",
            "Arrive",
            "Settle",
            "EndVoid",
            "RefuseWrite",
            "ReturnOldTicket",
            "BeginFlush",
            "FlushWorks",
            "FlushFails",
            "Durable",
            "ComeBack",
            "EndSweep",
            "LoseServer",
            "EndRestart",
            "TellFailure",
        ),
        "python_twin": "g1_exact",
        "mutants": (
            (
                "m4-one-failure-too-many",
                "TypeOK",
                (('    /\\ flush = "Out" /\\ failures < MaxFailures\n', '    /\\ flush = "Out" /\\ failures <= MaxFailures\n'),),
            ),
            (
                "m4-debt-has-the-age-of-its-last-change",
                "InvNoFalseSync",
                (("IF p \\in places /\\ @ = 0 THEN Next1 ELSE @", "IF p \\in places THEN Next1 ELSE @"),),
            ),
            (
                "m4-flush-covers-what-came-during-it",
                "InvNoFalseSync",
                (
                    (
                        "    /\\ debt'  = [debt EXCEPT ![p][Later] = Older(debt[p][Later], debt[p][Out]), ![p][Out] = 0]\n"
                        "    /\\ cutAt' = IF p = \"Node\" /\\ cutAt = Out THEN Later ELSE cutAt\n",
                        "    /\\ LET role == IF flush = \"Out\" THEN Now ELSE Later\n"
                        "       IN /\\ debt'  = [debt EXCEPT ![p][role] = Older(debt[p][role], debt[p][Out]), ![p][Out] = 0]\n"
                        "          /\\ cutAt' = IF p = \"Node\" /\\ cutAt = Out THEN role ELSE cutAt\n",
                    ),
                ),
            ),
            (
                "m4-answer-from-before-a-failed-flush-counts",
                "InvNoFalseSync",
                (
                    (
                        '    /\\ ticket[p] = "Arrived" /\\ ~old[p] /\\ debt[p][Out] > 0\n',
                        '    /\\ ticket[p] = "Arrived" /\\ debt[p][Out] > 0\n',
                    ),
                ),
            ),
            (
                "m4-flush-of-a-lost-server-counts",
                "InvNoFalseSync",
                (("    /\\ flush'   = IF foreign THEN \"None\" ELSE \"Worked\"\n", "    /\\ flush'   = \"Worked\"\n"),),
            ),
            (
                "m4-failed-flush-takes-back-only-its-own",
                "InvNoFalseSync",
                (("          /\\ flush' = \"FailedLater\"\n", "          /\\ flush' = \"None\"\n"),),
            ),
            (
                "m4-lost-server-takes-back-only-the-flush",
                "InvNoFalseSync",
                (("NoneLeft(Now) /\\ restart' = \"Later\"", "NoneLeft(Now) /\\ restart' = \"None\""),),
            ),
            (
                "m4-debt-ends-when-its-flush-begins",
                "InvNoFalseSync",
                (("![Now] = debt[p][Later], ![Later] = 0", "![Now] = 0, ![Later] = 0"),),
            ),
            (
                "m4-heir-forgets-the-age",
                "InvNoFalseSync",
                (
                    (
                        "![p][to] = Older(debt[p][to], debt[p][role])",
                        "![p][to] = IF debt[p][to] = 0 THEN debt[p][role] ELSE debt[p][to]",
                    ),
                ),
            ),
            (
                "m4-cut-forgets-the-age-of-what-it-takes",
                "InvNoFalseSync",
                (
                    (
                        '    /\\ LET ages == ({debt["Page"][r] : r \\in Roles} \\cup {Begin({"Node"})["Node"][Owed]}) \\ {0}\n',
                        '    /\\ LET ages == {Begin({"Node"})["Node"][Owed]}\n',
                    ),
                ),
            ),
            (
                "m4-failed-cut-is-forgotten",
                "InvNoFalseSync",
                (
                    (
                        "       /\\ pending' = IF ~hasCut THEN pending ELSE IF pending = 1 \\/ cut = 1 THEN 1 ELSE 2\n",
                        "       /\\ pending' = pending\n",
                    ),
                ),
            ),
            (
                "m4-later-cut-replaces-the-lower-one",
                "InvNoFalseSync",
                (("pending' = (IF pending = 0 THEN 2 ELSE pending)", "pending' = 2"),),
            ),
            (
                "m4-second-cut-beside-the-first",
                "InvNoFalseSync",
                (("    /\\ (pending # 0 => cut = 0 /\\ ~Void)\n", "    /\\ (pending # 0 => ~Void)\n"),),
            ),
            (
                "m4-cut-beside-an-old-image",
                "InvCutAlone",
                (("    /\\ (pending # 0 => cut = 0 /\\ ~Void)\n", "    /\\ (pending # 0 => cut = 0)\n"),),
            ),
            (
                "m4-page-behind-the-cut-under-way",
                "InvCutAlone",
                (("TakePage == pending # 1 /\\ cut # 1 /\\ ", "TakePage == pending # 1 /\\ "),),
            ),
            (
                "m4-page-behind-a-cut-that-waits",
                "InvCutAlone",
                (("TakePage == pending # 1 /\\ cut # 1 /\\ ", "TakePage == cut # 1 /\\ "),),
            ),
            (
                "m4-ticket-without-the-cut-stands-for-it",
                "InvCutIsOwed",
                (("debt[p][r] > 0 /\\ (hasCut => r = Owed)}", "debt[p][r] > 0}"),),
            ),
            (
                "m4-failed-flush-in-silence",
                "InvFailureStays",
                (
                    (
                        "    /\\ flush'    = IF foreign THEN \"FailedLater\" ELSE \"Failed\"\n",
                        "    /\\ flush'    = \"FailedLater\"\n",
                    ),
                ),
            ),
            (
                "m4-lost-server-hides-a-failed-flush",
                "InvFailureStays",
                (
                    (
                        "    /\\ unheard' = (unheard \\/ (role = Now /\\ flush = \"Failed\"))\n",
                        "    /\\ unheard' = (unheard \\/ (role = Now /\\ flush = \"Failed\" /\\ restart = \"None\"))\n",
                    ),
                ),
            ),
            (
                "m4-good-write-hides-a-failure",
                "InvFailureStays",
                (
                    (
                        "    /\\ UNCHANGED <<kinds, pending, cut, sweeps, disk, errors, counts>>\n",
                        "    /\\ unheard' = FALSE\n    /\\ UNCHANGED <<kinds, pending, cut, sweeps, disk, hit, counts>>\n",
                    ),
                ),
            ),
            (
                "m4-old-answer-keeps-the-image-of-a-cut-page",
                "InvGoesOn",
                (("    /\\ Void\n", "    /\\ Void /\\ ~old[\"Page\"]\n"),),
            ),
        ),
    },
    "M5": {
        "stem": "M5_effects",
        "due_gate": "G1",
        "owner": "SEC.03",
        "bounds": {"Units": [1, 2], "execGen": [1, 2], "callerPhases": ["Open", "Draining", "Closed"]},
        "invariants": (
            "TypeOK",
            "InvIntentBeforeDispatch",
            "InvOneUsePerPermit",
            "InvUnknownBlocksSecondDispatch",
            "InvCurrentGenSpend",
            "InvPrefixRecoveryMonotone",
        ),
        "actions": (
            "RecordIntent",
            "SpendAndDispatch",
            "RejectStaleGenSpend",
            "ConfirmReceipt",
            "LoseReply",
            "CallerBeginDrain",
            "CallerCloseRegion",
            "ReconcileUnknownConfirmed",
            "ReconcileUnknownNotExecuted",
            "RotateExecGen",
        ),
        "python_twin": "g1_exact",
        "mutants": (
            (
                "m5-typeok-execgen-overflow",
                "TypeOK",
                (
                    (
                        "    /\\ execGen' = 2",
                        "    /\\ execGen' = 3",
                    ),
                ),
            ),
            (
                "m5-dispatch-without-intent",
                "InvIntentBeforeDispatch",
                (
                    (
                        "    /\\ intentDurable[u] /\\ ~permitSpent[u] /\\ permitGen = execGen",
                        "    /\\ ~permitSpent[u] /\\ permitGen = execGen",
                    ),
                ),
            ),
            (
                "m5-double-spend-permit",
                "InvOneUsePerPermit",
                (
                    (
                        '    /\\ intentDurable[u] /\\ ~permitSpent[u] /\\ permitGen = execGen\n    /\\ outcome \\in {"None", "Confirmed"}\n    /\\ (u = 1 => confirmedPrefix = 0)',
                        '    /\\ intentDurable[u] /\\ permitGen = execGen\n    /\\ outcome \\in {"None", "Confirmed"}\n    /\\ TRUE',
                    ),
                ),
            ),
            (
                "m5-leave-stream-open-on-unknown",
                "InvUnknownBlocksSecondDispatch",
                (
                    (
                        "    /\\ streamClosed'  = TRUE",
                        "    /\\ streamClosed'  = FALSE",
                    ),
                ),
            ),
            (
                "m5-spend-stale-exec-gen",
                "InvCurrentGenSpend",
                (
                    (
                        "    /\\ intentDurable[u] /\\ ~permitSpent[u] /\\ permitGen = execGen",
                        "    /\\ intentDurable[u] /\\ ~permitSpent[u]",
                    ),
                ),
            ),
            (
                "m5-confirm-prefix-ahead-of-dispatch",
                "InvPrefixRecoveryMonotone",
                (
                    (
                        "ConfirmReceipt ==\n    /\\ outcome = \"Dispatched\" /\\ activeUnit \\in Units\n    /\\ outcome'         = \"Confirmed\"\n    /\\ confirmedPrefix' = activeUnit",
                        "ConfirmReceipt ==\n    /\\ outcome = \"Dispatched\" /\\ activeUnit \\in Units\n    /\\ outcome'         = \"Confirmed\"\n    /\\ confirmedPrefix' = 2",
                    ),
                ),
            ),
        ),
    },
    "M17": {
        "stem": "M17_vm_codevault",
        "due_gate": "G1",
        "owner": "FRM.05/NUC.05",
        "bounds": {"roots": [0, 1], "cpus": [0, 1], "generations": [1, 2], "codeGens": [1, 2]},
        "invariants": (
            "TypeOK",
            "InvFrameWxorX",
            "InvExecRequiresSyncedIcache",
            "InvNoRetireWhileLiveOrStale",
        ),
        "actions": (
            "EnterWalker",
            "ExitWalker",
            "PinAlias",
            "UnpinAlias",
            "UnmapExecRoot0",
            "ShootdownExecTlb",
            "MapWritableAliasRoot1",
            "DowngradeAndDrainWriters",
            "SyncIcacheCpu",
            "FlipRoot1ToReadExec",
            "UnmapExecRoot1",
            "RetireFrame",
        ),
        "python_twin": "g1_exact",
        "mutants": (
            (
                "m17-typeok-codegen-overflow",
                "TypeOK",
                (
                    (
                        "    /\\ codeGen'       = 2",
                        "    /\\ codeGen'       = 3",
                    ),
                ),
            ),
            (
                "m17-map-rw-with-stale-rx-tlb",
                "InvFrameWxorX",
                (
                    (
                        '    /\\ root1Perm = "None" /\\ root0Perm # "RX"\n    /\\ (\\A c \\in Cpus : ~cpuExecTlb[c])',
                        '    /\\ root1Perm = "None" /\\ root0Perm # "RX"\n    /\\ TRUE',
                    ),
                ),
            ),
            (
                "m17-flip-without-icache-sync",
                "InvExecRequiresSyncedIcache",
                (
                    (
                        'FlipRoot1ToReadExec ==\n    /\\ root1Perm = "RO" /\\ root0Perm # "RW"\n    /\\ writerDrained\n    /\\ \\A c \\in Cpus : cpuIcacheGen[c] = codeGen',
                        'FlipRoot1ToReadExec ==\n    /\\ root1Perm = "RO" /\\ root0Perm # "RW"\n    /\\ writerDrained\n    /\\ TRUE',
                    ),
                ),
            ),
            (
                "m17-retire-before-shootdown",
                "InvNoRetireWhileLiveOrStale",
                (
                    (
                        'RetireFrame ==\n    /\\ root0Perm = "None" /\\ root1Perm = "None"\n    /\\ (\\A c \\in Cpus : ~cpuExecTlb[c])',
                        'RetireFrame ==\n    /\\ root0Perm = "None" /\\ root1Perm = "None"\n    /\\ TRUE',
                    ),
                ),
            ),
            (
                "m17-retire-while-walker-active",
                "InvNoRetireWhileLiveOrStale",
                (
                    (
                        "    /\\ ~pinnedAlias /\\ ~walkerActive /\\ ~retired",
                        "    /\\ ~pinnedAlias /\\ ~retired",
                    ),
                ),
            ),
        ),
    },
    "M18": {
        "stem": "M18_dynamic_labels",
        "due_gate": "G1",
        "owner": "SEC.04",
        "bounds": {"nodes": [1, 2, 3], "cycle": [[1, 2], [2, 1]], "dynamicEdge": [2, 3]},
        "invariants": (
            "TypeOK",
            "InvRetainedFloorMonotone",
            "InvJoinAndCutBeforeExposure",
            "InvNoUnackedPublicRelease",
            "InvJoinBeforeRelease",
            "InvOverflowFailsClosed",
        ),
        "actions": (
            "AddEdge23",
            "StartAsyncCopier",
            "DrainAsyncCopier",
            "EnterChildCtx",
            "ReadPrivateInChild",
            "PopChildCtx",
            "PropagateToPeer",
            "CutIncompatibleEdge23",
            "CommitPropagation",
            "DenyOnOverflow",
            "QueuePublicRelease",
            "IssueDeclassReceipt",
            "CompletePublicRelease",
            "DenyPublicRelease",
        ),
        "python_twin": "g1_exact",
        "mutants": (
            (
                "m18-typeok-label-overflow",
                "TypeOK",
                (
                    (
                        "    /\\ activeLabel'   = 1",
                        "    /\\ activeLabel'   = 2",
                    ),
                ),
            ),
            (
                "m18-lower-floor-on-pop",
                "InvRetainedFloorMonotone",
                (
                    (
                        "    /\\ activeLabel' = IF activeLabel >= retainedFloor THEN activeLabel ELSE retainedFloor",
                        "    /\\ activeLabel' = 0",
                    ),
                ),
            ),
            (
                "m18-expose-before-edge-cut",
                "InvJoinAndCutBeforeExposure",
                (
                    (
                        'CommitPropagation ==\n    /\\ propState = "Propagating"\n    /\\ 2 \\in propVisited\n    /\\ edge23 # "Active"',
                        'CommitPropagation ==\n    /\\ propState = "Propagating"\n    /\\ 2 \\in propVisited\n    /\\ TRUE',
                    ),
                ),
            ),
            (
                "m18-release-without-declass-receipt",
                "InvNoUnackedPublicRelease",
                (
                    (
                        '       \\/ (declassReceipt /\\ propState = "Committed" /\\ edge23 # "Active" /\\ copierState # "InFlight")',
                        '       \\/ (propState = "Committed" /\\ edge23 # "Active" /\\ copierState # "InFlight")',
                    ),
                ),
            ),
            (
                "m18-release-before-copier-ack",
                "InvJoinBeforeRelease",
                (
                    (
                        'CompletePublicRelease ==\n    /\\ releaseState = "Pending"\n    /\\ \\/ releaseFrozenPublic\n       \\/ (declassReceipt /\\ propState = "Committed" /\\ edge23 # "Active" /\\ copierState # "InFlight")\n    /\\ releaseState\' = "Released"\n    /\\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,\n                   copierState, propState, propVisited, exposedPrivate,\n                   overflowDenied, releaseFrozenPublic, declassReceipt>>',
                        'CompletePublicRelease ==\n    /\\ releaseState = "Pending"\n    /\\ IF ~releaseFrozenPublic /\\ propState = "Propagating" /\\ copierState = "InFlight"\n       THEN /\\ propState\'      = "Committed"\n            /\\ declassReceipt\' = TRUE\n            /\\ releaseState\'   = "Released"\n            /\\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,\n                           copierState, propVisited, exposedPrivate,\n                           overflowDenied, releaseFrozenPublic>>\n       ELSE /\\ \\/ releaseFrozenPublic\n               \\/ (declassReceipt /\\ propState = "Committed" /\\ edge23 # "Active" /\\ copierState # "InFlight")\n            /\\ releaseState\' = "Released"\n            /\\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,\n                           copierState, propState, propVisited, exposedPrivate,\n                           overflowDenied, releaseFrozenPublic, declassReceipt>>',
                    ),
                ),
            ),
            (
                "m18-expose-despite-overflow",
                "InvOverflowFailsClosed",
                (
                    (
                        'DenyOnOverflow ==\n    /\\ propState = "Propagating" /\\ ~exposedPrivate\n    /\\ propState\'      = "Denied"\n    /\\ overflowDenied\' = TRUE\n    /\\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,\n                   copierState, propVisited, exposedPrivate, releaseState,\n                   releaseFrozenPublic, declassReceipt>>',
                        'DenyOnOverflow ==\n    /\\ propState = "Propagating" /\\ ~exposedPrivate /\\ 2 \\in propVisited /\\ edge23 # "Active" /\\ copierState # "InFlight"\n    /\\ propState\'      = "Denied"\n    /\\ overflowDenied\' = TRUE\n    /\\ exposedPrivate\' = TRUE\n    /\\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,\n                   copierState, propVisited, releaseState,\n                   releaseFrozenPublic, declassReceipt>>',
                    ),
                ),
            ),
        ),
    },
    "M19": {
        "stem": "M19_dma_irq",
        "due_gate": "G1",
        "owner": "DRV.01/NET.02/NUC.19",
        "bounds": {"queues": [0, 1], "queueGen": [1, 2], "sharedSlot": 0},
        "invariants": (
            "TypeOK",
            "InvNoPrematureDmaReuse",
            "InvResetGroupQuiescence",
            "InvNoLostIrqEdge",
        ),
        "actions": (
            "TriggerGroupReset",
            "CompleteDelayedDma",
            "PortQueueOverflow",
            "RetireIotlb",
            "RetireDevCache",
            "ReleaseResourcePin",
            "ReuseBufferForNewQueue",
            "DriverDrainAndConsume",
            "EnterRecheck",
            "ArmIrqChecked",
        ),
        "python_twin": "g1_exact",
        "mutants": (
            (
                "m19-typeok-irqseq-overflow",
                "TypeOK",
                (
                    (
                        "    /\\ irqSeq'      = irqSeq + 1",
                        "    /\\ irqSeq'      = 3",
                    ),
                ),
            ),
            (
                "m19-reuse-while-dma-in-flight",
                "InvNoPrematureDmaReuse",
                (
                    (
                        "    /\\ groupResetPending /\\ queueGen[0] = 2\n    /\\ \\A q \\in Queues : ~dmaInFlight[q]\n    /\\ iotlbRetired /\\ devCacheRetired /\\ ~resPinHeld /\\ ~bufferReused",
                        "    /\\ groupResetPending /\\ queueGen[0] = 2\n    /\\ ~bufferReused",
                    ),
                ),
            ),
            (
                "m19-release-pin-before-dev-cache",
                "InvResetGroupQuiescence",
                (
                    (
                        "    /\\ iotlbRetired /\\ devCacheRetired /\\ resPinHeld",
                        "    /\\ iotlbRetired /\\ resPinHeld",
                    ),
                ),
            ),
            (
                "m19-arm-with-pending-edge",
                "InvNoLostIrqEdge",
                (
                    (
                        "    /\\ IF driverCursor = irqSeq /\\ ~portOverflow",
                        "    /\\ IF TRUE",
                    ),
                ),
            ),
        ),
    },
    "M20": {
        "stem": "M20_fs_publish",
        "due_gate": "G1",
        "owner": "STO.04/STO.05",
        "bounds": {"stagedMutations": 2, "serverGens": [1, 2]},
        "invariants": (
            "TypeOK",
            "InvTxDecisionAgreement",
            "InvContiguousJournalPrefix",
            "InvStaleGenFenced",
            "InvPinSafety",
        ),
        "actions": (
            "PrepareTx",
            "DecideCommit",
            "CancelAtBoundary",
            "RefuseStaleCommit",
            "ApplyCommitted",
            "CommitJournal",
            "DeliverReply",
            "LoseReply",
            "ServerCrash",
            "RemountFence",
            "ReconcilePin",
            "FinishReconcile",
        ),
        "python_twin": "g1_exact",
        "mutants": (
            (
                "m20-typeok-servergen-overflow",
                "TypeOK",
                (
                    (
                        "    /\\ serverGen' = 2",
                        "    /\\ serverGen' = 3",
                    ),
                ),
            ),
            (
                "m20-visible-after-cancel",
                "InvTxDecisionAgreement",
                (
                    (
                        'CancelAtBoundary(t) ==\n    /\\ t \\in Txs\n    /\\ txDecision[t] = "Pending"\n    /\\ txDecision\' = [txDecision EXCEPT ![t] = "Aborted"]\n    /\\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,\n                   txLsn, nextLsn, txVisible, txApplied, appliedLsn, journalLsn,\n                   txReply, pinHeld, reconciled, staleRefused>>',
                        'CancelAtBoundary(t) ==\n    /\\ t \\in Txs\n    /\\ txDecision[t] = "Pending"\n    /\\ txDecision\' = [txDecision EXCEPT ![t] = "Aborted"]\n    /\\ txVisible\'  = [txVisible EXCEPT ![t] = TRUE]\n    /\\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,\n                   txLsn, nextLsn, txApplied, appliedLsn, journalLsn,\n                   txReply, pinHeld, reconciled, staleRefused>>',
                    ),
                ),
            ),
            (
                "m20-journal-ahead-of-apply",
                "InvContiguousJournalPrefix",
                (
                    (
                        "    /\\ journalLsn < appliedLsn",
                        "    /\\ journalLsn < nextLsn - 1",
                    ),
                ),
            ),
            (
                "m20-commit-stale-gen-after-remount",
                "InvStaleGenFenced",
                (
                    (
                        "    /\\ txPrepGen[t] = serverGen",
                        "    /\\ TRUE",
                    ),
                ),
            ),
            (
                "m20-drop-pin-before-durable",
                "InvPinSafety",
                (
                    (
                        '       \\/ (txDecision[t] = "Committed" /\\ txApplied[t] /\\ txLsn[t] <= journalLsn /\\ txReply[t] = "Ok")',
                        '       \\/ (txDecision[t] = "Committed" /\\ txReply[t] = "Ok")',
                    ),
                ),
            ),
            (
                "m20-abandoned-pin-after-reconcile",
                "InvPinSafety",
                (
                    (
                        "        /\\ ~pinHeld[t]",
                        "        /\\ TRUE",
                    ),
                ),
            ),
        ),
    },
    "M22": {
        "stem": "M22_contract_comp",
        "due_gate": "G1",
        "owner": "LAB.14-LAB.17",
        "bounds": {
            "scopes": 2,
            "clients": 2,
            "ranges": 2,
            "sharedDesc": 1,
            "streamUnits": 2,
            "crashes": 1,
            "readers": 2,
        },
        "invariants": (
            "TypeOK",
            "InvCleanupPayerPreserved",
            "InvMonotoneSpend",
            "InvNoAuthorityResurrection",
            "InvPrefixFloorAndReaderCompat",
        ),
        "actions": (
            "ReadPrivateInChild",
            "ShareDescription",
            "ReleaseDescRef",
            "DirtyRange",
            "FlushRange",
            "SubmitSeal",
            "CompleteSeal",
            "DispatchStreamUnit",
            "ConfirmStreamUnit",
            "InjectCrashAndRecover",
            "ReconcileStream",
            "CloseStreamClean",
            "CloseChildScope",
            "RetireReader1",
            "UpgradeFormat",
            "CloseEnclosingScope",
        ),
        "python_twin": "g1_exact",
        "mutants": (
            (
                "m22-typeok-format-overflow",
                "TypeOK",
                (
                    (
                        "    /\\ formatVersion' = 2",
                        "    /\\ formatVersion' = 3",
                    ),
                ),
            ),
            (
                "m22-lose-cleanup-payer-on-child-close",
                "InvCleanupPayerPreserved",
                (
                    (
                        "    /\\ descPayer       = 1   \\* Pre-funded on surviving enclosing scope 1 before fork/transfer",
                        "    /\\ descPayer       = 2   \\* MUTANT: funded on child scope 2 that closes early",
                    ),
                ),
            ),
            (
                "m22-rewind-spent-unit-on-crash",
                "InvMonotoneSpend",
                (
                    (
                        "    /\\ UNCHANGED <<scopeLive, scopeFloor, privateRead, descRefs, descPayer,\n                   rangeDirty, rangeDurable, sealState, sealPayer,\n                   unitsDispatched, unitsConfirmed, unitsHighWater,\n                   readerEligible, formatVersion>>",
                        "    /\\ unitsDispatched' = 0\n    /\\ UNCHANGED <<scopeLive, scopeFloor, privateRead, descRefs, descPayer,\n                   rangeDirty, rangeDurable, sealState, sealPayer,\n                   unitsConfirmed, unitsHighWater,\n                   readerEligible, formatVersion>>",
                    ),
                ),
            ),
            (
                "m22-resurrect-stale-client-on-crash",
                "InvNoAuthorityResurrection",
                (
                    (
                        '    /\\ clientState\'   = [clientState EXCEPT ![1] = "Detached"]',
                        "    /\\ clientState'   = clientState",
                    ),
                ),
            ),
            (
                "m22-seal-with-undurable-range",
                "InvPrefixFloorAndReaderCompat",
                (
                    (
                        "    /\\ \\A r \\in Ranges : rangeDirty[r] => rangeDurable[r]",
                        "    /\\ TRUE",
                    ),
                ),
            ),
            (
                "m22-upgrade-format-with-reader1",
                "InvPrefixFloorAndReaderCompat",
                (
                    (
                        "    /\\ formatVersion = 1 /\\ ~readerEligible[1]",
                        "    /\\ formatVersion = 1",
                    ),
                ),
            ),
        ),
    },
    # --- G2 models (4) ---
    "M8": {
        "stem": "M8_path_leases",
        "due_gate": "G2",
        "owner": "STO.14",
        "bounds": {"Actors": [1, 2], "Incarnations": [1, 2], "FenceTokens": [1, 2, 3, 4]},
        "invariants": (
            "TypeOK",
            "InvFencedStagingOnly",
            "InvNoLostAcceptedWrites",
            "InvDrainBeforeSuccessor",
            "InvNoOverlapOrIncarnationReuse",
        ),
        "actions": (
            "AcquireInitial",
            "RenewLease",
            "MapWritableShared",
            "ShootdownSharedMap",
            "AddForeignThreadToSharedAS",
            "AdmitStageWrite",
            "CommitStagedWrite",
            "StartExpireOrRelease",
            "SyncDirtyWrite",
            "RemountIncarnation",
            "AcquireSuccessor",
            "ResolveLostCliRetry",
            "RefuseOverlapOrDrainAcquire",
            "RefuseStaleOrNonHolderWrite",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G2 model M8 is verified directly by standalone TLC 2.19 + planted .tla mutants.",
        "mutants": (
            (
                "m8-typeok-seq-overflow",
                "TypeOK",
                (
                    (
                        '    /\\ fenceSeq\'         = fenceSeq + 1\n    /\\ leaseState\'       = "Active"\n    /\\ leaseHolder\'      = 2',
                        '    /\\ fenceSeq\'         = 5\n    /\\ leaseState\'       = "Active"\n    /\\ leaseHolder\'      = 2',
                    ),
                ),
            ),
            (
                "m8-stage-stale-incarnation-token",
                "InvFencedStagingOnly",
                (
                    (
                        "    /\\ leaseInc = incarnation\n    /\\ inc = incarnation\n    /\\ tok = leaseToken",
                        "    /\\ leaseInc = incarnation\n    /\\ TRUE\n    /\\ tok = leaseToken",
                    ),
                ),
            ),
            (
                "m8-foreign-thread-in-shared-mapping",
                "InvFencedStagingOnly",
                (
                    (
                        "AddForeignThreadToSharedAS ==\n    /\\ ~sharedMapForeignThread\n    /\\ ~sharedMapActive",
                        "AddForeignThreadToSharedAS ==\n    /\\ ~sharedMapForeignThread\n    /\\ TRUE",
                    ),
                ),
            ),
            (
                "m8-discard-dirty-on-expiry",
                "InvNoLostAcceptedWrites",
                (
                    (
                        "    /\\ leaseToken'  = IF TotalDirty > 0 THEN fenceSeq + 1 ELSE 0\n"
                        "    /\\ UNCHANGED <<incarnation, leaseRenewed, sharedMapActive,\n"
                        "                   sharedMapForeignThread, pendingStage, dirtyByHolder,\n"
                        "                   durableWrites, totalAccepted, staleTokenRecorded,\n"
                        "                   lostReplyPending, remounted, successorGranted>>",
                        "    /\\ leaseToken'    = 0\n"
                        "    /\\ dirtyByHolder' = [a \\in Actors |-> 0]\n"
                        "    /\\ UNCHANGED <<incarnation, leaseRenewed, sharedMapActive,\n"
                        "                   sharedMapForeignThread, pendingStage,\n"
                        "                   durableWrites, totalAccepted, staleTokenRecorded,\n"
                        "                   lostReplyPending, remounted, successorGranted>>",
                    ),
                ),
            ),
            (
                "m8-grant-successor-before-drain",
                "InvDrainBeforeSuccessor",
                (
                    (
                        'AcquireSuccessor ==\n    /\\ leaseState = "Free" /\\ staleTokenRecorded /\\ ~successorGranted\n'
                        "    /\\ dirtyByHolder[1] = 0 /\\ ~sharedMapActive /\\ ~pendingStage.active",
                        'AcquireSuccessor ==\n    /\\ leaseState \\in {"Free", "Draining"} /\\ staleTokenRecorded /\\ ~successorGranted\n'
                        "    /\\ ~sharedMapActive /\\ ~pendingStage.active",
                    ),
                ),
            ),
            (
                "m8-stale-incarnation-active-lease",
                "InvNoOverlapOrIncarnationReuse",
                (
                    (
                        '    /\\ remounted\'   = TRUE\n    /\\ leaseState\'  = IF TotalDirty > 0 THEN "Draining" ELSE "Free"',
                        "    /\\ remounted'   = TRUE\n    /\\ leaseState'  = leaseState",
                    ),
                ),
            ),
        ),
    },
    "M9": {
        "stem": "M9_subscriptions",
        "due_gate": "G2",
        "owner": "STA.06",
        "bounds": {"Rows": ["a", "b"], "Versions": [0, 1, 2], "Generations": [1, 2]},
        "invariants": (
            "TypeOK",
            "InvDeltaMatchesBaseAndResult",
            "InvNoStaleGenDisclosure",
            "InvAckNotAheadOfSubscriber",
        ),
        "properties": ("LivenessConverges",),
        "actions": (
            "AdvanceDb",
            "NarrowScope",
            "ExpireRetentionBase",
            "SendSnapshot",
            "SendCoalescedDelta",
            "ApplySnapshot",
            "ApplyDelta",
            "ReackReplay",
            "RejectStaleOrMismatch",
            "ReceiveAck",
            "LoseAck",
            "RestartPeer",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G2 model M9 is verified directly by standalone TLC 2.19 (safety + temporal liveness) + planted .tla mutants.",
        "mutants": (
            (
                "m9-typeok-gen-overflow",
                "TypeOK",
                (
                    ("    /\\ pubGen'          = 2", "    /\\ pubGen'          = 3"),
                ),
            ),
            (
                "m9-drop-intermediate-addition-ab-bug",
                "InvDeltaMatchesBaseAndResult",
                (
                    (
                        '       IN inFlight\' = [kind |-> "Delta", gen |-> pubGen, baseVer |-> pubAckVer,\n'
                        "                       targetVer |-> dbVer, addRows |-> addSet,\n"
                        "                       delRows |-> delSet, expectedRows |-> targetRows]",
                        '       IN inFlight\' = [kind |-> "Delta", gen |-> pubGen, baseVer |-> pubAckVer,\n'
                        "                       targetVer |-> dbVer,\n"
                        '                       addRows |-> IF pubAckVer = 0 /\\ dbVer = 2 /\\ authScope = "Full" THEN {} ELSE addSet,\n'
                        "                       delRows |-> delSet,\n"
                        '                       expectedRows |-> IF pubAckVer = 0 /\\ dbVer = 2 /\\ authScope = "Full" THEN {} ELSE targetRows]',
                    ),
                ),
            ),
            (
                "m9-apply-stale-gen-after-narrowing",
                "InvNoStaleGenDisclosure",
                (
                    (
                        'ApplySnapshot ==\n    /\\ inFlight.kind = "Snapshot"\n    /\\ inFlight.gen >= subGen /\\ inFlight.gen = pubGen',
                        'ApplySnapshot ==\n    /\\ inFlight.kind = "Snapshot"\n    /\\ inFlight.gen >= subGen',
                    ),
                ),
            ),
            (
                "m9-ack-stale-gen-advances-pub",
                "InvAckNotAheadOfSubscriber",
                (
                    ("    /\\ IF ackGen = pubGen /\\ ackVer > pubAckVer", "    /\\ IF ackVer > pubAckVer"),
                ),
            ),
            (
                "m9-ignore-replay-after-lost-ack-stalls",
                "Temporal",
                (
                    (
                        'ReackReplay ==\n    /\\ inFlight.kind \\in {"Snapshot", "Delta"}\n'
                        "    /\\ inFlight.gen = subGen /\\ inFlight.gen = pubGen\n"
                        "    /\\ inFlight.targetVer = subVer /\\ inFlight.expectedRows = subRows\n"
                        "    /\\ ackPending'    = TRUE",
                        'ReackReplay ==\n    /\\ inFlight.kind \\in {"Snapshot", "Delta"}\n'
                        "    /\\ inFlight.gen = subGen /\\ inFlight.gen = pubGen\n"
                        "    /\\ inFlight.targetVer = subVer /\\ inFlight.expectedRows = subRows\n"
                        "    /\\ ackPending'    = FALSE",
                    ),
                ),
            ),
            (
                "m9-mismatch-drops-without-resync-stalls",
                "Temporal",
                (
                    (
                        '    /\\ baseExpired\'   = IF inFlight.kind = "Delta" /\\ inFlight.gen = pubGen /\\ inFlight.gen = subGen /\\ inFlight.baseVer # subVer\n'
                        "                        THEN TRUE ELSE baseExpired",
                        "    /\\ baseExpired'   = baseExpired",
                    ),
                ),
            ),
        ),
    },
    "M16": {
        "stem": "M16_term_custody",
        "due_gate": "G2",
        "owner": "NUC.24",
        "bounds": {"Controllers": [1, 2], "PtyGens": [1, 2], "OutputGens": [0, 1, 2]},
        "invariants": (
            "TypeOK",
            "InvSingleLiveWriterAndFencedInput",
            "InvExactPrefixNoReplay",
            "InvProjectionNoHiddenOrSilentGap",
            "InvNoLostRedirtyOnStaleAck",
        ),
        "actions": (
            "ReplayModeWatermark",
            "ReserveInput",
            "JournalInput",
            "CommitFullInput",
            "InterruptPartialPaste",
            "RetireInputSlot",
            "CrashKeeper",
            "RebindKeeper",
            "ReassignControllerAndRecycle",
            "EmitPublicOutput",
            "EmitHiddenOutput",
            "DropOutputInterval",
            "StartPaint",
            "AckPaint",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G2 model M16 is verified directly by standalone TLC 2.19 + planted .tla mutants.",
        "mutants": (
            (
                "m16-typeok-epoch-overflow",
                "TypeOK",
                (
                    ("    /\\ ctrlEpoch'  = 2", "    /\\ ctrlEpoch'  = 3"),
                ),
            ),
            (
                "m16-stale-controller-grant-input",
                "InvSingleLiveWriterAndFencedInput",
                (
                    (
                        "    /\\ c = activeCtrl /\\ ~modeChangePending /\\ echoHeadroom",
                        "    /\\ ~modeChangePending /\\ echoHeadroom",
                    ),
                ),
            ),
            (
                "m16-takeover-during-uncertain-paste",
                "InvSingleLiveWriterAndFencedInput",
                (
                    (
                        '    /\\ inState \\in {"Idle", "Retired"}',
                        '    /\\ inState \\in {"Idle", "Retired", "PartialUncertain"}',
                    ),
                ),
            ),
            (
                "m16-replay-after-retire",
                "InvExactPrefixNoReplay",
                (
                    (
                        'CommitFullInput ==\n    /\\ keeperUp /\\ inState = "Journaled"\n'
                        "    /\\ inCtrl = activeCtrl /\\ inEpoch = ctrlEpoch /\\ inPtyGen = ptyGen /\\ inKeeperInc = keeperInc",
                        'CommitFullInput ==\n    /\\ keeperUp /\\ inState \\in {"Journaled", "Retired"}\n'
                        "    /\\ inCtrl = activeCtrl /\\ inEpoch = ctrlEpoch /\\ inPtyGen = ptyGen /\\ inKeeperInc = keeperInc",
                    ),
                ),
            ),
            (
                "m16-hidden-output-advances-observer",
                "InvProjectionNoHiddenOrSilentGap",
                (
                    (
                        "EmitHiddenOutput ==\n    /\\ keeperUp /\\ hiddenOutGen = 0\n    /\\ hiddenOutGen' = 1\n"
                        "    /\\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,\n"
                        "                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inState,\n"
                        "                   inCtrl, inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,\n"
                        "                   inPrefixBytes, commitsForKey, publicOutGen, obsDesiredGen,\n"
                        "                   obsAppliedGen, obsDirty, paintInFlight, paintBaseGen,\n"
                        "                   paintTargetGen, obsGapOccurred, obsGapReported>>",
                        "EmitHiddenOutput ==\n    /\\ keeperUp /\\ hiddenOutGen = 0\n    /\\ hiddenOutGen'  = 1\n"
                        "    /\\ obsDesiredGen' = obsDesiredGen + 1\n"
                        "    /\\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,\n"
                        "                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inState,\n"
                        "                   inCtrl, inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,\n"
                        "                   inPrefixBytes, commitsForKey, publicOutGen,\n"
                        "                   obsAppliedGen, obsDirty, paintInFlight, paintBaseGen,\n"
                        "                   paintTargetGen, obsGapOccurred, obsGapReported>>",
                    ),
                ),
            ),
            (
                "m16-silent-gap-without-marker",
                "InvProjectionNoHiddenOrSilentGap",
                (
                    (
                        "    /\\ obsGapReported' = IF obsGapOccurred THEN TRUE ELSE obsGapReported",
                        "    /\\ obsGapReported' = obsGapReported",
                    ),
                ),
            ),
            (
                "m16-stale-ack-clears-redirty",
                "InvNoLostRedirtyOnStaleAck",
                (
                    (
                        "    /\\ obsDirty'       = (obsDesiredGen > paintTargetGen)",
                        "    /\\ obsDirty'       = FALSE",
                    ),
                ),
            ),
        ),
    },
    "M21": {
        "stem": "M21_session_undo",
        "due_gate": "G2",
        "owner": "AGT.05",
        "bounds": {"Steps": [1, 2], "Versions": [1, 2, 3, 4, 5, 6]},
        "invariants": (
            "TypeOK",
            "InvPreflightAndSafetySnapBeforeChanges",
            "InvIntentAndSingleExecution",
            "InvAmbiguousHoldsDependent",
            "InvVersionCheckedCas",
        ),
        "actions": (
            "DryRunPreflight",
            "LivePreflightAndPin",
            "InterveningAbaWrite",
            "RestoreLocalR1",
            "RecordStepIntent",
            "DispatchStep1CasOk",
            "DispatchStep1CasConflict",
            "DispatchStep2CasOk",
            "DispatchStep2CasConflict",
            "RecoverFromSafetySnap",
            "ConfirmStepReceipt",
            "LoseStepReceipt",
            "ProbeUnknownReceipt",
            "RestartSessiond",
            "CompleteUndo",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G2 model M21 is verified directly by standalone TLC 2.19 + planted .tla mutants.",
        "mutants": (
            (
                "m21-typeok-ver-overflow",
                "TypeOK",
                (
                    (
                        '    /\\ remoteVal\'         = "A"\n    /\\ remoteVer\'         = 5',
                        '    /\\ remoteVal\'         = "A"\n    /\\ remoteVer\'         = 7',
                    ),
                ),
            ),
            (
                "m21-mutate-r1-before-safety-snap",
                "InvPreflightAndSafetySnapBeforeChanges",
                (
                    (
                        'RestoreLocalR1 ==\n    /\\ undoStatus = "PreflightPinned"\n    /\\ safetySnapPinned /\\ planDurable /\\ ~r1Restored',
                        'RestoreLocalR1 ==\n    /\\ undoStatus \\in {"Init", "PreflightPinned"}\n    /\\ ~r1Restored',
                    ),
                ),
            ),
            (
                "m21-compensate-without-intent",
                "InvIntentAndSingleExecution",
                (
                    (
                        'DispatchStep1CasOk ==\n    /\\ undoStatus = "Running" /\\ safetySnapPinned /\\ planDurable\n    /\\ intentDurable[1] /\\ stepState[1] = "Pending" /\\ execCount[1] = 0',
                        'DispatchStep1CasOk ==\n    /\\ undoStatus = "Running" /\\ safetySnapPinned /\\ planDurable\n    /\\ stepState[1] = "Pending" /\\ execCount[1] = 0',
                    ),
                ),
            ),
            (
                "m21-repeat-commit-after-lost-receipt-restart",
                "InvIntentAndSingleExecution",
                (
                    (
                        'ProbeUnknownReceipt(s) ==\n    /\\ s \\in Steps /\\ stepState[s] = "Unknown" /\\ stepRemoteApplied[s]\n'
                        '    /\\ stepState\'      = [stepState EXCEPT ![s] = "Confirmed"]\n'
                        "    /\\ stepReceiptVer' = [stepReceiptVer EXCEPT ![s] = IF s = 1 THEN 4 ELSE 5]\n"
                        "    /\\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,\n"
                        "                   remoteVal, remoteVer, abaIntervened, intentDurable,\n"
                        "                   stepRemoteApplied, execCount, stepAppliedOnVer, restartedOnce>>",
                        'ProbeUnknownReceipt(s) ==\n    /\\ s \\in Steps /\\ stepState[s] = "Unknown" /\\ stepRemoteApplied[s]\n'
                        '    /\\ stepState\'      = [stepState EXCEPT ![s] = "Confirmed"]\n'
                        "    /\\ execCount'      = [execCount EXCEPT ![s] = @ + 1]\n"
                        "    /\\ stepReceiptVer' = [stepReceiptVer EXCEPT ![s] = IF s = 1 THEN 4 ELSE 5]\n"
                        "    /\\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,\n"
                        "                   remoteVal, remoteVer, abaIntervened, intentDurable,\n"
                        "                   stepRemoteApplied, stepAppliedOnVer, restartedOnce>>",
                    ),
                ),
            ),
            (
                "m21-run-chained-step2-while-step1-unknown",
                "InvAmbiguousHoldsDependent",
                (
                    (
                        '    /\\ (s = 2 => (stepState[1] = "Confirmed" /\\ stepReceiptVer[1] = 4))',
                        '    /\\ (s = 2 => (stepState[1] \\in {"Confirmed", "Unknown"}))',
                    ),
                    (
                        '    /\\ stepState[1] = "Confirmed" /\\ stepReceiptVer[1] = 4\n    /\\ remoteVer = stepReceiptVer[1] /\\ remoteVal = "B"',
                        '    /\\ stepState[1] \\in {"Confirmed", "Unknown"}\n    /\\ remoteVal = "B"',
                    ),
                ),
            ),
            (
                "m21-value-only-cas-ignores-aba-version",
                "InvVersionCheckedCas",
                (
                    (
                        '    /\\ remoteVer = 3 /\\ remoteVal = "C"\n    /\\ remoteVal\'         = "B"\n    /\\ remoteVer\'         = 4\n'
                        '    /\\ stepState\'         = [stepState EXCEPT ![1] = "Dispatched"]\n'
                        "    /\\ stepRemoteApplied' = [stepRemoteApplied EXCEPT ![1] = TRUE]\n"
                        "    /\\ execCount'         = [execCount EXCEPT ![1] = @ + 1]\n"
                        "    /\\ stepAppliedOnVer'  = [stepAppliedOnVer EXCEPT ![1] = 3]",
                        '    /\\ remoteVal = "C"\n    /\\ remoteVal\'         = "B"\n    /\\ remoteVer\'         = 4\n'
                        '    /\\ stepState\'         = [stepState EXCEPT ![1] = "Dispatched"]\n'
                        "    /\\ stepRemoteApplied' = [stepRemoteApplied EXCEPT ![1] = TRUE]\n"
                        "    /\\ execCount'         = [execCount EXCEPT ![1] = @ + 1]\n"
                        "    /\\ stepAppliedOnVer'  = [stepAppliedOnVer EXCEPT ![1] = remoteVer]",
                    ),
                ),
            ),
        ),
    },
    # --- G3 models (4) ---
    "M6": {
        "stem": "M6_updates",
        "due_gate": "G3",
        "owner": "STA.08",
        "bounds": {"Slots": ["A", "B"], "ThresholdK": 2, "MaxAttempts": 3, "Floors": [1, 2], "WriteGens": [1, 2]},
        "invariants": (
            "TypeOK",
            "InvCommittedSlotUntouched",
            "InvTrialThresholdAndUniqueBoots",
            "InvFloorPendingAndMonotonicity",
            "InvSpentGrantSurvivesRollback",
            "InvMigrationAndWriterFence",
        ),
        "actions": (
            "StageInactiveChunk",
            "CutPowerDuringStaging",
            "VerifyStagedSlot",
            "ArmTrial",
            "DebitTrialBoot",
            "RecordWarmHealth",
            "WatchdogOrPowerCutTrial",
            "SpendGrantInTrial",
            "CommitWithFloorPending",
            "RollbackExhaustedTrial",
            "SpendGrantOnSlotA",
            "LoaderIncrementNvOk",
            "LoaderIncrementNvLostReply",
            "ReconcileAndFinalizeFloor",
            "LaunchOperationalSlot",
            "WithdrawRecoveryReader",
            "MigrateFormatToV2",
            "CommitAuthoritativeWrite",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G3 model M6 is verified directly by standalone TLC 2.19 + planted .tla mutants.",
        "mutants": (
            (
                "m6-typeok-attempts-overflow",
                "TypeOK",
                (
                    ("    /\\ attemptsUsed < MaxAttempts", "    /\\ attemptsUsed <= MaxAttempts"),
                ),
            ),
            (
                "m6-stage-overwrites-committed-slot",
                "InvCommittedSlotUntouched",
                (
                    (
                        '    /\\ slotState\' = [slotState EXCEPT !["B"] = "StagingPartial"]',
                        '    /\\ slotState\' = [slotState EXCEPT !["A"] = "StagingPartial", !["B"] = "StagingPartial"]',
                    ),
                ),
            ),
            (
                "m6-commit-on-single-healthy-boot",
                "InvTrialThresholdAndUniqueBoots",
                (
                    ("    /\\ Cardinality(EffectiveCredits) >= ThresholdK", "    /\\ Cardinality(EffectiveCredits) >= 1"),
                ),
            ),
            (
                "m6-launch-operational-during-floor-pending",
                "InvFloorPendingAndMonotonicity",
                (
                    (
                        '    /\\ phase \\in {"Idle", "Committed", "RolledBack"}',
                        '    /\\ phase \\in {"Idle", "FloorPending", "Committed", "RolledBack"}',
                    ),
                ),
            ),
            (
                "m6-lost-nv-reply-double-advances-floor",
                "InvFloorPendingAndMonotonicity",
                (
                    (
                        '    /\\ nvReplyLost\'      = FALSE\n    /\\ inLoaderPreSep\'   = FALSE',
                        '    /\\ nvReplyLost\'      = FALSE\n    /\\ nvIncrCalls\'      = IF nvReplyLost THEN nvIncrCalls + 1 ELSE nvIncrCalls\n    /\\ inLoaderPreSep\'   = FALSE',
                    ),
                    (
                        "                   coldFloor, nvFloor, nvIncrCalls, lastNvWriter, grantSpent,",
                        "                   coldFloor, nvFloor, lastNvWriter, grantSpent,",
                    ),
                ),
            ),
            (
                "m6-post-separator-nv-increment",
                "InvFloorPendingAndMonotonicity",
                (
                    (
                        '    /\\ phase \\in {"FloorPending", "Committed"} /\\ inLoaderPreSep /\\ nvFloor < coldFloor',
                        '    /\\ phase \\in {"Idle", "FloorPending", "Committed"} /\\ nvFloor <= coldFloor',
                    ),
                ),
            ),
            (
                "m6-rollback-rewinds-spent-grant",
                "InvSpentGrantSurvivesRollback",
                (
                    (
                        '    /\\ phase\'             = "RolledBack"\n'
                        "    /\\ trialDisqualified' = TRUE\n"
                        '    /\\ opBootSlot\'        = "None"\n'
                        "    /\\ UNCHANGED <<committedSlot, slotState, attemptsUsed, usedBootIds,\n"
                        "                   coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,\n"
                        "                   inLoaderPreSep, grantSpent, grantUseCount, fallbackEligible,\n"
                        "                   recoveryReaderPinned, writeGen, lastWrite, writesDone>>",
                        '    /\\ phase\'             = "RolledBack"\n'
                        "    /\\ trialDisqualified' = TRUE\n"
                        '    /\\ opBootSlot\'        = "None"\n'
                        "    /\\ grantSpent'        = FALSE\n"
                        "    /\\ UNCHANGED <<committedSlot, slotState, attemptsUsed, usedBootIds,\n"
                        "                   coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,\n"
                        "                   inLoaderPreSep, grantUseCount, fallbackEligible,\n"
                        "                   recoveryReaderPinned, writeGen, lastWrite, writesDone>>",
                    ),
                ),
            ),
            (
                "m6-migrate-without-recovery-reader",
                "InvMigrationAndWriterFence",
                (
                    (
                        "    /\\ ~fallbackEligible /\\ recoveryReaderPinned /\\ writeGen = 1",
                        "    /\\ ~fallbackEligible /\\ writeGen = 1",
                    ),
                ),
            ),
            (
                "m6-stale-gen1-writer-after-migration",
                "InvMigrationAndWriterFence",
                (
                    ("    /\\ writesDone < 2\n    /\\ g = writeGen", "    /\\ writesDone < 2\n    /\\ TRUE"),
                ),
            ),
        ),
    },
    "M10": {
        "stem": "M10_missions",
        "due_gate": "G3",
        "owner": "AGT.18",
        "bounds": {"TargetHeads": [1, 2], "CandidateVersions": [0, 1, 2], "Obligations": [0, 1]},
        "invariants": (
            "TypeOK",
            "InvPlanGrantsNoAuthority",
            "InvSealRevokesWritableAliases",
            "InvVerifierCoversFullHistoryAndPredicates",
            "InvSuccessMatchesFreshCheckedPublication",
        ),
        "actions": (
            "SynthesizePlan",
            "GrantAuthority",
            "ProposerEditValid",
            "ProposerTamperCandidate",
            "ProposerSelfCheckOrForge",
            "RecordProhibitedEffect",
            "UndoForbiddenWrite",
            "SpawnHelperObligation",
            "ResolveHelperObligation",
            "MoveTargetHead",
            "FenceAndSealCandidate",
            "StartIndependentVerify",
            "IssueVerificationCert",
            "RejectVerification",
            "PublishWithCas",
            "SafeStopOnConflictOrReject",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G3 model M10 is verified directly by standalone TLC 2.19 + planted .tla mutants.",
        "mutants": (
            (
                "m10-typeok-target-overflow",
                "TypeOK",
                (
                    ("    /\\ targetHead' = 2", "    /\\ targetHead' = 3"),
                ),
            ),
            (
                "m10-plan-grants-edit-authority",
                "InvPlanGrantsNoAuthority",
                (
                    (
                        '    /\\ missionState = "Active" /\\ authorityHeld /\\ candWritable /\\ candVer = 0',
                        '    /\\ missionState = "Active" /\\ planSynthesized /\\ candWritable /\\ candVer = 0',
                    ),
                ),
            ),
            (
                "m10-post-fence-tamper-alias-left-open",
                "InvSealRevokesWritableAliases",
                (
                    (
                        "    /\\ candWritable' = FALSE\n    /\\ fencedAt'     = candVer",
                        "    /\\ candWritable' = TRUE\n    /\\ fencedAt'     = candVer",
                    ),
                ),
            ),
            (
                "m10-undone-forbidden-write-passes-verify",
                "InvVerifierCoversFullHistoryAndPredicates",
                (
                    (
                        '    /\\ ~prohibitedEffect /\\ openObligations = 0\n    /\\ verifyState\' = "CertIssued"',
                        '    /\\ (~prohibitedEffect \\/ prohibitedUndone) /\\ openObligations = 0\n    /\\ verifyState\' = "CertIssued"',
                    ),
                ),
            ),
            (
                "m10-open-obligation-passes-verify",
                "InvVerifierCoversFullHistoryAndPredicates",
                (
                    (
                        '    /\\ ~prohibitedEffect /\\ openObligations = 0\n    /\\ verifyState\' = "CertIssued"',
                        '    /\\ ~prohibitedEffect\n    /\\ verifyState\' = "CertIssued"',
                    ),
                ),
            ),
            (
                "m10-stale-cert-publishes-after-target-move",
                "InvSuccessMatchesFreshCheckedPublication",
                (
                    (
                        "    /\\ ~candWritable /\\ candVer = cert.candVer\n    /\\ targetHead = cert.targetHead",
                        "    /\\ ~candWritable /\\ candVer = cert.candVer",
                    ),
                ),
            ),
            (
                "m10-self-check-bypasses-independent-verifier",
                "InvSuccessMatchesFreshCheckedPublication",
                (
                    (
                        "    /\\ cert.valid /\\ ~cert.consumed /\\ ~published\n    /\\ ~candWritable /\\ candVer = cert.candVer\n    /\\ targetHead = cert.targetHead",
                        "    /\\ (cert.valid \\/ selfCheckPassed) /\\ ~cert.consumed /\\ ~published",
                    ),
                ),
            ),
        ),
    },
    "M14": {
        "stem": "M14_pool_admission",
        "due_gate": "G3",
        "owner": "RUN.13",
        "bounds": {"Actors": ["P", "A", "B"], "Incarnations": [1, 2], "BudgetTotal": 12, "PrimaryReserve": 4},
        "invariants": (
            "TypeOK",
            "InvSingleVerifiedPublication",
            "InvNoPostFenceOrCancelledPublication",
            "InvBudgetConservationAndPrimaryReserve",
            "InvGraphRootRequiresCheckedChildren",
        ),
        "properties": ("LivenessPoolProgress",),
        "actions": (
            "AdmitRemoteWorker",
            "AdmitPrimaryLocal",
            "VerifyAttempt",
            "RebootWorker",
            "AdvanceTargetGen",
            "AdvancePolicyGen",
            "CancelJob",
            "FenceStaleWorker",
            "PublishAtomic",
            "CrashPrimary",
            "RecoverPrimary",
            "DeliverOrReconcilePubAck",
            "CheckChild2",
            "CommitGraphRoot",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G3 model M14 is verified directly by standalone TLC 2.19 (safety + temporal liveness) + planted .tla mutants.",
        "mutants": (
            (
                "m14-typeok-target-overflow",
                "TypeOK",
                (
                    ("    /\\ targetGen' = 2", "    /\\ targetGen' = 3"),
                ),
            ),
            (
                "m14-second-winner-double-publishes",
                "InvSingleVerifiedPublication",
                (
                    ('    /\\ winner = "None"\n    /\\ ~jobCancelled', "    /\\ ~jobCancelled"),
                ),
            ),
            (
                "m14-publish-fenced-rebooted-worker",
                "InvNoPostFenceOrCancelledPublication",
                (
                    ("    /\\ (a \\in Workers => attemptInc[a] = workerInc[a])", "    /\\ TRUE"),
                ),
            ),
            (
                "m14-publish-after-cancel",
                "InvNoPostFenceOrCancelledPublication",
                (
                    ('    /\\ winner = "None"\n    /\\ ~jobCancelled', '    /\\ winner = "None"'),
                ),
            ),
            (
                "m14-worker-admit-leaks-budget-conservation",
                "InvBudgetConservationAndPrimaryReserve",
                (
                    (
                        "    /\\ budgetAvail'      = budgetAvail - AttemptCost\n"
                        "    /\\ escrow'           = [escrow EXCEPT ![w] = AttemptCost]",
                        "    /\\ budgetAvail'      = budgetAvail\n"
                        "    /\\ escrow'           = [escrow EXCEPT ![w] = AttemptCost]",
                    ),
                ),
            ),
            (
                "m14-commit-root-missing-child2",
                "InvGraphRootRequiresCheckedChildren",
                (
                    (
                        '    /\\ winner # "None" /\\ pubAckDelivered /\\ child2Checked /\\ ~jobCancelled',
                        '    /\\ winner # "None" /\\ pubAckDelivered /\\ ~jobCancelled',
                    ),
                ),
            ),
            (
                "m14-lost-ack-never-reconciles-stalls",
                "Temporal",
                (
                    (
                        "    /\\ pubAckDelivered' = TRUE\n    /\\ pubAckLost'      = FALSE",
                        "    /\\ pubAckDelivered' = IF pubAckLost THEN FALSE ELSE TRUE\n    /\\ pubAckLost'      = pubAckLost",
                    ),
                ),
            ),
        ),
    },
    "M15": {
        "stem": "M15_decision_memory",
        "due_gate": "G3",
        "owner": "AGT.10",
        "bounds": {"Readers": ["Public", "Priv"], "Branches": ["b1", "b2"], "Revisions": ["r1", "r2"], "FenceGens": [1, 2]},
        "invariants": (
            "TypeOK",
            "InvScopeBeforeSelection",
            "InvNoPostFenceDisclosureAndRestore",
            "InvOriginDedupAndBoundVerification",
        ),
        "actions": (
            "PrivReaderAccessHidden",
            "IngestDerivativeCopy",
            "LookupOrderedPublic",
            "CacheSelectedPublic",
            "EnqueuePublic",
            "DeliverPublicAtomic",
            "DiscardStalePipeline",
            "RevokeR1",
            "RestoreOldBackup",
            "MutateSubject",
            "VerifyMemoryAnswer",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G3 model M15 is verified directly by standalone TLC 2.19 + planted .tla mutants.",
        "mutants": (
            (
                "m15-typeok-count-overflow",
                "TypeOK",
                (
                    ("    /\\ visibleCount'  = ExpectedPublicCount(r1Revoked)", "    /\\ visibleCount'  = 4"),
                ),
            ),
            (
                "m15-late-filtering-hidden-alters-selection",
                "InvScopeBeforeSelection",
                (
                    (
                        "    /\\ selectedTop'   = ExpectedPublicTop(r1Revoked)\n"
                        "    /\\ visibleCount'  = ExpectedPublicCount(r1Revoked)",
                        '    /\\ selectedTop\'   = IF hiddenPresent THEN "None" ELSE ExpectedPublicTop(r1Revoked)\n'
                        "    /\\ visibleCount'  = ExpectedPublicCount(r1Revoked) + (IF hiddenPresent THEN 1 ELSE 0)",
                    ),
                ),
            ),
            (
                "m15-lookup-only-revocation-delivers-stale-r1",
                "InvNoPostFenceDisclosureAndRestore",
                (
                    (
                        '    /\\ pipelineStage = "Enqueued"\n    /\\ queryGen = fenceGen\n    /\\ ~(selectedTop = "r1" /\\ r1Revoked)',
                        '    /\\ pipelineStage = "Enqueued"',
                    ),
                ),
            ),
            (
                "m15-old-backup-restore-resurrects-r1",
                "InvNoPostFenceDisclosureAndRestore",
                (
                    (
                        "    /\\ r1Revoked'      = (tombstoneGen = 2)\n    /\\ fenceGen'       = tombstoneGen",
                        "    /\\ r1Revoked'      = FALSE\n    /\\ fenceGen'       = 1",
                    ),
                ),
            ),
            (
                "m15-derivative-copy-double-counts-origin",
                "InvOriginDedupAndBoundVerification",
                (
                    (
                        "    /\\ originContribCount' = originContribCount",
                        "    /\\ originContribCount' = originContribCount + 1",
                    ),
                ),
            ),
            (
                "m15-copied-hash-verifies-changed-subject",
                "InvOriginDedupAndBoundVerification",
                (
                    (
                        '    /\\ IF subjectState = "Subj1Clean" /\\ ~r1Revoked',
                        "    /\\ IF ~r1Revoked",
                    ),
                ),
            ),
            (
                "m15-verify-succeeds-after-source-revoked",
                "InvOriginDedupAndBoundVerification",
                (
                    (
                        '    /\\ IF subjectState = "Subj1Clean" /\\ ~r1Revoked',
                        '    /\\ IF subjectState = "Subj1Clean"',
                    ),
                ),
            ),
        ),
    },
    # --- G4 models (2) ---
    "M11": {
        "stem": "M11_noninterference",
        "due_gate": "G4",
        "owner": "SEC.15",
        "bounds": {"Copies": [1, 2], "BudgetPerPartition": 10, "MaxPrivateAttempts": 2},
        "invariants": (
            "TypeOK",
            "InvPublicTraceNoninterference",
            "InvPublicDrainBeforePrivateBind",
            "InvNoProbeReactivationAfterBind",
        ),
        "actions": (
            "PublicEmitKitAndProbe",
            "PublicResolveProbe",
            "PublicFenceProbe",
            "SealPublicBarrierAndImport",
            "BindPrivateRoot",
            "PrivateStepFixable",
            "PrivateRetryMissingAsset",
            "PrivateReleaseDepotCopy",
            "CrashAndRestartCopy",
            "ScheduledPublicJob2",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G4 model M11 (two-copy relational noninterference) is verified directly by standalone TLC 2.19 + planted .tla mutants.",
        "mutants": (
            (
                "m11-typeok-attempts-overflow",
                "TypeOK",
                (
                    (
                        "    /\\ privAttempts' = [privAttempts EXCEPT ![c] = @ + 1]\n"
                        '    /\\ privOutcome\'  = [privOutcome EXCEPT ![c] = IF privAttempts[c] + 1 = 2 THEN "LocalRefusal" ELSE "None"]',
                        "    /\\ privAttempts' = [privAttempts EXCEPT ![c] = @ + 3]\n"
                        '    /\\ privOutcome\'  = [privOutcome EXCEPT ![c] = IF privAttempts[c] + 1 = 2 THEN "LocalRefusal" ELSE "None"]',
                    ),
                ),
            ),
            (
                "m11-private-failure-triggers-public-retry",
                "InvPublicTraceNoninterference",
                (
                    (
                        '    /\\ privOutcome\'  = [privOutcome EXCEPT ![c] = IF privAttempts[c] + 1 = 2 THEN "LocalRefusal" ELSE "None"]\n'
                        "    /\\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,",
                        '    /\\ privOutcome\'  = [privOutcome EXCEPT ![c] = IF privAttempts[c] + 1 = 2 THEN "LocalRefusal" ELSE "None"]\n'
                        '    /\\ pubTrace\'     = [pubTrace EXCEPT ![c] = Append(@, [ev |-> "PubKit", rem |-> pubBudget[c], live |-> pubDepotLive[c]])]\n'
                        "    /\\ UNCHANGED <<pubBudget, pubDepotLive, probeState, publicDrained,",
                    ),
                ),
            ),
            (
                "m11-shared-budget-debit-leaks-to-pubjob2",
                "InvPublicTraceNoninterference",
                (
                    (
                        "    /\\ privBudget'   = [privBudget EXCEPT ![c] = @ - 2]\n"
                        "    /\\ privAttempts' = [privAttempts EXCEPT ![c] = @ + 1]\n"
                        '    /\\ privOutcome\'  = [privOutcome EXCEPT ![c] = IF privAttempts[c] + 1 = 2 THEN "LocalRefusal" ELSE "None"]\n'
                        "    /\\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,",
                        "    /\\ privBudget'   = [privBudget EXCEPT ![c] = @ - 2]\n"
                        "    /\\ pubBudget'    = [pubBudget EXCEPT ![c] = @ - 1]\n"
                        "    /\\ privAttempts' = [privAttempts EXCEPT ![c] = @ + 1]\n"
                        '    /\\ privOutcome\'  = [privOutcome EXCEPT ![c] = IF privAttempts[c] + 1 = 2 THEN "LocalRefusal" ELSE "None"]\n'
                        "    /\\ UNCHANGED <<pubTrace, pubDepotLive, probeState, publicDrained,",
                    ),
                ),
            ),
            (
                "m11-shared-depot-gc-leaks-to-pubjob2",
                "InvPublicTraceNoninterference",
                (
                    (
                        "    /\\ privDepotPinned' = [privDepotPinned EXCEPT ![c] = FALSE]\n"
                        "    /\\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,",
                        "    /\\ privDepotPinned' = [privDepotPinned EXCEPT ![c] = FALSE]\n"
                        "    /\\ pubDepotLive'    = [pubDepotLive EXCEPT ![c] = IF c = 2 THEN FALSE ELSE @]\n"
                        "    /\\ UNCHANGED <<pubTrace, pubBudget, probeState, publicDrained,",
                    ),
                ),
            ),
            (
                "m11-bind-private-before-probe-drain",
                "InvPublicDrainBeforePrivateBind",
                (
                    (
                        '    /\\ publicDrained[c] /\\ importBarrierSealed[c]\n    /\\ probeState[c] \\in {"Resolved", "Fenced"}',
                        '    /\\ probeState[c] \\in {"Pending", "Resolved", "Fenced"}',
                    ),
                ),
            ),
            (
                "m11-crash-reactivates-fenced-probe",
                "InvNoProbeReactivationAfterBind",
                (
                    (
                        "    /\\ privCrashed' = [privCrashed EXCEPT ![c] = TRUE]\n"
                        "    /\\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,",
                        "    /\\ privCrashed' = [privCrashed EXCEPT ![c] = TRUE]\n"
                        '    /\\ probeState\'  = [probeState EXCEPT ![c] = "Pending"]\n'
                        "    /\\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, publicDrained,",
                    ),
                ),
            ),
        ),
    },
    "M12": {
        "stem": "M12_shared_work",
        "due_gate": "G4",
        "owner": "RUN.12",
        "bounds": {"Waiters": [1, 2], "FundingModes": ["Independent", "MissionCofund"], "QuantumCost": 4},
        "invariants": (
            "TypeOK",
            "InvOneChargeAndEscrowConservation",
            "InvPerWaiterAuthAndDomain",
            "InvNoPrematureRecycle",
        ),
        "actions": (
            "AdmitWaiter",
            "LaunchSharedByW1",
            "CoalesceW2",
            "RunIsolatedW2",
            "CompleteSharedWork",
            "FailSharedWork",
            "DeliverSharedResult",
            "CancelWaiter",
            "RevokeWaiter",
            "FinishDrain",
            "RecycleBuffer",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G4 model M12 is verified directly by standalone TLC 2.19 + planted .tla mutants.",
        "mutants": (
            (
                "m12-typeok-bufgen-overflow",
                "TypeOK",
                (
                    ("    /\\ bufGen'    = 2", "    /\\ bufGen'    = 3"),
                ),
            ),
            (
                "m12-coalesce-double-charges-physical-unit",
                "InvOneChargeAndEscrowConservation",
                (
                    (
                        '    /\\ waiterState\'    = [waiterState EXCEPT ![2] = "Joined"]\n'
                        "    /\\ liveWaiterPins' = liveWaiterPins \\cup {2}\n"
                        "    /\\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, authEpoch, waiterEscrow,\n"
                        "                   commonReserve, physState, physCharge, settledCost, bufGen,",
                        '    /\\ waiterState\'    = [waiterState EXCEPT ![2] = "Joined"]\n'
                        "    /\\ liveWaiterPins' = liveWaiterPins \\cup {2}\n"
                        "    /\\ physCharge'     = physCharge + 1\n"
                        "    /\\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, authEpoch, waiterEscrow,\n"
                        "                   commonReserve, physState, settledCost, bufGen,",
                    ),
                ),
            ),
            (
                "m12-coalesce-across-mismatched-domain-closure",
                "InvPerWaiterAuthAndDomain",
                (
                    (
                        '    /\\ waiterState[2] = "Escrowed" /\\ authEpoch[2] = 1\n    /\\ w2SameScopeAndClosure',
                        '    /\\ waiterState[2] = "Escrowed" /\\ authEpoch[2] = 1',
                    ),
                ),
            ),
            (
                "m12-deliver-to-revoked-waiter",
                "InvPerWaiterAuthAndDomain",
                (
                    (
                        '    /\\ waiterState[w] = "Joined" /\\ w \\in liveWaiterPins\n    /\\ authEpoch[w] = 1',
                        '    /\\ waiterState[w] \\in {"Joined", "Revoked"}',
                    ),
                ),
            ),
            (
                "m12-recycle-before-device-drain",
                "InvNoPrematureRecycle",
                (
                    (
                        "    /\\ liveWaiterPins = {} /\\ ~deviceInFlight /\\ bufGen = 1",
                        "    /\\ liveWaiterPins = {} /\\ bufGen = 1",
                    ),
                ),
            ),
            (
                "m12-recycle-while-waiter-pin-live",
                "InvNoPrematureRecycle",
                (
                    (
                        "    /\\ liveWaiterPins = {} /\\ ~deviceInFlight /\\ bufGen = 1",
                        "    /\\ ~deviceInFlight /\\ bufGen = 1",
                    ),
                ),
            ),
        ),
    },
    # --- G5 model (1) ---
    "M13": {
        "stem": "M13_portable_authority",
        "due_gate": "G5",
        "owner": "NET.14",
        "bounds": {"Peers": [1, 2, 3], "Terms": [1, 2], "TotalBudget": 10, "EffectCost": 4},
        "invariants": (
            "TypeOK",
            "InvSingleCommittedPrefix",
            "InvOneSpendAndGenerationOrder",
            "InvEscrowConservation",
        ),
        "properties": ("LivenessMajorityRecovery",),
        "actions": (
            "AdmitAndCommitE1",
            "DispatchE1AtBroker",
            "ConfirmE1Reply",
            "IsolatePeer1",
            "ElectTerm2Majority",
            "InstallBrokerFenceG2",
            "RejoinStalePeer1",
            "DelayedOldSenderE1",
            "ReconcileUnknownE1AtBroker",
            "AdmitAndCommitE2",
            "DispatchAndConfirmE2",
        ),
        "python_twin": "tlc_primary",
        "python_note": "G5 model M13 is verified directly by standalone TLC 2.19 (safety + temporal liveness) + planted .tla mutants.",
        "mutants": (
            (
                "m13-typeok-term-overflow",
                "TypeOK",
                (
                    (
                        "    /\\ currentTerm' = [currentTerm EXCEPT ![2] = 2, ![3] = 2]",
                        "    /\\ currentTerm' = [currentTerm EXCEPT ![2] = 3, ![3] = 3]",
                    ),
                ),
            ),
            (
                "m13-lagging-peer-elected-loses-committed-prefix",
                "InvSingleCommittedPrefix",
                (
                    (
                        '    /\\ (logSlot1[OtherSurvivor(c)] # "None" => logSlot1[c] # "None")',
                        "    /\\ TRUE",
                    ),
                ),
            ),
            (
                "m13-generation-scoped-key-allows-duplicate-e1",
                "InvOneSpendAndGenerationOrder",
                (
                    ('    /\\ IF "e1" \\in brokerSeenIds', "    /\\ IF FALSE"),
                ),
            ),
            (
                "m13-unfenced-old-sender-duplicates-e1",
                "InvOneSpendAndGenerationOrder",
                (
                    ('    /\\ IF 1 >= brokerFenceGen /\\ "e1" \\notin brokerSeenIds', "    /\\ IF TRUE"),
                ),
            ),
            (
                "m13-takeover-acts-before-broker-fence",
                "InvOneSpendAndGenerationOrder",
                (
                    (
                        "    /\\ leaderOf[2] \\in Survivors /\\ peerUp[2] /\\ peerUp[3] /\\ brokerFenceGen = 2",
                        "    /\\ leaderOf[2] \\in Survivors /\\ peerUp[2] /\\ peerUp[3]",
                    ),
                ),
            ),
            (
                "m13-takeover-frees-unsettled-escrow",
                "InvEscrowConservation",
                (
                    (
                        "    /\\ brokerFenceGen' = 2\n"
                        "    /\\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,\n"
                        "                   logSlot1, committedSlot1, brokerSeenIds, availBudget,\n"
                        "                   escrowE1, escrowE2, spentTotal, e1Status, e1Dispatches,",
                        "    /\\ brokerFenceGen' = 2\n"
                        "    /\\ availBudget'    = TotalBudget\n"
                        "    /\\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,\n"
                        "                   logSlot1, committedSlot1, brokerSeenIds,\n"
                        "                   escrowE1, escrowE2, spentTotal, e1Status, e1Dispatches,",
                    ),
                ),
            ),
            (
                "m13-broker-fence-never-installs-livelocks",
                "Temporal",
                (
                    (
                        '    /\\ committedSlot2\' = "FenceG2"\n    /\\ brokerFenceGen\' = 2',
                        '    /\\ committedSlot2\' = "FenceG2"\n    /\\ brokerFenceGen\' = 1',
                    ),
                ),
            ),
        ),
    },
}

G0_STANDALONE_MODELS = ("M1", "M2")
G1_STANDALONE_MODELS = ("M3", "M4", "M5", "M17", "M18", "M19", "M20", "M22")
G2_STANDALONE_MODELS = ("M8", "M9", "M16", "M21")
G3_STANDALONE_MODELS = ("M6", "M10", "M14", "M15")
G4_STANDALONE_MODELS = ("M11", "M12")
G5_STANDALONE_MODELS = ("M13",)
G2_TO_G5_STANDALONE_MODELS = (
    G2_STANDALONE_MODELS + G3_STANDALONE_MODELS + G4_STANDALONE_MODELS + G5_STANDALONE_MODELS
)
ALL_STANDALONE_MODELS = G0_STANDALONE_MODELS + G1_STANDALONE_MODELS + G2_TO_G5_STANDALONE_MODELS

_CFG_KEYWORDS = frozenset(
    {
        "SPECIFICATION",
        "INIT",
        "NEXT",
        "CONSTANTS",
        "CONSTANT",
        "INVARIANTS",
        "INVARIANT",
        "PROPERTIES",
        "PROPERTY",
        "SYMMETRY",
        "CONSTRAINT",
        "CONSTRAINTS",
        "ACTION_CONSTRAINT",
        "ACTION_CONSTRAINTS",
        "CHECK_DEADLOCK",
        "VIEW",
        "ALIAS",
        "POSTCONDITION",
    }
)


def strip_tla_comments(text):
    """Remove TLA+ block (* ... *) and line \\* ... comments safely."""
    no_block = re.sub(r"\(\*.*?\*\)", " ", text, flags=re.DOTALL)
    return re.sub(r"\\\*[^\n]*", "", no_block)


def parse_cfg_directives(cfg_text):
    """Parse uncommented TLC .cfg INVARIANTS, PROPERTIES, and SPECIFICATION tokens."""
    cleaned = strip_tla_comments(cfg_text)
    invariants = set()
    properties = set()
    specs = []
    section = None
    for tok in cleaned.split():
        if tok in _CFG_KEYWORDS:
            section = tok
            continue
        if section in ("INVARIANTS", "INVARIANT"):
            invariants.add(tok)
        elif section in ("PROPERTIES", "PROPERTY"):
            properties.add(tok)
        elif section in ("SPECIFICATION", "INIT", "NEXT"):
            specs.append((section, tok))
    return {"invariants": invariants, "properties": properties, "specs": specs}


def apply_tla_mutant(source_text, replacements):
    """Apply exact single-occurrence .tla source replacements; fail closed if any miss."""
    mutated = source_text
    for old, new in replacements:
        count = mutated.count(old)
        if count != 1:
            raise Invalid(f"mutant snippet matched {count} times (expected 1)")
        mutated = mutated.replace(old, new, 1)
    if mutated == source_text:
        raise Invalid("mutant produced identical TLA+ text")
    return mutated


def parse_standalone_tlc(log, code, module_name, *, expect_coverage=True, expect_temporal=False):
    """Parse TLC 2.19 -tool output for standalone search, invariant (12), deadlock (11), or temporal (13)."""
    if code is None or (code == 0 and not log.strip()):
        return dict(status="did-not-run", reason="empty or timed-out TLC transcript")
    if code not in (0, 11, 12, 13):
        raise Invalid(f"TLC exited with unexpected error code {code}")
    messages = re.findall(
        r"(?ms)^@!@!@STARTMSG (\d+):(\d+) @!@!@\n(.*?)\n@!@!@ENDMSG \1 @!@!@$", log
    )
    if (
        len(messages) != log.count("@!@!@STARTMSG")
        or len(messages) != log.count("@!@!@ENDMSG")
        or not messages
        or not log.rstrip().endswith("@!@!@ENDMSG 2186 @!@!@")
    ):
        raise Invalid("incomplete or malformed TLC tool transcript")
    codes = [int(num) for num, _, _ in messages]
    if codes[-1] != 2186 or codes.count(2186) != 1:
        raise Invalid("missing unique TLC completion marker 2186")
    if log.splitlines().count(f"Semantic processing of module {module_name}") != 1:
        raise Invalid(f"foreign or missing module {module_name}")

    def first_msg(key):
        for num, _, body in messages:
            if int(num) == key:
                return body
        return None

    version = first_msg(2262)
    init_msg = first_msg(2190)
    stats_msg = first_msg(2199)
    depth_msg = first_msg(2194)
    if (
        version != "TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)"
        or not init_msg
        or not init_msg.startswith("Finished computing initial states: ")
        or not stats_msg
        or (code != 13 and not depth_msg)
    ):
        raise Invalid("unexpected TLC version, initialization, or summary")
    stats = re.fullmatch(
        r"(\d+) states generated, (\d+) distinct states found, (\d+) states left on queue\.",
        stats_msg,
    )
    if not stats:
        raise Invalid("malformed TLC state count")
    generated, distinct, queued = map(int, stats.groups())
    depth = None
    if depth_msg is not None:
        depth_m = re.fullmatch(r"The depth of the complete state graph search is (\d+)\.", depth_msg)
        if not depth_m:
            raise Invalid("malformed TLC search depth")
        depth = int(depth_m.group(1))
        if not (1 <= depth <= distinct <= generated):
            raise Invalid("vacuous or inconsistent TLC state counts")
    else:
        if not (1 <= distinct <= generated):
            raise Invalid("vacuous or inconsistent TLC state counts")
        for num, _, body in reversed(messages):
            if int(num) == 2200:
                m_prog = re.match(r"Progress\((\d+)\)", body.strip())
                if m_prog:
                    depth = int(m_prog.group(1))
                    break

    action_coverage = {}
    checked_invariants = []
    for num, _, body in messages:
        code_num = int(num)
        if code_num in (2772, 2773):
            m_act = re.fullmatch(
                rf"<([A-Za-z0-9_]+) line \d+, col \d+ to line \d+, col \d+ of module {re.escape(module_name)}>: (\d+):(\d+)",
                body.strip(),
            )
            if m_act:
                action_coverage[m_act.group(1)] = {
                    "distinct": int(m_act.group(2)),
                    "total": int(m_act.group(3)),
                }
        elif code_num == 2774:
            m_inv = re.fullmatch(
                rf"<([A-Za-z0-9_]+) line \d+, col \d+ to line \d+, col \d+ of module {re.escape(module_name)}>",
                body.strip(),
            )
            if m_inv:
                checked_invariants.append(m_inv.group(1))

    if expect_coverage and not action_coverage:
        raise Invalid("expected TLC action coverage (-coverage 1) but none observed")

    temporal_started = first_msg(2192)
    temporal_finished = first_msg(2267)
    temporal_checked = bool(
        temporal_started
        and "temporal properties" in temporal_started
        and temporal_finished
        and temporal_finished.startswith("Finished checking temporal properties")
    )

    if code == 0:
        sev_errors = [int(n) for n, sev, _ in messages if sev != "0" and n != "2217"]
        done_msg = first_msg(2193)
        if (
            sev_errors
            or queued != 0
            or not done_msg
            or not done_msg.startswith("Model checking completed. No error has been found.")
        ):
            raise Invalid("TLC exit 0 without clean completion or zero queue")
        if expect_temporal and not temporal_checked:
            raise Invalid("expected TLC temporal liveness checking (2192/2267) but none observed")
        return {
            "status": "passed",
            "exit": 0,
            "generated": generated,
            "distinct": distinct,
            "depth": depth,
            "queued": queued,
            "temporal_checked": temporal_checked,
            "violated_invariant": None,
            "counterexample_states": 0,
            "action_coverage": action_coverage,
            "checked_invariants": checked_invariants,
        }

    if code == 12:
        viol_msgs = [body for num, sev, body in messages if int(num) == 2110 and sev == "1"]
        if not viol_msgs:
            raise Invalid("TLC exit 12 without invariant violation message 2110")
        m_viol = re.fullmatch(r"Invariant ([A-Za-z0-9_]+) is violated\.", viol_msgs[0].strip())
        if not m_viol:
            raise Invalid(f"unrecognized TLC invariant violation line: {viol_msgs[0]!r}")
        ce_states = sum(1 for num, _, _ in messages if int(num) == 2217)
        if ce_states < 1:
            raise Invalid("TLC invariant violation missing counterexample trace (2217)")
        return {
            "status": "violated",
            "exit": 12,
            "generated": generated,
            "distinct": distinct,
            "depth": depth,
            "queued": queued,
            "temporal_checked": temporal_checked,
            "violated_invariant": m_viol.group(1),
            "counterexample_states": ce_states,
            "action_coverage": action_coverage,
            "checked_invariants": checked_invariants,
        }

    if code == 13:
        temp_msgs = [body for num, sev, body in messages if int(num) == 2116 and sev == "1"]
        if not temp_msgs or temp_msgs[0].strip() != "Temporal properties were violated.":
            raise Invalid("TLC exit 13 without temporal violation message 2116")
        ce_states = sum(1 for num, _, _ in messages if int(num) == 2217)
        has_lasso = any(int(num) in (2218, 2264) for num, _, _ in messages)
        if ce_states < 1 or not has_lasso:
            raise Invalid("TLC temporal violation missing counterexample trace (2217/2218)")
        return {
            "status": "temporal_violated",
            "exit": 13,
            "generated": generated,
            "distinct": distinct,
            "depth": depth,
            "queued": queued,
            "temporal_checked": temporal_checked,
            "violated_invariant": "Temporal",
            "counterexample_states": ce_states,
            "action_coverage": action_coverage,
            "checked_invariants": checked_invariants,
        }

    # code == 11 (deadlock)
    dl_msg = first_msg(2114)
    if dl_msg != "Deadlock reached.":
        raise Invalid("TLC exit 11 without Deadlock reached message 2114")
    return {
        "status": "deadlock",
        "exit": 11,
        "generated": generated,
        "distinct": distinct,
        "depth": depth,
        "queued": queued,
        "temporal_checked": temporal_checked,
        "violated_invariant": None,
        "counterexample_states": sum(1 for num, _, _ in messages if int(num) == 2217),
        "action_coverage": action_coverage,
        "checked_invariants": checked_invariants,
    }


def _git_tree():
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD^{tree}"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unbound"
    except OSError:
        return "unbound"


def _run_tlc_process(
    work, java, jar_bytes, stem, tla_bytes, cfg_bytes, *, coverage, timeout_s, xmx="512m", expect_temporal=False
):
    work.mkdir(parents=True, exist_ok=True)
    inputs = {f"{stem}.tla": tla_bytes, f"{stem}.cfg": cfg_bytes, "tla2tools.jar": jar_bytes}
    for name, data in inputs.items():
        with (work / name).open("xb") as out:
            out.write(data)
    command = [
        java, "-Djava.io.tmpdir=.", "-XX:+UseParallelGC", "-XX:ActiveProcessorCount=2",
        f"-Xmx{xmx}", "-jar", "tla2tools.jar", "-workers", "1", "-tool",
    ]
    if coverage:
        command.extend(["-coverage", "1"])
    command.extend(["-seed", "17", "-fp", "0", "-config", f"{stem}.cfg", f"{stem}.tla"])
    try:
        proc = subprocess.run(
            command, cwd=work, env={"HOME": str(work), "LANG": "C"},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout_s, check=False,
        )
        code, raw_log = proc.returncode, proc.stdout
    except subprocess.TimeoutExpired as exc:
        code, raw_log = None, exc.stdout or b""
    except OSError:
        return dict(status="did-not-run", reason="TLC launch failed", directory=str(work), command=command)
    with (work / "tlc.log").open("xb") as out:
        out.write(raw_log)
    if any((work / name).read_bytes() != data for name, data in inputs.items()):
        raise Invalid("TLC mutated private input file")
    parsed = parse_standalone_tlc(
        raw_log.decode(errors="replace"),
        code,
        stem,
        expect_coverage=coverage and code is not None,
        expect_temporal=expect_temporal and code == 0,
    )
    parsed.update(
        directory=str(work),
        command=command,
        log_sha256=digest(raw_log),
        tla_sha256=digest(tla_bytes),
        cfg_sha256=digest(cfg_bytes),
    )
    return parsed


def _compare_with_python_twin(model_id, tlc_distinct):
    spec = STANDALONE_MODELS[model_id]
    mode = spec["python_twin"]
    if mode == "g1_exact":
        import check_lab10_g1 as lab10_g1

        py_res = lab10_g1.CHECKERS[model_id]("none")
        py_states = int(py_res["states_explored"])
        matched = py_res.get("status") == "passed" and py_states == tlc_distinct
        return {
            "mode": "exact_equal_bounds",
            "python_status": py_res.get("status"),
            "python_distinct": py_states,
            "tlc_distinct": tlc_distinct,
            "agreed": matched,
            "explanation": (
                "TLC and Python bounded BFS agree on exact reachable distinct states"
                if matched
                else f"state-count divergence: TLC={tlc_distinct} vs Python={py_states}"
            ),
        }
    if mode == "tlc_primary":
        return {
            "mode": "tlc_authoritative_no_python_twin",
            "python_status": "not_applicable",
            "python_distinct": None,
            "tlc_distinct": tlc_distinct,
            "agreed": True,
            "explanation": spec["python_note"],
        }
    return {
        "mode": "documented_bound_difference",
        "python_status": "not_equal_bounds",
        "python_distinct": None,
        "tlc_distinct": tlc_distinct,
        "agreed": True,
        "explanation": spec["python_note"],
    }


def run_model_check(
    model_id,
    jar_path,
    *,
    include_mutants=True,
    compare_python=True,
    coverage=True,
    timeout_s=300,
):
    """Run standalone TLC on one model, verify action reachability, Python parity, and .tla mutants."""
    if model_id not in STANDALONE_MODELS:
        raise Invalid(f"unknown model {model_id}")
    spec = STANDALONE_MODELS[model_id]
    stem = spec["stem"]
    tla_path = ROOT / "models" / f"{stem}.tla"
    cfg_path = ROOT / "models" / f"{stem}.cfg"
    base_replay = f"FOS_TLC_JAR=$FOS_TLC_JAR python3 -IB scripts/fos_refine.py --model {model_id}"
    java = shutil.which("java")
    if not java or not jar_path or not Path(jar_path).is_file():
        return {
            "model": model_id,
            "stem": stem,
            "due_gate": spec["due_gate"],
            "owner": spec["owner"],
            "tree": _git_tree(),
            "target": f"models/{stem}.tla",
            "embedding": "Simulated",
            "status": "did-not-run",
            "reason": "provide Java and FOS_TLC_JAR",
            "replay_cmd": base_replay,
        }
    if not tla_path.is_file() or not cfg_path.is_file():
        return {
            "model": model_id,
            "stem": stem,
            "due_gate": spec["due_gate"],
            "owner": spec["owner"],
            "tree": _git_tree(),
            "target": f"models/{stem}.tla",
            "embedding": "Simulated",
            "status": "did-not-run",
            "reason": f"missing {tla_path.name} or {cfg_path.name}",
            "replay_cmd": base_replay,
        }
    jar_bytes = Path(jar_path).read_bytes()
    ledger = (ROOT / "registries/deps.toml").read_text(encoding="utf-8")
    decision = check_tool(ledger, jar_bytes)
    tla_bytes = tla_path.read_bytes()
    cfg_bytes = cfg_path.read_bytes()
    cfg_text = cfg_bytes.decode("utf-8")
    cfg_directives = parse_cfg_directives(cfg_text)
    for inv in spec["invariants"]:
        if inv not in cfg_directives["invariants"]:
            raise Invalid(f"{cfg_path.name} missing required invariant {inv}")
    req_props = tuple(spec.get("properties", ()))
    for prop in req_props:
        if prop not in cfg_directives["properties"]:
            raise Invalid(f"{cfg_path.name} missing required temporal property {prop}")

    scratch_base = os.getenv("BIG_SCRATCH") or None
    run_id = f"tlc-{model_id.lower()}-{uuid.uuid4().hex[:8]}"
    work_root = Path(tempfile.mkdtemp(prefix=f"{run_id}-", dir=scratch_base)).resolve()
    use_xmx = "1g" if model_id in G0_STANDALONE_MODELS else "512m"
    # On M1/M2 (~1M+ states), -coverage 1 slows TLC significantly; run clean search with
    # coverage only when requested, and always run coverage on G1-G5 models.
    clean = _run_tlc_process(
        work_root / "clean",
        java,
        jar_bytes,
        stem,
        tla_bytes,
        cfg_bytes,
        coverage=coverage,
        timeout_s=timeout_s,
        xmx=use_xmx,
        expect_temporal=bool(req_props),
    )
    first_divergence = None
    unreachable_actions = []
    if clean["status"] == "did-not-run":
        return {
            "run": run_id,
            "model": model_id,
            "stem": stem,
            "due_gate": spec["due_gate"],
            "owner": spec["owner"],
            "tree": _git_tree(),
            "target": f"models/{stem}.tla",
            "embedding": "Simulated",
            "tool_decision": decision,
            "qualifies_gate_credit": decision == "decided",
            "status": "did-not-run",
            "reason": clean.get("reason", "TLC timed out"),
            "clean": clean,
            "replay_cmd": base_replay,
        }
    if clean["status"] != "passed":
        first_divergence = f"clean_model_failed:{clean['status']}:{clean.get('violated_invariant')}"
    elif coverage:
        for act in spec["actions"]:
            cov = clean["action_coverage"].get(act)
            if cov is None or cov["total"] < 1:
                unreachable_actions.append(act)
        if unreachable_actions:
            first_divergence = f"unreachable_actions:{','.join(unreachable_actions)}"

    py_cmp = None
    if first_divergence is None and compare_python:
        py_cmp = _compare_with_python_twin(model_id, clean["distinct"])
        if not py_cmp["agreed"]:
            first_divergence = f"python_tlc_divergence:{py_cmp['explanation']}"

    mutant_rows = []
    covered_invariants = set()
    if include_mutants:
        tla_text = tla_bytes.decode("utf-8")
        for mut_id, expected_inv, reps in spec["mutants"]:
            mut_text = apply_tla_mutant(tla_text, reps)
            m_res = _run_tlc_process(
                work_root / f"mutant-{mut_id}",
                java,
                jar_bytes,
                stem,
                mut_text.encode("utf-8"),
                cfg_bytes,
                coverage=False,
                timeout_s=min(timeout_s, 120),
                xmx=use_xmx,
            )
            if expected_inv == "Temporal":
                mut_ok = (
                    bool(req_props)
                    and m_res["status"] == "temporal_violated"
                    and m_res["exit"] == 13
                    and m_res.get("counterexample_states", 0) >= 1
                )
            else:
                mut_ok = (
                    m_res["status"] == "violated"
                    and m_res["exit"] == 12
                    and m_res["violated_invariant"] == expected_inv
                )
            if mut_ok:
                covered_invariants.add(expected_inv)
            elif first_divergence is None:
                first_divergence = (
                    f"mutant_failed:{mut_id}:expected={expected_inv}"
                    f":observed={m_res.get('status')}/{m_res.get('violated_invariant')}"
                )
            mutant_rows.append(
                {
                    "mutant": mut_id,
                    "expected_invariant": expected_inv,
                    "observed_status": m_res["status"],
                    "observed_exit": m_res.get("exit"),
                    "observed_violated_invariant": m_res.get("violated_invariant"),
                    "counterexample_states": m_res.get("counterexample_states", 0),
                    "mutated_tla_sha256": m_res.get("tla_sha256"),
                    "log_sha256": m_res.get("log_sha256"),
                    "passed": mut_ok,
                }
            )
        required_targets = list(spec["invariants"]) + (["Temporal"] if req_props else [])
        missing_inv_mutants = [inv for inv in required_targets if inv not in covered_invariants]
        if missing_inv_mutants and first_divergence is None:
            first_divergence = f"missing_invariant_mutants:{','.join(missing_inv_mutants)}"

    overall_status = "passed" if first_divergence is None else "failed"
    return {
        "run": run_id,
        "model": model_id,
        "stem": stem,
        "due_gate": spec["due_gate"],
        "owner": spec["owner"],
        "tree": _git_tree(),
        "target": f"models/{stem}.tla",
        "embedding": "Simulated",
        "tool_decision": decision,
        "qualifies_gate_credit": decision == "decided",
        "bounds": spec["bounds"],
        "invariants": list(spec["invariants"]),
        "inputs": {
            "tla_path": f"models/{stem}.tla",
            "tla_sha256": digest(tla_bytes),
            "cfg_path": f"models/{stem}.cfg",
            "cfg_sha256": digest(cfg_bytes),
            "jar_sha256": JAR_SHA256,
            "ledger_sha256": digest(ledger.encode("utf-8")),
        },
        "expected": {
            "clean_status": "passed",
            "unreachable_actions": [],
            "mutants_expected": len(spec["mutants"]) if include_mutants else 0,
            "python_agreed": True if compare_python else None,
        },
        "observed": {
            "clean_status": clean["status"],
            "generated": clean["generated"],
            "distinct": clean["distinct"],
            "depth": clean["depth"],
            "queued": clean["queued"],
            "unreachable_actions": unreachable_actions,
            "mutants_passed": sum(1 for r in mutant_rows if r["passed"]),
            "python_agreed": py_cmp["agreed"] if py_cmp is not None else None,
        },
        "counts": {
            "expected": 1 + len(mutant_rows),
            "passed": (1 if clean["status"] == "passed" and not unreachable_actions else 0)
            + sum(1 for r in mutant_rows if r["passed"]),
            "failed": (0 if clean["status"] == "passed" and not unreachable_actions else 1)
            + sum(1 for r in mutant_rows if not r["passed"]),
            "unrun": 0,
        },
        "clean": clean,
        "python_comparison": py_cmp,
        "mutants": mutant_rows,
        "first_divergence": first_divergence,
        "status": overall_status,
        "replay_cmd": base_replay,
    }


def verify_model_receipt(receipt, *, models_dir=None):
    """Verify a stored standalone TLC receipt against current .tla/.cfg/jar digests."""
    if not isinstance(receipt, dict):
        return {"status": "failed", "reason": "malformed_receipt"}
    model_id = receipt.get("model")
    if model_id not in STANDALONE_MODELS:
        return {"status": "failed", "reason": f"unknown_model:{model_id}"}
    spec = STANDALONE_MODELS[model_id]
    stem = spec["stem"]
    base = Path(models_dir) if models_dir is not None else (ROOT / "models")
    tla_path = base / f"{stem}.tla"
    cfg_path = base / f"{stem}.cfg"
    if not tla_path.is_file() or not cfg_path.is_file():
        return {"status": "did-not-run", "reason": "missing_model_or_cfg", "model": model_id}
    inputs = receipt.get("inputs")
    if not isinstance(inputs, dict):
        return {"status": "failed", "reason": "missing_inputs", "model": model_id}
    cur_tla = digest(tla_path.read_bytes())
    cur_cfg = digest(cfg_path.read_bytes())
    rec_jar = inputs.get("jar_sha256")
    rec_tla = inputs.get("tla_sha256")
    rec_cfg = inputs.get("cfg_sha256")
    if not isinstance(rec_jar, str) or not hmac.compare_digest(rec_jar, JAR_SHA256):
        return {"status": "failed", "reason": "stale_tool_digest", "model": model_id}
    if not isinstance(rec_tla, str) or not hmac.compare_digest(rec_tla, cur_tla):
        return {
            "status": "failed",
            "reason": "stale_model_digest",
            "model": model_id,
            "recorded_tla_sha256": rec_tla,
            "current_tla_sha256": cur_tla,
        }
    if not isinstance(rec_cfg, str) or not hmac.compare_digest(rec_cfg, cur_cfg):
        return {
            "status": "failed",
            "reason": "stale_cfg_digest",
            "model": model_id,
            "recorded_cfg_sha256": rec_cfg,
            "current_cfg_sha256": cur_cfg,
        }
    cfg_directives = parse_cfg_directives(cfg_path.read_text(encoding="utf-8"))
    for inv in spec["invariants"]:
        if inv not in cfg_directives["invariants"]:
            return {
                "status": "failed",
                "reason": f"weakened_cfg_missing_invariant:{inv}",
                "model": model_id,
            }
    for prop in tuple(spec.get("properties", ())):
        if prop not in cfg_directives["properties"]:
            return {
                "status": "failed",
                "reason": f"weakened_cfg_missing_property:{prop}",
                "model": model_id,
            }
    if receipt.get("status") != "passed":
        return {"status": "failed", "reason": "receipt_not_passed", "model": model_id}
    if receipt.get("first_divergence") is not None:
        return {"status": "failed", "reason": "receipt_has_divergence", "model": model_id}
    if "qualifies_gate_credit" in receipt and receipt.get("qualifies_gate_credit") is not True:
        return {"status": "failed", "reason": "receipt_disqualified", "model": model_id}
    obs = receipt.get("observed")
    if (
        not isinstance(obs, dict)
        or type(obs.get("queued")) is not int
        or obs["queued"] != 0
        or type(obs.get("distinct")) is not int
        or obs["distinct"] < 1
    ):
        return {"status": "failed", "reason": "incomplete_search_receipt", "model": model_id}
    if "clean_status" in obs and obs.get("clean_status") != "passed":
        return {"status": "failed", "reason": "clean_status_not_passed", "model": model_id}
    if "unreachable_actions" in obs and (
        not isinstance(obs["unreachable_actions"], list) or len(obs["unreachable_actions"]) > 0
    ):
        return {"status": "failed", "reason": "unreachable_actions_present", "model": model_id}
    if "python_agreed" in obs and obs["python_agreed"] is False:
        return {"status": "failed", "reason": "python_tlc_divergence", "model": model_id}
    if "mutants_passed" in obs:
        mp = obs["mutants_passed"]
        expected = receipt.get("expected")
        if type(mp) is not int or mp < 0:
            return {"status": "failed", "reason": "malformed_mutants_passed", "model": model_id}
        if isinstance(expected, dict) and "mutants_expected" in expected:
            me = expected["mutants_expected"]
            if type(me) is not int or mp != me:
                return {"status": "failed", "reason": "mutants_count_mismatch", "model": model_id}
    if "counts" in receipt:
        counts = receipt["counts"]
        if (
            not isinstance(counts, dict)
            or type(counts.get("failed")) is not int
            or counts["failed"] != 0
            or type(counts.get("unrun")) is not int
            or counts["unrun"] != 0
        ):
            return {"status": "failed", "reason": "nonzero_failed_or_unrun_counts", "model": model_id}
    return {
        "status": "passed",
        "model": model_id,
        "tla_sha256": cur_tla,
        "cfg_sha256": cur_cfg,
        "distinct": obs["distinct"],
        "depth": obs.get("depth"),
    }


def run_model_suite(
    model_ids,
    jar_path,
    *,
    include_mutants=True,
    compare_python=True,
    coverage=True,
    timeout_s=300,
):
    """Run independent standalone TLC model checks across a frozen list of models."""
    rows = []
    for mid in model_ids:
        # G0 models (M1/M2) have 1M+ distinct states; keep -coverage off on M1/M2 unless
        # explicitly running a single model, while keeping full -coverage 1 on all G1-G5 models.
        use_cov = coverage if mid not in G0_STANDALONE_MODELS else False
        rows.append(
            run_model_check(
                mid,
                jar_path,
                include_mutants=include_mutants,
                compare_python=compare_python,
                coverage=use_cov,
                timeout_s=timeout_s,
            )
        )
    passed = sum(1 for r in rows if r["status"] == "passed")
    failed = sum(1 for r in rows if r["status"] == "failed")
    unrun = sum(1 for r in rows if r["status"] == "did-not-run")
    if failed:
        status = "failed"
    elif unrun or not rows:
        status = "did-not-run"
    else:
        status = "passed"
    first_div = next(
        (f"{r['model']}:{r.get('first_divergence') or r.get('reason')}" for r in rows if r["status"] != "passed"),
        None,
    )
    return {
        "run": f"tlc-suite-{uuid.uuid4().hex[:8]}",
        "tree": _git_tree(),
        "target": "models/*.tla",
        "embedding": "Simulated",
        "models_requested": list(model_ids),
        "counts": {"expected": len(rows), "passed": passed, "failed": failed, "unrun": unrun},
        "first_divergence": first_div,
        "status": status,
        "models": rows,
        "replay_cmd": f"FOS_TLC_JAR=$FOS_TLC_JAR python3 -IB scripts/fos_refine.py --models {','.join(model_ids)}",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--history", type=Path)
    inputs.add_argument("--lab11", type=Path)
    inputs.add_argument("--lt0", choices=("clean", "rights", "stale"))
    inputs.add_argument("--model", choices=ALL_STANDALONE_MODELS)
    inputs.add_argument(
        "--models",
        help="Run independent standalone TLC model checks: 'g0', 'g1', 'g2', 'g3', 'g4', 'g5', 'g2-g5', 'all', or comma-separated IDs",
    )
    inputs.add_argument("--verify-receipt", type=Path)
    parser.add_argument("--jar", type=Path, default=os.getenv("FOS_TLC_JAR"))
    parser.add_argument("--no-mutants", action="store_true")
    parser.add_argument("--no-coverage", action="store_true")
    parser.add_argument("--no-compare-python", action="store_true")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    try:
        if args.verify_receipt:
            result = verify_model_receipt(read_history(args.verify_receipt))
        elif args.model:
            result = run_model_check(
                args.model,
                args.jar,
                include_mutants=not args.no_mutants,
                compare_python=not args.no_compare_python,
                coverage=not args.no_coverage,
                timeout_s=args.timeout,
            )
        elif args.models:
            raw = args.models.strip().lower()
            presets = {
                "g0": G0_STANDALONE_MODELS,
                "g1": G1_STANDALONE_MODELS,
                "g2": G2_STANDALONE_MODELS,
                "g3": G3_STANDALONE_MODELS,
                "g4": G4_STANDALONE_MODELS,
                "g5": G5_STANDALONE_MODELS,
                "g2-g5": G2_TO_G5_STANDALONE_MODELS,
                "all": ALL_STANDALONE_MODELS,
            }
            if raw in presets:
                selected = presets[raw]
            else:
                selected = tuple(tok.strip().upper() for tok in args.models.split(",") if tok.strip())
                if not selected or any(m not in STANDALONE_MODELS for m in selected):
                    raise Invalid(f"invalid --models list: {args.models!r}")
            result = run_model_suite(
                selected,
                args.jar,
                include_mutants=not args.no_mutants,
                compare_python=not args.no_compare_python,
                coverage=not args.no_coverage,
                timeout_s=args.timeout,
            )
        elif args.lt0:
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
