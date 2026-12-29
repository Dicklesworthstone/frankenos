"""GOV.09 G2 end-to-end verification (fos-6yi): bounded GenMC harnesses, the
GenMC/MIR independent trace comparison and stale-record refusal, driven through
the `fos-mir-gate` CLI exactly as a gate would run it.

Prerequisites:
  - Python 3.11+ and a `fos-mir-gate` binary for this host (`--bin`), built
    from this tree's `crates/lab/fos-mir-gate` bytes. Its `--source-digest`
    must match those bytes; any other binary makes every case did-not-run
    (`missing=current-binary`), never passed or failed (fos-goupx).
  - The pinned nightly `rustc` (`--pinned-rustc`, default `$FOS_PINNED_RUSTC`,
    else `rustc` resolved through `rust-toolchain.toml`).
  - The G2 GenMC kit from `crates/lab/fos-mir-gate/CONTRACT.md` ("G2 GenMC kit").
    It needs no variable (fos-x2wmj): GenMC is found by its digest in
    `~/.local/share/frankenos/genmc`, the proof `rustc` and a second nightly for
    the compiler-change case among rustup's toolchains. `--genmc`,
    `--proof-rustc` and `--other-rustc` (`$FOS_GENMC`, `$FOS_PROOF_RUSTC`,
    `$FOS_OTHER_RUSTC`) name others. The digests stand in `genmc_publication.py`,
    the versions in `registries/deps.toml`. Cases whose kit does not fit are
    reported as did-not-run with the reason (`missing=kit:<fault>`), never as
    passed or failed, and the run exits 2.

Invocation:
  python3 -IB scripts/test_gov09_g2_e2e.py --bin PATH [--events-out PATH]

Clean setup and teardown:
  Every case gets fresh fixtures in a new directory under `$BIG_SCRATCH` (or
  the system temp directory), never in the repository. Each subject carries a
  run-bound canary that must not reach stdout or stderr. The directory is
  removed afterwards unless `--keep-artifacts`; `--events-out` retains the
  redacted JSONL event log. `FOS_GENMC_RUN=<uuid>` replays a run's fixtures.

Exit 0 only when every frozen case ran and matched; 1 on any mismatch,
duplicate or foreign result; 2 when any case did not run.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import genmc_publication as publication

CASE_TIMEOUT_S = 900

KIT = "kit"  # GenMC and the proof rustc
OTHER = "other-rustc"  # a second nightly for the compiler change
PROOF_TOOLCHAIN = "1.93.0"
OTHER_TOOLCHAIN = "nightly-2026-08-22"
CURRENT = "current-binary"  # --bin was built from this tree's crate bytes
CRATE = ROOT / "crates/lab/fos-mir-gate"

UNIT = "crates/lab/fos-mir-gate/tests/gov09_g2_unit.rs::"
LANE = "crates/lab/fos-mir-gate/tests/gov09_g2_genmc.rs (live lane case {})"

# Frozen inventory: case -> (expected exit, required tokens, kit needs, unit tests).
# The first `rule=` or `reason=` token must appear in the first diagnostic line.
CASES = {
    "control-bounded-clean": (
        0,
        ("status=passed", "mode=genmc", "executions=2", "blocked=0", "coverage=bounded", "record="),
        {KIT},
        (UNIT + "classifier_requires_complete_matching_genmc_results",
         UNIT + "genmc_traces_must_agree_with_the_mir_trace_export", LANE.format(1)),
    ),
    "repeat-control-same-record": (
        0,
        ("status=passed", "mode=genmc", "executions=2", "coverage=bounded", "record="),
        {KIT},
        (UNIT + "harness_is_deterministic_and_binds_subject_spec_and_error_label", LANE.format(8)),
    ),
    "missing-release-violation": (
        1,
        ("status=failed", "rule=GENMC_VIOLATION", "event=(0,4)",
         "first_divergent_read=(0,_3)_Rrlx_value=0_rf=INIT"),
        {KIT},
        (UNIT + "classifier_requires_complete_matching_genmc_results", LANE.format(2)),
    ),
    "cfg-split-trace-divergence": (
        1,
        ("status=failed", "rule=TRACE_DIVERGENCE", "executions=2", "divergent=Wrel"),
        {KIT},
        (UNIT + "genmc_traces_must_agree_with_the_mir_trace_export", LANE.format(11)),
    ),
    "unsupported-uncovered": (
        2,
        ("status=unavailable", "reason=GenmcInternalFailure", "coverage=uncovered"),
        {KIT},
        (UNIT + "classifier_requires_complete_matching_genmc_results", LANE.format(3)),
    ),
    "hosted-escape-rejected": (
        1,
        ("status=failed", "rule=HOSTED_API_ESCAPE"),
        set(),
        ("crates/lab/fos-mir-gate/tests/gov09_unit.rs::"
         "hosted_escape_rule_sees_std_calls_whose_mir_paths_would_be_trimmed", LANE.format(4)),
    ),
    "wrong-llvm-proof-rustc": (
        2,
        ("status=unavailable", "reason=ProofLlvmMismatch"),
        {KIT},
        (UNIT + "kit_refuses_llvm_major_mismatch_and_pin_drift", LANE.format(5)),
    ),
    "forged-replay-foreign-ir": (
        2,
        ("status=unavailable", "reason=ForeignHarnessIr", "coverage=uncovered"),
        {KIT},
        (UNIT + "checked_ir_must_come_from_proof_rustc_and_contain_this_harness", LANE.format(6)),
    ),
    "forged-success-without-ir": (
        2,
        ("status=unavailable", "reason=MissingCheckedIr", "coverage=uncovered"),
        {KIT},
        (UNIT + "checked_ir_must_come_from_proof_rustc_and_contain_this_harness", LANE.format(7)),
    ),
    "stored-record-current": (
        0,
        ("status=passed", "mode=genmc", "executions=2", "coverage=bounded", "record="),
        {KIT},
        (UNIT + "stored_record_goes_stale_when_mir_compiler_or_proof_inputs_change", LANE.format(8)),
    ),
    "compiler-change-stale": (
        1,
        ("status=failed", "rule=STALE_GENMC_RECORD", "field=compiler", "stale=compiler,subject_receipt"),
        {KIT, OTHER},
        (UNIT + "stored_record_goes_stale_when_mir_compiler_or_proof_inputs_change", LANE.format(10)),
    ),
    "mir-change-stale": (
        1,
        ("status=failed", "rule=STALE_GENMC_RECORD", "field=subject_receipt"),
        {KIT},
        (UNIT + "stored_record_goes_stale_when_mir_compiler_or_proof_inputs_change", LANE.format(9)),
    ),
    "forged-stored-digest-stale": (
        1,
        ("status=failed", "rule=STALE_GENMC_RECORD", "field=digest", "stale=digest"),
        {KIT},
        (UNIT + "stored_record_goes_stale_when_mir_compiler_or_proof_inputs_change",),
    ),
    "malformed-stored-record": (
        2,
        ("status=unavailable", "reason=MalformedExpectedRecord"),
        {KIT},
        (UNIT + "stored_record_goes_stale_when_mir_compiler_or_proof_inputs_change",),
    ),
    "missing-subject-unavailable": (
        2,
        ("status=unavailable", "reason=MissingSourceFile"),
        set(),
        (UNIT + "cli_refuses_a_stored_record_it_cannot_check",),
    ),
    "expected-record-without-spec": (
        2,
        ("status=unavailable", "reason=ExpectedRecordWithoutSpec"),
        set(),
        (UNIT + "cli_refuses_a_stored_record_it_cannot_check",),
    ),
}

SPEC = """# GOV.09 G2 e2e publication harness (fos-6yi).
fos-genmc-harness = 1
case = publication-release
model = rc11
unroll = 2
thread = publish(42)
observe = try_consume()
check = observed == u64::MAX || observed == 42
"""

PUBLISH_RELEASE = """pub fn publish(value: u64) {
    SLOT.store(value, Ordering::Relaxed);
    READY.store(1, Ordering::Release);
}
"""

CONTROL = """// canary: {canary}
use std::sync::atomic::{{AtomicU64, Ordering}};

pub static SLOT: AtomicU64 = AtomicU64::new(0);
pub static READY: AtomicU64 = AtomicU64::new(0);

{publish}
pub fn try_consume() -> u64 {{
    if READY.load(Ordering::Acquire) == 1 {{
        SLOT.load(Ordering::Relaxed)
    }} else {{
        u64::MAX
    }}
}}
"""

PUBLISH_RELAXED = PUBLISH_RELEASE.replace("Ordering::Release", "Ordering::Relaxed")

# GOV.09 compiles with rustc's default debug assertions, the harness without.
PUBLISH_CFG_SPLIT = (
    "#[cfg(debug_assertions)]\n" + PUBLISH_RELAXED + "\n"
    "#[cfg(not(debug_assertions))]\n" + PUBLISH_RELEASE
)

UNSUPPORTED = """// canary: {canary}
pub fn publish(value: u64) {{
    let _ = value;
}}

pub fn try_consume() -> u64 {{
    "42".parse::<u64>().unwrap_or(0)
}}
"""

ESCAPING = CONTROL.replace(
    "{publish}",
    "pub fn publish(value: u64) {{\n    let _ = std::thread::spawn(move || SLOT.store(value, Ordering::Release));\n}}\n",
)

GROWTH = "\npub fn generation() -> u64 {\n    2\n}\n"


def control(canary: str, publish: str = PUBLISH_RELEASE) -> str:
    return CONTROL.format(canary=canary, publish=publish)


def sha_tree(directory: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(f for f in directory.rglob("*") if f.is_file()):
        h.update(p.relative_to(directory).as_posix().encode())
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def crate_sources() -> str:
    """The digest `fos-mir-gate --source-digest` must report for this tree."""
    files = sorted([CRATE / "Cargo.lock", CRATE / "Cargo.toml", *(CRATE / "src").rglob("*.rs")],
                   key=lambda p: p.relative_to(CRATE).as_posix())
    h = hashlib.sha256()
    for path in files:
        data = path.read_bytes()
        h.update(path.relative_to(CRATE).as_posix().encode() + b"\0"
                 + len(data).to_bytes(8, "big") + data + b"\xff")
    names = ",".join(p.relative_to(CRATE).as_posix() for p in files)
    return f"fos-mir-gate source_sha256={h.hexdigest()} files={names}"


def binary_provenance(binary: Path) -> str:
    """current, stale (other sources) or unverified (no usable digest)."""
    try:
        proc = subprocess.run([str(binary), "--source-digest"], capture_output=True, text=True,
                              timeout=60)
        expected = crate_sources()
    except (OSError, subprocess.TimeoutExpired):
        return "unverified"
    lines = proc.stdout.splitlines()
    if (
        proc.returncode != 0
        or proc.stderr.strip()
        or len(lines) != 1
        or not lines[0].startswith("fos-mir-gate source_sha256=")
    ):
        return "unverified"
    return "current" if lines[0] == expected else "stale"


def git(*args: str) -> str:
    try:
        proc = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True,
                              check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _loads_strict_dict(raw: str) -> dict[str, object]:
    def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    try:
        data = json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object, got {type(data).__name__}")
    return data


def _select_scratch_dir() -> str | None:
    raw = os.getenv("BIG_SCRATCH")
    if not raw:
        return None
    try:
        cand = Path(raw).resolve()
    except OSError:
        return None
    if cand.is_dir() and cand != ROOT and ROOT not in cand.parents:
        return str(cand)
    return None


def _stream_ok(stdout: str, stderr: str, expected_rc: int) -> bool:
    if expected_rc == 0:
        return bool(stdout.strip()) and not stderr.strip()
    return not stdout.strip() and bool(stderr.strip())


_UNICODE_ESC_RE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")


def _canary_leaked(text: str, canary: str) -> bool:
    if not canary or not text:
        return False
    needle = canary.lower()
    if needle in text.lower():
        return True

    def _repl(match: re.Match[str]) -> str:
        code = int(match.group(1) or match.group(2) or match.group(3), 16)
        return chr(code) if 0 <= code <= 0x10FFFF else match.group(0)

    return needle in _UNICODE_ESC_RE.sub(_repl, text).lower()


def tree_identity() -> str:
    """The exact tree: the build source under RCH, else HEAD's tree, marked when dirty."""
    if os.getenv("RCH_BUILD_SOURCE"):
        return os.environ["RCH_BUILD_SOURCE"]
    tree = git("rev-parse", "HEAD^{tree}") or "snapshot"
    return tree + ("+dirty" if git("status", "--porcelain", "--untracked-files=no") else "")


def token_value(output: str, key: str) -> str:
    values = [tok[len(key) + 1:] for tok in output.split() if tok.startswith(key + "=")]
    return values[0] if len(values) == 1 else ""


def tokens_present(output: str, required: tuple[str, ...]) -> bool:
    if not isinstance(output, str):
        return False
    fields = set(output.split())
    status_tokens = {tok for tok in fields if tok.startswith("status=")}
    if len(status_tokens) > 1:
        return False
    for token in required:
        if token == "record=":
            rec = token_value(output, "record")
            if not re.fullmatch("[a-f0-9]{64}", rec) or rec == "0" * 64:
                return False
        elif token not in fields:
            return False
    return True


def first_diagnostic_ok(output: str, required: tuple[str, ...]) -> bool:
    """The first diagnostic line is a status line naming the expected status and rule or reason."""
    if not isinstance(output, str):
        return False
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    if not lines or not lines[0].startswith("fos-mir-gate status="):
        return False
    first_fields = lines[0].split()
    first_statuses = {tok for tok in first_fields if tok.startswith("status=")}
    if len(first_statuses) != 1:
        return False
    status_req = [t for t in required if t.startswith("status=")]
    if status_req and status_req[0] not in first_statuses:
        return False
    keyed = [t for t in required if t.startswith(("rule=", "reason="))]
    return not keyed or keyed[0] in first_fields


def forged_genmc(path: Path, version_text: str, plant: Path | None) -> Path:
    """A stand-in GenMC that reports the real kit's version and a clean run,
    optionally planting previously checked IR where GenMC writes its own."""
    import shlex

    lines = ["#!/bin/sh", 'if [ "$1" = --version ]; then', f"  printf '%s\\n' {shlex.quote(version_text)}",
             "  exit 0", "fi"]
    if plant is not None:
        lines.append(f"cp {shlex.quote(str(plant))} harness.ll")
    lines += ["printf 'No errors were detected.\\nNumber of complete executions explored: 2\\n'",
              "exit 0", ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    path.chmod(0o700)
    return path


class Kit:
    def __init__(self, args: argparse.Namespace):
        self.pinned = args.pinned_rustc or "rustc"
        self.genmc = Path(args.genmc).resolve() if args.genmc else publication.find()
        self.proof = Path(args.proof_rustc) if args.proof_rustc else publication.toolchain(PROOF_TOOLCHAIN)
        self.other = Path(args.other_rustc) if args.other_rustc else publication.toolchain(OTHER_TOOLCHAIN)
        self.fault = publication.kit_fault(self.genmc, self.proof)
        self.genmc_pin, self.proof_pin = publication.pins((ROOT / "registries/deps.toml").read_text())
        self.version_text = ""
        if not self.fault:
            try:
                proc = subprocess.run([str(self.genmc), "--version"], capture_output=True, text=True,
                                      check=False, timeout=60)
            except (OSError, subprocess.TimeoutExpired):
                self.fault = "no-answer"
            else:
                self.version_text = (proc.stdout + proc.stderr).strip()

    def lacks(self, need: str) -> str | None:
        """What stands between a case and this need, as its row says it, or None."""
        if need == KIT:
            return f"{KIT}:{self.fault}" if self.fault else None
        return None if need == OTHER and publication.runnable(self.other) else need

    def args(self, genmc: Path | None = None, proof: str | None = None,
             pins: bool = True) -> list[str]:
        out = ["--genmc", str(genmc or self.genmc or "/nonexistent/genmc"),
               "--proof-rustc", proof or str(self.proof or "/nonexistent/proof-rustc")]
        if pins:
            out += ["--genmc-pin", self.genmc_pin]
        if pins and proof is None:
            out += ["--proof-rustc-pin", self.proof_pin]
        return out


def prepare_case(case: str, case_dir: Path, canary: str, kit: Kit, state: dict) -> list[str]:
    """Write the case's inputs and return its CLI arguments."""
    spec = case_dir / "harness.spec"
    spec.write_text(SPEC, encoding="utf-8")
    subject = case_dir / "subject.rs"
    body = {
        "missing-release-violation": control(canary, PUBLISH_RELAXED),
        "forged-replay-foreign-ir": control(canary, PUBLISH_RELAXED),
        "forged-success-without-ir": control(canary, PUBLISH_RELAXED),
        "cfg-split-trace-divergence": control(canary, PUBLISH_CFG_SPLIT),
        "unsupported-uncovered": UNSUPPORTED.format(canary=canary),
        "hosted-escape-rejected": ESCAPING.format(canary=canary),
        "mir-change-stale": control(canary) + GROWTH,
    }.get(case, control(canary))
    if case != "missing-subject-unavailable":
        subject.write_text(body, encoding="utf-8")
    rustc = str(kit.other) if case == "compiler-change-stale" and kit.other else kit.pinned
    base = ["--source", str(subject), "--package", "fos-genmc-subject", "--target-name", "subject",
            "--rustc", rustc]
    harness = ["--genmc-spec", str(spec)]
    stored = state.get("stored")
    expect = ["--genmc-expected-record", str(stored or case_dir / "absent-record.json")]

    if case == "control-bounded-clean":
        return base + harness + kit.args() + [
            "--genmc-record-out", str(case_dir / "record.json"),
            "--genmc-ir-out", str(case_dir / "control.ll")]
    if case == "wrong-llvm-proof-rustc":
        return base + harness + kit.args(proof=kit.pinned)
    if case == "forged-replay-foreign-ir":
        planted = state.get("control_ir") or case_dir / "absent-control.ll"
        stub = forged_genmc(case_dir / "replay-genmc", kit.version_text, planted)
        return base + harness + kit.args(genmc=stub)
    if case == "forged-success-without-ir":
        stub = forged_genmc(case_dir / "bare-genmc", kit.version_text, None)
        return base + harness + kit.args(genmc=stub)
    if case in ("stored-record-current", "mir-change-stale", "compiler-change-stale"):
        return base + harness + kit.args() + expect
    if case == "forged-stored-digest-stale":
        # The stored control record with only its digest replaced.
        forged = case_dir / "forged-record.json"
        text = stored.read_text(encoding="utf-8") if stored and not stored.is_symlink() and stored.is_file() else ""
        try:
            digest = str(_loads_strict_dict(text).get("digest", ""))
        except ValueError:
            digest = ""
        forged.write_text(text.replace(digest, "0" * 64) if len(digest) == 64 else "",
                          encoding="utf-8")
        return base + harness + kit.args() + ["--genmc-expected-record", str(forged)]
    if case == "malformed-stored-record":
        bad = case_dir / "malformed-record.json"
        bad.write_text('{"schema":2,"case":', encoding="utf-8")
        return base + harness + kit.args() + ["--genmc-expected-record", str(bad)]
    if case == "expected-record-without-spec":
        return base + expect
    return base + harness + kit.args()


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.09 G2 GenMC end-to-end verifier (fos-6yi)")
    parser.add_argument("--bin", dest="binary", type=Path, required=True,
                        help="fos-mir-gate binary for this host")
    parser.add_argument("--genmc", help="default: $FOS_GENMC, else the installed kit")
    parser.add_argument("--proof-rustc", default=os.getenv("FOS_PROOF_RUSTC"))
    parser.add_argument("--pinned-rustc", default=os.getenv("FOS_PINNED_RUSTC"))
    parser.add_argument("--other-rustc", default=os.getenv("FOS_OTHER_RUSTC"))
    parser.add_argument("--events-out", type=Path, help="retain the redacted JSONL event log here")
    parser.add_argument("--keep-artifacts", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.is_file():
        print(json.dumps(dict(status="unavailable", error="fos-mir-gate binary not found")),
              file=sys.stderr)
        return 2

    kit = Kit(args)
    provenance = binary_provenance(binary)
    tree = tree_identity()
    try:
        run_id = (str(uuid.UUID(os.environ["FOS_GENMC_RUN"])) if "FOS_GENMC_RUN" in os.environ
                  else str(uuid.uuid4()))
    except ValueError:
        print(json.dumps(dict(status="unavailable", error="invalid FOS_GENMC_RUN UUID")),
              file=sys.stderr)
        return 2
    canary = hashlib.sha256(run_id.encode()).hexdigest()
    work_dir = Path(tempfile.mkdtemp(prefix="fos-gov09-g2-e2e-", dir=_select_scratch_dir()))
    events_path = work_dir / "events.jsonl"
    replay_cmd = f"FOS_GENMC_RUN={run_id} python3 -IB scripts/test_gov09_g2_e2e.py --bin {args.binary}"
    print(f"run={run_id} tree={tree} embedding=Static events={events_path.name} "
          f"kit={kit.fault or publication.DEV_SHA256} "
          f"other_rustc={'absent' if kit.lacks(OTHER) else 'present'} binary={provenance}", flush=True)

    failed: list[str] = []
    unrun: list[str] = []
    state: dict = {}
    try:
        with events_path.open("x", encoding="utf-8") as events:
            for step, (case, (expected_rc, required, needs, units)) in enumerate(CASES.items(), 1):
                started = time.monotonic()
                case_dir = work_dir / case
                case_dir.mkdir()
                # Without the current binary no case, kit-free or not, can run.
                missing = sorted([*(fault for n in needs if (fault := kit.lacks(n))),
                                  *([] if provenance == "current" else [CURRENT])])
                event = {
                    "run": run_id, "attempt": work_dir.name, "case": case, "step": step,
                    "tree": tree, "target": "fos-mir-gate", "embedding": "Static",
                    "expected": expected_rc, "reason": ",".join(required), "units": list(units),
                    "replay_cmd": replay_cmd,
                }
                if missing:
                    unrun.append(case)
                    event.update(status="did-not-run", observed=None, matched=False,
                                 fixture=None, diagnostic=f"missing={','.join(missing)}",
                                 leaked_canary=False, elapsed_ms=0,
                                 first_divergence=failed[0] if failed else None)
                else:
                    try:
                        cli_args = prepare_case(case, case_dir, canary, kit, state)
                        fixture = sha_tree(case_dir)
                        proc = subprocess.run([str(binary), *cli_args], cwd=ROOT, capture_output=True,
                                              text=True, timeout=CASE_TIMEOUT_S)
                        rc, out, err = proc.returncode, proc.stdout, proc.stderr
                    except subprocess.TimeoutExpired:
                        rc, out, err = None, "", "fos-mir-gate status=timeout"
                    except OSError as exc:
                        fixture = None
                        rc, out, err = None, "", f"fixture-error={type(exc).__name__}"
                    combined = (out + "\n" + err).strip()
                    leaked = _canary_leaked(combined, canary)
                    joined = " ; ".join(ln.strip() for ln in combined.splitlines() if ln.strip())
                    matched = (rc == expected_rc and tokens_present(joined, required)
                               and first_diagnostic_ok(combined, required)
                               and _stream_ok(out, err, expected_rc) and not leaked)
                    record = token_value(joined, "record")
                    if case == "control-bounded-clean":
                        # Later cases build on this record only if it is real and leak-free.
                        stored, ir = case_dir / "record.json", case_dir / "control.ll"
                        files_ok = (
                            not stored.is_symlink() and stored.is_file()
                            and not ir.is_symlink() and ir.is_file()
                        )
                        if files_ok:
                            try:
                                stored_text = stored.read_text(encoding="utf-8")
                                _loads_strict_dict(stored_text)
                            except (OSError, UnicodeDecodeError, ValueError):
                                files_ok = False
                            else:
                                if _canary_leaked(stored_text, canary):
                                    leaked = True
                                    files_ok = False
                        matched &= files_ok and bool(record) and record != "0" * 64 and not leaked
                        if matched:
                            state.update(record=record, stored=stored, control_ir=ir)
                    if case in ("repeat-control-same-record", "stored-record-current"):
                        matched &= bool(record) and record != "0" * 64 and record == state.get("record")
                    if not matched:
                        failed.append(case)
                    event.update(status="matched" if matched else "failed", observed=rc,
                                 matched=matched, fixture=fixture,
                                 diagnostic="<redacted-canary-leak>" if leaked else joined,
                                 leaked_canary=leaked,
                                 elapsed_ms=round((time.monotonic() - started) * 1000),
                                 first_divergence=failed[0] if failed else None)
                print(json.dumps(event, sort_keys=True, allow_nan=False), file=events, flush=True)
                print("row=gov09-g2 " + json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False),
                      flush=True)
                print(f"step={step:02d} case={case} expected={expected_rc} "
                      f"observed={event['observed']} {event['status']} | {event['diagnostic']}",
                      flush=True)

        # Reconcile the terminal events with the frozen inventory.
        try:
            recorded = [_loads_strict_dict(ln) for ln in events_path.read_text(encoding="utf-8").splitlines()
                        if ln.strip()]
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            print(json.dumps(dict(status="failed", error=f"corrupt events.jsonl: {exc}"), sort_keys=True),
                  file=sys.stderr, flush=True)
            return 1
        seen: set[str] = set()
        duplicates: list[str] = []
        foreign: list[str] = []
        passed = 0
        for ev in recorded:
            c = ev.get("case")
            if c not in CASES or ev.get("run") != run_id or ev.get("attempt") != work_dir.name:
                foreign.append(str(c))
            elif c in seen:
                duplicates.append(str(c))
            else:
                seen.add(c)
                passed += (
                    ev.get("status") == "matched"
                    and ev.get("matched") is True
                    and ev.get("leaked_canary") is False
                )
        absent = [c for c in CASES if c not in seen]
        summary = {
            "run": run_id, "attempt": work_dir.name, "tree": tree, "embedding": "Static",
            "expected": len(CASES), "passed": passed, "failed": failed,
            "unrun": unrun + absent, "duplicates": duplicates, "foreign": foreign,
            "events": events_path.name, "replay_cmd": replay_cmd,
        }
        print("row=gov09-g2-summary " + json.dumps(summary, sort_keys=True, allow_nan=False), flush=True)
        if args.events_out:
            with args.events_out.open("x", encoding="utf-8") as kept:
                kept.write(events_path.read_text(encoding="utf-8"))
        if failed or duplicates or foreign or passed + len(unrun) != len(seen):
            return 1
        if unrun or absent or not CASES or passed == 0:
            return 2
        return 0
    finally:
        if not args.keep_artifacts:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
