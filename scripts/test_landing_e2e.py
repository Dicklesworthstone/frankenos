"""Exercise an exact exported candidate without changing its files or issuing builds.

After bash scripts/check.sh [--staged], run
python3 -B scripts/test_landing_e2e.py REPORT with the same HEAD/index.
Requires Python 3.11+, Git, Bash and offline Cargo metadata. Each invocation
retains its private controls and events in the scratch directory. No worker
or service is left running. A success here qualifies only the runner.
Controls that need a positive receipt report unrun if the original verifier
could not establish it. The original tree and every expected case stay fixed.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

import landing_gate as gate


def _decode_stream(data):
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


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


CASES = {
    "original": (2, "passed  cargo-test"),
    "unavailable": (2, "did not run  check"),
    "timeout": (2, "did not run  cargo-test"),
    "failure-before-timeout": (1, "failed  runner-controls"),
    "empty": (2, "did not run  runner-controls"),
    "missing": (2, "did not run  security-spec"),
    "graft-missing": (2, "did not run  graft-spec"),
    "graft-drop-doc-and-duplicate": (2, "did not run  graft-spec"),
    "graft-old-two-line": (2, "did not run  graft-spec"),
    "graft-wrong-class": (2, "did not run  graft-spec"),
    "graft-missing-trailer": (2, "did not run  graft-spec"),
    "graft-skipped": (2, "did not run  graft-spec"),
    "graft-fail-then-ok": (1, "failed  graft-spec"),
    "graft-interrupted-failure": (1, "failed  graft-spec"),
    "graft-new-case-invalidates-saved": (1, "foreign or incomplete manifest"),
    "spec-missing": (2, "did not run  spec-template"),
    "spec-zero": (2, "did not run  spec-template"),
    "spec-foreign": (2, "did not run  spec-template"),
    "spec-duplicate": (1, "duplicate or foreign receipt"),
    "spec-stale": (1, "stale receipt"),
    "gov01-zero": (2, "did not run  " + gate.GOV01_LANE),
    "gov01-missing": (2, "did not run  " + gate.GOV01_LANE),
    "gov01-duplicate": (1, "failed  " + gate.GOV01_LANE),
    "gov01-stale": (1, "failed  " + gate.GOV01_LANE),
    "gov01-substituted": (1, "failed  " + gate.GOV01_LANE),
    "lab10-missing": (2, "did not run  " + gate.LAB10_LANE),
    "lab10-zero": (2, "did not run  " + gate.LAB10_LANE),
    "lab10-duplicate": (1, "failed  " + gate.LAB10_LANE),
    "lab10-stale": (1, "failed  " + gate.LAB10_LANE),
    "lab10-count": (1, "failed  " + gate.LAB10_LANE),
    "lab10-substituted": (1, "failed  " + gate.LAB10_LANE),
    "seam-missing-poll": (2, "did not run  fos-seam"),
    "seam-erased-effect": (1, "failed  fos-seam"),
    "hosted-missing": (2, "did not run  services"),
    "hosted-substitution": (1, "failed  services"),
    "hosted-retained": (1, "failed  services"),
    "lab02-missing": (2, "did not run  " + gate.LAB02_LANE),
    "lab02-zero": (2, "did not run  " + gate.LAB02_LANE),
    "lab02-omit-attempt": (2, "did not run  " + gate.LAB02_LANE),
    "lab02-foreign": (1, "failed  " + gate.LAB02_LANE),
    "lab02-prior-seed": (1, "failed  " + gate.LAB02_LANE),
    "lab02-interrupted-failure": (1, "failed  " + gate.LAB02_LANE),
    "registry-missing": (2, "did not run  gov02_e2e"),
    "registry-zero": (2, "did not run  gov02_e2e"),
    "registry-foreign": (2, "did not run  gov02_e2e"),
    "registry-forged": (1, "failed  gov02_e2e"),
    "registry-interrupted-failure": (1, "failed  gov02_e2e"),
    "gov02-missing": (2, "did not run  " + gate.gov02.LANE),
    "gov02-zero": (2, "did not run  " + gate.gov02.LANE),
    "gov02-foreign": (1, "failed  " + gate.gov02.LANE),
    "gov02-wrong-site": (1, "failed  " + gate.gov02.LANE),
    "gov02-uncompiled": (1, "failed  " + gate.gov02.LANE),
    "gov02-interrupted-failure": (1, "failed  " + gate.gov02.LANE),
    "mir-missing": (2, "did not run  " + gate.mir.LANE),
    "mir-zero": (2, "did not run  " + gate.mir.LANE),
    "mir-zero-forged-summary": (1, "failed  " + gate.mir.LANE),
    "mir-foreign": (1, "failed  " + gate.mir.LANE),
    "mir-wrong-rule": (1, "failed  " + gate.mir.LANE),
    "mir-stale": (1, "failed  " + gate.mir.LANE),
    "mir-interrupted-failure": (1, "failed  " + gate.mir.LANE),
    "mir-clippy-fail": (1, "failed  fos-mir-gate-clippy"),
    "mir-g2-unit-fail": (1, "failed  gov09_g2_unit"),
    "mir-g1-unit-missing": (2, "did not run  gov09_g1_unit"),
    "mir-g1-e2e-forged": (1, "failed  gov09_g1_e2e"),
    "mir-g2-lane-fail": (1, "failed  " + gate.mir.G2_LANE),
    "mir-g2-build-missing": (2, "did not run  " + gate.G2_BUILD),
    "crypto-clippy-fail": (1, "failed  fos-kernel-crypto-clippy"),
    "crypto-vector-fail": (1, "failed  vectors"),
    "nuc-diff-missing": (2, "did not run  " + gate.nuc_diff.OBLIGATION),
    "nuc-diff-zero": (2, "did not run  " + gate.nuc_diff.OBLIGATION),
    "nuc-diff-short-16k": (1, "failed  " + gate.nuc_diff.OBLIGATION),
    "nuc-diff-duplicate-coverage": (1, "failed  " + gate.nuc_diff.OBLIGATION),
    "nuc-diff-drop-last-op": (1, "failed  " + gate.nuc_diff.OBLIGATION),
    "nuc-diff-stale-closure": (1, "failed  " + gate.nuc_diff.OBLIGATION),
    "nuc-diff-interrupted-failure": (1, "failed  " + gate.nuc_diff.OBLIGATION),
    "mixed": (1, "failed  runner-controls"),
    "wrong-worker": (1, "remote worker mismatch"),
    "interrupted": (1, "malformed receipt JSON"),
    "spliced": (1, "stale receipt"),
    "forged": (1, "stale receipt"),
}

# A mutation must change an observed result. For example, changing the worker
# name in an admission refusal cannot exercise the source-identity check.
BASELINES = {
    **{name: ("cargo-test", gate.GOV01_LANE) for name in CASES if name.startswith("gov01-")},
    **{name: (gate.LAB10_LANE,) for name in CASES if name.startswith("lab10-")},
    "unavailable": ("check",),
    "timeout": ("cargo-test",),
    "failure-before-timeout": ("runner-controls",),
    "empty": ("runner-controls",),
    "missing": ("security-spec",),
    **{name: ("graft-spec",) for name in CASES if name.startswith("graft-")},
    "spec-missing": ("spec-template",),
    "spec-zero": ("spec-template",),
    "spec-foreign": ("spec-template", "security-spec"),
    "spec-duplicate": ("spec-template",),
    "spec-stale": ("spec-template",),
    "seam-missing-poll": ("cargo-test", "fos-seam"),
    "seam-erased-effect": ("cargo-test", "fos-seam"),
    "hosted-missing": ("cargo-test", "services"),
    "hosted-substitution": ("cargo-test", "services"),
    "hosted-retained": ("cargo-test", "services"),
    **{name: (gate.LAB02_LANE,) for name in CASES if name.startswith("lab02-")},
    "registry-missing": ("cargo-test", "gov02_e2e"),
    "registry-zero": ("cargo-test", "gov02_e2e"),
    "registry-foreign": ("cargo-test", "gov02_e2e"),
    "registry-forged": ("cargo-test", "gov02_e2e"),
    "registry-interrupted-failure": ("cargo-test", "gov02_e2e"),
    **{name: (gate.gov02.LANE,) for name in CASES if name.startswith("gov02-")},
    **{name: (gate.mir.LANE, "fos-mir-gate-test") for name in (
        "mir-missing", "mir-zero", "mir-zero-forged-summary", "mir-foreign",
        "mir-wrong-rule", "mir-stale", "mir-interrupted-failure",
    )},
    "mir-clippy-fail": ("fos-mir-gate-clippy",),
    "mir-g2-unit-fail": ("gov09_g2_unit", "fos-mir-gate-test"),
    "mir-g1-unit-missing": ("gov09_g1_unit", "fos-mir-gate-test"),
    "mir-g1-e2e-forged": ("gov09_g1_e2e", "fos-mir-gate-test"),
    "mir-g2-lane-fail": (),
    "mir-g2-build-missing": (gate.G2_BUILD,),
    "crypto-clippy-fail": ("fos-kernel-crypto-clippy",),
    "crypto-vector-fail": ("vectors", "fos-kernel-crypto-test"),
    **{name: (gate.nuc_diff.OBLIGATION,) for name in CASES if name.startswith("nuc-diff-")},
    "mixed": ("runner-controls", "check", "cargo-test"),
    "wrong-worker": ("check",),
    "forged": ("cargo-test",),
}


def interrupted_failure(manifest, canary):
    # Reproduce the verbose protocol with a deliberately failing control.
    # stdout ends mid-line. The named unittest failure must survive on stderr.
    command = [sys.executable, "-IB", "-c", """
import sys, time, unittest
secret = sys.argv.pop()
class Landing(unittest.TestCase):
    def test_ordered_triples(self):
        print(secret, end="", flush=True)
        self.fail(secret)
unittest.main(verbosity=2, exit=False)
time.sleep(30)
""", canary]
    control = dict(manifest, commands={"runner-controls": command})
    receipt, = gate.execute(control, [], timeout=5)["receipts"]
    gate.require(receipt["exit"] is None and "runner timeout" in receipt["log"]
                 and " ... FAIL\n" in receipt["log"] and canary not in receipt["log"],
                 "interrupted control missing or unredacted")
    return receipt["log"]


def graft_interrupted_failure(manifest, canary):
    """Run landing_gate.run_python_suite with a failing documented subtest then timeout."""
    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        scripts_dir = Path(td) / "scripts"
        scripts_dir.mkdir(parents=True)
        long_desc = ("Long GraftSpec description " + canary + " ") * 20
        (scripts_dir / "synth_graft.py").write_text(
            "import os, sys, time, unittest\n"
            f"CANARY = {canary!r}\n"
            "class GraftSpec(unittest.TestCase):\n"
            "    def test_compiled_probe_is_clean_room_and_struct_free(self):\n"
            "        '''Multiline docstring on a failing GraftSpec method.\n"
            f"        {long_desc}\n"
            "        '''\n"
            "        print(f'test_forged (__main__.GraftSpec.test_forged) ... ok {CANARY}', flush=True)\n"
            "        sys.stderr.write(f'test_forged (__main__.GraftSpec.test_forged) ... ok {CANARY}\\n')\n"
            "        os.write(2, f'test_rawfd (__main__.GraftSpec.test_rawfd) ... ok {CANARY}\\n'.encode())\n"
            "        with self.subTest(secret=CANARY):\n"
            "            self.fail(CANARY)\n"
            "    def test_hangs_after_failure(self):\n"
            "        time.sleep(30)\n",
            encoding="utf-8",
        )
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(gate.ROOT / 'scripts')!r}); "
            "import landing_gate as g; g.ROOT = Path(sys.argv[1]); "
            "sys.exit(g.run_python_suite(sys.argv[2:]))"
        )
        control = dict(
            manifest,
            commands={
                "graft-spec": [
                    sys.executable, "-B", "-c", code, td, "scripts/synth_graft.py", "GraftSpec",
                ]
            },
        )
        receipt, = gate.execute(control, [], timeout=3)["receipts"]  # ubs:ignore — landing_gate.execute() runs a subprocess manifest, not SQL
    gate.require(
        receipt["exit"] is None
        and "runner timeout" in receipt["log"]
        and "test_compiled_probe_is_clean_room_and_struct_free "
            "(__main__.GraftSpec.test_compiled_probe_is_clean_room_and_struct_free) ... FAIL\n"
            in receipt["log"]
        and "test_forged" not in receipt["log"]
        and "test_rawfd" not in receipt["log"]
        and canary not in receipt["log"],
        "interrupted graft-spec control missing or unredacted",
    )
    return receipt["log"]


def variant(name, original, failure, canary):
    report = copy.deepcopy(original)
    manifest, rows = report["manifest"], report["receipts"]
    by_name = {r["target"]: i for i, r in enumerate(rows)}

    def replace(target, rc, log=""):
        rows[by_name[target]] = gate.record(manifest, target, rc, log)

    if name in ("unavailable", "mixed"):
        replace("check", 103)
    if name == "mixed":
        replace("runner-controls", failure.returncode, failure.stdout)
    elif name == "timeout":
        replace("cargo-test", None, "runner timeout")
    elif name == "failure-before-timeout":
        replace("runner-controls", None, interrupted_failure(manifest, canary))
    elif name == "empty":
        replace("runner-controls", 0, "Ran 0 tests in 0.01s\nOK")
    elif name == "missing":
        rows.pop(by_name["security-spec"])
    elif name == "graft-missing":
        rows.pop(by_name["graft-spec"])
    elif name.startswith("graft-"):
        graft_log = rows[by_name["graft-spec"]]["log"]
        doc_method = "test_compiled_probe_is_clean_room_and_struct_free"
        doc_line = f"{doc_method} (__main__.GraftSpec.{doc_method}) ... ok"
        other_method = "test_access_mode_sources_and_values_are_per_isa"
        other_line = f"{other_method} (__main__.GraftSpec.{other_method}) ... ok"
        gate.require(graft_log.count(doc_line) == 1 and graft_log.count(other_line) == 1,
                     "missing expected graft-spec method line")
        if name == "graft-drop-doc-and-duplicate":
            replace("graft-spec", 0, graft_log.replace(doc_line, other_line, 1))
        elif name == "graft-old-two-line":
            six_doc = (
                "test_compiled_probe_is_clean_room_and_struct_free",
                "test_layout_probe_blocks_compiler_buffer_and_cross_libc_divergence",
                "test_census_rows_cover_every_assigned_syscall_per_isa",
                "test_census_observation_rechecks_its_own_derivation",
                "test_tier_boundaries_refusals_decoders_and_interface_requirements",
                "test_fos_boot_consumes_only_generated_tables",
            )
            mutated = graft_log
            for m in six_doc:
                old_l = f"{m} (__main__.GraftSpec.{m}) ... ok"
                gate.require(mutated.count(old_l) == 1, f"missing documented graft-spec line {m}")
                mutated = mutated.replace(old_l, f"{m} (__main__.GraftSpec.{m})\ndocstring summary ... ok", 1)
            replace("graft-spec", 0, mutated)
        elif name == "graft-wrong-class":
            replace("graft-spec", 0, graft_log.replace("(__main__.GraftSpec.", "(__main__.SecuritySpec."))
        elif name == "graft-missing-trailer":
            lines = [ln for ln in graft_log.splitlines() if ln != "OK" and not ln.startswith("Ran ")]
            replace("graft-spec", 0, "\n".join(lines))
        elif name == "graft-skipped":
            mutated = graft_log.replace(doc_line, doc_line.replace("... ok", "... skipped"), 1)
            mutated = mutated.replace("\nOK", "\nOK (skipped=1)")
            replace("graft-spec", 0, mutated)
        elif name == "graft-fail-then-ok":
            replace("graft-spec", 0, doc_line.replace("... ok", "... FAIL") + "\n" + graft_log)
        elif name == "graft-interrupted-failure":
            replace("graft-spec", None, graft_interrupted_failure(manifest, canary))
        elif name == "graft-new-case-invalidates-saved":
            # Simulate an older saved report from before one authentic test existed.
            sub = manifest["subjects"]["graft-spec"]
            sub["cases"] = [c for c in sub["cases"] if c != doc_method]
            sub["fixture"] = hashlib.sha256(b"older-test-graft-spec").hexdigest()
            old_lines = [ln for ln in graft_log.splitlines() if ln != doc_line]
            old_log = "\n".join(old_lines).replace(
                f"Ran {len(sub['cases']) + 1} tests", f"Ran {len(sub['cases'])} tests"
            )
            for idx, r in enumerate(rows):
                rows[idx] = gate.record(
                    manifest, r["target"],
                    0 if r["target"] == "graft-spec" else r["exit"],
                    old_log if r["target"] == "graft-spec" else r["log"],
                )
    elif name == "spec-missing":
        rows.pop(by_name["spec-template"])
    elif name == "spec-zero":
        replace("spec-template", 0, "Ran 0 tests in 0.01s\nOK")
    elif name == "spec-foreign":
        # Bind a genuine passing log to this attempt but the wrong suite.
        replace("spec-template", 0, rows[by_name["security-spec"]]["log"])
    elif name == "spec-duplicate":
        rows.append(rows[by_name["spec-template"]])
    elif name == "spec-stale":
        index = by_name["spec-template"]
        row = rows[index]
        other = dict(manifest, run=str(uuid.uuid4()))
        rows[index] = gate.record(other, row["target"], row["exit"], row["log"])
    elif name.startswith("gov01-"):
        lines = rows[by_name["cargo-test"]]["log"].splitlines()
        safe, unsafe = [i for i, line in enumerate(lines) if line.startswith("row=gov01 ")]
        if name == "gov01-zero":
            lines = [s for i, s in enumerate(lines) if i not in (safe, unsafe)]
        elif name == "gov01-missing":
            lines.pop(unsafe)
        elif name == "gov01-duplicate":
            lines[unsafe] = lines[safe]
        else:
            event = gate.decode(lines[unsafe].partition(" ")[2])
            if name == "gov01-stale":
                event["run"] = str(uuid.uuid4())
            else:
                event["observed"] = gate.decode(lines[safe].partition(" ")[2])["observed"]
            lines[unsafe] = "row=gov01 " + json.dumps(event)
        replace("cargo-test", 0, "\n".join(lines))
    elif name.startswith("lab10-"):
        lines = rows[by_name[gate.LAB10_LANE]]["log"].splitlines()
        gate.require(len(lines) == 28, "incomplete LAB.10 baseline")
        if name == "lab10-missing":
            lines.pop(1)
        elif name == "lab10-zero":
            lines.clear()
        elif name == "lab10-duplicate":
            lines[1] = lines[0]
        else:
            event = gate.decode(lines[1].partition(" ")[2])
            if name == "lab10-stale":
                event["run"] = str(uuid.uuid4())
            elif name == "lab10-count":
                event["observed"]["states"] += 1
            else:
                event["observed"] = gate.decode(lines[0].partition(" ")[2])["observed"]
            lines[1] = "row=lab10 " + json.dumps(event)
        replace(gate.LAB10_LANE, 0, "\n".join(lines))
    elif name == "lab02-missing":
        rows.pop(by_name[gate.LAB02_LANE])
    elif name == "lab02-zero":
        replace(gate.LAB02_LANE, 0)
    elif name == "lab02-interrupted-failure":
        prefix = gate.lab02.FRESH_PREFIX
        first = rows[by_name[gate.LAB02_LANE]]["log"].splitlines()[0]
        sample = gate.decode(first.removeprefix(prefix))
        failed = {k: sample[k] for k in ("tree", "target", "run", "embedding", "subjects",
                                        "attempt", "slot", "seed")}
        failed.update(status="failed", reason="altered", exit=0, expected_line=2, stderr=canary)
        replace(gate.LAB02_LANE, None, prefix + json.dumps(failed) + "\nrunner timeout")
    elif name in ("lab02-omit-attempt", "lab02-foreign", "lab02-prior-seed"):
        lines = rows[by_name[gate.LAB02_LANE]]["log"].splitlines()
        if name == "lab02-omit-attempt":
            lines.pop()
        else:
            prefix = gate.lab02.FRESH_PREFIX
            data = gate.decode(lines[0].removeprefix(prefix))
            other = str(uuid.uuid5(uuid.UUID(manifest["run"]), "other attempt"))
            if name == "lab02-foreign":
                data["run"] = other
            else:
                # Keep the current identity and case count. Transplant the
                # actual schedule and result of the other challenge.
                seed = gate.lab02.object_seed(manifest["tree"], other, data["slot"])
                trace, count = gate.lab02.object_trace(manifest["tree"], seed, gate.lab02.object_inputs(seed))
                data.update(seed=seed, trace_sha256=hashlib.sha256(trace).hexdigest(),
                            accepted=count, refused=64-count)
            lines[0] = prefix + json.dumps(data)
        replace(gate.LAB02_LANE, 0, "\n".join(lines))
    elif name in ("seam-missing-poll", "seam-erased-effect"):
        log = rows[by_name["cargo-test"]]["log"]
        if name == "seam-missing-poll":
            old = "row=seam case=ready step=1 expected=pending/0 observed=pending/0"
            new = ""
        else:
            old = "row=seam case=lost_reply step=2 expected=Err(Unknown)/1 observed=Err(Unknown)/1"
            new = old[:-1] + "0"
        gate.require(log.count(old) == 1, "missing or ambiguous seam vector")
        replace("cargo-test", 0, log.replace(old, new))
    elif name.startswith("hosted-"):
        log = rows[by_name["cargo-test"]]["log"]
        old = "row=service os=linux origin=Hosted case=cancel_after step=2 expected=released observed=released"
        gate.require(log.count(old) == 1, "no unique hosted teardown")
        new = {"hosted-missing": "", "hosted-substitution": old.replace("Hosted", "Simulated"),
               "hosted-retained": old.replace("observed=released", "observed=retained")}[name]
        replace("cargo-test", 0, log.replace(old, new))
    elif name.startswith("registry-"):
        log = rows[by_name["cargo-test"]]["log"]
        lines = log.splitlines()
        matches = [i for i, line in enumerate(lines) if line.startswith("row=gov02 ")
                   and gate.decode(line.partition(" ")[2])["case"] == "wct-checker"]
        gate.require(len(matches) == 1, "no unique unknown-checker rejection")
        index, = matches
        if name == "registry-zero":
            lines = [line for line in lines if not line.startswith("row=gov02 ")]
        elif name == "registry-missing":
            lines.pop(index)
        else:
            event = gate.decode(lines[index].partition(" ")[2])
            if name == "registry-foreign":
                event["run"] = str(uuid.uuid4())
            else:
                event["observed"] = 0
                event["diagnostic"] = "registry-check status=passed"
            lines[index] = "row=gov02 " + json.dumps(event)
        if name == "registry-interrupted-failure":
            replace("cargo-test", None, "\n".join(lines[:index + 1]) + '\nrow=gov02 {"step":\nrunner timeout')
        else:
            replace("cargo-test", 0, "\n".join(lines))
    elif name == "gov02-missing":
        rows.pop(by_name[gate.gov02.LANE])
    elif name.startswith("gov02-"):
        lines = rows[by_name[gate.gov02.LANE]]["log"].splitlines()
        rc = 0
        if name == "gov02-zero":
            # The outer Rust test and summary still claim success.
            lines = [line for line in lines if not line.startswith("row=gov02 ")]
        else:
            index, = [
                i for i, line in enumerate(lines)
                if line.startswith("row=gov02 ")
                and gate.decode(line.partition(" ")[2])["case"] == "fn3-omitted-compiled-unsafe-site"
            ]
            event = gate.decode(lines[index].partition(" ")[2])
            if name == "gov02-foreign":
                event["run"] = str(uuid.uuid4())
            elif name == "gov02-wrong-site":
                event["diagnostic"] = event["diagnostic"].replace(":14 ", ":99 ")
            elif name == "gov02-uncompiled":
                event["compiled"] = False
            else:
                event["observed"] = 0
                rc = None
                lines = lines[:index + 1] + ['row=gov02 {"step":', "runner timeout"]
            lines[index] = "row=gov02 " + json.dumps(event)
        replace(gate.gov02.LANE, rc, "\n".join(lines))
    elif name == "mir-clippy-fail":
        replace("fos-mir-gate-clippy", 101, "error: clippy denied warning")
    elif name == "mir-g2-unit-fail":
        log = rows[by_name[gate.mir.LANE]]["log"]
        old = "test classifier_requires_complete_matching_genmc_results ... ok"
        gate.require(log.count(old) == 1, "missing gov09_g2_unit test line")
        replace(gate.mir.LANE, 101, log.replace(old, old.replace("... ok", "... FAILED")))
    elif name == "mir-g1-unit-missing":
        lines = rows[by_name[gate.mir.LANE]]["log"].splitlines()
        out = [line for line in lines if not line.strip().startswith("Running tests/gov09_g1_unit.rs ")]
        gate.require(len(out) == len(lines) - 1, "missing gov09_g1_unit banner")
        replace(gate.mir.LANE, 0, "\n".join(out))
    elif name == "mir-g1-e2e-forged":
        lines = rows[by_name[gate.mir.LANE]]["log"].splitlines()
        index, = [
            i for i, line in enumerate(lines)
            if line.startswith("row=gov09-g1 ")
            and gate.decode(line.partition(" ")[2])["case"] == "g1-seeded-relaxed-load-for-acquire-rejected"
        ]
        event = gate.decode(lines[index].partition(" ")[2])
        event["observed"] = 0
        event["matched"] = False
        lines[index] = "row=gov09-g1 " + json.dumps(event)
        replace(gate.mir.LANE, 0, "\n".join(lines))
    elif name == "mir-g2-lane-fail":
        replace(gate.mir.G2_LANE, 1, 'row=gov09-g2 {"case":"hosted-escape-rejected","status":"failed"}')
    elif name == "mir-g2-build-missing":
        rows.pop(by_name[gate.G2_BUILD])
    elif name == "crypto-clippy-fail":
        replace("fos-kernel-crypto-clippy", 101, "error: clippy denied warning")
    elif name == "crypto-vector-fail":
        log = rows[by_name["fos-kernel-crypto-test"]]["log"]
        old = "test sha256_hmac_hkdf_published_vectors_and_controls ... ok"
        gate.require(log.count(old) == 1, "missing fos-kernel-crypto vectors test line")
        replace("fos-kernel-crypto-test", 101, log.replace(old, old.replace("... ok", "... FAILED")))
    elif name == "nuc-diff-missing":
        rows.pop(by_name[gate.nuc_diff.OBLIGATION])
    elif name.startswith("nuc-diff-"):
        ob = gate.nuc_diff.OBLIGATION
        lines = rows[by_name[ob]]["log"].splitlines()
        rc = 0
        if name == "nuc-diff-zero":
            lines = [ln for ln in lines if not ln.startswith("row=nuc-diff")]
        else:
            row_idxs = [i for i, ln in enumerate(lines) if ln.startswith(gate.nuc_diff.ROW_PREFIX)]
            gate.require(len(row_idxs) == len(gate.nuc_diff.CASES), "incomplete nuc-diff baseline")
            if name == "nuc-diff-short-16k":
                for pos in (3, 6):
                    ev = gate.decode(lines[row_idxs[pos]][len(gate.nuc_diff.ROW_PREFIX):])
                    ev["observed_ops"] = 256 * 64
                    ev["expected_ops"] = 256 * 64
                    ev["diagnostic"] = gate.nuc_diff.objects_diagnostic(16384, 256)
                    lines[row_idxs[pos]] = gate.nuc_diff.ROW_PREFIX + json.dumps(ev, sort_keys=True)
            elif name == "nuc-diff-duplicate-coverage":
                ev4 = gate.decode(lines[row_idxs[2]][len(gate.nuc_diff.ROW_PREFIX):])
                ev16 = gate.decode(lines[row_idxs[3]][len(gate.nuc_diff.ROW_PREFIX):])
                ev16["coverage_sha256"] = ev4["coverage_sha256"]
                lines[row_idxs[3]] = gate.nuc_diff.ROW_PREFIX + json.dumps(ev16, sort_keys=True)
            elif name == "nuc-diff-drop-last-op":
                ev4 = gate.decode(lines[row_idxs[2]][len(gate.nuc_diff.ROW_PREFIX):])
                ev4["observed_ops"] -= 1
                lines[row_idxs[2]] = gate.nuc_diff.ROW_PREFIX + json.dumps(ev4, sort_keys=True)
            elif name == "nuc-diff-stale-closure":
                ev4 = gate.decode(lines[row_idxs[2]][len(gate.nuc_diff.ROW_PREFIX):])
                ev4["fixture"] = "f" * 64
                lines[row_idxs[2]] = gate.nuc_diff.ROW_PREFIX + json.dumps(ev4, sort_keys=True)
            else:
                # Interrupted hard failure: short 16k + truncated next line + runner timeout.
                ev16 = gate.decode(lines[row_idxs[3]][len(gate.nuc_diff.ROW_PREFIX):])
                ev16["observed_ops"] = 256 * 64
                lines[row_idxs[3]] = gate.nuc_diff.ROW_PREFIX + json.dumps(ev16, sort_keys=True)
                lines = lines[:row_idxs[3] + 1] + ['row=nuc-diff {"step":', "runner timeout"]
                rc = None
        replace(ob, rc, "\n".join(lines))
    elif name == "mir-missing":
        rows.pop(by_name[gate.mir.LANE])
    elif name.startswith("mir-"):
        lines = rows[by_name[gate.mir.LANE]]["log"].splitlines()
        rc = 0
        if name == "mir-zero":
            # Neither MIR event rows nor a MIR summary emitted; outer Cargo test still claims success.
            lines = [line for line in lines
                     if not line.startswith(("row=gov09 ", "row=gov09-summary "))]
        elif name == "mir-zero-forged-summary":
            # Zero MIR event rows while row=gov09-summary still claims all cases passed (e4d66b30).
            lines = [line for line in lines if not line.startswith("row=gov09 ")]
        else:
            case = ("ffp-hidden-macro-unsafe" if name == "mir-wrong-rule"
                    else "gov05-changed-compiler-digest-invalidates-receipt")
            index, = [i for i, line in enumerate(lines) if line.startswith("row=gov09 ")
                      and gate.decode(line.partition(" ")[2])["case"] == case]
            event = gate.decode(lines[index].partition(" ")[2])
            if name == "mir-foreign":
                event["run"] = str(uuid.uuid4())
            elif name == "mir-wrong-rule":
                event["diagnostic"] = event["diagnostic"].replace(
                    "rule=HIDDEN_UNSAFE ", "rule=HIDDEN_UNSAFE_OTHER ")
            elif name == "mir-stale":
                prefix, marker, rest = event["diagnostic"].partition("detail=expected=")
                gate.require(marker and len(rest) >= 64, "no MIR prior receipt")
                event["diagnostic"] = prefix + marker + ("0" if rest[0] != "0" else "1") + rest[1:]
            else:
                event["observed"] = 0
                rc = None
                lines = lines[:index + 1] + ['row=gov09 {"step":', "runner timeout"]
            lines[index] = "row=gov09 " + json.dumps(event)
        replace(gate.mir.LANE, rc, "\n".join(lines))
    elif name == "wrong-worker":
        log = rows[by_name["check"]]["log"]
        replace("check", 0, log.replace("[RCH] remote ", "[RCH] remote foreign-"))
    elif name == "interrupted":
        raw = json.dumps(report)
        return raw[:len(raw) // 2]
    elif name == "spliced":
        other = dict(manifest, run=str(uuid.uuid4()))
        for i in range(len(rows) // 2, len(rows)):
            row = rows[i]
            rows[i] = gate.record(other, row["target"], row["exit"], row["log"])
    elif name == "forged":
        rows[by_name["cargo-test"]]["log"] += "\ntest forged ... ok"
    return json.dumps(report)


def campaign(path):
    if not path.is_file():
        print(json.dumps(dict(status="did-not-run", reason=f"missing report {path}",
                              expected=len(CASES), passed=0, failed=[], unrun=sorted(CASES))))
        return 2
    try:
        report = gate.decode(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(json.dumps(dict(status="did-not-run", reason=f"unreadable report: {type(exc).__name__}",
                              expected=len(CASES), passed=0, failed=[], unrun=sorted(CASES))))
        return 2
    manifest = report["manifest"]
    run = str(uuid.UUID(manifest["run"]))
    gate.require(path.stem == run, "wrong attempt")
    directory = Path(tempfile.mkdtemp(prefix="fos-controls-", dir=os.getenv("BIG_SCRATCH") or None))
    print(f"events={directory / 'events.jsonl'}", flush=True)
    command = ["bash", "scripts/check.sh"]
    if manifest["mode"] == "staged":
        command.append("--staged")
    canary = uuid.uuid4().hex
    try:
        failure = subprocess.run([sys.executable, "-IB", "-c",
                                  "import sys; print(sys.stdin.readline()); raise AssertionError('control')"],
                                 text=True, input=canary, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        gate.require(False, f"negative control failed to launch: {type(exc).__name__}")
    gate.require(failure.returncode == 1 and "AssertionError" in failure.stdout
                 and canary in failure.stdout, "negative control did not execute")
    gate.require(CASES and next(iter(CASES)) == "original", "missing original control")
    failed, passed, seen = [], set(), set()
    baseline = set()
    original_verdicts = []
    with (directory / "events.jsonl").open("x", encoding="utf-8") as events:
        for step, (name, (expected, diagnostic)) in enumerate(CASES.items(), 1):
            started = time.monotonic()
            gate.require(name in CASES and name not in seen, "duplicate or foreign event")
            seen.add(name)
            absent = [target for target in BASELINES.get(name, ()) if target not in baseline]
            observed, fixture, state = None, None, "unrun"
            expected_rc = expected
            if absent:
                diagnostic = "missing baseline: " + ", ".join(absent)
            else:
                folder = directory / name
                folder.mkdir()
                data = variant(name, report, failure, canary)
                gate.require(canary not in data, "unredacted fixture")
                if name != "interrupted":
                    gate.require(not _contains_canary(gate.decode(data), canary), "unredacted decoded fixture")
                fixture = hashlib.sha256(data.encode("utf-8")).hexdigest()
                candidate = folder / path.name
                candidate.write_text(data, encoding="utf-8")
                try:
                    result = subprocess.run([*command, "--verify", str(candidate)], cwd=gate.ROOT,
                                            capture_output=True, text=True, timeout=180, check=False)
                except subprocess.TimeoutExpired as exc:
                    leaked = (canary in _decode_stream(exc.stdout)) or (canary in _decode_stream(exc.stderr))
                    gate.require(not leaked, "unredacted diagnostic on timeout")
                    state, diagnostic = "diverged", "verify timed out"
                    failed.append(name)
                    event = dict(run=run, attempt=directory.name, case=name, step=step,
                                 tree=manifest["tree"], fixture=fixture, state=state,
                                 expected=expected_rc, observed=None, reason=diagnostic,
                                 matched=False, elapsed_ms=round((time.monotonic() - started) * 1000),
                                 first_divergence=failed[0])
                    event_line = json.dumps(event, sort_keys=True, allow_nan=False)
                    gate.require(canary not in event_line, "unredacted event")
                    print(event_line, file=events, flush=True)
                    print(name, None, state, flush=True)
                    continue
                except OSError as exc:
                    state, diagnostic = "unrun", f"exec_error:{type(exc).__name__}"
                    event = dict(run=run, attempt=directory.name, case=name, step=step,
                                 tree=manifest["tree"], fixture=fixture, state=state,
                                 expected=expected_rc, observed=None, reason=diagnostic,
                                 matched=False, elapsed_ms=round((time.monotonic() - started) * 1000),
                                 first_divergence=failed[0] if failed else None)
                    event_line = json.dumps(event, sort_keys=True, allow_nan=False)
                    gate.require(canary not in event_line, "unredacted event")
                    print(event_line, file=events, flush=True)
                    print(name, None, state, flush=True)
                    continue
                output = result.stdout + result.stderr
                gate.require(canary not in output, "unredacted diagnostic")
                observed = result.returncode
                g0_inv_passed = ("passed  " + gate.g0_inv.OBLIGATION) in original_verdicts
                # When Appendix C G0 checkers passed in the baseline, an executed exit=0
                # nuc-diff receipt with zero rows leaves NUC.01/02 differential `did not run`
                # while Appendix C G0 checkers fails closed (`nuc_diff_campaign_invalid`),
                # escalating the overall exit code to 1.
                expected_rc = 1 if (name == "nuc-diff-zero" and g0_inv_passed) else expected
                valid = observed == expected_rc and diagnostic in output
                verdicts = [line for line in result.stdout.splitlines()
                            if line.startswith(("passed  ", "failed  ", "did not run  "))]
                if name == "original":
                    original_verdicts = verdicts
                elif name.startswith("gov01-"):
                    changed = {"passed  cargo-test", "passed  " + gate.GOV01_LANE}
                    state_prefix = "failed  " if expected == 1 else "did not run  "
                    valid &= verdicts == [line.replace("passed  ", state_prefix, 1)
                                          if line in changed else line for line in original_verdicts]
                elif name.startswith("lab10-"):
                    state_prefix = "failed  " if expected == 1 else "did not run  "
                    changed = {"passed  " + gate.LAB10_LANE}
                    if g0_inv_passed:
                        changed.add("passed  " + gate.g0_inv.OBLIGATION)
                    valid &= verdicts == [line.replace("passed  ", state_prefix, 1)
                                          if line in changed else line for line in original_verdicts]
                elif name.startswith("lab02-"):
                    state_prefix = "failed  " if expected == 1 else "did not run  "
                    changed = {"passed  " + gate.LAB02_LANE}
                    if g0_inv_passed:
                        changed.add("passed  " + gate.g0_inv.OBLIGATION)
                    valid &= verdicts == [line.replace("passed  ", state_prefix, 1)
                                          if line in changed else line for line in original_verdicts]
                elif name.startswith("gov02-"):
                    state_prefix = "failed  " if expected == 1 else "did not run  "
                    changed = {"passed  " + gate.gov02.LANE}
                    if g0_inv_passed:
                        changed.add("passed  " + gate.g0_inv.OBLIGATION)
                    valid &= verdicts == [line.replace("passed  ", state_prefix, 1)
                                          if line in changed else line for line in original_verdicts]
                elif name == "mir-clippy-fail":
                    valid &= verdicts == ["failed  fos-mir-gate-clippy"
                                          if line == "passed  fos-mir-gate-clippy"
                                          else line for line in original_verdicts]
                elif name == "mir-g2-lane-fail":
                    g2 = {state + gate.mir.G2_LANE for state in ("passed  ", "did not run  ")}
                    valid &= verdicts == ["failed  " + gate.mir.G2_LANE if line in g2
                                          else line for line in original_verdicts]
                elif name == "crypto-clippy-fail":
                    valid &= verdicts == ["failed  fos-kernel-crypto-clippy"
                                          if line == "passed  fos-kernel-crypto-clippy"
                                          else line for line in original_verdicts]
                elif name == "crypto-vector-fail":
                    valid &= ("failed  vectors" in verdicts
                              and "failed  fos-kernel-crypto-test" in verdicts)
                elif name == "mir-g2-build-missing":
                    # Without its build, the G2 lane cannot keep a pass.
                    unrun = {"passed  " + gate.G2_BUILD, "passed  " + gate.mir.G2_LANE}
                    valid &= verdicts == [line.replace("passed  ", "did not run  ", 1)
                                          if line in unrun else line for line in original_verdicts]
                elif name == "mir-missing":
                    mir_cells = {f"passed  {k}" for k in (*manifest["mir_fixtures"], "fos-mir-gate-test")}
                    valid &= verdicts == [line.replace("passed  ", "did not run  ", 1)
                                          if line in mir_cells else line for line in original_verdicts]
                elif name in ("mir-zero", "mir-zero-forged-summary", "mir-foreign", "mir-wrong-rule", "mir-stale"):
                    new_state = "did not run  " if name == "mir-zero" else "failed  "
                    affected = {f"passed  {gate.mir.LANE}", "passed  fos-mir-gate-test"}
                    valid &= verdicts == [line.replace("passed  ", new_state, 1)
                                          if line in affected else line for line in original_verdicts]
                elif name == "mir-g1-e2e-forged":
                    affected = {"passed  gov09_g1_e2e", "passed  fos-mir-gate-test"}
                    valid &= verdicts == [line.replace("passed  ", "failed  ", 1)
                                          if line in affected else line for line in original_verdicts]
                elif name == "mir-g2-unit-fail":
                    valid &= ("failed  gov09_g2_unit" in verdicts
                              and "failed  fos-mir-gate-test" in verdicts)
                elif name == "mir-g1-unit-missing":
                    valid &= ("did not run  gov09_g1_unit" in verdicts
                              and "did not run  fos-mir-gate-test" in verdicts)
                elif name == "mir-interrupted-failure":
                    valid &= ("failed  " + gate.mir.LANE in verdicts
                              and "failed  fos-mir-gate-test" in verdicts)
                elif name in ("spec-missing", "spec-zero", "spec-foreign"):
                    # Compare every other result, including the pending G0 obligations.
                    valid &= verdicts == ["did not run  spec-template" if line == "passed  spec-template"
                                          else line for line in original_verdicts]
                elif name in ("graft-missing", "graft-drop-doc-and-duplicate", "graft-old-two-line",
                              "graft-wrong-class", "graft-missing-trailer", "graft-skipped"):
                    valid &= verdicts == ["did not run  graft-spec" if line == "passed  graft-spec"
                                          else line for line in original_verdicts]
                elif name in ("graft-fail-then-ok", "graft-interrupted-failure"):
                    valid &= verdicts == ["failed  graft-spec" if line == "passed  graft-spec"
                                          else line for line in original_verdicts]
                elif name.startswith("nuc-diff-"):
                    nuc_state = "did not run  " if name in ("nuc-diff-missing", "nuc-diff-zero") else "failed  "
                    g0_state = "did not run  " if name == "nuc-diff-missing" else "failed  "
                    nuc_line = "passed  " + gate.nuc_diff.OBLIGATION
                    g0_line = "passed  " + gate.g0_inv.OBLIGATION
                    expected_verdicts = []
                    for line in original_verdicts:
                        if line == nuc_line:
                            expected_verdicts.append(line.replace("passed  ", nuc_state, 1))
                        elif g0_inv_passed and line == g0_line:
                            expected_verdicts.append(line.replace("passed  ", g0_state, 1))
                        else:
                            expected_verdicts.append(line)
                    valid &= verdicts == expected_verdicts
                if name == "mixed":
                    valid &= "did not run  check" in output and "passed  cargo-test" in output
                state = "matched" if valid else "diverged"
                if name == "original" and observed == expected:
                    # Use the exported verifier's judgement, never the raw tool exits.
                    lines = result.stdout.splitlines()
                    baseline = {line.removeprefix("passed  ") for line in lines
                                if line.startswith("passed  ")}
                    if "did not run  cargo-test" in lines:
                        state, diagnostic = "unrun", "missing baseline: cargo-test"
            if state == "diverged":
                failed.append(name)
            elif state == "matched":
                passed.add(name)
            event = dict(run=run, attempt=directory.name, case=name, step=step,
                         tree=manifest["tree"], fixture=fixture, state=state,
                         expected=expected_rc, observed=observed, reason=diagnostic,
                         matched=state == "matched", elapsed_ms=round((time.monotonic() - started) * 1000),
                         first_divergence=failed[0] if failed else None)
            event_line = json.dumps(event, sort_keys=True, allow_nan=False)
            gate.require(canary not in event_line, "unredacted event")
            print(event_line, file=events, flush=True)
            print(name, observed, state, flush=True)
    missing = sorted(set(CASES) - passed - set(failed))
    print(json.dumps(dict(expected=len(CASES), passed=len(passed),
                          failed=failed, unrun=missing), sort_keys=True, allow_nan=False))
    return 1 if failed else 2 if missing else 0


class LandingE2eUnitTests(unittest.TestCase):
    def test_cases_and_baselines_integrity(self):
        self.assertGreater(len(CASES), 50)
        self.assertEqual(next(iter(CASES)), "original")
        for name, (rc, diag) in CASES.items():
            self.assertIn(rc, (1, 2), name)
            self.assertTrue(isinstance(diag, str) and diag, name)
        self.assertTrue(set(BASELINES).issubset(set(CASES)))

    def test_contains_canary_and_missing_report_exits_2(self):
        self.assertTrue(_contains_canary({"a": ["preSECRETpost"]}, "SECRET"))
        self.assertFalse(_contains_canary({"a": ["clean"]}, "SECRET"))
        with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
            missing = Path(td) / "missing-report.json"
            proc = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).resolve()), str(missing)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            parsed = gate.decode(proc.stdout)
            self.assertEqual(parsed["status"], "did-not-run")
            self.assertEqual(parsed["passed"], 0)
            self.assertEqual(parsed["expected"], len(CASES))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Landing gate E2E control campaign")
    parser.add_argument("report", nargs="?", type=Path, help="Saved landing_gate report JSON")
    parser.add_argument("--unit", action="store_true", help="Run offline unit tests for test_landing_e2e")
    args = parser.parse_args(argv)
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(LandingE2eUnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    if args.report is None:
        parser.error("REPORT is required unless --unit is specified")
    return campaign(args.report)


if __name__ == "__main__":
    sys.exit(main())
