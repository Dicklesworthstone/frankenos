"""Run with python3 -B scripts/test_landing_gate.py."""
import argparse
import ast
from collections import Counter
import contextlib
import copy
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from unittest import mock
import uuid

import cargo_inventory as cargo
import g1_invariants_evidence as g1
import genmc_publication as publication
import landing_gate as gate
import lab_cases
import test_gov09_g2_e2e as g2_lane
import test_lab03_e2e as simdev
import test_lab09_e2e as fuzz
import test_nuc02_e2e as nuc02
import test_sta03_e2e as sta03
import test_landing_e2e as campaign
import test_hst01_e2e as hosted


CENSUS_GUARD_CASES = (
    "test_census_child_needs_both_a_guard_and_a_start_byte",
    "test_census_needs_agreement_on_every_candidate",
)


def source_graph(edges, optional=()):
    # Same name and version, independent Cargo IDs. IDs and aliases carry
    # no information about which package implements the runtime or codec.
    registry = "registry+https://example.invalid/index"
    fork = "git+https://example.invalid/fork#0123456789abcdef"
    packages = [dict(id=key, name=name, source=source, version="1.0.0",
                     features={"default": [], "other_member": []},
                     targets=[dict(kind=["lib"], name=name)], dependencies=[],
                     checksum="a" * 64 if source == registry else None)
                for key, name, source in [
                    ("a", "consumer", registry), ("b", "asupersync", registry),
                    ("c", "asupersync", fork), ("d", "raptorq", registry),
                    ("e", "raptorq", fork), ("f", "bridge", registry)]]
    nodes = []
    names = {p["id"]: p["name"] for p in packages}
    for package in packages:
        package["dependencies"] = [
            dict(name=names[child], rename=alias, kind=kind, target=None, optional=alias in optional)
            for parent, alias, child, kind in edges if parent == package["id"]]
        deps = [dict(name=alias, pkg=child, dep_kinds=[dict(kind=kind, target=None)])
                for parent, alias, child, kind in edges if parent == package["id"]]
        nodes.append(dict(id=package["id"], features=["default", "other_member"],
                          deps=deps, dependencies=[d["pkg"] for d in deps]))
    return dict(version=1, packages=packages, resolve=dict(nodes=nodes), workspace_members=["a"])


def signed(command, body, worker="worker", files=(("src", "hash", 42, False),)):
    """A Cargo log for `command` with a worker receipt over `files`, or over the fixture file set."""
    cargo = " ".join(f"'{arg}'" if "=" in arg else arg for arg in command[command.index("--") + 1:])
    source = dict(schema="rch.source_content_receipt.v1", root_count=1, worker_id=worker,
                  command_exit_code=0, command_sha256=hashlib.sha256(cargo.encode()).hexdigest(),
                  roots=[dict(is_primary=True, file_count=len(files), files=[
                      dict(path=path, sha256=digest, byte_count=size, executable=executable)
                      for path, digest, size, executable in files])])
    source["receipt_root"] = hashlib.sha256(json.dumps(source, separators=(",", ":")).encode()).hexdigest()
    return f"{body}[RCH] remote {worker} (1.0s)\n[RCH] source content receipt: {json.dumps(source)}\n"


ATTEMPT = "rchw-0b9f5a3c-7c1d-4e0a-9b55-3f2a1c4d5e6f"


def receipt(outcome, rc=0, attempt=ATTEMPT, **changed):
    """What rch 2.1.50 writes on its standard output at the end of one `rch exec --json`, without its measurements."""
    body = dict(api_version="1.0", command="cargo", outcome=outcome, location="remote", worker_id="worker")
    if outcome == "refused":
        body.update(location="local", refusal=dict(
            schema_version=1, source="capacity", disposition="transient", incident_code=None, local_wrapper_id=attempt,
            command_started=False, evidence_conflict=False, attempts=[]))
    else:
        body["admission"] = dict(local_wrapper_id=attempt, remote_build_id="7", worker_id="worker")
        if outcome == "completed":
            body["remote_exit_code"] = rc
        elif outcome == "collection_error":
            body.update(remote_exit_code=102, payload_exit_code=rc, error_code="RCH-E327")
            body["admission"]["terminal_acknowledged"] = True
    return json.dumps(body | changed).encode()


def broken_off(details):
    """What it writes when a request breaks off with an error that has no outcome of its own."""
    return json.dumps(dict(api_version="1.0", timestamp=1, command="exec", success=False, error=dict(
        code="RCH-E504", category="internal", message="Internal state error", details=details))).encode()


def selection(attempt=ATTEMPT):
    return (f"selection remains unconfirmed for {attempt}; lease retained for inspection or same-identity cancellation; "
            "command will not be replayed: worker selection outcome is unconfirmed; do not retry selection or execute "
            "locally: daemon disconnected without a response")


def lost_completion(attempt=ATTEMPT):
    return ("[RCH] remote worker completion unconfirmed; ownership retained for recovery (no local fallback). "
            f"Inspect build 7 with `rch jobs show {attempt}`\n")


def journal(attempt=ATTEMPT, **changed):
    """What `rch --json jobs show` answers about an attempt."""
    return json.dumps(dict(api_version="1.0", command="jobs show", success=True, data=dict(
        local_wrapper_id=attempt, remote_build_id=None, worker_id=None, state="queued", phase="selection_unconfirmed",
        owner_presence="absent", exit_code=None, terminal_acknowledged=False) | changed)).encode()


NO_JOURNAL = json.dumps(dict(api_version="1.0", command="jobs show", success=False, error=dict(code="RCH-E332"))).encode()


RUST_RAW = re.compile(r'b?r(#*)"')


def rust_code(text):
    """Blank comments, string and character literals so braces and keywords are real tokens."""
    out, i, n = list(text), 0, len(text)

    def starts_token(k):
        return k == 0 or not (text[k - 1].isalnum() or text[k - 1] == "_")

    while i < n:
        raw = RUST_RAW.match(text, i) if starts_token(i) else None
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
        elif text.startswith("/*", i):
            depth, end = 1, i + 2
            while end < n and depth:
                step = 2 if text.startswith(("/*", "*/"), end) else 1
                depth += {"/*": 1, "*/": -1}.get(text[end:end + 2], 0) if step == 2 else 0
                end += step
        elif raw:
            close = text.find('"' + raw[1], raw.end())
            end = n if close < 0 else close + 1 + len(raw[1])
        elif text[i] == '"' or (text.startswith('b"', i) and starts_token(i)):
            end = i + (2 if text[i] == "b" else 1)
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            end += 1
        elif text[i] == "'" and i + 1 < n and text[i + 1] == "\\":
            end = text.find("'", i + 3) + 1 or n
        elif text[i] == "'" and i + 2 < n and text[i + 2] == "'":
            end = i + 3
        else:
            i += 1
            continue
        for k in range(i, min(end, n)):
            if out[k] != "\n":
                out[k] = " "
        i = end
    return "".join(out)


RUST_MOD = re.compile(r"\bmod\s+(\w+)\s*([;{])")
RUST_PATH = re.compile(r"#\s*\[\s*path\s*=([^\]]*)\]\s*(?:#\s*\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?$")
RUST_PATH_IF = re.compile(r"#\s*\[\s*cfg_attr\b[^\]]*\bpath\s*=[^\]]*\]\s*(?:#\s*\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?$")
RUST_FN = re.compile(r"((?:#\s*\[[^\]]*\]\s*)+)(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)")


def rust_harness_tests(root):
    """Name each #[test] reachable from one Cargo target root as its harness prints it.

    Returns {name: ignored}. Follows `mod x;` to x.rs, x/mod.rs or the file that its `#[path]` names,
    and inline `mod x { }` blocks."""
    found = {}

    def walk(path, prefix, owns_dir):
        text = path.read_text()
        code = rust_code(text)
        blocks = []
        for match in RUST_MOD.finditer(code):
            if match[2] == "{":
                depth, end = 1, match.end()
                while end < len(code) and depth:
                    depth += {"{": 1, "}": -1}.get(code[end], 0)
                    end += 1
                blocks.append((match.start(), end, match[1]))

        def scope(at):
            return [name for start, end, name in blocks if start < at < end]

        for match in RUST_FN.finditer(code):
            attributes = re.findall(r"#\s*\[\s*(\w+)", match[1])
            if "test" in attributes:
                name = "::".join([*prefix, *scope(match.start()), match[2]])
                assert name not in found, f"duplicate test {name} under {root}"
                found[name] = "ignore" in attributes
        base = path.parent if owns_dir else path.parent / path.stem
        for match in RUST_MOD.finditer(code):
            if match[2] == ";":
                inline = scope(match.start())
                where = base.joinpath(*inline)
                before = code[:match.start()]
                assert not RUST_PATH_IF.search(before), f"conditional path of mod {match[1]} in {path}"
                named = RUST_PATH.search(before)
                if named:
                    # The literal is blank in `code`, which keeps every offset. Outside an inline block
                    # the name counts from the folder of this file, whatever the file is called.
                    literal = text[named.start(1):named.end(1)].strip()
                    assert re.fullmatch(r'"[^"\\]+"', literal), f"unread path {literal} in {path}"
                    places = [(where if inline else path.parent) / literal[1:-1]]
                else:
                    places = [where / f"{match[1]}.rs", where / match[1] / "mod.rs"]
                child = next((p for p in places if p.is_file()), None)
                assert child is not None, f"unresolved mod {match[1]} in {path}"
                walk(child, [*prefix, *inline, match[1]], bool(named) or child.name == "mod.rs")

    walk(root, [], True)
    return found


def interrupted_suite_stderr(command):
    """Time out a real blocked test, independently of interpreter and module startup."""
    # The fixture writes one byte on stdout after the failing test has finished,
    # then blocks on stdin. Neither stream can supply a verdict on stderr.
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(child.stdout, selectors.EVENT_READ)
                if not ready.select(timeout=30) or child.stdout.read(1) != b"H":
                    raise AssertionError("fixture did not signal entry to its blocking test")
            try:
                child.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                child.kill()
                _, stderr = child.communicate(timeout=10)
                if child.returncode != -signal.SIGKILL:
                    raise AssertionError("blocking test ended before interruption")
                return stderr.decode("utf-8", errors="replace") + "\nrunner timeout"
            raise AssertionError("fixture exited before the expected timeout")
        finally:
            if child.poll() is None:
                child.kill()


class Landing(unittest.TestCase):
    def test_cumulative_inventory_needs_exact_owners_from_the_judged_export(self):
        plan = (gate.ROOT / g1.PLAN).read_text()
        reg = tomllib.loads((gate.ROOT / g1.REGISTRY).read_text())
        by_key = {r["id"]: r for r in reg["invariants"]}
        for n, issue in ((17, "fos-3uj6m"), (21, "fos-im684"), (38, "fos-im684")):
            by_key[g1.number(n)].update(checker="missing", bead=issue)
        blockers = ["fos-3uj6m", "fos-im684", "fos-unrelated"]
        tasks = [{"id": "fos-gmu0o", "dependencies": [
            {"type": "blocks", "depends_on_id": b} for b in blockers]}]
        tasks += [dict(id=b, status="open", labels=["G1"]) for b in blockers]
        tasks += [dict(id=b, status="closed", labels=["G1"]) for b in ("fos-3uj6m.1", "fos-zckc7.5")]

        def judge(issues=tasks, rows=reg):
            return g1.inventory(plan, rows, "\n".join(map(json.dumps, issues)))

        rows, errors = judge()
        self.assertEqual((len(rows), len(g1.G0), len(g1.G1), errors), (57, 8, 24, {}))
        self.assertEqual(judge(tasks[:1])[1], dict.fromkeys((17, 21, 38), "missing owner"))
        old = copy.deepcopy(reg)
        for r in old["invariants"]:
            if r["id"] == "FOS-INV-17":
                r["bead"] = "fos-3uj6m.1"
            elif r["id"] in ("FOS-INV-21", "FOS-INV-38"):
                r["bead"] = "fos-zckc7.5"
        self.assertEqual(judge(rows=old)[1], dict.fromkeys((17, 21, 38), "inactive owner"))
        for change in ("related", "later", "unrelated"):
            altered, issues = copy.deepcopy(reg), copy.deepcopy(tasks)
            if change == "related":
                issues[0]["dependencies"][0]["type"] = "related"
            elif change == "later":
                issues[1]["labels"] = ["G3"]
            else:
                next(r for r in altered["invariants"] if r["id"] == "FOS-INV-17")["bead"] = "fos-unrelated"
            self.assertEqual(judge(issues, altered)[1], {17: "unrelated owner"})
        with self.assertRaisesRegex(ValueError, "duplicate tracker"):
            judge(tasks + [tasks[2]])
        with self.assertRaisesRegex(ValueError, "duplicate, foreign"):
            judge(rows={"invariants": reg["invariants"] + [reg["invariants"][0]]})
        by_key["FOS-INV-17"]["required_from"] = "G3"
        with self.assertRaisesRegex(ValueError, "disagrees"):
            judge()

    def test_g1_atlas_needs_both_the_projector_and_the_live_rebuild(self):
        # Synthetic Cargo output exercises the receipt parser and the join.
        # All unrelated suites and G0 are absent throughout this control.
        plan = dict(tree="fixture", mode="staged", run="cut", g1_invariants={},
                    files={p: [gate.sha(gate.ROOT / p)] for p in (g1.PLAN, g1.REGISTRY, g1.TRACKER)},
                    isolated={})
        for crate in {p.target.removesuffix("-test") for group in g1.PROBES.values() for p in group}:
            plan["isolated"][crate] = dict(harnesses=gate.expected_isolated_harnesses(crate),
                                           fixtures=gate.freeze_isolated(crate))
        g0 = dict(overall_verdict=gate.MISSING,
                  rows=[dict(invariant=g1.number(i), new_disposition=gate.MISSING) for i in g1.G0])

        def block(fixture, cases):
            lines = [f"Running tests/{fixture}.rs (target/debug/deps/{fixture}-cafe)",
                     f"running {len(cases)} tests"]
            for case in cases:
                lines.append(f"test {case} ... ok")
            for case, samples in cases.items():
                lines.append(f"---- {case} stdout ----")
                lines.extend("row=g1-observation cut " + sample for sample in samples)
            lines.append(f"test result: ok. {len(cases)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;")
            return "\n".join(lines) + "\n"

        region = block("sta01_mmr", {
            g1.SWAPPED_LEAF: ["mmr-inclusion 11 0 Ok(())", "mmr-swap 11 3 Err(MmrRootMismatch)"],
            g1.WITNESS_CHAIN.case: ["witness-stable 5 0 root-true", "witness-chain 5 2 broken-link-ack-refused-true"],
            g1.WITNESS_VIEWS.case: ["witness-views 4 3 0-1-2-2-3-Err(BootJournalMismatch)"],
            g1.WITNESS_DAMAGE.case: ["witness-read-damage 4 1 4-4-0"],
        }) + block("nuc02_e2e", {"nuc02_e2e_harness_passes_controls": [
            "region-projection 16 7 2,2,2,4,true,true,3,true,3,true,4,5,true,true,110,115",
            "region-rebuild 8 0 4,2,45,4,2,true,true,true",
            "region-lag 6 0 1,1,100,3,true,true",
            "region-authority 10 6 2,1,true,true,true,true,true,true,true,2",
            "region-mandatory 3 3 1,true,true",
        ]})
        cuts = block("sta01_hosted_mmr", {g1.ATLAS_CUT.case: [
            "atlas-cut 2 0 1-2-2", "atlas-unsettled 2 2 true-true", "atlas-short 2 2 true-true",
        ]})
        live = block("hst02", {g1.EMPTY_VIEW: [
            "atlas-live 5 0 5-0-5-1-true-true-true", "atlas-tail 5 5 4-4-true",
            "atlas-payload 5 2 true-true-true", "atlas-extra 5 1 true-true-true",
            "atlas-crlf 5 1 true-true-true",
        ]})
        passed = dict.fromkeys(("fos-nucleus-region-test", "hosted-plane-test", "sta01_mmr",
                                "nuc02_e2e", "sta01_hosted_mmr", "hst02"), gate.PASS)

        def judge(simulated, hosted):
            records = {target: gate.record(plan, target, 0, text) for target, text in (
                ("fos-nucleus-region-test", simulated), ("hosted-plane-test", hosted))}
            result = g1.audit(gate.ROOT, plan, records, passed, g0, gate._parse_harness_test_outcomes)
            self.assertEqual((result["expected"], len(result["later"])), (32, 25))
            self.assertFalse(result["promotion_credit"])
            return tuple(result["decisions"][g1.number(i)] for i in (14, 15))

        self.assertEqual(judge("", ""), (gate.MISSING, gate.MISSING))
        self.assertEqual(judge(region, live), (gate.MISSING, gate.MISSING))
        self.assertEqual(judge(region, cuts), (gate.PASS, gate.MISSING))
        self.assertEqual(judge(region, cuts + live), (gate.PASS, gate.PASS))
        self.assertEqual(judge(region, live.replace("atlas-extra 5 1 true-true-true",
                                                   "atlas-extra 5 1 true-true-false")),
                         (gate.MISSING, gate.FAIL))
        self.assertEqual(judge(region.replace("110,115", "110,110"), cuts + live), (gate.FAIL, gate.FAIL))
        self.assertEqual(judge(region.replace("4-4-0", "4-3-0"), cuts + live), (gate.FAIL, gate.PASS))
        self.assertEqual(judge(region.replace("0-1-2-2-3-", "0-2-2-2-3-"), cuts + live), (gate.FAIL, gate.PASS))

    def test_g1_witness_rejects_weaker_commitments_and_lost_intents(self):
        # A flushed receipt and a later buffered record are both above
        # the published head. Neither may appear at either clearance.
        # A failure before the Cargo footer must survive offline verification.
        observed = {
            "witness-views": ((4, 3, "0-1-2-2-3-Err(BootJournalMismatch)"),
                              (4, 3, "2-3-4-3-3-Err(BootJournalMismatch)")),
            "witness-read-damage": ((4, 1, "4-4-0"), (4, 1, "0-0-4")),
            "sync-corrupt-cut": ((1, 1, "true-true-true-true"), (2, 1, "false-false-false-false")),
            "sync-intent": ((2, 2, "1-1-777-0-0"), (2, 2, "1-0-0-0-0")),
            "sync-downgrade": ((1, 1, "Err(InvalidConfig)-true-true"), (1, 1, "Ok(1)-false-false")),
            "sync-overflow": ((19, 18, "Err(CheckpointCapacityExceeded)-Err(InvalidSequence)-16-true"),
                              (19, 18, "Ok(16)-Err(InvalidSequence)-16-true")),
        }
        for number in (17, 37):
            probes = {key: p for p in g1.PROBES[number] for key in p.observations}
            for key, (good, bad) in observed.items():
                if number == 37 and key == "sync-overflow":
                    continue
                probe = probes[key]
                self.assertIn(probe.case, gate.ISOLATED["fos-nucleus-region"]["cases"]["sta01_mmr"])
                self.assertEqual(probe.fixture, "sta01_mmr")
                self.assertEqual(g1.check_probe(probe, {}, ["ok"], gate.PASS, "h")["verdict"], gate.MISSING)
                self.assertEqual(g1.check_probe(probe, {key: good}, ["ok"], gate.PASS, "h")["verdict"], gate.PASS)
                for wrong in (bad, (good[0], good[1] + 1, good[2]), (good[0], good[1], good[2][:-1])):
                    result = g1.check_probe(probe, {key: wrong}, [], gate.MISSING, None)
                    self.assertEqual((result["verdict"], result["first_difference"]), (gate.FAIL, key))

    def test_g1_device_recovery_requires_the_surviving_bytes_and_each_fault(self):
        expected = {
            "device-cuts": (16, 16, "15-1-6"),
            "device-masks": (32, 3, "1-15-16"),
            "device-tears": (9 * 511, 2, "2555-2044-2044"),
            "device-order": (8, 4, "Err(ProtectionBehind)-2"),
            "device-damage": (9, 1, "4-Err(SharedDomain)-Err(Device(DeviceDisappeared))"),
        }
        weak = {
            "device-cuts": (16, 16, "16-0-6"),
            "device-masks": (32, 3, "17-15-0"),
            "device-tears": (9 * 511, 2, "2555-2044-0"),
            "device-order": (8, 4, "Ok(4)-4"),
            "device-damage": (9, 1, "4-Ok(4)-Err(Device(DeviceDisappeared))"),
        }
        cases = gate.ISOLATED["fos-refine"]["cases"]["sta01_device"]
        for number in (17, 37):
            probes = [p for p in g1.PROBES[number] if p.fixture == "sta01_device"]
            self.assertCountEqual([p.case for p in probes], cases)
            self.assertIn(number, g1.REMAINING)
            for p in probes:
                self.assertEqual(p.target, "fos-refine-test")
                key, = p.observations
                count, step, response = expected[key]
                def check(value, terminal=("ok",), suite=gate.PASS):
                    return g1.check_probe(p, {key: value}, list(terminal), suite, "digest")["verdict"]
                self.assertEqual(check(expected[key]), gate.PASS)
                self.assertEqual(check(expected[key], ()), gate.MISSING)
                self.assertEqual(check((0, step, response)), gate.MISSING)
                self.assertEqual(check((count - 1, step, response)), gate.FAIL)
                self.assertEqual(check(weak[key], (), gate.MISSING), gate.FAIL)

    def test_g1_region_requires_the_file_opened_by_cargo(self):
        root = Path(tempfile.mkdtemp(prefix="region-build-", dir=os.getenv("BIG_SCRATCH")))
        builds = [root / name for name in ("first", "second")]
        for directory in builds:
            directory.mkdir()
            (directory / "fos-nucleus-region").touch(mode=0o700, exist_ok=False)
        binary = builds[0] / "fos-nucleus-region"
        with binary.open("rb") as supplied:
            self.assertEqual(g1.cargo_region(builds[0], supplied), binary)
            # Equal bytes and the same executable name in a second build
            # directory still refer to another file.
            with self.assertRaisesRegex(ValueError, "Cargo subject"):
                g1.cargo_region(builds[1], supplied)
            with self.assertRaisesRegex(ValueError, "Cargo subject"):
                g1.cargo_region(root, supplied)

    def test_g1_region_timeout_cannot_erase_a_counterexample(self):
        probe = g1.PROBES[29][0]
        case = "fos-bzti-lost-reply-unknown-and-conflicting-retry-rejected"
        once = dict(status="passed", unit="fos-bzti", case=case, receipt="Unknown",
                    identical_retry_spent_once=True, conflicting="ConflictingRetry",
                    second_spend="PermitAlreadySpent", receiver_dispatches=1, receipts=1)
        twice = once | {"receiver_dispatches": 2}

        def judge(*replies):
            pending = iter(replies)
            output = io.StringIO()

            def execute(argv, **options):
                reply = next(pending, None) if argv[1:] == ["sec03", case] else None
                if reply is None:
                    raise subprocess.TimeoutExpired(argv, options["timeout"])
                return subprocess.CompletedProcess(argv, 0, json.dumps(reply).encode(), b"")

            with (mock.patch.object(g1.subprocess, "run", side_effect=execute),
                  mock.patch.object(sys, "stdout", output)):
                g1.run_region(Path(sys.executable), "cut")
            self.assertEqual(list(pending), [])
            log = ("Running tests/nuc02_e2e.rs (target/debug/deps/nuc02_e2e-beef)\n"
                   f"running 1 test\n---- {probe.case} stdout ----\n" + output.getvalue() +
                   "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n")
            seen = g1.observed({probe.target: {"log": log}}, "cut", {
                "fos-nucleus-region": {"harnesses": {"tests/nuc02_e2e.rs nuc02_e2e": "nuc02_e2e"}}})
            return g1.check_probe(probe, seen, ["ok"], gate.PASS, "h")["verdict"]

        self.assertEqual(judge(once, once), gate.PASS)
        self.assertEqual(judge(twice, twice), gate.FAIL)
        self.assertEqual(judge(None), gate.MISSING)
        self.assertEqual(judge(once, None), gate.MISSING)
        with self.assertRaisesRegex(ValueError, "unstable"):
            judge(once, twice)
        for row in (once, twice):
            partial = {k: v for k, v in row.items() if k != "receipts"}
            expected = gate.MISSING if row == once else gate.FAIL
            self.assertEqual(judge(row, None), expected)
            self.assertEqual(judge(partial, None), expected)

    def test_g1_finalizers_need_scheduler_service_and_separate_faults(self):
        service, admission, credit, priority, faults = g1.FINALIZER_PROBES
        self.assertEqual(g1.PROBES[25][-5:], list(g1.FINALIZER_PROBES))
        self.assertEqual(sum(len(p.observations) for p in g1.PROBES[25]), 20)
        values = {
            **{f"cleanup-{cpu}-2": (10, 0, "45499990,5000000,40499990,10,FinalizerOvercommitted")
               for cpu in ("Whole", "Shared")},
            **{f"cleanup-{cpu}-{p}": (10, 0, "8000006,5000000,3000006,10,FinalizerOvercommitted")
               for cpu in ("Whole", "Shared") for p in (6, 7)},
            "cleanup-admission": (4, 0, "FinalizerOvercommitted,FinalizerOvercommitted,true,FinalizerOvercommitted"),
            "cleanup-wide": (9, 0, "3"),
            "cleanup-credit": (3, 0, "FinalizerOvercommitted,FinalizerOvercommitted,true,"
                                     "FinalizerOvercommitted,FinalizerOvercommitted,true"),
            "cleanup-priority": (4, 0, "false,InvalidPriority,false,true,90000"),
            "storm-Sleepy": (1, 1, "late"), "storm-Early": (1, 1, "late"),
            "storm-Lazy": (2, 2, "idle"), "storm-Long": (1, 1, "ceiling"),
        }

        def verdict(probe, samples, terminal=("ok",), binding="bound"):
            return g1.check_probe(probe, samples, list(terminal), gate.PASS, binding)["verdict"]

        for probe in (service, admission, credit, priority, faults):
            self.assertEqual(verdict(probe, values), gate.PASS)
            self.assertEqual(verdict(probe, values, ()), gate.MISSING)
            self.assertEqual(verdict(probe, values, binding=None), gate.MISSING)
            self.assertEqual(verdict(probe, values, ("ok", "ok")), gate.FAIL)
            for name in probe.observations:
                count, step, value = values[name]
                self.assertEqual(verdict(probe, {name: (count, step, "wrong")}), gate.FAIL)
                self.assertEqual(verdict(probe, dict(values, **{name: (0, 0, value)})), gate.MISSING)
        for probe, key in ((admission, "cleanup-wide"), (credit, "cleanup-credit")):
            count, step, value = values[key]
            samples = values.copy()
            del samples[key]
            self.assertEqual(verdict(probe, samples), gate.MISSING)
            self.assertEqual(verdict(probe, samples | {key: (count - 1, step, value)}), gate.FAIL)
        self.assertEqual(verdict(faults, {"storm-Long": (1, 0, "ceiling")}), gate.FAIL)
        self.assertEqual(verdict(service, {"cleanup-Shared-2": values["cleanup-Shared-6"]}), gate.FAIL)
        self.assertEqual(verdict(faults, {"storm-Early": values["storm-Lazy"]}), gate.FAIL)

    def test_g1_observations_are_scoped_to_run_test_and_subject(self):
        probe = g1.PROBES[11][0]
        clean = "row=g1-observation r wx-sealed 3 0 clean"
        fault = "row=g1-observation r wx-alias 3 1 WritableExecutable"
        banner = "---- nuc05_wx_rules_and_per_page_census stdout ----\n"
        cargo = "     Running tests/nuc05.rs (target/debug/deps/nuc05-beef)\n"
        start = "running 1 test\ntest nuc05_wx_rules_and_per_page_census ... ok\n"
        finish = "\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        isolated = {"fos-nucleus-vm": {"harnesses": {
            "tests/nuc05.rs nuc05": "nuc05", "tests/nuc06.rs nuc06": "nuc06"}}}

        def observed(text, target="fos-nucleus-vm-test", wrap=True):
            log = cargo + start + text + finish if wrap else text
            return g1.observed({target: {"log": log}}, "r", isolated)

        def verdict(text, terminal=("ok",), suite=gate.PASS, binding="h"):
            return g1.check_probe(probe, observed(banner + text), list(terminal), suite, binding)["verdict"]

        both = clean + "\n" + fault
        self.assertEqual(verdict(both), gate.PASS)
        self.assertEqual(verdict(""), gate.MISSING)
        self.assertEqual(verdict(clean), gate.MISSING)
        self.assertEqual(verdict(both, ()), gate.MISSING)
        self.assertEqual(verdict(both, suite=gate.MISSING), gate.MISSING)
        self.assertEqual(verdict(both, binding=None), gate.MISSING)
        self.assertEqual(verdict(both.replace("alias 3", "alias 0")), gate.MISSING)
        self.assertEqual(verdict(both, ("ignored",)), gate.FAIL)
        self.assertEqual(verdict(both, ("ok", "ok")), gate.FAIL)
        self.assertEqual(verdict(both.replace("WritableExecutable", "clean")), gate.FAIL)
        self.assertEqual(verdict(both.replace("alias 3 1", "alias 3 2")), gate.FAIL)
        # A wrong terminal remains red when the other half of the experiment disappeared.
        self.assertEqual(verdict(fault.replace("WritableExecutable", "clean"), (), gate.MISSING), gate.FAIL)
        self.assertEqual(verdict(both.replace("alias", "other").replace("sealed", "alias")
                                 .replace("other", "sealed")), gate.FAIL)
        for changed in (both, banner + both + "\n" + fault, banner + both.replace(" r ", " s "),
                        banner.replace("census", "x") + both, banner + "test result: ok\n" + both):
            with self.assertRaisesRegex(ValueError, "foreign, stale or repeated"):
                observed(changed)
        with self.assertRaisesRegex(ValueError, "foreign, stale or repeated"):
            observed(banner + both, "fos-refine-test")
        # RCH may put stderr after stdout or in the middle of a libtest
        # block. A different harness on the same target is not a substitute.
        second = cargo.replace("nuc05", "nuc06")
        sample = observed(banner + both)
        for log in (start + banner + both + finish + cargo,
                    start + banner + clean + "\n" + cargo + fault + finish):
            self.assertEqual(observed(log, wrap=False), sample)
        for log in (start + banner + both + finish + second,
                    cargo + start + finish + second + start + banner + both + finish,
                    cargo + banner + both + start + finish):
            with self.assertRaisesRegex(ValueError, "foreign, stale or repeated"):
                observed(log, wrap=False)

        # A verified shorter chain after a lost acknowledgement is still a
        # counterexample. A refusal on the wrong record also fails replay.
        recovery = g1.SYNC_RECOVERY
        self.assertIn(recovery, g1.PROBES[17])
        self.assertIn(recovery, g1.PROBES[37])
        self.assertIn(17, g1.REMAINING)
        def recovery_state(samples):
            return g1.check_probe(recovery, samples, ["ok"], gate.PASS, "h")["verdict"]

        repair = {"sync-repair-1-1": (1, 0, "1-2-true-Ok(())"),
                  "sync-repair-1-2": (2, 0, "2-4-true-Ok(())"),
                  "sync-repair-2-1": (2, 0, "2-3-true-Ok(())"),
                  "sync-repair-2-2": (3, 0, "3-5-true-Ok(())"),
                  "sync-repair-3-1": (3, 0, "3-4-true-Ok(())"),
                  "sync-repair-3-2": (4, 0, "4-6-true-Ok(())")}
        self.assertEqual(recovery_state(repair), gate.MISSING)
        refusal = "Some(IntegrityRepairRequired)"
        for first in (1, 2, 3):
            name = f"sync-lost-{first}"
            seq = first + 2
            missing = f"{seq - 1}-{refusal}-{refusal}"
            for row in ((seq, seq - 1, missing), (seq, 0, f"{seq - 1}-None-None"),
                        (seq, seq, f"{seq - 1}-{refusal}-None")):
                self.assertEqual(recovery_state(repair | {name: row}), gate.FAIL)
            repair[name] = (seq, seq, missing)
        self.assertEqual(recovery_state(repair), gate.PASS)

        # An intact MMR and a damaged earlier record can coexist. Require
        # the first broken link and the refusal of a later acknowledgement.
        chain = g1.WITNESS_CHAIN
        self.assertIn(chain, g1.PROBES[14])
        self.assertEqual(chain.case, g1.PROBES[37][0].case)
        def chain_state(samples):
            return g1.check_probe(chain, samples, ["ok"], gate.PASS, "h")["verdict"]

        stable = {"witness-stable": (5, 0, "root-true")}
        self.assertEqual(chain_state(stable), gate.MISSING)
        for seq, refused, expected in ((2, "true", gate.PASS), (4, "true", gate.FAIL), (2, "false", gate.FAIL)):
            row = (5, seq, f"broken-link-ack-refused-{refused}")
            self.assertEqual(chain_state(stable | {"witness-chain": row}), expected)

        # One cancel waiter can be bypassed twice. Either implementation
        # must detect the third turn, even if the other one never ran.
        bound, campaigns, *finalizers = g1.PROBES[25]
        def replay(probe, rows):
            return g1.check_probe(probe, rows, ["ok"], gate.PASS, "h")["verdict"]

        # A restart at sequence two is not evidence of a clean replay at
        # four. Keep the wrong result even when another reply was lost.
        projection = g1.ATLAS_REPLAY
        self.assertIn(projection, g1.PROBES[14])
        self.assertIn(projection, g1.PROBES[15])
        p = dict(status="passed", case=g1.REGION["projection"][1], unit="fos-0n0w",
                 prior_seq=2, unpublished_seq=2, stopped_seq=2, committed_seq=4,
                 rolled_back_on_cut=True, digest_matches_clean_replay=True,
                 first_difference=3, fork_refused=True, damaged_seq=3, kept_view=True,
                 restart_seq=4, interrupted_rebuilds=5, allocation_refused=True,
                 recovered_head_matches=True, prior_sum=110, restart_sum=115)
        snapshot = {"region-projection": g1.project_region("projection", p),
                    "region-rebuild": (8, 0, "4,2,45,4,2,true,true,true"),
                    "region-lag": (6, 0, "1,1,100,3,true,true"),
                    "region-authority": (10, 6, "2,1,true,true,true,true,true,true,true,2"),
                    "region-mandatory": (3, 3, "1,true,true")}
        self.assertIsNone(sta03.check_unit_invariants("fos-0n0w", p))
        self.assertEqual(replay(projection, snapshot), gate.PASS)
        takeover = dict(status="passed", unit="fos-75i1",
                        case="fos-75i1-stalled-projection-conflicting-batches-and-appender-takeover",
                        generation=2, durable_commits=1, lost_reply_reconciled=True,
                        stale_second_rejected=True, old_appender_fenced=True,
                        changed_precondition_rejected=True, changed_payload_rejected=True,
                        stale_takeover_rejected=True, delayed_writer_fenced=True, active_appender=2)
        self.assertIsNone(sta03.check_unit_invariants("fos-75i1", takeover))
        self.assertEqual(g1.project_region("authority", takeover), snapshot["region-authority"])
        for field, wrong in (("changed_payload_rejected", False), ("stale_takeover_rejected", False),
                             ("delayed_writer_fenced", 1), ("active_appender", 1)):
            omitted = takeover.copy()
            del omitted[field]
            self.assertIsNotNone(sta03.check_unit_invariants("fos-75i1", omitted))
            missing = g1.project_region("authority", omitted)
            self.assertEqual(replay(projection, snapshot | {"region-authority": missing}), gate.MISSING)
            altered = {**takeover, field: wrong}
            self.assertIsNotNone(sta03.check_unit_invariants("fos-75i1", altered))
            failed = g1.project_region("authority", altered)
            self.assertEqual(replay(projection, snapshot | {"region-authority": failed}), gate.FAIL)
        for field, wrong in (("unpublished_seq", 4), ("stopped_seq", 3), ("committed_seq", 2),
                             ("first_difference", 0), ("fork_refused", False), ("damaged_seq", 2),
                             ("kept_view", 1), ("restart_seq", 2), ("interrupted_rebuilds", 4),
                             ("allocation_refused", False), ("recovered_head_matches", False),
                             ("prior_sum", 115), ("restart_sum", 110)):
            altered = {**p, field: wrong}
            self.assertIsNotNone(sta03.check_unit_invariants("fos-0n0w", altered))
            altered.pop("prior_seq")
            row = g1.project_region("projection", altered)
            self.assertEqual(replay(projection, {"region-projection": row}), gate.FAIL)
        self.assertEqual(replay(projection, {"region-rebuild": (8, 0, "4,2,44,4,2,true,true,true")}), gate.FAIL)
        inspect = {"atlas-cut": (2, 0, "1-2-2"), "atlas-unsettled": (2, 2, "true-true")}
        self.assertEqual(replay(g1.ATLAS_CUT, inspect), gate.MISSING)
        for value, state in (("true-true", gate.PASS), ("true-false", gate.FAIL), ("false-true", gate.FAIL)):
            rows = inspect | {"atlas-short": (2, 2, value)}
            self.assertEqual(replay(g1.ATLAS_CUT, rows), state)

        live = g1.PROBES[15][0]
        self.assertEqual((live.fixture, live.embedding), ("hst02", "Hosted"))
        self.assertEqual(live.seed, "crates/services/hosted-plane/tests/hst02.rs#" + live.case)
        observed_view = {
            "atlas-live": (5, 0, "5-0-5-1-true-true-true"),
            "atlas-tail": (5, 5, "4-4-true"),
            "atlas-payload": (5, 2, "true-true-true"),
            "atlas-extra": (5, 1, "true-true-true"),
            "atlas-crlf": (5, 1, "true-true-true"),
        }
        self.assertEqual(replay(live, observed_view), gate.PASS)
        for name in observed_view:
            partial = {k: v for k, v in observed_view.items() if k != name}
            self.assertEqual(replay(live, partial), gate.MISSING)
        for name, wrong in (
            ("atlas-live", (5, 0, "5-1-5-1-true-true-true")),
            ("atlas-live", (5, 0, "5-0-5-1-true-false-true")),
            ("atlas-tail", (5, 5, "4-5-true")),
            ("atlas-payload", (5, 1, "true-true-true")),
            ("atlas-payload", (5, 2, "false-true-true")),
            ("atlas-extra", (5, 1, "true-false-true")),
            ("atlas-crlf", (5, 1, "true-true-false")),
        ):
            with self.subTest(name=name, wrong=wrong):
                self.assertEqual(replay(live, observed_view | {name: wrong}), gate.FAIL)
        self.assertEqual(replay(live, {"atlas-extra": (5, 1, "true-true-false")}), gate.FAIL)

        lanes = {"lanes-Whole": (152, 0, "33"), "lanes-Shared": (152, 0, "35")}
        self.assertEqual(replay(campaigns, lanes), gate.PASS)
        self.assertEqual(replay(campaigns, {"lanes-Shared": (152, 0, "34")}), gate.FAIL)
        self.assertEqual(replay(campaigns, {"lanes-Whole": (104, 0, "33")}), gate.FAIL)
        observed_turns = {}
        for kind in ("Whole", "Shared"):
            label = f"cancel-{kind}-bypassed"
            observed_turns[f"cancel-{kind}-served"] = (3, 0, "clean")
            self.assertEqual(replay(bound, observed_turns), gate.MISSING)
            for wrong in ((3, 0, "clean"), (3, 2, "Starvation-0"), (3, 3, "Order-0")):
                self.assertEqual(replay(bound, {label: wrong}), gate.FAIL)
            observed_turns[label] = (3, 3, "Starvation-0")
        self.assertEqual(replay(bound, observed_turns), gate.PASS)
        # A clean cancellation campaign alone must still leave INV-25 unrun.
        self.assertEqual(len(finalizers), 5)
        lanes_only = observed_turns | lanes
        self.assertEqual(g1.verdict([replay(p, lanes_only) for p in g1.PROBES[25]]), gate.MISSING)
        self.assertTrue(all(replay(p, lanes_only) == gate.MISSING for p in finalizers))
        self.assertNotIn(25, g1.REMAINING)

        donation = g1.PROBES[34][0]
        charge = {"donation-cost": (1, 0, "50,7,1500000,1500000"),
                  "donation": (2, 0, "true,false,0,500000,1500000,true")}
        self.assertEqual(replay(donation, charge), gate.MISSING)
        charge["donation-throttle"] = (3, 3, "Err(DonatedBudgetThrottled(50))")
        self.assertEqual(replay(donation, charge), gate.PASS)
        for name, wrong in (("donation-cost", "50,8,1500000,1500000"),
                            ("donation", "true,true,0,500000,1500000,true"),
                            ("donation", "true,false,0,500000,0,true"),
                            ("donation-throttle", "Ok(())")):
            count, step, _ = charge[name]
            self.assertEqual(replay(donation, {name: (count, step, wrong)}), gate.FAIL)

        # A reservation retry does not try to spend the permit again. Require
        # both paths and check the independent receiver and the receipt list.
        spend = dict(status="passed", unit="fos-bzti",
                     case="fos-bzti-lost-reply-unknown-and-conflicting-retry-rejected",
                     receipt="Unknown", identical_retry_spent_once=True, conflicting="ConflictingRetry",
                     second_spend="PermitAlreadySpent", receiver_dispatches=1, receipts=1)
        spend_probe = g1.PROBES[29][0]

        def spend_state(payload):
            sample = g1.project_region("spend", payload)
            return g1.check_probe(spend_probe, {"region-spend": sample}, ["ok"], gate.PASS, "h")["verdict"]

        self.assertEqual(spend_state(spend), gate.PASS)
        for key in ("second_spend", "receipts", "receiver_dispatches"):
            incomplete = {k: v for k, v in spend.items() if k != key}
            self.assertEqual(spend_state(incomplete), gate.MISSING)
            self.assertEqual(spend_state(incomplete | {"receipt": "Confirmed"}), gate.FAIL)
            other = "receipts" if key != "receipts" else "receiver_dispatches"
            self.assertEqual(spend_state(incomplete | {other: 2}), gate.FAIL)
        for change in (dict(second_spend="Confirmed"), dict(receipt="Confirmed"),
                       dict(second_spend="IntentNotDurable"), dict(receiver_dispatches=2),
                       dict(receipts=0), dict(receiver_dispatches=True), dict(identical_retry_spent_once=1)):
            self.assertEqual(spend_state(spend | change), gate.FAIL)
        for change in (dict(unit="fos-vnws"), dict(case="unrelated"), dict(status="failed"),
                       dict(receipt="secret-key"), dict(receipts=1.0)):
            with self.assertRaises(ValueError):
                spend_state(spend | change)

        # The stopped consumer runs through teardown. The trace must witness
        # both the lost records and the later decision to admit an effect.
        from test_nuc12_e2e import FOS_5DANJ_STEPS
        steps = list(map(list, FOS_5DANJ_STEPS))
        samples = g1.teardown_samples({"check": "fos-5danj", "steps": steps})
        self.assertEqual(samples, {"reserve": (22, 0, "clean"), "permit": (22, 18, "mismatch"),
                                   "protected": (22, 10, "mismatch")})
        for pos in range(len(steps)):
            damaged = copy.deepcopy(steps)
            damaged[pos][1] += "?"
            rows = g1.teardown_samples({"check": "fos-5danj", "steps": damaged})
            self.assertEqual(rows["reserve"], (22, pos + 1, "mismatch"))
        self.assertEqual(g1.teardown_samples({"check": "fos-5danj", "steps": []}), {})

    def test_lab_terminals_require_exact_case_inventory(self):
        self.assertEqual(len(set(fuzz.CASES[:18])), 18)
        self.assertEqual(fuzz.CASES[18:], (
            "efi-x86_64-4096-1", "efi-x86_64-4096-2",
            "efi-aarch64-4096-1", "efi-aarch64-4096-2",
            "efi-aarch64-16384-1", "efi-aarch64-16384-2",
            "efi-divergence", "efi-reduced-divergence", "efi-missing", "efi-truncated", "efi-trailing",
        ))
        for cases, size in ((simdev.CASES, 28), (fuzz.CASES, 29)):
            self.assertEqual(len(set(cases)), size)
            rows = [dict(case=name, status="passed") for name in cases]
            self.assertEqual(lab_cases.reconcile(cases, rows)[0], 0)
            self.assertEqual(lab_cases.reconcile(cases, [])[1]["cases_unrun"], size)
            for i, name in enumerate(cases):
                code, result = lab_cases.reconcile(cases, rows[:i] + rows[i+1:])
                self.assertEqual((code, result["unrun"]), (2, [name]))
                for replacement, verdict in (
                    (dict(status="did-not-run"), 2), (dict(status="unknown"), 1),
                    (dict(status="failed", first_divergence="fault missed"), 1),
                    (dict(case="foreign"), 1), (dict(case=cases[i-1]), 1),
                ):
                    changed = rows.copy()
                    changed[i] = dict(rows[i], **replacement)
                    self.assertEqual(lab_cases.reconcile(cases, changed)[0], verdict)

    def test_lab_device_trace_requires_every_ordered_event(self):
        for profile in ("clean", "empty", "short", *simdev.FAULTS):
            plan, wanted = simdev.boot_fixture(profile)
            self.assertEqual(wanted["plan_sha256"], hashlib.sha256(plan).hexdigest())
            for i in range(len(wanted["events"])):
                changed = copy.deepcopy(wanted)
                changed["events"].pop(i)
                changed["event_count"] -= 1
                changed["trace_sha256"] = hashlib.sha256("\n".join(changed["events"]).encode()).hexdigest()
                self.assertEqual(simdev.first_difference(wanted, changed), f"first differing event {i+1}")
            for key in ("plan_sha256", "trace_sha256", "earliest_fault"):
                changed = wanted.copy()
                del changed[key]
                self.assertIsNotNone(lab_cases.check_fields(wanted, changed))

    def test_lab_runner_rejects_ambiguous_or_leaking_observations(self):
        # Exercise the actual subprocess, JSON decoder and redacted terminal.
        args = argparse.Namespace(bin=Path(sys.executable), tree="unbound")
        run = lab_cases.Cases("lab09", __file__, args)
        for index, (program, verdict) in enumerate((
            ('print(\'{"status":"passed"}\')', "passed"),
            ("pass", "did-not-run"),
            ('print(\'{"status":"failed","status":"passed"}\')', "failed"),
            ('print("[]")', "failed"),
            ('import os; print(os.environ["FOS_LAB09_CANARY_TOKEN"])', "failed"),
        )):
            run.case(str(index), ["-IBc", program], b"decoder", 0, {"status": "passed"})
            self.assertEqual(run.events[-1]["status"], verdict)
        self.assertTrue(run.events[-1]["leaked_canary"])
        self.assertNotIn("CANARY_LAB09_", json.dumps(run.events))

    def setUp(self):
        self.expected = dict(tree="a", lock="b", run="c", mode="fixture", subjects={},
                             files={"src": ["hash", 42, False]},
                             harnesses={"tests/controls.rs controls": "controls"},
                             fixtures={"controls": dict(embedding="Simulated", fixture="d",
                                                        cases=["refuse"])},
                             commands={"cargo-test": ["rch", "exec", "--", "cargo", "test"]})
        self.log = ("     Running tests/controls.rs (target/controls-abcd)\n"
                    "running 1 test\n"
                    "test refuse ... ok\n"
                    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
                    "[RCH] remote worker (1.1s)\n")
        source = dict(schema="rch.source_content_receipt.v1", root_count=1, worker_id="worker",
                      command_exit_code=0, command_sha256=hashlib.sha256(b"cargo test").hexdigest(),
                      roots=[dict(is_primary=True, file_count=1, files=[
                          dict(path="src", sha256="hash", byte_count=42, executable=False)])])
        data = json.dumps(source, separators=(",", ":")).encode()
        source["receipt_root"] = hashlib.sha256(data).hexdigest()
        self.log += "[RCH] source content receipt: " + json.dumps(source) + "\n"
        self.row = gate.record(self.expected, "cargo-test", 0, self.log)

    def evaluate(self, *rows):
        result = gate.judge(self.expected, dict(manifest=self.expected, receipts=list(rows)))
        return gate.verdict(result.values())

    def test_ordered_triples(self):
        for case in itertools.product(["passed", "failed", "did not run"], repeat=3):
            self.assertEqual(gate.verdict(case), 1 if "failed" in case
                             else 0 if case.count("passed") == 3 else 2)
        with self.assertRaises(ValueError):
            gate.verdict([])

    def test_offline_success_and_absent_or_duplicate_results(self):
        self.assertEqual(self.evaluate(self.row), 0)
        self.assertEqual(self.evaluate(), 2)
        self.assertEqual(self.evaluate(gate.record(self.expected, "cargo-test", None, self.log)), 2)
        self.assertEqual(self.evaluate(gate.record(self.expected, "cargo-test", 103, self.log)), 2)
        for count in ("01", "\u0661", "9" * 5000):
            for marker in ("running 1 test", "1 passed"):
                damaged = self.log.replace(marker, marker.replace("1", count))
                self.assertEqual(self.evaluate(gate.record(self.expected, "cargo-test", 0, damaged)), 2)
        with self.assertRaisesRegex(ValueError, "stale receipt"):
            self.evaluate(dict(self.row, log=self.log + "test forged ... ok"))
        with self.assertRaises(ValueError):
            self.evaluate(self.row, self.row)
        with self.assertRaises(ValueError):
            self.evaluate(dict(self.row, target="other"))
        with self.assertRaises(ValueError):
            gate.decode('{"tree":"a","tree":"b"}')
        with self.assertRaises(ValueError):
            gate.decode('{"tree":')

    def test_another_library_cannot_supply_the_target_banner(self):
        fixtures = {"fos-lab": dict(embedding="Simulated", cases=["refuse"])}
        log = self.log.replace("tests/controls.rs (target/controls-abcd)",
                               "unittests src/lib.rs (target/fos_lab-1234)")
        banners = {"unittests src/lib.rs fos_lab": "fos-lab"}
        self.assertEqual(gate.tests(log, 0, fixtures, banners)["fos-lab"], gate.PASS)
        wrong = log.replace("fos_lab-1234", "fos_reference-1234")
        self.assertEqual(gate.tests(wrong, 0, fixtures, banners)["fos-lab"], gate.MISSING)

    def test_registry_fixture_requires_its_own_library_and_each_case(self):
        name = "registry-check"
        fixture = gate.freeze()[name]
        self.assertEqual(fixture["embedding"], "Static")
        cases = fixture["cases"]
        self.assertIn("tests::each_due_model_requires_its_own_owner", cases)
        self.assertIn("tests::live_cargo_edges_follow_the_scaffold_policy", cases)
        self.assertIn("tests::gov02_tests::real_workspace_registries_and_sources_pass_gov02", cases)
        self.assertIn(
            "tests::gov02_tests::gov06_deps_admission_and_closure_rejects_unreviewed_transitive_tokio_and_kernel_ext",
            cases,
        )
        self.assertIn(
            "tests::gov02_tests::gov09_g2_dev_tool_rows_and_genmc_record_refusal",
            cases,
        )
        self.assertGreaterEqual(len(cases), 21)
        log = self.log.replace("tests/controls.rs (target/controls-abcd)",
                               "unittests src/lib.rs (target/registry_check-abcd)")
        log = log.replace("test refuse ... ok\n", "".join(f"test {c} ... ok\n" for c in cases))
        log = log.replace("1 passed", f"{len(cases)} passed").replace(
            "running 1 test", f"running {len(cases)} tests")

        def judge(output):
            banners = {"unittests src/lib.rs registry_check": name}
            return gate.tests(output, 0, {name: fixture}, banners)[name]

        self.assertEqual(judge(log), gate.PASS)
        self.assertEqual(judge(log.replace("registry_check-", "fos_lab-")), gate.MISSING)
        self.assertEqual(judge(log.replace(cases[0], "tests::unrelated")), gate.MISSING)
        self.assertEqual(judge(log.replace(cases[0], cases[1])), gate.FAIL)

    def service_lines(self):
        shared = [("clock", "monotone"), ("entropy", "filled"), ("network", "roundtrip"),
                  ("process", "exited"), ("ipc", "consumed")]
        fixtures = [(origin, case, value) for origin in ("Simulated", "Hosted") for case, value in shared]
        fixtures += [
            ("Simulated", "storage", "eof"),
            ("Hosted", "storage", "eof", "reopened"),
            ("Hosted", "queued", "released", "released"),
            ("Hosted", "probe", "retained", "released", "extra_request", "extra_request"),
            ("Hosted", "lost_reply", "unknown", "consumed"),
            ("Hosted", "cancel_before", "pending", "cancelled", "released"),
            ("Hosted", "cancel_after", "pending", "reply", "released"),
            ("Hosted", "reply_first", "pending", "reply", "released"),
            ("Hosted", "cancel_malformed", "pending", "unknown", "released"),
        ]
        return [f"row=service os=linux origin={origin} case={case} step={i} "
                f"expected={value} observed={value}"
                for origin, case, *states in fixtures for i, value in enumerate(states)]

    def test_services_require_both_origins_and_every_cleanup(self):
        lines = self.service_lines()
        log = "\n".join(lines)

        def judge(output):
            return gate.service_vectors(output, "linux")

        self.assertEqual(judge(log), gate.PASS)
        self.assertEqual(judge(""), gate.MISSING)
        self.assertEqual(judge(log.replace("os=linux", "os=macos")), gate.MISSING)
        for step in ("00", "\u0660", "9" * 5000):
            self.assertEqual(judge(log.replace("step=0 ", f"step={step} ", 1)), gate.FAIL)
        for line in lines:
            self.assertEqual(judge(log.replace(line, "")), gate.MISSING)
            self.assertEqual(judge(log + "\n" + line), gate.FAIL)
        self.assertEqual(judge(log.replace("Hosted", "Simulated")), gate.FAIL)
        self.assertEqual(judge(log.replace("observed=unknown", "observed=cancelled")), gate.FAIL)
        self.assertEqual(judge("\n".join(lines[::-1])), gate.MISSING)
        damaged = "\n".join(lines[:-1]).replace("observed=released", "observed=retained")
        self.assertEqual(judge(damaged), gate.FAIL)
        self.assertEqual(gate.tests(damaged, None, {"services": {}}, {})["cargo-test"], gate.FAIL)

    def test_hosted_campaign_needs_both_harness_and_seeded_fault(self):
        cases = gate.CASES["services"]
        marker = "row=exec os=macos arch=arm64 target=services sha256=" + "a" * 64
        log = "\n".join(["[RCH] remote worker (1.1s)", marker, "running 11 tests",
                         *(f"test {name} ... ok" for name in cases),
                         *self.service_lines(),
                         "test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"])
        log = log.replace("os=linux", "os=macos")

        def check(output, rc=0):
            return hosted.evaluate("macos", rc, output, {"cases": cases})

        verdict, rows = check(log)
        self.assertEqual(verdict, gate.PASS)
        self.assertEqual(len({(e["case"], e["step"]) for e in rows}), 27)
        self.assertTrue(all(e["result"] == gate.PASS for e in rows))
        for damaged in (log.replace(marker, ""), log.replace("os=macos", "os=linux"),
                        log.replace("cleanup_probe_detects_a_surviving_socket_copy", "other"),
                        log.replace("running 11 tests", "running 0 tests")):
            self.assertEqual(check(damaged)[0], gate.MISSING)
        self.assertEqual(check(log, 120)[0], gate.MISSING)
        self.assertEqual(check(log, -6)[0], gate.FAIL)
        probe = next(line for line in log.splitlines() if "observed=retained" in line)
        for malformed, reason in (
                (log + "\n" + probe, "duplicate step"),
                (log.replace("expected=retained", "expected=released"), "foreign expectation")):
            verdict, rows = check(malformed)
            self.assertEqual(verdict, gate.FAIL)
            self.assertEqual([(e["case"], e["step"], e["fault"]) for e in rows
                              if e["result"] == gate.FAIL], [("probe", 0, reason)])
        for unexpected in ("released", "SECRET_CANARY"):
            verdict, rows = check(log.replace("observed=retained", f"observed={unexpected}"), None)
            self.assertEqual(verdict, gate.FAIL)
            self.assertEqual([e["case"] for e in rows if e["result"] == gate.FAIL], ["probe"])
            self.assertNotIn("SECRET_CANARY", json.dumps(rows))

    def test_hosted_repeat_requires_a_fresh_worker_job(self):
        source = dict(worker_id="worker", build_id="101", receipt_root="c" * 64)
        builds = set()
        self.assertEqual(hosted.fresh_source(source, builds)["build"], "101")
        with self.assertRaisesRegex(ValueError, "reused"):
            hosted.fresh_source(source, builds)
        for field, value in (("worker_id", "file:///private"), ("build_id", True),
                             ("build_id", "0101"),
                             ("build_id", "SECRET_CANARY")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "identity"):
                hosted.fresh_source(dict(source, **{field: value}), builds)
        hosted.fresh_source(dict(source, build_id="102"), builds)
        self.assertEqual(len(builds), 2)

    def test_registry_cli_requires_current_complete_events(self):
        self.assertEqual(len(set(case for case, _, _ in gate.GOV02_CASES)), 58)
        base = "9" * 40
        run = "00000000-1111-2222-3333-444444444444"
        common = dict(tree=base, run=run, embedding="Static",
                      replay_cmd="python3 -IB scripts/test_gov02_e2e.py --bin target/debug/registry-check")
        events = [
            dict(common, step=i, case=case, attempt="fos-gov02-e2e-fixture",
                 target="registry-check", fixture="1" * 64,
                 compiled=case in gate.gov02.COMPILED_CASES,
                 elapsed_ms=1, first_divergence=None, matched=True,
                 expected=code, observed=code, leaked_canary=False,
                 diagnostic=gate.gov02_diagnostic(code, fields))
            for i, (case, code, fields) in enumerate(gate.GOV02_CASES, 1)
        ]
        summary = dict(common, attempt="fos-gov02-e2e-fixture", expected=58, passed=58,
                       failed=[], unrun=[], duplicates=[], foreign=[], events="events.jsonl")

        def judge(rows, terminal=summary):
            log = "".join("row=gov02 " + json.dumps(r) + "\n" for r in rows)
            log += "row=gov02-summary " + json.dumps(terminal)
            return gate.gov02_vectors(log, base, False)

        self.assertEqual(judge(events), gate.PASS)
        for name in ("wct-implemented-no-run", "wct-partial-no-run"):
            index = next(i for i, event in enumerate(events) if event["case"] == name)
            self.assertEqual(judge(events[:index] + events[index + 1:]), gate.MISSING)
            wrong = dict(events[index], diagnostic=events[1]["diagnostic"], observed=0)
            self.assertEqual(judge(events[:index] + [wrong] + events[index + 1:]), gate.FAIL)
        preview = dict(self.expected, base=base, mode="staged", subjects=gate.subjects(True),
                       commands={"cargo-test": ["rch", "exec", "--no-overlay", "--", "cargo", "test"]},
                       fixtures={"gov02_e2e": dict(cases=["refuse"])},
                       harnesses={"tests/controls.rs controls": "gov02_e2e"})
        log = self.log + "".join("row=gov02 " + json.dumps(r) + "\n" for r in events)
        log += "row=gov02-summary " + json.dumps(summary)
        receipt = gate.record(preview, "cargo-test", 0, log)
        verdicts = gate.judge(preview, dict(manifest=preview, receipts=[receipt]))
        self.assertEqual(verdicts["gov02_e2e"], gate.PASS)
        self.assertEqual(verdicts["committed tree"], gate.MISSING)
        self.assertEqual(gate.gov02_vectors(log, base, True), gate.MISSING)
        self.assertEqual(judge([]), gate.MISSING)
        self.assertEqual(judge(events[:-1]), gate.MISSING)
        self.assertEqual(judge(events[:1] + events[:-1]), gate.MISSING)
        self.assertEqual(judge(events, dict(summary, tree="0" * 40)), gate.MISSING)
        self.assertEqual(judge(events, dict(summary, passed=0)), gate.FAIL)
        for key, value in (("attempt", "other"), ("case", "missing"), ("tree", "foreign"),
                           ("embedding", "Native"), ("step", True), ("target", "other")):
            self.assertEqual(judge([dict(events[0], **{key: value})] + events[1:]), gate.MISSING)
        for key, value in (("diagnostic", "status=passed"), ("observed", 0), ("expected", 0),
                           ("compiled", True)):
            self.assertEqual(judge(events[:2] + [dict(events[2], **{key: value})] + events[3:]), gate.FAIL)
        bad = dict(events[2], observed=0)
        self.assertEqual(judge([events[0], bad]), gate.FAIL)
        partial = "row=gov02 " + json.dumps(bad)
        self.assertEqual(gate.gov02_vectors(partial, base, False), gate.FAIL)
        tail = '\nrow=gov02 {"step":\nrunner timeout'
        self.assertEqual(gate.tests(tail, None, {"gov02_e2e": {}}, {}, base)["cargo-test"],
                         gate.MISSING)
        result = gate.tests(partial + tail, None, {"gov02_e2e": {}}, {}, base)
        self.assertEqual(result["gov02_e2e"], gate.FAIL)
        self.assertEqual(result["cargo-test"], gate.FAIL)
        self.assertEqual(gate.gov02_vectors("row=gov02 " + json.dumps(events[0]), base, False),
                         gate.MISSING)
        lost = "row=seam case=lost_reply step=2 expected=Err(Unknown)/1 observed=Err(Unknown)/0"
        result = gate.tests(lost, None, {"fos-seam": {}}, {})
        self.assertEqual(result["fos-seam"], gate.FAIL)
        self.assertEqual(result["cargo-test"], gate.FAIL)

    def test_workspace_lint_inheritance_and_fresh_cargo_target(self):
        data = gate.cargo_metadata()
        members = gate.gov01.inspect(gate.ROOT, data)
        self.assertEqual(len(members), 5)
        scratch = Path(tempfile.mkdtemp(prefix="gov01-check-", dir=os.getenv("BIG_SCRATCH"))).resolve()
        clean = scratch / "clean"
        gate.gov01.fixture(gate.ROOT, clean, members, b"pub fn gov01_probe() {}\n")
        actual = cargo.metadata(clean / "Cargo.toml")
        self.assertEqual(gate.gov01.inspect(clean, actual), members)
        probes = [target for p in actual["packages"] for target in p["targets"]
                  if target["name"] == "gov01_lint"]
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0]["src_path"], str(clean / gate.gov01.PROBE))
        self.assertEqual(probes[0]["kind"], ["test"])
        # Cargo can still load a member that silently opts out of the root policy.
        broken = scratch / "missing-lints"
        for path in clean.rglob("*"):
            if path.is_file():
                relative = path.relative_to(clean)
                contents = path.read_bytes()
                if relative.as_posix() == "crates/lab/fos-seam/Cargo.toml":
                    contents = contents.split(b"[lints]")[0]
                dest = broken / relative
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("xb") as out:
                    out.write(contents)
        observed = cargo.metadata(broken / "Cargo.toml")
        with self.assertRaisesRegex(ValueError, "fos-seam/Cargo.toml: missing workspace lints"):
            gate.gov01.inspect(broken, observed)

    def test_workspace_lint_diagnostic_requires_the_primary_forbid_error(self):
        directory = gate.ROOT
        source = "crates/lab/fos-seam/tests/gov01_lint.rs"
        target = dict(name="gov01_lint", kind=["test"], edition="2024", src_path=str(directory / source))
        span = dict(file_name=source, line_start=1, line_end=1, is_primary=True,
                    text=[dict(text="pub unsafe fn gov01_probe() {}")])
        message = dict(code=dict(code="unsafe_code"), level="error", spans=[span],
                       children=[dict(message="requested on the command line with -F unsafe-code")])
        rejected = dict(reason="compiler-message", target=target, message=message)
        clean = dict(reason="compiler-artifact", target=target, fresh=False)

        def observe(code, *rows):
            data = [*rows, dict(reason="build-finished", success=code == 0)]
            return gate.gov01.observe(directory, code, "\n".join(map(json.dumps, data)).encode())

        self.assertEqual(observe(0, clean), dict(exit=0, artifacts=[source], errors=[]))
        self.assertEqual(observe(101, rejected), dict(exit=101, artifacts=[],
                         errors=[dict(lint="unsafe_code", line=1, forbid=True)]))
        for bad in (dict(rejected, target=dict(target, name="other")),
                    dict(rejected, message=dict(message, spans=[dict(span, line_start=2)])),
                    dict(rejected, message=dict(message, spans=[dict(span, is_primary=False)]))):
            with self.assertRaises(ValueError):
                observe(101, bad)
        with self.assertRaises(ValueError):
            observe(0, dict(clean, fresh=True))
        with self.assertRaises(ValueError):
            gate.gov01.observe(directory, 101, b"")

    def test_gov01_transcript_and_aggregate_require_both_compiled_subjects(self):
        path = "crates/lab/fos-seam/tests/gov01_lint.rs"
        run = str(uuid.uuid4())
        events = [
            dict(case="safe", step=1, run=run, target=path, embedding="Static",
                 fixture=hashlib.sha256(b"pub fn gov01_probe() {}\n").hexdigest(),
                 observed=dict(exit=0, artifacts=[path], errors=[])),
            dict(case="unsafe", step=2, run=run, target=path, embedding="Static",
                 fixture=hashlib.sha256(b"pub unsafe fn gov01_probe() {}\n").hexdigest(),
                 observed=dict(exit=101, artifacts=[], errors=[dict(lint="unsafe_code", line=1, forbid=True)])),
        ]
        manifest = dict(self.expected, run=run, subjects={gate.GOV01_LANE: dict(checker="gov01")},
                        harnesses={"tests/controls.rs controls": "registry-check"},
                        fixtures={"registry-check": self.expected["fixtures"]["controls"]})

        def report(rows, log=self.log):
            text = "".join("row=gov01 " + json.dumps(r) + "\n" for r in rows) + log
            return dict(manifest=manifest, receipts=[gate.record(manifest, "cargo-test", 0, text)])

        def results(data):
            verdicts = gate.judge(manifest, data)
            return verdicts[gate.GOV01_LANE], verdicts["cargo-test"]

        good = report(events)
        self.assertEqual(results(good), (gate.PASS, gate.PASS))
        for case in ("gov01-zero", "gov01-missing", "gov01-stale", "gov01-duplicate", "gov01-substituted"):
            expected = gate.MISSING if case in ("gov01-zero", "gov01-missing") else gate.FAIL
            changed = gate.decode(campaign.variant(case, good, None, "private-value"))
            self.assertEqual(results(changed), (expected, expected), case)
        zero = self.log.replace("running 1 test", "running 0 tests").replace("test refuse ... ok\n", "")
        self.assertEqual(results(report(events, zero.replace("1 passed", "0 passed"))),
                         (gate.MISSING, gate.MISSING))
        for field in (dict(step=True), dict(embedding="Hosted"), dict(fixture="old"),
                      dict(observed=dict(exit=101, artifacts=[], errors=[dict(lint="other", line=1, forbid=True)]))):
            self.assertEqual(results(report([events[0], dict(events[1], **field)])), (gate.FAIL, gate.FAIL))

    def test_lab10_replays_actual_bounded_cases_and_redacts_foreign_rows(self):
        run, tree = str(uuid.uuid4()), "b" * 40
        cmd = ["python3", "-IB", "scripts/test_lab10_e2e.py", "--tree", tree, "--landing-run", run]
        proc = subprocess.run(cmd, cwd=gate.ROOT, capture_output=True, text=True, timeout=900)
        self.assertEqual(proc.returncode, 0)
        lane = gate.LAB10_LANE
        manifest = dict(self.expected, run=run, tree=tree, commands={lane: cmd},
                        subjects={lane: gate.subjects(False)[lane]})
        def verdict(log, rc=0):
            row = gate.record(manifest, lane, rc, log)
            self.assertNotIn("sensitive-value", row["log"])
            return gate.judge(manifest, dict(manifest=manifest, receipts=[row]))[lane]
        lines = proc.stdout.splitlines()
        self.assertEqual(len(lines), 28)
        self.assertEqual(verdict(proc.stdout), gate.PASS)
        self.assertEqual(verdict("\n".join(lines[:-1])), gate.MISSING)
        self.assertEqual(verdict("runner timeout", None), gate.MISSING)
        self.assertEqual(verdict(proc.stdout, 2), gate.MISSING)
        self.assertEqual(verdict("\n".join(reversed(lines))), gate.FAIL)
        self.assertEqual(verdict(proc.stdout + "sensitive-value"), gate.FAIL)
        for step in (0, 9, 11, 27):
            row = gate.decode(lines[step].partition(" ")[2])
            row["observed"]["status"] = "sensitive-value"
            changed = list(lines)
            changed[step] = "row=lab10 " + json.dumps(row)
            self.assertEqual(verdict("\n".join(changed), None), gate.FAIL)

    def test_cargo_inventory_rejects_new_renamed_disabled_and_missing_targets(self):
        metadata = gate.cargo_metadata()
        reviewed = gate.inventory(metadata)
        self.assertEqual(len(reviewed), 22)
        self.assertEqual(reviewed["tests/divergences.rs divergences"], "divergences")
        self.assertEqual(reviewed["tests/graft.rs graft"], "graft")
        self.assertEqual(reviewed["tests/locking.rs locking"], "locking")
        self.assertEqual(reviewed["Doc-tests fos_seam"], "Evidence")
        self.assertEqual(reviewed["Doc-tests fos_seam_hosted"], "Hosted")
        for change in ("extra", "renamed", "disabled", "missing", "doctest"):
            data = copy.deepcopy(metadata)
            package = next(p for p in data["packages"] if p["name"] == "fos-lab")
            targets = package["targets"]
            test = next(t for t in targets if t["name"] == "locking")
            if change == "extra":
                targets.append(dict(test, name="empty",
                                    src_path=test["src_path"].replace("locking.rs", "empty.rs")))
            elif change == "renamed":
                test["name"] = "other"
            elif change == "disabled":
                test["test"] = False
            elif change == "missing":
                targets.remove(test)
            else:
                seam = next(p for p in data["packages"] if p["name"] == "fos-seam")
                seam["targets"][0]["doctest"] = False
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "Cargo target"):
                gate.inventory(data)

    def test_live_edges_include_optional_build_declarations_despite_aliases(self):
        data = cargo.metadata(gate.ROOT / "Cargo.toml")
        expected = [("fos-lab", "fos-reference", "normal"), ("fos-lab", "fos-seam", "normal"),
                    ("fos-seam-hosted", "fos-lab", "dev"), ("fos-seam-hosted", "fos-seam", "normal")]
        self.assertEqual(cargo.scaffold_edges(data), expected)
        packages = {p["name"]: p for p in data["packages"]}
        seam = next(d for d in packages["fos-lab"]["dependencies"] if d["name"] == "fos-seam")
        packages["fos-reference"]["dependencies"].append(
            dict(seam, rename="helper", kind="build", optional=True))
        self.assertEqual(len(gate.inventory(data)), 22)
        self.assertEqual(cargo.scaffold_edges(data),
                         sorted(expected + [("fos-reference", "fos-seam", "build")]))

    def test_nuc02_frame_facade_is_only_a_local_refine_test_dependency(self):
        refine = (nuc02.REFINE_CRATE / "Cargo.toml").read_text(encoding="utf-8")
        region = (nuc02.REGION_CRATE / "Cargo.toml").read_text(encoding="utf-8")
        facade = 'fos-frame-api = { path = "../../frame/fos-frame-api" }'
        user = 'fos-frame-unwind = { path = "../../sys/fos-frame-unwind" }'
        table = refine.replace("[dev-dependencies]\n" + facade + "\n" + user,
                               '[dev-dependencies.fos-frame-api]\npath = "../../frame/fos-frame-api"\n'
                               '[dev-dependencies.fos-frame-unwind]\npath = "../../sys/fos-frame-unwind"')
        self.assertNotEqual(refine, table)
        self.assertEqual(tomllib.loads(refine), tomllib.loads(table))
        for source in (refine, table):
            self.assertEqual(nuc02.dependency_errors("fos-refine", source), [])
        self.assertEqual(nuc02.dependency_errors("fos-nucleus-region", region), [])
        for name, source in (
            ("production", refine.replace("[dev-dependencies]", "")),
            ("build", refine.replace("[dev-dependencies]", "[build-dependencies]")),
            ("missing", refine.replace(facade, "")),
            ("missing-user-walker", refine.replace(user, "")),
            ("user-walker-in-production", refine.replace(user, "").replace(
                "[dependencies]", "[dependencies]\n" + user)),
            ("user-walker-in-build", refine.replace(user, "") + "\n[build-dependencies]\n" + user),
            ("user-walker-in-frame", table.replace("../../sys/fos-frame-unwind", "../../frame/fos-frame-api")),
            ("user-walker-alias", table.replace("[dev-dependencies.fos-frame-unwind]",
                                                '[dev-dependencies.hidden]\npackage = "fos-frame-unwind"')),
            ("renamed", refine.replace(facade, 'other = { package = "fos-frame-api", path = "../../frame/fos-frame-api" }')),
            ("redirected", table.replace("../../frame/fos-frame-api", "../other")),
            ("registry", table.replace('path = "../../frame/fos-frame-api"', 'version = "1"')),
            ("shadow", table.replace("[dev-dependencies.fos-frame-api]",
                                     '[dev-dependencies.fos-frame-api]\npackage = "other"')),
            ("foreign-dev", table + '\n[dev-dependencies.other]\npath = "../other"'),
            ("foreign-build", table + '\n[build-dependencies]\nfos-frame-sync = "1"'),
            ("conditional", table + '\n[target."cfg(unix)".dependencies]\nextra = "1"'),
            ("override", table + '\n[patch.crates-io]\nextra = { path = "../extra" }'),
        ):
            with self.subTest(name):
                self.assertNotEqual(tomllib.loads(source), tomllib.loads(refine))
                self.assertTrue(nuc02.dependency_errors("fos-refine", source))
        for kind in ("dependencies", "build-dependencies", "dev-dependencies"):
            with self.subTest(kind):
                injected = region + f'\n[{kind}.fos-frame-api]\npath = "../../frame/fos-frame-api"'
                tomllib.loads(injected)
                self.assertTrue(nuc02.dependency_errors("fos-nucleus-region", injected))
                injected = region + f'\n[{kind}.fos-frame-unwind]\npath = "../../sys/fos-frame-unwind"'
                tomllib.loads(injected)
                self.assertTrue(nuc02.dependency_errors("fos-nucleus-region", injected))

    def test_cargo_refuses_foreign_and_incomplete_edges(self):
        metadata = cargo.metadata(gate.ROOT / "Cargo.toml")
        with self.assertRaises(ValueError):
            cargo.unique([("resolve", None), ("resolve", metadata["resolve"])])
        for fault in ("source", "path", "kind", "alias", "package", "missing", "extra", "node"):
            data = copy.deepcopy(metadata)
            lab = next(p for p in data["packages"] if p["name"] == "fos-lab")
            node = next(n for n in data["resolve"]["nodes"] if n["id"] == lab["id"])
            dep = lab["dependencies"][0]
            if fault == "source":
                dep["source"] = "registry+https://example.invalid/index"
            elif fault == "path":
                dep["path"] = str(gate.ROOT / "foreign" / dep["name"])
            elif fault == "kind":
                node["deps"][0]["dep_kinds"] = []
            elif fault == "alias":
                dep["name"] = "fos-lab"
            elif fault == "package":
                lab["source"] = "git+https://example.invalid/lab"
            elif fault == "missing":
                node["deps"], node["dependencies"] = [], []
            elif fault == "extra":
                lab["dependencies"] = []
            else:
                data["resolve"]["nodes"].append(node)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                cargo.scaffold_edges(data)

    def test_selected_tree_excludes_dev_build_and_unrelated_features(self):
        data = source_graph([("a", "runtime", "b", None), ("a", "bridge", "f", None),
                             ("f", "also_runtime", "b", None), ("a", "codec", "d", "dev"),
                             ("a", "compiler", "c", "build")])
        tree = ("0\tconsumer v1.0.0\tdefault\n1\tasupersync v1.0.0\t\n"
                "1\tbridge v1.0.0\t\n2\tasupersync v1.0.0\t (*)\n")
        report = cargo.inventory(data, "consumer", tree)
        self.assertEqual(report["normal_packages"], 3)
        self.assertEqual(report["consumer"]["features"], ["default"])
        self.assertEqual(len(report["runtimes"]), 1)
        self.assertEqual(report["runtimes"][0]["features"], [])
        self.assertEqual(report["runtimes"][0]["route"], ["consumer", "runtime"])
        self.assertEqual(report["external_codecs"], [])
        self.assertEqual(report["conflicts"], [])
        for bad in ("", tree + "1\traptorq v1.0.0\t", tree + "4\tbridge v1.0.0\t",
                    tree.replace("default", "undeclared"),
                    tree.replace(" (*)", "other_member (*)"), tree.replace("bridge", "missing")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cargo.inventory(data, "consumer", bad)

    def test_duplicate_runtime_and_codec_sources_are_independent(self):
        root = "0\tconsumer v1.0.0\t\n"
        for name, first, second, reason, field in (
                ("asupersync", "b", "c", "multiple_asupersync_packages", "runtimes"),
                ("raptorq", "d", "e", "multiple_raptorq_sources", "external_codecs")):
            data = source_graph([("a", "original", first, None), ("a", "renamed", second, None)],
                                optional={"renamed"})
            tree = root + f"1\t{name} v1.0.0\t\n"
            self.assertEqual(cargo.inventory(data, "consumer", tree)["conflicts"], [])
            tree += f"1\t{name} v1.0.0 (https://example.invalid/fork#01234567)\t\n"
            report = cargo.inventory(data, "consumer", tree)
            self.assertEqual(report["conflicts"], [reason])
            self.assertEqual(len({row["source_sha256"] for row in report[field]}), 2)
            self.assertNotIn("example.invalid", json.dumps(report))
            data["packages"].reverse()
            data["resolve"]["nodes"].reverse()
            self.assertEqual(cargo.inventory(data, "consumer", tree), report)
        data = source_graph([("a", "runtime", "b", None), ("b", "external", "d", None)])
        tree = root + "1\tasupersync v1.0.0\t\n2\traptorq v1.0.0\t"
        self.assertEqual(cargo.inventory(data, "consumer", tree)["conflicts"],
                         ["multiple_raptorq_sources"])

    def test_required_edges_are_checked_per_parent_and_selected_feature(self):
        data = source_graph([("a", "runtime", "b", None), ("a", "bridge", "f", None),
                             ("f", "runtime", "b", None), ("a", "codec", "d", None)],
                            optional={"codec"})
        root = "0\tconsumer v1.0.0\tdefault\n"
        prefix = root + "1\tasupersync v1.0.0\t\n1\tbridge v1.0.0\t\n"
        tree = prefix + "2\tasupersync v1.0.0\t (*)\n"
        self.assertEqual(cargo.inventory(data, "consumer", tree)["normal_packages"], 3)
        for bad in (root, prefix, tree + "3\tbridge v1.0.0\t (*)\n", tree + prefix[len(root):]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cargo.inventory(data, "consumer", bad)
        features = data["packages"][0]["features"]
        features["default"] = ["codec?/weak"]
        self.assertEqual(cargo.inventory(data, "consumer", tree)["external_codecs"], [])
        for feature in ("dep:codec", "codec/strong"):
            features["default"] = [feature]
            with self.subTest(feature=feature), self.assertRaises(ValueError):
                cargo.inventory(data, "consumer", tree)
            full = tree + "1\traptorq v1.0.0\t\n"
            self.assertEqual(cargo.inventory(data, "consumer", full)["conflicts"],
                             ["multiple_raptorq_sources"])
        data["packages"][3]["targets"] = [dict(kind=["proc-macro"])]
        self.assertEqual(cargo.inventory(data, "consumer", tree)["external_codecs"], [])

    def test_renamed_runtime_and_platform_predicates_use_the_selected_tree(self):
        data = source_graph([("a", "asupersync", "b", None), ("a", "old_runtime", "c", None),
                             ("a", "unix_only", "d", None)], optional={"old_runtime"})
        root = data["packages"][0]
        root["dependencies"][0]["rename"] = None
        root["dependencies"][1]["rename"] = "old-runtime"
        root["dependencies"][2]["target"] = "cfg(unix)"
        data["resolve"]["nodes"][0]["deps"][2]["dep_kinds"][0]["target"] = "cfg(unix)"
        tree = "0\tconsumer v1.0.0\tdefault\n1\tasupersync v1.0.0\t\n"
        self.assertEqual(cargo.inventory(data, "consumer", tree)["conflicts"], [])
        self.assertEqual(cargo.inventory(data, "consumer", tree + "1\traptorq v1.0.0\t")["conflicts"],
                         ["multiple_raptorq_sources"])
        root["features"]["default"] = ["dep:old-runtime"]
        with self.assertRaises(ValueError):
            cargo.inventory(data, "consumer", tree)
        full = tree + "1\tasupersync v1.0.0 (https://example.invalid/fork#01234567)\t\n"
        self.assertEqual(cargo.inventory(data, "consumer", full)["conflicts"],
                         ["multiple_asupersync_packages"])

    def test_source_audit_requires_unique_exact_pins_and_selected_storage(self):
        data = source_graph([("a", "engine", "f", None), ("f", "runtime", "b", None)])
        data["packages"][-1]["name"] = "fsqlite-core"
        data["packages"][0]["dependencies"][0]["name"] = "fsqlite-core"
        pins = [dict(name=p["name"], version=p["version"], source=p["source"],
                     checksum=p["checksum"]) for p in data["packages"]]
        pins[-1]["checksum"] = "c" * 64
        tree = "0\tconsumer v1.0.0\t\n1\tfsqlite-core v1.0.0\t\n2\tasupersync v1.0.0\t\n"
        pinned = cargo.locked_packages(data, dict(version=4, package=pins))
        report = cargo.inventory(pinned, "consumer", tree)
        self.assertEqual(report["runtimes"][0]["route"], ["consumer", "engine", "runtime"])
        self.assertEqual([(p["package"], p["checksum"]) for p in report["storage"]],
                         [("fsqlite-core", "c" * 64)])
        for bad in (pins[:-1], pins + [pins[-1]], pins[:-1] + [dict(pins[-1], version="2.0.0")],
                    pins[:-1] + [dict(pins[-1], source="registry+other")],
                    pins[:-1] + [dict(pins[-1], checksum=None)],
                    pins[:-1] + [dict(pins[-1], checksum="g" * 64)]):
            with self.assertRaises(ValueError):
                cargo.locked_packages(data, dict(version=4, package=bad))

    def test_candidate_members_compare_sources_across_graphs_and_keep_gaps(self):
        def member(name, key):
            data = source_graph([("a", "alias", key, None)])
            data["packages"][0]["name"] = name
            dep = "asupersync" if key in "bc" else "raptorq"
            source = " (https://example.invalid/fork#01234567)" if key in "ce" else ""
            tree = f"0\t{name} v1.0.0\t\n1\t{dep} v1.0.0{source}\t\n"
            result = cargo.inventory(data, name, tree)
            self.assertEqual(result["conflicts"], [])
            return dict(result, target="linux", status="observed")

        left, right = member("left", "b"), member("right", "b")
        right["runtimes"][0]["features"] = ["other_member"]
        clean = cargo.compare("linux", [left, right])
        self.assertEqual((clean["status"], clean["runtime_sources"]), ("observed", 1))
        for field, change in (("version", "1.0.1"), ("checksum", "b" * 64)):
            altered = copy.deepcopy(right)
            altered["runtimes"][0][field] = change
            self.assertEqual(cargo.compare("linux", [left, altered])["first_conflict"], 2)
        for a, b, reason in (("b", "c", "multiple_asupersync_packages"),
                             ("d", "e", "multiple_raptorq_sources"),
                             ("d", "b", "multiple_raptorq_sources")):
            rows = [member("first", a), None, member("third", b), None]
            report = cargo.compare("linux", rows)
            self.assertEqual(report["status"], "conflict")
            self.assertEqual(report["conflicts"], [reason])
            self.assertEqual(report["first_conflict"], 3)
            self.assertEqual((report["expected"], report["observed"]), (4, 2))
            self.assertEqual(report["unavailable"], [2, 4])
            self.assertEqual([m["index"] for m in report["members"]], [1, 2, 3, 4])
        for members in ([], [left], [left, None], [left, left],
                        [member("one", "d"), member("two", "d")]):
            self.assertEqual(cargo.compare("linux", members)["status"], "unavailable")
        with self.assertRaises(ValueError):
            cargo.compare("linux", [left, dict(right, target="other")])

    def test_local_runtime_paths_distinguish_workspaces_and_redact_roots(self):
        def member(name, base):
            data = source_graph([("a", "runtime", "b", None)])
            data["workspace_root"] = base
            data["packages"][0]["name"] = name
            data["packages"][1].update(source=None, checksum=None,
                                       manifest_path=base + "/runtime/Cargo.toml")
            tree = f"0\t{name} v1.0.0\t\n1\tasupersync v1.0.0 ({base}/runtime)\t\n"
            return dict(cargo.inventory(data, name, tree), target="linux")

        first = member("a", "/PRIVATE_A")
        shared = member("b", "/PRIVATE_A")
        distinct = member("b", "/PRIVATE_B")
        self.assertEqual(cargo.compare("linux", [first, shared])["status"], "observed")
        report = cargo.compare("linux", [first, distinct])
        self.assertEqual(report["conflicts"], ["multiple_asupersync_packages"])
        self.assertNotIn("PRIVATE_", json.dumps(report))

    def test_comparison_cli_retains_missing_member_and_rejects_mixed_selectors(self):
        target = ["--target", "x86_64-unknown-linux-gnu"]
        pair = ["--member", "Cargo.toml", "fos-lab",
                "--member", "Cargo.toml", "SECRET_UNKNOWN"]
        for extra in (["--features", "foo"], ["--package", "fos-lab"],
                      ["--manifest-path", "Cargo.toml"], target):
            with self.assertRaises(ValueError):
                cargo.parse_args(target + pair + extra)
        result = subprocess.run(["python3", "-IB", "scripts/cargo_inventory.py", *target, *pair],
                                cwd=gate.ROOT, capture_output=True, text=True, timeout=900)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, "")
        self.assertNotIn("SECRET_UNKNOWN", result.stdout)
        self.assertNotIn(str(gate.ROOT), result.stdout)
        report = gate.decode(result.stdout)
        self.assertEqual(report["schema"], "cargo-comparison-v1")
        self.assertEqual(report["unavailable"], [2])
        self.assertEqual(report["members"][0]["consumer"]["package"], "fos-lab")
        self.assertEqual(report["members"][1], dict(index=2, status="unavailable"))

    def test_per_consumer_default_features_preserve_order_and_other_members(self):
        target = ["--target", "x86_64-unknown-linux-gnu"]
        args = [*target, "--member", "Cargo.toml", "fos-reference",
                "--member-no-default-features", "Cargo.toml", "fos-lab",
                "--member", "Cargo.toml", "fos-seam"]
        observed = cargo.compare_consumers(cargo.parse_args(args))
        self.assertEqual(observed["observed"], 3)
        self.assertEqual(observed["status"], "unavailable")  # No runtime in this scaffold.
        self.assertEqual([(row["consumer"]["package"], row["default_features_requested"])
                          for row in observed["members"]],
                         [("fos-reference", True), ("fos-lab", False), ("fos-seam", True)])
        for flags in (["--no-default-features", *args], [*args, "--no-default-features"]):
            self.assertTrue(all(m.no_default_features for m in cargo.parse_args(flags).member))
        minimal = ["--member-no-default-features", "Cargo.toml", "runtime", "a,b"]
        first = cargo.parse_args([*minimal, *args]).member[0]
        self.assertEqual((first.package, first.features, first.no_default_features),
                         ("runtime", "a,b", True))
        for invalid in ([*target, *minimal], [*args, *minimal, "unexpected"],
                        [*args, "--member", "only"]):
            with self.assertRaises(ValueError):
                cargo.parse_args(invalid)

    def test_feature_options_accumulate_but_consumer_selectors_are_unique(self):
        base = ["--manifest-path", "Cargo.toml", "--package", "consumer",
                "--target", "x86_64-unknown-linux-gnu"]
        for first, last in (("mcp", "self_update"), ("self_update", "mcp")):
            args = cargo.parse_args(base + ["--features", first, "--features", last])
            self.assertEqual(args.features, f"{first},{last}")
        for extra in (["--features", ""], ["--package", "other"], ["--target", "other"],
                      ["--manifest-path", "other/Cargo.toml"]):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                cargo.parse_args(base + extra)

    def test_inventory_cli_reads_a_locked_consumer_and_redacts_failures(self):
        for name, code in [("fos-lab", 0), ("unknown-consumer", 2), ("--invalid-option", 2)]:
            result = subprocess.run(["python3", "-IB", "scripts/cargo_inventory.py",
                                     "--manifest-path", "Cargo.toml", "--target",
                                     "x86_64-unknown-linux-gnu", "--package", name],
                                    cwd=gate.ROOT, capture_output=True, text=True, timeout=900)
            self.assertEqual(result.returncode, code)
            self.assertEqual(result.stderr, "")
            self.assertNotIn(str(gate.ROOT), result.stdout)
            self.assertNotIn("--invalid-option", result.stdout)
            report = gate.decode(result.stdout)
            self.assertEqual(report["status"], "observed" if code == 0 else "unavailable")
            if code == 0:
                self.assertEqual(report["normal_packages"], 3)
                self.assertEqual(report["lock_sha256"], gate.sha(gate.ROOT / "Cargo.lock"))
                self.assertEqual(report["runtimes"], [])

    def test_second_binary_and_swapped_case_cannot_supply_a_pass(self):
        first = self.log.split("[RCH]")[0]
        tail = self.log[len(first):]
        second = first.replace("controls", "other").replace("refuse", "allow")
        zero = second.replace("test allow ... ok\n", "").replace("1 passed", "0 passed")
        zero = zero.replace("running 1 test", "running 0 tests")
        fixtures = dict(self.expected["fixtures"], other=dict(cases=["allow"]))
        banners = dict(self.expected["harnesses"], **{"tests/other.rs other": "other"})

        def outcomes(log):
            return gate.tests(log + tail, 0, fixtures, banners)

        # Cargo writes banners to stderr. Both banners may arrive after both bodies.
        banners_last = "".join(first.splitlines(True)[1:] + second.splitlines(True)[1:]
                               + first.splitlines(True)[:1] + second.splitlines(True)[:1])
        self.assertEqual(gate.verdict(outcomes(banners_last).values()), 0)
        self.assertEqual(outcomes(first + zero)["other"], gate.MISSING)
        swapped = first.replace("refuse", "allow") + second.replace("allow", "refuse")
        self.assertEqual(outcomes(swapped)["controls"], gate.MISSING)
        self.assertEqual(outcomes(swapped)["other"], gate.MISSING)
        self.assertEqual(outcomes(first + second.replace("allow", "refuse"))["other"],
                         gate.MISSING)
        for altered in (first + second + zero, first + second + second, first + first):
            self.assertNotEqual(gate.verdict(outcomes(altered).values()), 0)

    def test_missing_compile_fail_case_is_not_a_smaller_success(self):
        fixture = gate.freeze()["Evidence"]
        self.assertGreaterEqual(len(fixture["cases"]), 2)
        banners = {"Doc-tests fos_seam": "Evidence"}
        log = self.log.replace("Running tests/controls.rs (target/controls-abcd)",
                               "Doc-tests fos_seam")
        log = log.replace("test refuse ... ok", f"test {fixture['cases'][0]} ... ok")
        result = gate.tests(log, 0, {"Evidence": fixture}, banners)
        self.assertEqual(result["Evidence"], gate.MISSING)
        self.assertEqual(gate.verdict(result.values()), 2)

    def test_security_spec_requires_its_own_complete_run(self):
        fixture = gate.freeze_python()["security-spec"]
        names = fixture["cases"]
        self.assertIn("test_every_boundary_is_individually_required", names)
        self.assertGreaterEqual(len(names), 5)
        log = "".join(f"{n} (__main__.SecuritySpec.{n}) ... ok\n" for n in names)
        log += f"Ran {len(names)} tests in 0.002s\n\nOK\n"
        self.assertEqual(gate.python_controls(fixture, log), gate.PASS)
        for altered in (log.replace("SecuritySpec", "Landing"),
                        log.replace(names[-1], names[0]),
                        log.replace(f"{len(names)} tests", "0 tests"),
                        log.replace("OK", "OK (skipped=1)"), log.split("Ran")[0]):
            self.assertEqual(gate.python_controls(fixture, altered), gate.MISSING)

    def test_completed_python_failure_survives_interruption_and_replay(self):
        target = "runner-controls"
        subject = dict(checker="unittest", suite="Landing", cases=["test_first", "test_second"])
        expected = dict(self.expected, fixtures={}, commands={target: ["python3"]},
                        subjects={target: subject})

        def replay(log, rc):
            record = gate.record(expected, target, rc, log)
            report = gate.decode(json.dumps(dict(manifest=expected, receipts=[record])))
            return gate.judge(expected, report)[target]

        prefix = "test_first (__main__.Landing.test_first) ... "
        for rc in (None, 124, -15):
            for failure in ("FAIL", "ERROR", "unexpected success"):
                log = prefix + failure + "\ntest_second (__main__.Landing.test_second) ... "
                self.assertEqual(replay(log, rc), gate.FAIL)
            for unproven in (prefix, prefix + "FAI", prefix + "ok",
                             prefix.replace("Landing", "SecuritySpec") + "FAIL",
                             prefix.replace("test_first", "test_other") + "FAIL",
                             prefix.replace(".test_first)", ".test_second)") + "FAIL"):
                self.assertEqual(replay(unproven, rc), gate.MISSING)
        success = (prefix + "ok\n" + prefix.replace("first", "second")
                   + "ok\nRan 2 tests in 0.001s\n\nOK\n")
        self.assertEqual(replay(success, 0), gate.PASS)
        self.assertEqual(replay(success, None), gate.MISSING)
        self.assertEqual(replay(prefix + "FAIL\n" + success, 0), gate.FAIL)

        # fos-vqa0s: historical incomplete 20/26 graft-spec receipt (six docstring methods
        # printed on two lines) stays MISSING under both record() and python_controls().
        graft_fixture = gate.freeze_python()["graft-spec"]
        current = graft_fixture["cases"]
        self.assertEqual(len(current), 30)
        console = "test_console_settings_are_bound_to_each_isa_and_compiler"
        later = {console, "test_strict_int_types_and_unique_json_keys"}
        self.assertTrue(later <= set(current))
        before_console = [m for m in current if m not in later]
        self.assertEqual(len(before_console), 28)
        self.assertTrue(set(CENSUS_GUARD_CASES) <= set(before_console))
        graft_cases = [m for m in before_console if m not in CENSUS_GUARD_CASES]
        self.assertEqual(len(graft_cases), 26)
        six_doc_methods = {
            "test_census_observation_rechecks_its_own_derivation",
            "test_census_rows_cover_every_assigned_syscall_per_isa",
            "test_compiled_probe_is_clean_room_and_struct_free",
            "test_fos_boot_consumes_only_generated_tables",
            "test_layout_probe_blocks_compiler_buffer_and_cross_libc_divergence",
            "test_tier_boundaries_refusals_decoders_and_interface_requirements",
        }
        self.assertTrue(six_doc_methods <= set(graft_cases))
        old_two_line_log = "".join(
            f"{m} (__main__.GraftSpec.{m})\ndocstring summary ... ok\n"
            if m in six_doc_methods
            else f"{m} (__main__.GraftSpec.{m}) ... ok\n"
            for m in graft_cases
        ) + "Ran 26 tests in 0.123s\n\nOK\n"
        hist_rec = gate.record(expected, "graft-spec", 0, old_two_line_log)
        self.assertEqual(len(gate.UNIT_RESULT.findall(hist_rec["log"])), 20)
        historical = dict(graft_fixture, cases=graft_cases)
        self.assertEqual(gate.python_controls(historical, hist_rec["log"]), gate.MISSING)
        self.assertEqual(gate.python_controls(graft_fixture, hist_rec["log"]), gate.MISSING)

        # A complete log from before the two guard tests covers only the old inventory.
        old_complete = "".join(
            f"{m} (__main__.GraftSpec.{m}) ... ok\n" for m in graft_cases
        ) + "Ran 26 tests in 0.123s\n\nOK\n"
        self.assertEqual(gate.python_controls(historical, old_complete), gate.PASS)
        self.assertEqual(gate.python_controls(graft_fixture, old_complete), gate.MISSING)

        # Even a complete census run cannot attest to the later serial profiles.
        guarded = "".join(
            f"{m} (__main__.GraftSpec.{m}) ... ok\n" for m in before_console
        ) + "Ran 28 tests in 0.123s\n\nOK\n"
        self.assertEqual(gate.python_controls(dict(graft_fixture, cases=before_console), guarded), gate.PASS)
        self.assertEqual(gate.python_controls(graft_fixture, guarded), gate.MISSING)
        failed = f"{console} (__main__.GraftSpec.{console}) ... FAIL\n"
        self.assertEqual(gate.python_controls(graft_fixture, failed), gate.FAIL)

        # fos-vqa0s: live --run-python-suite subprocess controls for docstrings, canary/spoof
        # isolation, skips, zero-count suites, and assertion failure surviving a later timeout.
        canary = "VQA0S_SECRET_CANARY_987654"
        with tempfile.TemporaryDirectory() as td:
            scripts_dir = Path(td) / "scripts"
            scripts_dir.mkdir(parents=True)
            (scripts_dir / "synth_suite.py").write_text(
                "import os, sys, unittest\n"
                f"CANARY = {canary!r}\n"
                "class CleanDocSuite(unittest.TestCase):\n"
                "    def test_alpha(self):\n"
                "        '''Docstring that broke two-line unittest verbosity.'''\n"
                "        print(f'test_forged (__main__.CleanDocSuite.test_forged) ... ok {CANARY}')\n"
                "        sys.stderr.write(f'test_forged (__main__.CleanDocSuite.test_forged) ... ok {CANARY}\\n')\n"
                "        os.write(2, f'test_rawfd (__main__.CleanDocSuite.test_rawfd) ... ok {CANARY}\\n'.encode())\n"
                "        self.assertEqual(1 + 1, 2)\n"
                "class SkipSuite(unittest.TestCase):\n"
                "    @unittest.skip(CANARY)\n"
                "    def test_skipped(self):\n"
                "        pass\n"
                "class EmptySuite(unittest.TestCase):\n"
                "    pass\n"
                "class FailThenTimeoutSuite(unittest.TestCase):\n"
                "    def test_a_fails(self):\n"
                "        '''Docstring on failing method.'''\n"
                "        self.fail(CANARY)\n"
                "    def test_b_hangs(self):\n"
                "        os.write(1, b'H')\n"
                "        os.read(0, 1)\n",
                encoding="utf-8",
            )

            def suite_command(suite_name):
                code = (
                    "import sys; from pathlib import Path; "
                    f"sys.path.insert(0, {str(gate.ROOT / 'scripts')!r}); "
                    "import landing_gate as g; g.ROOT = Path(sys.argv[1]); "
                    "sys.exit(g.run_python_suite(sys.argv[2:]))"
                )
                return [sys.executable, "-B", "-c", code, td, "scripts/synth_suite.py", suite_name]

            def invoke_suite(suite_name):
                return subprocess.run(
                    suite_command(suite_name),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=15,
                )

            p_clean = invoke_suite("CleanDocSuite")
            self.assertEqual(p_clean.returncode, 0)
            clean_err = p_clean.stderr.decode()
            self.assertNotIn(canary, clean_err)
            self.assertNotIn("test_forged", clean_err)
            self.assertNotIn("test_rawfd", clean_err)
            clean_fix = dict(checker="unittest", suite="CleanDocSuite", cases=["test_alpha"])
            clean_rec = gate.record(expected, "runner-controls", p_clean.returncode, clean_err)
            self.assertNotIn(canary, clean_rec["log"])
            self.assertEqual(gate.python_controls(clean_fix, clean_rec["log"]), gate.PASS)

            p_skip = invoke_suite("SkipSuite")
            skip_err = p_skip.stderr.decode()
            self.assertNotIn(canary, skip_err)
            skip_fix = dict(checker="unittest", suite="SkipSuite", cases=["test_skipped"])
            skip_rec = gate.record(expected, "runner-controls", p_skip.returncode, skip_err)
            self.assertEqual(gate.python_controls(skip_fix, skip_rec["log"]), gate.MISSING)

            p_empty = invoke_suite("EmptySuite")
            empty_fix = dict(checker="unittest", suite="EmptySuite", cases=["test_missing"])
            empty_rec = gate.record(expected, "runner-controls", p_empty.returncode, p_empty.stderr.decode())
            self.assertEqual(gate.python_controls(empty_fix, empty_rec["log"]), gate.MISSING)

            with self.assertRaisesRegex(AssertionError, "did not signal"):
                interrupted_suite_stderr([sys.executable, "-IB", "-c", "pass"])
            with self.assertRaisesRegex(AssertionError, "exited before"):
                interrupted_suite_stderr([sys.executable, "-IB", "-c", "import os; os.write(1, b'H'); os._exit(0)"])
            to_err = interrupted_suite_stderr(suite_command("FailThenTimeoutSuite"))
            self.assertNotIn(canary, to_err)
            self.assertEqual(to_err.splitlines(), [
                "test_a_fails (__main__.FailThenTimeoutSuite.test_a_fails) ... FAIL", "", "runner timeout",
            ])
            ft_sub = dict(checker="unittest", suite="FailThenTimeoutSuite", cases=["test_a_fails", "test_b_hangs"])
            ft_exp = dict(self.expected, fixtures={}, commands={target: ["python3"]}, subjects={target: ft_sub})
            ft_rec = gate.record(ft_exp, target, None, to_err)
            self.assertNotIn(canary, ft_rec["log"])
            ft_rep = gate.decode(json.dumps(dict(manifest=ft_exp, receipts=[ft_rec])))
            self.assertEqual(gate.judge(ft_exp, ft_rep)[target], gate.FAIL)

    def test_python_suite_discovery_and_authentic_new_case_invalidation(self):
        # fos-4johf: independently derive GraftSpec's current methods from AST, verify the
        # six ba8a5ac regression methods exist with docstrings, reject duplicate defs/low
        # floors, and prove an authentic new test makes an older saved receipt incomplete.
        graft_path = gate.ROOT / "scripts/test_graft_spec.py"
        graft_src = graft_path.read_text(encoding="utf-8")
        tree = ast.parse(graft_src, filename="scripts/test_graft_spec.py")
        cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "GraftSpec")
        derived = [
            f.name for f in cls.body
            if isinstance(f, ast.FunctionDef) and f.name.startswith("test_")
        ]
        documented = {
            f.name for f in cls.body
            if isinstance(f, ast.FunctionDef) and f.name.startswith("test_")
            and ast.get_docstring(f)
        }
        ba8a5ac_six = {
            "test_compiled_probe_is_clean_room_and_struct_free",
            "test_layout_probe_blocks_compiler_buffer_and_cross_libc_divergence",
            "test_census_rows_cover_every_assigned_syscall_per_isa",
            "test_census_observation_rechecks_its_own_derivation",
            "test_tier_boundaries_refusals_decoders_and_interface_requirements",
            "test_fos_boot_consumes_only_generated_tables",
        }
        self.assertTrue(ba8a5ac_six <= documented)
        frozen = gate.freeze_python()["graft-spec"]
        self.assertEqual(frozen["cases"], derived)
        self.assertEqual(frozen["fixture"], gate.sha(graft_path))
        self.assertGreaterEqual(gate.PYTHON_SUITES["graft-spec"][2], 30)
        self.assertGreaterEqual(len(derived), 29)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "scripts").mkdir()
            copied = root / "scripts/test_graft_spec.py"
            copied.write_text(graft_src, encoding="utf-8")
            with mock.patch.object(gate, "ROOT", root), mock.patch.dict(
                gate.PYTHON_SUITES,
                {"graft-spec": ("scripts/test_graft_spec.py", "GraftSpec", len(derived))},
                clear=True,
            ):
                base_fix = gate.freeze_python()["graft-spec"]
                self.assertEqual(base_fix["cases"], derived)
                old_log = (
                    "".join(f"{m} (__main__.GraftSpec.{m}) ... ok\n" for m in derived)
                    + f"Ran {len(derived)} tests in 0.100s\n\nOK\n"
                )
                self.assertEqual(gate.python_controls(base_fix, old_log), gate.PASS)

                # Negative discovery control (fos-4johf): appending a function under the module
                # `__main__` guard changes the file fixture digest while preserving the exact
                # GraftSpec inventory (its AST parent is the guard).
                out_of_class_src = (
                    graft_src
                    + "\n    def test_out_of_class_under_main_guard(self):\n"
                    + "        '''Not a method of GraftSpec; sits under module __main__ guard.'''\n"
                    + "        self.assertTrue(True)\n"
                )
                copied.write_text(out_of_class_src, encoding="utf-8")
                ooc_tree = ast.parse(out_of_class_src, filename="scripts/test_graft_spec.py")
                ooc_parents = {
                    child: parent
                    for parent in ast.walk(ooc_tree)
                    for child in ast.iter_child_nodes(parent)
                }
                ooc_fn = next(
                    n for n in ast.walk(ooc_tree)
                    if isinstance(n, ast.FunctionDef) and n.name == "test_out_of_class_under_main_guard"
                )
                self.assertIsInstance(ooc_parents[ooc_fn], ast.If)
                ooc_fix = gate.freeze_python()["graft-spec"]
                self.assertNotEqual(ooc_fix["fixture"], base_fix["fixture"])
                self.assertEqual(ooc_fix["cases"], derived)
                # Method-level comparison stays independent of whole-tree/fixture digest check.
                self.assertEqual(gate.python_controls(ooc_fix, old_log), gate.PASS)

                # Positive discovery control (fos-4johf): select the insertion line directly from
                # the AST (`cls.end_lineno`), append a genuine method inside `class GraftSpec`,
                # verify its AST parent, `unittest.TestLoader` discovery, `freeze_python` inventory
                # (+1 method and changed fixture digest), and invalidation of the older log.
                src_lines = graft_src.splitlines(keepends=True)
                insert_at = cls.end_lineno
                assert insert_at is not None
                new_method_lines = [
                    "\n",
                    "    def test_authentic_new_graft_control(self):\n",
                    "        '''New control added after saved report.'''\n",
                    "        self.assertTrue(True)\n",
                ]
                in_class_src = "".join(src_lines[:insert_at] + new_method_lines + src_lines[insert_at:])
                copied.write_text(in_class_src, encoding="utf-8")
                inc_tree = ast.parse(in_class_src, filename="scripts/test_graft_spec.py")
                inc_parents = {
                    child: parent
                    for parent in ast.walk(inc_tree)
                    for child in ast.iter_child_nodes(parent)
                }
                inc_fn = next(
                    n for n in ast.walk(inc_tree)
                    if isinstance(n, ast.FunctionDef) and n.name == "test_authentic_new_graft_control"
                )
                self.assertIsInstance(inc_parents[inc_fn], ast.ClassDef)
                self.assertEqual(inc_parents[inc_fn].name, "GraftSpec")

                new_fix = gate.freeze_python()["graft-spec"]
                self.assertNotEqual(new_fix["fixture"], base_fix["fixture"])
                self.assertEqual(len(new_fix["cases"]), len(derived) + 1)
                self.assertIn("test_authentic_new_graft_control", new_fix["cases"])
                self.assertEqual(gate.python_controls(new_fix, old_log), gate.MISSING)

                # Verify real unittest discovery AND live execution (both pass and fail) on a
                # disposable self-contained GraftSpec copy with the same AST-derived insertion!
                exec_suite = root / "scripts/disposable_graft.py"
                exec_base = (
                    "import unittest\n\n"
                    "class GraftSpec(unittest.TestCase):\n"
                    "    def test_existing_one(self):\n"
                    "        '''Existing documented control.'''\n"
                    "        self.assertTrue(True)\n\n"
                    'if __name__ == "__main__":\n'
                    "    unittest.main()\n"
                )
                exec_ast = ast.parse(exec_base)
                exec_cls = next(n for n in exec_ast.body if isinstance(n, ast.ClassDef) and n.name == "GraftSpec")
                exec_lines = exec_base.splitlines(keepends=True)
                exec_pass_src = "".join(
                    exec_lines[: exec_cls.end_lineno]
                    + [
                        "\n",
                        "    def test_authentic_new_graft_control(self):\n",
                        "        '''Executes genuinely through unittest.'''\n",
                        "        self.assertEqual(2 + 2, 4)\n",
                    ]
                    + exec_lines[exec_cls.end_lineno :]
                )
                exec_suite.write_text(exec_pass_src, encoding="utf-8")
                with mock.patch.dict(
                    gate.PYTHON_SUITES,
                    {"graft-spec": ("scripts/disposable_graft.py", "GraftSpec", 2)},
                    clear=True,
                ):
                    exec_fix = gate.freeze_python()["graft-spec"]
                    self.assertEqual(exec_fix["cases"], ["test_existing_one", "test_authentic_new_graft_control"])
                    # Load through unittest.TestLoader directly to confirm discovery parity.
                    spec = __import__("importlib.util").util.spec_from_file_location("disp_graft_pass", exec_suite)
                    mod = __import__("importlib.util").util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    loaded_names = sorted(unittest.defaultTestLoader.getTestCaseNames(mod.GraftSpec))
                    self.assertEqual(loaded_names, sorted(exec_fix["cases"]))
                    # Execute via production runner in a real subprocess: passes when true, fails when assertion fails!
                    runner_code = (
                        "import sys; from pathlib import Path; "
                        f"sys.path.insert(0, {str(Path(__file__).resolve().parent)!r}); "
                        "import landing_gate as g; g.ROOT = Path(sys.argv[1]); "
                        "sys.exit(g.run_python_suite(sys.argv[2:]))"
                    )
                    p_pass = subprocess.run(
                        [sys.executable, "-B", "-c", runner_code, td, "scripts/disposable_graft.py", "GraftSpec"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15, check=False,
                    )
                    self.assertEqual(p_pass.returncode, 0, p_pass.stderr)
                    self.assertEqual(gate.python_controls(exec_fix, p_pass.stderr), gate.PASS)

                    exec_suite.write_text(
                        exec_pass_src.replace("self.assertEqual(2 + 2, 4)", "self.fail('new_method_failed')"),
                        encoding="utf-8",
                    )
                    p_fail = subprocess.run(
                        [sys.executable, "-B", "-c", runner_code, td, "scripts/disposable_graft.py", "GraftSpec"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15, check=False,
                    )
                    self.assertEqual(p_fail.returncode, 1, p_fail.stderr)
                    self.assertEqual(gate.python_controls(exec_fix, p_fail.stderr), gate.FAIL)

                # Duplicate test method definition in source must fail closed at discovery.
                dup_src = (
                    "import unittest\n"
                    "class GraftSpec(unittest.TestCase):\n"
                    "    def test_dup(self): pass\n"
                    "    def test_dup(self): pass\n"
                )
                copied.write_text(dup_src, encoding="utf-8")
                with mock.patch.dict(
                    gate.PYTHON_SUITES,
                    {"graft-spec": ("scripts/test_graft_spec.py", "GraftSpec", 2)},
                    clear=True,
                ):
                    with self.assertRaisesRegex(ValueError, "missing or duplicate"):
                        gate.freeze_python()

                # Below floor or missing class fails closed at discovery.
                copied.write_text(
                    "import unittest\nclass GraftSpec(unittest.TestCase):\n    def test_one(self): pass\n",
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(ValueError, "missing or duplicate"):
                    gate.freeze_python()
                copied.write_text("import unittest\nclass Other(unittest.TestCase): pass\n", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
                    gate.freeze_python()

    def test_python_receipt_sanitation_isolates_descriptions_stdout_and_canaries(self):
        # fos-4johf: small suite exercising multiline docstring, 600+ char long description,
        # unrelated test-shaped prints (stdout/stderr/fd2), subtest failure, duplicate line
        # spoofing, skip reason, and secret-shaped canary across live runner and record().
        canary = "FOS_SECRET_KEY_4JOHF_99887766"
        long_desc = ("Long description line " + canary + " ") * 25
        with tempfile.TemporaryDirectory() as td:
            scripts_dir = Path(td) / "scripts"
            scripts_dir.mkdir(parents=True)
            suite_file = scripts_dir / "challenge_suite.py"
            suite_file.write_text(
                "import os, sys, unittest\n"
                f"CANARY = {canary!r}\n"
                "class ChallengeSuite(unittest.TestCase):\n"
                "    def test_multiline_doc_and_spoof(self):\n"
                "        '''First line of multiline docstring.\n"
                f"        Second line carrying {canary}.\n"
                "        test_spoofed (__main__.ChallengeSuite.test_spoofed) ... ok\n"
                "        '''\n"
                "        print(f'test_spoofed (__main__.ChallengeSuite.test_spoofed) ... ok {CANARY}')\n"
                "        print('test_multiline_doc_and_spoof (__main__.ChallengeSuite.test_multiline_doc_and_spoof) ... ok')\n"
                "        sys.stderr.write(f'test_spoofed (__main__.ChallengeSuite.test_spoofed) ... ok {CANARY}\\n')\n"
                "        os.write(2, f'test_rawfd (__main__.ChallengeSuite.test_rawfd) ... ok {CANARY}\\n'.encode())\n"
                "        self.assertEqual(2 + 2, 4)\n"
                "    def test_long_description(self):\n"
                f"        {long_desc!r}\n"
                "        self.assertTrue(True)\n"
                "    def test_subtest_failure(self):\n"
                "        '''Docstring on method whose subtest fails.\n"
                "        Second docstring line.\n"
                "        '''\n"
                "        with self.subTest(step='ok-part', token=CANARY):\n"
                "            self.assertEqual(1, 1)\n"
                "        with self.subTest(step='bad-part', token=CANARY, detail='x' * 500):\n"
                "            self.fail(f'secret subtest failure {CANARY}')\n"
                "        with self.subTest(step='second-bad', token=CANARY):\n"
                "            self.fail(f'second subtest failure {CANARY}')\n"
                "    def test_dynamic_skip(self):\n"
                "        '''Docstring on dynamically skipped test.'''\n"
                "        self.skipTest(f'skip reason {CANARY}')\n",
                encoding="utf-8",
            )

            code = (
                "import sys; from pathlib import Path; "
                f"sys.path.insert(0, {str(gate.ROOT / 'scripts')!r}); "
                "import landing_gate as g; g.ROOT = Path(sys.argv[1]); "
                "sys.exit(g.run_python_suite(sys.argv[2:]))"
            )
            proc = subprocess.run(
                [sys.executable, "-B", "-c", code, td, "scripts/challenge_suite.py", "ChallengeSuite"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=15,
            )
            err = proc.stderr.decode("utf-8")
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn(canary, err)
            self.assertNotIn("test_spoofed", err)
            self.assertNotIn("test_rawfd", err)
            self.assertNotIn("Long description", err)
            self.assertNotIn("First line of multiline", err)
            self.assertNotIn("skip reason", err)

            # Exactly one verdict line per method (no duplicate from two failing subtests!).
            self.assertEqual(
                err.splitlines(),
                [
                    "test_dynamic_skip (__main__.ChallengeSuite.test_dynamic_skip) ... skipped",
                    "test_long_description (__main__.ChallengeSuite.test_long_description) ... ok",
                    "test_multiline_doc_and_spoof (__main__.ChallengeSuite.test_multiline_doc_and_spoof) ... ok",
                    "test_subtest_failure (__main__.ChallengeSuite.test_subtest_failure) ... FAIL",
                    next(l for l in err.splitlines() if l.startswith("Ran 4 tests in ")),
                    "",
                    "FAILED",
                ],
            )

            # record() independently strips raw tracebacks, skip reasons, assertion text, and canaries.
            noisy_raw = (
                err
                + f"\nTraceback (most recent call last):\n  AssertionError: {canary}\n"
                + f"FAILED (failures=1) {canary}\n"
                + f"skipped {canary!r}\n"
                + f"test_extra_noise {canary}\n"
            )
            rec = gate.record(self.expected, "runner-controls", proc.returncode, noisy_raw)
            self.assertNotIn(canary, rec["log"])
            self.assertNotIn("Traceback", rec["log"])
            self.assertNotIn("skipped", rec["log"])
            self.assertNotIn("FAILED", rec["log"])
            self.assertEqual(
                gate.UNIT_RESULT.findall(rec["log"]),
                [
                    ("test_long_description", "ChallengeSuite", "ok"),
                    ("test_multiline_doc_and_spoof", "ChallengeSuite", "ok"),
                    ("test_subtest_failure", "ChallengeSuite", "FAIL"),
                ],
            )
            fix = dict(
                checker="unittest",
                suite="ChallengeSuite",
                cases=[
                    "test_dynamic_skip",
                    "test_long_description",
                    "test_multiline_doc_and_spoof",
                    "test_subtest_failure",
                ],
            )
            self.assertEqual(gate.python_controls(fix, rec["log"]), gate.FAIL)

    def test_python_callback_framing_reproduces_counterexample_and_good_case(self):
        # fos-4johf: compare old TextTestRunner(verbosity=2, descriptions=True) vs new
        # --run-python-suite (_GateUnitResult, isolated stderr) on the same inputs, including
        # documented passing tests, documented failing test + timeout, and malformed/spoofed cases.
        canary = "FOS_FRAMING_CANARY_774411"
        with tempfile.TemporaryDirectory() as td:
            scripts_dir = Path(td) / "scripts"
            scripts_dir.mkdir(parents=True)
            (scripts_dir / "pair_suite.py").write_text(
                "import os, unittest\n"
                f"CANARY = {canary!r}\n"
                "class DocGoodSuite(unittest.TestCase):\n"
                "    def test_plain(self):\n"
                "        self.assertEqual(1, 1)\n"
                "    def test_doc_multiline(self):\n"
                "        '''Multiline summary line.\n"
                "        Second detail line.\n"
                "        '''\n"
                "        self.assertEqual(2, 2)\n"
                "class DocFailInterruptSuite(unittest.TestCase):\n"
                "    def test_doc_fails(self):\n"
                "        '''Multiline docstring on a failing test.'''\n"
                "        with self.subTest(secret=CANARY):\n"
                "            self.fail(CANARY)\n"
                "    def test_hangs(self):\n"
                "        os.write(1, b'H')\n"
                "        os.read(0, 1)\n",
                encoding="utf-8",
            )

            def run_sub(cmd, *, wait_hang=False):
                if wait_hang:
                    return None, interrupted_suite_stderr(cmd)
                p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
                return p.returncode, p.stderr.decode("utf-8", errors="replace")

            def run_old(suite_name, *, wait_hang=False):
                code = (
                    "import importlib.util, sys, unittest; "
                    "spec = importlib.util.spec_from_file_location('__main__', sys.argv[1]); "
                    "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); "
                    "suite = unittest.defaultTestLoader.loadTestsFromTestCase(getattr(mod, sys.argv[2])); "
                    "res = unittest.TextTestRunner(verbosity=2, descriptions=True).run(suite); "
                    "sys.exit(0 if res.wasSuccessful() else 1)"
                )
                return run_sub(
                    [sys.executable, "-IB", "-c", code, str(scripts_dir / "pair_suite.py"), suite_name],
                    wait_hang=wait_hang,
                )

            def run_new(suite_name, *, wait_hang=False):
                code = (
                    "import sys; from pathlib import Path; "
                    f"sys.path.insert(0, {str(gate.ROOT / 'scripts')!r}); "
                    "import landing_gate as g; g.ROOT = Path(sys.argv[1]); "
                    "sys.exit(g.run_python_suite(sys.argv[2:]))"
                )
                return run_sub(
                    [sys.executable, "-B", "-c", code, td, "scripts/pair_suite.py", suite_name],
                    wait_hang=wait_hang,
                )

            def judge_one(suite_name, cases, rc, raw_log):
                sub = dict(checker="unittest", suite=suite_name, cases=cases)
                exp = dict(self.expected, fixtures={}, commands={"runner-controls": ["python3"]},
                           subjects={"runner-controls": sub})
                rec = gate.record(exp, "runner-controls", rc, raw_log)
                rep = gate.decode(json.dumps(dict(manifest=exp, receipts=[rec])))
                return gate.judge(exp, rep)["runner-controls"], rec["log"]

            # 1) Complete good case with multiline docstring: OLD drops test_doc_multiline -> MISSING; NEW -> PASS.
            good_cases = ["test_doc_multiline", "test_plain"]
            old_rc, old_log = run_old("DocGoodSuite")
            new_rc, new_log = run_new("DocGoodSuite")
            old_v, old_san = judge_one("DocGoodSuite", good_cases, old_rc, old_log)
            new_v, new_san = judge_one("DocGoodSuite", good_cases, new_rc, new_log)
            self.assertEqual((old_rc, old_v), (0, gate.MISSING))
            self.assertEqual(len(gate.UNIT_RESULT.findall(old_san)), 1)
            self.assertEqual((new_rc, new_v), (0, gate.PASS))
            self.assertEqual(len(gate.UNIT_RESULT.findall(new_san)), 2)

            # 2) Failing documented subtest followed by timeout: OLD drops failing line -> MISSING; NEW -> FAIL!
            fail_cases = ["test_doc_fails", "test_hangs"]
            old_frc, old_flog = run_old("DocFailInterruptSuite", wait_hang=True)
            new_frc, new_flog = run_new("DocFailInterruptSuite", wait_hang=True)
            old_fv, _ = judge_one("DocFailInterruptSuite", fail_cases, old_frc, old_flog)
            new_fv, new_fsan = judge_one("DocFailInterruptSuite", fail_cases, new_frc, new_flog)
            self.assertEqual(old_fv, gate.MISSING)
            self.assertEqual(new_fv, gate.FAIL)
            self.assertNotIn(canary, new_flog)
            self.assertNotIn(canary, new_fsan)

            # 3) Production CLI entrypoint command executes real scripts/test_security_spec.py cleanly.
            prod_cmd = gate.python_suite_command("scripts/test_security_spec.py", "SecuritySpec")
            p_prod = subprocess.run(prod_cmd, cwd=gate.ROOT, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, timeout=30)
            self.assertEqual(p_prod.returncode, 0)
            sec_fix = gate.freeze_python()["security-spec"]
            sec_rec = gate.record(self.expected, "security-spec", p_prod.returncode, p_prod.stderr)
            self.assertEqual(gate.python_controls(sec_fix, sec_rec["log"]), gate.PASS)

    def test_python_three_state_aggregation_and_defect_controls(self):
        # fos-4johf: independently verify every GraftSpec defect & acceptance comparison:
        # duplicate another test in place of a required one, wrong class, missing trailer,
        # skipped case, misleading OK after FAIL, cutoff after FAIL vs cutoff before FAIL,
        # duplicate extra line, and historical two-line counterexample.
        graft_fix = gate.freeze_python()["graft-spec"]
        graft_cases = graft_fix["cases"]
        six_doc_methods = [
            "test_census_observation_rechecks_its_own_derivation",
            "test_census_rows_cover_every_assigned_syscall_per_isa",
            "test_compiled_probe_is_clean_room_and_struct_free",
            "test_fos_boot_consumes_only_generated_tables",
            "test_layout_probe_blocks_compiler_buffer_and_cross_libc_divergence",
            "test_tier_boundaries_refusals_decoders_and_interface_requirements",
        ]
        self.assertTrue(set(six_doc_methods) <= set(graft_cases))
        plain_method = next(m for m in graft_cases if m not in six_doc_methods)

        def line_for(method, cls="GraftSpec", status="ok"):
            return f"{method} (__main__.{cls}.{method}) ... {status}\n"

        good_log = (
            "".join(line_for(m) for m in graft_cases)
            + f"Ran {len(graft_cases)} tests in 0.250s\n\nOK\n"
        )
        expected = dict(
            self.expected,
            fixtures={},
            commands={"graft-spec": gate.python_suite_command("scripts/test_graft_spec.py", "GraftSpec")},
            subjects={"graft-spec": dict(graft_fix, checker="unittest")},
        )

        def eval_graft(raw_log, rc):
            rec = gate.record(expected, "graft-spec", rc, raw_log)
            rep = gate.decode(json.dumps(dict(manifest=expected, receipts=[rec])))
            return gate.judge(expected, rep)["graft-spec"]

        self.assertEqual(eval_graft(good_log, 0), gate.PASS)

        # Keep the total unchanged while omitting each required case in turn.
        for dropped in graft_cases:
            replacement = next(m for m in graft_cases if m != dropped)
            swapped = (
                "".join(line_for(replacement if m == dropped else m) for m in graft_cases)
                + f"Ran {len(graft_cases)} tests in 0.250s\n\nOK\n"
            )
            with self.subTest(dropped=dropped):
                self.assertEqual(eval_graft(swapped, 0), gate.MISSING)

        # Wrong class, missing trailers, skipped case, extra duplicate, old two-line counterexample.
        old_two_line = (
            "".join(
                f"{m} (__main__.GraftSpec.{m})\ndocstring line ... ok\n"
                if m in six_doc_methods else line_for(m)
                for m in graft_cases
            )
            + f"Ran {len(graft_cases)} tests in 0.250s\n\nOK\n"
        )
        missing_cases = [
            ("wrong-class", good_log.replace("GraftSpec", "SecuritySpec"), 0),
            ("missing-ok-trailer", good_log.rsplit("\nOK\n", 1)[0] + "\n", 0),
            ("missing-ran-trailer", "".join(line_for(m) for m in graft_cases) + "\nOK\n", 0),
            ("skipped-case", good_log.replace(line_for(six_doc_methods[0]),
                                              line_for(six_doc_methods[0], status="skipped"))
                             .replace("\nOK\n", "\nOK (skipped=1)\n"), 0),
            ("extra-duplicate", line_for(plain_method) + good_log, 0),
            ("two-line-docstrings-current-suite", old_two_line, 0),
            ("cutoff-before-failure", line_for(six_doc_methods[0]) + "runner timeout\n", None),
        ]
        for label, log_text, rc in missing_cases:
            with self.subTest(case=label):
                self.assertEqual(eval_graft(log_text, rc), gate.MISSING)

        # Misleading OK after FAIL (rc=0) and cutoff after real FAIL (rc=None/124/-15) MUST stay FAIL.
        misleading = line_for(six_doc_methods[0], status="FAIL") + good_log
        self.assertEqual(eval_graft(misleading, 0), gate.FAIL)
        for rc in (None, 124, -15):
            cutoff_fail = (
                line_for(plain_method)
                + line_for(six_doc_methods[0], status="FAIL")
                + f"{six_doc_methods[1]} (__main__.GraftSpec.{six_doc_methods[1]}) ... \nrunner timeout\n"
            )
            with self.subTest(cutoff_rc=rc):
                self.assertEqual(eval_graft(cutoff_fail, rc), gate.FAIL)

        # Three-state aggregate lattice: static pass + unrun lanes -> exit 2 (incomplete); any FAIL -> exit 1.
        self.assertEqual(gate.verdict([gate.PASS, gate.MISSING]), 2)
        self.assertEqual(gate.verdict([gate.PASS, gate.FAIL, gate.MISSING]), 1)
        self.assertEqual(gate.verdict([gate.PASS, gate.PASS]), 0)

    def test_unconfirmed_rch_completion_did_not_run(self):
        # fos-xstdl: rch exits 1 when it keeps a job it lost contact with for recovery.
        # That status is not the command's, so the lane did not run.
        lost = ("[RCH] remote worker completion unconfirmed; "
                "ownership retained for recovery (no local fallback)\n")
        built = "    Finished `release` profile [optimized] target(s) in 1.0s\n"
        expected = dict(self.expected, commands=dict(
            self.expected["commands"], clippy=["rch", "exec", "--", "cargo", "clippy"],
            **{"efi-aarch64": ["rch", "exec", "--", "cargo", "build"]}))

        def judged(name, rc, log):
            record = gate.record(expected, name, rc, log)
            report = gate.decode(json.dumps(dict(manifest=expected, receipts=[record])))
            return gate.judge(expected, report)[name]

        for name in ("clippy", "efi-aarch64"):
            self.assertEqual(judged(name, 1, lost), gate.MISSING)
            self.assertEqual(judged(name, 1, built + lost), gate.MISSING)
            self.assertEqual(judged(name, 1, "[RCH] remote worker failed (exit 1)\n"), gate.FAIL)
        # A counterexample the log already holds still fails the lane.
        failing = (self.log.replace("test refuse ... ok", "test refuse ... FAILED")
                   .replace("ok. 1 passed; 0 failed", "FAILED. 0 passed; 1 failed")
                   .replace("[RCH] remote worker (1.1s)\n", lost))
        self.assertEqual(judged("cargo-test", 1, failing), gate.FAIL)
        self.assertEqual(judged("cargo-test", 1, self.log.replace("[RCH] remote worker (1.1s)\n", lost)),
                         gate.MISSING)

    def test_rust_test_scanner_names_tests_as_cargo_does(self):
        # Braces, `mod` and `#[test]` inside literals and comments are not code.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "lib.rs"
            root.write_text(
                'mod outer;\n#[cfg(test)]\nmod tests {\n'
                '    const OPEN: char = \'{\';\n    const QUOTE: char = \'\\\'\';\n'
                '    const TEXT: &str = "}} mod fake { #[test] fn no() {} \\" }";\n'
                '    const RAW: &str = r#"} "# ;\n    fn keep<\'a>(x: &\'a str) -> &\'a str { x }\n'
                '    /* #[test] fn commented() {} /* nested } */ } */\n'
                '    #[test]\n    #[should_panic(expected = "}")]\n    fn panics() { panic!("}") }\n'
                '    mod inner {\n        #[ignore = "live lane"]\n        #[test]\n'
                '        async fn waits() {}\n    }\n}\n#[test]\nfn top() {}\n')
            (Path(tmp) / "outer").mkdir()
            (Path(tmp) / "outer.rs").write_text("mod deep;\n#[test]\nfn shallow() {}\n")
            (Path(tmp) / "outer" / "deep.rs").write_text("/// #[test] fn doc() {}\n#[test]\nfn deeper() {}\n")
            self.assertEqual(rust_harness_tests(root), {
                "tests::panics": False, "tests::inner::waits": True, "top": False,
                "outer::shallow": False, "outer::deep::deeper": False})
            # `#[path]` names a file from the folder of the file it stands in, and the named file has
            # its own modules beside itself.
            root.write_text('#[cfg(test)]\n#[path = "shared/kit.rs"]\npub(crate) mod tools;\nmod outer;\n')
            (Path(tmp) / "outer.rs").write_text('#[path = "shared/kit.rs"]\n#[cfg(test)]\nmod again;\n')
            (Path(tmp) / "shared").mkdir()
            (Path(tmp) / "shared" / "kit.rs").write_text("mod part;\n#[test]\nfn helps() {}\n")
            (Path(tmp) / "shared" / "part.rs").write_text("#[test]\nfn assists() {}\n")
            self.assertEqual(rust_harness_tests(root), {
                "tools::helps": False, "tools::part::assists": False,
                "outer::again::helps": False, "outer::again::part::assists": False})
            # A module without its file stops the reader, also when another file has the module's name.
            (Path(tmp) / "tools.rs").write_text("#[test]\nfn decoy() {}\n")
            for lost in ('#[path = "shared/gone.rs"]\nmod tools;\n', "mod gone;\n"):
                root.write_text(lost)
                with self.assertRaisesRegex(AssertionError, "unresolved mod"):
                    rust_harness_tests(root)
            # Which file a conditional path means depends on the build, so the reader does not guess.
            root.write_text('#[cfg_attr(unix, path = "shared/kit.rs")]\n#[cfg(test)]\nmod tools;\n')
            with self.assertRaisesRegex(AssertionError, "conditional path of mod tools"):
                rust_harness_tests(root)

    def test_frozen_rust_inventories_match_their_sources(self):
        # fos-alo4y: tests() passes a fixture only when Cargo reports exactly its frozen cases, so
        # a #[test] added without its name, or a frozen name whose test is gone, leaves the lane
        # unrun on every run (fos-41n8f). Harnesses declared empty must stay empty.
        expected = {}

        def want(root, label, cases, ignored=()):
            self.assertNotIn(root, expected)
            expected[root] = (label, sorted(cases), sorted(ignored))

        for name, (relative, _, embedding) in gate.TARGETS.items():
            if embedding != "CompileFail":
                root = (relative.split("/src/")[0] + "/src/lib.rs" if name in gate.LIBRARIES
                        else relative)
                want(root, name, gate.CASES[name])
        for root in gate.EMPTY:
            want(root, root, [])
        for name, (relative, _, _) in gate.MIR_TARGETS.items():
            want(relative, name, gate.MIR_CASES[name])
        for root in gate.MIR_EMPTY:
            want(root, root, [])
        for root, (_, _, ignored) in gate.MIR_IGNORED.items():
            want(root, root, ignored, ignored)
        for crate, spec in gate.ISOLATED.items():
            for source, (_, _, fixture) in spec["targets"].items():
                want(f"{spec['root']}/{source}", fixture or f"{crate} {source}",
                     spec["cases"][fixture] if fixture else [])
        drift = {}
        for root, (label, cases, ignored) in expected.items():
            found = rust_harness_tests(gate.ROOT / "crates" / root)
            if sorted(found) != cases or sorted(n for n, skip in found.items() if skip) != ignored:
                drift[label] = dict(unfrozen=sorted(set(found) - set(cases)),
                                    absent=sorted(set(cases) - set(found)),
                                    ignored=sorted(n for n, skip in found.items() if skip))
        self.assertEqual(drift, {})

    def test_manifest_mutations_and_stale_receipts(self):
        for field in ("tree", "lock", "run", "commands", "embedding", "fixture"):
            wrong = copy.deepcopy(self.expected)
            if field in ("embedding", "fixture"):
                wrong["fixtures"]["controls"][field] = "foreign"
            else:
                wrong[field] = {} if field == "commands" else "foreign"
            with self.assertRaises(ValueError):
                gate.judge(self.expected, dict(manifest=wrong, receipts=[self.row]))
            with self.assertRaises(ValueError):
                self.evaluate(gate.record(wrong, "cargo-test", 0, self.log))

    def test_zero_count_missing_banner_and_failed_assertion(self):
        zero = self.log.replace("test refuse ... ok\n", "").replace("1 passed", "0 passed")
        for log in (zero, self.log.replace("controls", "cpu"), self.log.split("[RCH] source")[0]):
            self.assertEqual(self.evaluate(gate.record(self.expected, "cargo-test", 0, log)), 2)
        failure = self.log.replace(" ... ok", " ... FAILED")
        self.assertEqual(self.evaluate(gate.record(self.expected, "cargo-test", None, failure)), 1)

    def test_worker_receipt_types_cannot_impersonate_counts_and_flags(self):
        prefix, raw = self.log.split("[RCH] source content receipt: ")
        for field, value in (("command_exit_code", False), ("root_count", True),
                             ("is_primary", "false"), ("file_count", 1.0),
                             ("byte_count", 42.0), ("executable", 0)):
            source = json.loads(raw)
            del source["receipt_root"]
            root = source["roots"][0]
            holder = next(d for d in (source, root, root["files"][0]) if field in d)
            holder[field] = value
            data = json.dumps(source, separators=(",", ":")).encode()
            source["receipt_root"] = hashlib.sha256(data).hexdigest()
            log = prefix + "[RCH] source content receipt: " + json.dumps(source)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "worker"):
                self.evaluate(gate.record(self.expected, "cargo-test", 0, log))

    def test_gft03_worker_gets_the_sealed_source_identity_only_on_its_test_lane(self):
        manifest = dict(self.expected, tree="7" * 40, run="test-32")
        ambient = dict(FOS_SOURCE_TREE="9" * 40, FOS_FRAME_RUN="ambient", RCH_ENV_ALLOWLIST="CARGO_TARGET_DIR")
        with mock.patch.dict(os.environ, ambient):
            env = gate.build_environment("fos-nucleus-region-test", manifest)
            self.assertEqual((env["FOS_SOURCE_TREE"], env["FOS_FRAME_RUN"]), ("7" * 40, "test-32"))
            self.assertEqual(set(env["RCH_ENV_ALLOWLIST"].split(",")),
                             {"FOS_SOURCE_TREE", "FOS_FRAME_RUN", "CARGO_TARGET_DIR"})
            for name in ("fos-nucleus-region-clippy", "cargo-test"):
                other = gate.build_environment(name, manifest)
                self.assertNotIn("FOS_SOURCE_TREE", other)
                self.assertNotIn("FOS_FRAME_RUN", other)
                self.assertEqual(other["RCH_ENV_ALLOWLIST"], "CARGO_TARGET_DIR")
            self.assertEqual({key: os.environ[key] for key in ambient}, ambient)

    def test_worker_bytes_must_match_and_command_cannot_be_reused(self):
        # RCH includes inherited profile settings in the receipt's command.
        # The dispatcher does not get a vote on the build of this tree.
        ambient = {"CARGO_INCREMENTAL": "0", "CARGO_BUILD_INCREMENTAL": "true",
                   "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_OPT_LEVEL": "2"}
        with mock.patch.dict(os.environ, {**ambient, "RCH_REQUIRE_REMOTE": "1", "CARGO_HOME": "/kept"}):
            for lane in ("cargo-test", gate.G2_BUILD):
                with self.subTest(lane=lane):
                    env = gate.build_environment(lane, self.expected)
                    self.assertFalse(ambient.keys() & env.keys())
                    self.assertEqual(env["RCH_REQUIRE_REMOTE"], "1")
                    self.assertEqual(env["CARGO_HOME"], "/kept")
                    if lane == gate.G2_BUILD:
                        self.assertEqual(env["RCH_WORKER"], gate.G2_WORKERS)
            self.assertEqual({key: os.environ[key] for key in ambient}, ambient)
        with self.assertRaisesRegex(ValueError, "worker mismatch"):
            log = self.log.replace("remote worker", "remote other")
            self.evaluate(gate.record(self.expected, "cargo-test", 0, log))
        for expected, command in [({}, "test"), (self.expected["files"], "check")]:
            with self.assertRaises(ValueError):
                gate.verify_source(self.log, ["--", "cargo", command], expected)
        with self.assertRaises(ValueError):
            self.evaluate(gate.record(self.expected, "cargo-test", 0,
                                      self.log.replace("hash", "different")))
        # RCH hashes shell_words::join of the argv. These lines are written out by hand, not by
        # the gate's quoting, so the gate cannot pass by agreeing with itself.
        self.assertEqual(gate.shell_join(["cargo", "", "a b", "x=1", "it's", "-j", "p/q.r:s,t@u+v_w",
                                          "line\nbreak", "[x]", "~", "%", '"q"']),
                         "cargo '' 'a b' 'x=1' 'it'\\''s' -j p/q.r:s,t@u+v_w 'line\nbreak' '[x]' '~' '%' '\"q\"'")
        program = ["--", "cargo"] + gate.frame.program_build("x86_64")
        line = ("cargo build -j 2 --locked --manifest-path crates/frame/fos-boot/Cargo.toml --example linux_hello"
                " --target x86_64-unknown-linux-musl --release"
                " --config 'target.x86_64-unknown-linux-musl.linker=\"rust-lld\"'"
                " --config 'profile.release.strip=true'"
                " --config 'target.x86_64-unknown-linux-musl.rustflags=['\\''-Crelocation-model=static'\\'',"
                " '\\''-Clink-arg=--image-base=0x400000'\\'']'"
                " --config 'unstable.build-dir-new-layout=false'")
        self.assertEqual(gate.shell_join(program[1:]), line)
        # The program build's receipt verifies. The old reconstruction, which quoted only words
        # holding `=` and left their embedded quotes bare, is a foreign command.
        quoted_eq = " ".join(f"'{arg}'" if "=" in arg else arg for arg in program[1:])
        for cargo, accepted in ((line, True), (quoted_eq, False),
                                ("CARGO_INCREMENTAL=0 " + line, False)):
            source = dict(schema="rch.source_content_receipt.v1", root_count=1, worker_id="worker",
                          command_exit_code=0, command_sha256=hashlib.sha256(cargo.encode()).hexdigest(),
                          roots=[dict(is_primary=True, file_count=1, files=[
                              dict(path="src", sha256="hash", byte_count=42, executable=False)])])
            source["receipt_root"] = hashlib.sha256(
                json.dumps(source, separators=(",", ":")).encode()).hexdigest()
            log = f"[RCH] remote worker (1.0s)\n[RCH] source content receipt: {json.dumps(source)}\n"
            with self.subTest(accepted=accepted):
                if accepted:
                    self.assertTrue(gate.verify_source(log, program, self.expected["files"]))
                else:
                    with self.assertRaisesRegex(ValueError, "foreign Cargo command"):
                        gate.verify_source(log, program, self.expected["files"])

    def test_typed_receipts_require_their_own_subject_attempt_and_nonempty_evidence(self):
        inputs = {
            "registry": ("Static", "registry", "targets", "row=targets checked"),
            "boot": ("Native", "qemu", "frame isa=aarch64", "FOS_BOOT:frame isa=aarch64 ok"),
            "proof": ("Formal", "proof", "M1 bound=2", "obligation=M1 bound=2 discharged"),
        }
        lanes = {key: dict(embedding=e, kind=k, checker=key, cases=[case], fixture="digest")
                 for key, (e, k, case, _) in inputs.items()}
        manifest = dict(self.expected, fixtures={}, subjects=lanes, commands=dict.fromkeys(lanes))

        def evaluate(*records):
            report = dict(manifest=manifest, receipts=list(records))
            return gate.verdict(gate.judge(manifest, report).values())

        records = [gate.record(manifest, k, 0, v[3]) for k, v in inputs.items()]
        self.assertEqual(evaluate(*records), 0)
        for key, (_, _, _, log) in inputs.items():
            self.assertEqual(evaluate(gate.record(manifest, key, 0, "")), 2)
            for field in ("tree", "run", "lock"):
                with self.assertRaisesRegex(ValueError, "stale receipt"):
                    evaluate(gate.record(dict(manifest, **{field: "old"}), key, 0, log))
            for other in inputs.keys() - {key}:
                with self.assertRaisesRegex(ValueError, "wrong evidence subject"):
                    evaluate(gate.record(manifest, key, 0, inputs[other][3]))
        timed_out = gate.record(manifest, "boot", None, "runner timeout")
        missed = gate.record(manifest, "boot", 0, "FOS_BOOT:frame isa=aarch64 deadline=miss fail")
        self.assertEqual(evaluate(timed_out), 2)
        self.assertEqual(evaluate(missed), 1)
        self.assertEqual(evaluate(*records[:1], missed), 1)

    def test_specification_receipts_require_named_current_cases(self):
        spec = gate.subjects(False)["spec-template"]
        cases = spec["cases"]
        log = "".join(f"{n} (__main__.SpecTemplate.{n}) ... ok\n" for n in cases)
        log += f"Ran {len(cases)} tests in 0.01s\n\nOK\n"
        self.assertEqual(gate.python_controls(spec, log), gate.PASS)
        for altered in (log.replace("SpecTemplate.", "SecuritySpec."),
                        log.replace(cases[-1], cases[0]), log.split("\n", 1)[1],
                        "Ran 0 tests in 0.01s\n\nOK\n"):
            self.assertEqual(gate.python_controls(spec, altered), gate.MISSING)
        self.assertEqual(gate.python_controls(spec, log.replace("... ok", "... FAIL", 1)),
                         gate.FAIL)

    def test_mir_failure_fields_are_exact_and_belong_to_one_finding(self):
        case, code, tokens = gate.mir.CASES[1]
        output = ("fos-mir-gate status=failed rule=HIDDEN_UNSAFE target=fos-service-demo/lib/subject "
                  "owner=clean_looking_caller span=subject.rs:10:5 detail=expanded=subject.rs:4:9 "
                  "macro=stealth_read! ledger=disallowed_target")
        self.assertTrue(gate.mir.diagnostic(case, code, tokens, output, {}))
        required = gate.mir_fixtures.CASES[case][1]
        self.assertTrue(gate.mir_fixtures.contains_diagnostics(output, required))
        self.assertFalse(gate.mir_fixtures.contains_diagnostics(
            output.replace("HIDDEN_UNSAFE", "HIDDEN_UNSAFE_OTHER"), required))
        for old, new in (("HIDDEN_UNSAFE", "HIDDEN_UNSAFE_OTHER"), ("ledger=", "other_ledger="),
                         ("caller", "caller2"), ("fos-service-demo", "fos-frame-mm"),
                         ("rule=", "rule=UNRELATED rule=")):
            bad = output.replace(old, new)
            with self.subTest(new=new):
                self.assertFalse(gate.mir.diagnostic(case, code, tokens, bad, {}))
        mixed = output.replace("caller", "another") + " ; " + output.replace("!", "?")
        self.assertFalse(gate.mir.diagnostic(case, code, tokens, mixed, {}))
        missing, code, tokens = gate.mir.CASES[-2]
        unknown = "fos-mir-gate status=unavailable reason=MissingSourceFileOther"
        self.assertFalse(gate.mir.diagnostic(missing, code, tokens, unknown, {}))

    def test_mir_receipt_identity_and_stale_controls(self):
        digest = "a" * 64
        positive = ("fos-mir-gate status=passed functions=6 unsafe_sites=0 lock_edges=1 "
                    "yield_points=7 conflict_ranges=8 trace_events=8 receipt=")
        receipts = {}
        tokens = "unsafe_sites=0 lock_edges=1"
        self.assertTrue(gate.mir.diagnostic("safe-control", 0, tokens, positive + digest, receipts))
        for bad in (positive + digest[:-1], positive + digest + " receipt=" + digest,
                    positive.replace("lock_edges=1", "lock_edges=12") + digest,
                    positive.replace("trace_events=8", "trace_events=9") + digest):
            self.assertFalse(gate.mir.diagnostic("safe-control", 0, tokens, bad, receipts))
        self.assertFalse(gate.mir.diagnostic("repeat-safe-control", 0, tokens,
                                            positive + "b" * 64, receipts))
        case = "gov05-changed-compiler-digest-invalidates-receipt"
        tokens = "rule=STALE_RECEIPT target=fos-service-demo/lib/subject"
        output = (f"fos-mir-gate status=failed {tokens} owner=<crate> span=receipt "
                  f"detail=expected={digest} observed=" + "b" * 64)
        self.assertTrue(gate.mir.diagnostic(case, 1, tokens, output, receipts))
        for bad in (output.replace(digest, "c" * 64), output.replace("b" * 64, digest),
                    output.replace("service-demo", "foreign")):
            self.assertFalse(gate.mir.diagnostic(case, 1, tokens, bad, receipts))

    def test_mir_attempt_inputs_and_incomplete_evidence(self):
        run = "cf38b934-d853-44c9-8390-baea7f455184"
        inputs = gate.mir_fixtures.fixture_digests(run)
        self.assertEqual(inputs, gate.mir_fixtures.fixture_digests(run))
        self.assertNotEqual(inputs["safe-control"],
                            gate.mir_fixtures.fixture_digests("other")["safe-control"])
        manifest = dict(run=run, base="a" * 40, mode="committed", mir_inputs=inputs)
        event = dict(run=run, attempt="fos-gov09-e2e-trial", tree=manifest["base"],
                     case="safe-control", step=1, elapsed_ms=0, target="fos-mir-gate",
                     fixture=inputs["safe-control"], embedding="Static", replay_cmd=gate.mir.REPLAY,
                     expected=0, observed=0, matched=True, leaked_canary=False, first_divergence=None,
                     reason="status=passed,unsafe_sites=0,lock_edges=1,receipt=",
                     diagnostic="fos-mir-gate status=passed functions=6 unsafe_sites=0 lock_edges=1 "
                                "yield_points=7 conflict_ranges=8 trace_events=8 receipt=" + "a" * 64)
        row = "row=gov09 " + json.dumps(event)
        self.assertEqual(gate.mir_verdict(row, 0, manifest), gate.MISSING)
        preview = dict(manifest, mode="staged", commands={gate.mir.LANE: ["--no-overlay"]})
        self.assertEqual(gate.mir_verdict(row, 0, preview), gate.MISSING)
        overlay = "row=gov09 " + json.dumps(dict(event, tree=manifest["base"] + "-overlay-" + "b" * 64))
        self.assertEqual(gate.mir_verdict(overlay, 0, preview), gate.FAIL)
        preview["commands"][gate.mir.LANE] = ["--overlay-path", "README.md"]
        self.assertEqual(gate.mir_verdict(row, 0, preview), gate.FAIL)
        self.assertEqual(gate.mir_verdict(overlay, 0, preview), gate.MISSING)
        self.assertEqual(gate.mir_verdict(row + "\n" + row, 0, manifest), gate.FAIL)
        for mutation in (dict(tree="b" * 40), dict(run="other"), dict(step=True),
                         dict(observed=False), dict(matched=1), dict(embedding="Native"),
                         dict(reason=""), dict(fixture="foreign"), dict(target="other")):
            log = "row=gov09 " + json.dumps(event | mutation) + "\nrow=gov09 {"
            self.assertEqual(gate.mir_verdict(log, None, manifest), gate.FAIL, mutation)

    def test_mir_redacts_canary_and_keeps_failure_on_timeout(self):
        manifest = dict(run="example", base="b" * 40, mode="committed", mir_inputs={})
        secret = hashlib.sha256(b"example").hexdigest()
        record = gate.record(manifest, gate.mir.LANE, None, "row=gov09 " + secret)
        self.assertNotIn(secret, record["log"])
        self.assertEqual(gate.mir_verdict(record["log"], None, manifest), gate.FAIL)
        self.assertEqual(gate.mir_verdict("runner timeout", None, manifest), gate.MISSING)
        failure = "test gov09_e2e_harness_passes_all_cases ... FAILED\nrunner timeout"
        self.assertEqual(gate.mir_verdict(failure, None, manifest), gate.FAIL)

    def test_gov02_compiled_unsafe_site_diagnostics_require_exact_site_coordinates(self):
        by_case = {case: (code, fields) for case, code, fields in gate.gov02.CASES}
        # A new Frame site can leave the frozen row numbers stale even when
        # the live ledger is correct. Check them before a remote build.
        with (gate.ROOT / "registries/unsafe_ledger.toml").open("rb") as ledger:
            sites = tomllib.load(ledger)["sites"]
        site, = (s for s in sites if s["id"] == "SITE-X86-028")
        # The scanner walks targets and then paths by component (hw/ before
        # hw.rs). Take the order in a file from its own comments, not from
        # either diagnostic.
        files = {(s["package"], s["target_kind"], s["target_name"], Path(s["path"]).parts) for s in sites}
        ordered = [found for *_, parts in sorted(files) for found in re.findall(
            r"^\s*// SAFETY: (SITE-[A-Z0-9-]+):",
            gate.ROOT.joinpath(*parts).read_text(encoding="utf-8"), re.MULTILINE)]
        self.assertEqual(sorted(ordered), sorted(s["id"] for s in sites))
        row = ordered.index(site["id"]) + 1
        for case, row, key, reason in (
            ("fn3-freestanding-dropped-site", row, f"{site['id']}:{site['path']}", "UnledgeredUnsafeSite"),
            ("fn3-freestanding-moved-site", len(sites), f"{site['id']}:moved_here", "MovedUnsafeSite"),
            ("fn3-freestanding-orphan-ledger-row", len(sites) + 1, "SITE-ARM-ORPHAN", "StaleLedgerRow"),
        ):
            self.assertEqual(by_case[case], (1, f"UnsafeLedger {row} {key} {reason}"))
            self.assertEqual(gate.gov02_fixtures.CASES[case], (1, (
                "status=failed", "group=UnsafeLedger", f"row={row}", f"key={key}", f"reason={reason}",
            )))
        count = f"ledger_sites={len(sites)} "
        for case in ("clean-live-workspace-scan", "fn3-freestanding-inserted-line"):
            self.assertIn(count, by_case[case][1])
            self.assertIn(count.strip(), gate.gov02_fixtures.CASES[case][1])

        code, fields = by_case["fn3-compiled-unsafe-control"]
        self.assertEqual(code, 0)
        self.assertEqual(
            gate.gov02.diagnostic(code, fields),
            "registry-check status=passed invariants=57 allowlist=16 ledger_sites=2 "
            "models=22 abi_paths=4 unsafe_sites=2 edges=4 claims=unrequested",
        )
        code, fields = by_case["fn3-omitted-compiled-unsafe-site"]
        self.assertEqual(code, 1)
        exact = gate.gov02.diagnostic(code, fields)
        self.assertEqual(
            exact,
            "registry-check status=failed group=UnsafeLedger row=2 "
            "key=SITE-MM-002:crates/frame/fos-frame-mm/src/lib.rs "
            "reason=UnledgeredUnsafeSite",
        )
        for mutated in (
            exact.replace("MM-002", "MM-001"),
            exact.replace("src/lib.rs", "src/other.rs"),
            exact.replace("UnledgeredUnsafeSite", "UnledgeredUnsafeSiteOther"),
            exact.replace("row=2", "row=1"),
        ):
            self.assertNotEqual(mutated, exact)

    def test_gov02_attempt_inputs_overlay_and_incomplete_evidence(self):
        run = "cf38b934-d853-44c9-8390-baea7f455184"
        inputs = gate.gov02_fixtures.fixture_digests(run)
        self.assertEqual(len(inputs), 58)
        self.assertEqual(inputs, gate.gov02_fixtures.fixture_digests(run))
        self.assertNotEqual(
            inputs["fn3-omitted-compiled-unsafe-site"],
            gate.gov02_fixtures.fixture_digests("00000000-1111-2222-3333-444444444444")[
                "fn3-omitted-compiled-unsafe-site"
            ],
        )
        manifest = dict(
            run=run,
            base="a" * 40,
            mode="committed",
            commands={gate.gov02.LANE: ["--no-overlay"]},
            gov02_inputs=inputs,
        )
        case, code, fields = gate.gov02.CASES[0]
        event = dict(
            run=run,
            attempt="fos-gov02-e2e-trial",
            tree=manifest["base"],
            case=case,
            step=1,
            elapsed_ms=0,
            target="registry-check",
            fixture=inputs[case],
            compiled=False,
            embedding="Static",
            replay_cmd=gate.gov02.REPLAY,
            expected=code,
            observed=code,
            matched=True,
            leaked_canary=False,
            first_divergence=None,
            diagnostic=gate.gov02.diagnostic(code, fields),
        )
        row = "row=gov02 " + json.dumps(event)
        self.assertEqual(gate.gov02_verdict(row, 0, manifest), gate.MISSING)
        preview = dict(manifest, mode="staged", commands={gate.gov02.LANE: ["--no-overlay"]})
        self.assertEqual(gate.gov02_verdict(row, 0, preview), gate.MISSING)
        overlay = "row=gov02 " + json.dumps(
            dict(event, tree=manifest["base"] + "-overlay-" + "b" * 64)
        )
        self.assertEqual(gate.gov02_verdict(overlay, 0, preview), gate.FAIL)
        preview["commands"][gate.gov02.LANE] = ["--overlay-path", "registries/unsafe_ledger.toml"]
        self.assertEqual(gate.gov02_verdict(row, 0, preview), gate.FAIL)
        self.assertEqual(gate.gov02_verdict(overlay, 0, preview), gate.MISSING)
        self.assertEqual(gate.gov02_verdict(row + "\n" + row, 0, manifest), gate.FAIL)
        for mutation in (
            dict(tree="b" * 40),
            dict(run="other"),
            dict(step=True),
            dict(observed=False),
            dict(matched=1),
            dict(compiled=True),
            dict(embedding="Native"),
            dict(fixture="foreign"),
            dict(target="other"),
            dict(attempt="foreign-attempt"),
        ):
            log = "row=gov02 " + json.dumps(event | mutation) + "\nrow=gov02 {"
            self.assertEqual(gate.gov02_verdict(log, None, manifest), gate.FAIL, mutation)

    def test_gov02_lane_requires_complete_compiled_and_matching_harness(self):
        run = "11111111-2222-3333-4444-555555555555"
        base = "c" * 40
        inputs = {case: hashlib.sha256(case.encode()).hexdigest() for case, _, _ in gate.gov02.CASES}
        manifest = dict(
            run=run,
            base=base,
            mode="committed",
            commands={gate.gov02.LANE: ["--no-overlay"]},
            gov02_inputs=inputs,
        )
        attempt = "fos-gov02-e2e-complete"
        events = [
            dict(
                run=run,
                attempt=attempt,
                tree=base,
                case=case,
                step=i,
                elapsed_ms=1,
                target="registry-check",
                fixture=inputs[case],
                compiled=case in gate.gov02.COMPILED_CASES,
                embedding="Static",
                replay_cmd=gate.gov02.REPLAY,
                expected=code,
                observed=code,
                matched=True,
                leaked_canary=False,
                first_divergence=None,
                diagnostic=gate.gov02.diagnostic(code, fields),
            )
            for i, (case, code, fields) in enumerate(gate.gov02.CASES, 1)
        ]
        summary = dict(
            run=run,
            attempt=attempt,
            tree=base,
            embedding="Static",
            expected=58,
            passed=58,
            failed=[],
            unrun=[],
            duplicates=[],
            foreign=[],
            events="events.jsonl",
            replay_cmd=gate.gov02.REPLAY,
        )
        cargo_tail = (
            "     Running tests/gov02_e2e.rs (target/gov02_e2e-abcd)\n"
            "running 1 test\n"
            f"test {gate.gov02.TEST} ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            "[RCH] remote worker (1.0s)\n"
        )

        def build_log(rows, term=summary, tail=cargo_tail):
            return (
                "".join("row=gov02 " + json.dumps(r) + "\n" for r in rows)
                + ("row=gov02-summary " + json.dumps(term) + "\n" if term is not None else "")
                + tail
            )

        self.assertEqual(gate.gov02_verdict(build_log(events), 0, manifest), gate.PASS)
        self.assertEqual(gate.gov02_verdict(build_log([]), 0, manifest), gate.MISSING)
        self.assertEqual(gate.gov02_verdict(build_log(events[:-1]), 0, manifest), gate.MISSING)
        self.assertEqual(
            gate.gov02_verdict(build_log(events, tail=cargo_tail.replace("gov02_e2e", "other")), 0, manifest),
            gate.MISSING,
        )
        idx = next(i for i, e in enumerate(events) if e["case"] == "fn3-omitted-compiled-unsafe-site")
        uncompiled = events[:idx] + [dict(events[idx], compiled=False)] + events[idx + 1:]
        self.assertEqual(gate.gov02_verdict(build_log(uncompiled), 0, manifest), gate.FAIL)
        for right, wrong in (("SITE-MM-002", "SITE-MM-003"), ("/lib.rs", "/other.rs")):
            diagnostic = events[idx]["diagnostic"]
            self.assertIn(right, diagnostic)
            wrong_site = (
                events[:idx]
                + [dict(events[idx], diagnostic=diagnostic.replace(right, wrong))]
                + events[idx + 1:]
            )
            self.assertEqual(gate.gov02_verdict(build_log(wrong_site), 0, manifest), gate.FAIL)
        self.assertEqual(
            gate.gov02_verdict(build_log(events, term=dict(summary, passed=0)), 0, manifest),
            gate.FAIL,
        )

    def test_gov02_redacts_canary_and_keeps_failure_on_timeout(self):
        manifest = dict(
            run="gov02-example",
            base="b" * 40,
            mode="committed",
            commands={gate.gov02.LANE: ["--no-overlay"]},
            gov02_inputs={},
        )
        secret = hashlib.sha256(b"gov02-example").hexdigest()
        record = gate.record(manifest, gate.gov02.LANE, None, "row=gov02 " + secret)
        self.assertNotIn(secret, record["log"])
        self.assertEqual(gate.gov02_verdict(record["log"], None, manifest), gate.FAIL)
        self.assertEqual(gate.gov02_verdict("runner timeout", None, manifest), gate.MISSING)
        failure = f"test {gate.gov02.TEST} ... FAILED\nrunner timeout"
        self.assertEqual(gate.gov02_verdict(failure, None, manifest), gate.FAIL)

    def test_mir_untrimmed_vec_path_required_after_fos_5x6lp(self):
        case, code, tokens = gate.mir.CASES[7]
        self.assertEqual(case, "xql-generic-irq-allocation")
        untrimmed = (
            "fos-mir-gate status=failed rule=IRQ_ALLOCATION target=fos-service-demo/lib/subject "
            f"owner={gate.mir.IRQ} span=subject.rs:8:5 detail=callee=std::vec::Vec::<u8>::push"
        )
        trimmed = untrimmed.replace("std::vec::Vec::<u8>::push", "Vec::<u8>::push")
        self.assertTrue(gate.mir.diagnostic(case, code, tokens, untrimmed, {}))
        self.assertFalse(gate.mir.diagnostic(case, code, tokens, trimmed, {}))

    def test_mir_inventory_discovers_every_target_and_rejects_unreviewed_or_omitted(self):
        metadata = gate.mir_cargo_metadata()
        harnesses, ignored = gate.mir_inventory(metadata)
        fixtures = gate.freeze_mir()
        self.assertEqual(set(fixtures), set(gate.MIR_TARGETS))
        self.assertEqual(
            ignored,
            {
                "tests/gov09_g2_genmc.rs gov09_g2_genmc": [
                    "genmc_lane_finds_missing_release_and_never_passes_unsupported_or_forged_runs"
                ]
            },
        )
        self.assertIn("unittests src/lib.rs fos_mir_gate", harnesses)
        self.assertIn("unittests src/main.rs fos_mir_gate", harnesses)
        self.assertIn("Doc-tests fos_mir_gate", harnesses)
        self.assertEqual(harnesses["tests/gov09_g2_unit.rs gov09_g2_unit"], "gov09_g2_unit")
        self.assertIsNone(harnesses["tests/gov09_g2_genmc.rs gov09_g2_genmc"])

        extra = copy.deepcopy(metadata)
        extra["packages"][0]["targets"].append({
            "name": "unreviewed",
            "kind": ["test"],
            "src_path": str(gate.ROOT / "crates/lab/fos-mir-gate/tests/unreviewed.rs"),
            "test": True,
            "doctest": False,
        })
        with self.assertRaisesRegex(ValueError, "unreviewed or repeated fos-mir-gate target"):
            gate.mir_inventory(extra)

        omitted = copy.deepcopy(metadata)
        omitted["packages"][0]["targets"] = [
            t for t in omitted["packages"][0]["targets"] if t["name"] != "gov09_g2_unit"
        ]
        with self.assertRaisesRegex(ValueError, "omitted fos-mir-gate targets"):
            gate.mir_inventory(omitted)

        disabled = copy.deepcopy(metadata)
        for t in disabled["packages"][0]["targets"]:
            if t["name"] == "gov09_unit":
                t["test"] = False
        with self.assertRaisesRegex(ValueError, "changed fos-mir-gate target"):
            gate.mir_inventory(disabled)

    def test_mir_suite_verdicts_catch_failing_or_missing_unit_target_and_keep_genmc_ignored(self):
        run = str(uuid.uuid4())
        base = "a" * 40
        g1_run = str(uuid.uuid4())
        harnesses, ignored = gate.mir_inventory(gate.mir_cargo_metadata())
        fixtures = gate.freeze_mir()
        inputs = gate.mir_fixtures.fixture_digests(run)
        manifest = dict(
            run=run,
            base=base,
            mode="committed",
            commands={gate.mir.LANE: ["--no-overlay"]},
            mir_harnesses=harnesses,
            mir_ignored=ignored,
            mir_fixtures=fixtures,
            mir_inputs=inputs,
        )

        # Build valid G0 rows (22 cases) + G1 rows (19 cases).
        receipt_a = "1" * 64
        receipt_b = "2" * 64
        receipt_c = "3" * 64
        g0_rows = []
        for step, (case, code, tokens) in enumerate(gate.mir.CASES, 1):
            if code == 2:
                diag = f"fos-mir-gate status=unavailable {tokens}"
            elif code == 0:
                rcpt = receipt_b if case == "ffp-ledgered-macro-unsafe-control" else receipt_a
                u = "2" if "unsafe_sites=2" in tokens else "1" if "unsafe_sites=1" in tokens else "0"
                l = "1" if "lock_edges=1" in tokens else "0"
                diag = (
                    f"fos-mir-gate status=passed functions=2 unsafe_sites={u} lock_edges={l} "
                    f"yield_points=1 conflict_ranges=1 trace_events=1 receipt={rcpt}"
                )
            elif case in gate.mir.PRIOR:
                prior_rcpt = receipt_b if case == "ffp-changed-expanded-body-invalidates-receipt" else receipt_a
                diag = (
                    f"fos-mir-gate status=failed {tokens} owner=<crate> span=receipt "
                    f"detail=expected={prior_rcpt} observed={receipt_c}"
                )
            else:
                parts = []
                for rule, pkg, owner, detail in gate.mir.FINDINGS[case]:
                    rendered = detail.replace("src", "subject.rs:4:9")
                    parts.append(
                        f"fos-mir-gate status=failed rule={rule} target={pkg}/lib/subject "
                        f"owner={owner} span=subject.rs:10:5 detail={rendered}"
                    )
                diag = " ; ".join(parts)
            ev = dict(
                run=run, attempt="fos-gov09-e2e-unit", tree=base, step=step, case=case,
                target="fos-mir-gate", embedding="Static", fixture=inputs[case],
                expected=code, observed=code, reason=",".join(tokens.split()),
                diagnostic=diag, matched=True, leaked_canary=False,
                elapsed_ms=1, first_divergence=None, replay_cmd=gate.mir.REPLAY,
            )
            g0_rows.append("row=gov09 " + json.dumps(ev))
        g0_summary = "row=gov09-summary " + json.dumps(dict(
            run=run, attempt="fos-gov09-e2e-unit", tree=base, embedding="Static",
            expected=len(gate.mir.CASES), passed=len(gate.mir.CASES), failed=[], unrun=[],
            duplicates=[], foreign=[], events="events.jsonl", replay_cmd=gate.mir.REPLAY,
        ))

        g1_rows = []
        for step, (case, code, tokens) in enumerate(gate.mir.G1_CASES, 1):
            diag = " ".join(
                (t + "a" * 64 if t == "receipt=" else t) for t in tokens
            )
            ev = dict(
                run=g1_run, attempt="fos-gov09-g1-e2e-unit", tree=base, step=step, case=case,
                target="fos-mir-gate-g1", embedding="Static", fixture="f" * 64,
                expected=code, observed=code, reason=",".join(tokens),
                diagnostic=diag, matched=True, leaked_canary=False,
                elapsed_ms=1, first_divergence=None, replay_cmd=gate.mir.G1_REPLAY,
            )
            g1_rows.append("row=gov09-g1 " + json.dumps(ev))
        g1_summary = "row=gov09-g1-summary " + json.dumps(dict(
            run=g1_run, tree=base, embedding="Static",
            expected=len(gate.mir.G1_CASES), passed=len(gate.mir.G1_CASES), failed=[], unrun=[],
            duplicates=[], foreign=[], events="events.jsonl", replay_cmd=gate.mir.G1_REPLAY,
        ))

        def suite_block(banner, credit, *, fail_case=None, ignore_case=None):
            if banner.startswith("Doc-tests "):
                header = banner
            else:
                path_part, stem = banner.rsplit(" ", 1)
                header = f"Running {path_part} (target/debug/deps/{stem}-1234abcd)"
            if banner in ignored:
                icases = ignored[banner]
                lines = [header, f"running {len(icases)} test"]
                lines.extend(f"test {c} ... ignored, live GenMC lane" for c in icases)
                lines.append(
                    f"test result: ok. 0 passed; 0 failed; {len(icases)} ignored; 0 measured; 0 filtered out;"
                )
                return "\n".join(lines)
            if credit is None:
                return "\n".join([
                    header, "running 0 tests",
                    "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
                ])
            cases = fixtures[credit]["cases"]
            lines = [header, f"running {len(cases)} tests"]
            passed_n, failed_n, ignored_n = 0, 0, 0
            for c in cases:
                if c == fail_case:
                    lines.append(f"test {c} ... FAILED")
                    failed_n += 1
                elif c == ignore_case:
                    lines.append(f"test {c} ... ignored")
                    ignored_n += 1
                else:
                    lines.append(f"test {c} ... ok")
                    passed_n += 1
            if credit == gate.mir.LANE:
                lines.extend(g0_rows)
                lines.append(g0_summary)
            elif credit == "gov09_g1_e2e":
                lines.extend(g1_rows)
                lines.append(g1_summary)
            status = "FAILED" if failed_n else "ok"
            lines.append(
                f"test result: {status}. {passed_n} passed; {failed_n} failed; "
                f"{ignored_n} ignored; 0 measured; 0 filtered out;"
            )
            return "\n".join(lines)

        def build_log(*, drop=None, fail_case=None, ignore_case=None):
            parts = []
            for banner, credit in harnesses.items():
                if banner == drop:
                    continue
                parts.append(suite_block(banner, credit, fail_case=fail_case, ignore_case=ignore_case))
            parts.append("[RCH] remote trj (1.0s)")
            return "\n".join(parts)

        ok_verdicts = gate.mir_suite_verdicts(build_log(), 0, manifest)
        for name in [*fixtures, "fos-mir-gate-test"]:
            self.assertEqual(ok_verdicts[name], gate.PASS, name)
        self.assertNotIn("gov09_g2_genmc", ok_verdicts)

        # Seeded e5ed510 regression: failing one gov09_g2_unit test fails the gate.
        g2_fail = gate.mir_suite_verdicts(
            build_log(fail_case="classifier_requires_complete_matching_genmc_results"),
            101,
            manifest,
        )
        self.assertEqual(g2_fail["gov09_g2_unit"], gate.FAIL)
        self.assertEqual(g2_fail["fos-mir-gate-test"], gate.FAIL)

        # Omitting gov09_g1_unit leaves gov09_g1_unit and fos-mir-gate-test did-not-run.
        g1_drop = gate.mir_suite_verdicts(
            build_log(drop="tests/gov09_g1_unit.rs gov09_g1_unit"), 0, manifest
        )
        self.assertEqual(g1_drop["gov09_g1_unit"], gate.MISSING)
        self.assertEqual(g1_drop["fos-mir-gate-test"], gate.MISSING)

        # Omitting the ignored live GenMC target leaves fos-mir-gate-test did-not-run.
        genmc_drop = gate.mir_suite_verdicts(
            build_log(drop="tests/gov09_g2_genmc.rs gov09_g2_genmc"), 0, manifest
        )
        self.assertEqual(genmc_drop["fos-mir-gate-test"], gate.MISSING)

        # Ignoring a test in a normal suite (gov09_g2_unit) never passes.
        bad_ignore = gate.mir_suite_verdicts(
            build_log(ignore_case="classifier_requires_complete_matching_genmc_results"),
            0,
            manifest,
        )
        self.assertEqual(bad_ignore["gov09_g2_unit"], gate.MISSING)
        self.assertEqual(bad_ignore["fos-mir-gate-test"], gate.MISSING)

        # Forged G1 row fails gov09_g1_e2e and fos-mir-gate-test while G0 stays passed.
        bad_g1_lines = []
        for ln in build_log().splitlines():
            if ln.startswith("row=gov09-g1 ") and "g1-seeded-relaxed-load-for-acquire-rejected" in ln:
                ln = ln.replace('"observed": 1', '"observed": 0', 1)
            bad_g1_lines.append(ln)
        bad_g1 = gate.mir_suite_verdicts("\n".join(bad_g1_lines), 0, manifest)
        self.assertEqual(bad_g1["gov09_g1_e2e"], gate.FAIL)
        self.assertEqual(bad_g1["fos-mir-gate-test"], gate.FAIL)
        self.assertEqual(bad_g1[gate.mir.LANE], gate.PASS)

    def test_mir_g2_lane_reports_did_not_run_without_kit_and_fails_on_defect_or_forgery(self):
        run = str(uuid.uuid4())
        tree = "c" * 40
        _, lane = gate.g2_commands(["rch", "exec", "--", "cargo"])
        manifest = dict(run=run, tree=tree, base=tree, mode="committed",
                        commands={gate.mir.G2_LANE: lane})
        replay = f"FOS_GENMC_RUN={run} python3 -IB scripts/test_gov09_g2_e2e.py --bin {gate.G2_BIN}"

        # 1. Missing binary (exit 2) -> did not run.
        unavail = '{"status": "unavailable", "error": "fos-mir-gate binary not found"}'
        self.assertEqual(gate.gov09_g2_verdict(unavail, 2, manifest), gate.MISSING)
        self.assertEqual(gate.gov09_g2_verdict(unavail, 0, manifest), gate.FAIL)

        def build_g2(kit_present=True, fail_case=None):
            non_kit = {"hosted-escape-rejected", "missing-subject-unavailable", "expected-record-without-spec"}
            lines = []
            unrun = []
            passed = 0
            for step, (case, code, tokens) in enumerate(gate.mir.G2_CASES, 1):
                if not kit_present and case not in non_kit:
                    unrun.append(case)
                    ev = dict(
                        run=run, attempt="fos-gov09-g2-e2e-unit", case=case, step=step,
                        tree=tree, target="fos-mir-gate", embedding="Static",
                        expected=code, reason=",".join(tokens), units=[], replay_cmd=replay,
                        status="did-not-run", observed=None, matched=False, fixture=None,
                        diagnostic="missing=kit:absent", leaked_canary=False, elapsed_ms=0,
                        first_divergence=None,
                    )
                else:
                    is_fail = case == fail_case
                    diag = " ".join((t + "a" * 64 if t == "record=" else t) for t in tokens)
                    ev = dict(
                        run=run, attempt="fos-gov09-g2-e2e-unit", case=case, step=step,
                        tree=tree, target="fos-mir-gate", embedding="Static",
                        expected=code, reason=",".join(tokens), units=[], replay_cmd=replay,
                        status="failed" if is_fail else "matched",
                        observed=0 if is_fail else code,
                        matched=not is_fail, fixture="e" * 64,
                        diagnostic=diag, leaked_canary=False, elapsed_ms=1,
                        first_divergence=case if is_fail else None,
                    )
                    if not is_fail:
                        passed += 1
                lines.append("row=gov09-g2 " + json.dumps(ev, sort_keys=True, separators=(",", ":")))
            summary = dict(
                run=run, attempt="fos-gov09-g2-e2e-unit", tree=tree, embedding="Static",
                expected=len(gate.mir.G2_CASES), passed=passed,
                failed=[fail_case] if fail_case else [], unrun=unrun,
                duplicates=[], foreign=[], events="events.jsonl", replay_cmd=replay,
            )
            lines.append("row=gov09-g2-summary " + json.dumps(summary, sort_keys=True))
            return "\n".join(lines)

        # 2. Absent kit (3 matched, 13 did-not-run, exit 2) -> did not run, never pass.
        no_kit_log = build_g2(kit_present=False)
        self.assertEqual(gate.gov09_g2_verdict(no_kit_log, 2, manifest), gate.MISSING)
        self.assertEqual(gate.gov09_g2_verdict(no_kit_log, 0, manifest), gate.FAIL)

        # 3. Non-kit case failure without kit (exit 1) -> failed.
        self.assertEqual(
            gate.gov09_g2_verdict(build_g2(kit_present=False, fail_case="hosted-escape-rejected"), 1, manifest),
            gate.FAIL,
        )

        # 4. Full kit, all 16 matched (exit 0) -> passed; missing case or wrong exit fails.
        full_log = build_g2(kit_present=True)
        self.assertEqual(gate.gov09_g2_verdict(full_log, 0, manifest), gate.PASS)
        self.assertEqual(
            gate.gov09_g2_verdict("\n".join(full_log.splitlines()[1:]), 0, manifest),
            gate.FAIL,
        )

        # 5. Canary redaction in record() + failure on leak.
        secret = hashlib.sha256(run.encode()).hexdigest()
        rec = gate.record(manifest, gate.mir.G2_LANE, 0, "row=gov09-g2 " + secret)
        self.assertNotIn(secret, rec["log"])
        self.assertEqual(gate.gov09_g2_verdict(rec["log"], 0, manifest), gate.FAIL)

    def test_fos_x2wmj_the_genmc_kit_is_found_by_its_digest_and_each_fault_has_its_own_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            started, library = root / "started", root / "source/lli/runtime-include/rust"
            built = library / "genmc-std/target/debug"
            (built / "deps").mkdir(parents=True)
            parts = {"deps/genmc_std.bc": b"bitcode", "libgenmc_std.rlib": b"archive"}
            for name, data in parts.items():
                (built / name).write_bytes(data)

            def program(folder, version="GenMC v0.20.0 (commit #fab5bba)", rust=library):
                text = f"GenMC (https://plv.mpi-sws.org/genmc):\n  {version}\n  Built with LLVM 21.1.8 (Release)"
                path = folder / "genmc"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(f"#!/bin/sh\n: >> '{started}'\nprintf '%s\\n' '{text}'\nexit 0\n".encode()
                                 + os.fsencode(rust) + b"\0")
                path.chmod(0o700)
                return path, hashlib.sha256(path.read_bytes()).hexdigest()

            def rustc(toolchain, release="1.93.0 (254b59607 2026-01-19)", llvm="21.1.8"):
                path = root / "rustup/toolchains" / toolchain / "bin/rustc"
                path.parent.mkdir(parents=True)
                path.write_text(f"#!/bin/sh\nprintf '%s\\n' 'rustc {release}' 'LLVM version: {llvm}'\n")
                path.chmod(0o700)
                return path

            good, sha = program(root / "new")
            home = root / "home"
            kept = home / sha / "genmc"
            proof = rustc("1.93.0-host")
            env = dict(PATH=str(root / "empty"), RUSTUP_HOME=str(root / "rustup"))
            digests = {name: hashlib.sha256(data).hexdigest() for name, data in parts.items()}
            with (mock.patch.dict(os.environ, env, clear=True),
                  mock.patch.multiple(publication, DEV_SHA256=sha, DEV_LIBRARY=digests, INSTALLED=home)):
                # Nothing is named and nothing is installed.
                self.assertIsNone(publication.find())
                self.assertEqual(publication.kit_fault(None, proof), "absent")
                # The installed kit needs no variable, and a variable still names another one.
                kept.parent.mkdir(parents=True)
                kept.write_bytes(good.read_bytes())
                self.assertEqual(publication.kit_fault(kept, proof), "absent")  # not executable
                kept.chmod(0o700)
                self.assertEqual(publication.find(), kept)
                self.assertEqual(publication.toolchain("1.93.0"), proof)
                self.assertIsNone(publication.toolchain("nightly-2026-08-22"))
                self.assertFalse(started.exists())
                self.assertIsNone(publication.kit_fault(kept, proof))
                self.assertTrue(started.exists())
                with mock.patch.dict(os.environ, FOS_GENMC=str(good)):
                    self.assertEqual(publication.find(), good)
                # Another program is not even started.
                other, _ = program(root / "other", rust=root)
                started.unlink()
                self.assertEqual(publication.kit_fault(other, proof), "other-digest")
                self.assertFalse(started.exists())
                self.assertEqual(publication.kit_fault(kept, None), "no-proof-rustc")
                self.assertEqual(publication.kit_fault(kept, rustc("a", llvm="23.1.0")), "other-llvm")
                self.assertEqual(publication.kit_fault(kept, rustc("b", llvm="2.1")), "other-llvm")
                self.assertEqual(publication.kit_fault(kept, rustc("c", "1.93.1 (0123abcd 2026-02-11)")),
                                 "other-proof-rustc")
                for name in parts:
                    for harm in ((built / name).unlink, lambda name=name: (built / name).write_bytes(b"changed")):
                        harm()
                        self.assertEqual(publication.kit_fault(kept, proof), "library", name)
                        (built / name).write_bytes(parts[name])
                for change, fault in ((dict(version="GenMC v0.21.0 (commit #fab5bba)"), "other-version"),
                                      (dict(rust=root), "library")):
                    path, digest = program(root / fault, **change)
                    with mock.patch.object(publication, "DEV_SHA256", digest):
                        self.assertEqual(publication.kit_fault(path, proof), fault)

                # The lane says the reason in each row that needed the kit, and that is never a pass.
                args = argparse.Namespace(pinned_rustc=None, genmc=None, proof_rustc=None, other_rustc=None)
                whole = g2_lane.Kit(args)
                self.assertIsNone(whole.lacks(g2_lane.KIT))
                self.assertEqual(whole.lacks(g2_lane.OTHER), "other-rustc")
                self.assertIn("v0.20.0 (commit #fab5bba)", whole.version_text)
                self.assertEqual(whole.args()[4:], ["--genmc-pin", "v0.20.0 fab5bba",
                                                    "--proof-rustc-pin", "1.93.0 (254b59607 2026-01-19)"])
                (built / "libgenmc_std.rlib").unlink()
                self.assertEqual(g2_lane.Kit(args).lacks(g2_lane.KIT), "kit:library")
                rustc("1.93.0-otherhost")
                self.assertIsNone(publication.toolchain("1.93.0"))  # two hosts: nobody says which one

    def test_g2_lane_counts_only_with_a_verified_build_of_these_bytes(self):
        remote = ["rch", "exec", "--require-remote", "--base", "b" * 40, "--clean-overlay",
                  "--source-content-receipt", "--no-overlay", "--", "cargo"]
        build, lane = gate.g2_commands(remote)
        split = build.index("--")
        # The worker set travels in RCH_WORKER (execute), not as a single --worker pin.
        self.assertEqual(build[:split], remote[:-2])
        self.assertEqual(set(gate.G2_WORKERS.split(",")), {"ts1", "vmi1152480"})
        self.assertEqual(build[split + 1:split + 3], ["cargo", "zigbuild"])
        self.assertEqual(build[build.index("--target") + 1], "aarch64-apple-darwin")
        self.assertEqual(lane[lane.index("--bin") + 1], gate.G2_BIN)
        self.assertTrue(gate.G2_BIN.startswith(gate.G2_TARGET_DIR + "/aarch64-apple-darwin/"))
        with self.assertRaisesRegex(ValueError, "unexpected remote command"):
            gate.g2_commands(remote[:-1])

        # A receipt for exactly this build command and these bytes.
        cargo = " ".join(f"'{arg}'" if "=" in arg else arg for arg in build[split + 1:])
        source = dict(schema="rch.source_content_receipt.v1", root_count=1, worker_id=gate.G2_WORKER,
                      command_exit_code=0, command_sha256=hashlib.sha256(cargo.encode()).hexdigest(),
                      roots=[dict(is_primary=True, file_count=1, files=[
                          dict(path="src", sha256="hash", byte_count=42, executable=False)])])
        source["receipt_root"] = hashlib.sha256(json.dumps(source, separators=(",", ":")).encode()).hexdigest()
        built = (f"    Finished `dev` profile [unoptimized + debuginfo] target(s) in 9.4s\n"
                 f"[RCH] remote {gate.G2_WORKER} (63.4s)\n"
                 f"[RCH] source content receipt: {json.dumps(source)}\n")
        expected = dict(self.expected, commands={gate.G2_BUILD: build, gate.mir.G2_LANE: lane})

        def judged(build_log, lane_verdict):
            rows = [gate.record(expected, gate.mir.G2_LANE, 0, "row=gov09-g2-summary {}")]
            if build_log is not None:
                rows.append(gate.record(expected, gate.G2_BUILD, 0, build_log))
            with mock.patch.object(gate, "gov09_g2_verdict", return_value=lane_verdict):
                result = gate.judge(expected, dict(manifest=expected, receipts=rows))
            return result[gate.G2_BUILD], result[gate.mir.G2_LANE]

        self.assertEqual(judged(built, gate.PASS), (gate.PASS, gate.PASS))
        # No build, or a build without its worker receipt, cannot vouch for the binary.
        self.assertEqual(judged(None, gate.PASS), (gate.MISSING, gate.MISSING))
        unverified = built.replace("[RCH] source content receipt: ", "")
        self.assertEqual(judged(unverified, gate.PASS), (gate.MISSING, gate.MISSING))
        # A failure stays a failure, and a verified build never promotes an unrun lane.
        self.assertEqual(judged(None, gate.FAIL)[1], gate.FAIL)
        self.assertEqual(judged(built, gate.MISSING), (gate.PASS, gate.MISSING))

    def test_verdict_order_does_not_depend_on_which_receipts_arrived(self):
        build, lane = gate.g2_commands(["rch", "exec", "--", "cargo"])
        expected = dict(self.expected, commands={
            gate.G2_BUILD: build, gate.mir.G2_LANE: lane, "cargo-test": self.expected["commands"]["cargo-test"]})
        rows = [gate.record(expected, target, 0, log) for target, log in (
            (gate.G2_BUILD, "no receipt"), (gate.mir.G2_LANE, "no rows"), ("cargo-test", self.log))]
        with mock.patch.object(gate, "gov09_g2_verdict", return_value=gate.MISSING):
            full = gate.judge(expected, dict(manifest=expected, receipts=rows))
            partial = gate.judge(expected, dict(manifest=expected, receipts=rows[1:]))
        self.assertEqual(list(full), list(partial))
        self.assertEqual((full["cargo-test"], partial[gate.G2_BUILD]), (gate.PASS, gate.MISSING))

    def test_the_website_kernel_counts_only_when_this_run_built_it_and_every_test_passed(self):
        # fos-en45j: the kernel's interfaces changed four times in three days, and nothing said that the site's
        # kernel no longer compiled.
        commands = gate.web_commands(["rch", "exec", "--require-remote", "--", "cargo"])
        fixtures = gate.freeze_web()
        self.assertEqual({path.name for path in (gate.ROOT / "web/src").glob("*.test.ts")},
                         {Path(name).name for name in (*gate.WEB_TESTS, gate.WEB_UNRUN)})
        self.assertEqual(commands[gate.WEB_LANE], ["bun", "test", *fixtures])
        self.assertEqual(commands[gate.WEB_CLIPPY][-3:], ["--", "-D", "warnings"])
        for name in (gate.WEB_CLIPPY, gate.WEB_BUILD):
            self.assertLessEqual({"web/engine/Cargo.toml", "wasm32-wasip1", "--bins", "--locked"}, set(commands[name]))
        for source in ('test.skip("a", () => {});', 'test(`a ${1}`, () => {});', 'for (const a of b) test(a, c);'):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "without a plain name"):
                gate.web_cases(source)

        def said(change=lambda name, line: line, whole=28):
            lines = ["bun test v1.4.3 (c6da4a4d3)", ""]
            for name, row in fixtures.items():
                lines += [f"{name}:", *(change(name, f"(pass) {case} [1.50ms]") for case in row["cases"]), ""]
            return "\n".join([*lines, " 28 pass", " 0 fail", " 591 expect() calls",
                              f"Ran {whole} tests across 2 files. [27.67s]"])

        guest, first = fixtures["src/guest.test.ts"], "(pass) SQLite answers"
        self.assertTrue(guest["cases"][0].startswith("SQLite answers"))
        finished = "    Finished `release` profile [optimized] target(s) in 60.0s\n"
        built = signed(commands[gate.WEB_BUILD], finished) + "row=web-build " + "1" * 64 + " " + "2" * 64
        expected = dict(self.expected, web=fixtures, isolated={},
                        commands={name: commands[name] for name in (gate.WEB_BUILD, gate.WEB_LANE)})
        good, unrun, bad = gate.PASS, gate.MISSING, gate.FAIL
        for build, lane, want in (
            ((0, built), (0, said()), (good, good)),
            # The site's tests alone say nothing about this tree.
            (None, (0, said()), (unrun, unrun)),
            ((0, built.replace("[RCH] source content receipt: ", "")), (0, said()), (unrun, unrun)),
            ((0, built.split("row=")[0]), (0, said()), (unrun, unrun)),
            ((103, "RCH-E330"), (None, "the website's kernel unavailable or changed"), (unrun, unrun)),
            ((101, "error: could not compile `fos-web`"), (None, ""), (bad, unrun)),
            ((0, built + "\nrow=web-path fos-guest"), (0, said()), (bad, unrun)),
            ((0, built), (1, said(lambda name, line: line.replace(first, "(fail) SQLite answers"))), (good, bad)),
            ((0, built), (0, said(lambda name, line: line.replace(first, "(skip) SQLite answers"))), (good, unrun)),
            ((0, built), (0, said(lambda name, line: "" if line.startswith(first) else line, 27)), (good, unrun)),
            ((0, built), (0, said(lambda name, line: line.replace(first, "(pass) Something answers"))), (good, unrun)),
            ((0, built), (1, "error: 0 test files matched"), (good, bad)),
            ((0, built), (0, "bun test v1.4.3\n 0 pass\n 0 fail\nRan 0 tests across 0 files."), (good, unrun)),
            ((0, built), (None, "[Errno 2] No such file or directory: 'bun'"), (good, unrun)),
            ((0, built), (-9, said()), (good, unrun)),
            # A failure stays one when the run is stopped later. Output without its last line is not a whole run.
            ((0, built), (-9, said(lambda name, line: line.replace(first, "(fail) SQLite answers"))), (good, bad)),
            ((0, built), (0, said().rpartition("\n")[0]), (good, unrun)),
        ):
            with self.subTest(want=want, build=build and build[1][-60:], lane=lane[1][:60]):
                rows = [gate.record(expected, gate.WEB_BUILD, *build)] if build else []
                rows.append(gate.record(expected, gate.WEB_LANE, *lane))
                self.assertNotRegex(rows[-1]["log"], r"\d(?:ms|s)\]")
                results = gate.judge(expected, dict(manifest=expected, receipts=rows))
                self.assertEqual((results[gate.WEB_BUILD], results[gate.WEB_LANE]), want)

    def test_the_website_lane_runs_the_programs_that_the_build_left(self):
        commands = gate.web_commands(["rch", "exec", "--", "cargo"])
        manifest = dict(self.expected, commands={name: commands[name] for name in (gate.WEB_BUILD, gate.WEB_LANE)}, files={})
        digest = lambda text: hashlib.sha256(text).hexdigest()
        ours = {name: b"built " + name.encode() for name in gate.WEB_PROGRAMS}
        with tempfile.TemporaryDirectory() as tmp:
            def go(programs, during=lambda release: None, bun=0):
                """What the two lanes record when the build leaves `programs` and the tests end with `bun`."""
                root = Path(tempfile.mkdtemp(dir=tmp)).resolve()
                release = root / gate.WEB_DIR / "wasm32-wasip1/release"
                calls = []

                def build(*_):
                    release.mkdir(parents=True)
                    for name, text in programs.items():
                        (release / f"{name}.wasm").write_bytes(text)
                    return "log", 0, None

                def tests(command, **options):
                    env = options["env"]
                    calls.append((command, options["cwd"] == root / "web", env["FOS_ENGINE"] == str(release),
                                  "CLAUDECODE" in env))
                    during(release)
                    return subprocess.CompletedProcess(command, bun, b"said", b"")

                with mock.patch.object(gate, "ROOT", root), mock.patch.object(gate, "verify_source", return_value=True), \
                        mock.patch.object(gate, "offload", side_effect=build), \
                        mock.patch.object(gate.subprocess, "run", side_effect=tests), \
                        mock.patch.dict(os.environ, CLAUDECODE="1"), \
                        mock.patch.object(gate, "record", side_effect=lambda manifest, name, rc, log, ended=None: (rc, log)), \
                        mock.patch("builtins.print"):
                    return gate.execute(manifest, [])["receipts"], calls

            (build, lane), calls = go(ours)
            self.assertEqual((lane, calls), ((0, "said"), [(commands[gate.WEB_LANE], True, True, False)]))
            self.assertEqual(build, (0, "log\nrow=web-build " + " ".join(map(digest, ours.values()))))
            for named in (b"\0/home/ubuntu/x.rs", b"/data/tmp/rch/x.rs", b"/Users/me/x.rs"):
                (build, _), _ = go({**ours, "fos-guest": named})
                self.assertEqual(build[1].splitlines()[2:], ["row=web-path fos-guest"])
            # No program, no lane. A program that changes while the tests run fails it.
            for left in ({}, {"fos-web": ours["fos-web"]}, {**ours, "fos-guest": b""}):
                (build, lane), calls = go(left)
                self.assertEqual((build[0], lane[0], calls), (None, None, []))
            swapped = lambda release: (release / "fos-guest.wasm").write_bytes(b"swapped")
            self.assertEqual(go(ours, swapped)[0][1][0], 1)
            self.assertEqual(go(ours, bun=1)[0][1][0], 1)

    def test_the_gate_tells_which_programs_of_the_website_were_made_of_other_sources(self):
        engine = gate.ROOT / "web/engine"
        self.assertLessEqual(set(gate.web_older()), set(gate.WEB_PROGRAMS))
        packages = {package["name"] for package in tomllib.loads((engine / "Cargo.lock").read_text())["package"]}
        # The build script finds a crate by its folder.
        self.assertEqual(packages - {"fos-web"}, {
            name for name in packages if len([*gate.ROOT.glob(f"crates/*/{name}/Cargo.toml")]) == 1})
        # And a crate that the programs include a file of by the path in the attribute.
        for source in (engine / "src").rglob("*.rs"):
            for line in source.read_text().splitlines():
                if "#[path" in line:
                    self.assertRegex(line, r'^ *#\[path = "(\.\./)+crates/[\w-]+/[\w-]+/src/[\w/]+\.rs"\]$', source)
        script = "web/engine/build.sh"
        files = {
            script: (engine / "build.sh").read_text(), "rust-toolchain.toml": "one",
            "web/engine/Cargo.lock": '[[package]]\nname = "used"\n\n[[package]]\nname = "fos-web"\n',
            "web/engine/Cargo.toml": "one", "web/engine/disk.py": "one", "Cargo.toml": "one", "Cargo.lock": "one",
            "web/engine/src/main.rs": '#[path = "../../../crates/b/part-of/src/ast.rs"]\nmod ast;\n',
            "crates/b/part-of/src/ast.rs": "one", "crates/b/part/src/ast.rs": "one",
            "crates/a/used/Cargo.toml": "one", "crates/a/used/src/deep/lib.rs": "one", "crates/a/used/tests/t.rs": "one",
            "crates/a/unused/src/lib.rs": "one", "web/engine/fos-web.wasm": "one", "web/engine/fos-guest.wasm": "two"}
        with (tempfile.TemporaryDirectory() as tmp, mock.patch.object(gate, "ROOT", Path(tmp).resolve()),
              mock.patch.dict(os.environ, GIT_INDEX_FILE=str(Path(tmp) / "caller" / "index"))):
            # A staged check can have its own index. The fixture must never add its files to it.
            env = gate.fixture_git_env()

            def write(name, text):
                (gate.ROOT / name).parent.mkdir(parents=True, exist_ok=True)
                (gate.ROOT / name).write_text(text)

            def run(*command):
                return subprocess.check_output(command, cwd=gate.ROOT, env=env, text=True, stderr=subprocess.STDOUT).strip()

            for name, text in files.items():
                write(name, text)
            sources = run("bash", script, "--sources")
            kept = dict({name: hashlib.sha256(files[f"web/engine/{name}.wasm"].encode()).hexdigest()
                         for name in gate.WEB_PROGRAMS}, sources=sources)
            write("web/engine/built.json", json.dumps(kept))
            self.assertEqual(gate.web_older(), [])
            both = list(gate.WEB_PROGRAMS)
            for name, want in (("rust-toolchain.toml", both), ("web/engine/Cargo.toml", both), ("web/engine/src/main.rs", both),
                               ("crates/a/used/Cargo.toml", both), ("crates/a/used/src/deep/lib.rs", both),
                               ("web/engine/Cargo.lock", both), ("web/engine/fos-guest.wasm", ["fos-guest"]),
                               ("Cargo.toml", both), ("crates/b/part-of/src/ast.rs", both),
                               ("Cargo.lock", []), ("crates/b/part/src/ast.rs", []),
                               ("web/engine/disk.py", []), ("crates/a/used/tests/t.rs", []), ("crates/a/unused/src/lib.rs", [])):
                with self.subTest(changed=name):
                    write(name, files[name] + "\n# changed")
                    try:
                        self.assertEqual(gate.web_older(), want)
                    finally:
                        write(name, files[name])
            write("crates/a/used/target/debug/x.rs", "what a build leaves")
            self.assertEqual(gate.web_older(), [])
            moved = gate.ROOT / "crates/a/used/src/deep/lib.rs"
            moved.rename(moved.with_name("moved.rs"))
            self.assertEqual(gate.web_older(), both)
            moved.with_name("moved.rs").rename(moved)
            write("crates/a/used/src/new.rs", "one more file")
            self.assertEqual(gate.web_older(), both)
            # A commit has the same name as its files, whatever lies beside it in the checkout.
            run("git", "init", "-q")
            self.assertEqual(Path(run("git", "rev-parse", "--path-format=absolute", "--git-path", "index")).resolve(),
                             gate.ROOT / ".git/index")
            run("git", "add", "crates/a/used/src/deep", "crates/a/used/Cargo.toml", "crates/b", "web", "Cargo.toml",
                "rust-toolchain.toml")
            run("git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "one")
            self.assertEqual(run("bash", script, "--sources", "HEAD"), sources)
            with self.assertRaises(subprocess.CalledProcessError):
                run("bash", script, "--sources", "nosuch")
            for damaged in ({}, {name: text for name, text in kept.items() if name != "sources"}, dict(kept, more="x"), []):
                write("web/engine/built.json", json.dumps(damaged))
                with self.subTest(damaged=damaged), self.assertRaisesRegex(ValueError, "built.json is not whole"):
                    gate.web_older()

    def test_every_separate_workspace_needs_a_reviewed_gate_row(self):
        self.assertEqual(gate.unreviewed_workspaces(), [])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for relative, text in (
                    ("lab/new-crate", '[workspace]\n\n[package]\nname = "new-crate"\n'),
                    ("lab/member", '[package]\nname = "member"\n'),
                    ("lab/fos-mir-gate", "[workspace]\n"),
                    ("lab/new-crate/target/debug/build/dep", "[workspace]\n")):
                folder = root / "crates" / relative
                folder.mkdir(parents=True)
                (folder / "Cargo.toml").write_text(text)
            self.assertEqual(gate.unreviewed_workspaces(root), ["lab/new-crate"])

    def test_isolated_crate_inventory_rejects_unreviewed_renamed_doctest_and_missing_targets(self):
        crate = "fos-kernel-crypto"
        metadata = gate.cargo_metadata(gate.ROOT / "crates" / gate.ISOLATED[crate]["root"] / "Cargo.toml")
        self.assertEqual(gate.isolated_inventory(crate, metadata), {
            "unittests src/lib.rs fos_kernel_crypto": crate,
            "Doc-tests fos_kernel_crypto": None,
            "unittests src/main.rs fos_kernel_crypto": None,
            "tests/vectors.rs vectors": "vectors",
            "tests/gov06_e2e.rs gov06_e2e": "gov06_e2e",
        })
        for change in ("extra", "renamed", "doctest", "missing", "foreign"):
            data = copy.deepcopy(metadata)
            targets = data["packages"][0]["targets"]
            vectors = next(t for t in targets if t["name"] == "vectors")
            if change == "extra":
                targets.append(dict(vectors, name="more",
                                    src_path=vectors["src_path"].replace("vectors.rs", "more.rs")))
            elif change == "renamed":
                vectors["name"] = "other"
            elif change == "doctest":
                vectors["doctest"] = True
            elif change == "missing":
                targets.remove(vectors)
            else:
                data["workspace_root"] = str(gate.ROOT)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, crate):
                gate.isolated_inventory(crate, data)
        # Every reviewed isolated crate (including non-test example targets like fos-boot's
        # `examples/linux_hello.rs`) must match live Cargo metadata and fail closed on drift.
        for iso_crate, spec in gate.ISOLATED.items():
            iso_meta = gate.cargo_metadata(gate.ROOT / "crates" / spec["root"] / "Cargo.toml")
            self.assertEqual(
                gate.isolated_inventory(iso_crate, iso_meta),
                gate.expected_isolated_harnesses(iso_crate, spec),
                f"{iso_crate} isolated_inventory diverged from expected_isolated_harnesses",
            )
        boot_meta = gate.cargo_metadata(gate.ROOT / "crates" / gate.ISOLATED["fos-boot"]["root"] / "Cargo.toml")
        for mut in ("enable_test", "enable_doctest", "rename", "drop"):
            bad_boot = copy.deepcopy(boot_meta)
            ex = next(t for t in bad_boot["packages"][0]["targets"] if t["name"] == "linux_hello")
            if mut == "enable_test":
                ex["test"] = True
            elif mut == "enable_doctest":
                ex["doctest"] = True
            elif mut == "rename":
                ex["name"] = "other_example"
            else:
                bad_boot["packages"][0]["targets"].remove(ex)
            with self.subTest(fos_boot_example=mut), self.assertRaisesRegex(ValueError, "fos-boot"):
                gate.isolated_inventory("fos-boot", bad_boot)

    def test_isolated_crate_suites_gate_on_every_frozen_case(self):
        crate = "fos-kernel-crypto"
        remote = ["rch", "exec", "--require-remote", "--", "cargo"]
        commands = gate.isolated_commands(remote)
        clippy, target = commands[f"{crate}-clippy"], f"{crate}-test"
        self.assertEqual(clippy[clippy.index("--all-targets"):], ["--all-targets", "--", "-D", "warnings"])
        self.assertIn("crates/lab/fos-kernel-crypto/Cargo.toml", commands[target])
        fixtures = gate.freeze_isolated(crate)
        harnesses = {
            "unittests src/lib.rs fos_kernel_crypto": crate,
            "unittests src/main.rs fos_kernel_crypto": None,
            "tests/vectors.rs vectors": "vectors",
            "tests/gov06_e2e.rs gov06_e2e": "gov06_e2e",
            "Doc-tests fos_kernel_crypto": None,
        }
        blocks = []
        for banner, suite in harnesses.items():
            cases = fixtures[suite]["cases"] if suite else []
            if banner.startswith("Doc-tests "):
                head = f"   {banner}\n"
            else:
                path, stem = banner.rsplit(" ", 1)
                head = f"     Running {path} (target/debug/deps/{stem}-0123abcd)\n"
            body = "".join(f"test {case} ... ok\n" for case in cases)
            blocks.append(f"{head}running {len(cases)} tests\n{body}test result: ok. {len(cases)} passed; "
                          "0 failed; 0 ignored; 0 measured; 0 filtered out;\n")
        complete = "".join(blocks)
        expected = dict(self.expected, commands={target: commands[target]},
                        isolated={crate: dict(fixtures=fixtures, harnesses=harnesses)})

        def judged(rc, log):
            row = gate.record(expected, target, rc, signed(commands[target], log))
            result = gate.judge(expected, dict(manifest=expected, receipts=[row]))
            return {k: result[k] for k in (crate, "vectors", "gov06_e2e", target)}

        self.assertEqual(set(judged(0, complete).values()), {gate.PASS})
        one = "test sha256_hmac_hkdf_published_vectors_and_controls ... ok"
        failed = judged(101, complete.replace(one, one.replace("ok", "FAILED")))
        self.assertEqual((failed["vectors"], failed[target]), (gate.FAIL, gate.FAIL))
        dropped = judged(0, complete.replace(one + "\n", ""))
        self.assertEqual((dropped["vectors"], dropped[target]), (gate.MISSING, gate.MISSING))
        no_doc = judged(0, complete.split("   Doc-tests ")[0])
        self.assertEqual(no_doc[target], gate.MISSING)
        self.assertEqual(judged(None, "runner timeout")[target], gate.MISSING)

        # fos-v9rb2: code for UEFI alone needs clippy for UEFI, or nobody ever lints it.
        def alone(crate):
            return any('target_os = "uefi"' in path.read_text()
                       for path in (gate.ROOT / "crates" / gate.ISOLATED[crate]["root"]).rglob("src/**/*.rs"))
        lanes = {name: command for name, command in commands.items() if name.endswith("-uefi-clippy")}
        self.assertEqual({name.rsplit("-", 3)[0] for name in lanes},
                         {crate for crate, spec in gate.ISOLATED.items() if spec["root"].startswith("frame/")
                          and alone(crate)})
        self.assertEqual({name: command[command.index("--target") + 1] for name, command in lanes.items()}, {
            "fos-frame-x86_64-x86_64-uefi-clippy": "x86_64-unknown-uefi",
            "fos-frame-aarch64-aarch64-uefi-clippy": "aarch64-unknown-uefi",
            "fos-boot-x86_64-uefi-clippy": "x86_64-unknown-uefi",
            "fos-boot-aarch64-uefi-clippy": "aarch64-unknown-uefi"})
        lanes[gate.WEB_CLIPPY] = gate.web_commands(remote)[gate.WEB_CLIPPY]
        body = "    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.2s\n"
        for name, command in lanes.items():
            with self.subTest(lane=name):
                self.assertEqual(command[-3:], ["--", "-D", "warnings"])
                expected = dict(self.expected, commands={name: command}, isolated={})
                for rc, log, want in ((0, signed(command, body), gate.PASS), (101, signed(command, ""), gate.FAIL),
                                      (0, body, gate.MISSING), (103, "", gate.MISSING), (None, "", gate.MISSING)):
                    row = gate.record(expected, name, rc, log)
                    self.assertEqual(gate.judge(expected, dict(manifest=expected, receipts=[row]))[name], want, (rc, log))

    def test_the_report_keeps_the_rows_of_a_suite_that_prints_them(self):
        commands = gate.isolated_commands(["rch", "exec", "--require-remote", "--", "cargo"])
        target = "fos-lab-asupersync-test"
        self.assertEqual({name for name, command in commands.items() if "--show-output" in command}, {target})
        fixtures = gate.freeze_isolated("fos-lab-asupersync")
        self.assertEqual(fixtures["lab02"]["embedding"], "Simulated")
        harnesses = gate.expected_isolated_harnesses("fos-lab-asupersync")
        isolated = {"fos-lab-asupersync": dict(fixtures=fixtures, harnesses=harnesses)}
        self.assertTrue(gate.validate_isolated_manifest(isolated))
        fixtures["lab02"]["embedding"] = "Native"
        with self.assertRaisesRegex(ValueError, "isolated cases mismatch"):
            gate.validate_isolated_manifest(isolated)

        row = "row=lab02-g1 embedding=Simulated seed=4 attempt=1"
        log = signed(commands[target], f"successes:\n\n---- a_test stdout ----\n{row}\nand something else\n")
        expected = dict(self.expected, commands={target: commands[target]})
        kept = gate.record(expected, target, 0, log)["log"].splitlines()
        self.assertEqual([line for line in kept if not line.startswith("[RCH]")], [row])

        fixtures = gate.freeze_isolated("fos-lab-asupersync")
        cases = fixtures["lab02"]["cases"]
        expected["isolated"] = {"fos-lab-asupersync": dict(fixtures=fixtures, harnesses=harnesses)}

        def judged(rows, failed=()):
            lines = []
            for banner, suite in harnesses.items():
                path, _, stem = banner.rpartition(" ")
                names = cases if suite else []
                bad = [name for name in names if name in failed]
                lines += [f"   {banner}" if path == "Doc-tests"
                          else f"     Running {path} (target/debug/deps/{stem}-0123abcd)",
                          f"running {len(names)} tests",
                          *(f"test {name} ... {'FAILED' if name in bad else 'ok'}" for name in names),
                          *(rows if suite else []),
                          f"test result: {'FAILED' if bad else 'ok'}. {len(names) - len(bad)} passed; {len(bad)} failed; "
                          "0 ignored; 0 measured; 0 filtered out;"]
            log = signed(commands[target], "\n".join(lines) + "\n")
            row = gate.record(expected, target, 101 if failed else 0, log)
            verdicts = gate.judge(expected, dict(manifest=expected, receipts=[row]))
            self.assertEqual(verdicts["lab02"], verdicts[target])
            return verdicts[target]

        # It passes with all its rows and no other number of them.
        rows = [f"row={kind} seed=4" for kind, count in gate.ISOLATED["fos-lab-asupersync"]["rows"].items()
                for _ in range(count)]
        self.assertEqual(judged(rows), gate.PASS)
        for wrong in ([], rows[1:], rows[:-1], [*rows, rows[0]], [*rows[1:], rows[-1]]):
            self.assertEqual(judged(wrong), gate.MISSING, len(wrong))

        # Without an admission no test runs that starts the program, and Cargo calls that failed. Any other failure is one.
        source = (gate.ROOT / "crates/lab/fos-lab-asupersync/tests/lab02.rs").read_text()
        tests = dict(re.findall(r"(?ms)^#\[test\]\nfn (\w+)\(\) \{\n(.*?)^\}$", source))
        self.assertEqual(sorted(tests), sorted(cases))
        unrun = [name for name, body in tests.items() if "program(" in body]
        self.assertEqual(len(unrun), 4)
        for name, body in tests.items():
            self.assertEqual(re.findall(r'\badmitted\("(\w+)"\)', body), [name] if name in unrun else [])
        why = [f'row=lab02-g1-unrun test={name} reason="no commit"' for name in unrun]
        self.assertEqual(judged(why, unrun), gate.MISSING)
        another = next(name for name in cases if name not in unrun)
        self.assertEqual(judged(why, [*unrun, another]), gate.FAIL)
        self.assertEqual(judged(why[1:], unrun), gate.FAIL)
        self.assertEqual(judged(rows, unrun), gate.FAIL)
        only_unrun = "".join(f"{row}\ntest {name} ... FAILED\n" for row, name in zip(why, unrun, strict=True))
        for more, want in (("", gate.MISSING), ("test tests::a_unit ... FAILED\n", gate.FAIL),
                           ("test src/lib.rs - Runtime (line 7) ... FAILED\n", gate.FAIL)):
            self.assertEqual(gate.with_rows({"lab02": gate.FAIL}, only_unrun + more, {}), {"lab02": want}, more)

    def test_only_a_networked_crate_may_download_and_an_unreachable_host_is_not_a_failure(self):
        remote = ["rch", "exec", "--require-remote", "--", "cargo"]
        commands = gate.isolated_commands(remote)
        networked = {crate for crate, spec in gate.ISOLATED.items() if spec.get("network")}
        self.assertEqual(networked, {"atlasd", "ffsd", "fos-lab-asupersync"})
        for crate in gate.ISOLATED:
            for lane in ("clippy", "test"):
                command = commands[f"{crate}-{lane}"]
                self.assertIn("--locked", command)
                self.assertEqual("--offline" in command, crate not in networked, crate)

        # What Cargo 1.100 says without a route to the host. The other two logs are failures: a
        # revision the host does not have, and a build that began and even claims to be unreachable.
        head = ("    Updating git repository `https://github.com/Dicklesworthstone/frankensqlite`\n"
                "error: failed to get `fsqlite` as a dependency of package `atlasd v0.1.0 (/w/atlasd)`\n\n"
                "Caused by:\n  failed to load source for dependency `fsqlite`\n\nCaused by:\n")
        unreachable = ("    Updating git repository `https://github.com/Dicklesworthstone/frankensqlite`\n"
                       "fatal: unable to access 'https://github.com/Dicklesworthstone/frankensqlite/': "
                       "Could not resolve host: github.com\n" + head.partition("\n")[2]
                       + "  unable to update https://github.com/Dicklesworthstone/frankensqlite\n")
        wrong = head + "  revision 0f117e377f13675c463ae1f0b894af3a1063d6fd not found\n"
        broken = ("   Compiling atlasd v0.1.0\nerror: failed to run custom build command\nConnection refused\n"
                  f"{gate.UNFETCHED}\n")

        def judged(crate, lane, log, rc=101):
            target = f"{crate}-{lane}"
            command = commands[target]
            isolated = {crate: dict(fixtures=gate.freeze_isolated(crate),
                                    harnesses=gate.expected_isolated_harnesses(crate))}
            expected = dict(self.expected, commands={target: command}, isolated=isolated)
            row = gate.record(expected, target, rc, signed(command, log))
            return gate.judge(expected, dict(manifest=expected, receipts=[row]))[target]

        for lane in ("clippy", "test"):
            with self.subTest(lane=lane):
                self.assertEqual(judged("atlasd", lane, unreachable), gate.MISSING)
                self.assertEqual(judged("atlasd", lane, wrong), gate.FAIL)
                self.assertEqual(judged("atlasd", lane, broken), gate.FAIL)
                self.assertEqual(judged("fos-kernel-crypto", lane, unreachable), gate.FAIL)

    def lab02_sample(self):
        # Frozen from independent fos-lab CLI captures on x86_64 Linux. Do
        # not ask the receipt decoder for the values it is meant to check.
        run = "96ecf3f9-ba60-4fb1-8a88-25df1337ae24"
        tree = "740dada564e8e8e15afacbe3574efc09adc12090"
        target = "x86_64-unknown-linux-gnu"
        fixtures = [
            (15222595539429194207, 37, "52a119386259f7d66c62dbd08ffaf4570e0156804f0a4cf220305ae048284095"),
            (11121656196805696927, 34, "97b9d73ffd5f1ec2e9df6448b7a916c8e037149bcdd4483fa95ac30c31f2970c"),
            (11718516964254115212, 32, "843fe67bffdd84a57258fad141333aeb3c68241d1993e13f563647d439339672"),
            (13063708034688550927, 27, "404fb76f98f461aabdacd934f6c1943fe8b77484095108de07d9a65fa13e0a57"),
            (9944825326746918081, 35, "ed6ef049edcc5fbac34f6be3c24817b3099bcd6424a9a1be408632b888d13cd3"),
            (12991812049329642232, 25, "ae6f3d34b4a49eb21941d104d822af07a577181bd8ea3c0a7d3eb84d8f5ca055"),
            (9405696399327673823, 29, "6dbd11fb0b30c90fe8a0adefa929d4a6cb414cb716c00b1c6d0ac0abb5500432"),
            (10764679244222893267, 29, "fda8be3d54ed200f35155a27e29ed116102c1289822592a86ff5ab79adc13f49"),
        ]
        commands = gate.lab02_commands(["rch", "exec", "--", "cargo"], tree, run, target)
        expected = dict(self.expected, run=run, tree=tree, lab02_target=target,
                        commands={gate.LAB02_BUILD: commands[0], gate.LAB02_LANE: commands[1]},
                        subjects={gate.LAB02_LANE: {}, "unrelated": {}})
        binaries = {"fos-lab": "a"*64, "spark-replay": "b"*64}
        rows = [
            dict(tree=tree, target=target, run=run, embedding="Simulated", subjects=binaries,
                 slot=i, seed=seed, attempt=attempt, status="passed", accepted=n, refused=64-n,
                 trace_sha256=trace, elapsed_ms=1, replay_exit=0, foreign_seed=fixtures[(i+1) % 8][0],
                 altered_error='Error: "object replay diverged at line 2"\n',
                 foreign_error='Error: "object replay diverged at line 1"\n')
            for attempt in (1, 2) for i, (seed, n, trace) in enumerate(fixtures)
        ]
        return expected, binaries, rows

    def test_fresh_objects_require_both_attempts_and_every_current_seed(self):
        manifest, binaries, rows = self.lab02_sample()

        def verdict(data, rc=0):
            log = "\n".join("row=lab02 " + json.dumps(row) for row in data)
            return gate.lab02_verdict(log, rc, manifest, binaries)

        self.assertEqual(verdict(rows), gate.PASS)
        for data in ([], rows[1:], rows[:8], rows[:-1]):
            self.assertEqual(verdict(data), gate.MISSING)
        self.assertEqual(verdict(rows + rows[:1]), gate.FAIL)
        self.assertEqual(verdict(rows, 1), gate.FAIL)
        self.assertEqual(verdict(rows, 2), gate.MISSING)
        for key, value in [
            ("target", "aarch64-apple-darwin"), ("embedding", "Native"), ("tree", "a"*40),
            ("run", "00000000-0000-4000-8000-000000000001"), ("attempt", True), ("slot", 8), ("seed", 42),
            ("accepted", 0), ("refused", 0), ("replay_exit", False), ("status", "unrun"),
            ("foreign_seed", rows[0]["seed"]), ("altered_error", ""), ("foreign_error", ""),
            ("trace_sha256", rows[1]["trace_sha256"]), ("subjects", binaries | {"fos-lab": "c"*64}),
        ]:
            with self.subTest(field=key):
                self.assertEqual(verdict([dict(rows[0], **{key: value}), *rows[1:]]), gate.FAIL)
        # Even relabeling the entire prior run can't make its schedules current.
        manifest["run"] = "e5990f5a-fb97-4b8d-933d-b95cfaca2084"
        self.assertEqual(verdict([dict(r, run=manifest["run"]) for r in rows]), gate.FAIL)

    def test_fresh_objects_need_a_matching_build_and_preserve_other_verdicts(self):
        manifest, binaries, rows = self.lab02_sample()
        command = manifest["commands"][gate.LAB02_BUILD]
        worker_log = signed(command, "    Finished dev profile\n")
        build = worker_log + "row=lab02-build " + " ".join(binaries.values())
        log = "\n".join("row=lab02 " + json.dumps(row) for row in rows)

        def judged(compiled, observed):
            receipts = [gate.record(manifest, target, 0, output) for target, output in (
                (gate.LAB02_LANE, observed), (gate.LAB02_BUILD, compiled)) if output is not None]
            report = gate.decode(json.dumps(dict(manifest=manifest, receipts=receipts)))
            result = gate.judge(manifest, report)
            self.assertEqual(result["unrelated"], gate.MISSING)
            return result[gate.LAB02_LANE]

        self.assertEqual(judged(build, log), gate.PASS)
        self.assertEqual(judged(build, None), gate.MISSING)
        self.assertEqual(judged(None, log), gate.MISSING)
        self.assertEqual(judged(worker_log, log), gate.MISSING)
        self.assertEqual(judged(build.replace("[RCH] source content receipt:", ""), log), gate.MISSING)
        self.assertEqual(judged(build.replace("a"*64, "c"*64), log), gate.FAIL)
        bad = log + "\nrow=lab02 private-canary"
        self.assertNotIn("private-canary", gate.record(manifest, gate.LAB02_LANE, 0, bad)["log"])
        self.assertEqual(judged(build, bad), gate.FAIL)

    def test_fresh_object_failure_survives_interruption_without_child_output(self):
        manifest, binaries, rows = self.lab02_sample()
        sample = rows[0]
        challenge = {k: sample[k] for k in ("slot", "attempt", "seed", "tree", "run", "target", "embedding")}

        def capture(**fields):
            line = "row=lab02 " + json.dumps(dict(challenge, **fields, stderr="private-canary"))
            log = gate.record(manifest, gate.LAB02_LANE, None, line + "\nrunner timeout")["log"]
            self.assertNotIn("private-canary", log)
            return log, gate.lab02_verdict(log, None, manifest, binaries)

        changed = hashlib.sha256(b"changed trace").hexdigest()
        log, status = capture(status="failed", reason="transition", first_divergence=14,
                              expected="private-canary", observed=changed)
        self.assertEqual(status, gate.FAIL)
        details = gate.decode(log.splitlines()[0].removeprefix("row=lab02 failed "))
        self.assertEqual(details, dict(attempt=1, slot=0, seed=sample["seed"], reason="transition",
                                       first_divergence=14, expected=sample["trace_sha256"], observed=changed))
        log, status = capture(status="failed", reason="altered", exit=0, expected_line="private-canary")
        self.assertEqual(status, gate.FAIL)
        details = gate.decode(log.splitlines()[0].removeprefix("row=lab02 failed "))
        self.assertEqual((details["exit"], details["expected_exit"], details["expected_line"]), (0, 1, 2))
        _, status = capture(status="unrun", reason="process unavailable")
        self.assertEqual(status, gate.MISSING)
        _, status = capture(status="failed", reason="private-canary")
        self.assertEqual(status, gate.MISSING)

    def test_unverified_or_replaced_lab_binaries_never_launch(self):
        manifest, binaries, _ = self.lab02_sample()
        build, lane = manifest["commands"].values()
        outputs = list(binaries.values())
        self.assertEqual(build[2:5], ["--", "cargo", "build"])
        self.assertEqual(lane[-2:], ["--fresh-run", manifest["run"]])
        darwin, _ = gate.lab02_commands(["rch", "exec", "--", "cargo"],
                                       manifest["tree"], manifest["run"], "aarch64-apple-darwin")
        self.assertEqual(darwin[2:7], ["--worker", gate.G2_WORKER, "--", "cargo", "zigbuild"])
        source = signed(build, "    Finished dev profile\n")
        for log, products, launched in (
            ("    Finished dev profile\n", [outputs], False),
            (source, [None], False),
            (source, [outputs, outputs[::-1]], False),
            (source, [outputs, outputs], True),
        ):
            # Unit controls for dispatch only. No simulated verdict is issued.
            def invoke(command, **options):
                if command[:3] == ["rch", "exec", "--json"]:
                    self.assertEqual(Path(options["env"]["CARGO_TARGET_DIR"]), gate.ROOT / gate.LAB02_DIR)
                    return subprocess.CompletedProcess(command, 0, receipt("completed"), log.encode())
                script = options["cwd"] / command[2]
                self.assertEqual(script.resolve(), gate.ROOT / "scripts/test_lab02_e2e.py")
                return subprocess.CompletedProcess(command, 2, b"")

            with mock.patch.object(gate, "LAB02_DIR", f"target-lab02-test-{uuid.uuid4().hex}"), \
                    mock.patch.object(gate, "lab02_products", side_effect=products), \
                    mock.patch.object(gate.subprocess, "run", side_effect=invoke) as run, \
                    mock.patch("builtins.print"):
                report = gate.execute(manifest, [])
            calls = [call.args[0] for call in run.call_args_list]
            requested = [*build[:2], "--json", *build[2:]]
            self.assertEqual(calls, [requested, lane] if launched else [requested])
            self.assertEqual(gate.judge(manifest, report)[gate.LAB02_LANE], gate.MISSING)

    def test_only_a_refused_lane_is_offloaded_again(self):
        started = json.loads(receipt("refused"))["refusal"] | dict(command_started=None)
        # What rch exits with at each try, the receipt of the last one, and the tries that are made.
        for exits, last, tries in (
            ([0], receipt("completed"), 1),
            ([103, 120, 0], receipt("completed"), 3),
            ([103, 101], receipt("completed", 101), 2),
            ([101, 0], receipt("completed", 101), 1),
            ([102, 0], receipt("transport_error"), 1),
            ([102, 0], receipt("collection_error"), 1),
            ([124, 0], receipt("deadline_exceeded"), 1),
            ([103] * 20, receipt("refused"), gate.OFFLOAD_TRIES),
            # Something may have started, or nobody says that nothing has: it is not asked for a second time.
            ([103, 0], receipt("refused", refusal=started), 1),
            ([120, 0], receipt("transport_error"), 1),
            ([103, 0], b"", 1),
            ([1, 0], broken_off(selection()), 1),
            ([1, 0], receipt("transport_error"), 1),
            # A refusal for good says so with another status.
            ([1, 0], receipt("refused"), 1),
        ):
            calls = []

            def invoke(command, **options):
                if command[:4] == ["rch", "--json", "jobs", "show"]:
                    return subprocess.CompletedProcess(command, 0, journal())
                calls.append(command)
                said = last if len(calls) == tries else receipt("refused")
                return subprocess.CompletedProcess(command, exits[len(calls) - 1], said, lost_completion().encode())

            with mock.patch.object(gate.subprocess, "run", side_effect=invoke), \
                    mock.patch.object(gate, "matching_overlay", return_value=True), \
                    mock.patch.object(gate.time, "sleep") as pause, mock.patch("builtins.print"):
                log, rc, ended = gate.offload("fos-abi", ["rch", "exec", "--require-remote"], self.expected, [], 5)
            self.assertEqual((len(calls), rc, log), (tries, exits[tries - 1], lost_completion()), last)
            self.assertEqual((pause.call_count, calls[-1]), (tries - 1, ["rch", "exec", "--json", "--require-remote"]))
            self.assertIn(ended["end"], gate.OFFLOAD_ENDS)

    def test_a_lane_keeps_its_place_in_the_queue_and_its_limit_starts_on_the_worker(self):
        # fos-gmu0o.11: rch waited for 330 seconds, and each new try started at the end of the queue. The time in the queue
        # also counted against the limit of the lane.
        class Clock:
            now = 0

            def sleep(self, seconds):
                self.now += seconds

        name, command = "fos-abi", ["rch", "exec", "--require-remote"]
        wait, limits = "RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS", ("RCH_BUILD_TIMEOUT_SEC", "RCH_TEST_TIMEOUT_SEC")
        for given, takes, ends, tries, pauses in (
            # The caller's wait, how long each request takes, what it exits with, the requests that are made, the time between.
            (None, 20_000, [0], 1, 0),
            ("60", 90, [0], 1, 0),
            # Refused after the whole wait: nobody asks again.
            (None, gate.OFFLOAD_QUEUE, [103, 0], 1, 0),
            # Refused before that: asked again, but not any more when the wait is over.
            (None, gate.OFFLOAD_QUEUE // 2, [103, 103, 0], 2, 0),
            ("400", 1, [103] * 20, 3, 2 * (gate.OFFLOAD_PAUSE - 1)),
            (None, 0, [120] * 20, gate.OFFLOAD_TRIES, (gate.OFFLOAD_TRIES - 1) * gate.OFFLOAD_PAUSE),
        ):
            clock, asked = Clock(), []

            def invoke(command, **options):
                asked.append((options["env"], options["timeout"]))
                clock.sleep(takes)
                rc = ends[len(asked) - 1]
                return subprocess.CompletedProcess(command, rc, receipt("refused" if rc else "completed"), b"")

            with self.subTest(given=given, takes=takes, ends=ends[:3]), \
                    mock.patch.dict(os.environ, {wait: given} if given else {}), \
                    mock.patch.object(gate.subprocess, "run", side_effect=invoke), \
                    mock.patch.object(gate, "matching_overlay", return_value=True), \
                    mock.patch.object(gate.time, "monotonic", side_effect=lambda: clock.now), \
                    mock.patch.object(gate.time, "sleep", side_effect=clock.sleep), mock.patch("builtins.print"):
                if not given:
                    os.environ.pop(wait, None)
                before = dict(os.environ)
                gate.offload(name, command, self.expected, [], 100)
                self.assertEqual(dict(os.environ), before)
            queue = given or str(gate.OFFLOAD_QUEUE)
            self.assertEqual(len(asked), tries)
            self.assertEqual(clock.now, tries * takes + pauses)
            for env, limit in asked:
                self.assertEqual([env[wait], *(env[key] for key in limits)], [queue, "100", "100"])
                # rch has to end by itself first, also when the lane gets its worker in the last second.
                self.assertGreater(limit, int(queue) + 100)
        self.assertGreater(gate.OFFLOAD_QUEUE, 330)

    def test_a_lane_ends_as_rch_says_and_never_as_its_own_output_says(self):
        # fos-p0qo6: rch exits 1 for a request whose worker it does not know yet, and also for a refusal for good. The gate
        # took both for a failed build. Every row runs through the capture, the saved report and the offline verdict.
        done = "    Finished `release` profile [optimized] target(s) in 1.0s\n"
        broke = "error: could not compile `fos-boot` (lib) due to 1 previous error\n"
        other = ATTEMPT[:-1] + "0"
        refusal = json.loads(receipt("refused"))["refusal"]
        released = (f"Ownership on worker remains uncertain and the command must not be replayed. "
                    f"Inspect build 7 with `rch jobs show {ATTEMPT}`: remote execution completion is unconfirmed")
        good, bad = gate.PASS, gate.FAIL
        rows = (
            # name, exit, rch's receipt, output, what the journal answers, the end, the verdict
            ("success", 0, receipt("completed"), done, None, "completed", good),
            ("compiler error", 101, receipt("completed", 101), broke, None, "completed", bad),
            ("own exit 1", 1, receipt("completed", 1), "", None, "completed", bad),
            ("queue full", 103, receipt("refused"), "", None, "refused", None),
            ("refused for good", 1, receipt("refused"), "", None, "refused", None),
            ("no worker known", 1, broken_off(selection()), "", journal(), "selection_unconfirmed", None),
            ("ended before admission", 1, broken_off(selection()), "",
             journal(state="failed_before_admission", phase="failed_before_admission", terminal_acknowledged=True),
             "selection_unconfirmed", None),
            ("lost completion", 1, receipt("transport_error"), done + lost_completion(),
             journal(state="running", phase="remote_execution"), "completion_unconfirmed", None),
            ("lost completion, no journal", 1, receipt("transport_error"), lost_completion(), NO_JOURNAL,
             "completion_unconfirmed", None),
            # The journal keeps rch's own status here, so it cannot turn the lost job into a failed command.
            ("lost completion, closed later", 1, receipt("transport_error"), lost_completion(),
             journal(state="finished", phase="finished", exit_code=1), "completion_unconfirmed", None),
            ("release not confirmed", 1, broken_off(released), "", journal(), "completion_unconfirmed", None),
            # The command has ended, and its files did not come back (fos-f56i8).
            ("no files", 102, receipt("collection_error"), done, None, "undelivered", None),
            ("failed, and no files", 102, receipt("collection_error", 101), "", None, "completed", bad),
            ("compiler error, and no files", 102, receipt("collection_error", 101), broke, None, "completed", bad),
            ("stopped, and no files", 102, receipt("collection_error", 137), "", None, "unrecognized", None),
            ("no files, end not acknowledged", 102, receipt("collection_error", admission=dict(
                local_wrapper_id=ATTEMPT, terminal_acknowledged=False)), done, None, "unrecognized", None),
            ("no files, no status", 102, receipt("collection_error", None), done, None, "unrecognized", None),
            ("no files, status in words", 102, receipt("collection_error", "0"), done, None, "unrecognized", None),
            ("no files, status is a truth value", 102, receipt("collection_error", True), done, None, "unrecognized", None),
            ("no files, another status of rch", 102, receipt("collection_error", remote_exit_code=0), done, None,
             "unrecognized", None),
            ("no files, another exit", 1, receipt("collection_error"), done, None, "unrecognized", bad),
            ("no files, but a compiler error", 102, receipt("collection_error"), broke, None, "unrecognized", None),
            ("no files on this host", 102, receipt("collection_error", 101, location="local"), done, None, "unrecognized", None),
            ("no files, no attempt", 102, receipt("collection_error", 101, attempt="an attempt"), done, None,
             "unrecognized", None),
            # rch has ended the command itself (fos-gmu0o.11). It exits like a command that was killed.
            ("time used up", 137, receipt("deadline_exceeded", remote_exit_code=137), "", None, "stopped", None),
            ("disk space used up", 137, receipt("disk_budget_exceeded", remote_exit_code=137, error_code="RCH-E330"), "", None,
             "stopped", None),
            ("cancelled by somebody", 130, receipt("cancelled", remote_exit_code=130), "", None, "stopped", None),
            ("time used up after a compiler error", 137, receipt("deadline_exceeded", remote_exit_code=137), broke, None,
             "unrecognized", bad),
            ("time used up, another exit", 1, receipt("deadline_exceeded", remote_exit_code=137), "", None, "unrecognized", bad),
            ("time used up, no status", 137, receipt("deadline_exceeded"), "", None, "unrecognized", bad),
            ("time used up on this host", 137, receipt("deadline_exceeded", remote_exit_code=137, location="local"), "", None,
             "unrecognized", bad),
            ("time used up, no attempt", 137, receipt("deadline_exceeded", remote_exit_code=137, attempt="an attempt"), "", None,
             "unrecognized", bad),
            ("time used up, and success", 0, receipt("deadline_exceeded", remote_exit_code=0), done, None, "unrecognized", None),
            ("killed, and not by rch", 137, receipt("completed", 137), "", None, "completed", bad),
            ("killed, for a reason the gate does not know", 137, receipt("source_receipt_error", remote_exit_code=137), "", None,
             "unrecognized", bad),
            # The command writes what rch would write. rch says that the command has ended.
            ("imitated selection", 1, receipt("completed", 1), f"Error: {selection()}\n", journal(), "completed", bad),
            ("imitated receipt", 1, receipt("completed", 1), broken_off(selection()).decode() + "\n", journal(),
             "completed", bad),
            ("imitated loss", 1, receipt("completed", 1), lost_completion(), journal(), "completed", bad),
            ("imitated success", 0, b"", done, None, "unrecognized", None),
            ("success of another status", 0, receipt("completed", 101), done, None, "unrecognized", None),
            ("local run", 0, receipt("completed", location="local"), done, None, "unrecognized", None),
            # An attempt that is not named, not known, another one, or already ended says nothing about this lane.
            ("no attempt", 1, broken_off(selection("an attempt")), "", journal(), "unrecognized", bad),
            ("no journal", 1, broken_off(selection()), "", NO_JOURNAL, "unrecognized", bad),
            ("no answer", 1, broken_off(selection()), "", None, "unrecognized", bad),
            ("other attempt", 1, broken_off(selection()), "", journal(other), "unrecognized", bad),
            ("attempt with an exit", 1, broken_off(selection()), "", journal(exit_code=101), "unrecognized", bad),
            ("free text in the journal", 1, broken_off(selection()), "", journal(phase="/private/path"),
             "unrecognized", bad),
            ("other lost attempt", 1, receipt("transport_error"), lost_completion(other), journal(), "unrecognized", bad),
            # What the compiler has said counts, whatever became of the request.
            ("no worker, but a compiler error", 1, broken_off(selection()), broke, journal(), "unrecognized", bad),
            ("no worker, but a worker", 1, broken_off(selection()), "[RCH] remote worker (1.0s)\n", journal(),
             "unrecognized", bad),
            ("lost after a compiler error", 1, receipt("transport_error"), broke + lost_completion(), journal(),
             "unrecognized", bad),
            ("not released after a compiler error", 1, broken_off(released), broke, journal(), "unrecognized", bad),
            # Nothing else is made milder.
            ("no receipt", 1, b"", "", None, "unrecognized", bad),
            ("damaged receipt", 1, broken_off(selection())[:-9], "", journal(), "unrecognized", bad),
            ("two receipts", 1, receipt("refused") * 2, "", None, "unrecognized", bad),
            ("a list", 1, b"[]", "", None, "unrecognized", bad),
            ("text before the diagnostic", 1, broken_off("x " + selection()), "", journal(), "unrecognized", bad),
            ("another exit", 2, broken_off(selection()), "", journal(), "unrecognized", bad),
            ("perhaps started", 1, receipt("refused", refusal=refusal | dict(command_started=None)), "", None,
             "unrecognized", bad),
            ("started", 1, receipt("refused", refusal=refusal | dict(command_started=True)), "", None, "unrecognized", bad),
            ("contradictory refusal", 1, receipt("refused", refusal=refusal | dict(evidence_conflict=True)), "", None,
             "unrecognized", bad),
            ("transport", 1, receipt("transport_error"), "", journal(), "unrecognized", bad),
            ("lost line beside another end", 1, receipt("completed", 101), lost_completion(), journal(), "unrecognized", bad),
            ("lost line beside a cancellation", 1, receipt("cancelled"), lost_completion(), journal(), "unrecognized", bad),
            ("cancelled", 1, receipt("cancelled"), "", journal(), "unrecognized", bad),
        )
        self.assertEqual(len({row[0] for row in rows}), len(rows))
        digest = "c" * 64
        manifest = dict(self.expected, fixtures=self.expected["fixtures"], commands={
            "efi-aarch64": ["rch", "exec", "--require-remote", "--", "cargo", "build"],
            "clippy": ["rch", "exec", "--require-remote", "--", "cargo", "clippy"],
            "cargo-test": ["rch", "exec", "--require-remote", "--", "cargo", "test"]})
        for name, rc, said, output, answer, end, verdict in rows:
            def invoke(command, **options):
                if command[:4] == ["rch", "--json", "jobs", "show"]:
                    self.assertEqual(command[4:], [ATTEMPT])
                    if answer is None:
                        raise subprocess.TimeoutExpired(command, options["timeout"])
                    return subprocess.CompletedProcess(command, 0, answer)
                # Each lane is asked for once, and rch keeps its receipt apart from what the command prints.
                asked.append(command[-1])
                self.assertEqual(command[:3], ["rch", "exec", "--json"])
                self.assertIs(options["stderr"], subprocess.PIPE)
                log = output
                if rc == 0:
                    log = signed(command, self.log.split("[RCH]")[0] + output if command[-1] == "test" else output)
                return subprocess.CompletedProcess(command, rc, said, log.encode())

            asked = []
            with mock.patch.object(gate.subprocess, "run", side_effect=invoke), \
                    mock.patch.object(gate, "matching_overlay", return_value=True), \
                    mock.patch.object(gate, "efi_product", return_value=digest), \
                    mock.patch.object(gate.time, "sleep"), mock.patch("builtins.print"), \
                    mock.patch.object(gate, "OFFLOAD_TRIES", 1), \
                    mock.patch.object(gate.sys, "stderr", io.StringIO()):
                report = gate.execute(manifest, [])
            self.assertEqual(sorted(asked), ["build", "clippy", "test"])
            live = gate.judge(manifest, report)
            saved = gate.decode(json.dumps(report))
            self.assertEqual(gate.judge(manifest, saved), live)
            for kept in saved["receipts"]:
                with self.subTest(name, lane=kept["target"]):
                    self.assertEqual((kept["offload"]["end"], live[kept["target"]]),
                                     (end, gate.MISSING if verdict is None else verdict))
                    self.assertNotIn("private", json.dumps(kept["offload"]))
                    # What an open lane waits for can be looked up, and nothing else is offered.
                    waits = [line for line in gate.unresolved(saved) if kept["target"] in line]
                    self.assertEqual([line.endswith(f"`rch --json jobs show {ATTEMPT}`") for line in waits],
                                     [True] if end in gate.OFFLOAD_UNCONFIRMED else [])
            self.assertEqual(gate.verdict(live.values()), {None: 2, good: 0, bad: 1}[verdict])

    def test_every_script_that_asks_rch_goes_by_its_word(self):
        # fos-p0qo6: four other runners ask rch themselves. For each: did the command run, what did it return, how often was it
        # asked for, and is the open attempt named where the runner has a place for a reason.
        import test_agt14_e2e as agt14
        import test_gov02_page_size_e2e as pages
        import test_lab01_e2e as seams

        remote = ["rch", "exec", "--require-remote", "--", "cargo"]

        def service():
            rc, _, reason, _ = hosted.exercise("linux", remote, [], {}, Path("."), set())
            return rc, reason

        def seam():
            rc, _, _, reason = seams.run_rch(remote, {}, max_attempts=2)
            return rc, reason

        def history():
            try:
                agt14.lab_history("a" * 40)
            except OSError as exc:
                return None, str(exc)
            except ValueError as exc:
                return 1, str(exc)
            self.fail("a run without a result was accepted")

        def page_size():
            return pages.run_rch_nucleus_command("cargo test")[0], None

        lost = lost_completion()
        rows = (
            # rch's exit, its receipt, the output, the exit status that the runner may use, whether it may ask again
            (1, receipt("completed", 1), "", 1, False), (101, receipt("completed", 101), "", 101, False),
            (1, receipt("completed", 1), f"Error: {selection()}\n{lost}", 1, False),
            (103, receipt("refused"), "", None, True), (1, receipt("refused"), "", None, True),
            (1, broken_off(selection()), "", None, False), (1, receipt("transport_error"), lost, None, False),
            (102, receipt("collection_error"), "", None, False), (102, receipt("collection_error", 101), "", 101, False),
            (137, receipt("deadline_exceeded", remote_exit_code=137), "", None, False), (137, receipt("completed", 137), "", 137, False),
            # A source receipt that fits does not replace the missing word that the command has ended.
            (0, b"", signed(remote, ""), None, False), (0, receipt("completed", 101), signed(remote, ""), None, False),
        )
        for runner in (service, seam, history, page_size):
            for exits, said, output, usable, again in rows:
                asked = []

                def invoke(command, **options):
                    if command[:4] == ["rch", "--json", "jobs", "show"]:
                        return subprocess.CompletedProcess(command, 0, journal())
                    asked.append(command)
                    self.assertEqual(command[:4], ["rch", "exec", "--json", "--require-remote"])
                    return subprocess.CompletedProcess(command, exits, said, output.encode())

                with self.subTest(runner=runner.__name__, exits=exits, said=said[:200], output=output[:60]), \
                        mock.patch.object(gate.subprocess, "run", side_effect=invoke), \
                        mock.patch.object(gate, "matching_overlay", return_value=True), \
                        mock.patch.object(gate, "git", return_value="a" * 40), \
                        mock.patch.object(gate, "remote_cargo", return_value=(remote, [])), \
                        mock.patch.object(gate, "verify_source", return_value=True), \
                        mock.patch.object(gate.time, "sleep"):
                    rc, reason = runner()
                    # AGT.14 tells only whether its lab test failed.
                    self.assertEqual(rc, usable and 1 if runner is history else usable)
                    self.assertEqual(len(asked), 2 if again and runner is seam else 1)
                    # A command that rch has stopped is not open any more.
                    if usable is None and not again and exits not in (0, 137) and runner in (service, seam):
                        self.assertIn(ATTEMPT, reason)

    def test_a_saved_end_must_fit_its_lane(self):
        manifest = dict(self.expected, commands={
            name: ["rch", "exec", "--", "cargo", name] for name in ("clippy", "efi-x86_64", "fos-abi-test")})
        waiting = dict(end="selection_unconfirmed", attempt=ATTEMPT, state="queued", phase="selection_unconfirmed")
        refused = dict(end="refused", attempt=ATTEMPT, state=None, phase=None)
        unknown = dict(end="unrecognized", attempt=None, state=None, phase=None)
        missing = dict(refused, end="undelivered")
        stopped = dict(refused, end="stopped")

        def judged(*rows, manifest=manifest):
            report = dict(manifest=manifest, receipts=[gate.record(manifest, *row) for row in rows])
            return gate.judge(manifest, gate.decode(json.dumps(report)))

        # Counts of a run with open lanes: the ones that nobody ran, and one failure among them that still decides.
        results = judged(("clippy", 1, "", waiting), ("efi-x86_64", 103, "", refused))
        self.assertEqual([results[name] for name in manifest["commands"]], [gate.MISSING] * 3)
        self.assertEqual(gate.verdict(results.values()), 2)
        results = judged(("clippy", 1, "", waiting), ("efi-x86_64", 1, "", unknown))
        self.assertEqual([results[name] for name in manifest["commands"]], [gate.MISSING, gate.FAIL, gate.MISSING])
        self.assertEqual(gate.verdict(results.values()), 1)
        # A job that ends later changes neither the report nor its verdict: only `inspect` would tell.
        for ended, rc, log in (
            ({}, 1, ""), ([], 1, ""), (dict(waiting, more=1), 1, ""), (dict(waiting, end="passed"), 1, ""),
            (dict(waiting, attempt="rchw-1"), 1, ""), (dict(waiting, attempt=None), 1, ""),
            (dict(waiting, state=None), 1, ""), (dict(waiting, phase="two words"), 1, ""), (waiting, 101, ""), (waiting, 0, ""),
            (waiting, 1, "test refuse ... FAILED\ntest result: FAILED. 0 passed; 1 failed;"),
            (waiting, 1, "[RCH] remote worker (1.0s)"), (refused, 0, ""), (dict(refused, state="queued"), 103, ""),
            (dict(unknown, attempt=ATTEMPT), 1, ""), (dict(unknown, end=None), 1, ""), (dict(refused, end="passed"), 1, ""),
            (missing, 0, ""), (missing, 1, ""), (missing, 101, ""), (dict(missing, state="queued"), 102, ""),
            (dict(missing, attempt=None), 102, ""), (waiting, 102, ""),
            (stopped, 0, ""), (dict(stopped, state="queued"), 137, ""), (dict(stopped, attempt=None), 137, ""),
        ):
            row = gate.record(manifest, "clippy", rc, log)
            row = dict(row, offload=ended, binding=gate.binding(manifest, "clippy", rc, row["log"], ended))
            with self.subTest(ended=ended, rc=rc), self.assertRaises(ValueError):
                gate.judge(manifest, dict(manifest=manifest, receipts=[row]))
        # The end is bound to the lane, the run and the tree as the exit status is.
        row = gate.record(manifest, "clippy", 1, "", waiting)
        for changed in (dict(row, offload=dict(waiting, attempt=ATTEMPT[:-1] + "0")), dict(row, offload=refused), dict(row, exit=2),
                        dict(row, target="fos-abi-test"), {k: v for k, v in row.items() if k != "offload"}):
            with self.assertRaisesRegex(ValueError, "stale receipt"):
                gate.judge(manifest, dict(manifest=manifest, receipts=[changed]))
        with self.assertRaisesRegex(ValueError, "foreign or incomplete manifest"):
            gate.judge(dict(manifest, tree="another"), dict(manifest=manifest, receipts=[row]))
        # A lane that never asked rch has no such end, and cannot get one by printing rch's words.
        here = dict(manifest, commands={"fmt": ["python3", "fmt"]},
                    files={name: ["hash", 1, False] for name in ("a.rs", "b/c.rs", "d.py")})
        for log in ("", lost_completion(), f"Error: {selection()}\n"):
            self.assertEqual(judged(("fmt", 1, log), manifest=here)["fmt"], gate.FAIL)
        with self.assertRaisesRegex(ValueError, "offload end of a local lane"):
            judged(("fmt", 1, "", waiting), manifest=here)
        # The format lane passes only if it looked at every Rust file of the export (fos-4yd9l).
        loose = gate.STILL_UNFORMATTED
        done = f"fmt: 2 files, {loose} of them still unformatted\n"
        self.assertEqual(judged(("fmt", 0, done), manifest=here)["fmt"], gate.PASS)
        for log in ("", done * 2, done.replace("2 files", "1 files"), done.replace("fmt: ", "fmt:")):
            self.assertEqual(judged(("fmt", 0, log), manifest=here)["fmt"], gate.MISSING, log)
        for other in (loose - 1, loose + 1):
            log = done.replace(f"{loose} of them", f"{other} of them")
            self.assertEqual(judged(("fmt", 0, log), manifest=here)["fmt"], gate.FAIL)
        self.assertEqual(judged(("fmt", 124, "fmt: did not run: x\n"), manifest=here)["fmt"], gate.MISSING)
        self.assertEqual(judged(("fmt", 1, done), manifest=here)["fmt"], gate.FAIL)
        self.assertIn("a.rs", gate.record(here, "fmt", 1, "fmt: not formatted: a.rs (repair)\n")["log"], "the report names it")
        # A counterexample that the log holds is kept when contact was lost afterwards.
        lost = dict(waiting, end="completion_unconfirmed", state=None, phase=None)
        failing = self.log.replace("test refuse ... ok", "test refuse ... FAILED").replace(
            "ok. 1 passed; 0 failed", "FAILED. 0 passed; 1 failed")
        for log, verdict in ((failing, gate.FAIL), (self.log, gate.MISSING)):
            for rc, ended in ((1, lost), (102, missing), (137, stopped)):
                report = dict(manifest=self.expected, receipts=[gate.record(self.expected, "cargo-test", rc, log, ended)])
                self.assertEqual(gate.judge(self.expected, report)["cargo-test"], verdict)

    def test_offloaded_lanes_run_side_by_side_and_are_reported_in_order(self):
        names = [f"lane-{at}" for at in range(gate.OFFLOAD_AT_ONCE)]
        manifest = dict(self.expected, commands={name: ["rch", "exec", name] for name in names})
        # Each lane waits until all of them are running, and the last one ends first.
        together = threading.Barrier(len(names), timeout=30)
        ended = [threading.Event() for _ in range(len(names) + 1)]
        ended[-1].set()

        def invoke(command, **options):
            at = names.index(command[-1])
            together.wait()
            self.assertTrue(ended[at + 1].wait(30))
            ended[at].set()
            if at == 1:
                raise subprocess.TimeoutExpired(command, options["timeout"], stderr=b"partial")
            rc = 101 if at == 2 else 0
            return subprocess.CompletedProcess(command, rc, receipt("completed", rc), names[at].encode())

        with mock.patch.object(gate.subprocess, "run", side_effect=invoke), \
                mock.patch.object(gate, "matching_overlay", return_value=True), \
                mock.patch.object(gate, "record", side_effect=lambda manifest, *receipt: receipt), \
                mock.patch("builtins.print"):
            receipts = gate.execute(manifest, [])["receipts"]
        done = dict(end="completed", attempt=ATTEMPT, state=None, phase=None)
        want = [(name, 0, name, done) for name in names]
        want[1] = (names[1], None, "partial\nrunner timeout", None)
        want[2] = (names[2], 101, names[2], done)
        self.assertEqual(receipts, want)

    def test_the_pace_of_a_run_can_change_while_it_runs(self):
        # fos-z4qz1: the workers and this machine are shared. A whole run has to make room for others without a new start.
        guest, lanes = "FRM.03 QEMU aarch64", [f"lane-{at}" for at in range(4)]
        manifest = dict(self.expected, run=str(uuid.uuid4()), commands={
            "efi-aarch64": ["rch", "exec", "build"], guest: ["python3", "guest"],
            **{name: ["rch", "exec", name] for name in lanes}, next(iter(gate.PYTHON_SUITES)): ["python3", "suite"]})
        lock, running, begun, crowds, wrong = threading.Lock(), set(), [], [], []
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "pace"
            # The first two builds meet, and nobody comes to them. They leave after the pace has gone down to one.
            meet = threading.Barrier(2, timeout=30)
            leave = threading.Barrier(2, action=lambda: file.write_text("builds=1 guests=0"), timeout=30)
            # What the file says while the guest waits. Two of them are half written.
            later = iter(("", "builds=1 guests=0", "builds=1 guests=", "builds=1 guests=1"))
            pauses = itertools.count()

            def invoke(command, **options):
                if "FOS_GATE_PACE" in (os.environ if options["env"] is None else options["env"]):
                    wrong.append(f"{command[-1]} sees the file")
                if command[-1] == "suite":
                    return subprocess.CompletedProcess(command, 0, b"", b"")
                if command[-1] == "guest":
                    wrong.extend([] if "guests=1" in file.read_text() else ["a guest came too early"])
                    return subprocess.CompletedProcess(command, 0, b"", b"")
                with lock:
                    begun.append(command[-1])
                    first = len(begun) <= 2
                    running.add(command[-1])
                if first:
                    meet.wait()
                threading.Event().wait(0.05)  # Time for one that comes too early.
                with lock:
                    crowds.append(len(running))
                if first:
                    leave.wait()
                with lock:
                    running.discard(command[-1])
                return subprocess.CompletedProcess(command, builds_end, receipt("completed", builds_end), b"")

            def pause(seconds):
                self.assertEqual(seconds, gate.PACE_PAUSE)
                if threading.current_thread() is threading.main_thread():
                    file.write_text(next(later))
                else:
                    self.assertLess(next(pauses), 2000, "a build waits for ever")
                    threading.Event().wait(0.01)

            def run():
                with mock.patch.dict(os.environ, FOS_GATE_PACE=str(file)), \
                        mock.patch.object(gate.subprocess, "run", side_effect=invoke), \
                        mock.patch.object(gate.time, "sleep", side_effect=pause), \
                        mock.patch.object(gate, "matching_overlay", return_value=True), \
                        mock.patch.object(gate, "efi_product", return_value="c" * 64), \
                        mock.patch.object(gate, "verify_source", return_value=True), \
                        mock.patch.object(gate, "record", side_effect=lambda manifest, *receipt: receipt), \
                        mock.patch("builtins.print"), mock.patch.object(gate.sys, "stderr", io.StringIO()):
                    return [(name, rc) for name, rc, *_ in gate.execute(manifest, [])["receipts"]]

            builds_end = 0
            file.write_text("builds=2 guests=0\n")
            self.assertEqual(run(), [(name, 0) for name in manifest["commands"]])
            self.assertEqual((crowds, wrong, list(later)), ([2, 2, 1, 1, 1], [], []))
            # A guest whose image was not built has nothing to wait for.
            builds_end = 101
            begun.clear()
            file.write_text("builds=2 guests=0\n")
            self.assertEqual(dict(run())[guest], None)
            # A file that says nothing usable ends the run before anything starts.
            begun.clear()
            for text in ("", "builds=6", "guests=1", "builds=6 guests", "builds=6 guests=no", "builds=6 guests=2",
                         "builds=13 guests=1", "builds=-1 guests=1", "builds=6 guests=1 speed=1"):
                file.write_text(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    run()
            self.assertEqual(begun, [])
            for text, answer in (("builds=12 guests=0", (12, False)), ("guests=1\nbuilds=0\n", (0, True))):
                file.write_text(text)
                with self.subTest(text=text):
                    self.assertEqual(gate.pace(file), answer)
            with self.assertRaises(OSError):
                gate.pace(tmp + "/nothing")
            self.assertEqual(gate.pace(None), (gate.OFFLOAD_AT_ONCE, True))

    def test_python_suites_run_side_by_side_and_before_the_other_lanes_of_this_machine(self):
        suites = list(gate.PYTHON_SUITES)[:gate.SUITES_AT_ONCE + 1]
        manifest = dict(self.expected, commands={name: ["python3", name] for name in ["fmt", *suites]})
        # All but the last suite wait until they run together. The last one has to wait for a free place.
        together, begun = threading.Barrier(gate.SUITES_AT_ONCE, timeout=30), threading.Event()
        ended = []

        def invoke(command, **options):
            name = command[-1]
            if name == "fmt":
                self.assertEqual(sorted(ended), sorted(suites))
                return subprocess.CompletedProcess(command, 0, b"formatted")
            self.assertEqual((options["cwd"], options["stderr"], options["timeout"]), (gate.ROOT, subprocess.PIPE, 100))
            if name == suites[-1]:
                place_was_free = bool(ended)
                begun.set()
                self.assertTrue(place_was_free)
            else:
                together.wait()
                begun.wait(0.2)  # Time for the last one to come too early.
            ended.append(name)
            if name == suites[1]:
                raise subprocess.TimeoutExpired(command, options["timeout"], output=b"noise", stderr=b"partial")
            return subprocess.CompletedProcess(command, int(name == suites[2]), b"noise", name.encode())

        with mock.patch.object(gate.subprocess, "run", side_effect=invoke), \
                mock.patch.object(gate, "record", side_effect=lambda manifest, *receipt: receipt), \
                mock.patch("builtins.print"), mock.patch.object(gate.sys, "stderr", io.StringIO()):
            receipts = gate.execute(manifest, [], timeout=100)["receipts"]
        want = [(name, int(name == suites[2]), name, None) for name in suites]
        want[1] = (suites[1], None, "partial\nrunner timeout", None)
        self.assertEqual(receipts, [("fmt", 0, "formatted", None), *want])

    def test_a_guest_suite_may_take_longer_than_a_lane_and_still_ends(self):
        # fos-gmu0o.11: on a crowded host suites that passed took longer than a lane may take.
        manifest = dict(self.expected, run=str(uuid.uuid4()), commands={
            "fmt": ["cargo", "fmt"], "efi-aarch64": ["rch", "exec", "build"], "FRM.03 QEMU aarch64": ["python3", "frm03"],
            "NET.01 QEMU TCP/HTTP aarch64": ["python3", "nic"]})
        limits = {}

        def invoke(command, **options):
            limits[command[-1]] = options["timeout"]
            if command[-1] == "nic":
                raise subprocess.TimeoutExpired(command, options["timeout"], output=b"partial")
            return subprocess.CompletedProcess(command, 0, receipt("completed") if command[-1] == "build" else b"", b"")

        with mock.patch.dict(os.environ), \
                mock.patch.object(gate.subprocess, "run", side_effect=invoke), \
                mock.patch.object(gate, "matching_overlay", return_value=True), \
                mock.patch.object(gate, "efi_product", return_value="c" * 64), \
                mock.patch.object(gate, "verify_source", return_value=True), \
                mock.patch.object(gate, "record", side_effect=lambda manifest, *receipt: receipt), \
                mock.patch("builtins.print"), mock.patch.object(gate.sys, "stderr", io.StringIO()):
            # The run that starts this test may have a wait of its own.
            os.environ.pop("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS", None)
            receipts = gate.execute(manifest, [], timeout=100)["receipts"]
        self.assertEqual(limits, dict(fmt=100, build=gate.OFFLOAD_QUEUE + 200, frm03=400, nic=400))
        # One that takes even longer did not run. Its lane has no exit status.
        self.assertEqual([(name, rc) for name, rc, *_ in receipts],
                         [("fmt", 0), ("efi-aarch64", 0), ("FRM.03 QEMU aarch64", 0), ("NET.01 QEMU TCP/HTTP aarch64", None)])

    def test_frame_rechecks_guest_identity_and_first_divergence(self):
        manifest = dict(self.expected, run=str(uuid.uuid4()))
        loader = ("loader slot=0 trial=0 exit_boot_services=1 bootinfo_validated=1 "
                  "probe_signature=1 probe_chain=1 probe_journal=1")
        ready = ("ready granule=4096 status=brought_up frames=7153 restored=7153 passes=2 "
                 "elf=1 bootfs=1 file=1 root=1 workers=2 turns=4 resumes=2 idle=1 "
                 "user=1 isolated=1 table=1 calls=8 dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1 "
                 "heap=64 slab=1 reclaimed=64 ticks=4 guards=2")
        streams = {
            "x86_64": (
                "frm02", "clean-1", "fos-64e-721-clean-boot-rdrand", "q35", "qemu64,+smep,+smap,+x2apic,+rdrand",
                [loader, "handoff granule=4096 nx=1 smep=1 smap=1 x2apic=1 tsc_deadline=0 invtsc=0 "
                 "entropy_sources=2 acpi=1 transfer_wiped=1",
                 "mmu granule=4096 levels=4 wx=enforced smep=1 smap=1 guard=unmapped stack_mapped=1 "
                 "handoff_mapped=1 bootinfo_bytes=296 bootinfo_ro=1",
                 "trap bp_vector=3 bp_count=1 pf_vector=14 pf_count=1 pf_err=0 cr2_matched=1 "
                 "info_write_fault=1 info_err=3 info_unchanged=1 protected=4",
                 "timer source=x2apic_oneshot irqs=1 deferred_while_masked=1 tsc_monotonic=1", ready]),
            "aarch64": (
                "frm03", "acpi-max", "fos-typ-hoi-acpi-gicv3-max", "virt,gic-version=3", "max",
                [loader, "handoff el=1 granule=4096 desc=acpi pan=1 lse=1 gic=3 entropy_sources=2 transfer_wiped=1",
                 "mmu granule=4096 levels=3 pan=1 wx=enforced wxn=1 guard=unmapped pl011=9000000 "
                 "gicd=8000000 gicr=80a0000 hvc=1 stack_mapped=1 handoff_mapped=1 bootinfo_bytes=296 bootinfo_ro=1",
                 "trap vectors_mapped=1 brk_ec=0x3c brk_count=1 abort_ec=0x25 abort_count=1 dfsc=7 far_matched=1 "
                 "info_write_fault=1 info_dfsc=15 info_unchanged=1 protected=4",
                 "timer source=gicv3_generic_timer ppi=30 irqs=1 deferred_while_masked=1", ready]),
        }
        rows = {}
        for arch, (prefix, suffix, case, machine, cpu, stages) in streams.items():
            run = prefix + "-" + uuid.UUID(manifest["run"]).hex
            attempt = f"{prefix}-{suffix}-{run}"
            markers = []
            for line in stages:
                stage, fields = line.split(" ", 1)
                markers.append(f"FOS_BOOT:{stage} arch={arch} attempt={attempt} {fields} ok")
                if stage == "trap":
                    markers.extend(gate.frame.component_lines(arch, attempt))
            row = dict(arch=arch, run=run, tree="a", case=case, step=1, machine=machine, cpu=cpu,
                       attempt=attempt, marker_lines=markers, embedding="Native", returncode=0,
                       image_sha256="b" * 64, efi_sha256="c" * 64)
            rows[arch] = row
            log = "row=frame " + json.dumps(row)
            self.assertEqual(gate.frame_row(log, manifest, arch, 1), row)
            lane = next(name for name, isa in gate.frame.LANES.items() if isa == arch)
            # A firmware deadline may leave a guest unreached. It must never
            # suppress an actual contradiction from a different reached case.
            blank = row | dict(marker_lines=[], returncode=None, unreached=True)
            unrun = "row=frame " + json.dumps(blank)
            self.assertEqual(gate.frame_verdict(unrun, 2, manifest, arch, "c" * 64), gate.MISSING)
            self.assertEqual(gate.frame_verdict(unrun, 0, manifest, arch, "c" * 64), gate.FAIL)
            with self.assertRaisesRegex(ValueError, "unreached guest emitted markers"):
                gate.frame.observation(blank | dict(marker_lines=markers), manifest, arch, 1,
                                       interrupted=True)
            without_cuts = [m for m in markers if not m.startswith("FOS_COMPONENT:")]
            for damaged, error in (
                (without_cuts, "component_count"),
                (markers + markers[4:5], "component_count"),
                (markers[:3] + markers[4:5] + markers[3:4] + markers[5:], "component_boundary"),
                ([m.replace("case=guard ", "case=private ") for m in markers], "component_guard"),
                ([m.replace("deferred=1", "deferred=0") for m in markers], "component_core"),
                ([m.replace("scrubs=2", "scrubs=1") for m in markers], "component_foreign"),
                ([m.replace("releases=4", "releases=PRIVATE") for m in markers], "component_foreign"),
            ):
                bad_line = "row=frame " + json.dumps(row | dict(marker_lines=damaged))
                for rc in (0, 2, None):
                    kept = gate.record(manifest, lane, rc, bad_line)["log"]
                    self.assertEqual(kept, f"row=invalid-frame step=1 mismatch={error}")
                    self.assertEqual(gate.frame_verdict(kept, rc, manifest, arch, "c" * 64), gate.FAIL)
            partial = gate.record(manifest, lane, None, log[:-60])["log"]
            self.assertEqual(gate.frame_verdict(partial, None, manifest, arch, "c" * 64), gate.MISSING)
            self.assertIsNone(gate.frame.component_divergence(without_cuts[:2], arch, attempt))
            self.assertEqual(gate.frame.component_divergence(without_cuts[:2] + markers[4:5],
                                                            arch, attempt), "component_boundary")
            for damaged in (log.replace("restored=7153", "restored=7152"), log.replace("7153", "32768"),
                            log.replace("7153", "64"),
                            log.replace(" frames=7153", ""), log.replace("passes=2", "passes=1"),
                            log.replace("protected=4", "protected=3"), log.replace("calls=8", "calls=2"),
                            log.replace("calls=8 dup=1 replace=1 closed=2", "calls=4 closed=1"),
                            log.replace("calls=8 dup=1 replace=1 closed=2 stale=2", "calls=6 dup=1 closed=2 stale=1"),
                            log.replace("replace=1", "replace=0"), log.replace("stale=2", "stale=1"),
                            log.replace("dup=1", "dup=0"), log.replace("closed=2", "closed=1"),
                            log.replace("closed=2", "closed=0"), log.replace("stale=2", "stale=0"),
                            log.replace("retired=1", "retired=0"), log.replace("heap=64", "heap=63"),
                            log.replace("slab=1", "slab=0"), log.replace("reclaimed=64", "reclaimed=63")):
                with self.assertRaises(ValueError):
                    gate.frame_row(damaged, manifest, arch, 1)
            syndrome = "info_err=3" if arch == "x86_64" else "info_dfsc=15"
            user = ("user=1", "isolated=1", "table=1", "calls=8", "dup=1", "replace=1", "closed=2", "stale=2", "returned=1", "exited=1", "retired=1")
            for field in ("probe_chain=1", "probe_journal=1", "bootinfo_bytes=296", "bootinfo_ro=1",
                          "stack_mapped=1", "handoff_mapped=1",
                          "info_write_fault=1", syndrome, "info_unchanged=1", "protected=4", "elf=1", "bootfs=1", "file=1",
                          "root=1", "workers=2", "turns=4", "resumes=2", "idle=1", *user,
                          "heap=64", "slab=1", "reclaimed=64", "ticks=4", "guards=2"):
                with self.assertRaises(ValueError):
                    gate.frame_row(log.replace(" " + field, ""), manifest, arch, 1)
            for partial in ("", log):
                self.assertEqual(gate.frame_verdict(partial, 0, manifest, arch, "c" * 64), gate.MISSING)
            for bad, digest in ((log, "d" * 64), (log + "\n" + log, "c" * 64)):
                self.assertEqual(gate.frame_verdict(bad, 0, manifest, arch, digest), gate.FAIL)
            for field in (dict(tree="old"), dict(step=True), dict(returncode=False), dict(embedding="Simulated")):
                with self.assertRaises(ValueError):
                    gate.frame.observation(row | field, manifest, arch, 1)
        x86, arm = rows.values()
        with self.assertRaisesRegex(ValueError, "loader identity"):
            gate.frame.observation(x86 | dict(marker_lines=arm["marker_lines"]), manifest, "x86_64", 1)
        arm["marker_lines"][3] = arm["marker_lines"][3].replace("acpi-max", "dtb-max")
        with self.assertRaisesRegex(ValueError, "trap identity"):
            gate.frame.observation(arm, manifest, "aarch64", 1)
        line = "row=frame " + json.dumps(arm)
        safe = gate.record(manifest, "FRM.03 QEMU aarch64", 0, line + "\nprivate path")
        self.assertEqual(safe["log"], "row=invalid-frame step=1 mismatch=trap identity")

    def test_a_gap_in_a_guest_suite_keeps_its_place_and_hides_no_failure(self):
        # fos-p0qo6: from the end of each harness through the saved report to the offline verdict, for both rosters. A guest
        # that never got from its firmware to the loader did not run, and the guests after it keep their places.
        import test_frm02_e2e as frm02
        import test_frm03_e2e as frm03

        digest = "c" * 64
        for arch, suite, clean, omitted in (("x86_64", frm02, 0, "trap"), ("aarch64", frm03, None, "timer")):
            roster = gate.frame.CASES[arch]
            if clean is None:
                clean = next(i for i, row in enumerate(roster) if row[0] == "fos-typ-hoi-acpi-gicv3-max")
            lane = next(name for name, isa in gate.frame.LANES.items() if isa == arch)
            build = ["rch", "exec", "--require-remote", "--", "cargo", "build", "--target", arch + "-unknown-uefi"]
            manifest = dict(self.expected, run=str(uuid.uuid4()), fixtures={}, subjects={lane: dict(checker="frame")},
                            commands={"efi-" + arch: build, lane: ["python3", "-IB", gate.frame.script(arch)]})
            built = gate.record(manifest, "efi-" + arch, 0, signed(
                build, "    Finished `release` profile [optimized] target(s) in 1.0s\n") + "row=efi " + digest)
            run = gate.frame.PREFIX[arch] + "-" + uuid.UUID(manifest["run"]).hex

            def guest(at):
                case, suffix, machine, cpu, refusal = roster[at]
                attempt, markers = f"{gate.frame.PREFIX[arch]}-{suffix}-{run}", []
                for stage, fields in gate.frame.stages(arch, machine, cpu, case):
                    prefix = f"FOS_BOOT:{stage} arch={arch} attempt={attempt} "
                    if refusal and stage == refusal[0]:
                        markers.append(prefix + refusal[1] + " fail")
                        break
                    fields = (fields.replace("[12]", "2").replace("[01]", "0")
                              .replace(r"frames=([1-9][0-9]{0,5}) restored=\1", "frames=7153 restored=7153"))
                    markers.append(prefix + fields + " ok")
                    if stage == "trap":
                        markers.extend(gate.frame.component_lines(arch, attempt))
                return dict(run=run, step=at + 1, case=case, tree="a", arch=arch, machine=machine, cpu=cpu, attempt=attempt,
                            efi_sha256=digest, image_sha256=hashlib.sha256(f"{arch} {at}".encode()).hexdigest(),
                            returncode=0, mode="pass", judged_verdict="passed", error_code=None, marker_lines=markers,
                            unreached=False, first_divergence=None)

            def close(gaps=(), **changed):
                """The harness's own end of the suite: its counts, its exit status and the lines it sends to the gate."""
                events = [guest(at) for at in range(len(roster))]
                for at in gaps:
                    events[at].update(unreached=True, returncode=None, judged_verdict="failed", marker_lines=[])
                for at, fields in changed.items():
                    events[int(at[1:])].update(fields)
                markers = [line for line in events[clean]["marker_lines"] if line.startswith("FOS_BOOT:")]
                said = io.StringIO()
                with tempfile.TemporaryDirectory() as home, mock.patch.object(suite, "current_git_tree", return_value="a"), \
                        mock.patch.object(frm02, "current_git_tree", return_value="a"), \
                        mock.patch.dict(os.environ, FOS_FRAME_RUN=manifest["run"]), mock.patch.object(sys, "stdout", said):
                    counts = suite.finish_suite(Path(home) / "events.jsonl", events, suite.EXPECTED, run, "a", arch,
                                                events[clean]["attempt"], markers, omitted)
                return counts, frm02.suite_status(counts)[1], said.getvalue()

            def judged(rc, output):
                report = dict(manifest=manifest, receipts=[built, gate.record(manifest, lane, rc, output)])
                results = gate.judge(manifest, report)
                saved = gate.decode(json.dumps(report))
                self.assertEqual(gate.judge(manifest, saved), results)
                self.assertEqual(results["efi-" + arch], gate.PASS)
                return results[lane], [gate.decode(line.partition(" ")[2]) for line in saved["receipts"][1]["log"].splitlines()
                                       if line.startswith("row=frame ")]

            last, middle = len(roster) - 1, len(roster) // 2
            total = len(suite.EXPECTED)
            for gaps in ((), (0,), (0, 1, 2), (middle,), (last,), (0, middle, last), (clean,), tuple(range(last + 1)),
                         tuple(at for at in range(last + 1) if at != middle)):
                counts, code, output = close(gaps)
                # Without the clean capture its two replays did not run either. The third replay needs none.
                unrun = len(gaps) + 2 * (clean in gaps)
                with self.subTest(arch=arch, gaps=gaps):
                    self.assertEqual((counts["cases_passed"], counts["cases_failed"], counts["cases_unrun"], code),
                                     (total - unrun, 0, unrun, 2 if gaps else 0))
                    verdict, rows = judged(code, output)
                    self.assertEqual(verdict, gate.MISSING if gaps else gate.PASS)
                    self.assertEqual([(row["case"], row["step"], row["attempt"]) for row in rows],
                                     [(row[0], at + 1, guest(at)["attempt"]) for at, row in enumerate(roster)])
                    self.assertEqual(tuple(at for at, row in enumerate(rows) if row.get("unreached")), gaps)
            # fos-5fnm1: QEMU itself ended with an error before the firmware printed a byte. Its row says so.
            for ended in (1, -9):
                counts, code, output = close((middle,), **{f"_{middle}": dict(returncode=ended)})
                verdict, rows = judged(code, output)
                self.assertEqual((counts["unreached"], counts["cases_failed"], code, verdict),
                                 ([roster[middle][0]], 0, 2, gate.MISSING))
                self.assertEqual([at for at, row in enumerate(rows) if row.get("never_began")], [middle])
                for rc in (0, 1):
                    self.assertEqual(judged(rc, output)[0], gate.FAIL)
                kept = output.splitlines()
                body = gate.decode(kept[middle].removeprefix("row=frame "))
                for wrong in (dict(returncode=0), dict(returncode=None), dict(returncode=True), dict(returncode="1"),
                              dict(never_began=1), dict(never_began=False), dict(unreached=True), dict(held_ms=31_000),
                              dict(marker_lines=["FOS_BOOT:loader x"])):
                    kept[middle] = "row=frame " + json.dumps(body | wrong)
                    self.assertEqual(judged(2, "\n".join(kept))[0], gate.FAIL, wrong)
            whole = close()[2].splitlines()
            _, _, output = close((0, middle))
            lines = output.splitlines()
            # A suite that is stopped has fewer rows. One that ends well has all of them, and no gap.
            for rc, kept, verdict in ((None, lines[:middle], gate.MISSING), (None, [*lines[:middle], lines[middle][:50]], gate.MISSING),
                                      (2, lines[:-1], gate.MISSING), (2, [], gate.MISSING), (0, lines, gate.FAIL), (1, lines, gate.FAIL),
                                      (0, whole, gate.PASS), (1, whole, gate.FAIL), (2, whole, gate.MISSING)):
                self.assertEqual(judged(rc, "\n".join(kept))[0], verdict)
            # The gaps of a stopped suite do not fit a suite that ended well, whoever writes the exit status into the report.
            kept = gate.record(manifest, lane, 2, output)
            for rc in (0, 1):
                kept.update(exit=rc, binding=gate.binding(manifest, lane, rc, kept["log"]))
                self.assertEqual(gate.judge(manifest, dict(manifest=manifest, receipts=[built, kept]))[lane], gate.FAIL)
            # A guest that failed decides, wherever the gaps are: a wrong end, or silence after the firmware's handoff.
            silent = dict(returncode=None, judged_verdict="failed", marker_lines=[], first_divergence="deadline after handoff")
            for gaps in ((0,), (last,), (0, last)):
                counts, code, output = close(gaps, **{f"_{middle}": silent})
                self.assertEqual((counts["cases_failed"], code, judged(code, output)[0]), (1, 1, gate.FAIL))
                # The same rows do not get milder by calling the suite incomplete.
                self.assertEqual(judged(2, output)[0], gate.FAIL)

            # fos-viy14: a guest whose disk the host held for too long has no verdict either. Its row says so.
            held = dict(held_ms=31_000, spoiled=False, judged_verdict="failed", marker_lines=[], first_divergence="guest fell silent")
            for returncode in (None, 0):
                counts, code, output = close(**{f"_{middle}": held | dict(returncode=returncode)})
                verdict, rows = judged(code, output)
                why = "the host held a disk request for 31.0 s, the kernel waits 30 s: guest fell silent"
                self.assertEqual((counts["held"], counts["cases_failed"], code, verdict),
                                 ({roster[middle][0]: why}, 0, 2, gate.MISSING))
                self.assertEqual([at for at, row in enumerate(rows) if "held_ms" in row], [middle])
                for rc in (0, 1):
                    self.assertEqual(judged(rc, output)[0], gate.FAIL)
                kept = output.splitlines()
                body = gate.decode(kept[middle].removeprefix("row=frame "))
                for wrong in (dict(held_ms=30_000), dict(held_ms=31_000.0), dict(held_ms=True), dict(held_ms=None),
                              dict(returncode="0"), dict(unreached=True), dict(marker_lines=["FOS_BOOT:loader x"])):
                    kept[middle] = "row=frame " + json.dumps(body | wrong)
                    self.assertEqual(judged(2, "\n".join(kept))[0], gate.FAIL, wrong)
            # A guest that wrote what it must not has failed, however slow the disk was. So has one of which nobody says that,
            # and one whose QEMU crashed.
            for fields in (held | dict(held_ms=30_000, returncode=0), held | dict(held_ms=None, returncode=0),
                           held | dict(spoiled=True, returncode=0), held | dict(spoiled=None, returncode=0), held | dict(returncode=-11)):
                counts, code, output = close(**{f"_{middle}": fields})
                self.assertEqual((counts["cases_failed"], code, judged(code, output)[0]), (1, 1, gate.FAIL))

            def row(at, **changed):
                body = gate.decode(lines[at].removeprefix("row=frame ")) | changed
                return "row=frame " + json.dumps({k: v for k, v in body.items() if v != "drop"})

            reached = gate.decode(lines[1].removeprefix("row=frame "))
            wrong = [reached["marker_lines"][0].replace("slot=0", "slot=1"), *reached["marker_lines"][1:]]
            for at, new in (
                # Invented gaps, and gaps that do not say so.
                (0, row(0, marker_lines=reached["marker_lines"][:1])), (0, row(0, returncode=0)), (0, row(0, returncode=-9)),
                (0, row(0, unreached="drop")), (0, row(0, unreached=1)), (0, row(0, unreached=False)), (1, row(1, unreached=True)),
                (1, row(1, returncode=None)), (1, row(1, returncode="drop")),
                # Another guest, another run, another image, another record, a place that is not its own.
                (1, row(1, marker_lines=wrong)), (0, row(0, run=run[:-1] + "x")), (0, row(0, tree="b")), (0, row(0, attempt="x")),
                (middle, row(middle, image_sha256=reached["image_sha256"])), (1, row(1, efi_sha256="d" * 64)),
                (0, row(0, step=2)), (0, row(0, case=roster[1][0])), (1, lines[0]), (middle, None), (1, lines[1][:-9]),
                (last, lines[last][:-9]), (last, row(last, returncode=1)),
            ):
                damaged = [*lines[:at], *([] if new is None else [new]), *lines[at + 1:]]
                with self.subTest(arch=arch, at=at, new=(new or "")[:300]):
                    self.assertEqual(judged(2, "\n".join(damaged))[0], gate.FAIL)
            for swapped in ([lines[1], lines[0], *lines[2:]], [*lines[:middle], lines[middle + 1], lines[middle], *lines[middle + 2:]]):
                self.assertEqual(judged(2, "\n".join(swapped))[0], gate.FAIL)

    def test_nic_lane_binds_the_verified_efi_run_and_both_cases(self):
        manifest = dict(self.expected, run=str(uuid.uuid4()))
        stale = dict(manifest, run=str(uuid.uuid4()))
        run = "nic-" + uuid.UUID(manifest["run"]).hex
        digest = "c" * 64
        self.assertEqual(set(gate.frame.NIC_LANES.values()), {"x86_64", "aarch64"})
        def passing(arch):
            http = f"ok:200:{gate.frame.NIC_BODY_BYTES[arch]}:7bed0ec3f006dde7"
            return dict(arch=arch, run=run, tree="a", embedding="Native", efi_sha256=digest, status="passed",
                        tcp="ok:21:6/5", http=http, expected_http=http, host_echo_hits=1, host_http_hits=1,
                        rst_tcp="err:net_tcp")

        for name, arch in gate.frame.NIC_LANES.items():
            row = passing(arch)
            line = "row=nic " + json.dumps(row)
            self.assertEqual(gate.nic_row(line, manifest, arch), row)
            # Only the validated row reaches the report: no report body, paths or guest bytes.
            safe = gate.record(manifest, name, 0, '{\n  "status": "passed"\n}\n/private/path\n' + line)["log"]
            self.assertEqual(safe, "row=nic " + json.dumps(row, sort_keys=True))
            self.assertEqual(gate.nic_verdict(safe, 0, manifest, arch, digest), gate.PASS)
            for log, rc, efi in ((safe, None, digest), (safe, 2, digest), (safe, 120, digest),
                                 (safe, -9, digest), (safe, 0, None), ("", 0, digest)):
                self.assertEqual(gate.nic_verdict(log, rc, manifest, arch, efi), gate.MISSING)
            for log, rc, efi in ((safe, 1, digest), (safe, 0, "d" * 64), (safe + "\n" + safe, 0, digest)):
                self.assertEqual(gate.nic_verdict(log, rc, manifest, arch, efi), gate.FAIL)
            other = "aarch64" if arch == "x86_64" else "x86_64"
            refused = "ok:404:0:0000000000000000"
            for damaged, judged_as, context in (
                (row | dict(tree="old"), arch, manifest), (row | dict(status="failed"), arch, manifest),
                (row | dict(embedding="Simulated"), arch, manifest),
                (row | dict(rst_tcp="ok:21:6/5"), arch, manifest), (row | dict(tcp="err:net_tcp"), arch, manifest),
                (row | dict(tcp="ok:21:2/5"), arch, manifest), (row | dict(tcp="ok:21:6/1"), arch, manifest),
                (row | dict(tcp="ok:20:6/5"), arch, manifest),
                (row | dict(http="ok:200:109:0000000000000000"), arch, manifest),
                (row | dict(http=refused, expected_http=refused), arch, manifest),
                (row | dict(host_echo_hits=0), arch, manifest), (row | dict(host_http_hits=True), arch, manifest),
                (row | dict(efi_sha256="0" * 64), arch, manifest), (row | dict(extra=1), arch, manifest),
                ({k: v for k, v in row.items() if k != "rst_tcp"}, arch, manifest),
                (row | dict(run="nic-" + uuid.UUID(stale["run"]).hex), arch, manifest),
                (row, other, manifest), (row, arch, stale),
            ):
                with self.assertRaises(ValueError):
                    gate.frame.nic_observation(damaged, context, judged_as)
                log = "row=nic " + json.dumps(damaged)
                self.assertEqual(gate.nic_verdict(log, 0, context, judged_as, digest), gate.FAIL)
                lane = {isa: lane for lane, isa in gate.frame.NIC_LANES.items()}[judged_as]
                self.assertTrue(gate.record(context, lane, 0, log)["log"].startswith("row=invalid-nic"))

        # Judged with its build: the lane passes only on the EFI this run built and verified.
        name, arch = next(iter(gate.frame.NIC_LANES.items()))
        build = ["rch", "exec", "--require-remote", "--", "cargo", "build", "--target", arch + "-unknown-uefi"]
        expected = dict(manifest, fixtures={}, subjects={},
                        commands={"efi-" + arch: build, name: ["python3", "-IB", gate.frame.NIC_SCRIPT]})
        built = gate.record(expected, "efi-" + arch, 0, signed(
            build, "    Finished `release` profile [optimized] target(s) in 1.0s\n") + "row=efi " + digest)
        row = passing(arch)
        booted = gate.record(expected, name, 0, "row=nic " + json.dumps(row))
        refused_build = gate.record(expected, "efi-" + arch, 120, "RCH-E330")
        other_efi = gate.record(expected, name, 0, "row=nic " + json.dumps(row | dict(efi_sha256="d" * 64)))
        for receipts, build_verdict, lane_verdict in (
            ([built, booted], gate.PASS, gate.PASS), ([booted], gate.MISSING, gate.MISSING),
            ([refused_build, booted], gate.MISSING, gate.MISSING), ([built], gate.PASS, gate.MISSING),
            ([built, other_efi], gate.PASS, gate.FAIL),
        ):
            results = gate.judge(expected, dict(manifest=expected, receipts=receipts))
            self.assertEqual((results["efi-" + arch], results[name]), (build_verdict, lane_verdict))

    def test_threads_lane_binds_the_verified_efi_run_and_every_case(self):
        """fos-gmu0o.3.2: neither an unrelated image that boots, nor an export without its tree, nor a run
        with one case less may pass, whatever its guests did. Nor may guests of a build whose worker does
        not say which source it had."""
        manifest = dict(self.expected, run=str(uuid.uuid4()))
        stale = dict(manifest, run=str(uuid.uuid4()))
        digest = "c" * 64
        finished = "    Finished `release` profile [optimized] target(s) in 1.0s\n"
        import test_nuc03_smp_e2e as harness

        def executed(expected, name, line, *, signs):
            """The receipts of one build and its guests, and whether the guests were started."""
            started = []

            def invoke(command, **options):
                if command[0] != "rch":
                    started.append(command)
                    return subprocess.CompletedProcess(command, 0, line.encode())
                log = signed(command, finished) if signs else finished
                return subprocess.CompletedProcess(command, 0, receipt("completed"), log.encode())

            with mock.patch.object(gate.subprocess, "run", side_effect=invoke), \
                    mock.patch.object(gate, "matching_overlay", return_value=True), \
                    mock.patch.object(gate, "efi_product", return_value=digest), \
                    mock.patch("builtins.print"), mock.patch.object(gate.sys, "stderr", io.StringIO()):
                report = gate.execute(expected, [])
            return gate.judge(expected, report), bool(started)

        for name, arch in gate.frame.THREADS_LANES.items():
            # The frozen names are written out in the gate. The harness must run exactly those.
            self.assertEqual(sorted(gate.frame.THREADS_CASES[arch]),
                             sorted(map(harness.name_of, harness.cases_of(arch))))
            row = dict(arch=arch, run="threads-" + uuid.UUID(manifest["run"]).hex, tree="a", embedding="Native",
                       efi_sha256=digest, status="passed", workload=7,
                       cases=dict.fromkeys(gate.frame.THREADS_CASES[arch], "pass"))
            line = "row=threads " + json.dumps(row)
            safe = gate.record(manifest, name, 0, '{"events_path": "/private/path"}\n' + line)["log"]
            self.assertEqual(safe, "row=threads " + json.dumps(row, sort_keys=True))
            self.assertEqual(gate.threads_verdict(safe, 0, manifest, arch, digest), gate.PASS)
            for log, rc, efi in ((safe, None, digest), (safe, 2, digest), (safe, 120, digest), (safe, -9, digest),
                                 (safe, 0, None), ("", 0, digest)):
                self.assertEqual(gate.threads_verdict(log, rc, manifest, arch, efi), gate.MISSING)
            # An image that boots and passes every case, but is not the one that this run built.
            for log, rc, efi in ((safe, 1, digest), (safe, 0, "d" * 64), (safe + "\n" + safe, 0, digest)):
                self.assertEqual(gate.threads_verdict(log, rc, manifest, arch, efi), gate.FAIL)
            other = "aarch64" if arch == "x86_64" else "x86_64"
            deaf = next(case for case in row["cases"] if case.endswith("planted-deaf"))
            less = {case: said for case, said in row["cases"].items() if case != deaf}
            for damaged, judged_as, context in (
                (row | dict(tree="unbound"), arch, manifest), (row | dict(status="failed"), arch, manifest),
                (row | dict(embedding="Simulated"), arch, manifest), (row | dict(cases=less), arch, manifest),
                (row | dict(cases=less | {deaf: "fail"}), arch, manifest),
                (row | dict(cases=row["cases"] | {"extra": "pass"}), arch, manifest),
                (row | dict(cases=list(row["cases"])), arch, manifest), (row | dict(workload=True), arch, manifest),
                (row | dict(workload=1 << 32), arch, manifest), (row | dict(efi_sha256="0" * 64), arch, manifest),
                (row | dict(extra=1), arch, manifest), ({k: v for k, v in row.items() if k != "workload"}, arch, manifest),
                (row, other, manifest), (row, arch, stale),
            ):
                with self.assertRaises(ValueError):
                    gate.frame.threads_observation(damaged, context, judged_as)
                log = "row=threads " + json.dumps(damaged)
                self.assertEqual(gate.threads_verdict(log, 0, context, judged_as, digest), gate.FAIL)
                lane = {isa: lane for lane, isa in gate.frame.THREADS_LANES.items()}[judged_as]
                self.assertTrue(gate.record(context, lane, 0, log)["log"].startswith("row=invalid-threads"))
            said = gate.record(manifest, name, 1, "row=threads " + json.dumps(row | dict(cases=less | {deaf: "fail"})))["log"]
            self.assertEqual(said, f"row=invalid-threads mismatch=cases failed={deaf}")

            # Judged with its build, like the network lanes.
            build = ["rch", "exec", "--require-remote", "--", "cargo", "build", "--target", arch + "-unknown-uefi"]
            expected = dict(manifest, fixtures={}, subjects={},
                            commands={"efi-" + arch: build, name: ["python3", "-IB", gate.frame.THREADS_SCRIPT]})
            built = gate.record(expected, "efi-" + arch, 0, signed(build, finished) + "row=efi " + digest)
            unsigned = gate.record(expected, "efi-" + arch, 0, finished + "row=efi " + digest)
            booted = gate.record(expected, name, 0, line)
            unrelated = gate.record(expected, name, 0, "row=threads " + json.dumps(row | dict(efi_sha256="d" * 64)))
            for receipts, lane_verdict in (([built, booted], gate.PASS), ([booted], gate.MISSING),
                                           ([unsigned, booted], gate.MISSING),
                                           ([built], gate.MISSING), ([built, unrelated], gate.FAIL)):
                results = gate.judge(expected, dict(manifest=expected, receipts=receipts))
                self.assertEqual(results[name], lane_verdict)
            # Without that receipt the gate does not even start the guests.
            for signs, verdict in ((True, gate.PASS), (False, gate.MISSING)):
                results, started = executed(expected, name, line, signs=signs)
                self.assertEqual((results["efi-" + arch], results[name], started), (verdict, verdict, signs))

    def test_tier0_lane_binds_the_verified_inputs_and_the_committed_record(self):
        """fos-pi7oj: the closing row has to be this run's, from its EFI and fos-image, and say what the
        Linux record and its list of open rows leave."""
        manifest = dict(self.expected, run=str(uuid.uuid4()))
        stale = dict(manifest, run=str(uuid.uuid4()))
        efi, builder = "c" * 64, "b" * 64
        self.assertEqual(set(gate.frame.TIER0_LANES.values()), {"x86_64", "aarch64"})

        def passing(arch):
            plan = gate.tier0.planned(arch)
            run = "tier0-" + uuid.UUID(manifest["run"]).hex
            marker = f"FOS_GRAFT:calls arch={arch} attempt={run}-{arch}-bb total=270 outside=0 words="
            return dict(plan, arch=arch, run=run, applet_lines=[marker + plan["applet"]["words"] + " ok"],
                        tree="a", embedding="Native", status="passed", changed=[], efi_sha256=efi,
                        builder_sha256=builder,
                        child_usages=dict(sleep=[1_001_000_000, 12, 120], compute=[502_000_000, 499_999, 500],
                                          before=[10, 11_200], after=[20, 15_300], reaped=[500_011, 620],
                                          ticks=[0, 1, 50, 0]))

        for name, arch in gate.frame.TIER0_LANES.items():
            row = passing(arch)
            line = "row=tier0 " + json.dumps(row)
            safe = gate.record(manifest, name, 0, "x86_64 getpid: as Linux\n/private/path\n" + line)["log"]
            self.assertEqual(safe, "row=tier0 " + json.dumps(row, sort_keys=True))
            self.assertEqual(gate.tier0_verdict(safe, 0, manifest, arch, efi, builder), gate.PASS)
            for log, rc, image, tool in ((safe, None, efi, builder), (safe, 2, efi, builder), (safe, -9, efi, builder),
                                         (safe, 0, None, builder), (safe, 0, efi, None), ("", 0, efi, builder)):
                self.assertEqual(gate.tier0_verdict(log, rc, manifest, arch, image, tool), gate.MISSING)
            for log, rc, image, tool in ((safe, 1, efi, builder), (safe, 0, "d" * 64, builder),
                                         (safe, 0, efi, "d" * 64), (safe + "\n" + safe, 0, efi, builder)):
                self.assertEqual(gate.tier0_verdict(log, rc, manifest, arch, image, tool), gate.FAIL)
            other = "aarch64" if arch == "x86_64" else "x86_64"
            marker, = row["applet_lines"]
            applet = row["applet"]
            # Python compares these equal to the recorded integers even
            # though neither value is a JSON integer.
            for field in ("uid", "gid"):
                with self.subTest(arch=arch, field=field):
                    changed = copy.deepcopy(row)
                    changed["applet"]["launch"][field] = 1000.0
                    altered = "row=tier0 " + json.dumps(changed)
                    self.assertEqual(gate.tier0_verdict(altered, 0, manifest, arch, efi, builder), gate.FAIL)
                    self.assertTrue(gate.record(manifest, name, 0, altered)["log"].startswith("row=invalid-tier0"))
            for damaged, judged_as, context in (
                (row | dict(tree="old"), arch, manifest), (row | dict(status="failed"), arch, manifest),
                (row | dict(embedding="Simulated"), arch, manifest), (row | dict(calls=row["calls"] - 1), arch, manifest),
                (row | dict(calls_as_linux=row["calls_as_linux"] + 1), arch, manifest),
                (row | dict(call_table=row["call_table"] | {"getpid": "did-not-run"}), arch, manifest),
                (row | dict(probe_table=row["probe_table"] | {"ioctl:FIONREAD": "failed"}), arch, manifest),
                (row | dict(probe_table={k: v for k, v in row["probe_table"].items() if k != "path:/dev/shm"}),
                 arch, manifest),
                (row | dict(rows_as_linux=row["rows_as_linux"] - 1), arch, manifest),
                (row | dict(program_sha256="e" * 64), arch, manifest), (row | dict(linux="7.0"), arch, manifest),
                (row | dict(console_sha256=passing(other)["console_sha256"]), arch, manifest),
                ({k: v for k, v in row.items() if k != "console_sha256"}, arch, manifest),
                (row | dict(child_sha256="e" * 64), arch, manifest),
                (row | dict(child_clock="shift=auto"), arch, manifest),
                (row | dict(child_hz=row["child_hz"] + 1), arch, manifest),
                ({k: v for k, v in row.items() if k != "child_usages"}, arch, manifest),
                ({k: v for k, v in row.items() if k != "applet"}, arch, manifest),
                (row | dict(applet=passing(other)["applet"]), arch, manifest),
                (row | dict(applet=applet | {"program_sha256": "e" * 64}), arch, manifest),
                (row | dict(applet=applet | {"argv_sha256": "d" * 64}), arch, manifest),
                (row | dict(applet=applet | {"launch": applet["launch"] | {"env": {"PWD": "/"}}}), arch, manifest),
                (row | dict(applet=applet | {"volume_sha256": "f" * 64}), arch, manifest),
                (row | dict(applet=applet | {"file_sha256": "a" * 64}), arch, manifest),
                (row | dict(applet=applet | {"outside_tier0": []}), arch, manifest),
                (row | dict(applet=applet | {"unseen_tier0": []}), arch, manifest),
                (row | dict(applet_lines=[]), arch, manifest),
                (row | dict(applet_lines=[marker, marker]), arch, manifest),
                (row | dict(applet_lines=[marker.replace("-bb ", "-cpu ")]), arch, manifest),
                (row | dict(applet_lines=[marker.replace("total=270", "total=1")]), arch, manifest),
                (row | dict(applet_lines=[marker.replace("outside=0", "outside=1")]), arch, manifest),
                (row | dict(applet_lines=[marker.replace(applet["words"], "f" * 128)]), arch, manifest),
                (row | dict(efi_sha256="0" * 64), arch, manifest), (row | dict(extra=1), arch, manifest),
                (row, other, manifest), (row, arch, stale),
            ):
                log = "row=tier0 " + json.dumps(damaged)
                self.assertEqual(gate.tier0_verdict(log, 0, context, judged_as, efi, builder), gate.FAIL)
                lane = {isa: lane for lane, isa in gate.frame.TIER0_LANES.items()}[judged_as]
                self.assertTrue(gate.record(context, lane, 0, log)["log"].startswith("row=invalid-tier0"))
            # A refused run says which committed rows moved, and nothing else it was handed.
            moved = "row=tier0 " + json.dumps(row | dict(status="failed", changed=["/private/path", "getpid"]))
            self.assertRegex(gate.record(manifest, name, 1, moved)["log"],
                             r"^row=invalid-tier0 mismatch=\w+ changed=getpid$")

    def blank_probe_results(self, program):
        """Read the call records from the ELF's second load segment. Leave output buffers empty."""
        tier = gate.tier0
        offset, base = struct.unpack_from("<QQ", program.elf, 64 + 56 + 8)
        start = offset + tier.TABLE_AT - base
        last = program.table.children[-1][-1]
        size = last.at + tier.RECORD - tier.TABLE_AT
        data = bytearray(program.end - tier.TABLE_AT)
        data[:size] = program.elf[start:start + size]
        return data

    def test_tier0_checks_the_emitted_call_records(self):
        tier = gate.tier0
        for arch, entry in tier.reference().items():
            program = tier.build(arch, tier.registry())
            data = self.blank_probe_results(program)
            table = program.table
            calls = (table.main[0], table.main[-1], table.children[0][0], table.children[-1][-1])
            # Alter the inputs while preserving the decoded answers. Cover
            # the last argument, indirect loads and the child branch too.
            answers = tier.answers(program, data)
            for call in calls:
                for byte in (0, 8, 55, 64, 79):
                    broken = data.copy()
                    broken[call.at - tier.TABLE_AT + byte] ^= 1
                    with self.subTest(arch=arch, call=call.name, byte=byte):
                        self.assertEqual(tier.answers(program, broken), answers)
                        with self.assertRaisesRegex(ValueError, "call record"):
                            tier.compare_guest(program, broken, entry)
            with (self.subTest(arch=arch, source="Linux"),
                  mock.patch.object(tier, "written", return_value=broken),
                  self.assertRaisesRegex(ValueError, "call record")):
                tier.record_linux({arch: Path(tier.__file__)}, "fixture")

    def test_wait4_records_see_billed_sleep_and_missing_user_work(self):
        """fos-1sq19. Change one field of the raw program output at a time.
        Correct-looking status and pid alone must not pass the clock check."""
        tier = gate.tier0
        for arch in tier.ARCHES:
            program = tier.child_program(arch, tier.registry())
            t = program.table
            data = self.blank_probe_results(program)
            for pid, name in enumerate(("sleep", "compute"), 5):
                calls, buffers = t.rows[name]
                for rec, result in zip(calls, (0, pid, pid, 0, -t.ECHILD), strict=True):
                    struct.pack_into("<q", data, rec.at + tier.RESULT - tier.TABLE_AT, result)
                start = buffers[0].at - tier.TABLE_AT
                end = buffers[-1].at - tier.TABLE_AT
                struct.pack_into("<qq", data, start, 2, 900_000_000)
                struct.pack_into("<qq", data, end, 3, 905_000_000 if name == "sleep" else 406_000_000)
                first = buffers[1].at - tier.TABLE_AT
                data[first] = data[first + t.RU_BYTES + 1] = 0xa5
                struct.pack_into("<qq", data, first + 1 + t.RU_UTIME, 0, 420 if name == "sleep" else 500_001)
                struct.pack_into("<qq", data, first + 1 + t.RU_STIME, 0, 1_000)
                if name == "compute":
                    struct.pack_into("<I", data, buffers[2].at - tier.TABLE_AT, t.SIGALRM)
            calls, buffers = t.rows["accounts"]
            for rec, result in zip(calls, (0, 340, 0, 0, 0), strict=True):
                struct.pack_into("<q", data, rec.at + tier.RESULT - tier.TABLE_AT, result)
            own, ticks, thread, children, end = (blob.at - tier.TABLE_AT + 1 for blob in buffers)
            struct.pack_into("<qq", data, end - 1, 3, 407_000_000)
            for at, user, system in ((own, 10, 11_200), (thread, 20, 15_300), (children, 500_422, 2_000)):
                data[at - 1] = data[at + t.RU_BYTES] = 0xa5
                struct.pack_into("<qq", data, at + t.RU_UTIME, 0, user)
                struct.pack_into("<qq", data, at + t.RU_STIME, 0, system)
            data[ticks - 1] = data[ticks + t.TMS_BYTES] = 0xa5
            struct.pack_into("<4q", data, ticks, 0, 1, 50, 0)
            good = tier.child_times(program, data)
            self.assertEqual(good, dict(sleep=[1_005_000_000, 420, 1_000], compute=[506_000_000, 500_001, 1_000],
                                        before=[10, 11_200], after=[20, 15_300], reaped=[500_422, 2_000],
                                        ticks=[0, 1, 50, 0]))
            gate.frame.child_cpu(good, t.CLK_TCK)
            for call in (t.main[0], t.children[-1][-1]):
                broken = data.copy()
                broken[call.at - tier.TABLE_AT + tier.ON_ZERO] ^= 1
                with self.subTest(arch=arch, call=call.name), self.assertRaisesRegex(ValueError, "call record"):
                    tier.child_times(program, broken)
            sleep, compute = (t.rows[name][1][1].at - tier.TABLE_AT + 1 for name in ("sleep", "compute"))
            # Charge the full sleep to either counter. Even after the
            # extra second the sum still fits inside the elapsed interval.
            for counter in (t.RU_UTIME, t.RU_STIME):
                broken = data.copy()
                struct.pack_into("<q", broken, sleep + counter, 1)
                measured = tier.child_times(program, broken)
                with self.assertRaisesRegex(ValueError, "sleep charged as CPU"):
                    gate.frame.child_cpu(measured, t.CLK_TCK)
            for at, value in (
                (children + t.RU_UTIME + 8, 500_423), (children + t.RU_STIME + 8, 1_999),
                (own + t.RU_STIME + 8, 15_301), (thread + t.RU_UTIME + 8, 9),
                (ticks + t.TMS_CUTIME, 49), (ticks + t.TMS_CSTIME, 1),
                (ticks + t.TMS_UTIME, 1), (ticks + t.TMS_STIME, 0), (ticks - 1, 0),
                (calls[1].at + tier.RESULT - tier.TABLE_AT, 339), (calls[0].at + tier.RESULT - tier.TABLE_AT, -1),
                (sleep + t.RU_STIME + 8, 0), (sleep + t.RU_STIME + 8, 5_000),
                (compute + t.RU_STIME + 8, 0), (compute + t.RU_UTIME + 8, 490_000),
                (compute + t.RU_UTIME + 8, 0), (compute + t.RU_UTIME + 8, 600_000),
                (compute + t.RU_STIME + 8, 1_000_000), (sleep + t.RU_UTIME, -1),
                (sleep + t.RU_MAXRSS, 1), (compute - 1, 0), (sleep + t.RU_BYTES, 0),
                (t.rows["compute"][1][2].at - tier.TABLE_AT, 0),
                (t.rows["sleep"][0][2].at + tier.RESULT - tier.TABLE_AT, 6),
                (t.rows["compute"][0][-1].at + tier.RESULT - tier.TABLE_AT, 6),
            ):
                broken = data.copy()
                struct.pack_into("<q", broken, at, value)
                with self.assertRaises(ValueError, msg=(arch, at, value)):
                    gate.frame.child_cpu(tier.child_times(program, broken), t.CLK_TCK)
            for changed in (None, {}, good | dict(extra=[]), good | dict(sleep=[True, 1, 2]),
                            good | dict(compute=[501_000_000, 500_000, False]), good | dict(sleep=[0, 0, 0])):
                with self.assertRaises(ValueError):
                    gate.frame.child_cpu(changed, t.CLK_TCK)

    def test_tier0_keeps_the_first_failure_across_the_three_disks(self):
        tier0 = gate.tier0
        rows = tier0.registry(gate.ROOT)
        # The table, wait4 probe and BusyBox workload are independently
        # evaluated. A successful last disk must never clear earlier evidence.
        arch = "x86_64"
        timeout = subprocess.TimeoutExpired(["builder", "PRIVATE"], 30)
        refused = subprocess.CalledProcessError(1, ["signer", "PRIVATE"])
        for prior, cpu, app, outcome in (
            ("failed", None, None, "failed"),
            ("passed", ValueError("bad clock"), FileNotFoundError("no ELF"), "failed"),
            ("passed", FileNotFoundError("no image"), ValueError("bad output"), "failed"),
            ("passed", FileNotFoundError("no image"), None, "did-not-run"),
            ("passed", None, FileNotFoundError("no ELF"), "did-not-run"),
            ("passed", timeout, None, "did-not-run"),
            ("passed", None, timeout, "did-not-run"),
            ("failed", timeout, timeout, "failed"),
            ("passed", ValueError("bad clock"), timeout, "failed"),
            ("passed", timeout, refused, "failed"),
            ("passed", refused, timeout, "failed"),
            ("passed", None, None, "passed"),
        ):
            event = dict(arch=arch, attempt="bound", status=prior, problems=["wrong read"] if prior == "failed" else [],
                         detail="wrong read" if prior == "failed" else "ok", applet={}, efi_sha256="e" * 64)

            def applet(_tool, _efi, sample, _elf, _timeout, **options):
                self.assertEqual(sample["attempt"], "bound-bb")
                self.assertEqual(options, {"applet": {}})
                if app is not None:
                    raise app
                sample.update(efi_sha256=event["efi_sha256"], applet_lines=["serial"])
                return b"data"

            with mock.patch.object(tier0, "check_child", side_effect=cpu) as child, \
                    mock.patch.object(tier0, "applet_program", return_value=b"elf"), \
                    mock.patch.object(tier0, "boot", side_effect=applet) as shell:
                tier0.check_programs(None, None, 1, rows, event)
            self.assertEqual((child.call_count, shell.call_count), (1, 1))
            self.assertEqual(event["status"], outcome)
            self.assertNotIn("PRIVATE", json.dumps(event))
            for key, problem in (("child", cpu), ("busybox", app)):
                if isinstance(problem, subprocess.SubprocessError):
                    want = "did-not-run" if problem is timeout else "failed"
                    self.assertEqual(event[key]["status"], want)
            if prior == "failed":
                self.assertEqual(event["detail"], "wrong read")
            if isinstance(cpu, ValueError):
                self.assertEqual(event["detail"], "wait4 usage: bad clock")
            if isinstance(app, ValueError):
                self.assertEqual(event["detail"], "BusyBox: bad output")

    def test_tier0_builder_failure_preserves_both_tables_and_no_private_command(self):
        import test_frm02_e2e as frame
        tier = gate.tier0
        image = Path(frame.__file__)
        for error, want in ((subprocess.TimeoutExpired(["PRIVATE"], 30), "did-not-run"),
                            (subprocess.CalledProcessError(1, ["PRIVATE"]), "failed")):
            def stopped(tool, efi, sample, *args, error=error):
                sample.update(root="/PRIVATE", replay_argv=["PRIVATE"])
                raise error

            with (self.subTest(problem=type(error)),
                  mock.patch.object(frame, "current_git_tree", return_value="a" * 40),
                  mock.patch.object(tier, "signed_guest", side_effect=stopped) as launch):
                report = tier.run(image, {arch: image for arch in tier.ARCHES}, 1)
                self.assertEqual(launch.call_count, 2)
                self.assertNotIn("PRIVATE", json.dumps(report))
                self.assertEqual(report["status"], want)
                self.assertEqual([e["arch"] for e in report["events"]], list(tier.ARCHES))
                for event in report["events"]:
                    self.assertEqual(event["status"], want)
                    counts = event["counts"]
                    self.assertGreater(counts["rows"], 0)
                    self.assertEqual(set(counts["probe_table"].values()), {"did-not-run"})
                    self.assertEqual(set(counts["call_table"].values()), {"did-not-run"})

    def test_tier0_reads_one_complete_output_from_the_original_volume(self):
        import test_rel01_e2e as rel
        tier = gate.tier0
        block = 4096
        data = b"a" * block + b"second block"
        volume = rel.ext4_volume(32, "t0.out", data)
        table = struct.unpack_from("<I", volume, block + 8)[0] * block
        inode = table + 10 * 256
        directory = struct.unpack_from("<I", volume, table + 256 + 60)[0] * block
        entry = volume.index(b"t0.out", directory) - 8
        self.assertEqual(tier.written(volume), data)
        self.assertIsNone(tier.written(volume, "absent"))
        # The second extent need not follow the first on disk.
        split = bytearray(volume)
        struct.pack_into("<H", split, inode + 42, 2)
        struct.pack_into("<H", split, inode + 56, 1)
        struct.pack_into("<IHHI", split, inode + 64, 1, 1, 0, 31)
        split[31 * block:31 * block + 12] = data[block:]
        self.assertEqual(tier.written(memoryview(split)), data)
        duplicate = bytearray(volume)
        duplicate[directory:directory + block] = rel.dir_blocks([(2, 2, "."), (2, 2, ".."),
                                                                  (11, 1, "t0.out"), (11, 1, "t0.out")])
        for bad in (volume[:100], volume[:-1], duplicate):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                tier.written(bad)
        for offset, fmt, value in (
            (block + 8, "I", 33), (entry, "I", 129), (entry + 4, "H", 8), (entry + 7, "B", 2),
            (inode, "H", 0o40755), (inode + 4, "I", 2 * block + 1), (inode + 108, "I", 1),
            (inode + 58, "H", 1), (inode + 60, "I", 4), (inode + 60, "I", directory // block),
            (inode + 64, "I", 2), (inode + 68, "H", 0), (inode + 72, "I", 32),
            (inode + 72, "I", struct.unpack_from("<I", split, inode + 60)[0]),
        ):
            broken = split.copy()
            struct.pack_into("<" + fmt, broken, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                tier.written(broken)

    def test_tier0_broken_partition_leaves_the_next_architecture_measurable(self):
        import test_frm02_e2e as frame
        import test_rel01_e2e as rel
        tier = gate.tier0
        image = Path(frame.__file__)
        short = bytes(512) + b"EFI PART"

        def disk(start):
            result = bytearray(512 * 384)
            result[512:520] = b"EFI PART"
            struct.pack_into("<QII", result, 512 + 72, 2, 2, 128)
            struct.pack_into("<16s16xQQ", result, 1024, frame.ESP_TYPE, 32, 55)
            struct.pack_into("<16s16xQQ", result, 1152, frame.DATA_TYPE, start, start + 8 + 32 * 8 - 1)
            result[rel.ext4_place(result)] = rel.ext4_volume(32, "t0.out", b"same file")
            return bytes(result)

        for before, after, reason in ((short, short, "invalid"), (disk(56), disk(64), "changed")):
            with (self.subTest(partition=reason),
                  mock.patch.object(frame, "current_git_tree", return_value="a" * 40),
                  mock.patch.object(tier, "signed_guest", side_effect=[
                      (before, after, {}), FileNotFoundError("private path")]) as launch):
                report = tier.run(image, dict.fromkeys(tier.ARCHES, image), 1)
                self.assertEqual(launch.call_count, 2)
                self.assertEqual([event["status"] for event in report["events"]], ["failed", "did-not-run"])
                self.assertEqual(report["events"][0]["detail"], f"{reason} output partition")
                self.assertEqual(report["status"], "failed")
                self.assertNotIn("private path", json.dumps(report))

    def test_tier0_probe_disks_need_their_own_clean_exit_and_console(self):
        import test_frm02_e2e as frame
        import test_rel01_e2e as rel
        tier = gate.tier0
        rows = tier.registry()
        linux = tier.reference()
        for arch, child in itertools.product(tier.ARCHES, (False, True)):
            program = (tier.child_program if child else tier.build)(arch, rows)
            elf = program.elf
            digest = hashlib.sha256(elf).hexdigest()
            stamp = f"arch={arch} attempt=trial"
            verified = f"FOS_SLOT:verified {stamp} slot=1 generation=1 bootfs=1 file=1 authority=execute init=pinned ok"
            selected = f"FOS_SLOT:program {stamp} path=bin/tier0 sha256={digest} ok"
            # The static program makes one sched_yield call. The child program makes none.
            facts = rel.program_facts(elf).split(" ", 1)[0]
            exited = f"FOS_PROC:exit {stamp} {facts} yields={int(not child)} status=0 personality=linux ok"
            header = frame.console_line(arch, "trial")
            # Derive the expected transcript from the committed Linux order,
            # independently of the rebuilt program passed to the reader.
            body = (b"child exit=9\n" if child else
                    b"".join([f"t0 {name}\n".encode("ascii") for name in linux[arch]["rows"]]))
            console = b"firmware\n" + header + body + tier.DONE
            ready = f"FOS_BOOT:ready {stamp} granule=4096 status=brought_up ok"
            good = dict(returncode=0, timed_out=False, unreached=False, held_ms=0,
                        slot_lines=[verified, selected], proc_lines=[exited],
                        marker_lines=[ready], console=console, argv=["PRIVATE"] + (["-icount", tier.CHILD_CLOCK] if child else []))

            def prepare(tool, image, sample, *args, elf=elf, digest=digest, **kwargs):
                sample.update(root="/PRIVATE", program_sha256=digest)
                guest = mock.Mock(linux=elf, before=b"disk")
                guest.image.read_bytes.return_value = b"disk"
                return guest

            def observe(change, *, arch=arch, program=program, child=child, good=good, prepare=prepare):
                # The report is written with sorted keys. Console order belongs to the program.
                counts = tier.counts(arch, {}, rows)
                counts["probe_table"] = dict(sorted(counts["probe_table"].items()))
                event = dict(arch=arch, attempt="trial", case="dev-linux", counts=counts)
                with (mock.patch.object(rel, "prepare_guest", side_effect=prepare),
                      mock.patch.object(frame, "run_qemu_case", return_value=good | change),
                      mock.patch.object(rel, "ext4_place", return_value=slice(None)),
                      mock.patch.object(tier, "written", return_value=b"same file")):
                    result = tier.boot(None, Path(tier.__file__), event, program.elf, 1, child=child,
                                       probes=() if child else tuple(program.table.rows))
                    return result, event

            with self.subTest(arch=arch, child=child, control="complete"):
                data, event = observe({})
                self.assertEqual(data, b"same file")
                self.assertNotIn("PRIVATE", json.dumps(event))
            with self.subTest(arch=arch, child=child, control="QEMU never began"):
                data, event = observe(dict(returncode=1, unreached=True, qemu_said="no such machine", marker_lines=[],
                                           slot_lines=[], proc_lines=[], console=b""))
                self.assertIsNone(data)
                self.assertEqual(event["detail"], "QEMU exit 1: no such machine")
            if child:
                for argv in ([], ["-icount", "wrong"], [*good["argv"], "-icount"], good["argv"] * 2):
                    with self.subTest(arch=arch, argv=argv), self.assertRaisesRegex(ValueError, "child clock"):
                        observe(dict(argv=argv))
            for change in (
                dict(returncode=1), dict(returncode=False), dict(timed_out=True),
                dict(proc_lines=[]), dict(proc_lines=[exited, exited]),
                dict(proc_lines=[exited.replace("status=0", "status=1")]),
                dict(proc_lines=[exited.replace("trial", "another")]),
                dict(slot_lines=[verified, selected.replace(digest, "0" * 64)]),
                dict(marker_lines=[ready, ready]), dict(marker_lines=[ready.replace("trial", "another")]),
                dict(console=console + tier.DONE), dict(console=header + header + body + tier.DONE),
                dict(console=header + body.partition(b"\n")[2] + tier.DONE),
            ):
                with self.subTest(arch=arch, child=child, control=next(iter(change))), self.assertRaises(ValueError):
                    observe(change)

    def test_tier0_observations_belong_to_the_launch(self):
        import test_frm02_e2e as frame
        tier = gate.tier0
        builder, image = Path(frame.__file__), Path(tier.__file__)
        image_id = hashlib.sha256(image.read_bytes()).hexdigest()
        for change, want in ((None, "passed"), ("unbound", "did-not-run"), ("source", "failed"),
                             ("builder", "failed"), ("efi", "failed")):
            started = False

            def source(*paths):
                if change == "unbound":
                    return "unbound"
                return "b" * 40 if started and change == "source" else "a" * 40

            def observe(tool, efi, timeout, rows, program, entry, event):
                nonlocal started
                started = True
                event.update(status="passed", detail="ok", efi_sha256=image_id, problems=[])
                if change in ("builder", "efi"):
                    event[change + "_sha256"] = "b" * 64

            with (self.subTest(change=change),
                  mock.patch.object(frame, "current_git_tree", side_effect=source),
                  mock.patch.object(tier, "check_table", side_effect=observe)):
                report = tier.run(builder, {"x86_64": image}, 1)
                self.assertEqual(started, change != "unbound")
                self.assertEqual(report["status"], want)
                self.assertEqual(report["events"][0]["status"], want)

        for problem, want in ((FileNotFoundError("PRIVATE"), "did-not-run"), (ValueError("PRIVATE"), "failed")):
            with (self.subTest(problem=type(problem)),
                  mock.patch.object(frame, "current_git_tree", return_value="a" * 40),
                  mock.patch.object(tier, "reference", side_effect=problem),
                  mock.patch.object(tier, "check_table") as launch):
                report = tier.run(builder, {"x86_64": image, "aarch64": image}, 1)
                launch.assert_not_called()
                self.assertEqual(report["status"], want)
                self.assertNotIn("PRIVATE", json.dumps(report))
                self.assertEqual([event["status"] for event in report["events"]], [want, want])
                for event in report["events"]:
                    self.assertGreater(event["counts"]["calls"], 0)
                    self.assertEqual(event["counts"]["rows_as_linux"], 0)


    def test_linux_observation_files_reject_ambiguous_fields(self):
        import test_gft07_e2e as net
        tier = gate.tier0
        # Repeating a field with the right value last used to let one
        # observation replace another without changing any comparison.
        inputs = (
            (tier.REFERENCE, tier.reference, '"kernel"', '"other"'),
            ("registries/linux_abi_layouts.json", lambda: tier.serial_buffers("x86_64"), '"console"', '""'),
            ("registries/linux_abi_constants.json", lambda: net.model_inputs("half", "fos-75pq"), '"POLLIN"', "0"),
        )
        for path, read, name, earlier in inputs:
            text = (gate.ROOT / path).read_text()
            self.assertIn(name + ":", text)
            expected = read()
            for problem, bad in (
                ("duplicate field", text.replace(name + ":", name + ":" + earlier + "," + name + ":", 1)),
                ("duplicate arch", text.replace("{", '{"aarch64":{},', 1)),
                ("extra arch", text.replace("{", '{"unknown":{},', 1)),
                ("NaN", text.replace(name + ":", '"unobserved":NaN,' + name + ":", 1)),
                ("float", text.replace(name + ":", '"unobserved":1.0,' + name + ":", 1)),
            ):
                with (self.subTest(path=path, problem=problem),
                      mock.patch.object(Path, "read_text", return_value=bad),
                      mock.patch.object(Path, "read_bytes", return_value=bad.encode()),
                      self.assertRaises(ValueError)):
                    read()
            self.assertEqual(read(), expected)

        # POLLIN happens to compare equal to True. It is an integer on both targets.
        bits = json.loads((gate.ROOT / "registries/linux_abi_constants.json").read_bytes())
        bits["aarch64"]["poll"]["POLLIN"] = True
        with mock.patch.object(Path, "read_bytes", return_value=json.dumps(bits).encode()), self.assertRaises(ValueError):
            net.model_inputs("half", "fos-75pq")

    def test_tier0_requires_text_for_the_recorded_applet_and_its_tools(self):
        tier = gate.tier0
        record = tier.reference()
        image = Path(tier.__file__)
        for field, value in (("file", 1), ("kernel", True), ("strace", 612), ("kernel", " "), ("strace", "\n")):
            changed = copy.deepcopy(record)
            for entry in changed.values():
                entry["busybox"][field] = value
            with (self.subTest(field=field, value=value),
                  mock.patch.object(tier, "reference", return_value=changed),
                  mock.patch.object(tier, "source_tree", return_value="a" * 40),
                  mock.patch.object(tier, "boot", return_value=None) as launch):
                report = tier.run(image, dict.fromkeys(tier.ARCHES, image), 1)
                launch.assert_not_called()
                self.assertEqual([e["arch"] for e in report["events"]], list(tier.ARCHES))
                for event in report["events"]:
                    self.assertEqual(event["status"], "failed")
                    self.assertTrue(event["detail"].startswith("BusyBox reference:"))
                    self.assertGreater(event["counts"]["calls"], 0)
                    self.assertEqual(event["counts"]["rows_as_linux"], 0)

    def test_tier0_relations_compare_raw_words_before_normalizing(self):
        tier = gate.tier0
        for arch, entry in tier.reference().items():
            program = tier.build(arch, tier.registry())
            for name in ("getpid", "getppid", "gettid", "set_tid_address", "wait4", "brk"):
                calls, buffers = program.table.rows[name]
                memory = self.blank_probe_results(program)
                results, outputs = entry["rows"][name]
                for call, value in zip(calls, results, strict=True):
                    struct.pack_into("<q", memory, call.at + tier.RESULT - tier.TABLE_AT, value)
                for blob, data in zip(buffers, outputs, strict=True):
                    at = blob.at - tier.TABLE_AT
                    memory[at:at + len(data) // 2] = bytes.fromhex(data)

                # 1 is the recorded success token. A mismatching PID or address
                # with that value must still fail, including the PID in the pipe.
                if name == "getppid":
                    original, repeated = calls[0], buffers[-1].at
                elif name == "wait4":
                    original, repeated = calls[1], calls[2].at + tier.RESULT
                else:
                    original, repeated = calls[0], calls[-1].at + tier.RESULT
                with self.subTest(arch=arch, name=name):
                    for value in (1, 73):
                        struct.pack_into("<q", memory, original.at + tier.RESULT - tier.TABLE_AT, value)
                        if name == "brk":
                            struct.pack_into("<q", memory, calls[1].at + tier.RESULT - tier.TABLE_AT, value)
                        struct.pack_into("<q", memory, repeated - tier.TABLE_AT, value)
                        self.assertIsNone(tier.compare_guest(program, memory, entry)[0][name])
                    struct.pack_into("<q", memory, repeated - tier.TABLE_AT, 1)
                    self.assertIsNotNone(tier.compare_guest(program, memory, entry)[0][name])

    def test_tier0_reference_rejects_malformed_returns_and_buffers(self):
        tier = gate.tier0
        rows = tier.registry()
        for arch, entry in tier.reference().items():
            program = tier.build(arch, rows)
            table = entry["rows"]
            results, buffers = table["getppid"]
            affinity, masks = table["sched_getaffinity"]
            terminal, settings = table["ioctl:TCGETS"]
            for name, value in (("getpid", [[True, 1], []]), ("getpid", [[1, False], []]),
                                ("getpid", [[1, 2], []]), ("getpid", [[1, 1], [], []]),
                                ("getpid", []), ("getpid", [[1 << 63, 1], []]),
                                ("getpid", [[0, 1], []]), ("getpid", [[-1, 1], []]), ("getpid", [[2, 1], []]),
                                ("sched_getaffinity", [affinity, ["", *masks[1:]]]),
                                ("sched_getaffinity", [affinity, ["02", *masks[1:]]]),
                                ("sched_getaffinity", [affinity, ["0101", *masks[1:]]]),
                                ("ioctl:TCGETS", [terminal, [*settings[:-1], "01"]]),
                                ("ioctl:TCGETS", [terminal, [*settings[:-1], "00" * 63 + "01"]]),
                                ("getppid", [results, buffers[:-1]]),
                                *(("getppid", [results, buffers[:-1] + [bad]])
                                  for bad in (True, "", "02", "0", "01ff", "0100", "xx"))):
                with self.subTest(arch=arch, name=name, value=value):
                    changed = entry | {"rows": table | {name: value}}
                    self.assertIsNotNone(tier.record_defect(arch, program, changed, rows))
            for change in (dict(kernel=True), dict(kernel=""), dict(open=""), dict(open=["getpid", "getpid"])):
                with self.subTest(arch=arch, change=change):
                    self.assertIsNotNone(tier.record_defect(arch, program, entry | change, rows))

    def test_tier0_table_and_its_rule(self):
        """fos-pi7oj: the frozen list is the denominator, a row that breaks and an open one that starts to
        work both fail, and probes that changed no longer fit the Linux record."""
        tier0 = gate.tier0
        self.assertEqual(tier0.argv_sha256(("/data/bin/tier0", "", "x")),
                         hashlib.sha256(b"/data/bin/tier0\0\0x\0").hexdigest())
        for argv in ((), ("", "x"), ("bin", "a\0b")):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                tier0.argv_sha256(argv)
        rows = tier0.registry(gate.ROOT)
        self.assertEqual(tier0.verdict({}, []), ["no rows"])
        self.assertEqual(tier0.verdict({"a": None, "b": "wrong"}, ["b"]), [])
        self.assertEqual(len(tier0.verdict({"a": "wrong", "b": "wrong"}, ["b"])), 1)
        self.assertEqual(len(tier0.verdict({"a": None, "b": None}, ["b"])), 1)
        # Re-recording the static table must leave the independent Linux
        # traces readable by both architecture lanes.
        self.assertEqual(tier0.reference_text(tier0.reference()), (gate.ROOT / tier0.REFERENCE).read_text())
        for arch in tier0.ARCHES:
            entry = tier0.reference()[arch]
            ref = entry["busybox"]
            plan = tier0.applet_plan(arch, entry, rows)
            self.assertEqual(plan["outside_tier0"], ["sendfile", "setgid", "setuid"])
            self.assertIn("getcwd", plan["calls"])
            self.assertEqual(len(plan["calls"]), {"x86_64": 33, "aarch64": 31}[arch])
            self.assertEqual(plan["unseen_tier0"], sorted(set(tier0.tier0_calls(arch, rows)) - set(ref["calls"])))
            self.assertEqual(len(plan["unseen_tier0"]), {"x86_64": 118, "aarch64": 91}[arch])
            with mock.patch.dict(os.environ, FOS_BUSYBOX_DIR="fixtures"), mock.patch.object(Path, "is_file", return_value=True):
                size = tier0.BUSYBOX[arch][0]
                for length in (size - 1, size, size + 1):
                    with mock.patch.object(Path, "open", return_value=io.BytesIO(bytes(length))):
                        with self.assertRaisesRegex(ValueError, "wrong BusyBox fixture"):
                            tier0.applet_program(arch)
            # Even a consistent trace and histogram from a shell which
            # inherited PWD describe a different launch.
            no_cwd = dict(calls={k: v for k, v in ref["calls"].items() if k != "getcwd"},
                          trace=[line.replace("getcwd", "").strip() for line in ref["trace"]])
            for change in (dict(program_sha256="0" * 64), dict(argv_sha256="1" * 64),
                           dict(launch=ref["launch"] | {"env": {"PWD": "/"}}), no_cwd,
                           dict(launch=ref["launch"] | {"cwd": "/data"}),
                           dict(launch=ref["launch"] | {"uid": 0}), dict(launch=ref["launch"] | {"gid": 0}),
                           dict(volume_sha256="0" * 64), dict(volume_sha256="short"),
                           dict(argv=ref["argv"][:-1]), dict(trace=ref["trace"][:-1]),
                           dict(calls={}), dict(calls=ref["calls"] | {"execve": False}),
                           dict(calls=ref["calls"] | {"not_a_call": 1}, trace=[*ref["trace"], "not_a_call"])):
                with self.assertRaises(ValueError):
                    tier0.applet_plan(arch, entry | dict(busybox=ref | change), rows)

            # A real ELF's pages are derived by REL.01. Give Frame fixed
            # facts here, then spoil one input at a time, even when the
            # line from the shell and the signed slot are both still there.
            stamp = f"arch={arch} attempt=a-bb"
            facts = "pages=370 yields=0 status=0 personality=linux ok"
            data = ref["file"].encode("ascii")
            header = f"FOS_CONSOLE:line {stamp} ok\n".encode()
            event = dict(arch=arch, attempt="a-bb", stop="exit", returncode=0, program_sha256=ref["program_sha256"],
                         volume_sha256=ref["volume_sha256"])
            marker = f'FOS_GRAFT:calls {stamp} total=263 outside=0 words={plan["words"]} ok'
            result = dict(slot_lines=[f"FOS_SLOT:verified {stamp} slot=1 generation=1 bootfs=1 file=1 "
                                      "authority=execute init=pinned ok",
                                      f'FOS_SLOT:program {stamp} path=bin/busybox sha256={ref["program_sha256"]} ok'],
                          proc_lines=[f"FOS_PROC:exit {stamp} {facts}"], graft_lines=[marker],
                          console=header + data + tier0.DONE)
            tier0.applet_observation(event.copy(), result, facts, data, plan)
            # EDK2 can print before the guest, including terminal controls.
            firmware = b"\x1b[2JBdsDxe: starting Boot0001\r\n"
            tier0.applet_observation(event.copy(), result | dict(console=firmware + result["console"]),
                                     facts, data, plan)
            for prefix in (header.replace(b"a-bb", b"old"), b"FOS_CONSOLE:truncated\n", b"FOS_BOOT:ready fail\n"):
                with self.subTest(arch=arch, prefix=prefix), self.assertRaises(ValueError):
                    tier0.applet_observation(event.copy(), result | dict(console=prefix + result["console"]),
                                             facts, data, plan)
            for code in (False, 0.0):
                with self.subTest(arch=arch, code=code), self.assertRaises(ValueError):
                    tier0.applet_observation(event | dict(returncode=code), result, facts, data, plan)
            with self.assertRaises(ValueError):
                tier0.applet_observation(event | dict(volume_sha256="c" * 64), result, facts, data, plan)
            bit = next(row[arch + "_nr"] for row in rows["syscalls"] if row["name"] == "execve")
            words = bytearray.fromhex(plan["words"])
            words[bit // 64 * 8 + 7 - bit % 64 // 8] ^= 1 << (bit % 8)
            for change in (dict(slot_lines=result["slot_lines"][:1]), dict(proc_lines=[]),
                           dict(proc_lines=[result["proc_lines"][0].replace("status=0", "status=1")]),
                           dict(graft_lines=[marker.replace(plan["words"], words.hex())]),
                           dict(console=header + result["console"]), dict(console=result["console"] + b"!"),
                           dict(console=header + tier0.DONE)):
                with self.assertRaises(ValueError):
                    tier0.applet_observation(event.copy(), result | change, facts, data, plan)
            with self.assertRaises(ValueError):
                tier0.applet_observation(event.copy(), result, facts, data[:-1], plan)
            with self.assertRaises(ValueError):
                tier0.applet_observation(event | dict(stop="deadline"), result, facts, data, plan)

        for arch in tier0.ARCHES:
            entry = tier0.reference(gate.ROOT)[arch]
            program = tier0.build(arch, rows)
            self.assertIsNone(tier0.record_defect(arch, program, entry, rows))
            calls = tier0.tier0_calls(arch, rows)
            self.assertEqual(len(calls), {"x86_64": 148, "aarch64": 119}[arch])
            whole = {name: None for name in entry["rows"]}
            self.assertEqual(tier0.counts(arch, whole, rows)["calls_as_linux"], len(calls))
            absent = tier0.counts(arch, {}, rows)
            self.assertEqual((absent["calls_as_linux"], absent["rows_as_linux"]), (0, 0))
            self.assertEqual(set(absent["call_table"]), set(calls))
            self.assertEqual(set(absent["probe_table"]), set(whole))
            self.assertEqual(set(absent["call_table"].values()), {"did-not-run"})
            for missing in ("getpid", "mmap:file", "ioctl:FIONREAD", "prctl"):
                partial = {name: value for name, value in whole.items() if name != missing}
                report = tier0.counts(arch, partial, rows)
                self.assertEqual(report["calls_as_linux"], len(calls) - 1)
                self.assertEqual(report["call_table"][missing.partition(":")[0]], "did-not-run")
                self.assertEqual(report["probe_table"][missing], "did-not-run")
            partial = {"mmap:file": "wrong", "path:/dev/null": "wrong"}
            self.assertEqual(tier0.counts(arch, partial, rows)["call_table"]["mmap"], "failed")
            # Replace a call on both ISAs without changing the denominator.
            swapped = [row | {"target_tier": 1} if row["name"] == "getpid" else
                       row | {"target_tier": 0} if row["name"] == "sendfile" else row for row in rows["syscalls"]]
            candidate = rows | {"syscalls": swapped}
            self.assertEqual(len(tier0.tier0_calls(arch, candidate)), len(calls))
            self.assertEqual(tier0.record_defect(arch, program, entry, candidate), f"changed Tier 0 list on {arch}")
            # A call counts only if all of its rows are right, and a path is not a call.
            for name, lost in (("mmap:file", 1), ("ioctl:FIONREAD", 1), ("path:/dev/null", 0)):
                found = tier0.counts(arch, whole | {name: "wrong"}, rows)
                self.assertEqual((found["calls_as_linux"], found["rows_as_linux"]), (len(calls) - lost, len(whole) - 1))
            # Without a probe, with another one, or with an open row that does not exist, nothing is judged.
            for damaged, record in (
                (tier0.build(arch, rows, leave_out="getpid"), entry),
                (program._replace(elf=program.elf[:-1] + b"\1"), entry),
                (program, entry | dict(open=["getpit"])),
                (program, entry | dict(rows={name: row for name, row in entry["rows"].items() if name != "getpid"})),
            ):
                self.assertIsNotNone(tier0.record_defect(arch, damaged, record, rows))
            self.assertIsNotNone(tier0.record_defect(arch, program, entry, {"syscalls": []}))
            # fos-pi9y. The Linux recorder can use a different terminal. Its mask
            # must not hide a wrong byte on the guest's known serial line.
            measured = json.loads((gate.ROOT / "registries/linux_abi_layouts.json").read_bytes())[arch]
            settings = bytes.fromhex(measured["console"])
            memory = self.blank_probe_results(program)
            positions = {}
            for name in ("ioctl:TCGETS", "ioctl:TIOCGWINSZ"):
                calls, outputs = program.table.rows[name]
                for call, value in zip(calls, entry["rows"][name][0], strict=True):
                    struct.pack_into("<q", memory, call.at + tier0.RESULT - tier0.TABLE_AT, value)
                positions[name] = outputs[1].at - tier0.TABLE_AT
            start = positions["ioctl:TCGETS"]
            memory[start:start + len(settings)] = settings
            found, hashes = tier0.compare_guest(program, memory, entry)
            self.assertEqual(hashes, tier0.planned(arch)["console_sha256"])
            for name, start in positions.items():
                self.assertIsNone(found[name])
                for offset in (0, 2, 12, 63):
                    changed = memory.copy()
                    changed[start + offset] ^= 1
                    wrong, observed = tier0.compare_guest(program, changed, entry)
                    self.assertIn(f"serial byte {offset} ", wrong[name])
                    self.assertNotEqual(observed[name], hashes[name])
                    self.assertEqual({row for row in found if found[row] != wrong[row]}, {name})
                    self.assertTrue(tier0.verdict({name: wrong[name]}, []))
                # Return status and the failed read on the regular file still count.
                calls, outputs = program.table.rows[name]
                for at in (calls[-1].at + tier0.RESULT, outputs[0].at):
                    changed = memory.copy()
                    changed[at - tier0.TABLE_AT] ^= 1
                    wrong, observed = tier0.compare_guest(program, changed, entry)
                    self.assertIsNotNone(wrong[name])
                    self.assertEqual(observed, hashes)
            # What a program says that made no call at all is not taken for Linux.
            silent = tier0.answers(program, bytes(program.end - tier0.TABLE_AT))
            quiet = [name for name, row in program.table.rows.items()
                     if tier0.difference(row, entry["rows"][name], silent[name]) is None]
            self.assertLess(len(quiet), len(whole) // 10, quiet)
            with self.assertRaises(ValueError):
                tier0.answers(program, bytes(8))
            # One other result and one other byte are both seen.
            name, row = next((n, r) for n, r in program.table.rows.items() if entry["rows"][n][1] and entry["rows"][n][1][0])
            results, buffers = entry["rows"][name]
            self.assertIsNone(tier0.difference(row, [results, buffers], [results, buffers]))
            self.assertIn("call 1", tier0.difference(row, [results, buffers], [[results[0] + 1, *results[1:]], buffers]))
            flipped = f"{int(buffers[0][:2], 16) ^ 1:02x}" + buffers[0][2:]
            self.assertIn("buffer 1 at 0", tier0.difference(row, [results, buffers], [results, [flipped, *buffers[1:]]]))

    def test_tier0_has_no_verdict_on_a_guest_whose_disk_the_host_held(self):
        """fos-viy14: for each of the three disks. The time comes from the run of QEMU, through the real `boot`."""
        import test_frm02_e2e as frame
        import test_rel01_e2e as rel

        tier0, here = gate.tier0, Path(__file__)
        stopped, held = "the program stopped in read", "the host held a disk request for 31.0 s"
        good, late, wrong, slow = (None, 0), (None, 31_000), (stopped, 30_000), (stopped, 31_000)
        crashed = (*slow, -11)
        for table, problems, child, busybox, expect, detail in (
            (slow, [], good, good, ("did-not-run", None, None), held),
            (wrong, [], good, good, ("failed", None, None), stopped),
            (crashed, [], good, good, ("failed", None, None), stopped),
            (late, ["getpid"], good, good, ("did-not-run", "passed", "passed"), held),
            ((None, 30_000), ["getpid"], good, good, ("failed", "passed", "passed"), "getpid"),
            (good, [], slow, good, ("did-not-run", "did-not-run", "passed"), held),
            (good, [], wrong, good, ("failed", "failed", "passed"), f"wait4 usage: {stopped}"),
            (good, [], good, slow, ("did-not-run", "passed", "did-not-run"), held),
            (good, [], good, wrong, ("failed", "passed", "failed"), f"BusyBox: {stopped}"),
            # What another disk shows still counts, and is what the report names.
            (late, ["getpid"], wrong, good, ("failed", "failed", "passed"), f"wait4 usage: {stopped}"),
            (good, ["getpid"], slow, good, ("failed", "did-not-run", "passed"), "getpid"),
            # A right answer stays right however long the host took.
            (late, [], late, late, ("passed", "passed", "passed"), "ok"),
        ):
            def guest(_tool, efi, sample, elf, _timeout, _launch, extra, _done, volume):
                why, sample["held_ms"], *code = busybox if volume is not None else child if extra else table
                sample["returncode"] = code[0] if code else 0
                sample.update(efi_sha256=hashlib.sha256(efi.read_bytes()).hexdigest(),
                              program_sha256=hashlib.sha256(elf).hexdigest())
                if why is not None:
                    raise ValueError(why)
                return b"", b"", {"argv": extra}

            def applet(event, *_rest):
                event["applet_lines"] = []

            with (self.subTest(table=table, problems=problems, child=child, busybox=busybox),
                  mock.patch.object(frame, "current_git_tree", return_value="1" * 40),
                  mock.patch.object(rel, "ext4_place", return_value=slice(0)),
                  mock.patch.object(rel, "program_facts", return_value=""),
                  mock.patch.object(gate.frame, "child_cpu"),
                  mock.patch.multiple(tier0, signed_guest=guest, applet_program=lambda _arch: b"elf",
                                      written=lambda _volume: b"", probe_observation=mock.DEFAULT,
                                      applet_observation=applet, child_times=mock.DEFAULT,
                                      compare_guest=lambda *_rest: ({}, ""), verdict=lambda *_rest: list(problems))):
                [event] = tier0.run(here, {"x86_64": here}, 1.0)["events"]
                self.assertEqual((event["status"], *(event.get(key, {}).get("status") for key in ("child", "busybox"))), expect)
                self.assertTrue(event["detail"].startswith(detail), event["detail"])

    def test_network_and_lifetime_guests_have_no_verdict_on_a_held_disk(self):
        """fos-viy14, for the harnesses that start the same signed guest themselves."""
        import test_frm02_e2e as frame
        import test_gft03_e2e as lifetime
        import test_gft07_e2e as network

        here = Path(__file__)
        for harness, cases in ((lifetime, 1), (network, 6)):
            for held_ms, changed, expect in ((31_000, False, (2, 0, cases)), (30_000, False, (1, cases, 0)),
                                             # No slow disk explains that the files are not those of this tree.
                                             (31_000, True, (1, cases, 0))):
                def guest(_tool, _efi, sample, *_rest, **_options):
                    sample["held_ms"] = held_ms
                    raise ValueError("PRIVATE")

                def ran(*args):
                    next(arg for arg in args if isinstance(arg, dict))["held_ms"] = held_ms

                whole = mock.patch.multiple(harness, **{
                    name: mock.Mock(side_effect=ran) for name in (("run_lifetime", "check_lifetime_terminal") if harness is lifetime
                                                                  else ("client_case", "check_terminal"))})
                out = io.StringIO()
                with (self.subTest(harness=harness.__name__, held_ms=held_ms, changed=changed),
                      whole if changed else contextlib.nullcontext(),
                      mock.patch.object(gate.tier0.NativeInputs, "matches", return_value=False),
                      mock.patch.object(frame, "current_git_tree", return_value="1" * 40),
                      mock.patch.object(gate.tier0, "signed_guest", side_effect=guest),
                      mock.patch.object(gate.tier0, "applet_program", return_value=b"elf"),
                      mock.patch.object(sys, "stdout", out)):
                    status = harness.native(here, {"x86_64": here}, 1)
                report = json.loads(out.getvalue())
                self.assertEqual((status, report["cases_failed"], report["cases_missing"]), expect)
                self.assertEqual({row["first_divergence"].startswith("the host held a disk") for row in report["events"]},
                                 {held_ms > 30_000 and not changed})
                self.assertEqual({"changed during observation" in row["first_divergence"] for row in report["events"]}, {changed})
                self.assertNotIn("PRIVATE", out.getvalue())

    def test_a_signed_guest_answers_only_for_its_own_disk(self):
        """fos-viy14: what goes into the record is what QEMU's own trace said of this start, not how long the guest ran,
        and not what the disk took at an earlier start."""
        import test_frm02_e2e as frame
        import test_rel01_e2e as rel

        wrote = b"disk"

        def guest(_arch, _machine, _qemu, _firmware, disk, *_rest, **_options):
            disk.write_bytes(wrote)
            return dict(argv=[], returncode=None, timed_out=True, stop="quiet", unreached=False, qemu_said="", held_ms=7,
                        elapsed_ms=99_000, marker_lines=[], slot_lines=[], judged=dict(stages_passed=[]), console=None)

        with tempfile.TemporaryDirectory() as home:
            image = Path(home) / "guest.img"
            image.write_bytes(b"disk")
            made = rel.PreparedGuest("qemu", "fw.fd", "q35", "max", (), image, b"", b"disk", b"elf", lambda *_: None)
            with (mock.patch.object(rel, "prepare_guest", return_value=made), mock.patch.object(rel, "audit_log", return_value=[]),
                  mock.patch.object(rel, "linux_observer", return_value=None), mock.patch.object(rel, "tcp_args", return_value=[]),
                  mock.patch.object(rel, "audited", return_value=b"disk"),
                  mock.patch.multiple(frame, run_qemu_case=guest, disk_facts=mock.Mock(return_value=None),
                                      data_volume=mock.Mock(return_value=None), safe_scratch_base=mock.Mock(return_value=Path(home)))):
                # Only a guest without a program of its own has one right disk.
                for wrote, case, mode, spoiled in ((b"dusk", "clean-1", "pass", True), (b"dusk", "raw-missing", "refuse", True),
                                                   (b"dusk", "dev-linux-files", "program", False), (b"disk", "clean-1", "pass", False)):
                    event = dict(arch="x86_64", attempt="one", case=case, mode=mode, program_sha256="a")
                    with self.subTest(case=case, wrote=wrote), self.assertRaisesRegex(ValueError, "guest deadline: serial fell silent"):
                        rel.boot_generated(image, b"efi", event, "canary")
                    self.assertEqual((event["held_ms"], event["spoiled"]), (7, spoiled))
                event.update(held_ms=31_000, case="dev-linux", mode="program")
                with self.assertRaisesRegex(ValueError, "second start"):
                    rel.boot_again(event, made, (), [], 1.0)
                self.assertEqual((event["held_ms"], event["boot1_held_ms"]), (7, 31_000))
                sample = dict(arch="x86_64", attempt="one", case="table")
                with self.assertRaises(gate.tier0.GuestStopped):
                    gate.tier0.signed_guest(image, image, sample, b"elf", 1.0, None, [], b"done", None)
                self.assertEqual(sample["held_ms"], 7)

    def test_rel01_program_selection_and_guest_denominator(self):
        """fos-g7zzo. Inspect the CLI dispatch without executing or crediting any workload."""
        import io
        import test_frm02_e2e as frame
        import test_rel01_e2e as rel

        # Distinct, existing paths stand in for the files. Stop before any builder or QEMU call.
        x86, arm = Path(rel.__file__), Path(frame.__file__)
        pair = ["--efi-x86_64", str(x86), "--efi-aarch64", str(arm)]
        one = ["--arch", "aarch64", "--efi", str(arm)]
        px, pa = ["--program-x86_64", str(x86)], ["--program-aarch64", str(arm)]
        common = ["--program", str(arm)]
        plan = (*rel.GUEST_CASES, *rel.DEV_ROOT_CASES, *rel.PROGRAM_CASES)

        def dispatch(flags, expected):
            stdout = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["rel01", "--bin", str(x86), *flags]),
                mock.patch.object(sys, "stdout", stdout),
                mock.patch.object(sys, "stderr", io.StringIO()),
                mock.patch.dict(os.environ, {"FOS_FRAME_RUN": ""}),
                mock.patch.object(frame, "current_git_tree", return_value="1" * 40),
                mock.patch.object(rel, "planned_cases", return_value=plan),
                mock.patch.object(rel, "run_bin", side_effect=FileNotFoundError),
                mock.patch.object(rel, "run_cli_disposable_suite", side_effect=FileNotFoundError),
                mock.patch.object(rel, "boot_generated", side_effect=FileNotFoundError) as boot,
            ):
                if expected is None:
                    with self.assertRaises(SystemExit) as error:
                        rel.main()
                    self.assertEqual(error.exception.code, 2)
                    boot.assert_not_called()
                    return
                self.assertEqual(rel.main(), 2)
            native = json.loads(stdout.getvalue())["native"]
            self.assertEqual((native["status"], native["passed"], native["unrun"]),
                             ("did-not-run", 0, len(expected) * len(plan)))
            actual = [(call.args[2]["arch"], call.args[2]["case"], call.args[5])
                      for call in boot.call_args_list if call.args[2]["case"] in rel.PROGRAM_CASES]
            self.assertEqual(actual, [(arch, case, program) for arch, program in expected.items()
                                      for case in rel.PROGRAM_CASES])

        for flags, expected in (
            (pair + px + pa, {"x86_64": x86, "aarch64": arm}),
            (pair + pa, {"x86_64": None, "aarch64": arm}),
            (pair + px, {"x86_64": x86, "aarch64": None}),
            (pair + px + ["--program-aarch64", str(arm.parent)], {"x86_64": x86, "aarch64": None}),
            (pair, {"x86_64": None, "aarch64": None}),
            (one + common, {"aarch64": arm}),
            (one + px, None), (pair + common, None), (pa, None), (common, None),
        ):
            with self.subTest(flags=flags):
                dispatch(flags, expected)

        with self.assertRaises(ValueError):
            rel.run_guests(x86, {"arm": arm}, "unsupported", "test")
        with self.assertRaises(ValueError):
            rel.run_guests(x86, {"x86_64": x86}, "mismatch", "test", programs={"aarch64": arm})

        # A passed case removes its scratch; a failed or unrun case keeps it for replay.
        with tempfile.TemporaryDirectory() as scratch:
            # fos-viy14: a wrong end has no verdict if the host held the disk for too long.
            outcomes = {"clean-1": ("passed", 31_000), "clean-2": (ValueError("diverged"), 30_000),
                        "journal-mac": (FileNotFoundError("no firmware"), None), "raw-missing": (ValueError("diverged"), 31_000),
                        "raw-payload": (ValueError("diverged"), 31_000), "dev-root": (ValueError("crashed"), 31_000)}

            def boot(_bin, _efi, event, *_rest):
                root = Path(scratch) / event["case"]
                root.mkdir()
                (root / "guest.img").write_bytes(b"disk")
                event["root"] = str(root)
                outcome, event["held_ms"] = outcomes[event["case"]]
                event.update(spoiled=event["case"] == "raw-payload", returncode=-11 if event["case"] == "dev-root" else 0)
                if isinstance(outcome, Exception):
                    raise outcome
                event["status"] = outcome

            with (mock.patch.object(rel, "planned_cases", return_value=tuple(outcomes)),
                  mock.patch.object(rel, "boot_generated", side_effect=boot)):
                native = rel.run_guests(x86, {"x86_64": x86}, "scratch", "test")
            self.assertEqual([row["status"] for row in native["events"]],
                             ["passed", "failed", "did-not-run", "did-not-run", "failed", "failed"])
            self.assertEqual(native["events"][3]["detail"],
                             "the host held a disk request for 31.0 s, the kernel waits 30 s: diverged")
            self.assertEqual(sorted(p.name for p in Path(scratch).iterdir()), ["clean-2", "dev-root", "journal-mac", "raw-missing", "raw-payload"])

        for arches, status in (
            ((), "did-not-run"), (("arm",), "failed"), (("aarch64", "aarch64"), "failed"),
            (("x86_64",), "passed"), (("aarch64",), "passed"), (("x86_64", "aarch64"), "passed"),
        ):
            with self.subTest(arches=arches):
                rows = [dict(arch=arch, case=case, status="passed")
                        for arch in arches for case in rel.planned_cases()]
                self.assertEqual(rel.guest_verdict(rows, arches)["status"], status)
                if status == "passed":
                    self.assertEqual(rel.guest_verdict(rows + rows[:1], arches)["status"], "failed")
                    self.assertEqual(rel.guest_verdict(rows[:-1], arches)["status"], "failed")

    def lifetime_table(self, program, expected, pid):
        import test_tier0_e2e as tier

        raw = bytearray(program.elf[-(program.end - tier.TABLE_AT):])

        def put(at, value):
            start = at - tier.TABLE_AT
            raw[start:start + len(value)] = value

        for name, (calls, buffers) in program.table.rows.items():
            returns, fields = expected[name]
            for rec, value in zip(calls, returns, strict=True):
                if rec.name in ("clone", "wait4"):
                    value = pid
                put(rec.at + tier.RESULT, struct.pack("<q", value))
            for blob, value in zip(buffers, fields, strict=True):
                put(blob.at, bytes.fromhex(value).ljust(blob.size, b"\0"))
        pipes = [rec for rec in program.table.main if rec.name == "pipe2"]
        for rec, pair in zip(pipes, [(3, 4), (5, 6)], strict=True):
            put(rec.args[0].target.at, struct.pack("<II", *pair))
        output, = (rec for rec in program.table.main if rec.name == "openat")
        put(output.at + tier.RESULT, struct.pack("<q", 3))
        return raw

    def test_gft03_lifetime_checks_every_observation_and_the_rest_of_the_table(self):
        import test_gft03_e2e as graft
        import test_tier0_e2e as tier

        for arch in ("x86_64", "aarch64"):
            program, expected, _ = graft.lifetime_inputs(arch)
            with self.subTest(arch=arch):
                raw = self.lifetime_table(program, expected, 73)
                verified = graft.check_lifetime_answers(program, expected, raw)
                self.assertEqual((verified["returns"], verified["buffers"], verified["file_bytes"]),
                                 (64, 56, 21824))
                self.assertEqual(verified["table_sha256"], graft.LINUX_LIFETIME[arch][5])
                self.assertEqual(verified["answers_sha256"], graft.LINUX_LIFETIME[arch][4])
                bad = self.lifetime_table(program, expected, 1)
                with self.assertRaisesRegex(graft.LifetimeMismatch, "PID"):
                    graft.check_lifetime_answers(program, expected, bad)
                with self.assertRaises(ValueError):
                    graft.check_lifetime_answers(program, expected, raw[:-1])
                for name, (calls, buffers) in program.table.rows.items():
                    for index, at in enumerate([r.at + tier.RESULT for r in calls] + [b.at for b in buffers]):
                        with self.subTest(row=name, field=index):
                            bad = raw.copy()
                            bad[at - tier.TABLE_AT] ^= 0x10
                            with self.assertRaises(graft.LifetimeMismatch):
                                graft.check_lifetime_answers(program, expected, bad)
                # A changed syscall number does not change the decoder's
                # projected answers. The full Linux table must still catch it.
                raw[0] ^= 1
                self.assertEqual(tier.answers(program, raw), expected)
                with self.assertRaisesRegex(graft.LifetimeMismatch, "table"):
                    graft.check_lifetime_answers(program, expected, raw)

    def test_gft03_native_refuses_missing_boot_evidence_and_redacts_failures(self):
        import test_frm02_e2e as frame
        import test_gft03_e2e as graft

        def exercise(fault, tree="2" * 40):
            said = io.StringIO()
            with (mock.patch.object(frame, "current_git_tree", return_value=tree),
                  mock.patch.object(graft, "run_lifetime", side_effect=fault, return_value=None) as ran,
                  mock.patch.object(sys, "stdout", said)):
                code = graft.native(Path("/private/token"), {"x86_64": None, "aarch64": None}, 300)
            self.assertNotIn("/private", said.getvalue())
            self.assertEqual(ran.call_count, 0 if tree == "unbound" else 2)
            report = json.loads(said.getvalue())
            self.assertEqual((report["cases_passed"], report["cases_total"], report["evidence_class"]),
                             (0, 2, "Native"))
            self.assertTrue(all(e["first_divergence"] for e in report["events"]))
            return code, report["cases_failed"], report["cases_missing"]

        self.assertEqual(exercise(None, "unbound"), (2, 0, 2))
        self.assertEqual(exercise(None), (1, 2, 0))
        self.assertEqual(exercise(FileNotFoundError("/private/file")), (2, 0, 2))
        self.assertEqual(exercise([ValueError("/private/marker"), subprocess.TimeoutExpired("/private", 1)]),
                         (1, 1, 1))

    def test_gft03_lifetime_needs_receipts_from_the_same_architecture(self):
        import test_gft03_e2e as graft
        import test_tier0_e2e as tier

        for arch, (elf, volume, a, b, answers, table) in graft.LINUX_LIFETIME.items():
            row = dict(arch=arch, launch="bin/tier0", program_sha256=elf, volume_sha256=volume,
                       host_checks=["reject-missing-pin", "repeat-build", "verify", "reject-wrong-pin",
                                    "reject-changed-esp", "verify-after-shutdown"],
                       stop="exit", returncode=0, console_sha256=hashlib.sha256(tier.DONE).hexdigest(),
                       linux_raw_sha256=[a, b], linux_answers_sha256=answers, answers_sha256=answers,
                       linux_table_sha256=table, table_sha256=table,
                       file_bytes=21824, audit_count=1, returns=64, buffers=56)
            for name in ("efi", "builder", "firmware", "vars_template", "selector", "before", "after", "file"):
                row[name + "_sha256"] = hashlib.sha256(name.encode()).hexdigest()
            row["expected_disk_sha256"] = row["after_sha256"]
            graft.check_lifetime_terminal(arch, row)

            # A replacement between the inventory and this boot can
            # agree with its own terminal and still be the wrong input.
            for changed in (None, "builder", "efi"):
                started = False

                def observe(tool, efi, event, timeout):
                    nonlocal started
                    started = True
                    event.update(row)

                def binary(path):
                    if path.name == changed and not started:
                        return "e" * 64
                    return row[path.name + "_sha256"]

                out = io.StringIO()
                with (self.subTest(arch=arch, changed=changed),
                      mock.patch.object(tier, "source_tree", return_value="a" * 40),
                      mock.patch.object(tier, "binary_digest", side_effect=binary),
                      mock.patch.object(graft, "run_lifetime", side_effect=observe),
                      mock.patch.object(sys, "stdout", out)):
                    status = graft.native(Path("builder"), {arch: Path("efi")}, 1)
                    self.assertEqual(status, int(changed is not None))
                    self.assertEqual(json.loads(out.getvalue())["cases_failed"], status)

            for key in row:
                bad = row.copy()
                del bad[key]
                with self.subTest(arch=arch, key=key), self.assertRaises(graft.LifetimeMismatch):
                    graft.check_lifetime_terminal(arch, bad)
            for wrong in ({"audit_count": True}, {"returncode": False}, {"table_sha256": "a" * 64},
                          {"console_sha256": "d" * 64}, {"host_checks": list(reversed(row["host_checks"]))}):
                with self.assertRaises(graft.LifetimeMismatch):
                    graft.check_lifetime_terminal(arch, row | wrong)
            with self.assertRaises(graft.LifetimeMismatch):
                graft.check_lifetime_terminal("x86_64" if arch == "aarch64" else "aarch64", row)

    def gft03_model(self, fault="", tree="2" * 40):
        import test_frm02_e2e as frame
        import test_gft03_e2e as graft

        answers = {
            "fos-kbxa": dict(enosys_returned=True, gap_recorded_x86=True, gap_recorded_arm=True),
            "fos-6nzp": dict(surviving_children=1, pipe_usable_after_leader_exit=True, eof_after_final_close=True),
            "fos-8sgz": dict(fd_reused_exact=True, stale_readiness_blocked=True),
            "fos-onbj": dict(discarded_refaulted_zero=True, neighbor_untouched=True),
            "fos-tak1": dict(stage1_reaped_once=True, stage2_reaped_once=True, second_wait_echild=True),
            "fos-m9w0": dict(eintr_returned=True, remaining_ms=380, frame_restored=True),
            "fos-pi9y": dict(tcgets_ok=True, winsize_ok=True, non_tty_enotty=True,
                            pure_linux_refused=True, hybrid_admitted=True),
            "fos-0wt7": dict(posix_dropped_on_dup_close=True, ofd_survived_dup_close=True,
                            ofd_dropped_on_final_close=True, nested_hup_propagated=True),
        }
        calls = Counter()

        def child(cmd, **kwargs):
            self.assertEqual(cmd[1], "gft03")
            case = cmd[-1]
            unit = "-".join(case.split("-")[:2])
            calls[unit] += 1
            row = dict(case=case, unit=unit, status="passed", **answers[unit])
            err = b""
            if unit == "fos-6nzp" and fault == "bool":
                row["surviving_children"] = True
            if unit == "fos-0wt7":
                if fault == "int":
                    row["nested_hup_propagated"] = 1
                if fault == "extra":
                    row["unknown"] = "/private/child"
                if fault == "missing":
                    del row["ofd_survived_dup_close"]
                if calls[unit] == 2:
                    if fault == "stderr":
                        err = b"/private/child"
                    if fault == "masked":
                        row["ofd_dropped_on_final_close"] = False
                    if fault == "leak":
                        err = kwargs["env"]["FOS_GFT03_CANARY"].encode()
                    if fault == "timeout":
                        raise subprocess.TimeoutExpired(cmd, 1, output=b"/private/child")
            data = json.dumps(row).encode()
            if unit == "fos-m9w0" and fault == "duplicate":
                data = b'{"remaining_ms":0,' + data[1:]
            return subprocess.CompletedProcess(cmd, 0, data, err)

        output = io.StringIO()
        with (mock.patch.object(frame, "current_git_tree", return_value=tree),
              mock.patch.object(graft.subprocess, "run", side_effect=child),
              mock.patch.object(sys, "argv", ["gft03", "--bin", sys.executable]),
              mock.patch.object(sys, "stdout", output)):
            code = graft.main()
        self.assertNotIn("CANARY_GFT03", output.getvalue())
        self.assertNotIn("/private/child", output.getvalue())
        return code, json.loads(output.getvalue()), calls

    def test_gft03_simulated_needs_all_eight_typed_results_twice(self):
        code, report, calls = self.gft03_model()
        self.assertEqual((code, report["cases_passed"], len(calls)), (0, 8, 8))
        self.assertEqual(set(calls.values()), {2})
        self.assertEqual(report["tree"], "2" * 40)
        for i, row in enumerate(report["events"], 1):
            self.assertEqual((row["step"], row["status"], row["evidence_class"]), (i, "passed", "Simulated"))
            self.assertEqual([a["attempt"] for a in row["attempts"]], [1, 2])
            self.assertEqual(row["verified"], row["expected"])
        for bad in ("missing", "masked", "leak"):
            with self.subTest(bad=bad):
                code, report, _ = self.gft03_model(bad)
                self.assertEqual((code, report["cases_passed"], report["cases_failed"]), (1, 7, 1))

    def test_gft03_simulated_rejects_self_consistent_corruptions(self):
        for fault in ("bool", "int", "duplicate", "extra", "stderr"):
            with self.subTest(fault=fault):
                code, _, _ = self.gft03_model(fault)
                self.assertEqual(code, 1)

    def test_gft03_simulated_missing_is_distinct_from_a_mismatch(self):
        code, report, calls = self.gft03_model(tree="unbound")
        self.assertEqual((code, calls, report["cases_missing"]), (2, {}, 8))
        code, report, _ = self.gft03_model("timeout")
        self.assertEqual((code, report["cases_passed"], report["cases_missing"]), (2, 7, 1))
        self.assertEqual(report["events"][-1]["first_divergence"], "timeout")

    def gft07_model(self, mutation=None, missing=False, tree="2" * 40):
        import test_frm02_e2e as frame
        import test_gft07_e2e as net

        # Expectations from the live Linux loopback fixture, independent
        # of the region binary and of the decoder under test.
        rows = (
            dict(status="passed", case="fos-75pq-half-close-unread-bytes-byte-order-eof-and-readiness",
                 unit="fos-75pq", network_byte_order_exact=True, epipe_after_shut_wr=True,
                 unread_drained_then_eof=True, poll_readiness_exact=True,
                 poll_masks=[5, 5, 8213, 8213], reads=[3, 11, 0]),
            dict(status="passed", case="fos-p3cu-fragmented-tcp-echo-and-http-fetch-complete-busybox-output",
                 unit="fos-p3cu", echo_exact=True, http_200_exact=True, truncated_http_rejected=True,
                 exit_status=0, http_exit_status=0, echo_bytes=26, body_bytes=16,
                 echo_fragments=6, http_fragments=7),
        )
        calls = Counter()

        def child(cmd, **kwargs):
            row = next(r for r in rows if r["case"] == cmd[-1])
            calls[cmd[-1]] += 1
            reply = (0, json.dumps(row).encode(), b"")
            if mutation:
                reply = mutation(reply, row["unit"], calls[cmd[-1]], kwargs["env"]["FOS_GFT07_CANARY"])
            return subprocess.CompletedProcess(cmd, *reply)

        output = io.StringIO()
        binary = "/private/child-does-not-exist" if missing else sys.executable
        with (mock.patch.object(frame, "current_git_tree", return_value=tree),
              mock.patch.object(net.subprocess, "run", side_effect=child),
              mock.patch.object(sys, "argv", ["gft07", "--bin", binary]),
              mock.patch.object(sys, "stdout", output)):
            code = net.main()
        self.assertNotIn("CANARY_GFT07", output.getvalue())
        self.assertNotIn("private/child", output.getvalue())
        report = json.loads(output.getvalue())
        self.assertEqual(report["evidence_class"], "Simulated")
        self.assertEqual(report["cases_total"], 2)
        self.assertEqual([e["case"] for e in report["events"]], [r["case"] for r in rows])
        if not missing and tree != "unbound":
            self.assertEqual(calls, {r["case"]: 2 for r in rows})
        else:
            self.assertEqual(calls, {})
        return code, report

    def test_gft07_simulated_requires_typed_results_on_both_runs(self):
        code, report = self.gft07_model()
        self.assertEqual((code, report["cases_passed"]), (0, 2))
        self.assertEqual(report["tree"], "2" * 40)
        self.assertEqual(report["binary_sha256"], hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest())
        for unit, key, value in (
                ("fos-75pq", "network_byte_order_exact", "false"),
                ("fos-75pq", "poll_readiness_exact", 1),
                ("fos-75pq", "poll_masks", [5, 1, 8209, 8209]),
                ("fos-75pq", "reads", [3, 11, False]),
                ("fos-p3cu", "http_200_exact", [True]),
                ("fos-p3cu", "body_bytes", 15),
                ("fos-p3cu", "http_exit_status", 1),
                ("fos-p3cu", "echo_fragments", 0),
                ("fos-p3cu", "exit_status", False),
                ("fos-p3cu", "unknown", True)):
            def alter(reply, current, attempt, canary):
                if current != unit:
                    return reply
                # A false zero paired with a correct integer on the first
                # run also defeats a loose equality check between runs.
                if key == "exit_status" and attempt == 1:
                    return reply
                parsed = json.loads(reply[1])
                parsed[key] = value
                return 0, json.dumps(parsed).encode(), b""

            code, report = self.gft07_model(alter)
            self.assertEqual((code, report["cases_failed"]), (1, 1), key)
            failed = [e["unit"] for e in report["events"] if e["first_divergence"]]
            self.assertEqual(failed, [unit], key)

    def test_gft07_simulated_rejects_duplicate_keys_and_redacts_child_errors(self):
        for variant in ("duplicate", "stderr", "malformed", "canary", "untyped", "exit"):
            def alter(reply, unit, attempt, canary):
                if unit == "fos-p3cu":
                    return reply
                raw = reply[1]
                return {
                    "duplicate": (0, b'{"epipe_after_shut_wr":false,' + raw[1:], b""),
                    "stderr": (0, raw, b"/private/child"),
                    "malformed": (0, b"/private/child", b""),
                    "canary": (0, raw, canary.encode()),
                    "untyped": (0, b"[]", b""),
                    "exit": (7, raw, b"/private/child"),
                }[variant]

            code, report = self.gft07_model(alter)
            self.assertEqual((code, report["cases_failed"]), (1, 1), variant)
            self.assertEqual(report["events"][0]["leaked_canary"], variant == "canary")

    def test_gft07_simulated_preserves_missing_and_failed_cases(self):
        code, report = self.gft07_model(missing=True)
        self.assertEqual((code, report["cases_missing"], report["cases_passed"]), (2, 2, 0))
        code, report = self.gft07_model(tree="unbound")
        self.assertEqual((code, report["cases_missing"], report["cases_passed"]), (2, 2, 0))
        for variant in ("timeout", "launch", "both", "leak"):
            def incomplete(reply, unit, attempt, canary):
                if attempt == 1:
                    return (17, b"", b"") if variant == "both" else reply
                if unit == "fos-p3cu":
                    return reply
                if variant == "launch":
                    raise PermissionError("/private/child")
                partial = canary.encode() if variant == "leak" else b"/private/child"
                raise subprocess.TimeoutExpired("/private/child", 1, output=partial)

            code, report = self.gft07_model(incomplete)
            if variant == "both":
                self.assertEqual((code, report["cases_missing"], report["cases_failed"]), (1, 0, 2))
            elif variant == "leak":
                self.assertEqual((code, report["cases_failed"], report["cases_passed"]), (1, 1, 1))
                self.assertTrue(report["events"][0]["leaked_canary"])
            else:
                self.assertEqual((code, report["cases_missing"], report["cases_passed"]), (2, 1, 1))

    def test_gft07_peer_waits_for_the_entire_upload_and_splits_the_response(self):
        import test_gft07_e2e as net

        def exchange(case, request, code):
            chunks = []
            def send(piece):
                self.assertGreater(len(piece), 0)
                chunks.append(piece)

            self.assertEqual(net.peer(case, io.BytesIO(request).read, send, lambda _: None), code)
            if code:
                self.assertEqual(chunks, [])
            return chunks

        echo = bytes(n % 256 for n in range(70001))
        pieces = exchange("echo", echo, 0)
        self.assertEqual(b"".join(pieces), echo)
        self.assertGreater(len(pieces), 1)
        for wrong in (echo[:-1], echo + b"x"):
            exchange("echo", wrong, 1)
        request = b"GET /chunks HTTP/1.1\r\nHost: 10.0.2.2:7\r\nUser-Agent: Wget\r\nConnection: close\r\n\r\n"
        exchange("fetch", request.replace(b"chunks", b"broken"), 1)
        exchange("short", request[:-1], 1)
        for case, size in (("fetch", 65665), ("short", 65536)):
            chunks = exchange(case, request, 0)
            self.assertFalse(any(b"Content-Length" in chunk for chunk in chunks))
            header, data = b"".join(chunks).split(b"\r\n\r\n", 1)
            self.assertIn(b"Content-Length: 65665", header.split(b"\r\n"))
            self.assertEqual(data, bytes(n % 251 for n in range(size)))

    def test_gft07_accounts_for_each_stream_across_wrap_and_before_half_close(self):
        import test_frm02_e2e as frame
        import test_gft07_e2e as net
        import test_rel01_e2e as rel

        attempt = "gft07-wrap"
        mac = bytes.fromhex(frame.nic_mac(attempt).replace(":", ""))
        peer = bytes.fromhex("52550a000202")
        arp = b"\xff" * 6 + mac + b"\x08\x06" + bytes(24) + b"\x0a\0\x02\x02"

        def segment(guest, seq, flags, data=b"", port=7, ack=0):
            ip, gateway = b"\x0a\0\x02\x0f", b"\x0a\0\x02\x02"
            ends = (49000, port) if guest else (port, 49000)
            number = (seq + (2**32 - 3 if guest else 100)) % 2**32
            tcp = struct.pack(">HHIIBBH", *ends, number, ack, 0x50, flags, 1024) + bytes(4) + data
            addresses = ip + gateway if guest else gateway + ip
            checksum = rel.internet_sum(addresses + struct.pack(">BBH", 0, 6, len(tcp)) + tcp)
            header = b"\x45\0" + struct.pack(">H", 20 + len(tcp)) + bytes(5) + b"\x06\0\0" + addresses
            packet = header[:10] + rel.internet_sum(header) + addresses + tcp[:16] + checksum + tcp[18:]
            return (peer + mac if guest else mac + peer) + b"\x08\0" + packet

        def observe(case, *packets):
            capture = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
            for packet in (arp, *packets):
                capture.extend(struct.pack("<4I", 0, 0, len(packet), len(packet)) + packet)
            event = dict(attempt=attempt)
            net.check_wire(case, event, bytes(capture), b"hello-window\n" if case == "window" else b"abcd")
            return event

        # The guest SYN is at 0xfffffffd, so the byte after its FIN wraps
        # to 3 for this four-byte exchange. The peer SYN is at 100.
        first = segment(True, 0, 2)
        second = segment(False, 0, 18, ack=0xfffffffe)
        a = segment(True, 1, 24, b"ab", ack=101)
        b = segment(True, 3, 24, b"cd", ack=101)
        end = segment(True, 5, 17, ack=101)
        reply = segment(False, 1, 24, b"abc", ack=3)
        tail = segment(False, 4, 17, b"d", ack=3)
        confirm = segment(True, 6, 16, ack=106)
        good = observe("echo", first, second, a, a, b, end, reply, tail, confirm)
        self.assertEqual(good["response_segments"], 2)
        self.assertEqual(observe("deny")["destinations"], ["arp"])
        with self.assertRaises(net.NetworkDivergence):
            observe("deny", first)
        for bad in ((a, a, end, reply, tail), (a, b, reply, end, tail), (a, b, end, reply),
                    (a, b, end, segment(False, 1, 24, b"axc", ack=3), tail), (a, b, end, reply, tail[:-1]),
                    (a, b, end, reply, tail, segment(True, 6, 4)),
                    (a, b, end, reply, tail, segment(True, 0, 2, port=8))):
            with self.assertRaises(net.NetworkDivergence):
                observe("echo", first, second, *bad, confirm)

        # An exact retransmission can follow a lost ACK. It cannot turn
        # one full reply into a fragmented reply, even across a wrap.
        observe("echo", first, second, a, b, end, reply, reply, tail, confirm)
        # Duplicate and delayed ACKs need not advance the stream. A hole
        # disappears when the missing bytes arrive, even out of order.
        duplicate = segment(False, 1, 16, ack=0xfffffffe)
        observe("echo", first, second, b, duplicate, a, end, reply, tail, confirm, confirm)
        entire = segment(False, 1, 24, b"abcd", ack=3)
        fin = segment(False, 5, 17, ack=3)
        for label, packets in (
                ("retransmitted whole reply", (first, second, a, b, end, entire, entire, fin)),
                ("overlap after full reply", (first, second, a, b, end, entire, reply, fin)),
                ("peer SYN without ACK", (first, segment(False, 0, 2), a, b, end, reply, tail)),
                ("payload before SYN-ACK", (first, a, second, b, end, reply, tail)),
                ("no ACK on payload", (first, second, a, b, end, segment(False, 1, 8, b"abc"), tail))):
            with self.subTest(fault=label), self.assertRaises(net.NetworkDivergence):
                observe("echo", *packets, confirm)
        for start in (14 + 10, 14 + 20 + 16):
            damaged = bytearray(tail)
            damaged[start] ^= 1
            with self.subTest(checksum=start), self.assertRaises(net.NetworkDivergence):
                observe("echo", first, second, a, b, end, reply, bytes(damaged), confirm)

        for label, packets in (
                ("wrong SYN-ACK", (segment(False, 0, 18, ack=0xffffffff), a, b, end, reply, tail, confirm)),
                ("ACK before first byte", (second, segment(True, 1, 16, ack=100), a, b, end, reply, tail, confirm)),
                ("ACK across a gap", (second, b, segment(False, 1, 16, ack=2), a, end, reply, tail, confirm)),
                ("ACK of unsent FIN", (second, a, b, segment(False, 1, 16, ack=3), end, reply, tail, confirm)),
                ("echo without seeing EOF", (second, a, b, end, segment(False, 1, 24, b"abc", ack=2), tail, confirm)),
                ("ACK past FIN", (second, a, b, end, reply, tail, segment(True, 6, 16, ack=107))),
                ("ACK of data alone", (second, a, b, end, reply, tail, segment(True, 6, 16, ack=105))),
                ("missing final ACK", (second, a, b, end, reply, tail))):
            with self.subTest(fault=label), self.assertRaises(net.NetworkDivergence):
                observe("echo", first, *packets)

        request = segment(True, 1, 24, net.HTTP[:-1], ack=101)
        final = segment(True, len(net.HTTP), 24, net.HTTP[-1:], ack=101)
        header = b"HTTP/1.1 200 OK\r\nContent-Length: 65665\r\nConnection: close\r\n\r\n"
        received = (0xfffffffe + len(net.HTTP)) % 2**32
        head = segment(False, 1, 24, header, ack=received)
        body = segment(False, len(header) + 1, 17, b"abcd", ack=received)
        finished = segment(True, len(net.HTTP) + 1, 17, ack=101 + len(header) + 5)
        # Last close need not wait for the peer to acknowledge the guest FIN.
        observe("fetch", first, second, request, final, head, body, finished)
        with self.assertRaises(net.NetworkDivergence):
            observe("fetch", first, second, request, head, final, body, finished)
        with self.assertRaises(net.NetworkDivergence):
            early = segment(False, 1, 24, header, ack=received - 1)
            observe("fetch", first, second, request, final, early, body, finished)

        # The actual guest sees one small window. The peer must keep the
        # suffix out until it hears a probe with the previous sequence.
        network = rel.WholeNetwork()
        network.pair = net.WindowEcho(writing=False)
        packets = ()

        def let_peer_see(relative, flags, data=b"", ack=7301):
            nonlocal packets
            item = segment(True, relative, flags, data, ack=ack)
            answers = network.answers(item)
            packets = (*packets, item, *answers)
            return answers

        [opened] = let_peer_see(0, 2, ack=0)
        self.assertEqual(struct.unpack_from(">IIBBH", opened, 38), (7300, 0xfffffffe, 80, 18, 5))
        self.assertEqual(let_peer_see(0, 2, ack=0), [opened])
        with self.assertRaises(net.NetworkDivergence):
            let_peer_see(1, 2, ack=0)
        with self.assertRaises(net.NetworkDivergence):
            network.answers(segment(True, 0, 2, port=8))
        [closed] = let_peer_see(1, 24, b"hello")
        self.assertEqual(struct.unpack_from(">IBBH", closed, 42), (3, 80, 16, 0))
        with self.assertRaises(net.NetworkDivergence):
            let_peer_see(6, 24, b"-")
        self.assertEqual(let_peer_see(6, 16), [])
        [resume] = let_peer_see(5, 16)
        self.assertEqual(struct.unpack_from(">IBBH", resume, 42), (3, 80, 16, 4096))
        [accepted] = let_peer_see(6, 24, b"-window\n")
        self.assertEqual(int.from_bytes(accepted[42:46], "big"), 11)
        [head] = let_peer_see(14, 17)
        self.assertEqual(head[54:59], b"hello")
        self.assertEqual(let_peer_see(15, 16, ack=7305), [])
        [last] = let_peer_see(15, 16, ack=7306)
        self.assertEqual((last[47], last[54:62]), (25, b"-window\n"))
        self.assertEqual(let_peer_see(15, 16, ack=7315), [])
        self.assertTrue(observe("window", *packets)["reopened_after_probe"])
        without_reopening = [packet for packet in packets if packet != resume]
        with self.assertRaises(net.NetworkDivergence):
            observe("window", *without_reopening)

        # A blocked send, unlike the readiness poll above, probes with
        # one byte. A duplicate ACK must not advance the upload.
        network.pair = net.WindowEcho(writing=True)
        packets = ()
        let_peer_see(0, 2, ack=0)
        let_peer_see(1, 24, b"hello")
        for wrong in (b"_", b"-w"):
            with self.assertRaises(net.NetworkDivergence):
                let_peer_see(6, 24, wrong)
        [held] = let_peer_see(6, 24, b"-")
        self.assertEqual(struct.unpack_from(">IBBH", held, 42), (3, 80, 16, 0))
        self.assertEqual(network.pair.heard, b"hello")
        [continued] = let_peer_see(6, 24, b"-")
        self.assertEqual(struct.unpack_from(">IBBH", continued, 42), (4, 80, 16, 4096))
        self.assertEqual(network.pair.heard, b"hello-")
        self.assertEqual(network.answers(segment(True, 6, 24, b"-", ack=7301)), [continued])
        self.assertEqual(network.pair.heard, b"hello-")
        let_peer_see(7, 24, b"window\n")
        let_peer_see(14, 17)
        let_peer_see(15, 16, ack=7306)
        let_peer_see(15, 16, ack=7315)
        self.assertEqual(observe("window", *packets)["write_probes"], 2)
        for missing in (4, 5, 6, 7):
            # Remove either copy, the refusal, or the reopening.
            with self.assertRaises(net.NetworkDivergence):
                observe("window", *packets[:missing], *packets[missing + 1:])

    def test_gft07_refusal_requires_one_eacces_and_no_other_writes(self):
        import test_gft07_e2e as net
        import test_rel01_e2e as rel

        # A GPT with just the Witness volume. Generate the expected denial
        # independently from the record builder and try each wrong field.
        image = bytearray(64 * 512)
        image[512:520] = b"EFI PART"
        struct.pack_into("<QII", image, 512 + 72, 2, 1, 128)
        struct.pack_into("<QQ", image, 1024 + 32, 40, 63)
        image[1080:1094] = "WITNESS".encode("utf-16-le")
        before = bytes(image)
        at = 41 * 512
        body = struct.pack("<8sIHBB16s", b"FOSWIT01", 1, 7, 2, 13, b"10.0.2.99:7")
        image[at:at + 64] = struct.pack("<8sI52x", b"FOSWITS1", 1)
        image[at + 64:at + 128] = body + hashlib.sha256(bytes(32) + body).digest()
        event = {}
        net.check_network_disk("deny", event, before, bytes(image), b"")
        self.assertEqual(event["audit_count"], 1)
        denial = (7, 2, 13, b"10.0.2.99:7")
        for records in ((), (denial, denial), ((7, 2, 1, b"10.0.2.99:7"),),
                        ((7, 2, 13, b"10.0.2.2:7"),), ((5, 1, 0, b"10.0.2.99:7"),)):
            with self.assertRaises(net.NetworkDivergence):
                net.check_network_disk("deny", {}, before, rel.audited(before, records), b"")
        for offset in (0, at + 97, len(image) - 1):
            altered = image.copy()
            altered[offset] ^= 1
            with self.assertRaises(net.NetworkDivergence):
                net.check_network_disk("deny", {}, before, bytes(altered), b"")

    def test_gft07_half_close_requires_the_linux_observation_on_both_isas(self):
        import test_gft07_e2e as net
        import test_rel01_e2e as rel
        import test_tier0_e2e as tier

        for arch in ("x86_64", "aarch64"):
            event = dict(arch=arch)
            program, expected, plan = net.half_close_inputs(event)
            self.assertEqual(plan["program_sha256"], hashlib.sha256(program.elf).hexdigest())
            volume = rel.ext4_volume(2210, tier.PROGRAM_PATH, program.elf)
            self.assertEqual(plan["volume_sha256"], hashlib.sha256(volume).hexdigest())
            self.assertEqual(list(expected), ["descriptor", "accepted", "read", "both"])
            self.assertEqual(expected["descriptor"][0], [0, -88, 0, -9, 0])
            self.assertEqual(expected["accepted"][1][0], "020046a07f000001")
            self.assertIn("554e52", expected["accepted"][1])  # UNR
            # Exercise the real table decoder. The pinned, independently
            # observed Linux digest must still match even when the two
            # in-memory copies of a wrong expectation agree.
            data = bytearray(program.elf[tier.TABLE_AT - program.end:])
            (opened,) = (call for call in program.table.main if call.name == "openat")
            struct.pack_into("<q", data, opened.at + tier.RESULT - tier.TABLE_AT, 3)
            for name, (calls, buffers) in program.table.rows.items():
                returns, contents = expected[name]
                for call, value in zip(calls, returns, strict=True):
                    struct.pack_into("<q", data, call.at + tier.RESULT - tier.TABLE_AT, value)
                for target, value in zip(buffers, contents, strict=True):
                    pos = target.at - tier.TABLE_AT
                    data[pos:pos + target.size] = bytes.fromhex(value).ljust(target.size, b"\0")
            net.check_half_close_answers(event, program, expected, bytes(data))
            self.assertEqual((event["returns"], event["buffers"]), (66, 33))
            (timer,) = (call.args[2].target for call in program.table.main
                        if call.name == "ppoll" and call.args[2].target.parts == (struct.pack("<QQ", 2, 0),))
            at = timer.at - tier.TABLE_AT
            for seconds, nanos in ((0, 0), (1, 999_999_999)):
                struct.pack_into("<qq", data, at, seconds, nanos)
                net.check_half_close_answers({}, program, expected, bytes(data))
            for seconds, nanos in ((-1, 0), (2, 1), (1, -1), (0, 1_000_000_000)):
                bad = data.copy()
                struct.pack_into("<qq", bad, at, seconds, nanos)
                with self.assertRaisesRegex(net.NetworkDivergence, "ppoll"):
                    net.check_half_close_answers({}, program, expected, bytes(bad))
            bad = data.copy()
            bad[-1] ^= 1
            with self.assertRaisesRegex(net.NetworkDivergence, "syscall table"):
                net.check_half_close_answers({}, program, expected, bytes(bad))
            for name, (calls, buffers) in program.table.rows.items():
                for at in [calls[0].at + tier.RESULT, calls[-1].at + tier.RESULT,
                           buffers[0].at, buffers[-1].at + buffers[-1].size - 1]:
                    bad = data.copy()
                    bad[at - tier.TABLE_AT] ^= 1
                    with self.assertRaisesRegex(net.NetworkDivergence, name):
                        net.check_half_close_answers({}, program, expected, bytes(bad))
            with self.assertRaises(ValueError):
                net.check_half_close_answers({}, program, expected, bytes(data[:-1]))
            data[program.table.rows["descriptor"][0][1].at + tier.RESULT - tier.TABLE_AT] ^= 1
            expected["descriptor"][0][1] ^= 1
            with self.assertRaises(net.NetworkDivergence):
                net.check_half_close_answers({}, program, expected, bytes(data))

    def test_gft07_half_close_never_uses_a_forward_or_external_tcp_peer(self):
        import test_frm02_e2e as frame
        import test_gft07_e2e as net

        wire = Path("disk/wire.pcap")
        attempt = "gft07-half-close"
        common = [*frame.nic_args(attempt), *frame.console_args(Path("disk/program.img"))]
        local = net.network_args("half-close", wire)
        self.assertEqual(local, ["-object", f"filter-dump,id=wire,netdev=n0,file={wire}"])
        net.check_network_args("half-close", attempt, common + local, wire)
        with self.assertRaises(net.NetworkDivergence):
            net.check_network_args("half-close", attempt, common + net.network_args("echo", wire), wire)

    def test_gft07_rejects_extra_network_and_incomplete_runs(self):
        import test_frm02_e2e as frame
        import test_gft07_e2e as net

        attempt = "gft07-refuse"
        wire = Path("disk/wire.pcap")
        common = [*frame.nic_args(attempt), *frame.console_args(Path("disk/program.img"))]
        peer = net.network_args("echo", wire)
        net.check_network_args("echo", attempt, common + peer, wire)
        for change in (["-nic", "user"], ["-net", "user"], ["-netdev", "user,id=n1"],
                       ["-device", "virtio-net-pci,netdev=n0"], ["-set", "netdev.n0.restrict=off"]):
            with self.assertRaises(net.NetworkDivergence):
                net.check_network_args("echo", attempt, common + change + peer, wire)
        with self.assertRaises(net.NetworkDivergence):
            net.check_network_args("deny", attempt, common + peer, wire)
        for tree, reason, code, counts in (
                ("unbound", None, 2, (0, 0, 6)),
                ("2" * 40, FileNotFoundError("private path"), 2, (0, 0, 6)),
                ("2" * 40, ValueError("private path"), 1, (0, 1, 5))):
            output = io.StringIO()
            with (mock.patch.object(frame, "current_git_tree", return_value=tree),
                  mock.patch.object(net, "client_case", side_effect=[reason] + [FileNotFoundError()] * 5),
                  mock.patch.object(sys, "stdout", output)):
                status = net.native(Path("tool"), {"x86_64": Path("efi")}, 1.0)
            self.assertEqual(status, code)
            self.assertNotIn("private path", output.getvalue())
            report = json.loads(output.getvalue())
            self.assertEqual((report["cases_passed"], report["cases_failed"], report["cases_missing"]), counts)
            self.assertEqual({item["case"] for item in report["events"]},
                             {"echo", "fetch", "short", "deny", "window", "half-close"})
            self.assertEqual([item["step"] for item in report["events"]], list(range(1, 7)))
            for item in report["events"]:
                self.assertEqual(item["unit"], "fos-75pq" if item["case"] == "half-close" else "fos-p3cu")
                self.assertEqual(item["run"], report["run"])
                self.assertGreaterEqual(item["elapsed_ms"], 0)

    def test_gft07_rejects_a_missing_terminal_even_after_normal_return(self):
        import test_frm02_e2e as frame
        import test_gft07_e2e as net

        output = io.StringIO()
        with (mock.patch.object(frame, "current_git_tree", return_value="3" * 40),
              mock.patch.object(net, "client_case", return_value=None),
              mock.patch.object(sys, "stdout", output)):
            status = net.native(Path("tool"), {"x86_64": Path("efi"), "aarch64": Path("efi")}, 1.0)
        report = json.loads(output.getvalue())
        self.assertEqual((status, report["cases_passed"], report["cases_failed"]), (1, 0, 12))
        self.assertTrue(all(event["first_divergence"] for event in report["events"]))

    def test_gft07_early_stop_keeps_evidence_separate_from_terminal_checks(self):
        import test_frm02_e2e as frame
        import test_gft07_e2e as net
        import test_rel01_e2e as rel
        import test_tier0_e2e as tier

        # The observed echo stopped after its first volume sync. Neither
        # QEMU's successful exit nor a matching prefix completes the case.
        elf = bytes(i % 251 for i in range(net.UPLOAD))
        plan = dict(launch={}, volume_sha256=net.digest(elf), program_sha256=net.digest(elf))
        header = bytearray(64 * 512)
        struct.pack_into("<QQ", header, 1024 + 32, 40, 63)
        header[1080:1094] = "WITNESS".encode("utf-16-le")
        header = rel.audited(bytes(header), ((1, 1, 0, b"t0.out"),) + rel.TCP_AUDIT[:2] + ((1, 1, 0, b"t0.out"),))
        packet = b"PRIVATE PACKET"
        capture = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        capture += struct.pack("<IIII", 0, 0, len(packet), len(packet)) + packet
        for complete, data, reason in (
                (False, elf[:15841], "missing client completion"),
                (True, elf[:903] + b"!", "missing successful boot marker")):
            with self.subTest(complete=complete), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                image = root / "program.img"
                image.write_bytes(header + rel.ext4_volume(64, "t0.out", data))
                guest = rel.PreparedGuest("qemu", "fw", "virt", "max", (), image, None,
                                          header + elf, elf, mock.Mock())
                event = dict(arch="aarch64", attempt="gft07-interrupted")

                def stop(*args, **kwargs):
                    wire = Path(args[6][-1].split("file=")[-1])
                    wire.write_bytes(capture)
                    return dict(argv=["PRIVATE ARGV"], returncode=0, timed_out=False, unreached=False, held_ms=0,
                                marker_lines=["FOS_BOOT:ready reason=PRIVATE fail"],
                                console=b"PRIVATE CONSOLE" + (tier.DONE if complete else b""))

                with (mock.patch.object(tier, "applet_program", return_value=elf),
                      mock.patch.object(tier, "planned", return_value={"applet": plan}),
                      mock.patch.object(rel, "ext4_place", return_value=slice(len(header), None)),
                      mock.patch.object(rel, "prepare_guest", return_value=guest),
                      mock.patch.object(frame, "run_qemu_case", side_effect=stop),
                      self.assertRaisesRegex(net.NetworkDivergence, reason)):
                    net.client_case("echo", image, image, 2, event)
                guest.verify_after.assert_not_called()
                self.assertEqual((root / "wire.pcap").read_bytes(), capture)
                detail = event["interrupted"]
                self.assertEqual((detail["file_bytes"], detail["prefix_bytes"], detail["audit_count"]),
                                 (len(data), 903 if complete else 15841, 4))
                self.assertEqual((detail["wire_packets"], detail["wire_sha256"]), (1, net.digest(capture)))
                self.assertEqual(detail["file_sha256"], net.digest(data))
                self.assertNotIn("PRIVATE", json.dumps(event))
                self.assertNotIn(folder, json.dumps(event))
                self.assertNotIn("wire_sha256", event)
                with self.assertRaises(net.NetworkDivergence):
                    net.check_terminal("aarch64", "echo", event)

        # A real stopped echo left an empty file and five records. Two
        # report discarded bytes. A count of five alone could look complete.
        def stopped(records, marker="clock", corrupt=False):
            disk = rel.audited(header, records)
            if corrupt:
                # Flip only the last link, preserving the readable records.
                at = rel.partition_start(disk, "WITNESS") + 512 + 64 * len(records) + 32
                disk = disk[:at] + bytes([disk[at] ^ 1]) + disk[at + 1:]
            failure = tier.GuestStopped("interrupted", disk, {
                "marker_lines": [f"FOS_BOOT:ready arch=aarch64 reason={marker} fail"],
            })
            return net.interrupted("echo", elf, failure, None)

        before = ((1, 1, 0, b"t0.out"),) + rel.TCP_AUDIT[:2]
        lost = (*before, (17, 2, 0, b"t0.out"), (17, 2, 0, b"0+15841"))
        detail = stopped(lost)
        self.assertEqual(detail["boot_reason"], "clock")
        self.assertEqual(detail["audit_count"], 5)
        self.assertEqual(detail["write_lost"], {"offset": 0, "bytes": 15841, "last_sync_errno": 0})
        for reason in ("clock_raw_back", "clock_range", "clock_source", "clock_entry_back",
                       "clock_stop", "clock_back", "clock_early", "clock_user_ahead",
                       "clock_user_back", "clock_turn_back", "clock_overcharge"):
            with self.subTest(reason=reason):
                partial = stopped(lost, reason)
                self.assertEqual(partial["boot_reason"], reason)
                self.assertEqual(partial["write_lost"], detail["write_lost"])
                with self.assertRaises(net.NetworkDivergence):
                    net.check_terminal("aarch64", "echo", partial)
        for marker in ("clock_raw_back_PRIVATE", "clock_early reason=clock_back"):
            hidden = stopped(lost, marker)
            self.assertEqual(hidden["boot_reason"], "other")
            self.assertNotIn("PRIVATE", json.dumps(hidden))
        self.assertNotIn("write_lost", stopped(lost, corrupt=True))
        self.assertNotIn("write_lost", stopped((*before, (1, 1, 0, b"t0.out"), (1, 1, 0, b"t0.out"))))
        self.assertNotIn("write_lost", stopped((*lost[:-1], (17, 2, 0, b"0+70002"))))
        self.assertNotIn("write_lost", stopped((*lost[:-1], (17, 2, 5, b"0+15841"))))
        private = stopped((*before, (17, 2, 0, b"PRIVATE"), lost[-1]), "clock reason=PRIVATE")
        self.assertEqual(private["boot_reason"], "other")
        self.assertNotIn("PRIVATE", json.dumps(private))
        self.assertNotIn("write_lost", private)

    def test_gft07_denial_needs_a_complete_terminal(self):
        import test_gft07_e2e as net

        # A refusal has no output file or TCP traffic to catch a
        # skipped disk or network check. Every other observer still runs.
        def argv(case):
            script = net.shell(case)[-1].encode("ascii")
            return hashlib.sha256(b"/data/bin/busybox\0sh\0-ec\0" + script + b"\0").hexdigest()

        ref = gate.tier0.reference()["aarch64"]["busybox"]
        denial = {key + "_sha256": "b" * 64 for key in (
            "efi", "builder", "firmware", "vars_template", "selector",
            "before", "after", "expected_disk", "wire", "console", "expected_console")}
        denial.update(arch="aarch64", case="deny", launch=ref["launch"], argv_sha256=argv("deny"),
                      program_sha256=ref["program_sha256"], volume_sha256=ref["volume_sha256"],
                      linux_trace_sha256=net.LINUX_TRACES["aarch64"]["deny"],
                      host_checks=["reject-missing-pin", "repeat-build", "verify", "reject-wrong-pin",
                                   "reject-changed-esp", "verify-after-shutdown"],
                      stop="exit", returncode=0, audit_count=1, destinations=["arp"])
        net.check_terminal("aarch64", "deny", denial)

        import test_tier0_e2e as tier
        for changed in (None, "source", "builder", "efi"):
            started = False

            def observe(case, tool, efi, timeout, event):
                nonlocal started
                if case != "deny":
                    raise FileNotFoundError
                started = True
                event.update(denial)

            def source(*paths):
                return "a" * 40 if changed == "source" and started else "b" * 40

            def binary(path):
                return "a" * 64 if path.name == changed and not started else "b" * 64

            out = io.StringIO()
            with (self.subTest(changed=changed),
                  mock.patch.object(tier, "source_tree", side_effect=source),
                  mock.patch.object(tier, "binary_digest", side_effect=binary),
                  mock.patch.object(net, "client_case", side_effect=observe),
                  mock.patch.object(sys, "stdout", out)):
                status = net.native(Path("builder"), {"aarch64": Path("efi")}, 1)
                report = json.loads(out.getvalue())
                self.assertEqual((status, report["cases_passed"], report["cases_failed"], report["cases_missing"]),
                                 (1, 0, 1, 5) if changed else (2, 1, 0, 5))

        for key in denial:
            bad = denial.copy()
            del bad[key]
            with self.subTest(removed=key), self.assertRaises(net.NetworkDivergence):
                net.check_terminal("aarch64", "deny", bad)
        for bad in (dict(efi_sha256=""), dict(returncode=False), dict(stop="host"), dict(audit_count=True),
                    dict(host_checks=denial["host_checks"][:-1]), dict(destinations=["arp", "tcp 10.0.2.2:7"]),
                    dict(arch="x86_64"), dict(case="window"), dict(argv_sha256=argv("window")),
                    dict(program_sha256="a" * 64), dict(volume_sha256="a" * 64),
                    dict(launch=ref["launch"] | {"uid": 0}), dict(launch=ref["launch"] | {"gid": 1000.0}),
                    dict(linux_trace_sha256=net.LINUX_TRACES["x86_64"]["deny"]),
                    dict(after_sha256="a" * 64), dict(console_sha256="a" * 64)):
            with self.subTest(replaced=bad), self.assertRaises(net.NetworkDivergence):
                net.check_terminal("aarch64", "deny", denial | bad)

        # A change to the launcher changes the locally predicted bytes too.
        # It still cannot stand in for the command observed on Linux.
        with mock.patch.dict(net.CLIENTS, {"deny": net.CLIENTS["window"]}):
            switched = denial | dict(argv_sha256=argv("deny"))
            with self.assertRaises(net.NetworkDivergence):
                net.check_terminal("aarch64", "deny", switched)

        window = denial | dict(case="window", argv_sha256=argv("window"), audit_count=2,
                               linux_trace_sha256=net.LINUX_TRACES["aarch64"]["window"],
                               destinations=["arp", "tcp 10.0.2.2:7"], request_sha256="c" * 64,
                               response_sha256="c" * 64, response_fragments=2, request_segments=3,
                               response_segments=2, reopened_after_probe=True, write_probes=2,
                               request_fin_acked=True, response_fin_acked=True)
        net.check_terminal("aarch64", "window", window)
        for key in ("request_fin_acked", "response_fin_acked"):
            for value in (None, False, 1):
                with self.subTest(key=key, value=value), self.assertRaises(net.NetworkDivergence):
                    net.check_terminal("aarch64", "window", window | {key: value})

        elf, volume, raw, table = net.LINUX_HALF_CLOSE["aarch64"]
        half = denial | dict(case="half-close", launch="bin/tier0", program_sha256=elf, volume_sha256=volume,
                             argv_sha256=hashlib.sha256(b"/data/bin/tier0\0").hexdigest(), linux_raw_sha256=raw,
                             linux_table_sha256=table, table_sha256=table, file_sha256="d" * 64, file_bytes=11488,
                             linux_answers_sha256=net.LINUX_HALF_CLOSE_ANSWERS,
                             answers_sha256=net.LINUX_HALF_CLOSE_ANSWERS, returns=66, buffers=33)
        del half["linux_trace_sha256"]
        net.check_terminal("aarch64", "half-close", half)
        for bad in (dict(launch="bin/busybox"), dict(argv_sha256=argv("deny"))):
            with self.subTest(replaced=bad), self.assertRaises(net.NetworkDivergence):
                net.check_terminal("aarch64", "half-close", half | bad)

    def test_gft07_zero_window_must_hold_bytes_until_the_probe(self):
        import test_gft07_e2e as net

        # Capture order, direction, relative sequence, bytes, window, relative ACK, flags.
        first = (True, 0, 5, 16384, 0, 24)
        hold = (False, 0, 0, 0, 5, 16)
        probe = (True, 4, 0, 0, 0, 16)
        reopen = (False, 0, 0, 4096, 5, 16)
        tail = (True, 5, 8, 16384, 0, 24)
        net.check_window([first, hold, probe, reopen, tail])
        for wrong in ([first, probe, reopen, tail], [first, hold, reopen, tail], [first, hold, probe, tail],
                      [first, hold, tail, probe, reopen], [first, hold, probe, reopen],
                      [hold, probe, reopen, first, tail], [first, hold, probe, (False, 0, 0, 4096, 4, 16), tail]):
            with self.assertRaises(net.NetworkDivergence):
                net.check_window(wrong)

    def test_rel01_reads_where_each_frame_of_the_guest_went(self):
        import test_rel01_e2e

        def packet(protocol, to, port, options=0):
            return (bytes([0x45 + options]) + bytes(8) + bytes([protocol]) + bytes(6) + bytes(to)
                    + bytes(4 * options) + struct.pack(">HH", 49152, port))

        guest, gateway = bytes.fromhex("525400010203"), bytes.fromhex("52550a000202")
        firmware = [(guest, b"\x86\xdd" + b"firmware")] * 2
        frames = [*firmware, (guest, b"\x08\x06" + bytes(28)), (gateway, b"\x08\x00" + packet(6, (10, 0, 2, 15), 49152)),
                  (guest, b"\x08\x00" + packet(6, (10, 0, 2, 2), 7)), (guest, b"\x08\x00" + packet(6, (10, 0, 2, 2), 7)),
                  (guest, b"\x08\x00" + packet(17, (10, 0, 2, 3), 53, options=1)),
                  (guest, b"\x86\xdd" + b"`"), (guest, b"\x08\x00" + packet(1, (10, 0, 2, 2), 0)[:20])]
        for order, magic in (("<", b"\xd4\xc3\xb2\xa1"), (">", b"\xa1\xb2\xc3\xd4")):
            capture = magic + struct.pack(f"{order}HHiIII", 2, 4, 0, 0, 262144, 1)
            for source, rest in frames:
                frame = bytes(6) + source + rest
                capture += struct.pack(f"{order}4I", 0, 0, len(frame), len(frame)) + frame
            sent = test_rel01_e2e.frames_sent(capture, guest)
            self.assertEqual(sent[1:], ["86dd60", "arp", "tcp 10.0.2.2:7", "udp 10.0.2.3:53"])
            self.assertTrue(sent[0].startswith("080045"), sent[0])
            self.assertEqual(test_rel01_e2e.frames_sent(capture[:24], guest), [])
            for bad in (b"", capture[:23], capture[:-1], capture[:30], capture[:20] + bytes(4) + capture[24:]):
                with self.assertRaises(ValueError):
                    test_rel01_e2e.frames_sent(bad, guest)

        # fos-sqciw: a program that is killed on its connection has sent its word, once or again, and an end.
        def held(*segments):
            capture = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 262144, 1)
            for number, flags, data in segments:
                segment = struct.pack(">HHIIBB", 49152, 7, number % 2**32, 0, 0x50, flags) + bytes(6) + data
                ip = b"\x45\0" + struct.pack(">H", 20 + len(segment)) + bytes(5) + b"\x06" + bytes(10)
                frame = (bytes(6) + guest + b"\x08\0" + ip + segment).ljust(60, b"\0")
                capture += struct.pack("<4I", 0, 0, len(frame), len(frame)) + frame
            return test_rel01_e2e.killed_divergence(capture, guest)

        first = 2**32 - 3
        syn, word, fin, rst = (first, 2, b""), (first + 1, 24, b"held"), (first + 5, 17, b""), (first + 5, 4, b"")
        for good in ((syn, word, fin), (syn, syn, word, word, rst), (syn, (first + 1, 16, b""), word, fin, rst),
                     (syn, (first + 1, 16, b"he"), (first + 3, 16, b"ld"), fin), (syn, word, fin, word)):
            self.assertIsNone(held(*good))
        for bad, why in (((), "carried {}"), ((syn, fin), "carried {}"), ((syn, word), "has no end"),
                         ((syn, (first + 1, 24, b"hel"), fin), "carried"), ((syn, word, (first + 5, 24, b"x"), fin), "carried"),
                         ((syn, word, fin, (first + 6, 24, b"x")), "carried"), ((word, fin), "before the connection"),
                         ((syn, word, (first + 1, 24, b"help"), fin), "different bytes"),
                         ((syn, word, fin, (first + 9, 2, b"")), "a second connection")):
            self.assertIn(why, held(*bad))

        # The policy's revision is the digest of the release file in the signed slot, and only of that.
        def disk(slot, other=b""):
            image = bytearray(200 * 512)
            for index, (name, first, last) in enumerate((("SLOT-A", 40, 99), ("SLOT-B", 100, 159), ("WITNESS", 160, 189))):
                entry = 1024 + 128 * index
                image[entry:entry + 16] = b"\1" * 16
                image[entry + 32:entry + 48] = struct.pack("<QQ", first, last)
                image[entry + 56:entry + 128] = name.encode("utf-16-le").ljust(72, b"\0")
            image[50 * 512:50 * 512 + len(slot)] = slot
            image[120 * 512:120 * 512 + len(other)] = other
            return bytes(image)

        release = b"NAME=FrankenOS\nID=frankenos\nFOS_WARDEN_NET_SINKS=10.0.2.2:7\n"
        self.assertEqual(test_rel01_e2e.policy_digest(disk(release, b"NAME=FrankenOS\nID=frankenos\n")),
                         hashlib.sha256(release).hexdigest())
        for bad in (disk(b"", release), disk(release + b"\0" + release)):
            with self.assertRaises(ValueError):
                test_rel01_e2e.policy_digest(bad)

        # A disk that is not as it has to be: the first sector that differs, and what its audit log says.
        records = test_rel01_e2e.LIMITED_AUDIT * 2
        whole, once = (test_rel01_e2e.audited(disk(release), kept) for kept in (records, records[:len(records) // 2]))
        said = test_rel01_e2e.audit_log(whole)
        self.assertEqual((len(said), said[0], said[-1]), (
            len(records), "1 kind=7 decision=2 outcome=13 many/kept", "20 kind=7 decision=2 outcome=13 accept:8080"))
        self.assertEqual(test_rel01_e2e.audit_log(once), said[:10])
        self.assertEqual(test_rel01_e2e.audit_log(disk(release)), [])
        why = test_rel01_e2e.first_difference(whole, once)
        self.assertTrue(why.startswith("sector 2 of WITNESS: the log has ['1 kind=7") and str(said) in why, why)
        for at, place in ((41 * 512 + 9, "sector 1 of SLOT-A"), (159 * 512, "sector 59 of SLOT-B"),
                          (190 * 512, "sector 190, which is in no partition")):
            altered = bytearray(whole)
            altered[at] ^= 1
            self.assertEqual(test_rel01_e2e.first_difference(whole, bytes(altered)), place)
        self.assertEqual(test_rel01_e2e.first_difference(whole, whole[:-512]), "101888 bytes instead of 102400")

    def test_rel01_the_network_of_the_datagram_case_answers_as_a_network(self):
        import test_rel01_e2e as rel

        guest, here = bytes.fromhex("525400010203"), bytes([10, 0, 2, 15])
        gateway, gateway_mac = rel.WholeNetwork.GATEWAY
        names, names_mac = rel.WholeNetwork.NAMES
        stranger, stranger_mac = rel.WholeNetwork.STRANGER

        def send(port, to, data, target=gateway, check=None):
            body = struct.pack(">4H", port, to, 8 + len(data), 0) + data
            total = check or rel.internet_sum(here + target + struct.pack(">BBH", 0, 17, len(body)) + body)
            head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, 17, 0) + here + target
            head = head[:10] + rel.internet_sum(head) + head[12:]
            return (gateway_mac + guest + b"\x08\0" + head + body[:6] + total + body[8:]).ljust(60, b"\0")

        def read(frame):
            """Who sent it, from and to which port, and what: read by other code than the one that writes it."""
            self.assertEqual((frame[:6], frame[12:15], frame[30:34]), (guest, b"\x08\0\x45", here))
            size = int.from_bytes(frame[16:18], "big")
            for part in (frame[14:34], frame[26:34] + bytes([0, 17]) + struct.pack(">H", size - 20) + frame[34:14 + size]):
                total = sum(part[0::2]) * 256 + sum(part[1::2])
                self.assertEqual((total > 0, total % 65535), (True, 0))
            return frame[26:30], frame[6:12], *struct.unpack(">2H", frame[34:38]), frame[42:14 + size]

        # RFC 1071's own example, so that a wrong sum on both sides cannot agree.
        self.assertEqual(rel.internet_sum(bytes.fromhex("0001f203f4f5f6f7")), bytes.fromhex("220d"))
        net = rel.WholeNetwork()
        arp = bytes.fromhex("0001080006040001") + guest + here + bytes(6)
        [reply] = net.answers((b"\xff" * 6 + guest + b"\x08\x06" + arp + gateway).ljust(60, b"\0"))
        self.assertEqual(reply[:42], guest + gateway_mac + b"\x08\x06" + bytes.fromhex("0001080006040002")
                         + gateway_mac + gateway + guest + here)
        [reply] = net.answers((b"\xff" * 6 + guest + b"\x08\x06" + arp + names).ljust(60, b"\0"))
        self.assertEqual((reply[:12], reply[22:32]), (guest + names_mac, names_mac + names))
        self.assertEqual(net.answers((b"\xff" * 6 + guest + b"\x08\x06" + arp + stranger).ljust(60, b"\0")), [])

        self.assertEqual([read(frame) for frame in net.answers(send(50000, 7, b"ping!"))],
                         [(stranger, stranger_mac, 7, 50000, b"stranger"), (gateway, gateway_mac, 7, 50000, b"ping!")])
        self.assertEqual([read(frame)[4] for frame in net.answers(send(50000, 8, b"n"))], [b"n1", b"n2", b"n3"])

        [refusal] = net.answers(send(50001, 9, b"nobody"))
        self.assertEqual((refusal[23], refusal[34:36], refusal[42:70]), (1, b"\3\3", send(50001, 9, b"nobody")[14:42]))
        self.assertEqual(rel.internet_sum(refusal[34:70]), b"\0\0")

        def ask(port, number, kind):
            data = struct.pack(">6H", number, 0x100, 1, 0, 0, 0) + rel.RESOLVED + struct.pack(">2H", kind, 1)
            return [read(frame) for frame in net.answers(send(port, 53, data, target=names))]

        self.assertEqual((ask(50002, 1, 1), ask(50002, 1, 1)), ([], []), "one question, although it came twice")
        self.assertEqual(ask(50003, 3, 28), [], "another socket's question")
        replies = ask(50002, 2, 28)
        self.assertEqual([(r[0], r[3], r[4][:2]) for r in replies],
                         [(stranger, 50002, b"\0\1"), (stranger, 50002, b"\0\2"),
                          (names, 50002, b"\0\2"), (names, 50002, b"\0\1")])
        self.assertEqual([r[4][-4:] for r in replies], [bytes([192, 0, 2, 66]), b"\0\0\0\x66", b"\0\0\0\7", bytes([192, 0, 2, 7])])
        self.assertEqual((ask(50002, 1, 1), ask(50002, 2, 28)), (replies[3:], replies[2:3]), "asked once more")
        self.assertEqual((ask(50002, 4, 1), len(ask(50002, 5, 28))), ([], 4), "the next lookup")
        with self.assertRaises(ValueError):
            ask(50004, 1, 16)
        with self.assertRaises(ValueError):
            net.answers(send(50004, 7, b"x", check=b"\1\2"))
        for port, target in ((53, gateway), (7, names)):
            [refusal] = net.answers(send(50001, port, b"nobody", target=target))
            self.assertEqual((refusal[23], refusal[26:30], refusal[34:36]), (1, target, b"\3\3"))

        # Substituting the TCP protocol on a UDP packet breaks both checksums.
        # The paired exchange below sends a genuine SYN to the silent port.
        asks = send(50006, 7, bytes(12))
        with self.assertRaises(ValueError):
            net.answers(asks[:23] + b"\x06" + asks[24:])
        # What is not for the gateway stays without an answer, but it was heard.
        self.assertEqual(net.answers(send(50005, 7, b"lost", target=stranger)), [])
        lookups = [(50000 + number, 53, "10.0.2.3") for number in (2, 2, 3, 2, 2, 2, 2, 2, 4)]
        self.assertEqual([(port, to, where) for port, where, to, _ in net.heard],
                         [(50000, 7, "10.0.2.2"), (50000, 8, "10.0.2.2"), (50001, 9, "10.0.2.2"), *lookups,
                          (50001, 53, "10.0.2.2"), (50001, 7, "10.0.2.3"), (50005, 7, "10.0.2.66")])

        # The same over the socket that QEMU gets, with a wrong frame between two good ones.
        with rel.WholeNetwork() as net:
            paths = dict(part.split("=") for part in net.netdev().split(",")[1:])
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as card:
                card.bind(paths["local.path"])
                card.settimeout(20)
                for frame in (send(50000, 8, b"a"), send(50000, 7, b"x", check=b"\1\2"), send(50000, 7, b"b")):
                    card.sendto(frame, paths["remote.path"])
                self.assertEqual([read(card.recv(2048))[4] for _ in range(5)], [b"a1", b"a2", b"a3", b"stranger", b"b"])
        self.assertIn("a wrong checksum", net.fault)
        self.assertFalse(Path(paths["local.path"]).parent.exists())

    def test_fos_rhdgw_each_challenge_goes_back_once_on_its_own_connection(self):
        import test_rel01_e2e as rel

        guest, here = bytes.fromhex("525400010203"), bytes([10, 0, 2, 15])
        gateway, gateway_mac = rel.WholeNetwork.GATEWAY
        net = rel.WholeNetwork()
        capture = bytearray(bytes.fromhex("d4c3b2a1") + bytes(16) + struct.pack("<I", 1))
        numbers = {7: 701, 8: 0xfffffff8, 9: 717}
        frames = []

        def send(port, flags, ack, data=b""):
            body = struct.pack(">HHIIBBHHH", 40000 + port, port, numbers[port], ack, 0x50, flags, 1024, 0, 0) + data
            check = rel.internet_sum(here + gateway + struct.pack(">BBH", 0, 6, len(body)) + body)
            head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0, 64, 6, 0) + here + gateway
            frame = gateway_mac + guest + b"\x08\0" + head[:10] + rel.internet_sum(head) + head[12:]
            frame += body[:16] + check + body[18:]
            result = net.answers(frame)
            frames.append(frame)
            capture.extend(struct.pack("<4I", 0, 0, len(frame), len(frame)) + frame)
            numbers[port] = (numbers[port] + len(data) + int(bool(flags & 3))) % 2**32
            for answer in result:
                size = int.from_bytes(answer[16:18], "big")
                self.assertEqual((answer[:12], answer[26:34]), (guest + gateway_mac, gateway + here))
                for part in (answer[14:34], gateway + here + bytes([0, 6]) + struct.pack(">H", size - 20)
                             + answer[34:14 + size]):
                    total = sum(part[0::2]) * 256 + sum(part[1::2])
                    self.assertEqual((total > 0, total % 65535), (True, 0))
            return result

        self.assertEqual(send(7, 2, 0), [])
        self.assertEqual(net.answers(frames[-1]), [])  # Nor the retransmitted SYN.
        for port in (8, 9):
            [syn_ack] = send(port, 2, 0)
            self.assertEqual(syn_ack[47], 18)
            self.assertEqual(struct.unpack_from(">HHII", syn_ack, 34),
                             (port, port + 40000, port * 1000, numbers[port]))
            self.assertEqual(send(port, 16, port * 1000 + 1), [])
        [ack] = send(9, 24, 9001, b"\x09")
        self.assertEqual((ack[47], int.from_bytes(ack[16:18], "big")), (16, 40))
        late, first = send(8, 24, 8001, b"\x08")
        self.assertEqual([struct.unpack_from(">H", r, 34)[0] for r in (late, first)], [9, 8])
        self.assertNotEqual(first[54:62], late[54:62])
        with self.assertRaises(ValueError):
            net.pair.verify(bytes(capture), guest)
        with self.assertRaises(ValueError):
            send(8, 24, 8009, late[54:62])
        # Replay the uncorrupted prefix in another peer for the complete exchange.
        net = rel.WholeNetwork()
        for frame in frames:
            net.answers(frame)
        for port, response in ((8, first), (9, late)):
            [ack] = send(port, 24, port * 1000 + 9, response[54:62])
            self.assertEqual(int.from_bytes(ack[42:46], "big"), numbers[port])
            duplicate = rel.WholeNetwork()
            for sent in frames:
                duplicate.answers(sent)
            with self.assertRaises(ValueError):
                duplicate.answers(frames[-1])
        for port in (9, 8):
            [end] = send(port, 17, port * 1000 + 9)
            self.assertEqual(end[47], 17)
            self.assertEqual(send(port, 16, port * 1000 + 10), [])
        proof = net.pair.verify(bytes(capture), guest)
        expected = []
        for port, response in ((8, first), (9, late)):
            digest = hashlib.sha256(response[54:62]).hexdigest()
            expected.append(dict(server=port, client=40000 + port, challenge_sha256=digest, echo_sha256=digest))
        self.assertEqual(proof, expected)
        row, = rel.gate_rows(dict(builder_sha256="f" * 64, events=[dict(case="dev-linux-udp", tcp_echoes=proof)]), "t")
        self.assertEqual(json.loads(row.removeprefix("row=rel01 "))["tcp_echoes"], expected)
        corrupted = bytearray(capture)
        corrupted[-1] ^= 1
        with self.assertRaises(ValueError):
            net.pair.verify(bytes(corrupted), guest)
        with self.assertRaises(ValueError):
            net.answers(bytes(corrupted[-54:]))

    def test_rel01_the_audit_of_the_datagram_case_follows_what_the_network_heard(self):
        import test_rel01_e2e as rel

        blank = bytes(range(256)) * 32

        def disk(records):
            with mock.patch.object(rel, "partition_start", return_value=512):
                return rel.audited(blank, records)

        def judged(heard, after):
            with mock.patch.object(rel, "partition_start", return_value=512):
                return rel.datagram_audit(heard, after)

        first, second = (struct.pack(">6H", kind, 0x100, 1, 0, 0, 0) + rel.RESOLVED + struct.pack(">2H", kind, 1)
                         for kind in (1, 28))
        name, label = (8, 1, 0, b"10.0.2.3:53"), (10, 1, 0, b"taint=net_raw")
        said = [(8, 1, 0, b"10.0.2.2:%d" % to) for to in (7, 7, 7, 8, 9)]
        said += [(7, 2, 13, b"10.0.2.2:10"), (5, 1, 0, b"10.0.2.2:8"),
                 (5, 1, 0, b"10.0.2.2:9"), (5, 1, 0, b"10.0.2.2:7")]
        ask = [(40000, "10.0.2.3", 53, data) for data in (first, second)]
        rest = [(port, "10.0.2.2", to, data)
                for port, (to, data) in zip((40001, 40002, 40002, 40003, 40004), rel.DATAGRAMS, strict=True)]
        plain = (name, name, label, *said)
        self.assertEqual(judged([*ask, *rest], disk(plain)), plain)
        # A resolver that asks once more does so before or after the first answer that it reads.
        for records in ((name, name, label, name, *said), (name, name, name, label, *said)):
            self.assertEqual(judged([*ask, ask[1], *rest], disk(records)), records)
        # A datagram without a record, or a record without one, is a difference between the disks.
        self.assertNotEqual(disk(judged([*ask, *rest], disk((name, name, label, *said[1:])))), disk((name, name, label, *said[1:])))
        elsewhere = (40005, "10.0.2.2", 10, b"denied")
        for heard, records in (([*ask, *rest, elsewhere], plain), ([*ask, *rest[:-1]], plain), ([ask[0], *rest], plain),
                               ([*ask, *rest[1:], rest[0]], plain), ([*ask, *rest], (name, label, name, *said)),
                               ([*ask, *rest], (name, name, *said)), ([*ask, *rest], (name, name, label, label, *said)),
                               ([ask[0], (40009, *ask[1][1:]), *rest], plain), ([ask[0], *ask, *rest], plain),
                               ([*ask, *((40001, *row[1:]) for row in rest)], plain), ([rest[0], *ask, *rest[1:]], plain)):
            with self.subTest(heard=heard, records=records), self.assertRaises(ValueError):
                judged(heard, disk(records))

    def test_rel01_lanes_bind_the_esp_loader_builder_and_frame_suite(self):
        import test_frm02_e2e
        import test_rel01_e2e

        # The harness's plan and the judge's are separate copies; they must name the same disks.
        cases = (("clean-1", None), ("clean-2", None), ("journal-mac", ("loader", "reason=journal_mac")),
                 ("raw-missing", ("ready", "reason=raw_missing")), ("raw-selector", ("ready", "reason=raw_selector")),
                 ("raw-journal", ("ready", "reason=raw_mac")), ("raw-payload", ("ready", "reason=raw_digest")),
                 ("fixture-root", ("loader", "reason=raw_authority")),
                 ("impostor-root", ("loader", "reason=raw_authority")))
        linux = (("dev-linux", None), ("dev-linux-files", None), ("dev-linux-lost", None),
                 ("dev-linux-cut", None), ("dev-linux-tree", None), ("dev-linux-limited", None),
                 ("dev-linux-killed", None), ("dev-linux-udp", None), ("dev-linux-memory", None),
                 ("dev-linux-code", ("ready", "reason=loaded_digest")),
                 ("dev-linux-short", ("ready", "reason=loaded_elf")),
                 ("dev-linux-recover", ("ready", "reason=ext4_needs_recovery")),
                 ("dev-linux-64bit", ("ready", "reason=ext4_64bit")), ("linux-withheld", None))
        self.assertEqual(gate.frame.REL_CASES, cases)
        self.assertEqual(test_rel01_e2e.PROGRAM_CASES, tuple(case for case, _ in linux))
        self.assertEqual({case: ("ready", "reason=" + reason)
                          for case, reason in test_rel01_e2e.PROGRAM_REFUSALS.items()},
                         {case: end for case, end in linux if end})
        self.assertEqual(gate.frame.REL_PROGRAM, set(test_rel01_e2e.PROGRAM_CASES))
        self.assertEqual({case: gate.frame.rel_sent(case) for case, _ in (*cases, *linux)},
                         {case: test_rel01_e2e.SENT.get(case, ["arp"]) if case in test_rel01_e2e.PROGRAM_RUNS else None
                          for case, _ in (*cases, *linux)})
        self.assertEqual(test_rel01_e2e.GUEST_CASES, tuple(case for case, _ in cases))
        self.assertEqual({case: "reason=" + reason for case, reason in test_rel01_e2e.RAW_REFUSALS.items()},
                         {case: end[1] for case, end in cases if end and end[0] == "ready"})
        self.assertEqual({case: ("loader", "reason=" + reason)
                          for case, reason in test_rel01_e2e.AUTHORITY_REFUSALS.items()},
                         {case: end for case, end in cases if case.endswith("-root")})
        # fos-n2tl3: the dev root signs exactly the domain, the ISA and the release key, through
        # openssl alone. A scratch key stands in here; its signature checks against its own key.
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            pem, seed, public = test_rel01_e2e.scratch_key(scratch, "root")
            again = test_rel01_e2e.scratch_key(scratch, "copy", seed)
            self.assertEqual(again[1:], (seed, public))
            release = bytes(range(32))
            message = test_rel01_e2e.dev_certificate_message("aarch64", release)
            self.assertEqual(message, b"FOS-QEMU-DEV-RELEASE-V1\0\x02\x00" + release)
            fixed = b"FOSRAW01" + bytes(128)
            wire = test_rel01_e2e.granted_selector(fixed, "aarch64", release, pem, scratch)
            self.assertEqual((len(wire), wire[:8], wire[8:136], wire[136:168]),
                             (232, b"FOSRAW02", bytes(128), release))
            (scratch / "pub.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + public)
            (scratch / "sig").write_bytes(wire[168:])
            (scratch / "msg").write_bytes(message)
            for statement, verdict in ((message, 0), (message[:-1] + b"\1", 1)):
                (scratch / "msg").write_bytes(statement)
                check = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-rawin",
                                        "-inkey", str(scratch / "pub.der"), "-in", str(scratch / "msg"),
                                        "-sigfile", str(scratch / "sig")], capture_output=True, timeout=60)
                self.assertEqual(int(check.returncode != 0), verdict)
            with self.assertRaises(ValueError):
                test_rel01_e2e.granted_selector(fixed[:-1], "aarch64", release, pem, scratch)
            # fixture-root is certified by the loader's own pinned fixture key; impostor-root by a key
            # made for that disk alone; the dev cases by the owner's key, which nothing here reads.
            cold = (gate.ROOT / gate.frame.DEV_ROOT_SOURCE).read_text(encoding="utf-8")
            pinned = cold[cold.index("const QEMU_RELEASE: [u8; 32] = ["):]
            pinned = bytes(int(w, 16) for w in re.findall(r"0x([0-9a-fA-F]{2})", pinned[:pinned.index("];")]))
            self.assertEqual(len(pinned), 32)
            for name in "fab":
                (scratch / name).mkdir()
            fixture = test_rel01_e2e.authority_signer("fixture-root", scratch / "f")
            impostors = [test_rel01_e2e.authority_signer("impostor-root", scratch / name) for name in "ab"]
            self.assertEqual(fixture[1], pinned)
            self.assertEqual(len({pinned, *(public for _, public in impostors)}), 3)
            for case in ("dev-root", "dev-root-init", "dev-served", "dev-served-bad", "dev-linux", "dev-linux-files",
                         "dev-linux-lost", "dev-linux-cut", "dev-linux-tree", "dev-linux-limited", "dev-linux-killed",
                         "dev-linux-udp", "dev-linux-memory", "dev-linux-code", "dev-linux-short", "dev-linux-recover",
                         "dev-linux-64bit"):
                self.assertEqual(test_rel01_e2e.authority_signer(case, scratch),
                                 (test_rel01_e2e.DEV_ROOT_KEY, None))
            for case in ("clean-1", "journal-mac", "raw-selector", "linux-withheld"):
                with self.assertRaises(ValueError):
                    test_rel01_e2e.authority_signer(case, scratch)
        # dev-root-init seals Nucleus's Status defect: the first byte of the first writable PT_LOAD
        # that has file bytes, inverted, and nothing else.
        def elf(*loads):
            image = bytearray(0x400)
            image[:4] = b"\x7fELF"
            struct.pack_into("<Q", image, 32, 64)
            struct.pack_into("<HH", image, 54, 56, len(loads))
            for index, (kind, flags, offset, size) in enumerate(loads):
                struct.pack_into("<IIQQQQ", image, 64 + 56 * index, kind, flags, offset, 0x1000 * index, 0, size)
                image[offset:offset + size] = bytes(range(1, size + 1))
            return bytes(image)
        program = elf((1, 5, 0x100, 16), (1, 6, 0x200, 0), (4, 6, 0x280, 8), (1, 6, 0x300, 8))
        defect = test_rel01_e2e.status_defect(program)
        self.assertEqual([i for i in range(len(program)) if program[i] != defect[i]], [0x300])
        self.assertEqual(defect[0x300], program[0x300] ^ 0xFF)
        with self.assertRaises(ValueError):
            test_rel01_e2e.status_defect(elf((1, 5, 0x100, 16), (1, 6, 0x200, 0)))
        # fos-a5chj: the code defect inverts the entry point's first byte and nothing else.
        linux_elf = bytearray(elf((1, 4, 0x100, 16), (1, 5, 0x200, 64)))
        struct.pack_into("<Q", linux_elf, 24, 0x1008)
        defect = test_rel01_e2e.code_defect(bytes(linux_elf))
        self.assertEqual([i for i in range(len(defect)) if linux_elf[i] != defect[i]], [0x208])
        struct.pack_into("<Q", linux_elf, 24, 0x2000)
        with self.assertRaises(ValueError):
            test_rel01_e2e.code_defect(bytes(linux_elf))
        # fos-1njuo: each segment maps its whole pages, and the stack its 32. Nothing between or past
        # the segments is mapped at the start; on aarch64 the signal trampoline's page is.
        for spans, machine, pages in ((((0, 0x1000),), 0x3E, 33), (((0, 0xFFF), (0x1FF0, 0x20)), 0x3E, 35),
                                      (((0, 0x1001), (0x12000, 1), (0x23800, 0x800)), 0x3E, 36),
                                      (((0, 0x1001), (0x12000, 1), (0x23800, 0x800)), 0xB7, 37),
                                      (((0x400000, 0x1000), (0x401000, 0x300001)), 0xB7, 803)):
            image = bytearray(elf(*((1, 4, 0x100, 0) for _ in spans)))
            struct.pack_into("<H", image, 18, machine)
            for index, (va, size) in enumerate(spans):
                struct.pack_into("<Q", image, 64 + 56 * index + 16, va)
                struct.pack_into("<Q", image, 64 + 56 * index + 40, size)
            self.assertEqual(test_rel01_e2e.program_facts(bytes(image)),
                             f"pages={pages} yields=0 status=0 personality=linux ok")
            for case in test_rel01_e2e.PROGRAM_RUNS:
                self.assertTrue(re.fullmatch(gate.frame.REL_PROC[case],
                                             test_rel01_e2e.program_facts(bytes(image))))
        # The data volume is read back by walking it, not by where the writer put things.
        content = os.urandom(9000)
        volume = test_rel01_e2e.ext4_volume(40, "bin/hello", content)
        inode_table, = struct.unpack_from("<I", volume, 4096 + 8)

        def walk(number):
            inode = volume[inode_table * 4096 + (number - 1) * 256:][:256]
            size, = struct.unpack_from("<I", inode, 4)
            _, entries, _, depth, _, logical, count, _, block = struct.unpack_from("<HHHHIIHHI", inode, 40)
            self.assertEqual((entries, depth, logical, count), (1, 0, 0, -(-size // 4096)))
            return inode[1] >> 4, volume[block * 4096:][:size]

        number = 2
        for name in (b"bin", b"hello"):
            kind, directory = walk(number)
            self.assertEqual((kind, len(directory)), (4, 4096))
            found, at = {}, 0
            while at < 4096:
                number, length, size = struct.unpack_from("<IHB", directory, at)
                found[directory[at + 8:at + 8 + size]] = number
                at += length
            self.assertEqual((at, set(found)), (4096, {b".", b"..", name}))
            number = found[name]
        self.assertEqual(walk(number), (8, content))
        used = sum(byte.bit_count() for byte in volume[2 * 4096:2 * 4096 + 5])
        self.assertEqual((len(volume), used, *struct.unpack_from("<II", volume, 1024 + 12)), (40 * 4096, 17, 23, 116))
        for blocks, data in ((16, content), (40, b"")):
            with self.assertRaises(ValueError):
                test_rel01_e2e.ext4_volume(blocks, "bin/hello", data)
        # fos-9xdjs.3: the same with a directory of three blocks, and what is left once the program has
        # removed three names: the others, and one file less, with its inode and block.
        many = test_rel01_e2e.MANY
        kept = {name: file for name, file in many.items() if name[:3] not in ("050", "060", "150")}
        self.assertEqual((len(many), len(kept), set(many.values()) - set(kept.values())), (202, 199, {50}))
        disk = bytearray(64 * 512)
        disk[512:520] = b"EFI PART"
        struct.pack_into("<QII", disk, 512 + 72, 2, 2, 128)
        for at, kind, lba in ((1024, test_frm02_e2e.ESP_TYPE, 32), (1024 + 128, test_frm02_e2e.DATA_TYPE, 56)):
            struct.pack_into("<16s16xQQ", disk, at, kind, lba, lba + 1)
        disk[64 * 512:] = test_rel01_e2e.ext4_volume(140, "bin/hello", content, many)
        # fos-k2d41: the times that go with it are those of the disk that the guest leaves, here of the file 060
        # and of the directory. One that it did not set, or one out of order, is refused; no other is taken over.
        node = 64 * 512 + 4 * 4096 + 12 * 256
        places = ((node + 61 * 256 + 12, node + 61 * 256 + 132), (node + 16, node + 136), (node + 12, node + 132))
        left = bytearray(disk)
        for second, (low, more) in enumerate(places):
            struct.pack_into("<I", left, low, 1_766_000_001 + second)
            struct.pack_into("<I", left, more, 5 << 2)
        struct.pack_into("<I", left, node + 8, 1_766_000_009)
        gone = test_rel01_e2e.emptied(bytes(disk), bytes(left))
        volume = 64 * 512
        self.assertEqual([test_rel01_e2e.ext4_dates(gone, node)[at] for at in (1, 2)],
                         [1_766_000_002 * 10**9 + 5, 1_766_000_003 * 10**9 + 5])
        self.assertEqual(test_rel01_e2e.ext4_dates(gone, node)[0], test_rel01_e2e.ext4_dates(disk, node)[0])
        for low, more in places:
            late = bytearray(left)
            struct.pack_into("<I", late, low, 1_766_000_004)
            for wrong in (left[:low] + disk[low:low + 4] + left[low + 4:], late):
                if wrong is late and low == places[2][0]:
                    continue
                with self.subTest(low=low), self.assertRaisesRegex(ValueError, "a name went at"):
                    test_rel01_e2e.emptied(bytes(disk), bytes(wrong))
        for data, names, spare, mode in ((bytes(disk), many, (19, 14), 0o40755),
                                         (gone, kept, (20, 15), 0o40705)):
            volume = data[64 * 512:]
            table = 4 * 4096
            modes = [struct.unpack_from("<H", volume, table + number * 256)[0] for number in range(128)]
            self.assertEqual([m for m in modes if m >> 12 == 4], [0o40755, 0o40755, mode])

            def inode(number):
                raw = volume[inode_table * 4096 + (number - 1) * 256:][:256]
                size, links, block = (struct.unpack_from(form, raw, at)[0] for form, at in (("<I", 4), ("<H", 26), ("<I", 60)))
                return links, volume[block * 4096:][:size]

            def entries(number):
                links, raw = inode(number)
                found, at = [], 0
                while at < len(raw):
                    target, length, size, kind = struct.unpack_from("<IHBB", raw, at)
                    self.assertTrue(8 + size <= length <= 4096 - at % 4096)
                    if target:
                        found.append((raw[at + 8:at + 8 + size].decode(), kind, target))
                    at += length
                self.assertEqual(links, sum(kind == 2 for _, kind, _ in found))
                return found

            top = entries(2)
            self.assertEqual([entry[:2] for entry in top], [(".", 2), ("..", 2), ("bin", 2), ("many", 2)])
            found = entries(top[3][2])
            self.assertEqual([(name, kind) for name, kind, _ in found[2:]], [(name, 1) for name in names])
            self.assertEqual(len(inode(top[3][2])[1]), 3 * 4096)
            for name, _, number in found[2:]:
                links = [*names.values()].count(names[name])
                self.assertEqual(inode(number), (links, b"%03d" % names[name]))
            free = [8 * 4096 - sum(byte.bit_count() for byte in volume[at * 4096:][:4096]) for at in (2, 3)]
            self.assertEqual(free, list(struct.unpack_from("<II", volume, 1024 + 12)))
            self.assertEqual(free, list(struct.unpack_from("<HH", volume, 4096 + 12)))
            self.assertEqual(free, list(spare))
            tree = test_rel01_e2e.ext4_tree(volume)
            self.assertEqual({name: (node.links, node.data) for name, node in tree.items() if node.mode >> 12 == 8},
                             {"bin/hello": (1, content)} | {"many/" + name: (
                                 [*names.values()].count(file), b"%03d" % file) for name, file in names.items()})
        # fos-9xdjs.1: that reader refuses a bitmap, count, link, extent or record that is off by one bit.
        lost = test_rel01_e2e.ext4_volume(140, "bin/hello", content, test_rel01_e2e.LOST)
        node = 4 * 4096 + 14 * 256
        self.assertEqual(test_rel01_e2e.ext4_tree(lost)["many/gone"].data, b"001")
        for at in (2 * 4096 + 3, 3 * 4096 + 2, 1024 + 12, 1024 + 16, 4096 + 12, 4096 + 14, node + 26, node + 60,
                   12 * 4096 + 4):
            with self.subTest(at=at), self.assertRaises(ValueError):
                test_rel01_e2e.ext4_tree(lost[:at] + bytes([lost[at] ^ 1]) + lost[at + 1:])
        # fos-4l01l: the same file as a symbolic link. One of 60 bytes or more has a block for what it says. In a
        # shorter one that is where the extents were, and the block is free.
        many = test_rel01_e2e.ext4_tree(lost)["many"].blocks[0] * 4096
        linked = bytearray(lost)
        struct.pack_into("<HHI", linked, node, 0o120777, 0, 60)
        with self.assertRaisesRegex(ValueError, "type of 'many/gone'"):
            test_rel01_e2e.ext4_tree(linked)
        linked[linked.index(b"gone", many) - 1] = 7
        long = test_rel01_e2e.ext4_tree(linked)["many/gone"]
        self.assertEqual((long.mode, len(long.blocks), long.data), (0o120777, 1, b"001" + bytes(57)))
        struct.pack_into("<I", linked, node + 4, 59)
        with self.assertRaisesRegex(ValueError, "blocks of inode 15"):
            test_rel01_e2e.ext4_tree(linked)
        struct.pack_into("<I", linked, node + 28, 0)
        linked[node + 40:node + 99] = b"../links/" * 6 + b"where"
        with self.assertRaisesRegex(ValueError, "bitmap in block 2"):
            test_rel01_e2e.ext4_tree(linked)
        linked[2 * 4096 + long.blocks[0] // 8] ^= 1 << long.blocks[0] % 8
        for form, at in (("<I", 1024 + 12), ("<H", 4096 + 12)):
            struct.pack_into(form, linked, at, *(count + 1 for count in struct.unpack_from(form, linked, at)))
        short = test_rel01_e2e.ext4_tree(linked)["many/gone"]
        self.assertEqual((short.blocks, short.data), ([], b"../links/" * 6 + b"where"))
        # What the program may leave there, and what it may not.
        left = {name: test_rel01_e2e.Ext4Node(mode, links, [40] * blocks, data or b"", ())
                for name, (mode, links, blocks, data) in test_rel01_e2e.LINKS.items()}
        self.assertIsNone(test_rel01_e2e.links_divergence(left))
        for name, other in (("/two", {"links": 2}), ("/short", {"data": b"two"}), ("/moved", {"blocks": []}),
                            ("/hello", {"mode": 0o100777}), ("", {"links": 3})):
            with self.subTest(name=name, other=other):
                wrong = test_rel01_e2e.links_divergence(left | {name: left[name]._replace(**other)})
                self.assertTrue(wrong and wrong.startswith("/data/links has {" + repr(name) + ": "), wrong)
        self.assertIn("'/long': (", test_rel01_e2e.links_divergence(left | {"/long": left["/moved"]}))
        self.assertIn("'/one': None", test_rel01_e2e.links_divergence(
            {name: node for name, node in left.items() if name != "/one"}))
        # A disk that changed nothing, or lost the new file to the power cut, is not what the case wants.
        disk[64 * 512:] = lost
        struct.pack_into("<Q", disk, 1024 + 128 + 40, len(disk) // 512 - 1)
        self.assertIn("wrong files ['many/gone', 'many/moved', 'many/new', 'many/old'], new=None",
                      test_rel01_e2e.lost_divergence("power cut", bytes(disk), bytes(disk), 3, b"new"))
        # fos-wzf29: that same disk is right for a program that takes away all it made, but for the file
        # that the last part leaves. One where a file from before has other bytes, another name or another
        # time, or where a free block is in use, is not.
        whole = bytes(disk)
        self.assertEqual(test_rel01_e2e.tree_divergence(whole, whole), "no file `dated`")
        old = 64 * 512 + test_rel01_e2e.ext4_tree(lost)["many/old"].blocks[0] * 4096
        many_at = 64 * 512 + test_rel01_e2e.ext4_tree(lost)["many"].blocks[0] * 4096
        file_at = 64 * 512 + 4 * 4096 + 14 * 256
        for at, says in ((old, r"wrong files \['many/old'\]"), (many_at + 24 + 8, r"wrong files .*'many/old'"),
                         (file_at + 8, "wrong files .*'many/"), (file_at + 136, "wrong files .*'many/"),
                         (64 * 512 + 2 * 4096 + 3, "bitmap in block 2")):
            with self.subTest(at=at):
                self.assertRegex(test_rel01_e2e.tree_divergence(
                    whole, whole[:at] + bytes([whole[at] ^ 2]) + whole[at + 1:]), says)
        # fos-k2d41: an inode as Linux 6.12 left it after `utimensat` with 4589934592, at 11:40:28.629 on
        # 2026-12-23. And what that part of the program may leave: each time but its own is wrong.
        inode = bytearray(256)
        for at, value in ((8, 0x1194D800), (12, 0x6B2BB32C), (16, 0x1194D800), (128, 32), (132, 0x95F71D00),
                          (136, 1), (140, 1), (144, 0x6B2BB32C), (148, 0x95F71D00)):
            struct.pack_into("<I", inode, at, value)
        at_629 = 1798026028_629000000
        self.assertEqual(test_rel01_e2e.ext4_dates(inode, 0), (4589934592 * 10**9,) * 2 + (at_629,) * 2)
        inode[128] = 4
        with self.assertRaises(ValueError):
            test_rel01_e2e.ext4_dates(inode, 0)
        made = 1_766_000_003 * 10**9
        good = [-86399_999999999, 4589934592_999999999, made + 1, made]
        dated = test_rel01_e2e.Ext4Node(0o100644, 1, [], b"", tuple(good))
        top = (0, made, made, 0)
        self.assertIsNone(test_rel01_e2e.dates_divergence(dated, top))
        for index, value, says in ((0, good[0] - 1, "was read at"), (1, good[1] - 999_999_999, "was read at"),
                                   (2, made, "was made at"), (3, 0, "was made at"), (2, made + 10**13, "was made at")):
            with self.subTest(index=index, value=value):
                dates = tuple(value if at == index else good[at] for at in range(4))
                self.assertIn(says, test_rel01_e2e.dates_divergence(dated._replace(dates=dates), top))
        for other in ({"mode": 0o100600}, {"links": 2}, {"data": b"x"}):
            self.assertIn("`dated` is", test_rel01_e2e.dates_divergence(dated._replace(**other), top))
        for wrong in ((0, 0, made, 0), (0, made, 0, 0)):
            self.assertIn("the directory", test_rel01_e2e.dates_divergence(dated, wrong))
        # fos-gmu0o.17: one rename, sector by sector. The guest's order leaves a good disk at every cut.
        # The old order loses the file, a link not counted could free it, and a new record with its start
        # first is no record yet.
        cut = test_rel01_e2e.ext4_volume(140, "bin/hello", content, test_rel01_e2e.CUT)
        names = 64 * 512 + test_rel01_e2e.ext4_tree(cut)["many"].blocks[0] * 4096
        disk[64 * 512:] = cut
        struct.pack_into("<16s16xQQ", disk, 1024 + 256, b"log", 34, 55)
        disk[1024 + 256 + 56:1024 + 256 + 70] = "WITNESS".encode("utf-16-le")
        before, new = bytes(disk), test_rel01_e2e.cut_name("moved")
        number, = struct.unpack_from("<I", before, names + 24)
        links = 64 * 512 + 4 * 4096 + (number - 1) * 256 + 26

        def write(at, form, *values):
            struct.pack_into(form, disk, at, *values)
            return at // 512 * 512, bytes(disk[at // 512 * 512:][:512])

        counted = write(links, "<H", 2)
        struct.pack_into("<IHBB40s", disk, names + 1004, number, 4096 - 1004, 40, 1, new[5:].encode("ascii"))
        start, end = write(names + 960, "<H", 48), write(names + 1052, "0s", b"")
        old_gone, uncounted = write(names + 16, "<H", 24), write(links, "<H", 1)
        old_first = (names, old_gone[1])
        after, kept_gone = bytes(disk), write(names + 16, "<H", 36)
        right = (counted, end, start, old_gone, uncounted)
        rename = ((("many/old"),), {new: b"000"}, 4)
        for writes, says in ((right, None), ((counted, start, end, old_gone, uncounted), "1: many/moved"),
                             ((counted, old_first, end, start, uncounted), "many/old is lost under both names"),
                             ((counted, end, start, kept_gone, uncounted), "many/kept is wrong"),
                             ((end, start, counted, old_gone, uncounted), "link counts"),
                             (right[:3], "made 0 of 1 changes"), (right[:4], "does not lead to the disk")):
            with self.subTest(says=says):
                flushed = [entry for one in writes for entry in (one, None)]
                wrong, costs = test_rel01_e2e.cut_divergence(before, flushed, after, (rename,))
                self.assertEqual(wrong and says in wrong, says and True, wrong)
                self.assertEqual(says or costs, says or [[5, 5]])
        # A change that only takes a name away is a change too. This one leaves the file's block in use.
        wrong, _ = test_rel01_e2e.cut_divergence(
            before, [*right, kept_gone], bytes(disk), (rename, (("many/kept",), {}, 3)))
        self.assertRegex(wrong, "^end: .*bitmap in block 2")
        # The disk that fails keeps through a power cut what was flushed and nothing else.
        with tempfile.TemporaryFile() as file:
            failing = test_frm02_e2e.FailingDisk([range(1024, 1536)])
            failing.kept[:] = bytes(2048)
            file.write(bytes(2048))
            self.assertEqual([failing._write(file, 0, b"a" * 512, False), failing._flush(file),
                              failing._write(file, 512, b"b" * 512, False),
                              failing._write(file, 1536, b"c" * 512, True)], [0, None, 0, 0])
            self.assertIsNone(failing.cut)
            self.assertTrue(failing.fault)
            self.assertEqual([failing._write(file, at, b"d" * 1024, False) for at in (512, 1024, 1535)], [5, 5, 5])
            self.assertEqual(failing.cut, b"a" * 512 + bytes(1024) + b"c" * 512)
            self.assertIsNone(failing.fault)
            failing._write(file, 1536, b"e" * 512, False)
            self.assertEqual(failing.kept, failing.cut)
            failing._flush(file)
            file.seek(0)
            self.assertEqual(failing.kept, b"a" * 512 + b"b" * 512 + bytes(512) + b"e" * 512)
            self.assertEqual(failing.kept, file.read())
        self.assertEqual(set(gate.frame.REL_LANES.values()), {"x86_64", "aarch64"})

        # The loader is read back from the generated disk's FAT16 ESP, not taken from the input.
        with tempfile.TemporaryDirectory() as tmp:
            efi = os.urandom(70000)
            disk = test_frm02_e2e.build_fat16_esp_image(
                Path(tmp) / "esp.img", efi, b"BOOTX64 EFI", b"attempt=x\n", disk_signature=7).read_bytes()
        first, last = struct.unpack_from("<QQ", disk, 1024 + 32)
        esp = disk[first * 512:(last + 1) * 512]
        self.assertEqual(test_rel01_e2e.esp_file(esp, test_rel01_e2e.LOADER_PATH["x86_64"]), efi)
        at = esp.index(efi[:4096])
        altered = esp[:at + 100] + bytes([esp[at + 100] ^ 1]) + esp[at + 101:]
        self.assertNotEqual(test_rel01_e2e.esp_file(altered, test_rel01_e2e.LOADER_PATH["x86_64"]), efi)
        for path in (test_rel01_e2e.LOADER_PATH["aarch64"], test_rel01_e2e.LOADER_PATH["x86_64"][:2]):
            with self.assertRaises(ValueError):
                test_rel01_e2e.esp_file(esp, path)
        # Past the deadline is the guest's failure. So is a crash of QEMU, for a guest can cause that. Only a signal
        # with which somebody ends a process is the host's.
        self.assertEqual(test_rel01_e2e.stop_kind(dict(timed_out=True, returncode=None)), "deadline")
        for sent in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
            self.assertEqual(test_rel01_e2e.stop_kind(dict(timed_out=False, returncode=-sent)), "host")
        for crash in (0, 1, -signal.SIGABRT, -signal.SIGSEGV, -signal.SIGBUS, -signal.SIGILL, -signal.SIGFPE):
            self.assertEqual(test_rel01_e2e.stop_kind(dict(timed_out=False, returncode=crash)), "exit")
        # fos-zzfwd: a deadline before the firmware handed over, with the disk exactly as built, did not run.
        self.assertTrue(test_rel01_e2e.no_guest_ran(dict(unreached=True), disk, disk))
        for result, after in ((dict(unreached=True), disk[:-1] + bytes([disk[-1] ^ 1])), (dict(unreached=False), disk),
                              (dict(unreached=1), disk)):
            self.assertFalse(test_rel01_e2e.no_guest_ran(result, disk, after))

        manifest = dict(self.expected, run=str(uuid.uuid4()))
        stale = dict(manifest, run=str(uuid.uuid4()))
        run = "rel01-" + uuid.UUID(manifest["run"]).hex
        efi_sha, builder, program_sha = "c" * 64, "e" * 64, "8" * 64
        loader = ("loader slot=0 trial=0 exit_boot_services=1 bootinfo_validated=1 "
                  "probe_signature=1 probe_chain=1 probe_journal=1")
        ready = ("ready granule=4096 status=brought_up frames=7153 restored=7153 passes=2 "
                 "elf=1 bootfs=1 file=1 root=1 workers=2 turns=4 resumes=2 idle=1 "
                 "user=1 isolated=1 table=1 calls=8 dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1 "
                 "heap=64 slab=1 reclaimed=64 ticks=4 guards=2")
        stages = {
            "x86_64": ("q35", "qemu64,+smep,+smap,+x2apic,+rdrand", [
                loader, "handoff granule=4096 nx=1 smep=1 smap=1 x2apic=1 tsc_deadline=0 invtsc=0 "
                "entropy_sources=2 acpi=1 transfer_wiped=1",
                "mmu granule=4096 levels=4 wx=enforced smep=1 smap=1 guard=unmapped stack_mapped=1 "
                "handoff_mapped=1 bootinfo_bytes=296 bootinfo_ro=1",
                "trap bp_vector=3 bp_count=1 pf_vector=14 pf_count=1 pf_err=0 cr2_matched=1 "
                "info_write_fault=1 info_err=3 info_unchanged=1 protected=4",
                "timer source=x2apic_oneshot irqs=1 deferred_while_masked=1 tsc_monotonic=1", ready]),
            "aarch64": ("virt,gic-version=3", "max", [
                loader, "handoff el=1 granule=4096 desc=acpi pan=1 lse=1 gic=3 entropy_sources=2 transfer_wiped=1",
                "mmu granule=4096 levels=3 pan=1 wx=enforced wxn=1 guard=unmapped pl011=9000000 "
                "gicd=8000000 gicr=80a0000 hvc=1 stack_mapped=1 handoff_mapped=1 bootinfo_bytes=296 bootinfo_ro=1",
                "trap vectors_mapped=1 brk_ec=0x3c brk_count=1 abort_ec=0x25 abort_count=1 dfsc=7 far_matched=1 "
                "info_write_fault=1 info_dfsc=15 info_unchanged=1 protected=4",
                "timer source=gicv3_generic_timer ppi=30 irqs=1 deferred_while_masked=1", ready]),
        }

        # The tree's own loader decides whether the dev-root disks are due (checked below). Judge the
        # nine disks every tree needs as a tree without a root would.
        base_plan = mock.patch.object(gate.frame, "dev_root", return_value=None)
        base_plan.start()
        self.addCleanup(mock.patch.stopall)

        def rows_for(arch, plan=cases):
            machine, cpu, lines = stages[arch]
            rows = []
            for step, (case, end) in enumerate(plan, 1):
                attempt = f"{run}-{arch}-{case}"
                markers = []
                for line in lines:
                    stage, fields = line.split(" ", 1)
                    prefix = f"FOS_BOOT:{stage} arch={arch} attempt={attempt} "
                    if end and stage == end[0]:
                        markers.append(prefix + end[1] + " fail")
                        break
                    markers.append(prefix + fields + " ok")
                pinned_program = case in dict(linux)
                grant = ("validate init=withheld" if not case.startswith("dev-") else
                         "execute init=pinned" if pinned_program else "execute init=sealed service=sealed"
                         if case.startswith("dev-served") else "execute init=sealed")
                slot = [f"FOS_SLOT:verified arch={arch} attempt={attempt} slot=1 generation=1 bootfs=1 file=1 "
                        f"authority={grant} ok"] if pinned_program or case in gate.frame.REL_PROC else []
                if "pinned" in grant:
                    slot.append(f"FOS_SLOT:program arch={arch} attempt={attempt} path=bin/hello "
                                f"sha256={program_sha} ok")
                exits = {"dev-root-init": "pages=335 yields=0 status=6 ok",
                         "dev-served": "pages=35 yields=4 status=0 ok",
                         "dev-served-bad": "pages=35 yields=2 status=6 ok"}.get(
                    case, "pages=465 yields=0 status=0 personality=linux ok" if case in test_rel01_e2e.PROGRAM_RUNS
                    else "pages=335 yields=2 status=0 ok")
                proc = [f"FOS_PROC:exit arch={arch} attempt={attempt} {exits}"] if case in gate.frame.REL_PROC else []
                rows.append(dict(
                    run=run, tree="a", arch=arch, case=case, step=step, attempt=attempt, embedding="Native",
                    status="passed", machine=machine, cpu=cpu, first_stage="loader", stop="exit", returncode=0,
                    efi_sha256=efi_sha, loader_sha256=efi_sha, image_sha256="b" * 64, builder_sha256=builder,
                    firmware_sha256="f" * 64, init_sha256=None if pinned_program else "9" * 64,
                    service_sha256="8" * 64 if case.startswith("dev-served") else None,
                    program_sha256=program_sha if pinned_program else None, stack_depth=91232, marker_lines=markers,
                    slot_lines=slot, proc_lines=proc, sent=gate.frame.rel_sent(case), policy_sha256="7" * 64,
                    vars_template_sha256=None if (arch, case) == ("aarch64", "raw-missing") else "d" * 64))
                if case == "dev-linux-udp":
                    rows[-1]["tcp_echoes"] = [dict(server=port, client=40000 + port,
                                                     challenge_sha256=d * 64, echo_sha256=d * 64)
                                               for port, d in ((8, "a"), (9, "b"))]
            return rows

        def log_of(rows):
            return "\n".join("row=rel01 " + json.dumps(row) for row in rows)

        for name, arch in gate.frame.REL_LANES.items():
            rows = rows_for(arch)
            for step, row in enumerate(rows, 1):
                self.assertEqual(gate.rel_row("row=rel01 " + json.dumps(row), manifest, arch, step), row)
            # Only validated rows reach the report: no summary body, paths or guest bytes.
            safe = gate.record(manifest, name, 0, '{\n  "status": "passed"\n}\n/private/path\n' + log_of(rows))["log"]
            self.assertEqual(safe, "\n".join("row=rel01 " + json.dumps(row, sort_keys=True) for row in rows))
            self.assertEqual(gate.rel_verdict(safe, 0, manifest, arch, efi_sha, builder, gate.PASS), gate.PASS)
            for log, rc, efi_d, built, suite in (
                    (safe, None, efi_sha, builder, gate.PASS), (safe, 2, efi_sha, builder, gate.PASS),
                    (safe, 120, efi_sha, builder, gate.PASS), (safe, -9, efi_sha, builder, gate.PASS),
                    (safe, 0, None, builder, gate.PASS), (safe, 0, efi_sha, None, gate.PASS),
                    (safe, 0, efi_sha, builder, gate.MISSING)):
                self.assertEqual(gate.rel_verdict(log, rc, manifest, arch, efi_d, built, suite), gate.MISSING)
            for log, rc, efi_d, built, suite in (
                    (safe, 1, efi_sha, builder, gate.PASS), (safe, 0, "9" * 64, builder, gate.PASS),
                    (safe, 0, efi_sha, "9" * 64, gate.PASS), (safe, 0, efi_sha, builder, gate.FAIL),
                    (log_of(rows[:-1]), 0, efi_sha, builder, gate.PASS),
                    (log_of(rows + rows[-1:]), 0, efi_sha, builder, gate.PASS),
                    (log_of([rows[1], rows[0], *rows[2:]]), 0, efi_sha, builder, gate.PASS)):
                self.assertEqual(gate.rel_verdict(log, rc, manifest, arch, efi_d, built, suite), gate.FAIL)
            clean, mac, missing = rows[0], rows[2], rows[3]
            other = "aarch64" if arch == "x86_64" else "x86_64"
            truncated = clean["marker_lines"][:-1]
            refused = [*truncated, clean["marker_lines"][-1].split(" granule=")[0] + " reason=raw_missing fail"]
            for step, damaged, judged_as, context in (
                (1, clean | dict(tree="old"), arch, manifest), (1, clean | dict(status="failed"), arch, manifest),
                (1, clean | dict(embedding="Hosted"), arch, manifest), (1, clean | dict(step=True), arch, manifest),
                (1, clean | dict(loader_sha256="a" * 64), arch, manifest),
                (1, clean | dict(efi_sha256="0" * 64, loader_sha256="0" * 64), arch, manifest),
                (1, clean | dict(builder_sha256="z" * 64), arch, manifest),
                (1, clean | dict(firmware_sha256=None), arch, manifest),
                (1, clean | dict(vars_template_sha256=None), arch, manifest),
                (4, missing | dict(vars_template_sha256="d" * 64 if arch == "aarch64" else None), arch, manifest),
                (1, clean | dict(stack_depth=96 * 1024 + 1), arch, manifest),
                (1, clean | dict(stack_depth=True), arch, manifest), (1, clean | dict(stack_depth=0), arch, manifest),
                (1, clean | dict(stop="deadline"), arch, manifest), (1, clean | dict(stop="host"), arch, manifest),
                (1, clean | dict(first_stage=None), arch, manifest), (1, clean | dict(returncode=1), arch, manifest),
                (1, clean | dict(machine="pc"), arch, manifest), (1, clean | dict(cpu="host"), arch, manifest),
                (1, clean | dict(marker_lines=truncated), arch, manifest),
                (1, clean | dict(marker_lines=refused), arch, manifest),
                (1, clean | dict(slot_lines=[]), arch, manifest),
                (1, clean | dict(init_sha256=None), arch, manifest),
                (1, clean | dict(program_sha256=program_sha), arch, manifest),
                (1, clean | dict(init_sha256=None, program_sha256=program_sha), arch, manifest),
                (1, clean | dict(slot_lines=[clean["slot_lines"][0].replace("validate init=withheld",
                                                                            "execute init=sealed")]), arch, manifest),
                (8, rows[7] | dict(marker_lines=rows[2]["marker_lines"]), arch, manifest),
                (1, clean | dict(sent=["arp"]), arch, manifest), (1, clean | dict(policy_sha256=None), arch, manifest),
                (1, clean | dict(proc_lines=[]), arch, manifest),
                (1, clean | dict(proc_lines=clean["proc_lines"] * 2), arch, manifest),
                (1, clean | dict(proc_lines=[clean["proc_lines"][0].replace("status=0", "status=6")]), arch, manifest),
                (3, mac | dict(proc_lines=clean["proc_lines"]), arch, manifest),
                (3, mac | dict(slot_lines=clean["slot_lines"]), arch, manifest),
                (3, mac | dict(marker_lines=[]), arch, manifest),
                (4, missing | dict(marker_lines=missing["marker_lines"][:-1]), arch, manifest),
                (1, clean | dict(extra=1), arch, manifest),
                (1, {k: v for k, v in clean.items() if k != "stop"}, arch, manifest),
                (2, clean, arch, manifest), (1, clean, other, manifest), (1, clean, arch, stale),
            ):
                with self.assertRaises(ValueError):
                    gate.frame.rel_observation(damaged, context, judged_as, step)
                lane = {isa: lane for lane, isa in gate.frame.REL_LANES.items()}[judged_as]
                bad = list(rows_for(judged_as))
                bad[step - 1] = damaged
                log = log_of(bad)
                self.assertEqual(gate.rel_verdict(log, 0, context, judged_as, efi_sha, builder, gate.PASS), gate.FAIL)
                self.assertIn(f"row=invalid-rel01 step={step} ", gate.record(context, lane, 0, log)["log"])
            # A firmware-only stall keeps its bounded coordinates in the report (fos-zzfwd, fos-xpv88);
            # a row's other text, such as a path in a stage name, never reaches it.
            stalled = clean | dict(status="failed", stop="deadline", first_stage=None, returncode=None,
                                   marker_lines=[], slot_lines=[])
            noted = gate.record(manifest, name, 1, log_of([stalled]))["log"]
            self.assertEqual(noted, "row=invalid-rel01 step=1 mismatch=status stop=deadline first_stage=none "
                                    f"firmware_sha256={'f' * 64} vars_template_sha256={clean['vars_template_sha256']}")
            hostile = clean | dict(status="/private/secret", stop="/private/secret", first_stage="/private/secret",
                                   returncode=10 ** 6, firmware_sha256="/private/secret")
            noted = gate.record(manifest, name, 1, log_of([hostile]))["log"]
            self.assertNotIn("secret", noted)
            self.assertTrue(noted.startswith("row=invalid-rel01 step=1 mismatch=status"))

            # The runner emits every planned step even when a deadline preceded firmware handoff.
            # A later refusal still has to prove its own case, in its original slot.
            partial = [row if i in (4, 9) else row | dict(status="did-not-run", stop="deadline",
                       first_stage=None, returncode=None, marker_lines=[], slot_lines=[])
                       for i, row in enumerate(rows, 1)]
            saved = gate.record(manifest, name, 2, log_of(partial))["log"]
            with self.subTest(sparse=arch):
                self.assertEqual(gate.rel_verdict(saved, 2, manifest, arch, efi_sha, builder, gate.PASS),
                                 gate.MISSING)
            for rc in (0, 1):
                self.assertEqual(gate.rel_verdict(saved, rc, manifest, arch, efi_sha, builder, gate.PASS),
                                 gate.FAIL)
            for damaged in (saved.replace("step=2 ", "step=1 "), saved.replace("step=2 ", "step=3 "),
                            "\n".join(saved.splitlines()[1:]), saved + "\n" + saved.splitlines()[0]):
                self.assertEqual(gate.rel_verdict(damaged, 2, manifest, arch, efi_sha, builder, gate.PASS),
                                 gate.FAIL)
            for step, damaged in ((1, stalled), (1, hostile), (1, partial[0] | dict(tree="b" * 40)),
                                  (4, rows[8]), (9, rows[3]), (9, rows[8] | dict(attempt=rows[3]["attempt"]))):
                bad = partial.copy()
                bad[step - 1] = damaged
                log = gate.record(manifest, name, 2, log_of(bad))["log"]
                self.assertEqual(gate.rel_verdict(log, 2, manifest, arch, efi_sha, builder, gate.PASS),
                                 gate.FAIL)
            for efi_d, built in (("9" * 64, builder), (efi_sha, "9" * 64)):
                self.assertEqual(gate.rel_verdict(saved, 2, manifest, arch, efi_d, built, gate.PASS), gate.FAIL)

        # fos-n2tl3: the root reader takes exactly one recognizable constant. While the loader embeds
        # no root the dev cases are not due; once it does, all are, and every lane needs them.
        base_plan.stop()
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / gate.frame.DEV_ROOT_SOURCE
            source.parent.mkdir(parents=True)
            const = "pub const QEMU_DEV_ROOT: Option<[u8; 32]> = "
            key = bytes(range(1, 33))
            some = const + "Some([\n    " + ", ".join(f"0x{b:02x}" for b in key) + ",\n]);\n"
            for text, root in ((const + "None;\n", None), (some, key)):
                source.write_text("// cold.rs\n" + text)
                self.assertEqual(gate.frame.dev_root(tmp), root)
                self.assertEqual(len(gate.frame.rel_cases(tmp)), 9 if root is None else 27)
                self.assertEqual(test_rel01_e2e.planned_cases(Path(tmp)),
                                 tuple(case for case, _ in gate.frame.rel_cases(tmp)))
            for text in (const + "None;\n" + const + "None;\n", some.replace("0x01", "0x1"),
                         some.replace("0x20,", ""), const + "Some(KEY);\n", ""):
                source.write_text(text)
                with self.assertRaises(ValueError):
                    gate.frame.dev_root(tmp)
        # This loader embeds the owner's dev root (2026-12-17): a real key, never the fixture.
        embedded = gate.frame.dev_root(gate.ROOT)
        self.assertTrue(embedded is None or (len(embedded) == 32 and embedded not in (pinned, bytes(32))))
        self.assertEqual(test_rel01_e2e.planned_cases(),
                         tuple(case for case, _ in gate.frame.rel_cases(gate.ROOT)))
        base_plan.start()
        dev_plan = (*cases, ("dev-root", None), ("dev-root-init", ("ready", "reason=loaded_status")),
                    ("dev-served", None), ("dev-served-bad", ("ready", "reason=loaded_status")), *linux)
        self.assertEqual(gate.frame.REL_CASES + gate.frame.REL_DEV_CASES, dev_plan)
        self.assertEqual(test_rel01_e2e.DEV_ROOT_CASES, ("dev-root", "dev-root-init", "dev-served", "dev-served-bad"))
        self.assertEqual(gate.frame.REL_SERVED, set(test_rel01_e2e.SERVED_CASES))
        # The loader refuses a boot whose attempt is longer than this, and says only that its configuration is invalid.
        loader = (gate.ROOT / "crates/frame/fos-boot/src/cfg.rs").read_text()
        self.assertIn(f"pub const MAX_ATTEMPT_LEN: usize = {test_rel01_e2e.MAX_ATTEMPT};", loader)
        for case, _ in dev_plan:
            attempt = f"rel01-{uuid.UUID(int=0).hex}-aarch64-{case}"
            self.assertLessEqual(len(attempt), test_rel01_e2e.MAX_ATTEMPT, case)
        with mock.patch.object(gate.frame, "dev_root", return_value=bytes(range(32))):
            for name, arch in gate.frame.REL_LANES.items():
                rows = rows_for(arch, dev_plan)
                # Two destinations alone cannot show that each reply returned on its own connection.
                udp = next(row for row in rows if row["case"] == "dev-linux-udp")
                pair = udp.pop("tcp_echoes")
                self.assertEqual(gate.rel_verdict(log_of(rows), 0, manifest, arch, efi_sha, builder,
                                                  gate.PASS, program_sha), gate.FAIL)
                a, b = pair
                for broken in (None, [], [a], [b, a], [a, b, b], [a, b | dict(server=9.0)],
                               [a, b | dict(client=True)], [a, b | dict(client=65536)],
                               [a, b | dict(client=a["client"])], [a, b | dict(data="raw")],
                               [a, b | dict(challenge_sha256="0" * 64, echo_sha256="0" * 64)],
                               [a, b | dict(challenge_sha256="a" * 64, echo_sha256="a" * 64)],
                               [a | dict(echo_sha256="b" * 64), b | dict(echo_sha256="a" * 64)]):
                    udp["tcp_echoes"] = broken
                    self.assertEqual(gate.rel_verdict(log_of(rows), 0, manifest, arch, efi_sha, builder,
                                                      gate.PASS, program_sha), gate.FAIL, broken)
                udp["tcp_echoes"] = pair
                # These disks run this run's own Linux program: another file fails, and none is unrun.
                for built, verdict in ((program_sha, gate.PASS), ("9" * 64, gate.FAIL), (None, gate.MISSING)):
                    self.assertEqual(gate.rel_verdict(log_of(rows), 0, manifest, arch, efi_sha, builder, gate.PASS,
                                                      built), verdict)
                # Without the dev cases, or with either one validated instead of executed, it fails.
                for kept in (9, 11, 13, 14, 15, 16, 19, 20, 21, 22, 23):
                    self.assertEqual(gate.rel_verdict(log_of(rows[:kept]), 0, manifest, arch, efi_sha, builder,
                                                      gate.PASS, program_sha), gate.FAIL)
                for step, damaged in (
                    (10, rows[9] | dict(slot_lines=rows[0]["slot_lines"])),
                    (10, rows[9] | dict(proc_lines=rows[10]["proc_lines"])),
                    (11, rows[10] | dict(proc_lines=rows[9]["proc_lines"])),
                    (11, rows[10] | dict(proc_lines=[])),
                    (11, rows[10] | dict(slot_lines=[])),
                    (11, rows[10] | dict(marker_lines=rows[9]["marker_lines"])),
                    # The service: none, the slot line of an init alone, another client's exit, the exit
                    # of a request that was served, and a service in a slot that seals none.
                    (12, rows[11] | dict(service_sha256=None)),
                    (12, rows[11] | dict(slot_lines=rows[9]["slot_lines"])),
                    (12, rows[11] | dict(proc_lines=rows[12]["proc_lines"])),
                    (13, rows[12] | dict(proc_lines=rows[11]["proc_lines"])),
                    (13, rows[12] | dict(marker_lines=rows[11]["marker_lines"])),
                    (10, rows[9] | dict(service_sha256="8" * 64)),
                    (10, rows[9] | dict(slot_lines=rows[11]["slot_lines"])),
                    # The program: another digest than its slot pins, a nonzero exit, no Linux calls,
                    # an init beside it, a refused copy that ran, and a run without the grant.
                    (14, rows[13] | dict(program_sha256="7" * 64)),
                    (14, rows[13] | dict(program_sha256=None)),
                    (14, rows[13] | dict(init_sha256="9" * 64)),
                    (14, rows[13] | dict(slot_lines=rows[13]["slot_lines"][:1])),
                    (14, rows[13] | dict(proc_lines=[rows[13]["proc_lines"][0].replace("status=0", "status=1")])),
                    (14, rows[13] | dict(proc_lines=[rows[13]["proc_lines"][0].replace(" personality=linux", "")])),
                    (14, rows[13] | dict(proc_lines=[])),
                    # The program's other half: a nonzero exit, no exit, and a refusal.
                    (15, rows[14] | dict(proc_lines=[rows[14]["proc_lines"][0].replace("status=0", "status=1")])),
                    (15, rows[14] | dict(proc_lines=[])),
                    (15, rows[14] | dict(marker_lines=rows[22]["marker_lines"], proc_lines=[])),
                    # The same on the disk that fails some writes.
                    (16, rows[15] | dict(proc_lines=[rows[15]["proc_lines"][0].replace("status=0", "status=1")])),
                    (16, rows[15] | dict(proc_lines=[])),
                    (16, rows[15] | dict(marker_lines=rows[22]["marker_lines"], proc_lines=[])),
                    # And on the disk that logs them.
                    (17, rows[16] | dict(proc_lines=[rows[16]["proc_lines"][0].replace("status=0", "status=1")])),
                    (17, rows[16] | dict(proc_lines=[])),
                    (17, rows[16] | dict(marker_lines=rows[22]["marker_lines"], proc_lines=[])),
                    # And when it removes a tree of directories.
                    (18, rows[17] | dict(proc_lines=[rows[17]["proc_lines"][0].replace("status=0", "status=1")])),
                    (18, rows[17] | dict(proc_lines=[])),
                    (18, rows[17] | dict(marker_lines=rows[22]["marker_lines"], proc_lines=[])),
                    # And when it runs under limits that refuse all it wants to change or send.
                    (19, rows[18] | dict(proc_lines=[rows[18]["proc_lines"][0].replace("status=0", "status=1")])),
                    (19, rows[18] | dict(proc_lines=[])),
                    (19, rows[18] | dict(marker_lines=rows[22]["marker_lines"], proc_lines=[])),
                    # And when it kills its child on an open connection.
                    (20, rows[19] | dict(proc_lines=[rows[19]["proc_lines"][0].replace("status=0", "status=1")])),
                    (20, rows[19] | dict(proc_lines=[])),
                    (20, rows[19] | dict(marker_lines=rows[22]["marker_lines"], proc_lines=[])),
                    # And when it looks a name up and exchanges datagrams.
                    (21, rows[20] | dict(proc_lines=[rows[20]["proc_lines"][0].replace("status=0", "status=1")])),
                    (21, rows[20] | dict(proc_lines=[])),
                    (21, rows[20] | dict(marker_lines=rows[22]["marker_lines"], proc_lines=[])),
                    (21, rows[20] | dict(sent=[*rows[20]["sent"], "udp 10.0.2.2:10"])),
                    (21, rows[20] | dict(sent=rows[20]["sent"][:-1])),
                    # And when its children use up the memory. They have nobody to send to.
                    (22, rows[21] | dict(proc_lines=[rows[21]["proc_lines"][0].replace("status=0", "status=1")])),
                    (22, rows[21] | dict(proc_lines=[])),
                    (22, rows[21] | dict(marker_lines=rows[22]["marker_lines"], proc_lines=[])),
                    (22, rows[21] | dict(sent=rows[19]["sent"])),
                    # The wire: a place that the policy does not name, one that is missing, nobody who wrote it
                    # down, a program sent to nobody that sent all the same, and a refused one that did.
                    (14, rows[13] | dict(sent=[*rows[13]["sent"], "tcp 10.0.2.2:9"])),
                    (14, rows[13] | dict(sent=rows[19]["sent"])),
                    (20, rows[19] | dict(sent=rows[13]["sent"])),
                    (20, rows[19] | dict(sent=["arp"])),
                    (19, rows[18] | dict(sent=None)),
                    (19, rows[18] | dict(sent=rows[19]["sent"])),
                    (23, rows[22] | dict(sent=["arp"])),
                    (19, {key: value for key, value in rows[18].items() if key != "policy_sha256"}),
                    (23, rows[22] | dict(proc_lines=[rows[13]["proc_lines"][0] + "-code"])),
                    (23, rows[22] | dict(marker_lines=rows[23]["marker_lines"])),
                    (24, rows[23] | dict(slot_lines=[])),
                    # A volume refused for another feature than it has, and one whose program ran.
                    (25, rows[24] | dict(marker_lines=rows[25]["marker_lines"])),
                    (26, rows[25] | dict(marker_lines=rows[24]["marker_lines"])),
                    (26, rows[25] | dict(marker_lines=rows[13]["marker_lines"], proc_lines=rows[13]["proc_lines"])),
                    (27, rows[26] | dict(proc_lines=[])),
                    (27, rows[26] | dict(slot_lines=[rows[26]["slot_lines"][0].replace(
                        "validate init=withheld", "execute init=pinned")])),
                ):
                    bad = list(rows)
                    bad[step - 1] = damaged
                    self.assertEqual(gate.rel_verdict(log_of(bad), 0, manifest, arch, efi_sha, builder, gate.PASS,
                                                      program_sha), gate.FAIL)
                    self.assertIn(f"row=invalid-rel01 step={step} ", gate.record(manifest, name, 0, log_of(bad))["log"])

        # Judged with its builds: the lane needs this run's EFI and fos-image, and the FRM suite on it.
        name, arch = next(iter(gate.frame.REL_LANES.items()))
        efi_cmd = ["rch", "exec", "--require-remote", "--", "cargo", "build", "--target", arch + "-unknown-uefi"]
        rel_cmd = ["rch", "exec", "--require-remote", "--", "cargo", "build", "--bin", "fos-image"]
        expected = dict(manifest, fixtures={}, subjects={}, commands={
            "efi-" + arch: efi_cmd, gate.REL01_BUILD: rel_cmd, name: ["python3", "-IB", gate.frame.REL_SCRIPT]})
        finished = "    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.0s\n"
        efi_ok = gate.record(expected, "efi-" + arch, 0, signed(efi_cmd, finished) + "row=efi " + efi_sha)
        built = gate.record(expected, gate.REL01_BUILD, 0, signed(rel_cmd, finished) + "row=rel01-build " + builder)
        unsigned = gate.record(expected, gate.REL01_BUILD, 0, finished + "row=rel01-build " + builder)
        refused = gate.record(expected, gate.REL01_BUILD, 120, "RCH-E330")
        booted = gate.record(expected, name, 0, log_of(rows_for(arch)))
        foreign = gate.record(expected, name, 0, log_of([r | dict(builder_sha256="9" * 64) for r in rows_for(arch)]))
        for receipts, build_verdict, lane_verdict in (
            ([efi_ok, built, booted], gate.PASS, gate.MISSING),  # FRM.02/FRM.03 did not run on this EFI
            ([efi_ok, refused, booted], gate.MISSING, gate.MISSING),
            ([efi_ok, unsigned, booted], gate.MISSING, gate.MISSING),
            ([built, booted], gate.PASS, gate.MISSING), ([efi_ok, built], gate.PASS, gate.MISSING),
            ([efi_ok, built, foreign], gate.PASS, gate.FAIL),
        ):
            results = gate.judge(expected, dict(manifest=expected, receipts=receipts))
            self.assertEqual((results[gate.REL01_BUILD], results[name]), (build_verdict, lane_verdict))

    def test_native_probe_order_and_reasons_match_independent_verifier(self):
        import frame_evidence
        import test_frm02_e2e
        import test_frm03_e2e

        self.assertEqual(tuple(test_frm02_e2e.REFUSALS.items()), frame_evidence.SIGNED_REFUSALS)
        self.assertEqual(tuple((key, reason) for key, (reason, _) in test_frm02_e2e.LOADED.items()),
                         frame_evidence.LOADED_DEFECTS)
        for arch, runner in (("x86_64", test_frm02_e2e), ("aarch64", test_frm03_e2e)):
            native = tuple(row[0] for row in frame_evidence.CASES[arch])
            self.assertEqual(runner.EXPECTED[:-3], native)
            suffix = tuple(f"fos-n2tl3-{arch}-{name}" for name in runner.REFUSALS)
            self.assertEqual(native[-len(suffix):], suffix)

        # fos-twvy0: FRM.02/FRM.03 clean passed case/suite scratch and retain failing/unrun replay files.
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            s_pass = base / "frm02-pass"
            s_pass.mkdir()
            img = s_pass / "case1.img"
            for p in (img, test_frm02_e2e.console_path(img), test_frm02_e2e.trace_path(img), img.with_suffix(".vars"),
                      img.with_suffix(".writes")):
                p.write_bytes(b"artifact")
            ev = s_pass / "events.jsonl"
            ev.write_text("{}\n", encoding="utf-8")
            test_frm02_e2e.cleanup_case_artifacts(img)
            self.assertEqual(sorted(p.name for p in s_pass.iterdir()), ["events.jsonl"])
            (s_pass / "stray.tmp").write_bytes(b"x")
            test_frm02_e2e.cleanup_suite_scratch(s_pass, ev, 0)
            self.assertEqual(sorted(p.name for p in s_pass.iterdir()), ["events.jsonl"])
            test_frm02_e2e.cleanup_suite_scratch(s_pass, ev, 0, remove_all=True)
            self.assertFalse(s_pass.exists())

            for rc in (1, 2):
                s_fail = base / f"frm03-rc-{rc}"
                s_fail.mkdir()
                fimg = s_fail / "failed.img"
                fimg.write_bytes(b"keep-for-replay")
                fev = s_fail / "events.jsonl"
                fev.write_text("{}\n", encoding="utf-8")
                test_frm03_e2e.cleanup_suite_scratch(s_fail, fev, rc, remove_all=True)
                self.assertTrue(fimg.is_file())
                self.assertTrue(fev.is_file())

    def test_product_rejects_smaller_or_self_approved_inventory(self):
        lanes = gate.subjects(False)
        self.assertEqual({k for k in lanes if lanes[k]["checker"] is None}, set())
        for name, count in (("FRM.02 QEMU x86_64", 43), ("FRM.03 QEMU aarch64", 46)):
            self.assertEqual(lanes[name]["checker"], "frame")
            self.assertEqual(lanes[name]["embedding"], "Native")
            self.assertEqual(len(set(lanes[name]["cases"])), count)
        self.assertEqual(lanes["LAB.02 fresh seeds"]["checker"], "lab02")
        self.assertEqual(lanes["LAB.02 fresh seeds"]["cases"], [f"objects-v1/{i}" for i in range(8)])
        self.assertEqual(lanes["GOV.09 MIR verification"]["checker"], "gov09")
        self.assertEqual(len(lanes["GOV.09 MIR verification"]["cases"]), 22)
        self.assertEqual(lanes["GOV.09 G2 GenMC verification"]["checker"], "gov09-g2")
        self.assertEqual(len(lanes["GOV.09 G2 GenMC verification"]["cases"]), 16)
        self.assertEqual(lanes["GOV.02 registries and unsafe ledger"]["checker"], "gov02")
        self.assertEqual(len(lanes["GOV.02 registries and unsafe ledger"]["cases"]), 58)
        self.assertEqual(lanes["AGT.01 Nerve surfaces"]["checker"], "agt01")
        self.assertEqual(lanes["AGT.01 Nerve surfaces"]["embedding"], "Hosted+Contract")
        self.assertEqual(len(lanes["AGT.01 Nerve surfaces"]["cases"]), 23)
        for ob_name, checker_name, emb, want_cases in (
            ("GOV.04 G0 specifications", "g0-specs", "Static", len(gate.g0_spec.CASES)),
            ("Appendix C G0 checkers", "g0-invariants", "Static", len(gate.g0_inv.CASES)),
            ("NUC.01/02 differential", "nuc-diff", "Simulated", len(gate.nuc_diff.CASES)),
            ("LAB.04 kernel oracles", "lab04-oracles", "Simulated", len(gate.lab04.CASES)),
            ("LAB.09 fuzz replay", "lab09-fuzz", "Simulated", len(gate.lab09.CASES)),
        ):
            self.assertEqual(lanes[ob_name]["checker"], checker_name)
            self.assertEqual(lanes[ob_name]["embedding"], emb)
            self.assertEqual(len(set(lanes[ob_name]["cases"])), want_cases)
        spec = lanes["spec-template"]
        self.assertEqual(spec["checker"], "unittest")
        self.assertEqual(spec["embedding"], "Static")
        self.assertIn("test_current_tree", spec["cases"])
        self.assertIn("test_removed_invariant_owner_is_detected_in_the_registry", spec["cases"])
        self.assertIn("test_broken_link_is_detected", spec["cases"])
        self.assertIn("test_command_line_judges_a_defective_copy", spec["cases"])
        for change in ("drop", "approve"):
            subset = copy.deepcopy(lanes)
            if change == "drop":
                del subset["FRM.03 QEMU aarch64"]
            else:
                subset["FRM.03 QEMU aarch64"]["checker"] = "boot"
            wrong = dict(self.expected, mode="committed", subjects=subset)
            with self.assertRaisesRegex(ValueError, "invalid subject inventory"):
                gate.judge(wrong, dict(manifest=wrong, receipts=[]))

    def test_compatibility_floor_does_not_convert_missing_into_measured(self):
        observations = ["pass"] * 9
        for last, expected in (("miss", gate.PASS), ("unrun", gate.MISSING),
                               ("regression", gate.FAIL), ("failure", gate.FAIL)):
            self.assertEqual(gate.coverage(observations + [last], 10, 90), expected)
        self.assertEqual(gate.coverage(observations, 10, 90), gate.MISSING)
        self.assertEqual(gate.coverage(["pass"] * 8 + ["miss"] * 2, 10, 90), gate.FAIL)
        self.assertEqual(gate.coverage(["regression", "unrun"], 2, 90), gate.FAIL)

    def test_linux_pairs_must_be_complete_on_one_isa(self):
        cases = ["proc_status"]
        a = "source=Linux isa=x86_64 case=proc_status step=0 expected=one_byte observed=one_byte errno=None writes=0"
        b = "source=Linux isa=x86_64 case=proc_status step=1 expected=not_found observed=not_found errno=Some(2) writes=0"
        self.assertTrue(gate.linux_probes(a + "\n" + b, cases))
        for other in (a, "", b.replace("x86_64", "aarch64"), b.replace("Some(2)", "None")):
            self.assertFalse(gate.linux_probes(a + "\n" + other, cases))

    def test_agt01_lane_requires_complete_surfaces_and_rejects_omitted_mcp_foreign_and_zero(self):
        run = "00000000-0000-0000-0000-00000000a601"
        base = "a" * 40
        attempt = "fos-agt01-e2e-complete"
        inputs = gate.agt01_fixtures.fixture_digests()
        self.assertEqual(len(inputs), 23)
        manifest = dict(
            self.expected,
            mode="committed",
            base=base,
            run=run,
            commands={gate.agt01.LANE: ["--no-overlay"]},
            agt01_inputs=inputs,
            subjects={
                gate.agt01.LANE: gate.subjects(False)[gate.agt01.LANE],
                "GOV.04 G0 specifications": gate.subjects(False)["GOV.04 G0 specifications"],
            },
        )
        harness = (
            "     Running tests/agt01_e2e.rs (target/debug/deps/agt01_e2e-deadbeef)\n"
            "running 1 test\n"
            f"test {gate.agt01.TEST} ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            "[RCH] remote worker (1.0s)\n"
        )
        rows = [
            dict(
                run=run,
                attempt=attempt,
                step=i,
                case=case,
                surface_scope=scope,
                surfaces=dict(ipc=8, mcp=5, cli=6) if case in gate.agt01.HOSTED_CASES else None,
                embedding=gate.agt01.EMBEDDING,
                target="nervec",
                tree=base,
                fixture=inputs[case],
                expected=code,
                observed=code,
                matched=True,
                first_divergence=None,
                leaked_canary=False,
                elapsed_ms=2,
                replay_cmd=gate.agt01.REPLAY,
            )
            for i, (case, code, scope) in enumerate(gate.agt01.CASES, 1)
        ]
        summary = dict(
            run=run,
            attempt=attempt,
            tree=base,
            embedding=gate.agt01.EMBEDDING,
            expected=23,
            passed=23,
            failed=[],
            unrun=[],
            duplicates=[],
            foreign=[],
            events="events.jsonl",
            replay_cmd=gate.agt01.REPLAY,
            source_sha256_unchanged=True,
        )

        def render(selected_rows, terminal=summary, banner=harness):
            out = banner + "".join("row=agt01 " + json.dumps(r, sort_keys=True) + "\n" for r in selected_rows)
            if terminal is not None:
                out += "row=agt01-summary " + json.dumps(terminal, sort_keys=True) + "\n"
            return out

        # 1. Valid complete 23-case AGT.01 receipt passes.
        full_log = render(rows)
        self.assertEqual(gate.agt01_verdict(full_log, 0, manifest), gate.PASS)

        # 2. fos-o8h0r specific control: omit JUST MCP wire cases while keeping IPC and CLI.
        no_mcp_rows = [r for r in rows if r["surface_scope"] != "mcp"]
        self.assertEqual(len(no_mcp_rows), 21)
        honest_unrun_summary = dict(
            summary,
            passed=21,
            unrun=["fos-ixi-v1-wire-accept-mcp", "fos-ixi-mutated-wire-reject-mcp"],
        )
        self.assertEqual(
            gate.agt01_verdict(render(no_mcp_rows, honest_unrun_summary), 0, manifest),
            gate.MISSING,
        )
        self.assertEqual(
            gate.agt01_verdict(render(no_mcp_rows, None), 0, manifest),
            gate.MISSING,
        )
        # Lying summary claiming 23 passed when MCP rows were omitted fails!
        self.assertEqual(
            gate.agt01_verdict(render(no_mcp_rows, summary), 0, manifest),
            gate.FAIL,
        )

        # 3. Hosted surface denominator missing MCP (mcp=0 while ipc>0, cli>0) -> MISSING!
        zero_mcp_hosted = copy.deepcopy(rows)
        for r in zero_mcp_hosted:
            if r["case"] == "fos-jdt-hosted-sample-three-surfaces":
                r["surfaces"] = dict(ipc=8, mcp=0, cli=6)
        self.assertEqual(
            gate.agt01_verdict(render(zero_mcp_hosted), 0, manifest),
            gate.MISSING,
        )

        # 4. Zero executed cases never passes!
        zero_harness = (
            "     Running tests/agt01_e2e.rs (target/debug/deps/agt01_e2e-deadbeef)\n"
            "running 0 tests\n"
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            "[RCH] remote worker (1.0s)\n"
        )
        self.assertEqual(gate.agt01_verdict(zero_harness, 0, manifest), gate.MISSING)
        self.assertEqual(
            gate.agt01_verdict(render([], summary, zero_harness), 0, manifest),
            gate.FAIL,
        )

        # 5. Foreign, stale, wrong-embedding, duplicate, and unredacted canary receipts fail!
        for mutation in (
            dict(target="foreign-bin"),
            dict(embedding="Simulated"),
            dict(run="00000000-0000-0000-0000-00000000ffff"),
            dict(tree="b" * 40),
            dict(fixture="0" * 64),
            dict(case="foreign-case"),
            dict(matched=False),
            dict(leaked_canary=True),
        ):
            bad_rows = copy.deepcopy(rows)
            bad_rows[0] = bad_rows[0] | mutation
            self.assertEqual(
                gate.agt01_verdict(render(bad_rows), 0, manifest),
                gate.FAIL,
                mutation,
            )
        # Duplicate step fails.
        self.assertEqual(
            gate.agt01_verdict(render([*rows, rows[0]]), 0, manifest),
            gate.FAIL,
        )
        # Unredacted canary fails both directly and through record() redaction.
        canary = hashlib.sha256(run.encode()).hexdigest()
        self.assertEqual(
            gate.agt01_verdict(full_log + f"leaked={canary}\n", 0, manifest),
            gate.FAIL,
        )
        redacted = gate.record(manifest, gate.agt01.LANE, 0, full_log + f"leaked={canary}\n")
        self.assertNotIn(canary, redacted["log"])
        self.assertEqual(gate.agt01_verdict(redacted["log"], 0, manifest), gate.FAIL)

        # 6. Staged overlay tree binding check.
        preview = dict(manifest, mode="staged", commands={gate.agt01.LANE: ["--overlay-path", "nerve/lease.nerve"]})
        self.assertEqual(gate.agt01_verdict(full_log, 0, preview), gate.FAIL)
        overlay_tree = f"{base}-overlay-{'c' * 64}"
        overlay_rows = [r | dict(tree=overlay_tree) for r in rows]
        overlay_summary = summary | dict(tree=overlay_tree)
        self.assertEqual(
            gate.agt01_verdict(render(overlay_rows, overlay_summary), 0, preview),
            gate.PASS,
        )

        # 7. Omitting the AGT.01 receipt leaves it MISSING while preserving unrelated missing G0 lanes.
        full_manifest = dict(
            manifest,
            subjects=gate.subjects(False),
            files={},
        )
        omitted_verdicts = gate.judge(
            full_manifest,
            dict(manifest=full_manifest, receipts=[]),
        )
        self.assertEqual(omitted_verdicts[gate.agt01.LANE], gate.MISSING)
        self.assertEqual(omitted_verdicts["GOV.04 G0 specifications"], gate.MISSING)
        self.assertEqual(gate.verdict(list(omitted_verdicts.values())), 2)

    def _controlled_g0_verifier(self, name, *, checker=None, cases=None, producer=None):
        """Build a strict captured-evidence verifier for a pending G0 obligation in controlled tests."""
        ob = gate.PENDING_G0_OBLIGATIONS[name]
        checker_name = checker or f"verified-{ob['kind']}"
        case_list = list(cases) if cases is not None else [f"{ob['kind']}-case-1", f"{ob['kind']}-case-2"]

        def judge_captured(log, rc, expected, row):
            interrupted = rc is None or rc in (2, 102, 103, 120, 124) or rc < 0
            if rc != 0 and not interrupted:
                return gate.FAIL
            rows = [ln for ln in log.splitlines() if ln.startswith("row=g0-evidence ")]
            if not rows:
                return gate.MISSING
            seen = []
            for ln in rows:
                try:
                    ev = gate.decode(ln.removeprefix("row=g0-evidence "))
                except ValueError:
                    return gate.FAIL
                if (ev.get("obligation") != name
                        or ev.get("checker") != checker_name
                        or ev.get("tree") != expected["tree"]
                        or ev.get("run") != expected["run"]
                        or ev.get("target") != ob["target"]
                        or ev.get("embedding") != ob["embedding"]
                        or ev.get("kind") != ob["kind"]
                        or ev.get("status") not in ("passed", "failed")):
                    return gate.FAIL
                if ev["status"] == "failed":
                    return gate.FAIL
                seen.append(ev.get("case"))
            if interrupted:
                return gate.MISSING
            if len(seen) != len(set(seen)):
                return gate.FAIL
            return gate.PASS if seen == row["cases"] else gate.MISSING

        entry = dict(
            obligation=name,
            gate=ob["gate"],
            increment=ob["increment"],
            target=ob["target"],
            embedding=ob["embedding"],
            kind=ob["kind"],
            min_cases=ob["min_cases"],
            checker=checker_name,
            fixture=hashlib.sha256(f"{name}:{checker_name}".encode()).hexdigest(),
            cases=case_list,
            command=["python3", "-IB", f"scripts/verify_{ob['kind']}.py"],
            judge=judge_captured,
        )
        if producer is not None:
            entry["producer"] = producer
        return entry

    def _evidence_log(self, manifest, name, verifier, *, fail_case=None, drop_last=False,
                      override=None):
        cases = list(verifier["cases"])
        if drop_last:
            cases = cases[:-1]
        lines = []
        for case in cases:
            ev = dict(
                obligation=name,
                checker=verifier["checker"],
                tree=manifest["tree"],
                run=manifest["run"],
                target=verifier["target"],
                embedding=verifier["embedding"],
                kind=verifier["kind"],
                case=case,
                status="failed" if case == fail_case else "passed",
            )
            if override:
                ev.update(override)
            lines.append("row=g0-evidence " + json.dumps(ev, sort_keys=True))
        return "\n".join(lines)

    def test_frozen_obligations_partition_transitions_through_zero_missing_cells(self):
        # Every frozen obligation carries independent metadata and positive denominator.
        frozen = gate.freeze_obligations()
        self.assertEqual(set(frozen), set(gate.FROZEN_OBLIGATIONS))
        self.assertTrue(set(gate.PENDING_G0_OBLIGATIONS).issubset(frozen))
        for name, ob in frozen.items():
            for field in ("gate", "increment", "target", "embedding", "kind"):
                self.assertTrue(isinstance(ob[field], str) and ob[field], (name, field))
            self.assertIs(type(ob["min_cases"]), int)
            self.assertGreaterEqual(ob["min_cases"], 1)
        # Non-positive or bool denominators are rejected immediately.
        for bad_min in (0, -1, True, False, "1"):
            bad_obs = copy.deepcopy(gate.PENDING_G0_OBLIGATIONS)
            bad_obs["LAB.04 kernel oracles"]["min_cases"] = bad_min
            with self.assertRaisesRegex(ValueError, "non-positive denominator"):
                gate.freeze_obligations(bad_obs)

        # Product defaults qualify all five independent G0 producer verifiers with zero placeholders left.
        self.assertEqual(gate.G0, {})
        self.assertEqual(set(gate.QUALIFIED_G0_VERIFIERS), set(gate.PENDING_G0_OBLIGATIONS))

        # Transition step-by-step from 5 missing cells down to 0 missing cells (last cell!).
        pending_order = list(gate.PENDING_G0_OBLIGATIONS)
        all_missing = {
            name: (ob["embedding"], ob["kind"])
            for name, ob in gate.PENDING_G0_OBLIGATIONS.items()
        }
        all_verifiers = {name: self._controlled_g0_verifier(name) for name in pending_order}
        for qualified_count in range(len(pending_order) + 1):
            qualified_names = set(pending_order[:qualified_count])
            missing_sub = {k: v for k, v in all_missing.items() if k not in qualified_names}
            verifiers_sub = {k: v for k, v in all_verifiers.items() if k in qualified_names}
            lanes = {
                name: (
                    dict(
                        gate=ob["gate"], increment=ob["increment"], target=ob["target"],
                        embedding=ob["embedding"], kind=ob["kind"], min_cases=ob["min_cases"],
                        checker=verifiers_sub[name]["checker"],
                        fixture=verifiers_sub[name]["fixture"],
                        cases=list(verifiers_sub[name]["cases"]),
                    )
                    if name in qualified_names else
                    dict(
                        gate=ob["gate"], increment=ob["increment"], target=ob["target"],
                        embedding=ob["embedding"], kind=ob["kind"], min_cases=ob["min_cases"],
                        checker=None, fixture=None, cases=[],
                    )
                )
                for name, ob in gate.PENDING_G0_OBLIGATIONS.items()
            }
            commands = {name: list(verifiers_sub[name]["command"]) for name in qualified_names}
            manifest = dict(
                self.expected, mode="committed", fixtures={}, harnesses={},
                commands=commands, subjects=lanes,
                obligations=gate.freeze_obligations(gate.PENDING_G0_OBLIGATIONS, staged=False),
            )
            part = gate.partition_obligations(
                gate.PENDING_G0_OBLIGATIONS, lanes, commands, staged=False,
                missing=missing_sub, verifiers=verifiers_sub, mode="committed",
                require_commands=True,
            )
            self.assertEqual(len(part["qualified"]), qualified_count)
            self.assertEqual(len(part["missing"]), len(pending_order) - qualified_count)
            self.assertEqual(part["denominator"], len(pending_order))

            receipts = [
                gate.record(manifest, name, 0, self._evidence_log(manifest, name, verifiers_sub[name]))
                for name in sorted(qualified_names)
            ]
            verdicts = gate.judge(
                manifest, dict(manifest=manifest, receipts=receipts),
                obligations=gate.PENDING_G0_OBLIGATIONS,
                missing=missing_sub, verifiers=verifiers_sub,
            )
            for name in qualified_names:
                self.assertEqual(verdicts[name], gate.PASS)
            for name in missing_sub:
                self.assertEqual(verdicts[name], gate.MISSING)
            expected_exit = 0 if qualified_count == len(pending_order) else 2
            self.assertEqual(gate.verdict(list(verdicts.values())), expected_exit)

            # Staged mode NEVER reaches exit 0 even when all 5 G0 cells are qualified.
            staged_lanes = dict(lanes)
            staged_lanes[gate.STAGED_OBLIGATION_NAME] = dict(
                gate.STAGED_OBLIGATION, checker=None, fixture=None, cases=[],
            )
            staged_manifest = dict(
                manifest, mode="staged", subjects=staged_lanes,
                obligations=gate.freeze_obligations(gate.PENDING_G0_OBLIGATIONS, staged=True),
            )
            staged_receipts = [
                gate.record(staged_manifest, name, 0,
                            self._evidence_log(staged_manifest, name, verifiers_sub[name]))
                for name in sorted(qualified_names)
            ]
            staged_verdicts = gate.judge(
                staged_manifest, dict(manifest=staged_manifest, receipts=staged_receipts),
                obligations=gate.PENDING_G0_OBLIGATIONS,
                missing=missing_sub, verifiers=verifiers_sub,
            )
            self.assertEqual(staged_verdicts[gate.STAGED_OBLIGATION_NAME], gate.MISSING)
            self.assertEqual(gate.verdict(list(staged_verdicts.values())), 2)

        # Product subjects(False) also transitions cleanly through empty G0 when verified.
        full_lanes = gate.subjects(False, missing={}, verifiers=all_verifiers, mode="committed")
        self.assertEqual({k for k, v in full_lanes.items() if v["checker"] is None}, set())
        self.assertEqual(set(full_lanes), set(gate.FROZEN_OBLIGATIONS))

    def test_partition_rejects_omissions_renames_self_attestations_and_duplicate_producers(self):
        pending = list(gate.PENDING_G0_OBLIGATIONS)
        all_missing = {
            name: (ob["embedding"], ob["kind"])
            for name, ob in gate.PENDING_G0_OBLIGATIONS.items()
        }
        all_verifiers = {name: self._controlled_g0_verifier(name) for name in pending}

        # 1. Silent omission: dropping one entry from missing without a qualified verifier is rejected.
        shrunk_g0 = {k: v for k, v in all_missing.items() if k != "LAB.04 kernel oracles"}
        with self.assertRaisesRegex(ValueError, "omitted obligation"):
            gate.subjects(False, missing=shrunk_g0, verifiers={})

        # 2. Renamed omission: renaming a missing obligation cannot satisfy the frozen obligation.
        renamed_g0 = dict(shrunk_g0)
        renamed_g0["LAB.04 kernel oracles (deferred)"] = ("Simulated", "oracle")
        base_lanes = gate.subjects(False, missing=all_missing, verifiers={})
        renamed_lanes = {k: v for k, v in base_lanes.items() if k != "LAB.04 kernel oracles"}
        renamed_lanes["LAB.04 kernel oracles (deferred)"] = base_lanes["LAB.04 kernel oracles"]
        with self.assertRaisesRegex(ValueError, "renamed or unknown missing cells"):
            gate.partition_obligations(
                gate.FROZEN_OBLIGATIONS, renamed_lanes, {}, staged=False,
                missing=renamed_g0, verifiers={}, mode="committed",
            )

        # 3. Overlapping partition: an obligation cannot be simultaneously missing and qualified.
        overlap_v = {"LAB.04 kernel oracles": all_verifiers["LAB.04 kernel oracles"]}
        with self.assertRaisesRegex(ValueError, "both missing and qualified"):
            gate.subjects(False, missing=all_missing, verifiers=overlap_v)

        # 4. Missing cell with a command producer is rejected.
        with self.assertRaisesRegex(ValueError, "unverified G0 producer"):
            gate.partition_obligations(
                gate.FROZEN_OBLIGATIONS, base_lanes,
                {"LAB.04 kernel oracles": ["echo", "ok"]},
                staged=False, missing=all_missing, verifiers={}, mode="committed",
            )

        # 5. Self-attestations, fixture shims in product, and borrowed checkers are rejected.
        for bad_checker in ("self", "self-attest", "attest", "claimed", "noop",
                            "boot", "registry", "proof", "unittest", "gov02"):
            bad_v = copy.deepcopy(all_verifiers)
            bad_v["LAB.04 kernel oracles"]["checker"] = bad_checker
            with self.subTest(checker=bad_checker), self.assertRaises(ValueError):
                gate.subjects(False, missing={}, verifiers=bad_v, mode="committed")

        # 6. non_cargo rejects fixture shims in committed/staged product mode.
        boot_row = dict(embedding="Native", kind="qemu", checker="boot",
                        cases=["x86"], fixture="d" * 64)
        with self.assertRaisesRegex(ValueError, "fixture evidence checker"):
            gate.non_cargo(boot_row, "FOS_BOOT:x86 ok", mode="committed")
        with self.assertRaisesRegex(ValueError, "fixture evidence checker"):
            gate.non_cargo(boot_row, "FOS_BOOT:x86 ok", mode="staged")

        # 7. Duplicate producer: two obligations sharing one producer command or duplicating GOV.01.
        dup_v = copy.deepcopy(all_verifiers)
        dup_v["LAB.09 fuzz replay"]["producer"] = "shared-producer"
        dup_v["LAB.04 kernel oracles"]["producer"] = "shared-producer"
        with self.assertRaisesRegex(ValueError, "duplicate producer"):
            gate.subjects(False, missing={}, verifiers=dup_v, mode="committed")
        valid_lanes = gate.subjects(False, missing={}, verifiers=all_verifiers, mode="committed")
        with self.assertRaisesRegex(ValueError, "duplicate producer"):
            gate.partition_obligations(
                gate.FROZEN_OBLIGATIONS, valid_lanes, {"shared-producer": ["echo"]},
                staged=False, missing={}, verifiers=dup_v, mode="committed",
            )
        with self.assertRaisesRegex(ValueError, "duplicate producer"):
            gate.partition_obligations(
                gate.FROZEN_OBLIGATIONS, base_lanes,
                {"cargo-test": ["cargo"], gate.GOV01_LANE: ["python3"]},
                staged=False, missing=all_missing, verifiers={}, mode="committed",
            )

        # 8. Verifier bound to a different obligation or embedding cannot replace a placeholder.
        wrong_ob = copy.deepcopy(all_verifiers)
        wrong_ob["LAB.04 kernel oracles"]["obligation"] = "LAB.09 fuzz replay"
        with self.assertRaisesRegex(ValueError, "wrong obligation"):
            gate.subjects(False, missing={}, verifiers=wrong_ob, mode="committed")
        wrong_emb = copy.deepcopy(all_verifiers)
        wrong_emb["LAB.04 kernel oracles"]["embedding"] = "Static"
        with self.assertRaisesRegex(ValueError, "embedding mismatch"):
            gate.subjects(False, missing={}, verifiers=wrong_emb, mode="committed")

        # 9. Product judge() never accepts foreign/unregistered synthetic verifiers.
        promoted_lanes = gate.subjects(False, missing={}, verifiers=all_verifiers, mode="committed")
        forged_manifest = dict(self.expected, mode="committed", subjects=promoted_lanes, commands={})
        with self.assertRaisesRegex(ValueError, "invalid subject inventory"):
            gate.judge(forged_manifest, dict(manifest=forged_manifest, receipts=[]))

        # 10. Altered committed-tree blocker in staged mode is rejected.
        staged_lanes = gate.subjects(True, missing=all_missing, verifiers={})
        tampered = copy.deepcopy(staged_lanes)
        tampered[gate.STAGED_OBLIGATION_NAME]["checker"] = "unittest"
        with self.assertRaisesRegex(ValueError, "committed tree blocker|invalid subject inventory"):
            gate.partition_obligations(
                gate.FROZEN_OBLIGATIONS, tampered, {}, staged=True,
                missing=all_missing, verifiers={}, mode="staged",
            )

    def test_partition_rejects_stale_corrupt_partial_skipped_duplicate_and_mismatched_reports(self):
        pending = list(gate.PENDING_G0_OBLIGATIONS)
        verifiers = {name: self._controlled_g0_verifier(name) for name in pending}
        lanes = {
            name: dict(
                gate=ob["gate"], increment=ob["increment"], target=ob["target"],
                embedding=ob["embedding"], kind=ob["kind"], min_cases=ob["min_cases"],
                checker=verifiers[name]["checker"], fixture=verifiers[name]["fixture"],
                cases=list(verifiers[name]["cases"]),
            )
            for name, ob in gate.PENDING_G0_OBLIGATIONS.items()
        }
        commands = {name: list(verifiers[name]["command"]) for name in pending}
        manifest = dict(
            self.expected, mode="committed", fixtures={}, harnesses={},
            commands=commands, subjects=lanes,
            obligations=gate.freeze_obligations(gate.PENDING_G0_OBLIGATIONS, staged=False),
        )
        good_receipts = [
            gate.record(manifest, name, 0, self._evidence_log(manifest, name, verifiers[name]))
            for name in pending
        ]

        def run_judge(receipts, exp=manifest):
            return gate.judge(
                exp, dict(manifest=exp, receipts=receipts),
                obligations=gate.PENDING_G0_OBLIGATIONS, missing={}, verifiers=verifiers,
            )

        # Clean zero-missing report passes -> exit 0.
        clean = run_judge(good_receipts)
        self.assertEqual(gate.verdict(list(clean.values())), 0)

        # Partial report (missing 1 receipt) -> exit 2.
        partial = run_judge(good_receipts[:-1])
        self.assertEqual(partial[pending[-1]], gate.MISSING)
        self.assertEqual(gate.verdict(list(partial.values())), 2)

        # Skipped / interrupted command -> exit 2.
        skipped_row = gate.record(manifest, pending[0], None, "not executed in --static-only mode")
        skipped = run_judge([skipped_row, *good_receipts[1:]])
        self.assertEqual(skipped[pending[0]], gate.MISSING)
        self.assertEqual(gate.verdict(list(skipped.values())), 2)

        # Failed assertion among unrun cells -> exit 1 (FAIL dominates MISSING).
        failed_log = self._evidence_log(manifest, pending[0], verifiers[pending[0]],
                                        fail_case=verifiers[pending[0]]["cases"][0])
        failed_row = gate.record(manifest, pending[0], 1, failed_log)
        mixed = run_judge([failed_row])  # remaining 4 are unrun
        self.assertEqual(mixed[pending[0]], gate.FAIL)
        self.assertEqual(mixed[pending[1]], gate.MISSING)
        self.assertEqual(gate.verdict(list(mixed.values())), 1)

        # Zero executed cases -> exit 2 (never PASS).
        zero_row = gate.record(manifest, pending[0], 0, "")
        zero = run_judge([zero_row, *good_receipts[1:]])
        self.assertEqual(zero[pending[0]], gate.MISSING)
        self.assertEqual(gate.verdict(list(zero.values())), 2)

        # Swapped evidence between two obligations -> exit 1 (FAIL).
        swapped_log = self._evidence_log(manifest, pending[1], verifiers[pending[1]])
        swapped_row = gate.record(manifest, pending[0], 0, swapped_log)
        swapped = run_judge([swapped_row, *good_receipts[1:]])
        self.assertEqual(swapped[pending[0]], gate.FAIL)
        self.assertEqual(gate.verdict(list(swapped.values())), 1)

        # Stale tree inside evidence row -> FAIL; stale binding -> ValueError.
        stale_tree_log = self._evidence_log(manifest, pending[0], verifiers[pending[0]],
                                            override=dict(tree="f" * 40))
        stale_tree = run_judge([gate.record(manifest, pending[0], 0, stale_tree_log), *good_receipts[1:]])
        self.assertEqual(stale_tree[pending[0]], gate.FAIL)
        other_manifest = dict(manifest, tree="f" * 40)
        stale_binding = gate.record(other_manifest, pending[0], 0,
                                    self._evidence_log(other_manifest, pending[0], verifiers[pending[0]]))
        with self.assertRaisesRegex(ValueError, "stale receipt"):
            run_judge([stale_binding, *good_receipts[1:]])

        # Duplicate receipt -> ValueError.
        with self.assertRaisesRegex(ValueError, "duplicate or foreign receipt"):
            run_judge([*good_receipts, good_receipts[0]])

        # Corrupt report containers & malformed receipts -> ValueError.
        for bad_report in (
            dict(manifest=manifest, receipts="not-a-list"),
            dict(manifest=manifest, receipts=[dict(target=pending[0])]),
            dict(manifest=manifest, receipts=[dict(good_receipts[0], exit=True)]),
        ):
            with self.assertRaises(ValueError):
                gate.judge(manifest, bad_report, obligations=gate.PENDING_G0_OBLIGATIONS,
                           missing={}, verifiers=verifiers)

        # Tampered manifest["obligations"] -> ValueError.
        bad_ob_manifest = copy.deepcopy(manifest)
        bad_ob_manifest["obligations"][pending[0]]["min_cases"] = 99
        with self.assertRaisesRegex(ValueError, "invalid frozen obligations manifest"):
            gate.judge(bad_ob_manifest, dict(manifest=bad_ob_manifest, receipts=[]),
                       obligations=gate.PENDING_G0_OBLIGATIONS, missing={}, verifiers=verifiers)

    def test_hosted_plane_isolated_inventory_rejects_omitted_unreviewed_duplicate_empty_and_misidentified(self):
        crate = "hosted-plane"
        meta = gate.cargo_metadata(gate.ROOT / "crates" / gate.ISOLATED[crate]["root"] / "Cargo.toml")
        harnesses = gate.isolated_inventory(crate, meta)
        fixtures = gate.freeze_isolated(crate)
        self.assertIn("tests/sta07.rs sta07", harnesses)
        self.assertIn("tests/rel05.rs rel05", harnesses)
        gate.validate_isolated_manifest({crate: dict(fixtures=fixtures, harnesses=harnesses)})

        # (a) Omitted from manifest or omitted from Cargo metadata (sta07 & rel05).
        for target_name in ("sta07", "rel05"):
            omitted_meta = copy.deepcopy(meta)
            omitted_meta["packages"][0]["targets"] = [
                t for t in omitted_meta["packages"][0]["targets"] if t["name"] != target_name
            ]
            with self.subTest(omitted_meta=target_name), self.assertRaisesRegex(ValueError, "omitted"):
                gate.isolated_inventory(crate, omitted_meta)

            omitted_manifest = {crate: dict(
                fixtures={k: v for k, v in fixtures.items() if k != target_name},
                harnesses={k: v for k, v in harnesses.items() if v != target_name},
            )}
            with self.subTest(omitted_manifest=target_name), self.assertRaisesRegex(ValueError, "isolated"):
                gate.validate_isolated_manifest(omitted_manifest)

        # (b) Added without review in metadata or manifest.
        extra_meta = copy.deepcopy(meta)
        sta07 = next(t for t in extra_meta["packages"][0]["targets"] if t["name"] == "sta07")
        extra_meta["packages"][0]["targets"].append(dict(
            sta07, name="unreviewed_probe",
            src_path=sta07["src_path"].replace("sta07.rs", "unreviewed_probe.rs"),
        ))
        with self.assertRaisesRegex(ValueError, "unreviewed or repeated"):
            gate.isolated_inventory(crate, extra_meta)
        extra_manifest = {crate: dict(
            fixtures={**fixtures, "unreviewed_probe": dict(embedding="Static", fixture="a" * 64, cases=["x"])},
            harnesses={**harnesses, "tests/unreviewed_probe.rs unreviewed_probe": "unreviewed_probe"},
        )}
        with self.assertRaisesRegex(ValueError, "isolated harness mismatch"):
            gate.validate_isolated_manifest(extra_manifest)

        # (c) Registered twice (metadata duplicate, spec duplicate, or manifest duplicate banner).
        dup_meta = copy.deepcopy(meta)
        dup_meta["packages"][0]["targets"].append(copy.deepcopy(sta07))
        with self.assertRaisesRegex(ValueError, "unreviewed or repeated"):
            gate.isolated_inventory(crate, dup_meta)
        dup_spec = copy.deepcopy(gate.ISOLATED[crate])
        dup_spec["targets"]["tests/sta07_dup.rs"] = ("test", "sta07_dup", "sta07")
        with mock.patch.dict(gate.ISOLATED, {crate: dup_spec}):
            with self.assertRaisesRegex(ValueError, "duplicate hosted-plane suite"):
                gate.freeze_isolated(crate)
        dup_harnesses = dict(harnesses)
        dup_harnesses["tests/sta07_copy.rs sta07_copy"] = "sta07"
        with self.assertRaisesRegex(ValueError, "isolated harness mismatch"):
            gate.validate_isolated_manifest({crate: dict(fixtures=fixtures, harnesses=dup_harnesses)})

        # (d) Present with an empty test list (in spec or in manifest).
        empty_spec = copy.deepcopy(gate.ISOLATED[crate])
        empty_spec["cases"]["sta07"] = []
        with mock.patch.dict(gate.ISOLATED, {crate: empty_spec}):
            with self.assertRaisesRegex(ValueError, "empty or duplicate hosted-plane cases"):
                gate.freeze_isolated(crate)
        empty_fixtures = copy.deepcopy(fixtures)
        empty_fixtures["sta07"]["cases"] = []
        with self.assertRaisesRegex(ValueError, "isolated cases mismatch"):
            gate.validate_isolated_manifest({crate: dict(fixtures=empty_fixtures, harnesses=harnesses)})

        # (e) Misidentified by a different binary (metadata, manifest, and Cargo test log).
        misid_meta = copy.deepcopy(meta)
        for t in misid_meta["packages"][0]["targets"]:
            if t["name"] == "sta07":
                t["name"] = "rel05"
        with self.assertRaisesRegex(ValueError, "changed hosted-plane target"):
            gate.isolated_inventory(crate, misid_meta)
        misid_harnesses = {
            ("tests/sta07.rs rel05" if k == "tests/sta07.rs sta07" else k): v
            for k, v in harnesses.items()
        }
        with self.assertRaisesRegex(ValueError, "isolated harness mismatch"):
            gate.validate_isolated_manifest({crate: dict(fixtures=fixtures, harnesses=misid_harnesses)})

        # Also test live judge() rejection on hosted-plane log with empty test list & wrong binary.
        remote = ["rch", "exec", "--require-remote", "--", "cargo"]
        cmd = gate.isolated_commands(remote)[f"{crate}-test"]
        expected = dict(
            self.expected,
            commands={f"{crate}-test": cmd},
            isolated={crate: dict(fixtures=fixtures, harnesses=harnesses)},
        )

        def build_hp_log(*, empty_suite=None, misid_sta07=False):
            blocks = []
            for banner, suite in harnesses.items():
                cases = [] if (not suite or suite == empty_suite) else fixtures[suite]["cases"]
                if banner.startswith("Doc-tests "):
                    head = f"   {banner}\n"
                else:
                    path, stem = banner.rsplit(" ", 1)
                    if misid_sta07 and suite == "sta07":
                        stem = "rel05"
                    head = f"     Running {path} (target/debug/deps/{stem}-0123abcd)\n"
                body = "".join(f"test {c} ... ok\n" for c in cases)
                blocks.append(
                    f"{head}running {len(cases)} tests\n{body}test result: ok. {len(cases)} passed; "
                    "0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
                )
            return "".join(blocks)

        def judge_hp(log):
            row = gate.record(expected, f"{crate}-test", 0, signed(cmd, log))
            return gate.judge(expected, dict(manifest=expected, receipts=[row]))

        clean = judge_hp(build_hp_log())
        self.assertEqual(clean["sta07"], gate.PASS)
        self.assertEqual(clean["rel05"], gate.PASS)
        self.assertEqual(clean[f"{crate}-test"], gate.PASS)

        zero_sta07 = judge_hp(build_hp_log(empty_suite="sta07"))
        self.assertEqual(zero_sta07["sta07"], gate.MISSING)
        self.assertEqual(zero_sta07[f"{crate}-test"], gate.MISSING)

        wrong_bin = judge_hp(build_hp_log(misid_sta07=True))
        self.assertEqual(wrong_bin["sta07"], gate.MISSING)
        self.assertEqual(wrong_bin[f"{crate}-test"], gate.MISSING)

        # (f) Committed/staged full isolated validation rejects omitting hosted-plane crate, or a lane of the website.
        all_isolated = {
            name: dict(fixtures=gate.freeze_isolated(name), harnesses=gate.expected_isolated_harnesses(name))
            for name in gate.ISOLATED
        }
        website = gate.web_commands(remote)
        commands = gate.isolated_commands(remote) | website
        self.assertTrue(gate.validate_isolated_manifest(all_isolated, require_all=True, commands=commands))
        for lane in website:
            with self.subTest(lane=lane), self.assertRaisesRegex(ValueError, "commands of the website's kernel"):
                gate.validate_isolated_manifest(all_isolated, require_all=True, commands={
                    name: command for name, command in commands.items() if name != lane})
        del all_isolated[crate]
        with self.assertRaisesRegex(ValueError, "isolated crate mismatch"):
            gate.validate_isolated_manifest(all_isolated, require_all=True)

    def test_fos_z8knu_g0_spec_verifier_through_gate(self):
        run = "00000000-0000-0000-0000-00000000z801"
        tree = "a" * 40
        ob = gate.g0_spec.OBLIGATION
        proc = subprocess.run(
            [sys.executable, "-IB", str(gate.ROOT / "scripts/g0_spec_evidence.py"),
             "--tree", tree, "--run", run],
            cwd=gate.ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        lanes = gate.subjects(False)
        manifest = dict(
            self.expected, mode="committed", tree=tree, base=tree, run=run,
            commands={ob: ["python3", "-IB", "scripts/g0_spec_evidence.py", "--tree", tree, "--run", run]},
            subjects=lanes, files={},
        )
        good_rec = gate.record(manifest, ob, 0, proc.stdout)
        verdicts = gate.judge(manifest, dict(manifest=manifest, receipts=[good_rec]))
        self.assertEqual(verdicts[ob], gate.PASS)
        self.assertEqual(verdicts[gate.g0_inv.OBLIGATION], gate.MISSING)

        # Zero executed cases -> MISSING; omitted row with forged summary -> FAIL; foreign -> FAIL.
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, "")]))[ob],
            gate.MISSING,
        )
        lines = proc.stdout.splitlines()
        forged_omit = "\n".join(lines[:-2] + [lines[-1]])
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, forged_omit)]))[ob],
            gate.FAIL,
        )
        foreign_log = proc.stdout.replace(tree, "b" * 40)
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, foreign_log)]))[ob],
            gate.FAIL,
        )
        # Canary scrub inside gate.record() refuses leaked canary.
        canary = hashlib.sha256(run.encode()).hexdigest()
        scrubbed = gate.record(manifest, ob, 0, proc.stdout + "\n" + canary)
        self.assertNotIn(canary, scrubbed["log"])
        self.assertEqual(gate.judge(manifest, dict(manifest=manifest, receipts=[scrubbed]))[ob], gate.FAIL)
        # Notes control: missing Failures section names exact incomplete contract.
        self.assertIn("incomplete_contract=docs/spec/nerve.md reason=missing_failures", proc.stdout)
        self.assertIn("incomplete_contract=docs/spec/locking.md reason=missing_failures", proc.stdout)

    def test_fos_ov2g6_g0_invariants_verifier_through_gate(self):
        run = "00000000-0000-0000-0000-000000000296"
        tree = "b" * 40
        ob = gate.g0_inv.OBLIGATION
        proc = subprocess.run(
            [sys.executable, "-IB", str(gate.ROOT / "scripts/g0_invariants_evidence.py"),
             "--tree", tree, "--run", run],
            cwd=gate.ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        lanes = gate.subjects(False)
        manifest = dict(
            self.expected, mode="committed", tree=tree, base=tree, run=run,
            commands={ob: ["python3", "-IB", "scripts/g0_invariants_evidence.py", "--tree", tree, "--run", run]},
            subjects=lanes, files={},
        )
        good_rec = gate.record(manifest, ob, 0, proc.stdout)
        verdicts = gate.judge(manifest, dict(manifest=manifest, receipts=[good_rec]))
        # fos-z4qz1.1: the static rows alone never pass. This inventory lists none of the
        # bound harnesses, so the binding cannot hold (executions: see the z4qz1 test).
        self.assertEqual(verdicts[ob], gate.FAIL)
        self.assertEqual(verdicts[gate.g0_spec.OBLIGATION], gate.MISSING)

        # Notes control: leaving registered FOS-INV-05 with zero executed checks withholds gate verdict!
        self.assertIn("withheld invariant=FOS-INV-05 reason=ZeroExecutedChecks", proc.stdout)
        zero_check_lines = []
        for ln in proc.stdout.splitlines():
            if ln.startswith(gate.g0_inv.ROW_PREFIX):
                row = json.loads(ln[len(gate.g0_inv.ROW_PREFIX):])
                if row["case"] == "inv-FOS-INV-05":
                    row["executed_checks"] = 0
                zero_check_lines.append(gate.g0_inv.ROW_PREFIX + json.dumps(row, sort_keys=True))
            else:
                zero_check_lines.append(ln)
        withheld_rec = gate.record(manifest, ob, 0, "\n".join(zero_check_lines))
        self.assertEqual(gate.judge(manifest, dict(manifest=manifest, receipts=[withheld_rec]))[ob], gate.MISSING)

        # Zero executed rows -> MISSING; foreign run -> FAIL; leaked canary -> scrubbed & FAIL.
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, "")]))[ob],
            gate.MISSING,
        )
        foreign_log = proc.stdout.replace(run, "00000000-0000-0000-0000-00000000ffff")
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, foreign_log)]))[ob],
            gate.FAIL,
        )
        canary = hashlib.sha256(run.encode()).hexdigest()
        scrubbed = gate.record(manifest, ob, 0, proc.stdout + "\n" + canary)
        self.assertNotIn(canary, scrubbed["log"])
        self.assertEqual(gate.judge(manifest, dict(manifest=manifest, receipts=[scrubbed]))[ob], gate.FAIL)

    def test_fos_z4qz1_appendix_c_passes_only_on_executed_bound_harnesses(self):
        run = "00000000-0000-0000-0000-0000000a4101"
        tree = "c" * 40
        ob = gate.g0_inv.OBLIGATION
        proc = subprocess.run(
            [sys.executable, "-IB", str(gate.ROOT / "scripts/g0_invariants_evidence.py"),
             "--tree", tree, "--run", run],
            cwd=gate.ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # The real reviewed inventories of every harness an Appendix C check is bound to.
        checks = [check for meta in gate.g0_inv.G0_INVARIANTS.values() for check in meta["checks"]]
        root = gate.freeze()
        fixtures = {name: root[name] for name in ("replay", "gov02_e2e")}
        isolated = {crate: dict(fixtures=gate.freeze_isolated(crate),
                                harnesses=gate.expected_isolated_harnesses(crate, gate.ISOLATED[crate]))
                    for crate in ("fos-oracle-readiness", "fos-refine")}
        inventories = {**fixtures, **{name: frozen for crate in isolated.values()
                                      for name, frozen in crate["fixtures"].items()}}
        bound = (
            "replay", "gov02_e2e", "lab04_lab11", "refine",
            gate.gov02.LANE, gate.lab04.OBLIGATION, gate.nuc_diff.OBLIGATION,
            gate.LAB02_LANE, gate.LAB10_LANE,
        )
        harnesses_only = ("replay", "gov02_e2e", "lab04_lab11", "refine")
        for _, test in checks:
            self.assertEqual(sum(test in inventories[name]["cases"] for name in harnesses_only), 1, test)
        manifest = dict(self.expected, mode="fixture", tree=tree, base=tree, run=run, files={},
                        fixtures=fixtures, isolated=isolated, subjects=gate.subjects(False),
                        commands={ob: ["python3", "-IB", "scripts/g0_invariants_evidence.py"]})
        static = gate.record(manifest, ob, 0, proc.stdout)
        # Present in the tree but not executed in this run: did not run, never a pass.
        verdicts = gate.judge(manifest, dict(manifest=manifest, receipts=[static]))
        self.assertEqual(verdicts[ob], gate.MISSING)

        executed = {name: gate.PASS for name in bound}
        self.assertEqual(gate.invariant_executions(manifest, executed), gate.PASS)
        for name in bound:
            for state in (gate.MISSING, gate.FAIL):
                self.assertEqual(gate.invariant_executions(manifest, executed | {name: state}), state)
        # A failure outranks a harness that did not run.
        self.assertEqual(gate.invariant_executions(
            manifest, executed | {"replay": gate.MISSING, "refine": gate.FAIL}), gate.FAIL)
        source, test = checks[1]
        for change in ("unlisted", "duplicate", "other-file", "wrong-target", "wrong-embedding"):
            changed = copy.deepcopy(manifest)
            if change == "unlisted":
                # The function exists (the static row passed) but no reviewed harness lists it:
                # an ignored or unreviewed test can never stand in for the bound check.
                for crate in changed["isolated"].values():
                    for frozen in crate["fixtures"].values():
                        frozen["cases"] = [c for c in frozen["cases"] if c != test]
            elif change == "duplicate":
                # A second reviewed harness also names the test: the result is ambiguous even
                # though the first listing is under the bound file.
                refine = changed["isolated"]["fos-refine"]["fixtures"]["refine"]
                refine["cases"] = [*refine["cases"], test]
            elif change == "other-file":
                harnesses = changed["isolated"]["fos-oracle-readiness"]["harnesses"]
                banner = next(b for b, f in harnesses.items() if f == "lab04_lab11")
                harnesses["tests/other.rs lab04_lab11"] = harnesses.pop(banner)
            elif change == "wrong-target":
                changed["subjects"][gate.lab04.OBLIGATION]["target"] = "crates/lab/wrong-target"
            else:
                changed["subjects"][gate.nuc_diff.OBLIGATION]["embedding"] = "Hosted"
            self.assertEqual(gate.invariant_executions(changed, executed), gate.FAIL, change)
        # The join binds only the product checker; a static failure is never upgraded.
        withheld = proc.stdout.replace('"status": "passed"', '"status": "failed"', 1)
        self.assertNotEqual(gate.judge(manifest, dict(manifest=manifest, receipts=[
            gate.record(manifest, ob, 0, withheld)]))[ob], gate.PASS)

    def test_fos_z4qz1_join_rejects_ignored_stale_repeated_truncated_positive_only_and_wrong_seed(self):
        # Comprehensive fos-z4qz1.1 raw-receipt join controls:
        # positive committed, staged zero-promotion-credit, unrun test with unrelated passes
        # preserved, ignored test with same name, stale tree, repeated result, truncated campaign
        # with unchanged digest, positive-only lab04, wrong seeded fault / swapped granule, and
        # separate M1/M2 LAB.10 reconciliation.
        ob = gate.g0_inv.OBLIGATION
        nuc_helper = gate.nuc_diff.NucDiffEvidenceTests()
        sample_m, nuc_harness, nuc_rows, nuc_summary = nuc_helper._sample()
        run = sample_m["run"]
        tree = sample_m["base"]

        lab04_helper = gate.lab04.Lab04EvidenceTests()
        _, lab04_harness, lab04_rows, lab04_summary = lab04_helper._sample()
        # Rebind lab04 sample to the exact shared (run, tree) so every receipt shares one candidate.
        lab04_rows = [dict(r, run=run, tree=tree) for r in lab04_rows]
        lab04_summary = dict(lab04_summary, run=run, tree=tree)

        g0_inv_proc = subprocess.run(
            [sys.executable, "-IB", str(gate.ROOT / "scripts/g0_invariants_evidence.py"),
             "--tree", tree, "--run", run],
            cwd=gate.ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(g0_inv_proc.returncode, 0, g0_inv_proc.stdout + g0_inv_proc.stderr)
        g0_spec_proc = subprocess.run(
            [sys.executable, "-IB", str(gate.ROOT / "scripts/g0_spec_evidence.py"),
             "--tree", tree, "--run", run],
            cwd=gate.ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(g0_spec_proc.returncode, 0, g0_spec_proc.stdout + g0_spec_proc.stderr)
        lab10_proc = subprocess.run(
            [sys.executable, "-IB", str(gate.ROOT / "scripts/test_lab10_e2e.py"),
             "--tree", tree, "--lane", "bounded-readiness", "--landing-run", run],
            cwd=gate.ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(lab10_proc.returncode, 0, lab10_proc.stdout + lab10_proc.stderr)

        root_fx = gate.freeze()
        root_harnesses = {
            "tests/replay.rs replay": "replay",
            "tests/gov02_e2e.rs gov02_e2e": "gov02_e2e",
            "tests/divergences.rs divergences": "divergences",
        }
        fixtures = {k: root_fx[k] for k in ("replay", "gov02_e2e", "divergences")}
        iso_crates = ("fos-oracle-readiness", "fos-refine", "fos-nucleus-object", "fos-nucleus-region")
        isolated = {
            crate: dict(
                fixtures=gate.freeze_isolated(crate),
                harnesses=gate.expected_isolated_harnesses(crate, gate.ISOLATED[crate]),
            )
            for crate in iso_crates
        }

        def cargo_cmd(tag):
            return ["rch", "exec", "--require-remote", "--base", tree,
                    "--clean-overlay", "--source-content-receipt", "--no-overlay", "--",
                    "cargo", "test", tag]

        def render_cargo_blocks(hmap, fdict, *, ignored_case=None):
            lines = []
            for banner, fix in hmap.items():
                if banner.startswith("Doc-tests "):
                    lines.append(f"   {banner}")
                else:
                    src, bin_name = banner.rsplit(" ", 1)
                    lines.append(f"     Running {src} (target/debug/deps/{bin_name}-0123abcd)")
                cases = fdict[fix]["cases"] if fix else []
                lines.append(f"running {len(cases)} tests")
                ign = 0
                ok_n = 0
                for c in cases:
                    if ignored_case and c == ignored_case:
                        lines.append(f"test {c} ... ignored")
                        ign += 1
                    else:
                        lines.append(f"test {c} ... ok")
                        ok_n += 1
                lines.append(
                    f"test result: ok. {ok_n} passed; 0 failed; {ign} ignored; 0 measured; 0 filtered out; finished in 0.01s"
                )
            return "\n".join(lines) + "\n"

        commands = {
            ob: ["python3", "-IB", "scripts/g0_invariants_evidence.py", "--tree", tree, "--run", run],
            gate.g0_spec.OBLIGATION: ["python3", "-IB", "scripts/g0_spec_evidence.py", "--tree", tree, "--run", run],
            gate.LAB10_LANE: ["python3", "-IB", "scripts/test_lab10_e2e.py", "--tree", tree, "--lane", "bounded-readiness", "--landing-run", run],
            gate.nuc_diff.OBLIGATION: cargo_cmd("nuc-diff"),
            gate.lab04.OBLIGATION: cargo_cmd("lab04"),
            "cargo-test": cargo_cmd("root"),
            "fos-oracle-readiness-test": cargo_cmd("fos-oracle-readiness"),
            "fos-refine-test": cargo_cmd("fos-refine"),
            "fos-nucleus-object-test": cargo_cmd("fos-nucleus-object"),
            "fos-nucleus-region-test": cargo_cmd("fos-nucleus-region"),
        }

        def make_manifest(mode="committed"):
            staged = (mode == "staged")
            return dict(
                self.expected,
                mode=mode,
                tree=tree,
                base=tree,
                run=run,
                harnesses=root_harnesses,
                fixtures=fixtures,
                isolated=isolated,
                subjects=gate.subjects(staged),
                commands=commands,
            )

        nuc_body = nuc_helper._render(
            nuc_harness.replace("[RCH] remote worker (1.0s)\n", ""), nuc_rows, nuc_summary
        )
        lab04_body = lab04_helper._render(
            lab04_harness.replace("[RCH] remote worker (1.0s)\n", ""), lab04_rows, lab04_summary
        )

        def build_receipts(m, *, drop=(), overrides=None, ended=None):
            """With `ended`, rch has said that of each lane that it had."""
            overrides = overrides or {}
            raw = {
                ob: (0, g0_inv_proc.stdout),
                gate.g0_spec.OBLIGATION: (0, g0_spec_proc.stdout),
                gate.LAB10_LANE: (0, lab10_proc.stdout),
                gate.nuc_diff.OBLIGATION: (0, signed(commands[gate.nuc_diff.OBLIGATION], nuc_body)),
                gate.lab04.OBLIGATION: (0, signed(commands[gate.lab04.OBLIGATION], lab04_body)),
                "cargo-test": (0, signed(commands["cargo-test"], render_cargo_blocks(root_harnesses, fixtures))),
                "fos-oracle-readiness-test": (0, signed(commands["fos-oracle-readiness-test"], render_cargo_blocks(isolated["fos-oracle-readiness"]["harnesses"], isolated["fos-oracle-readiness"]["fixtures"]))),
                "fos-refine-test": (0, signed(commands["fos-refine-test"], render_cargo_blocks(isolated["fos-refine"]["harnesses"], isolated["fos-refine"]["fixtures"]))),
                "fos-nucleus-object-test": (0, signed(commands["fos-nucleus-object-test"], render_cargo_blocks(isolated["fos-nucleus-object"]["harnesses"], isolated["fos-nucleus-object"]["fixtures"]))),
                "fos-nucleus-region-test": (0, signed(commands["fos-nucleus-region-test"], render_cargo_blocks(isolated["fos-nucleus-region"]["harnesses"], isolated["fos-nucleus-region"]["fixtures"]))),
            }
            out = []
            for t, (rc, log) in raw.items():
                if t in drop:
                    continue
                if t in overrides:
                    rc, log = overrides[t]
                out.append(gate.record(m, t, rc, log, ended if m["commands"][t][:2] == ["rch", "exec"] else None))
            return out

        def make_results(m, report, extra_pass=()):
            # Simulate a full passing results dict augmented by real receipt judgments for
            # the lanes under test (so unrelated lanes like gov02/lab02/python suites can be
            # held passing while testing each individual Appendix C join defect).
            res = {
                gate.gov02.LANE: gate.PASS,
                gate.LAB02_LANE: gate.PASS,
                "lab11-integration": gate.PASS,
                "divergences-registry": gate.PASS,
                "gov02_e2e": gate.PASS,
                "replay": gate.PASS,
                "divergences": gate.PASS,
            }
            for k in extra_pass:
                res[k] = gate.PASS
            rcpts = {r["target"]: r for r in report["receipts"]}
            if ob in rcpts:
                res[ob] = gate.g0_inv.judge(rcpts[ob]["log"], rcpts[ob]["exit"], m, m["subjects"][ob])
            if gate.g0_spec.OBLIGATION in rcpts:
                res[gate.g0_spec.OBLIGATION] = gate.g0_spec.judge(
                    rcpts[gate.g0_spec.OBLIGATION]["log"], rcpts[gate.g0_spec.OBLIGATION]["exit"],
                    m, m["subjects"][gate.g0_spec.OBLIGATION],
                )
            if gate.LAB10_LANE in rcpts:
                res[gate.LAB10_LANE] = gate.lab10_verdict(rcpts[gate.LAB10_LANE]["log"], rcpts[gate.LAB10_LANE]["exit"], m)
            if gate.lab04.OBLIGATION in rcpts:
                res[gate.lab04.OBLIGATION] = gate.lab04.judge(
                    rcpts[gate.lab04.OBLIGATION]["log"], rcpts[gate.lab04.OBLIGATION]["exit"],
                    m, m["subjects"][gate.lab04.OBLIGATION],
                )
            if gate.nuc_diff.OBLIGATION in rcpts:
                res[gate.nuc_diff.OBLIGATION] = gate.nuc_diff.judge(
                    rcpts[gate.nuc_diff.OBLIGATION]["log"], rcpts[gate.nuc_diff.OBLIGATION]["exit"],
                    m, m["subjects"][gate.nuc_diff.OBLIGATION],
                )
            for crate in iso_crates:
                t = f"{crate}-test"
                if t in rcpts:
                    res.update(gate.tests(
                        rcpts[t]["log"], rcpts[t]["exit"],
                        isolated[crate]["fixtures"], isolated[crate]["harnesses"], aggregate=t,
                    ))
            if "cargo-test" not in rcpts:
                res["replay"] = gate.MISSING
                res["gov02_e2e"] = gate.MISSING
                res["divergences"] = gate.MISSING
            if res.get(gate.nuc_diff.OBLIGATION) == gate.PASS:
                res[gate.nuc_diff.OBLIGATION] = gate.lab11_executions(m, res)
            return res

        # 1. Genuine passing committed subject.
        m_comm = make_manifest("committed")
        rep_ok = dict(manifest=m_comm, receipts=build_receipts(m_comm))
        res_ok = make_results(m_comm, rep_ok)
        audit_ok = gate.invariant_execution_audit(m_comm, res_ok, report=rep_ok)
        self.assertEqual(audit_ok["overall_verdict"], gate.PASS, audit_ok["summary"])
        self.assertTrue(audit_ok["summary"]["promotion_credit"])
        self.assertEqual(audit_ok["summary"]["totals"], dict(expected=8, passed=8, failed=0, did_not_run=0))
        self.assertEqual(audit_ok["summary"]["old_disposition"], gate.PASS)
        self.assertEqual(audit_ok["summary"]["new_disposition"], gate.PASS)
        m1_m2 = audit_ok["summary"]["m1_m2_reconciliation"]
        self.assertEqual(m1_m2["bounded_verdict"], gate.PASS)
        self.assertTrue(m1_m2["publication_reconciled"])
        self.assertTrue(m1_m2["bounded_cannot_replace_external"])
        # Pending proof_manifest rows NEVER upgrade to external proof PASS from bounded fixture!
        self.assertEqual(m1_m2["external_proof_verdict"], gate.MISSING)
        for r in audit_ok["rows"]:
            self.assertEqual(r["new_disposition"], gate.PASS)
            self.assertEqual(r["terminal_count"], r["expected_terminal_count"])
            self.assertEqual(r["ignored_count"], 0)
            self.assertTrue(r["promotion_credit"])
            self.assertIsNone(r["first_difference"])
            self.assertEqual(r["tree"], tree)
            self.assertEqual(r["run"], run)
            self.assertTrue(r["tool_digests"]["landing_gate_py"])
            self.assertTrue(r["input_digests"]["g0_invariants_fixture"])
            self.assertTrue(r["replay_cmd"])
            for ctrl in r["expected_seed_outcomes"]:
                self.assertEqual(r["observed_seed_outcomes"][ctrl], gate.PASS, (r["invariant"], ctrl))

        # 1b. A real run keeps how rch says that each of its lanes ended, and that end is bound to the receipt.
        completed = dict(end="completed", attempt=ATTEMPT, state=None, phase=None)
        rch_rcpts = build_receipts(m_comm, ended=completed)
        self.assertEqual(sum("offload" in row for row in rch_rcpts), 7)
        rep_rch = dict(manifest=m_comm, receipts=rch_rcpts)
        audit_rch = gate.invariant_execution_audit(m_comm, make_results(m_comm, rep_rch), report=rep_rch)
        self.assertEqual(audit_rch["overall_verdict"], gate.PASS, audit_rch["summary"])
        self.assertTrue(audit_rch["summary"]["promotion_credit"])
        last = rch_rcpts[-1]
        bad_end = dict(completed, attempt=None)
        for changed, problem in (
            (dict(last, offload=dict(completed, attempt=ATTEMPT[:-1] + "0")), "stale_receipt_binding"),
            ({k: v for k, v in last.items() if k != "offload"}, "stale_receipt_binding"),
            (dict(last, offload=None, binding=gate.binding(m_comm, last["target"], 0, last["log"])),
             "malformed_receipt_offload"),
            (dict(last, offload=bad_end, binding=gate.binding(m_comm, last["target"], 0, last["log"], bad_end)),
             "malformed_receipt_offload"),
            (dict(last, more=1), "malformed_receipt"),
        ):
            with self.subTest(problem=problem, offload=changed.get("offload")):
                rep_bad = dict(manifest=m_comm, receipts=[*rch_rcpts[:-1], changed])
                audit_bad = gate.invariant_execution_audit(m_comm, res_ok, report=rep_bad)
                self.assertEqual(audit_bad["overall_verdict"], gate.FAIL)
                self.assertEqual(audit_bad["summary"]["first_difference"].split(":")[0], problem)
        here = gate.record(m_comm, ob, 0, g0_inv_proc.stdout, completed)
        rep_here = dict(manifest=m_comm, receipts=[here, *rch_rcpts[1:]])
        audit_here = gate.invariant_execution_audit(m_comm, res_ok, report=rep_here)
        self.assertEqual(audit_here["overall_verdict"], gate.FAIL)
        self.assertEqual(audit_here["summary"]["first_difference"], f"malformed_receipt_offload:{ob}")

        # 2. Staged mode with identical passing receipts earns ZERO promotion credit.
        m_staged = make_manifest("staged")
        rep_staged = dict(manifest=m_staged, receipts=build_receipts(m_staged))
        res_staged = make_results(m_staged, rep_staged)
        audit_staged = gate.invariant_execution_audit(m_staged, res_staged, report=rep_staged)
        self.assertEqual(audit_staged["overall_verdict"], gate.PASS)
        self.assertFalse(audit_staged["summary"]["promotion_credit"])
        self.assertTrue(all(not r["promotion_credit"] for r in audit_staged["rows"]))

        # 3. Test function present in tree but bound harness not run -> did not run; unrelated passes stay PASS.
        rep_unrun = dict(manifest=m_comm, receipts=build_receipts(m_comm, drop=("fos-oracle-readiness-test",)))
        res_unrun = make_results(m_comm, rep_unrun)
        audit_unrun = gate.invariant_execution_audit(m_comm, res_unrun, report=rep_unrun)
        self.assertEqual(audit_unrun["overall_verdict"], gate.MISSING)
        self.assertFalse(audit_unrun["summary"]["promotion_credit"])
        self.assertEqual(res_unrun[gate.g0_spec.OBLIGATION], gate.PASS)
        by_inv_unrun = {r["invariant"]: r for r in audit_unrun["rows"]}
        self.assertEqual(by_inv_unrun["FOS-INV-01"]["new_disposition"], gate.PASS)
        self.assertEqual(by_inv_unrun["FOS-INV-02"]["old_disposition"], gate.PASS)
        self.assertEqual(by_inv_unrun["FOS-INV-02"]["new_disposition"], gate.MISSING)
        self.assertEqual(by_inv_unrun["FOS-INV-02"]["terminal_count"], 1)

        # 3b. Skipped --static-only placeholder receipts (exit=None, log="") for lab04 / nuc-diff
        # stay did-not-run (never misclassified as positive-only failure).
        rep_stub = dict(
            manifest=m_comm,
            receipts=build_receipts(
                m_comm,
                drop=("fos-oracle-readiness-test",),
                overrides={gate.lab04.OBLIGATION: (None, ""), gate.nuc_diff.OBLIGATION: (None, "")},
            ),
        )
        res_stub = make_results(m_comm, rep_stub)
        audit_stub = gate.invariant_execution_audit(m_comm, res_stub, report=rep_stub)
        self.assertEqual(audit_stub["overall_verdict"], gate.MISSING, audit_stub["summary"])
        self.assertFalse(audit_stub["summary"]["promotion_credit"])

        # 3c. fos-gmu0o.11: a lane that rch refused has a log and an exit code, and did not run either.
        # One that ran and lost its rows still fails.
        refused = "[RCH] remote required; refusing local fallback ([RCH-I003] no_free_slots)\n"
        for rc, log, verdict in ((103, refused, gate.MISSING), (120, refused, gate.MISSING),
                                 (101, signed(commands[gate.lab04.OBLIGATION], "test result: FAILED.\n"), gate.FAIL)):
            with self.subTest(rc=rc):
                rep_refused = dict(manifest=m_comm, receipts=build_receipts(
                    m_comm, overrides={gate.lab04.OBLIGATION: (rc, log), gate.nuc_diff.OBLIGATION: (rc, log)}))
                res_refused = make_results(m_comm, rep_refused)
                self.assertEqual(res_refused[gate.lab04.OBLIGATION], verdict)
                audit_refused = gate.invariant_execution_audit(m_comm, res_refused, report=rep_refused)
                self.assertEqual(audit_refused["overall_verdict"], verdict, audit_refused["summary"])
                for r in audit_refused["rows"]:
                    seeds = {r["observed_seed_outcomes"][ctrl] for ctrl in r["expected_seed_outcomes"]
                             if ctrl.startswith(("fos-", "nuc-diff:"))}
                    self.assertLessEqual(seeds, {verdict}, r["invariant"])

        # 4. Ignored test with same name in raw terminal output -> FAIL with ignored_count=1!
        ign_log = signed(
            commands["fos-oracle-readiness-test"],
            render_cargo_blocks(
                isolated["fos-oracle-readiness"]["harnesses"],
                isolated["fos-oracle-readiness"]["fixtures"],
                ignored_case="fos_lt0_attenuated_transferred_handle_and_obsolete_generation_controls",
            ),
        )
        rep_ign = dict(manifest=m_comm, receipts=build_receipts(m_comm, overrides={"fos-oracle-readiness-test": (0, ign_log)}))
        res_ign = make_results(m_comm, rep_ign)
        audit_ign = gate.invariant_execution_audit(m_comm, res_ign, report=rep_ign)
        self.assertEqual(audit_ign["overall_verdict"], gate.FAIL)
        by_inv_ign = {r["invariant"]: r for r in audit_ign["rows"]}
        self.assertEqual(by_inv_ign["FOS-INV-02"]["new_disposition"], gate.FAIL)
        self.assertEqual(by_inv_ign["FOS-INV-02"]["ignored_count"], 1)
        self.assertIn("ignored_bound_test", by_inv_ign["FOS-INV-02"]["first_difference"])
        self.assertEqual(res_ign[gate.g0_spec.OBLIGATION], gate.PASS)

        # 5. Stale tree receipt -> rejected by judge() AND invariant_execution_audit().
        m_fix = dict(m_comm, mode="fixture")
        stale_m = dict(m_fix, tree="f" * 40)
        stale_rcpt = gate.record(stale_m, ob, 0, g0_inv_proc.stdout)
        rep_stale = dict(manifest=m_fix, receipts=[stale_rcpt, *[r for r in build_receipts(m_fix) if r["target"] != ob]])
        with self.assertRaisesRegex(ValueError, "stale receipt"):
            gate.judge(m_fix, rep_stale)
        audit_stale = gate.invariant_execution_audit(m_fix, res_ok, report=rep_stale)
        self.assertEqual(audit_stale["overall_verdict"], gate.FAIL)
        self.assertIn("stale_receipt_binding", audit_stale["summary"]["first_difference"])

        # 6. Repeated result (duplicate receipt) -> rejected by judge() AND invariant_execution_audit().
        fix_rcpts = build_receipts(m_fix)
        rep_dup = dict(manifest=m_fix, receipts=[*fix_rcpts, fix_rcpts[0]])
        with self.assertRaisesRegex(ValueError, "duplicate or foreign receipt"):
            gate.judge(m_fix, rep_dup)
        audit_dup = gate.invariant_execution_audit(m_fix, res_ok, report=rep_dup)
        self.assertEqual(audit_dup["overall_verdict"], gate.FAIL)
        self.assertIn("repeated_receipt", audit_dup["summary"]["first_difference"])

        # 7. Truncated campaign with unchanged summary digest -> FAIL on FOS-INV-02..07!
        trunc_rows = [dict(r) for r in nuc_rows]
        trunc_rows[2]["observed_ops"] = gate.nuc_diff.FULL_OPS_PER_GRANULE - 1
        trunc_log = signed(
            commands[gate.nuc_diff.OBLIGATION],
            nuc_helper._render(nuc_harness.replace("[RCH] remote worker (1.0s)\n", ""), trunc_rows, nuc_summary),
        )
        rep_trunc = dict(manifest=m_comm, receipts=build_receipts(m_comm, overrides={gate.nuc_diff.OBLIGATION: (0, trunc_log)}))
        res_trunc = make_results(m_comm, rep_trunc)
        audit_trunc = gate.invariant_execution_audit(m_comm, res_trunc, report=rep_trunc)
        self.assertEqual(audit_trunc["overall_verdict"], gate.FAIL)
        by_inv_trunc = {r["invariant"]: r for r in audit_trunc["rows"]}
        self.assertEqual(by_inv_trunc["FOS-INV-01"]["new_disposition"], gate.PASS)
        self.assertEqual(by_inv_trunc["FOS-INV-09"]["new_disposition"], gate.PASS)
        for inv_id in ("FOS-INV-02", "FOS-INV-03", "FOS-INV-04", "FOS-INV-05", "FOS-INV-06", "FOS-INV-07"):
            self.assertEqual(by_inv_trunc[inv_id]["new_disposition"], gate.FAIL, inv_id)

        # 8. Swapped granule / duplicated healthy seed coverage_sha256 -> FAIL!
        swap_rows = [dict(r) for r in nuc_rows]
        swap_rows[3]["coverage_sha256"] = swap_rows[2]["coverage_sha256"]
        swap_log = signed(
            commands[gate.nuc_diff.OBLIGATION],
            nuc_helper._render(nuc_harness.replace("[RCH] remote worker (1.0s)\n", ""), swap_rows, nuc_summary),
        )
        rep_swap = dict(manifest=m_comm, receipts=build_receipts(m_comm, overrides={gate.nuc_diff.OBLIGATION: (0, swap_log)}))
        res_swap = make_results(m_comm, rep_swap)
        audit_swap = gate.invariant_execution_audit(m_comm, res_swap, report=rep_swap)
        self.assertEqual(audit_swap["overall_verdict"], gate.FAIL)

        # 9. Positive-only lab04 run (omits seeded sensitivity controls) -> FAIL!
        pos_only_rows = [dict(r) for r in lab04_rows if not r["is_sensitivity"]]
        pos_only_log = signed(
            commands[gate.lab04.OBLIGATION],
            lab04_helper._render(lab04_harness.replace("[RCH] remote worker (1.0s)\n", ""), pos_only_rows, lab04_summary),
        )
        rep_pos = dict(manifest=m_comm, receipts=build_receipts(m_comm, overrides={gate.lab04.OBLIGATION: (0, pos_only_log)}))
        res_pos = make_results(m_comm, rep_pos)
        audit_pos = gate.invariant_execution_audit(m_comm, res_pos, report=rep_pos)
        self.assertEqual(audit_pos["overall_verdict"], gate.FAIL)
        by_inv_pos = {r["invariant"]: r for r in audit_pos["rows"]}
        self.assertEqual(by_inv_pos["FOS-INV-07"]["observed_seed_outcomes"]["fos-1iq-double-refund-4096"], gate.FAIL)

        # 10. Wrong seeded fault in lab04 -> FAIL!
        wrong_seed_rows = [dict(r) for r in lab04_rows]
        for r in wrong_seed_rows:
            if r["case"] == "fos-1iq-double-refund-4096":
                r["detected_faults"] = ["Rights"]
                r["matched"] = False
        wrong_seed_log = signed(
            commands[gate.lab04.OBLIGATION],
            lab04_helper._render(lab04_harness.replace("[RCH] remote worker (1.0s)\n", ""), wrong_seed_rows, lab04_summary),
        )
        rep_ws = dict(manifest=m_comm, receipts=build_receipts(m_comm, overrides={gate.lab04.OBLIGATION: (0, wrong_seed_log)}))
        res_ws = make_results(m_comm, rep_ws)
        audit_ws = gate.invariant_execution_audit(m_comm, res_ws, report=rep_ws)
        self.assertEqual(audit_ws["overall_verdict"], gate.FAIL)

        # 11. LAB.10 M1/M2 publication failure -> fails M1/M2 bound invariants, preserves unrelated passes!
        bad_lab10 = lab10_proc.stdout.replace('"fos-lkr-wm-release-acquire-clean"', '"fos-lkr-wm-tampered"')
        rep_l10 = dict(manifest=m_comm, receipts=build_receipts(m_comm, overrides={gate.LAB10_LANE: (0, bad_lab10)}))
        res_l10 = make_results(m_comm, rep_l10)
        audit_l10 = gate.invariant_execution_audit(m_comm, res_l10, report=rep_l10)
        self.assertEqual(audit_l10["overall_verdict"], gate.FAIL)
        self.assertEqual(audit_l10["summary"]["m1_m2_reconciliation"]["bounded_verdict"], gate.FAIL)
        self.assertEqual(res_l10[gate.g0_spec.OBLIGATION], gate.PASS)

    def test_fos_60ssf_nuc_diff_verifier_through_gate(self):
        ob = gate.nuc_diff.OBLIGATION
        helper = gate.nuc_diff.NucDiffEvidenceTests()
        sample_m, harness, rows, summary = helper._sample()
        harness_no_rch = harness.replace("[RCH] remote worker (1.0s)\n", "")
        cmd = ["rch", "exec", "--require-remote", "--base", sample_m["base"],
               "--clean-overlay", "--source-content-receipt", "--no-overlay", "--", "cargo"]
        lanes = gate.subjects(False)
        manifest = dict(
            self.expected, mode="committed", tree=sample_m["base"], base=sample_m["base"],
            run=sample_m["run"], commands={ob: cmd}, subjects=lanes,
        )
        valid_log = signed(cmd, helper._render(harness_no_rch, rows, summary))
        # Standalone nuc_diff verifier passes its 8 cases (including both 1,048,576-op campaigns),
        # while the product gate refuses to pass NUC.01/02 differential without the joined LAB.11
        # harnesses in the manifest (fos-yoqv9 / fos-ldap6).
        self.assertEqual(
            gate.nuc_diff.judge(valid_log, 0, manifest, lanes[ob]),
            gate.PASS,
        )
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, valid_log)]))[ob],
            gate.FAIL,
        )
        # Notes control: drop last differential op while keeping matching digest -> FAIL!
        short_rows = [dict(r) for r in rows]
        short_rows[2]["observed_ops"] = gate.nuc_diff.SEEDS_4K * 64 - 1
        short_log = signed(cmd, helper._render(harness_no_rch, short_rows, summary))
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, short_log)]))[ob],
            gate.FAIL,
        )
        # Zero rows -> MISSING; missing source receipt -> MISSING; foreign tree -> FAIL.
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, harness_no_rch))]))[ob],
            gate.MISSING,
        )
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, helper._render(harness, rows, summary))]))[ob],
            gate.MISSING,
        )
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, helper._render(harness_no_rch, rows, summary).replace(sample_m["base"], "c" * 40)))]))[ob],
            gate.FAIL,
        )

    def test_fos_yoqv9_ldap6_lab11_full_campaigns_and_joined_executions(self):
        # fos-yoqv9 / fos-ldap6: NUC.01/02 differential + LAB.11 G0 requires:
        # 1) both 1,048,576-op 4 KiB and 16 KiB campaigns with distinct coverage_sha256,
        # 2) transitive fos-lab source closure (no mtime trust, works on exported tree),
        # 3) joined execution of `divergences` (all 8 DIV-ASY-01..08 tests), readiness/LAB.04,
        #    LAB.04 kernel oracles, NUC.01, NUC.02, lab11-integration, and divergences-registry.
        ob = gate.nuc_diff.OBLIGATION
        helper = gate.nuc_diff.NucDiffEvidenceTests()
        sample_m, harness, rows, summary = helper._sample()
        harness_no_rch = harness.replace("[RCH] remote worker (1.0s)\n", "")
        cmd = ["rch", "exec", "--require-remote", "--base", sample_m["base"],
               "--clean-overlay", "--source-content-receipt", "--no-overlay", "--", "cargo"]
        root_fx = gate.freeze()
        fixtures = {"divergences": root_fx["divergences"]}
        joined_crates = ("fos-oracle-readiness", "fos-nucleus-object", "fos-nucleus-region")
        isolated = {
            crate: dict(
                fixtures=gate.freeze_isolated(crate),
                harnesses=gate.expected_isolated_harnesses(crate, gate.ISOLATED[crate]),
            )
            for crate in joined_crates
        }
        lanes = gate.subjects(False)
        manifest = dict(
            self.expected, mode="fixture", tree=sample_m["base"], base=sample_m["base"],
            run=sample_m["run"], commands={ob: cmd}, fixtures=fixtures, isolated=isolated,
            subjects=lanes,
        )
        valid_log = signed(cmd, helper._render(harness_no_rch, rows, summary))
        # Present in inventory, but joined harnesses did not run yet -> MISSING (never PASS!).
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, valid_log)]))[ob],
            gate.MISSING,
        )
        joined_lanes = (
            "divergences", "lab04_lab11", "lab04_lab11_e2e",
            "nuc01", "nuc01_e2e", "nuc02", "nuc02_e2e", "nuc02_units",
            gate.lab04.OBLIGATION, "lab11-integration", "divergences-registry",
        )
        all_ok = {k: gate.PASS for k in joined_lanes}
        self.assertEqual(gate.lab11_executions(manifest, all_ok), gate.PASS)
        for lane_name in joined_lanes:
            for bad_state in (gate.MISSING, gate.FAIL):
                with self.subTest(lane=lane_name, state=bad_state):
                    self.assertEqual(gate.lab11_executions(manifest, all_ok | {lane_name: bad_state}), bad_state)
        # Failure outranks missing.
        self.assertEqual(
            gate.lab11_executions(manifest, all_ok | {"divergences": gate.MISSING, "nuc02": gate.FAIL}),
            gate.FAIL,
        )
        # Renaming one divergence test in the manifest inventory breaks 1-to-1 registry match -> FAIL!
        renamed_div = copy.deepcopy(manifest)
        renamed_div["fixtures"]["divergences"]["cases"][0] = "div_asy_01_renamed"
        self.assertEqual(gate.lab11_executions(renamed_div, all_ok), gate.FAIL)

        # Replacing ONLY the 16 KiB campaign with a shorter genuine run preserves 4 KiB independently
        # while failing the aggregate lane!
        short_16k = [dict(r) for r in rows]
        for idx in (3, 6):
            short_16k[idx]["observed_ops"] = 256 * 64
            short_16k[idx]["expected_ops"] = 256 * 64
            short_16k[idx]["diagnostic"] = gate.nuc_diff.objects_diagnostic(16384, 256)
        self.assertEqual(gate.nuc_diff.evaluate_granule_verdicts(short_16k, manifest), {4096: "passed", 16384: "failed"})
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, helper._render(harness_no_rch, short_16k, summary)))]))[ob],
            gate.FAIL,
        )
        # Hard failure retained even after timeout/interruption (rc=None).
        interrupted_fail = signed(cmd, helper._render(harness_no_rch, short_16k, None)) + "\nrunner timeout"
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, None, interrupted_fail)]))[ob],
            gate.FAIL,
        )
        # Identical coverage_sha256 across 4 KiB and 16 KiB or stale transitive source digest -> FAIL!
        dup_cov = [dict(r) for r in rows]
        dup_cov[3]["coverage_sha256"] = dup_cov[2]["coverage_sha256"]
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, helper._render(harness_no_rch, dup_cov, summary)))]))[ob],
            gate.FAIL,
        )
        stale_fx = [dict(r, fixture="f" * 64) for r in rows]
        stale_sum = dict(summary, fixture="f" * 64)
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, helper._render(harness_no_rch, stale_fx, stale_sum)))]))[ob],
            gate.FAIL,
        )

    def test_fos_7o1s9_lab04_oracles_verifier_through_gate(self):
        ob = gate.lab04.OBLIGATION
        helper = gate.lab04.Lab04EvidenceTests()
        sample_m, harness, rows, summary = helper._sample()
        harness_no_rch = harness.replace("[RCH] remote worker (1.0s)\n", "")
        cmd = ["rch", "exec", "--require-remote", "--base", sample_m["base"],
               "--clean-overlay", "--source-content-receipt", "--no-overlay", "--", "cargo"]
        lanes = gate.subjects(False)
        manifest = dict(
            self.expected, mode="committed", tree=sample_m["base"], base=sample_m["base"],
            run=sample_m["run"], commands={ob: cmd}, subjects=lanes,
        )
        valid_log = signed(cmd, helper._render(harness_no_rch, rows, summary))
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, valid_log)]))[ob],
            gate.PASS,
        )
        # Notes control: keep positive 12-unit traces, drop seeded double refund -> FAIL (with summary) / MISSING (without).
        no_dr = [r for r in rows if r["case"] not in gate.lab04.DOUBLE_REFUND_CASES]
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, helper._render(harness_no_rch, no_dr, summary)))]))[ob],
            gate.FAIL,
        )
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, helper._render(harness_no_rch, no_dr, None)))]))[ob],
            gate.MISSING,
        )
        # Zero rows -> MISSING; foreign run -> FAIL.
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, harness_no_rch))]))[ob],
            gate.MISSING,
        )
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, helper._render(harness_no_rch, rows, summary).replace(sample_m["run"], "00000000-0000-0000-0000-00000000ffff")))]))[ob],
            gate.FAIL,
        )

    def test_fos_4otap_lab09_fuzz_verifier_through_gate(self):
        ob = gate.lab09.OBLIGATION
        helper = gate.lab09.Lab09EvidenceTests()
        sample_m, harness, rows, summary = helper._sample()
        harness_no_rch = harness.replace("[RCH] remote worker (1.0s)\n", "")
        cmd = ["rch", "exec", "--require-remote", "--base", sample_m["base"],
               "--clean-overlay", "--source-content-receipt", "--no-overlay", "--", "cargo"]
        lanes = gate.subjects(False)
        manifest = dict(
            self.expected, mode="committed", tree=sample_m["base"], base=sample_m["base"],
            run=sample_m["run"], commands={ob: cmd}, subjects=lanes,
        )
        valid_log = signed(cmd, helper._render(harness_no_rch, rows, summary))
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, valid_log)]))[ob],
            gate.PASS,
        )
        # Notes control: substitute handle_ops minimized input into boot_info replay -> FAIL even when exit 0!
        swapped = [dict(r) for r in rows]
        idx = next(i for i, r in enumerate(rows) if r["case"] == "fos-2ii-replay-minimized-boot-overflow")
        swapped[idx]["input_sha256"] = "2" * 64
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, helper._render(harness_no_rch, swapped, summary)))]))[ob],
            gate.FAIL,
        )
        # Zero rows -> MISSING; foreign run -> FAIL.
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, harness_no_rch))]))[ob],
            gate.MISSING,
        )
        self.assertEqual(
            gate.judge(manifest, dict(manifest=manifest, receipts=[gate.record(manifest, ob, 0, signed(cmd, helper._render(harness_no_rch, rows, summary).replace(sample_m["run"], "00000000-0000-0000-0000-00000000ffff")))]))[ob],
            gate.FAIL,
        )

    def test_isolated_compile_fail_doctests_gate_fos_frame_api(self):
        crate = "fos-frame-api"
        remote = ["rch", "exec", "--require-remote", "--", "cargo"]
        commands = gate.isolated_commands(remote)
        target = f"{crate}-test"
        self.assertIn("profile.test.debug=0", commands[target])
        self.assertIn("profile.dev.debug=0", commands[target])
        harnesses = gate.expected_isolated_harnesses(crate)
        self.assertEqual(harnesses["Doc-tests fos_frame_api"], "IrqCx")
        fixtures = gate.freeze_isolated(crate)
        self.assertEqual(fixtures["IrqCx"]["embedding"], "CompileFail")
        self.assertEqual(len(fixtures["IrqCx"]["cases"]), 6)
        self.assertTrue(gate.validate_isolated_manifest({crate: dict(fixtures=fixtures, harnesses=harnesses)}))

        blocks = []
        for banner, suite in harnesses.items():
            cases = fixtures[suite]["cases"] if suite else []
            if banner.startswith("Doc-tests "):
                head = f"   {banner}\n"
            else:
                path, stem = banner.rsplit(" ", 1)
                head = f"     Running {path} (target/debug/deps/{stem}-0123abcd)\n"
            body = "".join(f"test {case} ... ok\n" for case in cases)
            blocks.append(f"{head}running {len(cases)} tests\n{body}test result: ok. {len(cases)} passed; "
                          "0 failed; 0 ignored; 0 measured; 0 filtered out;\n")
        complete = "".join(blocks)
        expected = dict(self.expected, commands={target: commands[target]},
                        isolated={crate: dict(fixtures=fixtures, harnesses=harnesses)})

        def judged(rc, log):
            row = gate.record(expected, target, rc, signed(commands[target], log))
            res = gate.judge(expected, dict(manifest=expected, receipts=[row]))
            return {
                k: res[k]
                for k in (
                    "frm04_frm08",
                    "frm05_frm17",
                    "frm09_iommu",
                    "frm12_virt",
                    "frm14_power",
                    "frm15_granule16k",
                    "frm16_unwind",
                    "IrqCx",
                    target,
                )
            }

        self.assertEqual(
            judged(0, complete),
            {
                "frm04_frm08": gate.PASS,
                "frm05_frm17": gate.PASS,
                "frm09_iommu": gate.PASS,
                "frm12_virt": gate.PASS,
                "frm14_power": gate.PASS,
                "frm15_granule16k": gate.PASS,
                "frm16_unwind": gate.PASS,
                "IrqCx": gate.PASS,
                target: gate.PASS,
            },
        )
        one_doc = f"test {fixtures['IrqCx']['cases'][0]} ... ok"
        failed_doc = judged(101, complete.replace(one_doc, one_doc.replace("ok", "FAILED")))
        self.assertEqual((failed_doc["IrqCx"], failed_doc[target]), (gate.FAIL, gate.FAIL))
        dropped_doc = judged(0, complete.replace(one_doc + "\n", ""))
        self.assertEqual((dropped_doc["IrqCx"], dropped_doc[target]), (gate.MISSING, gate.MISSING))


if __name__ == "__main__":
    unittest.main()
