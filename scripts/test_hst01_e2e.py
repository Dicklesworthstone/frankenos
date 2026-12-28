"""HST.01. Run via bash scripts/check.sh [--staged] --hosted on Apple Silicon."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
import unittest
import uuid


# check.sh runs in isolated Python mode against an exported Git tree.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import landing_gate as gate


DARWIN = "aarch64-apple-darwin"
TARGET = ["--locked", "--offline", "-p", "fos-seam-hosted", "--test", "services", "-j", "2"]
TESTS = {
    **dict.fromkeys(("clock", "entropy", "network", "process", "storage", "ipc"),
                    "hosted_six_families_and_file_reopen"),
    **dict.fromkeys(("cancel_before", "cancel_after", "reply_first", "cancel_malformed"),
                    "host_poll_is_pending_until_a_real_reply_arrives"),
    "queued": "queued_datagram_cannot_acknowledge_a_new_request",
    "lost_reply": "lost_reply_after_dispatch_is_unknown_and_consumes_the_endpoint",
    "probe": "cleanup_probe_detects_a_surviving_socket_copy",
}


def darwin_binary(log, target):
    """Select only Cargo's newly built test inside this attempt's private target."""
    artifacts = []
    for line in log.splitlines():
        if line.startswith("{") and '"compiler-artifact"' in line:
            parsed = gate.decode(line)
            if isinstance(parsed, dict) and parsed.get("reason") == "compiler-artifact":
                artifacts.append(parsed)
    binaries = [a for a in artifacts if a.get("executable")]
    gate.require(len(binaries) == 1, "missing or ambiguous executable")
    artifact = binaries[0]
    test = artifact["target"]
    suffix = re.search(r"/aarch64-apple-darwin/debug/deps/(services-[0-9a-f]{16})\Z",
                       artifact["executable"])
    gate.require(suffix and test["name"] == "services" and test["kind"] == ["test"]
                 and test["src_path"].endswith("/crates/lab/fos-seam-hosted/tests/services.rs")
                 and artifact["fresh"] is False and artifact["profile"]["test"] is True,
                 "foreign or stale Darwin artifact")
    binary = target / DARWIN / "debug" / "deps" / suffix[1]
    gate.require(binary.resolve() == binary and binary.is_file(), "invalid returned binary")
    # Verify and execute the same private snapshot. No worker-supplied path
    # becomes a command and the transfer cannot replace the file after verification.
    data = binary.read_bytes()
    gate.require(data.startswith(bytes.fromhex("cffaedfe0c000001")), "wrong Mach-O architecture")
    local = target.parent / "services"
    with local.open("xb") as f:
        f.write(data)
    local.chmod(0o500)
    subprocess.run(["/usr/bin/codesign", "--verify", "./services"], cwd=target.parent,
                   check=True, timeout=30,
                   capture_output=True)
    return gate.sha(local)


def fresh_source(source, builds):
    worker, build = source["worker_id"], source["build_id"]
    gate.require(isinstance(build, str) and re.fullmatch(r"0|[1-9][0-9]*", build)
                 and isinstance(worker, str) and re.fullmatch(r"[\w.-]+", worker),
                 "invalid worker or build identity")
    gate.require((worker, build) not in builds, "reused worker run")
    builds.add((worker, build))
    return dict(worker=worker, build=build, receipt=source["receipt_root"])


def exercise(host, remote, paths, files, scratch, builds):
    env = dict(os.environ)
    if host == "macos":
        if sys.platform != "darwin" or platform.machine() != "arm64":
            return None, "", "requires Apple Silicon", None
        target = scratch / "target"
        target.mkdir(mode=0o700)
        env.update(CARGO_TARGET_DIR=str(target), RCH_DISABLE_TARGET_REUSE="1")
        if worker := env.get("FOS_MACOS_CROSS_WORKER"):
            env["RCH_WORKER"] = worker
        # RCH returns deps but excludes Cargo's build/ intermediates. Keep
        # the test executable in deps even on nightlies with the new layout.
        cmd = remote + ["zigbuild", "--target", DARWIN, *TARGET, "--message-format=json",
                        "--config", "unstable.build-dir-new-layout=false"]
    else:
        cmd = remote + ["test", *TARGET, "--", "--show-output"]
    if not gate.matching_overlay(paths):
        return None, "", "changed overlay", None
    gate.require(cmd[:3] == ["rch", "exec", "--require-remote"], "expected remote build")
    try:
        log, rc, ended = gate.run_rch(cmd, 600, env)
    except subprocess.TimeoutExpired as exc:
        return None, (exc.stdout or b"").decode(errors="replace"), "remote timeout", None
    if not gate.settled(rc, ended, log):
        # Without rch's word that the command ended there is no result, only an attempt to look up.
        return None, log, " ".join(filter(None, (ended["end"], ended["attempt"]))), None
    if rc:
        code = re.search(r"\bRCH-[A-Z][0-9]{3}\b", log)
        return rc, log, code[0] if code else "remote command", None
    if not gate.matching_overlay(paths) or not gate.verify_source(log, cmd, files):
        return None, log, "missing source confirmation", None
    source = gate.decode(re.search(r"(?m)^\[RCH\] source content receipt: (.+)$", log)[1])
    evidence = fresh_source(source, builds)
    if host == "linux":
        return 0, log, "remote libtest", evidence
    evidence["binary"] = darwin_binary(log, target)
    # Do not count build output as local libtest observations.
    terminal = re.search(r"(?m)^\[RCH\] remote \S+ \([\d.]+s\)$", log)[0]
    marker = f"row=exec os=macos arch=arm64 target=services sha256={evidence['binary']}"
    try:
        proc = subprocess.run(["./services", "--show-output"], cwd=scratch, timeout=60, check=False,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              env={"TMPDIR": str(scratch), "PATH": "/usr/bin:/bin"})
        rc, output, reason = proc.returncode, proc.stdout, "local libtest"
    except subprocess.TimeoutExpired as exc:
        rc, output, reason = None, exc.stdout or b"", "local timeout"
    return rc, "\n".join([terminal, marker, output.decode(errors="replace")]), reason, evidence


def evaluate(host, rc, log, fixture):
    banner = "direct services" if host == "macos" else "tests/services.rs services"
    verdict = gate.tests(log, rc, {"services": fixture}, {banner: "services"},
                         service_os=host)["cargo-test"]
    if rc is not None and rc != 0 and rc not in (102, 103, 120, 124):
        verdict = gate.FAIL
    _, seen, faults = gate.service_observations(log, host)
    events = []
    for (origin, case, step), expected in gate.service_steps().items():
        if origin != "Hosted":
            continue
        key = (origin, case, step)
        observed = seen.get(key)
        # Never publish arbitrary stdout or credit a partial/foreign harness.
        if observed is None:
            result = gate.MISSING
        elif key in faults:
            result = gate.FAIL
            observed = observed if observed == expected or observed in {
                "failed", "retained", "released", "send_error", "receive_error", "extra_request",
                "corrupt", "unknown", "cancelled", "reply", "ready",
            } else "unexpected"
        else:
            result = gate.PASS if verdict == gate.PASS else gate.MISSING
        events.append(dict(case=case, step=step, test=TESTS[case], expected=expected,
                           observed=observed, result=result, fault=faults.get(key)))
    return verdict, events


def _scratch_parent():
    return os.getenv("BIG_SCRATCH") or None


class Hst01UnitTests(unittest.TestCase):
    def test_darwin_binary_handles_reordered_json_keys_and_scratch_empty_env(self):
        # Empty BIG_SCRATCH must fall back to None (system tempdir), never CWD.
        saved = os.environ.get("BIG_SCRATCH")
        try:
            os.environ["BIG_SCRATCH"] = ""
            self.assertIsNone(_scratch_parent())
        finally:
            if saved is None:
                os.environ.pop("BIG_SCRATCH", None)
            else:
                os.environ["BIG_SCRATCH"] = saved

        # Reordered JSON keys with "reason":"compiler-artifact" not first must still be recognized
        # and fail closed on wrong Mach-O magic instead of silently failing as "missing executable".
        with tempfile.TemporaryDirectory(prefix="fos-hst01-u-", dir=_scratch_parent()) as td:
            root = Path(td).resolve()
            target = root / "target"
            exe = target / DARWIN / "debug" / "deps" / ("services-" + ("a" * 16))
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"NOT_MACHO" * 16)
            reordered = json.dumps({
                "executable": str(exe),
                "fresh": False,
                "profile": {"test": True},
                "reason": "compiler-artifact",
                "target": {
                    "kind": ["test"],
                    "name": "services",
                    "src_path": "/repo/crates/lab/fos-seam-hosted/tests/services.rs",
                },
            })
            with self.assertRaisesRegex(ValueError, "wrong Mach-O architecture"):
                darwin_binary(reordered, target)
            # Duplicate JSON key inside compiler-artifact line fails closed.
            with self.assertRaises(ValueError):
                darwin_binary('{"reason":"compiler-artifact","reason":"compiler-artifact"}', target)


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--unit":
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Hst01UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    parser = argparse.ArgumentParser()
    parser.add_argument("base")
    parser.add_argument("tree")
    parser.add_argument("mode", choices=["committed", "staged"])
    args = parser.parse_args()
    remote, paths = gate.remote_cargo(args)
    files, fixture = gate.exported_files(), gate.freeze()["services"]
    gate.require(set(TESTS.values()) <= set(fixture["cases"]), "unmapped host test")
    run = str(uuid.uuid4())
    replay = "bash scripts/check.sh " + ("--staged " if args.mode == "staged" else "") + "--hosted"
    root = Path(tempfile.mkdtemp(prefix="fos-hst01-", dir=_scratch_parent())).resolve()
    results, builds = [], set()
    print(f"events={root / 'events.jsonl'}", flush=True)
    with (root / "events.jsonl").open("x", encoding="utf-8") as stream:
        for attempt in (1, 2):
            for host in ("linux", "macos"):
                scratch = root / f"{host}-{attempt}"
                scratch.mkdir(mode=0o700)
                start = time.monotonic()
                try:
                    rc, log, reason, evidence = exercise(host, remote, paths, files, scratch, builds)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    rc, log, reason, evidence = None, "", type(exc).__name__, None
                except (ValueError, KeyError, TypeError, AttributeError,
                        subprocess.CalledProcessError) as exc:
                    rc, log, reason, evidence = 1, "", "invalid evidence " + type(exc).__name__, None
                verdict, events = evaluate(host, rc, log, fixture)
                results.append(verdict)
                counts = Counter(event["result"] for event in events)
                first = next((f"{e['case']}/{e['step']}" for e in events
                              if e["result"] == gate.FAIL), None)
                if first is None and any(e["observed"] is not None for e in events):
                    first = next((f"{e['case']}/{e['step']}" for e in events
                                  if e["observed"] is None), None)
                if verdict != gate.PASS and first is None:
                    first = "harness"
                common = dict(run=run, tree=args.tree, mode=args.mode, attempt=attempt, os=host,
                              target="fos-seam-hosted/services", embedding="Hosted",
                              posture="ordinary host process", fixture=fixture["fixture"],
                              exclusions=["native mediation", "power loss durability"]
                              + (["procfs descriptor identity", "production"] if host == "macos" else []),
                              elapsed_ms=int((time.monotonic() - start) * 1000), replay_cmd=replay,
                              first_divergence=first, reason=reason, source=evidence)
                summary = dict(**common, result=verdict, exit=rc, expected=len(events),
                               passed=counts[gate.PASS], failed=counts[gate.FAIL],
                               unrun=counts[gate.MISSING])
                for event in events:
                    print(json.dumps(dict(**common, **event), allow_nan=False), file=stream)
                print(json.dumps(summary, allow_nan=False), file=stream, flush=True)
                print(json.dumps(summary, allow_nan=False), flush=True)
    return gate.verdict(results)


if __name__ == "__main__":
    sys.exit(main())
