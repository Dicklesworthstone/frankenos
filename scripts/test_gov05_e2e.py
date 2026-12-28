"""GOV.05 G0 end-to-end verifier transition and isolated-target drill (fos-0p6qp / fos-wgz20).

Drives the real manifest builder (`landing_gate.build_manifest`) and offline judge
(`landing_gate.judge`) on controlled exports plus real committed/staged `scripts/check.sh`
runs and offline `--verify` replays:

  1. Independently pins all 5 outstanding G0 obligations plus all other due cells
     and verifies the 5 independent producer tasks remain required for real G0.
  2. Varies all 32 subsets (2^5) of those 5 obligations on a complete controlled
     manifest built by the real manifest builder; reaches exit 0 ONLY at mask 31
     (zero missing cells + 100% positive evidence) and exit 2 on all 31 partial subsets.
  3. Seeds omission, rename, duplicate producer, forged/self-attested checker,
     tree-swap, architecture-swap, obligation-swap, failed assertion among unrun cells,
     zero executed cases, skipped command, and stale replay.
  4. Exercises all 5 isolated `hosted-plane` target defects (omitted, added without
     review, registered twice, empty test list, misidentified by a different binary)
     across metadata, manifest, and execution logs.
  5. Runs live committed and staged `scripts/check.sh --static-only` and replays
     identical inputs via `--verify`, proving parity, independent reporting of actual
     unresolved lanes, and that `--staged` / `--static-only` cannot confer landing.
  6. Runs committed `scripts/check.sh --frame-only` and `--verify` against an rch that
     answers from a plan (fos-p0qo6): each way in which a request to the build workers
     can end, one completed build among them, and one real failure beside open ones.

Usage:
    python3 -IB scripts/test_gov05_e2e.py
    python3 -IB scripts/test_gov05_e2e.py --offload-ends    # only part 6
"""
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from unittest import mock
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import landing_gate as gate


# Independently pinned from plan §33 / fos-0p6qp / fos-wgz20 (never inferred from manifest).
INDEPENDENT_PENDING_G0 = (
    ("NUC.01/02 differential", "G0", "NUC.01/02", "crates/lab/fos-refine", "Simulated", "differential", 1),
    ("LAB.04 kernel oracles", "G0", "LAB.04", "crates/lab/fos-oracle-readiness", "Simulated", "oracle", 1),
    ("LAB.09 fuzz replay", "G0", "LAB.09", "crates/lab/fos-fuzz", "Simulated", "corpus", 1),
    ("GOV.04 G0 specifications", "G0", "GOV.04", "docs/spec", "Static", "specifications", 1),
    ("Appendix C G0 checkers", "G0", "GOV.02", "registries/invariants.toml", "Static", "invariants", 1),
)

INDEPENDENT_OTHER_DUE = (
    "runner-controls",
    "format-controls",
    "gate-runs",
    "gate-runs-repository",
    "security-spec",
    "graft-spec",
    "graft-generator",
    "boot-fixtures",
    "boot-judge",
    "lab04-integration",
    "lab10-integration",
    "lab11-integration",
    "divergences-registry",
    "spec-template",
    "gov08-graph",
    "gov03-constellation",
    "sec01-controls",
    "rel02-status",
    "gft01-abi",
    "lab01-seam",
    "lab09-g1-fuzz",
    "lab13-oracle",
    "lab14-contracts",
    "agt14-eval",
    "sta02-atlas",
    "bench-judge",
    "lab05-binding",
    "lab05-kept-evidence",
    gate.GOV01_LANE,
    gate.LAB10_LANE,
    gate.mir.LANE,
    gate.mir.G2_LANE,
    gate.gov02.LANE,
    gate.agt01.LANE,
    gate.LAB02_LANE,
    "FRM.02 QEMU x86_64",
    "FRM.03 QEMU aarch64",
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_json(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def signed_rch_log(command, body, files, worker="ovh-a"):
    """Construct a valid RCH worker receipt matching `command` and `files`."""
    argv = command[command.index("--") + 1:]
    if hasattr(gate, "shell_join"):
        cargo = gate.shell_join(argv)
    else:
        cargo = " ".join(f"'{arg}'" if "=" in arg else arg for arg in argv)
    file_rows = [
        dict(path=path, sha256=digest, byte_count=size, executable=exe)
        for path, (digest, size, exe) in sorted(files.items())
    ]
    source = dict(
        schema="rch.source_content_receipt.v1",
        root_count=1,
        worker_id=worker,
        command_exit_code=0,
        command_sha256=hashlib.sha256(cargo.encode()).hexdigest(),
        roots=[dict(is_primary=True, file_count=len(file_rows), files=file_rows)],
    )
    source["receipt_root"] = hashlib.sha256(
        json.dumps(source, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()
    return f"{body}[RCH] remote {worker} (1.0s)\n[RCH] source content receipt: {json.dumps(source, ensure_ascii=False)}\n"


def make_transition_verifier(name):
    """Strict captured-evidence verifier bound to a single pending G0 obligation."""
    ob = gate.PENDING_G0_OBLIGATIONS[name]
    checker_name = f"verified-{ob['kind']}"
    cases = [f"{ob['kind']}-positive-1", f"{ob['kind']}-negative-control-2"]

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
                    or ev.get("gate") != ob["gate"]
                    or ev.get("increment") != ob["increment"]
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

    return dict(
        obligation=name,
        gate=ob["gate"],
        increment=ob["increment"],
        target=ob["target"],
        embedding=ob["embedding"],
        kind=ob["kind"],
        min_cases=ob["min_cases"],
        checker=checker_name,
        fixture=hashlib.sha256(f"{name}:{checker_name}".encode()).hexdigest(),
        cases=cases,
        command=["python3", "-IB", f"scripts/verify_{ob['kind']}.py"],
        judge=judge_captured,
    )


def build_transition_log(manifest, name, verifier, *, fail_case=None, override=None):
    lines = []
    for case in verifier["cases"]:
        ev = dict(
            obligation=name,
            checker=verifier["checker"],
            tree=manifest["tree"],
            run=manifest["run"],
            gate=verifier["gate"],
            increment=verifier["increment"],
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


def build_cargo_blocks(harnesses, fixtures, *, ignored=None, extra_after=None):
    ignored = ignored or {}
    extra_after = extra_after or {}
    parts = []
    for banner, suite in harnesses.items():
        if banner.startswith("Doc-tests "):
            head = f"   {banner}\n"
        else:
            path_part, stem = banner.rsplit(" ", 1)
            head = f"     Running {path_part} (target/debug/deps/{stem}-0123abcd)\n"
        if banner in ignored:
            icases = ignored[banner]
            body = "".join(f"test {c} ... ignored, live GenMC lane\n" for c in icases)
            parts.append(
                f"{head}running {len(icases)} test\n{body}"
                f"test result: ok. 0 passed; 0 failed; {len(icases)} ignored; 0 measured; 0 filtered out;\n"
            )
            continue
        cases = fixtures[suite]["cases"] if suite else []
        body = "".join(f"test {c} ... ok\n" for c in cases)
        if suite in extra_after:
            body += extra_after[suite]
        parts.append(
            f"{head}running {len(cases)} tests\n{body}"
            f"test result: ok. {len(cases)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        )
    return "".join(parts)


def build_gov02_rows(manifest, attempt="fos-gov02-e2e-ctrl"):
    run, base = manifest["run"], manifest["base"]
    inputs = manifest["gov02_inputs"]
    lines = []
    for step, (case, code, fields) in enumerate(gate.gov02.CASES, 1):
        ev = dict(
            run=run, attempt=attempt, tree=base, step=step, case=case,
            target="registry-check", fixture=inputs[case],
            compiled=case in gate.gov02.COMPILED_CASES, embedding="Static",
            replay_cmd=gate.gov02.REPLAY, expected=code, observed=code,
            matched=True, leaked_canary=False, first_divergence=None,
            elapsed_ms=1, diagnostic=gate.gov02.diagnostic(code, fields),
        )
        lines.append("row=gov02 " + json.dumps(ev, sort_keys=True))
    summary = dict(
        run=run, attempt=attempt, tree=base, embedding="Static",
        expected=len(gate.gov02.CASES), passed=len(gate.gov02.CASES),
        failed=[], unrun=[], duplicates=[], foreign=[],
        events="events.jsonl", replay_cmd=gate.gov02.REPLAY,
    )
    lines.append("row=gov02-summary " + json.dumps(summary, sort_keys=True))
    return "\n".join(lines) + "\n"


def build_agt01_rows(manifest, attempt="fos-agt01-e2e-ctrl"):
    run, base = manifest["run"], manifest["base"]
    inputs = manifest["agt01_inputs"]
    lines = []
    for step, (case, code, scope) in enumerate(gate.agt01.CASES, 1):
        ev = dict(
            run=run, attempt=attempt, step=step, case=case, surface_scope=scope,
            surfaces=dict(ipc=8, mcp=5, cli=6) if case in gate.agt01.HOSTED_CASES else None,
            embedding=gate.agt01.EMBEDDING, target="nervec", tree=base,
            fixture=inputs[case], expected=code, observed=code, matched=True,
            first_divergence=None, leaked_canary=False, elapsed_ms=1,
            replay_cmd=gate.agt01.REPLAY,
        )
        lines.append("row=agt01 " + json.dumps(ev, sort_keys=True))
    summary = dict(
        run=run, attempt=attempt, tree=base, embedding=gate.agt01.EMBEDDING,
        expected=len(gate.agt01.CASES), passed=len(gate.agt01.CASES),
        failed=[], unrun=[], duplicates=[], foreign=[],
        events="events.jsonl", replay_cmd=gate.agt01.REPLAY,
        source_sha256_unchanged=True,
    )
    lines.append("row=agt01-summary " + json.dumps(summary, sort_keys=True))
    return "\n".join(lines) + "\n"


def build_mir_rows(manifest):
    run, base = manifest["run"], manifest["base"]
    g1_run = str(uuid.uuid5(uuid.UUID(run), "g1"))
    inputs = manifest["mir_inputs"]
    receipt_a, receipt_b, receipt_c = "1" * 64, "2" * 64, "3" * 64
    g0_lines = []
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
            prior = receipt_b if case == "ffp-changed-expanded-body-invalidates-receipt" else receipt_a
            diag = (
                f"fos-mir-gate status=failed {tokens} owner=<crate> span=receipt "
                f"detail=expected={prior} observed={receipt_c}"
            )
        else:
            parts = [
                f"fos-mir-gate status=failed rule={rule} target={pkg}/lib/subject "
                f"owner={owner} span=subject.rs:10:5 detail={detail.replace('src', 'subject.rs:4:9')}"
                for rule, pkg, owner, detail in gate.mir.FINDINGS[case]
            ]
            diag = " ; ".join(parts)
        ev = dict(
            run=run, attempt="fos-gov09-e2e-ctrl", tree=base, step=step, case=case,
            target="fos-mir-gate", embedding="Static", fixture=inputs[case],
            expected=code, observed=code, reason=",".join(tokens.split()),
            diagnostic=diag, matched=True, leaked_canary=False,
            elapsed_ms=1, first_divergence=None, replay_cmd=gate.mir.REPLAY,
        )
        g0_lines.append("row=gov09 " + json.dumps(ev, sort_keys=True))
    g0_lines.append("row=gov09-summary " + json.dumps(dict(
        run=run, attempt="fos-gov09-e2e-ctrl", tree=base, embedding="Static",
        expected=len(gate.mir.CASES), passed=len(gate.mir.CASES),
        failed=[], unrun=[], duplicates=[], foreign=[],
        events="events.jsonl", replay_cmd=gate.mir.REPLAY,
    ), sort_keys=True))

    g1_lines = []
    for step, (case, code, tokens) in enumerate(gate.mir.G1_CASES, 1):
        diag = " ".join((t + "a" * 64 if t == "receipt=" else t) for t in tokens)
        ev = dict(
            run=g1_run, attempt="fos-gov09-g1-e2e-ctrl", tree=base, step=step, case=case,
            target="fos-mir-gate-g1", embedding="Static", fixture="f" * 64,
            expected=code, observed=code, reason=",".join(tokens),
            diagnostic=diag, matched=True, leaked_canary=False,
            elapsed_ms=1, first_divergence=None, replay_cmd=gate.mir.G1_REPLAY,
        )
        g1_lines.append("row=gov09-g1 " + json.dumps(ev, sort_keys=True))
    g1_lines.append("row=gov09-g1-summary " + json.dumps(dict(
        run=g1_run, tree=base, embedding="Static",
        expected=len(gate.mir.G1_CASES), passed=len(gate.mir.G1_CASES),
        failed=[], unrun=[], duplicates=[], foreign=[],
        events="events.jsonl", replay_cmd=gate.mir.G1_REPLAY,
    ), sort_keys=True))
    return "\n".join(g0_lines) + "\n", "\n".join(g1_lines) + "\n"


def build_g2_log(manifest):
    run, tree = manifest["run"], manifest["tree"]
    replay = f"FOS_GENMC_RUN={run} python3 -IB scripts/test_gov09_g2_e2e.py --bin {gate.G2_BIN}"
    lines = []
    for step, (case, code, tokens) in enumerate(gate.mir.G2_CASES, 1):
        diag = " ".join((t + "a" * 64 if t == "record=" else t) for t in tokens)
        ev = dict(
            run=run, attempt="fos-gov09-g2-e2e-ctrl", case=case, step=step,
            tree=tree, target="fos-mir-gate", embedding="Static",
            expected=code, reason=",".join(tokens), units=[], replay_cmd=replay,
            status="matched", observed=code, matched=True, fixture="e" * 64,
            diagnostic=diag, leaked_canary=False, elapsed_ms=1, first_divergence=None,
        )
        lines.append("row=gov09-g2 " + json.dumps(ev, sort_keys=True, separators=(",", ":")))
    lines.append("row=gov09-g2-summary " + json.dumps(dict(
        run=run, attempt="fos-gov09-g2-e2e-ctrl", tree=tree, embedding="Static",
        expected=len(gate.mir.G2_CASES), passed=len(gate.mir.G2_CASES),
        failed=[], unrun=[], duplicates=[], foreign=[],
        events="events.jsonl", replay_cmd=replay,
    ), sort_keys=True))
    return "\n".join(lines)


def build_frame_log(manifest, arch, efi_digest):
    run_id = gate.frame.PREFIX[arch] + "-" + uuid.UUID(manifest["run"]).hex
    lines = []
    for step, (case, suffix, machine, cpu, refusal) in enumerate(gate.frame.CASES[arch], 1):
        attempt = f"{gate.frame.PREFIX[arch]}-{suffix}-{run_id}"
        markers = []
        for stage, fields in gate.frame.stages(arch, machine, cpu, case):
            prefix = f"FOS_BOOT:{stage} arch={arch} attempt={attempt} "
            if refusal and stage == refusal[0]:
                markers.append(prefix + refusal[1] + " fail")
                break
            concrete = (
                fields.replace("[12]", "2")
                .replace("[01]", "0")
                .replace(r"frames=([1-9][0-9]{0,5}) restored=\1", "frames=7153 restored=7153")
            )
            markers.append(prefix + concrete + " ok")
            if stage == "trap":
                markers.extend(gate.frame.component_lines(arch, attempt))
        img = hashlib.sha256(f"{arch}:{step}:{case}".encode()).hexdigest()
        row = dict(
            arch=arch, run=run_id, tree=manifest["tree"], case=case, step=step,
            machine=machine, cpu=cpu, attempt=attempt, marker_lines=markers,
            embedding="Native", returncode=0, efi_sha256=efi_digest, image_sha256=img,
        )
        lines.append("row=frame " + json.dumps(row, sort_keys=True))
    return "\n".join(lines)


def build_rel_log(manifest, arch, efi_digest, builder, program):
    run_id = "rel01-" + uuid.UUID(manifest["run"]).hex
    machine, cpu = gate.frame.REL_PROFILE[arch]
    lines = []
    for step, (case, refusal) in enumerate(gate.frame.rel_cases(gate.ROOT), 1):
        attempt = f"{run_id}-{arch}-{case}"
        markers = []
        for stage, fields in gate.frame.stages(arch, machine, cpu):
            prefix = f"FOS_BOOT:{stage} arch={arch} attempt={attempt} "
            if refusal and stage == refusal[0]:
                markers.append(prefix + refusal[1] + " fail")
                break
            concrete = (
                fields.replace("[12]", "2")
                .replace("[01]", "0")
                .replace(r"frames=([1-9][0-9]{0,5}) restored=\1", "frames=7153 restored=7153")
            )
            markers.append(prefix + concrete + " ok")
        linux = case in gate.frame.REL_PROGRAM
        slot = gate.frame.rel_slot_lines(case, arch, attempt, program)
        store = None if arch == "aarch64" and case == "raw-missing" else "6" * 64
        row = dict(
            run=run_id, tree=manifest["tree"], arch=arch, case=case, step=step, attempt=attempt,
            embedding="Native", status="passed", machine=machine, cpu=cpu, first_stage="loader",
            stop="exit", returncode=0, efi_sha256=efi_digest, loader_sha256=efi_digest,
            image_sha256=hashlib.sha256(f"rel01:{arch}:{case}".encode()).hexdigest(),
            builder_sha256=builder, firmware_sha256="5" * 64, vars_template_sha256=store,
            init_sha256=None if linux else "7" * 64, program_sha256=program if linux else None,
            service_sha256="8" * 64 if case in gate.frame.REL_SERVED else None,
            stack_depth=91232, marker_lines=markers, slot_lines=slot, sent=gate.frame.rel_sent(case),
            policy_sha256="4" * 64,
            proc_lines=[f"FOS_PROC:exit arch={arch} attempt={attempt} "
                        + gate.frame.REL_PROC[case].replace("[1-9][0-9]{1,3}", "510")]
            if case in gate.frame.REL_PROC else [],
        )
        if case == "dev-linux-udp":
            row["tcp_echoes"] = [dict(server=port, client=40000 + port,
                                      challenge_sha256=str(port) * 64, echo_sha256=str(port) * 64)
                                 for port in (8, 9)]
        lines.append("row=rel01 " + json.dumps(row, sort_keys=True))
    return "\n".join(lines)


def build_nic_log(manifest, arch, efi_digest):
    http = f"ok:200:{gate.frame.NIC_BODY_BYTES[arch]}:0123456789abcdef"
    row = dict(arch=arch, run="nic-" + uuid.UUID(manifest["run"]).hex, tree=manifest["tree"],
               embedding="Native", efi_sha256=efi_digest, status="passed", tcp="ok:21:6/5",
               http=http, expected_http=http, host_echo_hits=1, host_http_hits=1, rst_tcp="err:net_tcp")
    return "row=nic " + json.dumps(row, sort_keys=True)


def build_threads_log(manifest, arch, efi_digest):
    row = dict(arch=arch, run="threads-" + uuid.UUID(manifest["run"]).hex, tree=manifest["tree"], embedding="Native",
               efi_sha256=efi_digest, status="passed", workload=7,
               cases=dict.fromkeys(gate.frame.THREADS_CASES[arch], "pass"))
    return "row=threads " + json.dumps(row, sort_keys=True)


def build_tier0_log(manifest, arch, efi_digest, builder):
    plan, run = gate.tier0.planned(arch), "tier0-" + uuid.UUID(manifest["run"]).hex
    calls = f"FOS_GRAFT:calls arch={arch} attempt={run}-{arch}-bb total=270 outside=0 words={plan['applet']['words']} ok"
    row = dict(plan, arch=arch, run=run, tree=manifest["tree"], embedding="Native", status="passed", changed=[],
               efi_sha256=efi_digest, builder_sha256=builder, applet_lines=[calls],
               # Two children, one that sleeps and one that computes (`frame_evidence.child_cpu`).
               child_usages=dict(sleep=[1_001_000_000, 12, 120], compute=[502_000_000, 499_999, 500],
                                 before=[10, 11_200], after=[20, 15_300], reaped=[500_011, 620], ticks=[0, 1, 50, 0]))
    return "row=tier0 " + json.dumps(row, sort_keys=True)


def build_web_log(manifest):
    """What `bun test` says when each frozen test of the website's kernel passed."""
    lines = []
    for name, row in manifest["web"].items():
        lines += [f"{name}:", *(f"(pass) {case}" for case in row["cases"])]
    count = sum(len(row["cases"]) for row in manifest["web"].values())
    return "\n".join([*lines, f"Ran {count} tests across {len(manifest['web'])} files."])


def build_lab02_log(manifest, binaries):
    tree, run, target = manifest["tree"], manifest["run"], manifest["lab02_target"]
    slots = []
    for slot in range(8):
        seed = gate.lab02.object_seed(tree, run, slot)
        inputs = gate.lab02.object_inputs(seed)
        trace, accepted = gate.lab02.object_trace(tree, seed, inputs)
        slots.append((seed, accepted, hashlib.sha256(trace).hexdigest()))
    lines = []
    for attempt in (1, 2):
        for slot, (seed, accepted, digest) in enumerate(slots):
            row = dict(
                tree=tree, target=target, run=run, embedding="Simulated",
                subjects=binaries, slot=slot, seed=seed, attempt=attempt,
                status="passed", accepted=accepted, refused=64 - accepted,
                trace_sha256=digest, elapsed_ms=1, replay_exit=0,
                foreign_seed=slots[(slot + 1) % 8][0],
                altered_error='Error: "object replay diverged at line 2"\n',
                foreign_error='Error: "object replay diverged at line 1"\n',
            )
            lines.append(gate.lab02.FRESH_PREFIX + json.dumps(row, sort_keys=True))
    return "\n".join(lines)


def build_complete_positive_receipts(manifest, verifiers, lab10_stdout):
    """Build complete positive captured receipts for every command in `manifest`."""
    files = manifest["files"]
    receipts = []
    efi_digests = {"x86_64": "1" * 64, "aarch64": "2" * 64}
    lab02_bins = {"fos-lab": "a" * 64, "spark-replay": "b" * 64}
    rel01_builder = "4" * 64
    programs = {"x86_64": "6" * 64, "aarch64": "8" * 64}

    for name, cmd in manifest["commands"].items():
        if name in gate.PYTHON_SUITES:
            row = manifest["subjects"][name]
            suite, cases = row["suite"], row["cases"]
            log = "".join(f"{c} (__main__.{suite}.{c}) ... ok\n" for c in cases)
            log += f"Ran {len(cases)} tests in 0.01s\n\nOK\n"
            receipts.append(gate.record(manifest, name, 0, log))
        elif name == "fmt":
            rust = sum(path.endswith(".rs") for path in files)
            receipts.append(gate.record(manifest, name, 0, f"fmt: {rust} files, {gate.STILL_UNFORMATTED} of them still unformatted\n"))
        elif name in ("check", "clippy", "fos-mir-gate-clippy", gate.G2_BUILD) or name.endswith("-clippy"):
            log = signed_rch_log(cmd, "    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.2s\n", files)
            receipts.append(gate.record(manifest, name, 0, log))
        elif name == gate.LAB10_LANE:
            receipts.append(gate.record(manifest, name, 0, lab10_stdout))
        elif name == gate.LAB02_BUILD:
            body = "    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.2s\n"
            log = signed_rch_log(cmd, body, files) + f"row=lab02-build {lab02_bins['fos-lab']} {lab02_bins['spark-replay']}\n"
            receipts.append(gate.record(manifest, name, 0, log))
        elif name == gate.LAB02_LANE:
            receipts.append(gate.record(manifest, name, 0, build_lab02_log(manifest, lab02_bins)))
        elif name in gate.frame.BUILDS:
            arch = gate.frame.BUILDS[name]
            body = "    Finished `release` profile [optimized] target(s) in 0.2s\n"
            log = signed_rch_log(cmd, body, files) + f"row=efi {efi_digests[arch]}\n"
            receipts.append(gate.record(manifest, name, 0, log))
        elif name == gate.WEB_BUILD:
            body = "    Finished `release` profile [optimized] target(s) in 0.2s\n"
            log = signed_rch_log(cmd, body, files) + f"row=web-build {'9' * 64} {'c' * 64}\n"
            receipts.append(gate.record(manifest, name, 0, log))
        elif name == gate.WEB_LANE:
            receipts.append(gate.record(manifest, name, 0, build_web_log(manifest)))
        elif name in gate.frame.LANES:
            arch = gate.frame.LANES[name]
            receipts.append(gate.record(manifest, name, 0, build_frame_log(manifest, arch, efi_digests[arch])))
        elif name in gate.frame.NIC_LANES:
            arch = gate.frame.NIC_LANES[name]
            receipts.append(gate.record(manifest, name, 0, build_nic_log(manifest, arch, efi_digests[arch])))
        elif name in gate.frame.THREADS_LANES:
            arch = gate.frame.THREADS_LANES[name]
            receipts.append(gate.record(manifest, name, 0, build_threads_log(manifest, arch, efi_digests[arch])))
        elif name == gate.REL01_BUILD:
            body = "    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.2s\n"
            log = signed_rch_log(cmd, body, files) + f"row=rel01-build {rel01_builder}\n"
            receipts.append(gate.record(manifest, name, 0, log))
        elif name in gate.frame.PROGRAMS:
            body = "    Finished `release` profile [optimized] target(s) in 0.2s\n"
            log = signed_rch_log(cmd, body, files) + f"row=linux-program {programs[gate.frame.PROGRAMS[name]]}\n"
            receipts.append(gate.record(manifest, name, 0, log))
        elif name in gate.frame.REL_LANES:
            arch = gate.frame.REL_LANES[name]
            log = build_rel_log(manifest, arch, efi_digests[arch], rel01_builder, programs[arch])
            receipts.append(gate.record(manifest, name, 0, log))
        elif name in gate.frame.TIER0_LANES:
            arch = gate.frame.TIER0_LANES[name]
            log = build_tier0_log(manifest, arch, efi_digests[arch], rel01_builder)
            receipts.append(gate.record(manifest, name, 0, log))
        elif name == gate.mir.LANE:
            g0_text, g1_text = build_mir_rows(manifest)
            body = build_cargo_blocks(
                manifest["mir_harnesses"], manifest["mir_fixtures"],
                ignored=manifest["mir_ignored"],
                extra_after={gate.mir.LANE: g0_text, "gov09_g1_e2e": g1_text},
            )
            receipts.append(gate.record(manifest, name, 0, signed_rch_log(cmd, body, files)))
        elif name == gate.mir.G2_LANE:
            receipts.append(gate.record(manifest, name, 0, build_g2_log(manifest)))
        elif name == gate.gov02.LANE:
            body = (
                "     Running tests/gov02_e2e.rs (target/debug/deps/gov02_e2e-abcd)\n"
                "running 1 test\n"
                f"test {gate.gov02.TEST} ... ok\n"
                + build_gov02_rows(manifest)
                + "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            )
            receipts.append(gate.record(manifest, name, 0, signed_rch_log(cmd, body, files)))
        elif name == gate.agt01.LANE:
            body = (
                "     Running tests/agt01_e2e.rs (target/debug/deps/agt01_e2e-abcd)\n"
                "running 1 test\n"
                f"test {gate.agt01.TEST} ... ok\n"
                + build_agt01_rows(manifest)
                + "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            )
            receipts.append(gate.record(manifest, name, 0, signed_rch_log(cmd, body, files)))
        elif name == "cargo-test":
            seam_outcomes = {
                "ready": "Ok(7)/1", "oversize": "Err(Exhausted)/0",
                "cancel_pending": "Err(Cancelled)/0", "cancel_oversize": "Err(Cancelled)/0",
                "cancel_after_effect": "Ok(7)/1", "lost_reply": "Err(Unknown)/1",
            }
            seam_text = "".join(
                f"row=seam case={c} step={s} expected={v} observed={v}\n"
                for c, out in seam_outcomes.items()
                for s, v in enumerate(("pending/0", "pending/0", out))
            )
            svc_text = "".join(
                f"row=service os=linux origin={orig} case={c} step={s} expected={val} observed={val}\n"
                for (orig, c, s), val in gate.service_steps().items()
            )
            graft_text = "".join(
                f"source=Linux isa=x86_64 case={c} step={s} expected={v} observed={v} errno={err} writes=0\n"
                for c in gate.CASES["graft"]
                for s, v, err in (("0", "one_byte", "None"), ("1", "not_found", "Some(2)"))
            )
            gov01_target = "crates/lab/fos-seam/tests/gov01_lint.rs"
            gov01_text = "".join(
                "row=gov01 " + json.dumps(dict(
                    run=manifest["run"], step=step, case=case, target=gov01_target,
                    embedding="Static", fixture=hashlib.sha256(src).hexdigest(), observed=obs,
                ), sort_keys=True) + "\n"
                for step, case, src, obs in (
                    (1, "safe", b"pub fn gov01_probe() {}\n", dict(exit=0, artifacts=[gov01_target], errors=[])),
                    (2, "unsafe", b"pub unsafe fn gov01_probe() {}\n",
                     dict(exit=101, artifacts=[], errors=[dict(lint="unsafe_code", line=1, forbid=True)])),
                )
            )
            body = build_cargo_blocks(
                manifest["harnesses"], manifest["fixtures"],
                extra_after={
                    "fos-seam": seam_text,
                    "services": svc_text,
                    "graft": graft_text,
                    "gov02_e2e": build_gov02_rows(manifest),
                    "registry-check": gov01_text,
                },
            )
            receipts.append(gate.record(manifest, name, 0, signed_rch_log(cmd, body, files)))
        elif name.endswith("-test") and name[:-5] in manifest["isolated"]:
            crate = manifest["isolated"][name[:-5]]
            body = build_cargo_blocks(crate["harnesses"], crate["fixtures"])
            for kind, count in gate.ISOLATED[name[:-5]].get("rows", {}).items():
                body += f"row={kind} seed=4\n" * count
            receipts.append(gate.record(manifest, name, 0, signed_rch_log(cmd, body, files)))
        elif name in verifiers:
            log = build_transition_log(manifest, name, verifiers[name])
            receipts.append(gate.record(manifest, name, 0, log))
        else:
            raise AssertionError(f"unhandled manifest command {name}")
    return receipts


def parse_verdict_lines(stdout: str):
    verdicts = {}
    for line in stdout.splitlines():
        for state in (gate.PASS, gate.FAIL, gate.MISSING):
            prefix = state + "  "
            if line.startswith(prefix):
                verdicts[line[len(prefix):]] = state
    return verdicts


def parse_invariant_join_lines(stdout: str):
    rows = []
    summary = None
    for line in stdout.splitlines():
        if line.startswith("row=g0-invariant-join "):
            rows.append(json.loads(line.removeprefix("row=g0-invariant-join ")))
        elif line.startswith("row=g0-invariant-join-summary "):
            summary = json.loads(line.removeprefix("row=g0-invariant-join-summary "))
    return rows, summary


# The gate and its tests end each of their steps themselves. This limit only ends a run that hangs, also on a
# machine that is so busy that the steps take many times longer than usual.
HANGS = 4 * 3600


def run_check_sh(args_list, *, cwd=ROOT, first_on_path=None):
    env = None if cwd == ROOT else gate.fixture_git_env()
    if first_on_path:
        env["PATH"] = f"{first_on_path}{os.pathsep}{env['PATH']}"
    proc = subprocess.run(
        ["bash", "scripts/check.sh", *args_list],
        env=env,
        cwd=cwd, capture_output=True, text=True, timeout=HANGS,
    )
    report_path = None
    for line in proc.stdout.splitlines():
        if line.startswith("report="):
            report_path = Path(line.removeprefix("report=").strip())
    return proc.returncode, proc.stdout, proc.stderr, report_path


def make_controlled_committed_repo(scratch: Path, staged_tree: str):
    """Create a real single-commit Git repo holding the exact staged tree bytes."""
    repo = (scratch / "committed-repo").resolve()
    repo.mkdir()
    archive = subprocess.run(
        ["git", "archive", "--format=tar", staged_tree],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=60,
    )
    import io
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tf:
        tf.extractall(repo, filter="data")
    git_env = {
        **gate.fixture_git_env(),
        "GIT_AUTHOR_NAME": "FrankenOS GOV.05 Drill",
        "GIT_AUTHOR_EMAIL": "gov05@frankenos.invalid",
        "GIT_COMMITTER_NAME": "FrankenOS GOV.05 Drill",
        "GIT_COMMITTER_EMAIL": "gov05@frankenos.invalid",
    }
    subprocess.run(["git", "init", "-q"], cwd=repo, env=git_env, check=True, timeout=30)
    subprocess.run(["git", "add", "-A"], cwd=repo, env=git_env, check=True, timeout=60)
    subprocess.run(["git", "commit", "-q", "-m", "controlled committed candidate"],
                   cwd=repo, env=git_env, check=True, timeout=60)
    ctrl_commit, ctrl_tree = subprocess.check_output(
        ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=repo, env=git_env, text=True, timeout=30,
    ).splitlines()
    assert ctrl_tree == staged_tree, f"controlled tree mismatch {ctrl_tree} != {staged_tree}"
    return repo, ctrl_commit, ctrl_tree


def planned_rch(plan_path, argv):
    """In place of rch: end each request as the plan says, on the streams that rch 2.1.50 uses, and keep a list of requests."""
    import test_landing_gate as units

    plan = json.loads(Path(plan_path).read_text())
    with Path(plan["requests"]).open("a") as fh:
        fh.write(json.dumps(argv) + "\n")
    if argv[:3] == ["--json", "jobs", "show"]:
        lane = next(name for name, attempt in plan["attempts"].items() if attempt == argv[3])
        sys.stdout.write(units.journal(argv[3], **plan["journal"][lane]).decode())
        return 0
    if argv[:3] != ["exec", "--json", "--require-remote"]:
        return 64
    target = Path(os.environ["CARGO_TARGET_DIR"])
    lane = {"target-frame-x86_64": "efi-x86_64", "target-frame-aarch64": "efi-aarch64",
            "target-program-x86_64": "linux-program-x86_64", "target-program-aarch64": "linux-program-aarch64",
            gate.REL01_DIR: gate.REL01_BUILD}[target.name]
    attempt, end = plan["attempts"][lane], plan["ends"][lane]
    if end == "built":
        product = target.parent / gate.frame.program(lane.rpartition("-")[2])
        product.parent.mkdir(parents=True)
        product.write_bytes(b"the product of the one build that ended")
        rc, said = 0, units.receipt("completed", 0, attempt)
        log = signed_rch_log(argv, "    Finished `release` profile [optimized] target(s) in 1.0s\n", plan["files"])
    elif end == "compiler error":
        rc, said = 101, units.receipt("completed", 101, attempt)
        log = "error: could not compile `linux-programs` due to 1 previous error\n"
    elif end == "refused":
        rc, said, log = 1, units.receipt("refused", attempt=attempt), "[RCH] remote required; refusing local fallback (no worker)\n"
    elif end == "selection":
        rc, said, log = 1, units.broken_off(units.selection(attempt)), f"Error: {units.selection(attempt)}\n"
    else:
        rc, said, log = 1, units.receipt("transport_error", attempt=attempt), "   Compiling fos-abi\n" + units.lost_completion(attempt)
    sys.stdout.write(said.decode())
    sys.stderr.write(log)
    return rc


def offload_ends(ctrl_repo, scratch, record_event):
    """fos-p0qo6: an uncertain end is no failure and no second request, live and offline, and it hides no failure."""
    with mock.patch.object(gate, "ROOT", ctrl_repo):
        files = {name: row for name, row in gate.exported_files().items() if not name.startswith(".git/")}
    lanes = (*gate.frame.BUILDS, *gate.frame.PROGRAMS, gate.REL01_BUILD)
    attempts = {name: f"rchw-{uuid.uuid4()}" for name in lanes}
    guests = {*gate.frame.LANES, *gate.frame.NIC_LANES, *gate.frame.THREADS_LANES, *gate.frame.REL_LANES,
              *gate.frame.TIER0_LANES}
    open_ends = {"efi-x86_64": "selection_unconfirmed", "efi-aarch64": "completion_unconfirmed",
                 gate.REL01_BUILD: "completion_unconfirmed"}
    ends = {"efi-x86_64": "selection", "efi-aarch64": "lost", gate.REL01_BUILD: "lost", "linux-program-x86_64": "built"}
    waiting = dict.fromkeys(lanes, dict(state="running", phase="remote_execution")) | {
        "efi-x86_64": dict(state="queued", phase="selection_unconfirmed")}
    # What the journal says long after the run. Nothing that was saved may move by it.
    closed = dict.fromkeys(lanes, dict(state="finished", phase="finished", exit_code=0, terminal_acknowledged=True))
    for case, arm, exit_code, failed in (("offload-ends-uncertain", "refused", 2, []),
                                         ("offload-ends-beside-a-failure", "compiler error", 1, ["linux-program-aarch64"])):
        home = scratch / case
        (home / "bin").mkdir(parents=True)
        plan_path, requests = home / "plan.json", home / "requests"
        plan = dict(ends=ends | {"linux-program-aarch64": arm}, attempts=attempts, files=files, journal=waiting, requests=str(requests))
        plan_path.write_text(json.dumps(plan))
        stand_in = home / "bin/rch"
        stand_in.write_text(f"#!/bin/sh\nexec '{sys.executable}' -IB '{Path(__file__).resolve()}' --planned-rch '{plan_path}' \"$@\"\n")
        stand_in.chmod(0o755)
        rc, out, err, saved = run_check_sh(["--frame-only"], cwd=ctrl_repo, first_on_path=home / "bin")
        verdicts = parse_verdict_lines(out)
        asked = [json.loads(line) for line in requests.read_text().splitlines()] if requests.exists() else []
        inspect = sorted(line for line in out.splitlines() if line.startswith("inspect "))
        plan_path.write_text(json.dumps(plan | dict(journal=closed)))
        again_rc, again_out, _, _ = run_check_sh(["--verify", str(saved)], cwd=ctrl_repo, first_on_path=home / "bin")
        later = [json.loads(line) for line in requests.read_text().splitlines()]
        report = json.loads(saved.read_text())

        def refused(tag, **changed):
            """A report that does not fit its run or its tree gives no verdict at all."""
            path = home / tag / saved.name
            path.parent.mkdir()
            path.write_text(json.dumps(report | changed))
            code, said, why, _ = run_check_sh(["--verify", str(path)], cwd=ctrl_repo, first_on_path=home / "bin")
            return code, len(parse_verdict_lines(said)), why.strip().rpartition("invalid gate inputs: ")[2]

        milder = [dict(row, offload=dict(row["offload"], end="refused", state=None, phase=None))
                  if row["target"] == "efi-x86_64" else row for row in report["receipts"]]
        observed = dict(
            live_exit=rc, verify_exit=again_rc, same_verdicts=verdicts == parse_verdict_lines(again_out),
            passed=sorted(k for k, v in verdicts.items() if v == gate.PASS),
            failed=sorted(k for k, v in verdicts.items() if v == gate.FAIL),
            guests_unrun=sorted(guests) == sorted(k for k in guests if verdicts.get(k) == gate.MISSING),
            unnamed=sorted({*report["manifest"]["subjects"], *report["manifest"]["commands"]} - set(verdicts)),
            counted="  ".join(f"{state}={sum(v == state for v in verdicts.values())}"
                              for state in (gate.PASS, gate.FAIL, gate.MISSING)) in out.splitlines(),
            builds_asked=len([a for a in asked if a[0] == "exec"]),
            lookups=sorted(a[3] for a in asked if a[0] == "--json"), asked_by_verify=len(later) - len(asked),
            inspect=inspect, inspect_offline=sorted(line for line in again_out.splitlines() if line.startswith("inspect ")) == inspect,
            changed_receipt=refused("changed-receipt", receipts=milder),
            other_tree=refused("other-tree", manifest=report["manifest"] | dict(tree="0" * 40)),
        )
        expected = dict(
            live_exit=exit_code, verify_exit=exit_code, same_verdicts=True, passed=["linux-program-x86_64"], failed=failed,
            guests_unrun=True, unnamed=[], counted=True, builds_asked=len(lanes), lookups=sorted(attempts[name] for name in open_ends),
            asked_by_verify=0, inspect_offline=True,
            inspect=sorted(f"inspect {name}: {end}, state={waiting[name]['state']} phase={waiting[name]['phase']} then; "
                           f"now `rch --json jobs show {attempts[name]}`" for name, end in open_ends.items()),
            changed_receipt=(1, 0, "stale receipt"), other_tree=(1, 0, "foreign or incomplete manifest"),
        )
        record_event(case, expected, observed, observed == expected,
                     "each uncertain or refused build is did-not-run after one request, live and offline; a failed build still decides"
                     + ("" if observed == expected else f"; stderr: {err.strip()[-300:]}"),
                     "python3 -IB scripts/test_gov05_e2e.py --offload-ends")


def main(only_offload_ends=False):
    run_id = str(uuid.uuid4())
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    committed_tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True).strip()
    staged_tree = subprocess.check_output(["git", "write-tree"], cwd=ROOT, text=True).strip()
    checker_hashes = {
        "scripts/landing_gate.py": sha256_file(ROOT / "scripts/landing_gate.py"),
        "scripts/test_gov05_e2e.py": sha256_file(ROOT / "scripts/test_gov05_e2e.py"),
        "scripts/test_landing_gate.py": sha256_file(ROOT / "scripts/test_landing_gate.py"),
    }
    scratch = Path(tempfile.mkdtemp(prefix="fos-gov05-e2e-", dir=os.getenv("BIG_SCRATCH")))
    events_path = scratch / "events.jsonl"
    events = []
    first_discrepancy = None

    def record_event(case, expected, observed, matched, detail, replay_cmd):
        nonlocal first_discrepancy
        if not matched and first_discrepancy is None:
            first_discrepancy = f"{case}: {detail}"
        ev = dict(
            run=run_id, commit=commit, tree=staged_tree, step=len(events) + 1,
            case=case, expected=expected, observed=observed, matched=matched,
            detail=detail, first_divergence=first_discrepancy, replay_cmd=replay_cmd,
        )
        events.append(ev)
        with events_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")

    if only_offload_ends:
        ctrl_repo, _, _ = make_controlled_committed_repo(scratch, staged_tree)
        offload_ends(ctrl_repo, scratch, record_event)
        failed = [e["case"] for e in events if not e["matched"]]
        print(json.dumps(dict(run=run_id, tree=staged_tree, events_jsonl=str(events_path), expected=len(events),
                              passed=len(events) - len(failed), failed=failed), indent=2, sort_keys=True))
        return 0 if events and not failed else 1

    # 1. Verify independently pinned obligations and all five qualified G0 product verifiers.
    pending_names = [row[0] for row in INDEPENDENT_PENDING_G0]
    all_missing_g0 = {
        n: (emb, kind)
        for n, _, _, _, emb, kind, _ in INDEPENDENT_PENDING_G0
    }
    pin_ok = (
        gate.G0 == {}
        and set(gate.QUALIFIED_G0_VERIFIERS) == set(pending_names)
        and set(gate.FROZEN_OBLIGATIONS) == set(pending_names) | set(INDEPENDENT_OTHER_DUE)
        and all(
            (gate.FROZEN_OBLIGATIONS[n]["gate"], gate.FROZEN_OBLIGATIONS[n]["increment"],
             gate.FROZEN_OBLIGATIONS[n]["target"], gate.FROZEN_OBLIGATIONS[n]["embedding"],
             gate.FROZEN_OBLIGATIONS[n]["kind"], gate.FROZEN_OBLIGATIONS[n]["min_cases"])
            == (g, inc, tgt, emb, kind, mc)
            for n, g, inc, tgt, emb, kind, mc in INDEPENDENT_PENDING_G0
        )
    )
    record_event(
        "independent-obligation-pinning",
        dict(pending_g0=0, other_due=41, total=41, product_qualified_g0=5),
        dict(pending_g0=len(gate.G0), other_due=len(gate.FROZEN_OBLIGATIONS) - len(gate.G0),
             total=len(gate.FROZEN_OBLIGATIONS), product_qualified_g0=len(gate.QUALIFIED_G0_VERIFIERS)),
        pin_ok,
        "all 5 G0 obligations qualified with independent verifiers + 32 other due cells pinned independently",
        "python3 -IB scripts/test_gov05_e2e.py",
    )

    # 2. Export a clean git archive of staged_tree so build_manifest() runs on a real export.
    export_dir = (scratch / "export").resolve()
    export_dir.mkdir()
    archive = subprocess.run(
        ["git", "archive", "--format=tar", staged_tree],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=60,
    )
    import io
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tf:
        tf.extractall(export_dir, filter="data")

    # Build real manifest via gate.build_manifest() at mask=0, mask=15, mask=31 and run all 32 subsets.
    all_verifiers = {name: make_transition_verifier(name) for name in pending_names}
    arch = platform.machine().replace("arm64", "aarch64")
    lab02_target = arch + ("-apple-darwin" if sys.platform == "darwin" else "-unknown-linux-gnu")
    remote = ["rch", "exec", "--require-remote", "--base", commit, "--clean-overlay",
              "--source-content-receipt", "--no-overlay", "--", "cargo"]
    # Real LAB.10 stdout bound to (staged_tree, run_id) so LAB.10 passes genuine offline replay.
    lab10_proc = subprocess.run(
        ["python3", "-IB", "scripts/test_lab10_e2e.py", "--tree", staged_tree,
         "--lane", "bounded-readiness", "--landing-run", run_id],
        cwd=export_dir, capture_output=True, text=True, timeout=60,
    )
    assert lab10_proc.returncode == 0, f"LAB.10 fixture failed: {lab10_proc.stderr}"

    # Real build_manifest() on the clean export for mask=0 (5 missing), mask=15 (1 missing), mask=31 (0 missing).
    with mock.patch.object(gate, "ROOT", export_dir):
        base_manifest = gate.build_manifest(
            commit, staged_tree, "committed", run_id, lab02_target, remote,
            missing=all_missing_g0, verifiers={},
        )
        one_left_missing = {pending_names[-1]: all_missing_g0[pending_names[-1]]}
        one_left_verifiers = {n: all_verifiers[n] for n in pending_names[:-1]}
        m15 = gate.build_manifest(
            commit, staged_tree, "committed", run_id, lab02_target, remote,
            missing=one_left_missing, verifiers=one_left_verifiers,
        )
        full_manifest = gate.build_manifest(
            commit, staged_tree, "committed", run_id, lab02_target, remote,
            missing={}, verifiers=all_verifiers,
        )
        full_manifest_hash = sha256_json(full_manifest)

        base_receipts_raw = {}
        full_receipts = build_complete_positive_receipts(full_manifest, all_verifiers, lab10_proc.stdout)
        for row in full_receipts:
            base_receipts_raw[row["target"]] = (row["exit"], row["log"])

        subset_transitions = []
        all_32_ok = True
        for mask in range(32):
            qualified = {pending_names[i] for i in range(5) if (mask >> i) & 1}
            missing_sub = {n: all_missing_g0[n] for n in pending_names if n not in qualified}
            verifiers_sub = {n: all_verifiers[n] for n in pending_names if n in qualified}
            if mask == 0:
                sub_manifest = base_manifest
            elif mask == 15:
                sub_manifest = m15
            elif mask == 31:
                sub_manifest = full_manifest
            else:
                sub_cmds = {k: v for k, v in full_manifest["commands"].items() if k not in missing_sub}
                sub_lanes = gate.subjects(False, missing=missing_sub, verifiers=verifiers_sub, mode="committed")
                gate.partition_obligations(
                    gate.FROZEN_OBLIGATIONS, sub_lanes, sub_cmds, staged=False,
                    missing=missing_sub, verifiers=verifiers_sub, mode="committed", require_commands=True,
                )
                sub_manifest = dict(full_manifest, commands=sub_cmds, subjects=sub_lanes)
            sub_receipts = [
                gate.record(sub_manifest, t, base_receipts_raw[t][0], base_receipts_raw[t][1])
                for t in sub_manifest["commands"]
            ]
            verdicts = gate.judge(
                sub_manifest, dict(manifest=sub_manifest, receipts=sub_receipts),
                missing=missing_sub, verifiers=verifiers_sub,
            )
            observed_exit = gate.verdict(list(verdicts.values()))
            expected_exit = 0 if mask == 31 else 2
            missing_obs = sorted(k for k, v in verdicts.items() if v == gate.MISSING)
            ok = (observed_exit == expected_exit and missing_obs == sorted(missing_sub))
            all_32_ok &= ok
            subset_transitions.append(dict(
                mask=mask, qualified=len(qualified), missing=len(missing_sub),
                expected_exit=expected_exit, observed_exit=observed_exit, ok=ok,
            ))
    record_event(
        "all-32-g0-verifier-subsets",
        dict(subsets=32, pass_only_mask=31, partial_exit=2, complete_exit=0),
        dict(subsets=len(subset_transitions),
             passed_masks=[t["mask"] for t in subset_transitions if t["observed_exit"] == 0],
             all_matched=all_32_ok),
        all_32_ok,
        "all 32 subsets evaluated via real manifest builder and offline judge",
        "python3 -IB scripts/test_gov05_e2e.py",
    )

    # 3. Adversarial transition & negative controls on the complete mask=31 fixture (inside clean export).
    with mock.patch.object(gate, "ROOT", export_dir):
        def rebind_receipts(m, overrides=None, drop=()):
            overrides = overrides or {}
            out = []
            for t in m["commands"]:
                if t in drop:
                    continue
                rc, log = overrides.get(t, base_receipts_raw[t])
                out.append(gate.record(m, t, rc, log))
            return out

        # 3a. Omission of 1 G0 obligation without qualified verifier -> ValueError.
        try:
            gate.subjects(False, missing={k: v for k, v in all_missing_g0.items() if k != pending_names[0]}, verifiers={})
            omission_rejected = False
        except ValueError:
            omission_rejected = True
        record_event("negative-omission", "ValueError", "ValueError" if omission_rejected else "accepted",
                     omission_rejected, "omitted G0 obligation rejected", "python3 -IB scripts/test_gov05_e2e.py")

        # 3b. Swapping receipts between trees -> ValueError (stale binding) AND FAIL (in-row tree mismatch).
        other_tree_manifest = dict(full_manifest, tree="f" * 40)
        swapped_tree_rcpt = gate.record(
            other_tree_manifest, pending_names[0], 0,
            build_transition_log(other_tree_manifest, pending_names[0], all_verifiers[pending_names[0]]),
        )
        try:
            gate.judge(
                full_manifest,
                dict(manifest=full_manifest, receipts=[swapped_tree_rcpt, *[r for r in full_receipts if r["target"] != pending_names[0]]]),
                missing={}, verifiers=all_verifiers,
            )
            tree_binding_rejected = False
        except ValueError:
            tree_binding_rejected = True
        bad_tree_row_verdicts = gate.judge(
            full_manifest,
            dict(manifest=full_manifest, receipts=rebind_receipts(
                full_manifest,
                overrides={pending_names[0]: (0, build_transition_log(
                    full_manifest, pending_names[0], all_verifiers[pending_names[0]], override=dict(tree="f" * 40)
                ))},
            )),
            missing={}, verifiers=all_verifiers,
        )
        tree_swap_ok = tree_binding_rejected and gate.verdict(list(bad_tree_row_verdicts.values())) == 1
        record_event("negative-tree-swap", dict(binding="ValueError", row_exit=1),
                     dict(binding="ValueError" if tree_binding_rejected else "accepted",
                          row_exit=gate.verdict(list(bad_tree_row_verdicts.values()))),
                     tree_swap_ok, "swapping receipts between trees rejected", "python3 -IB scripts/test_gov05_e2e.py")

        # 3c. Swapping receipts between architectures (x86_64 markers fed into aarch64 lane) -> FAIL (exit 1).
        x86_log = base_receipts_raw["FRM.02 QEMU x86_64"][1]
        arch_swap_verdicts = gate.judge(
            full_manifest,
            dict(manifest=full_manifest, receipts=rebind_receipts(
                full_manifest, overrides={"FRM.03 QEMU aarch64": (0, x86_log)}
            )),
            missing={}, verifiers=all_verifiers,
        )
        arch_swap_exit = gate.verdict(list(arch_swap_verdicts.values()))
        record_event("negative-arch-swap", dict(exit=1, lane=gate.FAIL),
                     dict(exit=arch_swap_exit, lane=arch_swap_verdicts["FRM.03 QEMU aarch64"]),
                     arch_swap_exit == 1 and arch_swap_verdicts["FRM.03 QEMU aarch64"] == gate.FAIL,
                     "swapping x86_64 Frame receipt into aarch64 fails", "python3 -IB scripts/test_gov05_e2e.py")

        # 3d. Failed assertion among unrun cells -> FAIL (exit 1, never exit 2).
        fail_log = build_transition_log(
            full_manifest, pending_names[0], all_verifiers[pending_names[0]],
            fail_case=all_verifiers[pending_names[0]]["cases"][0],
        )
        mixed_verdicts = gate.judge(
            full_manifest,
            dict(manifest=full_manifest, receipts=rebind_receipts(
                full_manifest, overrides={pending_names[0]: (1, fail_log)}, drop=(pending_names[1],),
            )),
            missing={}, verifiers=all_verifiers,
        )
        mixed_exit = gate.verdict(list(mixed_verdicts.values()))
        mixed_ok = (mixed_exit == 1 and mixed_verdicts[pending_names[0]] == gate.FAIL
                    and mixed_verdicts[pending_names[1]] == gate.MISSING)
        record_event("negative-fail-among-unrun", dict(exit=1, failed=gate.FAIL, unrun=gate.MISSING),
                     dict(exit=mixed_exit, failed=mixed_verdicts[pending_names[0]], unrun=mixed_verdicts[pending_names[1]]),
                     mixed_ok, "failed assertion dominates unrun cell -> exit 1", "python3 -IB scripts/test_gov05_e2e.py")

        # 3e. Zero executed cases -> MISSING (exit 2).
        zero_verdicts = gate.judge(
            full_manifest,
            dict(manifest=full_manifest, receipts=rebind_receipts(full_manifest, overrides={pending_names[0]: (0, "")})),
            missing={}, verifiers=all_verifiers,
        )
        zero_exit = gate.verdict(list(zero_verdicts.values()))
        record_event("negative-zero-cases", dict(exit=2, lane=gate.MISSING),
                     dict(exit=zero_exit, lane=zero_verdicts[pending_names[0]]),
                     zero_exit == 2 and zero_verdicts[pending_names[0]] == gate.MISSING,
                     "zero executed cases stays did-not-run (exit 2)", "python3 -IB scripts/test_gov05_e2e.py")

        # 3f. Forged checker identity / self-attestation -> ValueError.
        forged_v = copy.deepcopy(all_verifiers)
        forged_v[pending_names[0]]["checker"] = "self-attest"
        try:
            gate.subjects(False, missing={}, verifiers=forged_v, mode="committed")
            forged_rejected = False
        except ValueError:
            forged_rejected = True
        record_event("negative-forged-checker", "ValueError", "ValueError" if forged_rejected else "accepted",
                     forged_rejected, "forged/self-attested checker rejected", "python3 -IB scripts/test_gov05_e2e.py")

        # 3g. Skipped command -> MISSING (exit 2).
        skip_verdicts = gate.judge(
            full_manifest,
            dict(manifest=full_manifest, receipts=rebind_receipts(
                full_manifest, overrides={pending_names[0]: (None, "not executed in --static-only mode")}
            )),
            missing={}, verifiers=all_verifiers,
        )
        skip_exit = gate.verdict(list(skip_verdicts.values()))
        record_event("negative-skipped-command", dict(exit=2, lane=gate.MISSING),
                     dict(exit=skip_exit, lane=skip_verdicts[pending_names[0]]),
                     skip_exit == 2 and skip_verdicts[pending_names[0]] == gate.MISSING,
                     "skipped command stays did-not-run (exit 2)", "python3 -IB scripts/test_gov05_e2e.py")

        # 3h. Stale replay (different run UUID in manifest) -> ValueError.
        stale_manifest = dict(full_manifest, run=str(uuid.uuid4()))
        try:
            gate.judge(stale_manifest, dict(manifest=full_manifest, receipts=full_receipts),
                       missing={}, verifiers=all_verifiers)
            stale_rejected = False
        except ValueError:
            stale_rejected = True
        record_event("negative-stale-replay", "ValueError", "ValueError" if stale_rejected else "accepted",
                     stale_rejected, "stale run replay rejected", "python3 -IB scripts/test_gov05_e2e.py")

        # 4. Five seeded isolated hosted-plane integration target defects.
        hp_meta = gate.cargo_metadata(export_dir / "crates/services/hosted-plane/Cargo.toml")
        hp_harnesses = gate.isolated_inventory("hosted-plane", hp_meta)
        hp_fixtures = gate.freeze_isolated("hosted-plane")
        hp_defects = {}
        # 4a. Omitted from manifest.
        m_omit = copy.deepcopy(full_manifest)
        del m_omit["isolated"]["hosted-plane"]["fixtures"]["sta07"]
        del m_omit["isolated"]["hosted-plane"]["harnesses"]["tests/sta07.rs sta07"]
        try:
            gate.judge(m_omit, dict(manifest=m_omit, receipts=[]), missing={}, verifiers=all_verifiers)
            hp_defects["omitted"] = False
        except ValueError:
            hp_defects["omitted"] = True
        # 4b. Added without review.
        m_extra = copy.deepcopy(full_manifest)
        m_extra["isolated"]["hosted-plane"]["fixtures"]["unreviewed_x"] = dict(
            embedding="Static", fixture="a" * 64, cases=["x"])
        m_extra["isolated"]["hosted-plane"]["harnesses"]["tests/unreviewed_x.rs unreviewed_x"] = "unreviewed_x"
        try:
            gate.judge(m_extra, dict(manifest=m_extra, receipts=[]), missing={}, verifiers=all_verifiers)
            hp_defects["unreviewed"] = False
        except ValueError:
            hp_defects["unreviewed"] = True
        # 4c. Registered twice.
        m_dup = copy.deepcopy(full_manifest)
        m_dup["isolated"]["hosted-plane"]["harnesses"]["tests/sta07_dup.rs sta07_dup"] = "sta07"
        try:
            gate.judge(m_dup, dict(manifest=m_dup, receipts=[]), missing={}, verifiers=all_verifiers)
            hp_defects["duplicate"] = False
        except ValueError:
            hp_defects["duplicate"] = True
        # 4d. Empty test list.
        m_empty = copy.deepcopy(full_manifest)
        m_empty["isolated"]["hosted-plane"]["fixtures"]["rel05"]["cases"] = []
        try:
            gate.judge(m_empty, dict(manifest=m_empty, receipts=[]), missing={}, verifiers=all_verifiers)
            hp_defects["empty_cases"] = False
        except ValueError:
            hp_defects["empty_cases"] = True
        # 4e. Misidentified by a different binary (manifest AND execution log).
        m_misid = copy.deepcopy(full_manifest)
        m_misid["isolated"]["hosted-plane"]["harnesses"] = {
            ("tests/sta07.rs rel05" if k == "tests/sta07.rs sta07" else k): v
            for k, v in hp_harnesses.items()
        }
        try:
            gate.judge(m_misid, dict(manifest=m_misid, receipts=[]), missing={}, verifiers=all_verifiers)
            misid_manifest_ok = False
        except ValueError:
            misid_manifest_ok = True
        bad_hp_body = build_cargo_blocks(hp_harnesses, hp_fixtures).replace(
            "Running tests/sta07.rs (target/debug/deps/sta07-0123abcd)",
            "Running tests/sta07.rs (target/debug/deps/rel05-0123abcd)",
        )
        bad_hp_log = signed_rch_log(full_manifest["commands"]["hosted-plane-test"], bad_hp_body, full_manifest["files"])
        misid_verdicts = gate.judge(
            full_manifest,
            dict(manifest=full_manifest, receipts=rebind_receipts(
                full_manifest, overrides={"hosted-plane-test": (0, bad_hp_log)}
            )),
            missing={}, verifiers=all_verifiers,
        )
        hp_defects["misidentified_binary"] = (
            misid_manifest_ok
            and misid_verdicts["sta07"] == gate.MISSING
            and misid_verdicts["hosted-plane-test"] == gate.MISSING
            and gate.verdict(list(misid_verdicts.values())) == 2
        )
        record_event(
            "hosted-plane-isolated-target-defects",
            {k: True for k in ("omitted", "unreviewed", "duplicate", "empty_cases", "misidentified_binary")},
            hp_defects,
            all(hp_defects.values()),
            "all 5 seeded hosted-plane isolated inventory defects rejected",
            "python3 -IB scripts/test_gov05_e2e.py",
        )

    # Also probe live repo HEAD honestly: if HEAD passes inventory, verify parity; if HEAD
    # fails closed on unreviewed workspaces (e.g. before staged review is committed), record that refusal.
    def live_probe(*flags):
        """Run the live checkout, then verify its report offline.

        Both steps judge whatever HEAD and the index are at the time, so a peer's commit between
        them proves nothing about either: probe again, for that reason only."""
        def subject():
            # `git write-tree` would lock the index, and the other probe may need it just then.
            return [subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True,
                                   check=True, timeout=30).stdout
                    for args in (["rev-parse", "HEAD"], ["ls-files", "--stage"])]
        for _ in range(3):
            before = subject()
            live = run_check_sh([*flags, "--static-only"], cwd=ROOT)
            report = live[3]
            offline = None
            if report is not None and report.is_file():
                offline = run_check_sh([*flags, "--verify", str(report)], cwd=ROOT)
            if subject() == before:
                break
        return live, offline

    # 5. Live committed + staged static-only runs and identical offline --verify parity.
    # Each of these runs, and the gate's own tests of part 6, has folders of its own. They go side by side, and
    # each is judged in its place below.
    ctrl_repo, ctrl_commit, _ = make_controlled_committed_repo(scratch, staged_tree)
    pool = ThreadPoolExecutor(4)
    committed_run = pool.submit(run_check_sh, ["--static-only"], cwd=ctrl_repo)
    head_run, staged_run = pool.submit(live_probe), pool.submit(live_probe, "--staged")
    unit_run = pool.submit(subprocess.run, [sys.executable, "-B", "scripts/test_landing_gate.py", "-v"],
                           cwd=ROOT, capture_output=True, text=True, timeout=HANGS)
    # The real committed check.sh + --verify on a controlled single-commit repo holding the exact candidate tree.
    c_rc, c_out, c_err, c_report = committed_run.result()
    c_verdicts = parse_verdict_lines(c_out)
    assert c_report is not None and c_report.is_file(), f"committed report missing: rc={c_rc} err={c_err}"
    cv_rc, cv_out, cv_err, _ = run_check_sh(["--verify", str(c_report)], cwd=ctrl_repo)
    cv_verdicts = parse_verdict_lines(cv_out)
    c_unresolved = sorted(k for k, v in c_verdicts.items() if v == gate.MISSING)
    static_g0_names = ("GOV.04 G0 specifications",)
    # Each needs tests executed in this run. Appendix C joins its static rows to the bound
    # harnesses' results (fos-z4qz1.1), so a static-only run leaves it did-not-run too.
    runtime_g0_names = ("NUC.01/02 differential", "LAB.04 kernel oracles", "LAB.09 fuzz replay",
                        "Appendix C G0 checkers")
    c_join_rows, c_join_sum = parse_invariant_join_lines(c_out)
    cv_join_rows, cv_join_sum = parse_invariant_join_lines(cv_out)
    c_join_ok = (
        len(c_join_rows) == 8
        and c_join_rows == cv_join_rows
        and c_join_sum is not None
        and c_join_sum == cv_join_sum
        and c_join_sum["old_disposition"] == gate.PASS
        and c_join_sum["new_disposition"] == gate.MISSING
        and c_join_sum["promotion_credit"] is False
        and c_join_sum["totals"] == dict(expected=8, passed=0, failed=0, did_not_run=8)
        and c_join_sum["m1_m2_reconciliation"]["bounded_verdict"] == gate.PASS
        and c_join_sum["m1_m2_reconciliation"]["external_proof_verdict"] == gate.MISSING
        and c_join_sum["m1_m2_reconciliation"]["bounded_cannot_replace_external"] is True
        and all(
            r["old_disposition"] == gate.PASS
            and r["new_disposition"] == gate.MISSING
            and r["promotion_credit"] is False
            and r["terminal_count"] == 0
            for r in c_join_rows
        )
    )
    committed_parity_ok = (
        c_rc == 2 and cv_rc == 2
        and c_verdicts == cv_verdicts
        and c_join_ok
        and all(c_verdicts.get(n) == gate.PASS for n in static_g0_names)
        and all(c_verdicts.get(n) == gate.MISSING for n in runtime_g0_names)
        and gate.STAGED_OBLIGATION_NAME not in c_verdicts
        and c_verdicts.get("runner-controls") == gate.PASS
        and c_verdicts.get("spec-template") == gate.PASS
        and c_verdicts.get(gate.LAB10_LANE) == gate.PASS
    )
    record_event(
        "live-committed-static-and-offline-verify-parity",
        dict(live_exit=2, verify_exit=2, verdicts_equal=True, join_parity=True,
             g0_static_passed=1, g0_sim_unresolved=4,
             runner_controls=gate.PASS, spec_template=gate.PASS, lab10=gate.PASS),
        dict(live_exit=c_rc, verify_exit=cv_rc, verdicts_equal=(c_verdicts == cv_verdicts),
             join_parity=c_join_ok,
             g0_static_passed=sum(1 for n in static_g0_names if c_verdicts.get(n) == gate.PASS),
             g0_sim_unresolved=sum(1 for n in runtime_g0_names if c_verdicts.get(n) == gate.MISSING),
             runner_controls=c_verdicts.get("runner-controls"),
             spec_template=c_verdicts.get("spec-template"),
             lab10=c_verdicts.get(gate.LAB10_LANE),
             total_unresolved=len(c_unresolved),
             controlled_commit=ctrl_commit),
        committed_parity_ok,
        "committed --static-only and --verify produce identical verdicts, per-invariant join audit, and exit 2",
        f"bash scripts/check.sh --verify {c_report}",
    )

    # 5a. fos-p0qo6: the ends of requests to the build workers, through the same entry point.
    offload_ends(ctrl_repo, scratch, record_event)

    # 5b. fos-z4qz1.1 saved-report offline --verify on the real committed snapshot (`ctrl_repo`):
    # verify genuine passing product join vs omitted bound harness vs ignored bound test vs
    # truncated campaign vs staged zero-promotion-credit via actual `scripts/check.sh --verify`.
    z4_run = str(uuid.uuid4())
    z4_remote = ["rch", "exec", "--require-remote", "--base", ctrl_commit, "--clean-overlay",
                 "--source-content-receipt", "--no-overlay", "--", "cargo"]
    with mock.patch.object(gate, "ROOT", export_dir):
        real_verifiers = gate.product_g0_verifiers(tree=staged_tree, run=z4_run, remote=z4_remote)
        z4_manifest = gate.build_manifest(
            ctrl_commit, staged_tree, "committed", z4_run, lab02_target, z4_remote,
            missing={}, verifiers=real_verifiers,
        )
        z4_g0_inv = subprocess.run(
            ["python3", "-IB", "scripts/g0_invariants_evidence.py", "--tree", staged_tree, "--run", z4_run],
            cwd=export_dir, capture_output=True, text=True, check=True, timeout=120,
        )
        z4_g0_spec = subprocess.run(
            ["python3", "-IB", "scripts/g0_spec_evidence.py", "--tree", staged_tree, "--run", z4_run],
            cwd=export_dir, capture_output=True, text=True, check=True, timeout=120,
        )
        z4_lab10 = subprocess.run(
            ["python3", "-IB", "scripts/test_lab10_e2e.py", "--tree", staged_tree,
             "--lane", "bounded-readiness", "--landing-run", z4_run],
            cwd=export_dir, capture_output=True, text=True, check=True, timeout=120,
        )
        z4_base = build_complete_positive_receipts(z4_manifest, all_verifiers, z4_lab10.stdout)
        # Substitute real product verifier logs for g0-invariants, g0-specs, lab04, nuc-diff, and lab09.
        nuc_h = gate.nuc_diff.NucDiffEvidenceTests()
        _, nuc_harness_s, nuc_rows_s, nuc_sum_s = nuc_h._sample()
        nuc_fx = gate.nuc_diff.fixture_digest(export_dir)
        nuc_rows_s = [dict(r, run=z4_run, tree=ctrl_commit, fixture=nuc_fx) for r in nuc_rows_s]
        nuc_sum_s = dict(nuc_sum_s, run=z4_run, tree=ctrl_commit, fixture=nuc_fx)
        nuc_log_s = signed_rch_log(
            z4_manifest["commands"][gate.nuc_diff.OBLIGATION],
            nuc_h._render(nuc_harness_s.replace("[RCH] remote worker (1.0s)\n", ""), nuc_rows_s, nuc_sum_s),
            z4_manifest["files"],
        )
        l04_h = gate.lab04.Lab04EvidenceTests()
        _, l04_harness_s, l04_rows_s, l04_sum_s = l04_h._sample()
        l04_fx = gate.lab04.fixture_digest(export_dir)
        l04_rows_s = [dict(r, run=z4_run, tree=ctrl_commit, fixture=l04_fx) for r in l04_rows_s]
        l04_sum_s = dict(l04_sum_s, run=z4_run, tree=ctrl_commit, fixture=l04_fx)
        l04_log_s = signed_rch_log(
            z4_manifest["commands"][gate.lab04.OBLIGATION],
            l04_h._render(l04_harness_s.replace("[RCH] remote worker (1.0s)\n", ""), l04_rows_s, l04_sum_s),
            z4_manifest["files"],
        )
        l09_h = gate.lab09.Lab09EvidenceTests()
        _, l09_harness_s, l09_rows_s, l09_sum_s = l09_h._sample()
        l09_fx = gate.lab09.fixture_digest(export_dir)
        l09_rows_s = [dict(r, run=z4_run, tree=ctrl_commit, fixture=l09_fx) for r in l09_rows_s]
        l09_sum_s = dict(l09_sum_s, run=z4_run, tree=ctrl_commit, fixture=l09_fx)
        l09_log_s = signed_rch_log(
            z4_manifest["commands"][gate.lab09.OBLIGATION],
            l09_h._render(l09_harness_s.replace("[RCH] remote worker (1.0s)\n", ""), l09_rows_s, l09_sum_s),
            z4_manifest["files"],
        )
        z4_raw = {r["target"]: (r["exit"], r["log"]) for r in z4_base}
        z4_raw[gate.g0_inv.OBLIGATION] = (0, z4_g0_inv.stdout)
        z4_raw[gate.g0_spec.OBLIGATION] = (0, z4_g0_spec.stdout)
        z4_raw[gate.nuc_diff.OBLIGATION] = (0, nuc_log_s)
        z4_raw[gate.lab04.OBLIGATION] = (0, l04_log_s)
        z4_raw[gate.lab09.OBLIGATION] = (0, l09_log_s)

        def write_and_verify(tag, *, drop=(), overrides=None, mode="committed"):
            overrides = overrides or {}
            m = (
                z4_manifest if mode == "committed" else gate.build_manifest(
                    ctrl_commit, staged_tree, "staged", z4_run, lab02_target, z4_remote,
                    missing={}, verifiers=real_verifiers,
                )
            )
            rcpts = []
            for t, (rc, lg) in z4_raw.items():
                if t in drop:
                    continue
                if t in overrides:
                    rc, lg = overrides[t]
                rcpts.append(gate.record(m, t, rc, lg))
            rpath = scratch / f"{z4_run}.json"
            rpath.write_text(json.dumps(dict(manifest=m, receipts=rcpts)), encoding="utf-8")
            flags = ["--staged", "--verify", str(rpath)] if mode == "staged" else ["--verify", str(rpath)]
            rc_v, out_v, err_v, _ = run_check_sh(flags, cwd=ctrl_repo)
            rpath.unlink(missing_ok=True)
            v = parse_verdict_lines(out_v)
            jrows, jsum = parse_invariant_join_lines(out_v)
            return rc_v, v, jrows, jsum, err_v

        p_rc, p_v, p_jrows, p_jsum, p_err = write_and_verify("passing")
        st_rc, st_v, _, st_jsum, _ = write_and_verify("staged-passing", mode="staged")
        o_rc, o_v, _, o_jsum, _ = write_and_verify("omit-oracle", drop=("fos-oracle-readiness-test",))
        ign_oracle_log = z4_raw["fos-oracle-readiness-test"][1].replace(
            "test fos_lt0_attenuated_transferred_handle_and_obsolete_generation_controls ... ok",
            "test fos_lt0_attenuated_transferred_handle_and_obsolete_generation_controls ... ignored",
        ).replace(
            "5 passed; 0 failed; 0 ignored;",
            "4 passed; 0 failed; 1 ignored;",
        )
        i_rc, i_v, i_jrows, i_jsum, _ = write_and_verify(
            "ignored-bound-test", overrides={"fos-oracle-readiness-test": (0, ign_oracle_log)},
        )
        trunc_rows = [dict(r) for r in nuc_rows_s]
        trunc_rows[2]["observed_ops"] = gate.nuc_diff.FULL_OPS_PER_GRANULE - 1
        trunc_nuc_log = signed_rch_log(
            z4_manifest["commands"][gate.nuc_diff.OBLIGATION],
            nuc_h._render(nuc_harness_s.replace("[RCH] remote worker (1.0s)\n", ""), trunc_rows, nuc_sum_s),
            z4_manifest["files"],
        )
        t_rc, t_v, _, t_jsum, _ = write_and_verify(
            "truncated-campaign", overrides={gate.nuc_diff.OBLIGATION: (0, trunc_nuc_log)},
        )
    z4_verify_ok = (
        p_rc == 0 and p_v.get(gate.g0_inv.OBLIGATION) == gate.PASS
        and len(p_jrows) == 8 and p_jsum is not None
        and p_jsum["promotion_credit"] is True
        and p_jsum["totals"] == dict(expected=8, passed=8, failed=0, did_not_run=0)
        and p_jsum["m1_m2_reconciliation"]["external_proof_verdict"] == gate.MISSING
        and p_jsum["m1_m2_reconciliation"]["bounded_cannot_replace_external"] is True
        and st_rc == 2 and st_v.get(gate.STAGED_OBLIGATION_NAME) == gate.MISSING
        and st_jsum is not None and st_jsum["promotion_credit"] is False
        and o_rc == 2 and o_v.get(gate.g0_inv.OBLIGATION) == gate.MISSING
        and o_v.get(gate.g0_spec.OBLIGATION) == gate.PASS
        and o_jsum is not None and o_jsum["promotion_credit"] is False
        and i_rc == 1 and i_v.get(gate.g0_inv.OBLIGATION) == gate.FAIL
        and i_v.get(gate.g0_spec.OBLIGATION) == gate.PASS
        and any(r["ignored_count"] == 1 for r in i_jrows)
        and t_rc == 1 and t_v.get(gate.g0_inv.OBLIGATION) == gate.FAIL
        and t_v.get(gate.nuc_diff.OBLIGATION) == gate.FAIL
        and t_jsum is not None and t_jsum["promotion_credit"] is False
    )
    record_event(
        "fos-z4qz1-saved-report-verify-join-controls",
        dict(passing_rc=0, staged_rc=2, omit_rc=2, ignored_rc=1, truncated_rc=1, external_proof=gate.MISSING),
        dict(passing_rc=p_rc, passing_ob=p_v.get(gate.g0_inv.OBLIGATION),
             passing_promo=p_jsum["promotion_credit"] if p_jsum else None,
             passing_err=p_err.strip().splitlines()[-1] if p_err.strip() else "",
             staged_rc=st_rc, staged_promo=st_jsum["promotion_credit"] if st_jsum else None,
             external_proof=(p_jsum["m1_m2_reconciliation"]["external_proof_verdict"] if p_jsum else None),
             omit_rc=o_rc, omit_ob=o_v.get(gate.g0_inv.OBLIGATION),
             ignored_rc=i_rc, ignored_ob=i_v.get(gate.g0_inv.OBLIGATION),
             truncated_rc=t_rc, truncated_ob=t_v.get(gate.g0_inv.OBLIGATION)),
        z4_verify_ok,
        "saved-report check.sh --verify on exported snapshot distinguishes passing join, staged zero-credit, omission, ignored bound test, and truncated campaign",
        "python3 -IB scripts/test_gov05_e2e.py",
    )

    (h_rc, h_out, h_err, _), h_offline = head_run.result()
    if h_offline is not None:
        hv_rc, hv_out = h_offline[:2]
        h_verdicts, hv_verdicts = parse_verdict_lines(h_out), parse_verdict_lines(hv_out)
        head_obs = dict(mode="verified", live_exit=h_rc, verify_exit=hv_rc,
                        verdicts_equal=(h_verdicts == hv_verdicts),
                        unresolved=len([k for k, v in h_verdicts.items() if v == gate.MISSING]))
        head_ok = h_rc == 2 and hv_rc == 2 and h_verdicts == hv_verdicts
    else:
        head_obs = dict(mode="fail_closed_inventory_refusal", live_exit=h_rc,
                        diagnostic=h_err.strip().splitlines()[-1] if h_err.strip() else "")
        head_ok = h_rc == 1 and "invalid gate inputs:" in h_err
    record_event(
        "live-head-committed-probe",
        "exit 2 with offline parity OR fail-closed inventory refusal on unreviewed HEAD",
        head_obs,
        head_ok,
        "live HEAD committed probe is fail-closed and never confers a false pass",
        "bash scripts/check.sh --static-only",
    )

    # Live staged static-only + offline --staged --verify parity on ROOT.
    (s_rc, s_out, s_err, s_report), s_offline = staged_run.result()
    s_verdicts = parse_verdict_lines(s_out)
    assert s_offline is not None, f"staged report missing: rc={s_rc} err={s_err}"
    sv_rc, sv_out = s_offline[:2]
    sv_verdicts = parse_verdict_lines(sv_out)
    s_unresolved = sorted(k for k, v in s_verdicts.items() if v == gate.MISSING)
    s_join_rows, s_join_sum = parse_invariant_join_lines(s_out)
    sv_join_rows, sv_join_sum = parse_invariant_join_lines(sv_out)
    s_join_ok = (
        len(s_join_rows) == 8
        and s_join_rows == sv_join_rows
        and s_join_sum is not None
        and s_join_sum == sv_join_sum
        and s_join_sum["promotion_credit"] is False
        and s_join_sum["new_disposition"] == gate.MISSING
    )
    staged_parity_ok = (
        s_rc == 2 and sv_rc == 2
        and s_verdicts == sv_verdicts
        and s_join_ok
        and s_verdicts.get(gate.STAGED_OBLIGATION_NAME) == gate.MISSING
        and all(s_verdicts.get(n) == gate.PASS for n in static_g0_names)
        and all(s_verdicts.get(n) == gate.MISSING for n in runtime_g0_names)
        and s_verdicts.get("runner-controls") == gate.PASS
        and s_verdicts.get("spec-template") == gate.PASS
        and s_verdicts.get(gate.LAB10_LANE) == gate.PASS
    )
    record_event(
        "live-staged-static-and-offline-verify-parity",
        dict(live_exit=2, verify_exit=2, verdicts_equal=True, committed_tree=gate.MISSING),
        dict(live_exit=s_rc, verify_exit=sv_rc, verdicts_equal=(s_verdicts == sv_verdicts),
             committed_tree=s_verdicts.get(gate.STAGED_OBLIGATION_NAME),
             runner_controls=s_verdicts.get("runner-controls"),
             spec_template=s_verdicts.get("spec-template"),
             lab10=s_verdicts.get(gate.LAB10_LANE),
             total_unresolved=len(s_unresolved)),
        staged_parity_ok,
        "staged --static-only and --staged --verify keep committed tree did-not-run and exit 2",
        f"bash scripts/check.sh --staged --verify {s_report}",
    )

    # 6. Pre-existing negative controls (full Landing unit suite).
    unit_proc = unit_run.result()
    ran_match = re.search(r"Ran (\d+) tests in", unit_proc.stderr)
    unit_count = int(ran_match.group(1)) if ran_match else 0
    unit_ok = unit_proc.returncode == 0 and unit_count >= 75
    record_event(
        "pre-existing-and-new-landing-unit-controls",
        dict(exit=0, min_tests=75),
        dict(exit=unit_proc.returncode, tests_run=unit_count),
        unit_ok,
        "all pre-existing and new landing_gate negative controls pass",
        "python3 -B scripts/test_landing_gate.py -v",
    )

    passed = sum(1 for e in events if e["matched"])
    failed = [e["case"] for e in events if not e["matched"]]
    summary = dict(
        run=run_id,
        commit=commit,
        committed_tree=committed_tree,
        staged_tree=staged_tree,
        controlled_full_manifest_sha256=full_manifest_hash,
        checker_hashes=checker_hashes,
        denominators=dict(
            frozen_obligations=len(gate.FROZEN_OBLIGATIONS),
            pending_g0=len(gate.G0),
            subsets_exercised=len(subset_transitions),
            isolated_crates=len(gate.ISOLATED),
            hosted_plane_suites=len(hp_fixtures),
            landing_unit_controls=unit_count,
            e2e_checks=len(events),
        ),
        subset_transitions=subset_transitions,
        unresolved_lanes_committed_static=c_unresolved,
        unresolved_lanes_staged_static=s_unresolved,
        events_jsonl=str(events_path),
        committed_report=str(c_report),
        staged_report=str(s_report),
        expected=len(events),
        passed=passed,
        failed=failed,
        first_discrepancy=first_discrepancy,
        replay_cmd="python3 -IB scripts/test_gov05_e2e.py",
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failed else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--planned-rch"]:
        sys.exit(planned_rch(sys.argv[2], sys.argv[3:]))
    sys.exit(main(sys.argv[1:] == ["--offload-ends"]))
