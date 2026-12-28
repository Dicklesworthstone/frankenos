"""LAB.10 G0 external RC11 control (fos-lkr). Run via test_lab10_e2e.py.

Only the two validated publication variants enter this direct LLVM fixture.
There is no Rust translation, MIR comparison or target execution here.
"""
import hmac
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
import uuid

import check_lab10 as lab
from oracle_readiness import Invalid, digest

# Development kit, arm64 macOS. Other builds also need the same
# version, commit, LLVM and ledger checks after binary verification.
DEV_SHA256 = "f89035bd12d600e7b6e108bd00c320d36a9fb57dfc321d811ad083f2c5061cc0"
# What this program reads when its input is Rust, below `genmc-std/target/debug`
# in the folder that was compiled into it (`RUST_DIR` of its build).
DEV_LIBRARY = {
    "deps/genmc_std.bc": "0cce32c68c3e50f98e5d4c899b4da6f27775f7dac17a473603cfeb74613a6a89",
    "libgenmc_std.rlib": "c472a3a1d7141f5d537e939723582169f360968cb413f767905e6c2821b5d4ff",
}
# Where a lane finds the kit when no variable names one (fos-x2wmj): INSTALLED/<digest>/genmc.
INSTALLED = Path.home() / ".local/share/frankenos/genmc"


def check_version(ledger, version):
    rows = [r for r in tomllib.loads(ledger)["decisions"]
            if r.get("id") == "DEP-TOOL-GENMC" or r.get("tool") == "genmc"]
    required = dict(id="DEP-TOOL-GENMC", tool="genmc", area="dev-tool", scope="tool",
                    pin="v0.20.0 fab5bba", llvm="21.1.8",
                    source="https://github.com/MPI-SWS/genmc",
                    admitted_crates=[], transitive_closure=[])
    if (len(rows) != 1 or any(rows[0].get(k) != v for k, v in required.items())
            or rows[0].get("ships") is not False or rows[0].get("status") not in ("open", "decided")
            or version.splitlines() != [
                "GenMC (https://plv.mpi-sws.org/genmc):",
                "  GenMC v0.20.0 (commit #fab5bba)",
                "  Built with LLVM 21.1.8 (Release)"]):
        raise Invalid("unrecognized GenMC tool or ledger entry")
    return rows[0]["status"]


def find() -> Path | None:
    """The GenMC to use: `FOS_GENMC`, else the installed kit, else one on PATH. The caller checks its digest."""
    kept = INSTALLED / DEV_SHA256 / "genmc"
    selected = os.environ.get("FOS_GENMC") or (str(kept) if kept.is_file() else shutil.which("genmc"))
    return Path(selected).resolve() if selected else None


def toolchain(name: str) -> Path | None:
    """The `rustc` of an installed rustup toolchain, by its name without the host."""
    home = Path(os.environ.get("RUSTUP_HOME") or Path.home() / ".rustup")
    found = list(home.glob(f"toolchains/{name}-*/bin/rustc"))
    return found[0] if len(found) == 1 else None


def runnable(path: Path | None) -> bool:
    return path is not None and path.is_file() and os.access(path, os.X_OK)


def pins(ledger: str) -> tuple[str, str]:
    """What `deps.toml` admits for GOV.09: GenMC's version and commit, and the release line of the proof rustc."""
    rows = {r.get("id"): r for r in tomllib.loads(ledger)["decisions"]}
    return rows["DEP-TOOL-GENMC"]["pin"], rows["DEP-TOOL-PROOF-RUSTC"]["pin"]


def kit_fault(tool: Path | None, proof: Path | None) -> str | None:
    """Why the GOV.09 lane cannot use this GenMC and this proof rustc, or None if it can.

    Every answer means did not run. GenMC is not started before its digest is right."""
    if not runnable(tool):
        return "absent"
    program = tool.read_bytes()
    if tool.name != "genmc" or not hmac.compare_digest(digest(program), DEV_SHA256):
        return "other-digest"
    ledger = (lab.ROOT / "registries/deps.toml").read_text()
    try:
        version = invoke(tool, DEV_SHA256, ["--version"], tool.parent)
        check_version(ledger, version.stdout.decode())
    except (OSError, subprocess.TimeoutExpired):
        return "no-answer"
    except (Invalid, ValueError):
        return "other-version"
    folders = set(re.findall(rb"/[\x20-\x7e]*/lli/runtime-include/rust(?=\0)", program))
    if len(folders) != 1:
        return "library"
    library = Path(os.fsdecode(folders.pop())) / "genmc-std/target/debug"
    for name, expected in DEV_LIBRARY.items():
        try:
            if not hmac.compare_digest(lab.sha256_file(library / name), expected):
                return "library"
        except OSError:
            return "library"
    if not runnable(proof):
        return "no-proof-rustc"
    try:
        told = subprocess.run([str(proof), "-vV"], capture_output=True, text=True, timeout=60, check=True).stdout
    except (OSError, subprocess.SubprocessError, ValueError):
        return "no-proof-rustc"
    llvm = re.search(r"^LLVM version: (\d+)\.", told, re.M)
    if not llvm or llvm[1] != re.search(r"LLVM (\d+)\.", version.stdout.decode())[1]:
        return "other-llvm"
    if told.partition("\n")[0] != "rustc " + pins(ledger)[1]:
        return "other-proof-rustc"
    return None


def render(program: lab.Publication, writer: str) -> str:
    order = {"acquire": "acquire", "relaxed": "monotonic"}[program.load]
    return rf"""@payload = global i32 {program.initial_payload}, align 4
@ready = global i32 {program.initial_ready}, align 4
@failure = private constant [6 x i8] c"stale\00"
@fixture = private constant [6 x i8] c"WM-MP\00"
declare i64 @__VERIFIER_thread_create(ptr, ptr, ptr)
declare void @__VERIFIER_assert_fail(ptr, ptr, i32)

define ptr @{writer}(ptr %unused) {{
  store atomic i32 {program.payload}, ptr @payload monotonic, align 4
  store atomic i32 {program.ready}, ptr @ready release, align 4
  ret ptr null
}}

define i32 @main() {{
  %tid = call i64 @__VERIFIER_thread_create(ptr null, ptr @{writer}, ptr null)
  %r0 = load atomic i32, ptr @ready {order}, align 4
  %published = icmp eq i32 %r0, {program.ready}
  br i1 %published, label %consume, label %end

consume:
  %r1 = load atomic i32, ptr @payload monotonic, align 4
  %stale = icmp eq i32 %r1, {program.initial_payload}
  br i1 %stale, label %fail, label %end

fail:
  call void @__VERIFIER_assert_fail(ptr @failure, ptr @fixture, i32 6)
  unreachable

end:
  ret i32 0
}}
"""


def check_loaded(source: str, loaded: str):
    """LLVM prints a module header, predecessor comments and blank lines."""
    header = "; ModuleID = 'publication.ll'\nsource_filename = \"publication.ll\"\n"
    if not loaded.startswith(header):
        raise Invalid("wrong LLVM module")
    lines = [line.partition(";")[0].strip() for line in loaded[len(header):].splitlines()]
    if [s for s in lines if s] != [s.strip() for s in source.splitlines() if s.strip()]:
        raise Invalid("GenMC loaded different instructions")


def judge(order, writer, code, stdout, stderr):
    """GenMC 0.20 prints completed graphs on stderr and violations on stdout."""
    reader = {"acquire": "Racq", "relaxed": "Rrlx"}[order]
    start = ["<-1, 0>:", "(0, 1): THREAD_CREATE [thread 1]"]
    writes = [f"<0, 1> {writer}:", "(1, 1): Wrlx (, 42)", "(1, 2): Wrel (, 1)",
              "(1, 3): THREAD_END"]
    unpublished = start + [f"(0, 2): {reader} (, 0) [INIT]", "(0, 3): THREAD_END"] + writes
    published = start + [f"(0, 2): {reader} (, 1) [(1, 2)]"]
    consumed = published + ["(0, 3): Rrlx (, 42) [(1, 1)]", "(0, 4): THREAD_END"] + writes
    stale = published + ["(0, 3): Rrlx (, 0) [INIT]", "(0, 4): ERROR"] + writes
    prefix = ["GenMC v0.20.0 (LLVM 21.1.8)", "Copyright (C) 2024 MPI-SWS. All rights reserved.",
              "*** Compilation complete.", "*** Transformation complete."]
    output = [s.strip() for s in stdout.splitlines() if s.strip()]
    graphs = [s.strip() for s in stderr.splitlines() if s.strip()]
    if not output or not re.fullmatch(r"Total wall-clock time: \d+(?:\.\d+)?s", output[-1]):
        raise Invalid("incomplete GenMC transcript")
    if order == "acquire":
        expected = prefix + ["*** Verification complete.", "No errors were detected.",
                             "Number of complete executions explored: 2"]
        if (code != 0 or output[:-1] != expected
                or graphs not in (unpublished + consumed, consumed + unpublished)):
            raise Invalid("missing, duplicate or foreign acquire execution")
        return dict(completed=2, outcomes=[[0, None], [1, 42]], first_mismatch_step=None)
    expected = prefix + ["Error: Safety violation!", "Event (0, 4) in graph:"] + stale + [
        "Assertion violation: stale", "*** Verification unsuccesful.",
        "Number of complete executions explored: 1"]
    if code != 42 or output[:-1] != expected or graphs != unpublished:
        raise Invalid("missing or incorrect relaxed-load counterexample")
    return dict(completed=1, outcomes=[[0, None]], first_mismatch_step=6,
                witness=dict(ready=1, payload=0, rf={"R_r": "W_r", "R_p": "I_p"}))


def invoke(tool: Path, tool_digest: str, args: list[str], cwd: Path):
    if (tool.name != "genmc" or os.pathsep in str(tool.parent)
            or not re.fullmatch("[0-9a-f]{64}", tool_digest)
            or not hmac.compare_digest(lab.sha256_file(tool), tool_digest)):
        raise Invalid("unrecognized GenMC executable or SHA-256")
    return subprocess.run(["genmc", *args], cwd=cwd, timeout=15, capture_output=True,
                          env={"PATH": str(tool.parent), "HOME": str(cwd), "TMPDIR": str(cwd), "LANG": "C"})


def run_pair(scratch: Path, traces: dict) -> dict:
    result = dict(status="did-not-run", scope="G0 direct LLVM publication", expected=2,
                  matched=0, cases=[], directory=str(scratch))
    if not {"acquire", "relaxed"}.issubset(traces):
        return dict(result, reason="both local publication results required")
    tool = find()
    if tool is None:
        return dict(result, reason="provide FOS_GENMC or install the GOV.09 kit")
    try:
        if not runnable(tool):
            return dict(result, reason="GenMC executable unavailable")
        tool_digest = os.environ.get("FOS_GENMC_SHA256", DEV_SHA256)
        ledger = (lab.ROOT / "registries/deps.toml").read_text()
        version = invoke(tool, tool_digest, ["--version"], scratch)
        if version.returncode or version.stderr:
            raise Invalid("GenMC version probe failed")
        decision = check_version(ledger, version.stdout.decode())
        result.update(tool_sha256=tool_digest, tool_decision=decision, ledger_sha256=digest(ledger.encode()),
                      mapper_sha256=lab.sha256_file(Path(__file__)))
        raw = lab.read_publication()
        for order in ("acquire", "relaxed"):
            program = lab.publication(raw, "release-" + order)
            prior = traces.get(order)
            if (not prior or not hmac.compare_digest(prior["model_sha256"], program.source_sha256)
                    or not hmac.compare_digest(prior["effective_sha256"], digest(program.effective))):
                raise Invalid("publication fixture changed or local evidence missing")
            directory = scratch / order
            directory.mkdir()
            writer = "publish_" + uuid.uuid4().hex
            source = render(program, writer)
            args = ["--rc11", "--disable-estimation", "--print-exec-graphs",
                    "--output-llvm-before=loaded.ll", "publication.ll"]
            case = dict(order=order, writer=writer, command=[str(tool), *args],
                        model_sha256=program.source_sha256, effective_sha256=digest(program.effective),
                        ir_sha256=digest(source.encode()), directory=str(directory))
            result["cases"].append(case)
            path = directory / "publication.ll"
            with path.open("xb") as out:
                out.write(source.encode())
            proc = invoke(tool, tool_digest, args, directory)
            case.update(exit=proc.returncode, stdout_sha256=digest(proc.stdout), stderr_sha256=digest(proc.stderr))
            for name, data in (("stdout", proc.stdout), ("stderr", proc.stderr)):
                with (directory / name).open("xb") as out:
                    out.write(data)
            if (lab.read_publication() != raw or path.read_bytes() != source.encode()
                    or not (directory / "loaded.ll").is_file()
                    or not hmac.compare_digest(lab.sha256_file(tool), tool_digest)):
                raise Invalid("changed GenMC input or missing loaded IR")
            loaded = (directory / "loaded.ll").read_bytes()
            case.update(loaded_sha256=digest(loaded))
            check_loaded(source, loaded.decode())
            case.update(judge(order, writer, proc.returncode, proc.stdout.decode(), proc.stderr.decode()))
            if case["first_mismatch_step"] != prior["first_mismatch_step"]:
                raise Invalid("local and external violation steps disagree")
            result["matched"] += 1
        return dict(result, status="passed")
    except (OSError, subprocess.TimeoutExpired):
        return dict(result, reason="GenMC, input or private scratch unavailable")
    except Invalid as exc:
        return dict(result, status="failed", reason=str(exc))
    except (ValueError, KeyError, TypeError):
        return dict(result, status="failed", reason="invalid publication input or transcript")
