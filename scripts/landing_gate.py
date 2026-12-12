"""GOV.05. Freeze the requirements before running Cargo. Rejudge raw logs offline."""
import argparse
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid


ROOT = Path(__file__).resolve().parents[1]
PASS, FAIL, MISSING = "passed", "failed", "did not run"
# Target -> (source, minimum tests, embedding). Empty bin harnesses earn no credit.
TARGETS = {
    "fos-lab": ("lab/fos-lab/src/lib.rs", 1, "Simulated"),
    "controls": ("lab/fos-lab/tests/controls.rs", 11, "Simulated"),
    "cpu": ("lab/fos-lab/tests/cpu.rs", 6, "Simulated"),
    "replay": ("lab/fos-lab/tests/replay.rs", 5, "Simulated"),
    "fos-reference": ("lab/fos-reference/src/lib.rs", 1, "Simulated"),
    "lifetime": ("lab/fos-reference/tests/lifetime.rs", 4, "Simulated"),
    "fos-seam": ("lab/fos-seam/src/lib.rs", 2, "Contract"),
    "services": ("lab/fos-seam-hosted/tests/services.rs", 8, "Hosted+Simulated"),
    "Evidence": ("lab/fos-seam/src/lib.rs", 2, "CompileFail"),
    "Hosted": ("lab/fos-seam-hosted/src/lib.rs", 3, "CompileFail"),
    "registry-check": ("tools/registry-check/src/tests.rs", 11, "Static"),
}
LIBRARIES = {name for name, (path, _, kind) in TARGETS.items()
             if "/src/" in path and kind != "CompileFail"}
PYTHON_SUITES = {
    "runner-controls": ("scripts/test_landing_gate.py", "Landing", 8),
    "security-spec": ("scripts/test_security_spec.py", "SecuritySpec", 5),
}
# Outstanding requirements from §§29.10 and 33.2. Never infer them from the
# list of buildable crates. Each needs its own subject and verifier.
PENDING = (
    "GOV.02 registries and unsafe ledger", "GOV.09 MIR verification",
    "NUC.01/02 differential", "LAB.04 kernel oracles", "LAB.09 fuzz replay",
    "LAB.02 fresh seeds", "FRM.02 QEMU x86_64", "FRM.03 QEMU aarch64",
    "AGT.01 Nerve surfaces", "GOV.04 G0 specifications", "Appendix C G0 checkers",
)


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def freeze():
    """Enumerate this scaffold's simple test functions and compile-fail examples."""
    fixtures = {}
    for name, (relative, floor, embedding) in TARGETS.items():
        path = ROOT / "crates" / relative
        source = path.read_text()
        if embedding == "CompileFail":
            cases = [f"crates/{relative} - {name} (line {i}) - compile fail"
                     for i, line in enumerate(source.splitlines(), 1)
                     if line.startswith("/// " + chr(96) * 3 + "compile_fail,")]
        else:
            prefix = "tests::" if name in LIBRARIES else ""
            cases = [prefix + case for case in re.findall(
                r"(?m)^\s*#\[test\]\s+fn (\w+)\(", source)]
        require(len(cases) >= floor, f"missing required tests in {relative}")
        fixtures[name] = dict(embedding=embedding, fixture=sha(path), cases=cases)
    names = [case for row in fixtures.values() for case in row["cases"]]
    require(names and len(names) == len(set(names)), "empty or ambiguous test inventory")
    return fixtures


def freeze_python():
    fixtures = {}
    for name, (relative, suite, floor) in PYTHON_SUITES.items():
        path = ROOT / relative
        module = ast.parse(path.read_text(), filename=relative)
        classes = [c for c in module.body if isinstance(c, ast.ClassDef) and c.name == suite]
        require(len(classes) == 1, f"missing or ambiguous suite in {relative}")
        cases = [f.name for f in classes[0].body
                 if isinstance(f, ast.FunctionDef) and f.name.startswith("test_")]
        require(len(cases) >= floor and len(set(cases)) == len(cases),
                f"missing or duplicate controls in {relative}")
        fixtures[name] = dict(embedding="Static", fixture=sha(path), suite=suite, cases=cases)
    return fixtures


def verdict(results):
    require(bool(results) and all(s in (PASS, FAIL, MISSING) for s in results), "bad verdicts")
    return 1 if FAIL in results else 2 if MISSING in results else 0


def exported_files():
    files = {}
    for path in ROOT.rglob("*"):
        require(not path.is_symlink(), f"unsupported symlink {path}")
        if path.is_file():
            files[path.relative_to(ROOT).as_posix()] = [sha(path), path.stat().st_size,
                                                       bool(path.stat().st_mode & 0o111)]
    return files


def verify_source(log, command, expected):
    # The short overlay receipt identifies the base tree. Only the full worker
    # manifest tells us which bytes, including staged additions, were tested.
    lines = re.findall(r"(?m)^\[RCH\] source content receipt: (.+)$", log)
    if not lines:
        return False
    require(len(lines) == 1, "multiple worker receipts")
    receipt = decode(lines[0])
    digest = receipt.pop("receipt_root")
    encoded = json.dumps(receipt, ensure_ascii=False, separators=(",", ":")).encode()
    require(hashlib.sha256(encoded).hexdigest() == digest, "damaged worker receipt")
    require(receipt["schema"] == "rch.source_content_receipt.v1"
            and receipt["root_count"] == len(receipt["roots"]) == 1
            and receipt["command_exit_code"] == 0, "wrong worker subject")
    cargo = " ".join(command[command.index("--") + 1:])
    require(receipt["command_sha256"] == hashlib.sha256(cargo.encode()).hexdigest(),
            "foreign Cargo command")
    root = receipt["roots"][0]
    files = {f["path"]: [f["sha256"], f["byte_count"], f["executable"]] for f in root["files"]}
    require(root["is_primary"] and len(files) == root["file_count"] == len(root["files"])
            and files == expected, "worker source does not match exported snapshot")
    return True


def tests(log, rc, fixtures):
    # RCH multiplexes stdout and stderr. Never associate a result with whichever
    # 'Running' line happened to arrive last. Check unique case names separately.
    passed = Counter(re.findall(r"(?m)^test (.+) \.\.\. ok$", log))
    failed = set(re.findall(r"(?m)^test (.+) \.\.\. FAILED$", log))
    totals = re.findall(r"(?m)^test result: ok\. (\d+) passed; 0 failed; 0 ignored; "
                        r"0 measured; 0 filtered out;", log)
    terminal = rc == 0 and re.search(r"(?m)^\[RCH\] remote \S+ \([\d.]+s\)$", log)
    complete = terminal and sum(map(int, totals)) == sum(passed.values())
    results = {}
    for name, row in fixtures.items():
        cases = row["cases"]
        if row["embedding"] == "CompileFail":
            crate = "fos_seam_hosted" if name == "Hosted" else "fos_seam"
            banner = rf"Doc-tests {crate}$"
        elif name in LIBRARIES:
            crate = name.replace("-", "_")
            banner = rf"Running unittests src/lib\.rs \([^\n]*/{crate}-[0-9a-f]+\)$"
        else:
            banner = rf"Running tests/{name}\.rs \("
        if any(x in failed or passed[x] > 1 for x in cases):
            results[name] = FAIL
        elif (complete and cases and re.search(r"(?m)^[ \t]*" + banner, log)
              and all(passed[x] == 1 for x in cases)):
            results[name] = PASS
        else:
            results[name] = MISSING
    if failed or "test result: FAILED." in log or rc == 101:
        results["cargo-test"] = FAIL
    elif not complete or not passed:
        results["cargo-test"] = MISSING
    else:
        results["cargo-test"] = PASS
    return results


def python_controls(fixture, log):
    """Require one verbose unittest pass per method in the exported suite."""
    suite, required = fixture["suite"], fixture["cases"]
    passed = re.findall(rf"(?m)^(test_\w+) \(__main__\.{suite}(?:\.\1)?\) \.\.\. ok$", log)
    totals = re.findall(r"(?m)^Ran (\d+) tests? in ", log)
    if (required and Counter(passed) == Counter(required) and totals == [str(len(required))]
            and log.rstrip().endswith("\nOK")):
        return PASS
    return MISSING


def judge(expected, report):
    require(report["manifest"] == expected, "foreign or incomplete manifest")
    results = dict.fromkeys(expected["pending"], MISSING)
    seen = set()
    for receipt in report["receipts"]:
        target = receipt["target"]
        require(target in expected["commands"] and target not in seen, "duplicate or foreign receipt")
        seen.add(target)
        require(receipt["binding"] == binding(expected, target), "stale receipt")
        rc, log = receipt["exit"], receipt["log"]
        require((rc is None or type(rc) is int) and isinstance(log, str), "malformed output")
        if target != "fmt" and target not in PYTHON_SUITES and rc == 0 and not verify_source(
                log, expected["commands"][target], expected["files"]):
            rc = None
        if target == "cargo-test":
            results.update(tests(log, rc, expected["fixtures"]))
        elif rc is None or rc in (102, 103, 120, 124) or rc < 0:
            results[target] = MISSING
        elif rc != 0:
            results[target] = FAIL
        elif target in PYTHON_SUITES:
            results[target] = python_controls(expected["python_suites"][target], log)
        elif target == "fmt":
            results[target] = PASS
        else:
            results[target] = PASS if (
                re.search(r"(?m)^\[RCH\] remote \S+ \([\d.]+s\)$", log)
                and "Finished " in log and "profile" in log) else MISSING
    for name in [*expected["commands"], *expected["fixtures"]]:
        results.setdefault(name, MISSING)
    return results


def binding(manifest, target):
    data = json.dumps([manifest, target], sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), "duplicate JSON key")
    return dict(pairs)


def decode(text):
    try:
        return json.loads(text, object_pairs_hook=unique)
    except json.JSONDecodeError as exc:
        raise ValueError(f"malformed receipt JSON at character {exc.pos}") from exc


def git(*args):
    return subprocess.check_output(["git", *args], timeout=60).decode().strip("\n")


def matching_overlay(paths):
    for path in paths:
        source, snapshot = Path(path), ROOT / path
        if source.is_symlink() or snapshot.is_symlink() or source.exists() != snapshot.exists():
            return False
        if source.exists() and (source.read_bytes() != snapshot.read_bytes()
                                or source.stat().st_mode & 0o111 != snapshot.stat().st_mode & 0o111):
            return False
    return True


def execute(manifest, paths):
    records = []
    for name, command in manifest["commands"].items():
        print(f"running {name}", flush=True)
        try:
            local = name == "fmt" or name in PYTHON_SUITES
            if not local and not matching_overlay(paths):
                raise OSError("working overlay differs from staged tree")
            # Keep JSON observations on stdout separate from unittest's stderr
            # until completion so buffering cannot split a test status line.
            stderr = subprocess.PIPE if name in PYTHON_SUITES else subprocess.STDOUT
            p = subprocess.run(command, cwd=ROOT if local else None, timeout=600,
                               stdout=subprocess.PIPE, stderr=stderr)
            log, rc = (p.stdout + (p.stderr or b"")).decode(errors="replace"), p.returncode
            if not local and not matching_overlay(paths):
                rc = None
                log += "\nworking overlay changed during transfer"
        except subprocess.TimeoutExpired as exc:
            log, rc = (exc.output or b"").decode(errors="replace") + "\nrunner timeout", None
        except OSError as exc:
            log, rc = str(exc), None
        records.append(dict(target=name, binding=binding(manifest, name), log=log, exit=rc))
        if rc != 0:
            print(log[-1600:], file=sys.stderr)
    return dict(manifest=manifest, receipts=records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("base")
    parser.add_argument("tree")
    parser.add_argument("mode", choices=["committed", "staged"])
    parser.add_argument("--verify", type=Path)
    args = parser.parse_args()
    staged = args.mode == "staged"
    paths = [p for p in git("diff", "--no-renames", "--name-only", "-z",
                            args.base, args.tree).split("\0") if p]
    require(staged or not paths, "unexpected committed overlay")
    remote = ["rch", "exec", "--require-remote", "--base", args.base,
              "--clean-overlay", "--source-content-receipt"]
    if not paths:
        remote.append("--no-overlay")
    for path in paths:
        remote.extend(["--overlay-path", path])
    remote.extend(["--", "cargo"])
    flags = ["--workspace", "--locked", "--offline", "-j", "2"]
    commands = {
        **{name: ["python3", "-B", path, "-v"] for name, (path, _, _) in PYTHON_SUITES.items()},
        "fmt": ["cargo", "fmt", "--all", "--check"],
        "check": remote + ["check", *flags, "--all-targets"],
        "clippy": remote + ["clippy", *flags, "--all-targets", "--", "-D", "warnings"],
        "cargo-test": remote + ["test", *flags, "--no-fail-fast"],
    }
    if args.verify:
        report = decode(args.verify.read_text())
        run = str(uuid.UUID(args.verify.stem))
    else:
        run = str(uuid.uuid4())
    manifest = dict(tree=args.tree, base=args.base, mode=args.mode, run=run,
                    lock=sha(ROOT / "Cargo.lock"), commands=commands, fixtures=freeze(),
                    files=exported_files(), python_suites=freeze_python(),
                    pending=[*PENDING, *(["committed tree"] if staged else [])])
    print(f"tree={args.tree} mode={args.mode} run={run}", flush=True)
    if not args.verify:
        report = execute(manifest, paths)
        dest = ROOT / f"{run}.json"
        with dest.open("x") as f:
            json.dump(report, f)
        print(f"report={dest}")
    results = judge(manifest, report)
    for name, result in results.items():
        print(f"{result}  {name}")
    counts = Counter(results.values())
    print("  ".join(f"{key}={counts[key]}" for key in (PASS, FAIL, MISSING)))
    return verdict(list(results.values()))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as error:
        sys.exit(f"invalid gate inputs: {error}")
