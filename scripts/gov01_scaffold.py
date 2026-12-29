"""GOV.01. Materialize an isolated Cargo lint probe inside the workspace test."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import cargo_inventory as cargo

PROBE = "crates/lab/fos-seam/tests/gov01_lint.rs"
COMMAND = ["cargo", "check", "--offline", "--locked", "-p", "fos-seam",
           "--test", "gov01_lint", "--message-format=json", "--target-dir", "target"]


def inspect(root, metadata):
    """Cargo metadata resolves package defaults but omits lint inheritance."""
    root = Path(root).resolve()
    workspace = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]
    policy = workspace["lints"]
    if (workspace["resolver"] != "3" or policy["rust"]["unsafe_code"] != "forbid"
            or policy["clippy"]["all"] != "deny"):
        raise ValueError("Cargo.toml: expected resolver 3, forbid unsafe_code and deny clippy::all")
    pin = tomllib.loads((root / "rust-toolchain.toml").read_text())["toolchain"]
    if not re.fullmatch(r"nightly-\d{4}-\d\d-\d\d", pin["channel"]):
        raise ValueError("rust-toolchain.toml: unpinned nightly")
    for name in ("LICENSE", "Cargo.lock", "README.md", "AGENTS.md", ".gitignore"):
        path = root / name
        if not path.is_file() or not path.read_bytes().strip():
            raise ValueError(f"missing scaffold input {name}")
    members = []
    for package in metadata["packages"]:
        manifest = Path(package["manifest_path"]).resolve()
        relative = manifest.relative_to(root).as_posix()
        data = tomllib.loads(manifest.read_text())
        if data.get("lints", {}).get("workspace") is not True:
            raise ValueError(f"{relative}: missing workspace lints")
        if (package["edition"] != "2024" or package["publish"] != []
                or not package["license_file"]
                or (manifest.parent / package["license_file"]).resolve() != root / "LICENSE"):
            raise ValueError(f"{relative}: wrong edition, publication or licence")
        members.append(relative)
    if (Path(metadata["workspace_root"]).resolve() != root or not members
            or len(set(members)) != len(members)
            or sorted(members) != sorted(name + "/Cargo.toml" for name in workspace["members"])):
        raise ValueError("unexpected Cargo workspace member inventory")
    return sorted(members)


def fixture(root, directory, members, source):
    """Copy immutable inputs only. Never copy target or a nested worker TMPDIR."""
    directory.mkdir()
    paths = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "LICENSE", "README.md",
             "AGENTS.md", ".gitignore", *members]
    for member in members:
        crate = Path(member).parent
        paths.append(str(crate / "src/lib.rs"))
        if (root / crate / "src/main.rs").is_file():
            paths.append(str(crate / "src/main.rs"))
    for name in [*paths, PROBE]:
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as out:
            out.write(source if name == PROBE else (root / name).read_bytes())


def _reject_constant(token):
    raise ValueError(f"non-finite JSON constant: {token}")


def _select_scratch_dir():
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


def observe(directory, code, output):
    """Extract the compiler observation, without logging compiler text or paths."""
    if type(code) is not int:
        raise ValueError("invalid Cargo exit code")
    try:
        records = [
            json.loads(line, object_pairs_hook=cargo.unique, parse_constant=_reject_constant)
            for line in output.splitlines()
        ]
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid or duplicate Cargo fields") from exc
    if not all(isinstance(row, dict) for row in records):
        raise ValueError("invalid Cargo record")
    if not records or records[-1].get("reason") != "build-finished":
        raise ValueError("missing Cargo terminal observation")
    if (sum(r.get("reason") == "build-finished" for r in records) != 1
            or records[-1].get("success") is not (code == 0)):
        raise ValueError("inconsistent Cargo result")
    artifacts, errors = [], []
    for row in records:
        reason = row.get("reason")
        if not isinstance(reason, str):
            raise ValueError("invalid Cargo record reason")
        target = row.get("target")
        if target is None:
            target = {}
        elif not isinstance(target, dict):
            raise ValueError("invalid Cargo target field")
        probe = (target.get("name") == "gov01_lint" and target.get("kind") == ["test"]
                 and target.get("edition") == "2024"
                 and target.get("src_path") == str(directory / PROBE))
        if reason == "compiler-artifact" and probe:
            if row.get("fresh") is not False:
                raise ValueError("reused lint probe artifact")
            artifacts.append(PROBE)
        if reason != "compiler-message":
            continue
        msg = row.get("message")
        if not isinstance(msg, dict):
            raise ValueError("invalid Cargo compiler-message")
        if msg.get("level") != "error":
            continue
        spans = msg.get("spans")
        if not isinstance(spans, list) or not all(isinstance(s, dict) for s in spans):
            raise ValueError("invalid Cargo diagnostic spans")
        primary = [s for s in spans if s.get("is_primary") is True]
        if not probe or len(primary) != 1:
            raise ValueError("unrelated compiler error")
        span = primary[0]
        file_name = span.get("file_name")
        line_start = span.get("line_start")
        line_end = span.get("line_end")
        span_text = span.get("text")
        if (not isinstance(file_name, str)
                or Path(file_name) not in (Path(PROBE), directory / PROBE)
                or type(line_start) is not int or line_start != 1
                or type(line_end) is not int or line_end != 1
                or not isinstance(span_text, list)
                or not all(isinstance(line, dict) and isinstance(line.get("text"), str) for line in span_text)
                or [line["text"] for line in span_text] != ["pub unsafe fn gov01_probe() {}"]):
            raise ValueError("wrong diagnostic site")
        code_obj = msg.get("code")
        if code_obj is not None and not isinstance(code_obj, dict):
            raise ValueError("invalid Cargo diagnostic code")
        children = msg.get("children")
        if not isinstance(children, list) or not all(
            isinstance(note, dict) and isinstance(note.get("message"), str) for note in children
        ):
            raise ValueError("invalid Cargo diagnostic children")
        errors.append(dict(lint=(code_obj or {}).get("code"), line=span["line_start"],
                           forbid=any("-F unsafe-code" in note["message"] for note in children)))
    return dict(exit=code, artifacts=artifacts, errors=errors)


def run():
    members = inspect(ROOT, cargo.metadata(ROOT / "Cargo.toml"))
    run_id = str(uuid.UUID(os.environ["FOS_GOV01_RUN"])) if "FOS_GOV01_RUN" in os.environ else str(uuid.uuid4())
    with tempfile.TemporaryDirectory(prefix="gov01-", dir=_select_scratch_dir()) as td:
        work = Path(td).resolve()
        for step, (case, source) in enumerate((
            ("safe", b"pub fn gov01_probe() {}\n"),
            ("unsafe", b"pub unsafe fn gov01_probe() {}\n"),
        ), 1):
            directory = work / case
            fixture(ROOT, directory, members, source)
            proc = subprocess.run(COMMAND, cwd=directory, capture_output=True, timeout=90, check=False)
            result = observe(directory, proc.returncode, proc.stdout)
            if (directory / PROBE).read_bytes() != source:
                raise ValueError("changed probe")
            row = dict(run=run_id, step=step, case=case, target=PROBE, embedding="Static",
                       fixture=hashlib.sha256(source).hexdigest(), observed=result)
            print("row=gov01 " + json.dumps(row, sort_keys=True, allow_nan=False), flush=True)
            expected = (dict(exit=0, artifacts=[PROBE], errors=[]) if step == 1 else
                        dict(exit=101, artifacts=[], errors=[dict(lint="unsafe_code", line=1, forbid=True)]))
            if result != expected:
                return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run())
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
        sys.exit("GOV.01: invalid or incomplete workspace lint probe")
