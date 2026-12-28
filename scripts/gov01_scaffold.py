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
        manifest = Path(package["manifest_path"])
        relative = manifest.relative_to(root).as_posix()
        data = tomllib.loads(manifest.read_text())
        if data.get("lints", {}).get("workspace") is not True:
            raise ValueError(f"{relative}: missing workspace lints")
        if (package["edition"] != "2024" or package["publish"] != []
                or not package["license_file"]
                or (manifest.parent / package["license_file"]).resolve() != root / "LICENSE"):
            raise ValueError(f"{relative}: wrong edition, publication or licence")
        members.append(relative)
    if (Path(metadata["workspace_root"]) != root or not members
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


def observe(directory, code, output):
    """Extract the compiler observation, without logging compiler text or paths."""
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
            or records[-1]["success"] is not (code == 0)):
        raise ValueError("inconsistent Cargo result")
    artifacts, errors = [], []
    for row in records:
        target = row.get("target", {})
        probe = (target.get("name") == "gov01_lint" and target.get("kind") == ["test"]
                 and target.get("edition") == "2024"
                 and target.get("src_path") == str(directory / PROBE))
        if row["reason"] == "compiler-artifact" and probe:
            if row["fresh"] is not False:
                raise ValueError("reused lint probe artifact")
            artifacts.append(PROBE)
        if row["reason"] != "compiler-message" or row["message"]["level"] != "error":
            continue
        msg = row["message"]
        primary = [s for s in msg["spans"] if s["is_primary"] is True]
        if not probe or len(primary) != 1:
            raise ValueError("unrelated compiler error")
        span = primary[0]
        line_start = span["line_start"]
        line_end = span["line_end"]
        if (Path(span["file_name"]) not in (Path(PROBE), directory / PROBE)
                or isinstance(line_start, bool) or not isinstance(line_start, int) or line_start != 1
                or isinstance(line_end, bool) or not isinstance(line_end, int) or line_end != 1
                or [line["text"] for line in span["text"]] != ["pub unsafe fn gov01_probe() {}"]):
            raise ValueError("wrong diagnostic site")
        errors.append(dict(lint=(msg.get("code") or {}).get("code"), line=span["line_start"],
                           forbid=any("-F unsafe-code" in note["message"] for note in msg["children"])))
    return dict(exit=code, artifacts=artifacts, errors=errors)


def run():
    members = inspect(ROOT, cargo.metadata(ROOT / "Cargo.toml"))
    run_id = str(uuid.UUID(os.environ["FOS_GOV01_RUN"])) if "FOS_GOV01_RUN" in os.environ else str(uuid.uuid4())
    with tempfile.TemporaryDirectory(prefix="gov01-", dir=os.getenv("BIG_SCRATCH") or None) as td:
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
            print("row=gov01 " + json.dumps(row, sort_keys=True), flush=True)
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
