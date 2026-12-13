"""Read locked Cargo graphs for the G0 edge check and UCR-19 source audit."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def require(condition):
    if not condition:
        raise ValueError("incomplete or inconsistent Cargo graph")


def run_cargo(manifest, options, features, no_defaults):
    if features:
        options.extend(["--features", features])
    if no_defaults:
        options.append("--no-default-features")
    result = subprocess.run(["cargo", *options, "--locked", "--offline",
                             "--manifest-path", str(manifest)],
                            cwd=manifest.parent, capture_output=True, check=True, timeout=60)
    return result.stdout.decode()


def unique(pairs):
    require(len(pairs) == len(dict(pairs)))
    return dict(pairs)


def metadata(manifest, target=None, features=None, no_defaults=False):
    options = ["metadata", "--format-version", "1"]
    if target:
        options.extend(["--filter-platform", target])
    raw = run_cargo(manifest, options, features, no_defaults)
    try:
        return json.loads(raw, object_pairs_hook=unique)
    except json.JSONDecodeError as exc:
        raise ValueError("invalid Cargo metadata") from exc


def graph(data):
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n for n in data["resolve"]["nodes"]}
    members = set(data["workspace_members"])
    require(data["version"] == 1 and members and members <= packages.keys()
            and len(members) == len(data["workspace_members"])
            and len(packages) == len(data["packages"])
            and len(nodes) == len(data["resolve"]["nodes"])
            and packages.keys() == nodes.keys())
    for node in nodes.values():
        require(isinstance(node["deps"], list) and isinstance(node["dependencies"], list)
                and isinstance(node["features"], list)
                and all(isinstance(f, str) for f in node["features"]))
        require({d["pkg"] for d in node["deps"]} == set(node["dependencies"]))
        for dep in node["deps"]:
            require(dep["pkg"] in packages and isinstance(dep["dep_kinds"], list)
                    and dep["dep_kinds"]
                    and all(k["kind"] in (None, "build", "dev") for k in dep["dep_kinds"]))
    return packages, nodes, members


def scaffold_edges(data):
    """Normalize declaration and resolution identity. Rust decides allowed edges."""
    packages, nodes, members = graph(data)
    require(Path(data["workspace_root"]).resolve() == ROOT and members == packages.keys())
    by_path = {}
    for key, p in packages.items():
        path = Path(p["manifest_path"]).resolve().parent
        require(p["source"] is None and ROOT / "crates" in path.parents
                and path.name == p["name"] and path not in by_path)
        by_path[path] = key
    require(len({p["name"] for p in packages.values()}) == len(packages))
    rows = []
    for key, package in packages.items():
        declared, mandatory = set(), set()
        for dep in package["dependencies"]:
            require(dep["source"] is None and dep.get("path")
                    and dep["kind"] in (None, "build", "dev"))
            dest = by_path.get(Path(dep["path"]).resolve())
            require(dest is not None and isinstance(dep["optional"], bool))
            require(packages[dest]["name"] == dep["name"])
            edge = (dest, dep["kind"], dep["target"])
            declared.add(edge)
            if not dep["optional"]:
                mandatory.add(edge)
            rows.append((package["name"], dep["name"], dep["kind"] or "normal"))
        resolved = {(d["pkg"], k["kind"], k["target"]) for d in nodes[key]["deps"]
                    for k in d["dep_kinds"]}
        require(mandatory <= resolved <= declared)
    return sorted(rows)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def consumer_tree(manifest, args):
    options = ["tree", "--package", args.package,
               "--target", args.target, "--edges", "normal,no-proc-macro",
               "--color", "never", "--prefix", "depth", "--format", "\t{p}\t{f}"]
    return run_cargo(manifest, options, args.features, args.no_default_features)


def matches(package, label):
    identity = f'{package["name"]} v{package["version"]}'
    source = package["source"]
    if source is None:
        return label == f'{identity} ({Path(package["manifest_path"]).parent})'
    # Cargo abbreviates Git revisions and hides the default registry. Never
    # choose between ambiguous IDs based on display order or the alias.
    if source.startswith("git+"):
        url, _, revision = source[4:].rpartition("#")
        return bool(url and revision) and label == f"{identity} ({url}#{revision[:8]})"
    if source.startswith(("registry+", "sparse+")):
        return label == identity or label == f'{identity} (registry {source.partition("+")[2]})'
    return False


def inventory(data, consumer, tree):
    packages, nodes, members = graph(data)
    roots = [key for key in members if packages[key]["name"] == consumer]
    require(len(roots) == 1)
    root = roots[0]
    stack, paths, features = [], {}, {}
    for line in tree.splitlines():
        repeated = line.endswith(" (*)")
        depth, label, enabled = (line[:-4] if repeated else line).split("\t")
        depth = int(depth)
        require(0 <= depth <= len(stack) and (depth == 0) == (not paths))
        del stack[depth:]
        if not depth:
            require(matches(packages[root], label))
            key, route = root, [consumer]
        else:
            parent = stack[-1]
            candidates = [d for d in nodes[parent]["deps"]
                          if any(k["kind"] is None for k in d["dep_kinds"])
                          and matches(packages[d["pkg"]], label)]
            require(len(candidates) == 1)
            key = candidates[0]["pkg"]
            route = paths[parent] + [candidates[0]["name"]]
        selected = sorted(enabled.split(",")) if enabled else []
        require(not repeated or key in paths)
        require(len(selected) == len(set(selected)) and set(selected) <= set(nodes[key]["features"]))
        require(features.setdefault(key, selected) == selected)
        if key not in paths or len(route) < len(paths[key]):
            paths[key] = route
        stack.append(key)
    require(root in paths)

    def describe(key):
        p = packages[key]
        source = p["source"]
        if source is None:
            path = Path(p["manifest_path"]).resolve()
            base = Path(data["workspace_root"]).resolve()
            source = "path+" + str(path.relative_to(base) if base in path.parents else path)
        kind = source.partition("+")[0]
        require(kind in ("path", "git", "registry", "sparse"))
        return dict(package=p["name"], version=p["version"], source=kind,
                    source_sha256=digest(source.encode()), features=features[key],
                    route=paths[key])

    runtimes = [describe(k) for k in paths if packages[k]["name"] == "asupersync"]
    codecs = [describe(k) for k in paths if packages[k]["name"] == "raptorq"]
    conflicts = []
    if len(runtimes) > 1:
        conflicts.append("multiple_asupersync_packages")
    if len(codecs) > 1 or (runtimes and codecs):
        conflicts.append("multiple_raptorq_sources")
    return dict(consumer=describe(root), normal_packages=len(paths), runtimes=runtimes,
                external_codecs=codecs, conflicts=conflicts)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # Never include the caller's command line in a machine-readable failure.
        raise ValueError("invalid arguments")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--scaffold-edges", action="store_true")
    parser.add_argument("--manifest-path", type=Path)
    parser.add_argument("--package")
    parser.add_argument("--target")
    parser.add_argument("--features")
    parser.add_argument("--no-default-features", action="store_true")
    args = parser.parse_args()
    if args.scaffold_edges:
        require(len(sys.argv) == 2)
        for row in scaffold_edges(metadata(ROOT / "Cargo.toml")):
            print(*row, sep="\t")
        return 0
    require(args.manifest_path and args.package and args.target and args.target != "all"
            and re.fullmatch(r"[A-Za-z0-9_.-]+", args.target))
    manifest = args.manifest_path.resolve()
    data = metadata(manifest, args.target, args.features, args.no_default_features)
    lock = Path(data["workspace_root"]) / "Cargo.lock"
    locked = digest(lock.read_bytes())
    result = inventory(data, args.package, consumer_tree(manifest, args))
    require(digest(lock.read_bytes()) == locked)
    result.update(schema="cargo-sources-v1", evidence="Static", target=args.target,
                  lock_sha256=locked,
                  status="conflict" if result["conflicts"] else "observed")
    print(json.dumps(result, sort_keys=True))
    return int(bool(result["conflicts"]))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AttributeError, KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        print(json.dumps(dict(schema="cargo-sources-v1", status="unavailable",
                              error="Check the workspace package, target, features and offline lock.")))
        sys.exit(2)
