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
    # The limit ends a Cargo that hangs. A call takes about a second, but a full machine can hold one up for long, and
    # the gate's own tests would take a late answer for a wrong one.
    result = subprocess.run(["cargo", *options, "--locked", "--offline",
                             "--manifest-path", str(manifest)],
                            cwd=manifest.parent, capture_output=True, check=True, timeout=600)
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


def locked_packages(data, lock):
    """Join by Cargo source, never by the short label emitted by cargo tree."""
    require(lock["version"] in (3, 4))
    pins = {}
    for row in lock["package"]:
        key = (row["name"], row["version"], row.get("source"))
        require(key not in pins)
        pins[key] = row
    packages = []
    for package in data["packages"]:
        source = package["source"]
        pin = pins.get((package["name"], package["version"], source))
        require(pin is not None)
        checksum = pin.get("checksum")
        if source and source.startswith(("registry+", "sparse+")):
            require(isinstance(checksum, str) and re.fullmatch("[a-f0-9]{64}", checksum))
        else:
            require(checksum is None)
        packages.append(dict(package, checksum=checksum))
    return dict(data, packages=packages)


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


def check_required_edges(package, node, packages, selected, seen):
    # Even a platform-filtered resolve node can list mutually exclusive cfg
    # rules for the same dependency. Cargo tree selects the active rules.
    enabled = set()
    for name in selected:
        for value in package["features"][name]:
            if value.startswith("dep:"):
                enabled.add(value[4:])
            elif "/" in value and "?/" not in value:
                enabled.add(value.partition("/")[0])
    for decl in package["dependencies"]:
        if decl["kind"] is not None or decl["target"] is not None:
            continue
        alias = decl["rename"]
        if decl["optional"] and (alias or decl["name"]) not in enabled:
            continue
        candidates = []
        for dep in node["deps"]:
            child = packages[dep["pkg"]]
            if child["name"] != decl["name"] or not any(
                    k["kind"] is None and k["target"] is None for k in dep["dep_kinds"]):
                continue
            # An unrenamed library can coexist with a renamed older release.
            # Its Cargo extern name can also differ from the package name.
            names = [alias] if alias else [
                t["name"] for t in child["targets"]
                if {"lib", "rlib", "dylib", "proc-macro"}.intersection(t["kind"])]
            if any(name.replace("-", "_") == dep["name"] for name in names):
                candidates.append(dep["pkg"])
        require(len(candidates) == 1)
        child = packages[candidates[0]]
        if any("proc-macro" in target["kind"] for target in child["targets"]):
            continue
        require((package["id"], child["id"]) in seen)


def conflicts(runtimes, codecs):
    found = []
    if len(runtimes) > 1:
        found.append("multiple_asupersync_packages")
    if len(codecs) > 1 or (runtimes and codecs):
        found.append("multiple_raptorq_sources")
    return found


def inventory(data, consumer, tree):
    packages, nodes, members = graph(data)
    roots = [key for key in members if packages[key]["name"] == consumer]
    require(len(roots) == 1)
    root = roots[0]
    stack, paths, features, seen = [], {}, {}, set()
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
            require(parent is not None)
            candidates = [d for d in nodes[parent]["deps"]
                          if any(k["kind"] is None for k in d["dep_kinds"])
                          and matches(packages[d["pkg"]], label)]
            require(len(candidates) == 1)
            key = candidates[0]["pkg"]
            require(key not in stack and (parent, key) not in seen)
            seen.add((parent, key))
            route = paths[parent] + [candidates[0]["name"]]
        selected = sorted(enabled.split(",")) if enabled else []
        require(not repeated or key in paths)
        require(len(selected) == len(set(selected)) and set(selected) <= set(nodes[key]["features"]))
        require(features.setdefault(key, selected) == selected)
        if key not in paths or len(route) < len(paths[key]):
            paths[key] = route
        # A collapsed subtree has already been printed elsewhere.
        stack.append(None if repeated else key)
    require(root in paths)
    for key in paths:
        check_required_edges(packages[key], nodes[key], packages, features[key], seen)

    def describe(key):
        p = packages[key]
        source = p["source"]
        if source is None:
            # Relative paths collide across workspaces. Only the digest leaves
            # the probe, including for paths outside the consumer's checkout.
            source = "path+" + str(Path(p["manifest_path"]).resolve())
        kind = source.partition("+")[0]
        require(kind in ("path", "git", "registry", "sparse"))
        return dict(package=p["name"], version=p["version"], source=kind, checksum=p["checksum"],
                    source_sha256=digest(source.encode()), features=features[key],
                    route=paths[key])

    runtimes = [describe(k) for k in paths if packages[k]["name"] == "asupersync"]
    codecs = [describe(k) for k in paths if packages[k]["name"] == "raptorq"]
    storage = [describe(k) for k in paths if packages[k]["name"] == "fsqlite"
               or packages[k]["name"].startswith("fsqlite-")]
    return dict(consumer=describe(root), normal_packages=len(paths), runtimes=runtimes,
                external_codecs=codecs, storage=storage, conflicts=conflicts(runtimes, codecs))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # Never include the caller's command line in a machine-readable failure.
        raise ValueError("invalid arguments")


class Member(argparse.Action):
    """Keep the selection order since first_conflict is a one-based position."""

    def __call__(self, parser, namespace, values, option_string=None):
        require(len(values) in (2, 3) and all(value.strip() for value in values))
        manifest, package, *features = values
        namespace.member.append(argparse.Namespace(
            manifest_path=Path(manifest), package=package, features=",".join(features),
            no_default_features=option_string == "--member-no-default-features"))


def parse_args(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--scaffold-edges", action="store_true")
    parser.add_argument("--manifest-path", type=Path, action="append", default=[])
    parser.add_argument("--package", action="append", default=[])
    parser.add_argument("--target", action="append", default=[])
    parser.add_argument("--features", action="append", default=[])
    parser.add_argument("--no-default-features", action="store_true")
    parser.add_argument("--member", "--member-no-default-features", action=Member, nargs="+",
                        default=[], metavar="ARG",
                        help="repeat MANIFEST PACKAGE [FEATURES] in comparison order. "
                             "Use --member-no-default-features to omit defaults for one consumer")
    args = parser.parse_args(argv)
    if args.scaffold_edges:
        require(len(argv) == 1)
        return args
    require(len(args.target) == 1)
    args.target = args.target[0]
    require(args.target != "all" and re.fullmatch(r"[A-Za-z0-9_.-]+", args.target))
    if args.member:
        require(len(args.member) >= 2 and not (args.manifest_path or args.package or args.features))
        for member in args.member:
            member.target = args.target
            member.no_default_features |= args.no_default_features
        return args
    # Cargo accumulates repeated feature lists. Keeping just the last one
    # can hide a second runtime.
    require(len(args.manifest_path) == len(args.package) == 1)
    args.manifest_path = args.manifest_path[0]
    args.package = args.package[0]
    require(args.package and all(value.strip() for value in args.features))
    args.features = ",".join(args.features)
    return args


def probe(args):
    import tomllib
    manifest = args.manifest_path.resolve()
    data = metadata(manifest, args.target, args.features, args.no_default_features)
    lock = Path(data["workspace_root"]) / "Cargo.lock"
    locked = lock.read_bytes()
    pinned = locked_packages(data, tomllib.loads(locked.decode()))
    result = inventory(pinned, args.package, consumer_tree(manifest, args))
    require(lock.read_bytes() == locked)
    result.update(schema="cargo-sources-v1", evidence="Static", target=args.target,
                  default_features_requested=not args.no_default_features,
                  lock_sha256=digest(locked),
                  status="conflict" if result["conflicts"] else "observed")
    return result, lock


PROBE_ERRORS = (AttributeError, ImportError, KeyError, TypeError, ValueError, OSError,
                subprocess.SubprocessError)


def compare(target, members):
    def identity(p):
        return p["package"], p["version"], p["source_sha256"], p["checksum"]

    consumers, runtimes, codecs = set(), set(), set()
    missing, repeated = [], []
    first = None
    rows = []
    for i, member in enumerate(members, 1):
        if member is None:
            missing.append(i)
            rows.append(dict(index=i, status="unavailable"))
            continue
        rows.append(dict(index=i, **member))
        require(member["target"] == target)
        key = identity(member["consumer"])
        if key in consumers:
            repeated.append(i)
        consumers.add(key)
        runtimes.update(map(identity, member["runtimes"]))
        codecs.update(map(identity, member["external_codecs"]))
        if first is None and conflicts(runtimes, codecs):
            first = i
    found = conflicts(runtimes, codecs)
    incomplete = missing or repeated or not runtimes or len(consumers) < 2
    status = "conflict" if found else "unavailable" if incomplete else "observed"
    return dict(schema="cargo-comparison-v1", evidence="Static", status=status, target=target,
                expected=len(rows), observed=len(rows) - len(missing), unavailable=missing,
                duplicates=repeated, runtime_sources=len(runtimes), external_sources=len(codecs),
                conflicts=found, first_conflict=first, members=rows)


def compare_consumers(args):
    # Never accept precomputed reports. Probe each selection with Cargo and
    # recheck earlier pins after the last tree has been resolved.
    probes = []
    for member in args.member:
        try:
            probes.append(probe(member))
        except PROBE_ERRORS:
            probes.append((None, None))
    members = []
    for report, lock in probes:
        try:
            if lock and digest(lock.read_bytes()) != report["lock_sha256"]:
                report = None
        except OSError:
            report = None
        members.append(report)
    return compare(args.target, members)


def main():
    args = parse_args(sys.argv[1:])
    if args.scaffold_edges:
        for row in scaffold_edges(metadata(ROOT / "Cargo.toml")):
            print(*row, sep="\t")
        return 0
    result = compare_consumers(args) if args.member else probe(args)[0]
    print(json.dumps(result, sort_keys=True))
    return {"observed": 0, "conflict": 1, "unavailable": 2}[result["status"]]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PROBE_ERRORS:
        print(json.dumps(dict(schema="cargo-sources-v1", status="unavailable",
                              error="Check the workspace package, target, features and offline lock.")))
        sys.exit(2)
