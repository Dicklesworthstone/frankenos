"""Read locked Cargo graphs for the G0 edge check and UCR-19 source audit."""
import argparse
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]

C_BUILD_TOOLS = frozenset({
    "autotools", "bindgen", "cc", "cmake", "cxx-build", "nasm-rs", "pkg-config", "vcpkg",
})


def _is_tokio_crate(name):
    lower = name.lower().replace("_", "-")
    return (
        lower == "tokio"
        or lower.startswith("tokio-")
        or lower == "hyper"
        or lower.startswith("hyper-")
        or lower == "tower"
        or lower.startswith("tower-")
        or lower == "tonic"
        or lower.startswith("tonic-")
        or lower == "axum"
        or lower.startswith("axum-")
        or lower in ("mio", "reqwest", "warp")
    )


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


def _reject_json_constant(token):
    raise ValueError(f"non-finite JSON constant: {token!r}")


def metadata(manifest, target=None, features=None, no_defaults=False):
    options = ["metadata", "--format-version", "1"]
    if target:
        options.extend(["--filter-platform", target])
    raw = run_cargo(manifest, options, features, no_defaults)
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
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
    report, _ = _inventory_with_packages(data, consumer, tree)
    return report


def _inventory_with_packages(data, consumer, tree):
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

    def describe_detailed(key):
        base = describe(key)
        p = packages[key]
        raw_source = p["source"] or ""
        git_rev = None
        git_project = None
        if raw_source.startswith("git+"):
            url, _, rev = raw_source.partition("#")
            git_rev = rev or None
            git_project = url.partition("?")[0].rstrip("/").rpartition("/")[2].removesuffix(".git") or None
        custom_build = any("custom-build" in t["kind"] for t in p.get("targets", []))
        return dict(
            **base,
            manifest_path=p.get("manifest_path"),
            links=p.get("links"),
            custom_build=custom_build,
            git_project=git_project,
            git_rev=git_rev,
        )

    runtimes = [describe(k) for k in paths if packages[k]["name"] == "asupersync"]
    codecs = [describe(k) for k in paths if packages[k]["name"] == "raptorq"]
    storage = [describe(k) for k in paths if packages[k]["name"] == "fsqlite"
               or packages[k]["name"].startswith("fsqlite-")]
    detailed_packages = sorted(
        (describe_detailed(k) for k in paths),
        key=lambda row: (row["package"], row["version"], row["source_sha256"], row["route"]),
    )
    report = dict(consumer=describe(root), normal_packages=len(paths), runtimes=runtimes,
                  external_codecs=codecs, storage=storage, conflicts=conflicts(runtimes, codecs))
    return report, (packages, nodes, root, detailed_packages, set(paths))


def _walk_normal_and_build_graph(packages, nodes, root, normal_pkg_ids=()):
    """Walk normal and build edges (excluding dev) to find C tools, links, ring, Tokio, and build scripts."""
    root_pkg = packages[root]
    pure_blake3 = any(
        dep["name"] == "blake3"
        and dep["kind"] is None
        and dep["target"] is None
        and not dep["optional"]
        and "pure" in dep.get("features", [])
        for dep in root_pkg["dependencies"]
    )
    ways = {root: [root_pkg["name"]]}
    queue = deque([root])
    c_build_paths = []
    native_links = []
    custom_builds = []
    ring_paths = []
    tokio_paths = []
    external_crates = []
    git_revisions = {}
    untrusted_git_sources = []
    graph_packages = []

    while queue:
        pkg_id = queue.popleft()
        pkg = packages[pkg_id]
        node = nodes[pkg_id]
        name = pkg["name"]
        raw_source = pkg["source"]
        feats = sorted(node["features"])
        route = ways[pkg_id]
        src_kind = (raw_source or "path+local").partition("+")[0]
        if pkg_id not in normal_pkg_ids:
            graph_packages.append(
                dict(
                    package=name,
                    version=pkg["version"],
                    source=src_kind,
                    features=feats,
                    route=route,
                )
            )
        custom_build_targets = [t for t in pkg.get("targets", []) if "custom-build" in t["kind"]]
        if raw_source is not None:
            external_crates.append(dict(package=name, version=pkg["version"], route=route))
            if raw_source.startswith("git+"):
                url, _, rev = raw_source.partition("#")
                clean_url = url.removeprefix("git+").partition("?")[0].rstrip("/").removesuffix(".git")
                proj = clean_url.rpartition("/")[2]
                require(bool(proj and rev))
                git_revisions.setdefault(proj, set()).add(rev)
                if clean_url.lower() != f"https://github.com/dicklesworthstone/{proj.lower()}":
                    untrusted_git_sources.append(
                        dict(
                            package=name,
                            version=pkg["version"],
                            project=proj,
                            source_sha256=digest(raw_source.encode()),
                            route=route,
                        )
                    )
        if pkg.get("links"):
            build_hashes = []
            for target in custom_build_targets:
                src_path = target.get("src_path")
                if not isinstance(src_path, str) or not src_path:
                    build_hashes.append("missing")
                    continue
                try:
                    build_hashes.append(digest(Path(src_path).read_bytes()))
                except OSError:
                    build_hashes.append("unreadable")
            native_links.append(
                dict(
                    package=name,
                    version=pkg["version"],
                    links=pkg["links"],
                    source=raw_source or "path+local",
                    build_script_sha256s=build_hashes,
                    route=route,
                )
            )
        if custom_build_targets:
            src_kind = (raw_source or "path+local").partition("+")[0]
            custom_builds.append(
                dict(
                    package=name,
                    version=pkg["version"],
                    source=src_kind,
                    source_sha256=digest((raw_source or ("path+" + str(Path(pkg["manifest_path"]).resolve()))).encode()),
                    route=route,
                )
            )
        if name == "ring":
            ring_paths.append(dict(package=name, version=pkg["version"], route=route))
        if _is_tokio_crate(name):
            tokio_paths.append(dict(package=name, version=pkg["version"], route=route))

        for dep in node["deps"]:
            if all(k["kind"] == "dev" for k in dep["dep_kinds"]):
                continue
            child_id = dep["pkg"]
            child_name = packages[child_id]["name"]
            child_route = [*route, child_name]
            if child_name in C_BUILD_TOOLS and not (name == "blake3" and "pure" in feats and pure_blake3):
                c_build_paths.append(dict(tool=child_name, via=name, route=child_route))
            if child_id not in ways:
                ways[child_id] = child_route
                queue.append(child_id)

    return dict(
        resolved_packages=len(ways),
        c_build_paths=sorted(c_build_paths, key=lambda r: (r["route"], r["tool"])),
        native_links=sorted(native_links, key=lambda r: (r["route"], r["links"])),
        custom_builds=sorted(custom_builds, key=lambda r: (r["package"], r["version"], r["route"])),
        ring_paths=sorted(ring_paths, key=lambda r: r["route"]),
        tokio_paths=sorted(tokio_paths, key=lambda r: r["route"]),
        external_crates=sorted(external_crates, key=lambda r: (r["package"], r["version"], r["route"])),
        git_revisions={k: sorted(v) for k, v in sorted(git_revisions.items())},
        untrusted_git_sources=sorted(untrusted_git_sources, key=lambda r: (r["route"], r["project"])),
        graph_packages=sorted(
            graph_packages,
            key=lambda r: (r["package"], r["version"], r["source"], r["route"], r["features"]),
        ),
    )


def resolve_target_closure(manifest_path, package, target, features="", no_default_features=False):
    """Resolve one locked target closure independently with canonical per-target digest and routes (`fos-2c5ed`)."""
    import tomllib

    require(target != "all" and re.fullmatch(r"[A-Za-z0-9_.-]+", target))
    manifest_abs = Path(os.path.abspath(str(manifest_path)))
    manifest = manifest_path.resolve() if isinstance(manifest_path, Path) else Path(manifest_path).resolve()
    data = metadata(manifest, target, features, no_default_features)
    lock = Path(data["workspace_root"]) / "Cargo.lock"
    locked = lock.read_bytes()
    pinned = locked_packages(data, tomllib.loads(locked.decode()))
    ns = argparse.Namespace(
        manifest_path=manifest,
        package=package,
        target=target,
        features=features,
        no_default_features=no_default_features,
    )
    base, (packages, nodes, root, detailed_packages, normal_pkg_ids) = _inventory_with_packages(
        pinned, package, consumer_tree(manifest, ns)
    )
    build_audit = _walk_normal_and_build_graph(packages, nodes, root, normal_pkg_ids)
    require(lock.read_bytes() == locked)

    # Canonicalize local path crate identities relative to the consumer manifest directory
    # so identical trees exported to different scratch directories share bit-for-bit closure digests.
    # Never emit raw host filesystem paths in the returned report.
    canonical_packages = []
    for pkg in detailed_packages:
        pkg_clean = dict(pkg)
        mpath = pkg_clean.pop("manifest_path")
        if pkg_clean["source"] == "path":
            rel = os.path.relpath(os.path.abspath(mpath), os.path.abspath(str(manifest_abs.parent)))
            # When sibling crates are symlinked to a read-only tree in a scratch copy, fall back to
            # crate name + version when relpath climbs above the scratch tree.
            rel_norm = rel.replace("\\", "/")
            if rel_norm.count("../") > 4:
                rel_norm = f"crate:{pkg_clean['package']}@{pkg_clean['version']}"
            pkg_clean["canonical_source_sha256"] = digest(f"workspace+{rel_norm}".encode())
        else:
            pkg_clean["canonical_source_sha256"] = pkg_clean["source_sha256"]
        canonical_packages.append(pkg_clean)

    digest_payload = {
        "target": target,
        "consumer": package,
        "normal_packages": [
            [
                p["package"],
                p["version"],
                p["source"],
                p["canonical_source_sha256"],
                p["checksum"],
                p["features"],
                p["route"],
                p["links"],
                p["custom_build"],
            ]
            for p in canonical_packages
        ],
        "c_build_paths": build_audit["c_build_paths"],
        "native_links": build_audit["native_links"],
        "custom_builds": [
            [r["package"], r["version"], r["source"], r["route"]]
            for r in build_audit["custom_builds"]
        ],
        "ring_paths": build_audit["ring_paths"],
        "tokio_paths": build_audit["tokio_paths"],
        "external_crates": build_audit["external_crates"],
        "git_revisions": build_audit["git_revisions"],
        "untrusted_git_sources": build_audit["untrusted_git_sources"],
        "graph_packages": [
            [r["package"], r["version"], r["source"], r["features"], r["route"]]
            for r in build_audit["graph_packages"]
        ],
    }
    closure_sha256 = digest(json.dumps(digest_payload, sort_keys=True, separators=(",", ":")).encode())

    return dict(
        schema="cargo-target-closure-v1",
        evidence="Static",
        status="conflict" if base["conflicts"] else "observed",
        target=target,
        default_features_requested=not no_default_features,
        requested_features=sorted(f for f in features.split(",") if f) if features else [],
        lock_sha256=digest(locked),
        closure_sha256=closure_sha256,
        **base,
        packages=canonical_packages,
        build_audit=build_audit,
    )


def resolve_dual_arch_closures(
    manifest_path,
    package,
    targets,
    *,
    target_features=None,
    no_default_features=False,
):
    """Resolve closures independently for every requested architecture target (never merging targets)."""
    require(len(targets) >= 2 and len(targets) == len(set(targets)))
    feat_map = target_features or {}
    results = {}
    unavailable = []
    for target in targets:
        try:
            results[target] = resolve_target_closure(
                manifest_path,
                package,
                target,
                features=feat_map.get(target, ""),
                no_default_features=no_default_features,
            )
        except PROBE_ERRORS:
            unavailable.append(target)
            results[target] = dict(schema="cargo-target-closure-v1", status="unavailable", target=target)
    any_conflict = any(r.get("status") == "conflict" for r in results.values())
    status = "conflict" if any_conflict else "unavailable" if unavailable else "observed"
    return dict(
        schema="cargo-dual-arch-closure-v1",
        evidence="Static",
        status=status,
        package=package,
        targets=list(targets),
        unavailable=unavailable,
        closures=results,
    )


def diff_dual_arch_closures(expected, observed):
    """Compare two dual-arch closure snapshots per target; attribute changed target, digest, and dependency path."""
    exp_map = expected.get("closures", {})
    obs_map = observed.get("closures", {})
    all_targets = sorted(set(exp_map.keys()) | set(obs_map.keys()))
    unchanged_targets = []
    changed_targets = []
    missing_targets = []
    divergences = []

    for target in all_targets:
        exp = exp_map.get(target)
        obs = obs_map.get(target)
        if exp is None or obs is None or exp.get("status") == "unavailable" or obs.get("status") == "unavailable":
            missing_targets.append(target)
            divergences.append(
                dict(
                    code="UnavailableTargetClosure",
                    target=target,
                    expected_digest=exp.get("closure_sha256") if isinstance(exp, dict) else None,
                    observed_digest=obs.get("closure_sha256") if isinstance(obs, dict) else None,
                    changed_nodes=[],
                )
            )
            continue
        if exp["closure_sha256"] == obs["closure_sha256"]:
            unchanged_targets.append(target)
            continue

        changed_targets.append(target)
        exp_pkgs = {
            (p["package"], p["version"], p.get("canonical_source_sha256", p["source_sha256"])): p
            for p in exp.get("packages", [])
        }
        obs_pkgs = {
            (p["package"], p["version"], p.get("canonical_source_sha256", p["source_sha256"])): p
            for p in obs.get("packages", [])
        }
        changed_nodes = []
        for key in sorted(set(exp_pkgs.keys()) | set(obs_pkgs.keys())):
            ep = exp_pkgs.get(key)
            op = obs_pkgs.get(key)
            if ep is None and op is not None:
                changed_nodes.append(
                    dict(
                        package=op["package"],
                        version=op["version"],
                        change_kind="package_added",
                        dependency_path=op["route"],
                        dependency_path_str=" -> ".join(op["route"]),
                        expected_features=[],
                        observed_features=op["features"],
                        added_features=op["features"],
                        removed_features=[],
                    )
                )
            elif op is None and ep is not None:
                changed_nodes.append(
                    dict(
                        package=ep["package"],
                        version=ep["version"],
                        change_kind="package_removed",
                        dependency_path=ep["route"],
                        dependency_path_str=" -> ".join(ep["route"]),
                        expected_features=ep["features"],
                        observed_features=[],
                        added_features=[],
                        removed_features=ep["features"],
                    )
                )
            elif ep is not None and op is not None:
                ef = ep["features"]
                of = op["features"]
                if ef != of or ep["route"] != op["route"] or ep["links"] != op["links"]:
                    added = sorted(set(of) - set(ef))
                    removed = sorted(set(ef) - set(of))
                    changed_nodes.append(
                        dict(
                            package=op["package"],
                            version=op["version"],
                            change_kind="feature_set_changed" if ef != of else "route_or_metadata_changed",
                            dependency_path=op["route"],
                            dependency_path_str=" -> ".join(op["route"]),
                            expected_features=ef,
                            observed_features=of,
                            added_features=added,
                            removed_features=removed,
                        )
                    )
        # Also attribute build-dependency and proc-macro changes excluded from `normal_packages`.
        normal_pkg_versions = {
            (p["package"], p["version"])
            for p in (*exp.get("packages", []), *obs.get("packages", []))
        }
        exp_graph = {
            (p["package"], p["version"], p["source"]): p
            for p in exp.get("build_audit", {}).get("graph_packages", [])
            if (p["package"], p["version"]) not in normal_pkg_versions
        }
        obs_graph = {
            (p["package"], p["version"], p["source"]): p
            for p in obs.get("build_audit", {}).get("graph_packages", [])
            if (p["package"], p["version"]) not in normal_pkg_versions
        }
        for gkey in sorted(set(exp_graph.keys()) | set(obs_graph.keys())):
            eg = exp_graph.get(gkey)
            og = obs_graph.get(gkey)
            if eg is None and og is not None:
                changed_nodes.append(
                    dict(
                        package=og["package"],
                        version=og["version"],
                        change_kind="build_or_proc_package_added",
                        dependency_path=og["route"],
                        dependency_path_str=" -> ".join(og["route"]),
                        expected_features=[],
                        observed_features=og["features"],
                        added_features=og["features"],
                        removed_features=[],
                    )
                )
            elif og is None and eg is not None:
                changed_nodes.append(
                    dict(
                        package=eg["package"],
                        version=eg["version"],
                        change_kind="build_or_proc_package_removed",
                        dependency_path=eg["route"],
                        dependency_path_str=" -> ".join(eg["route"]),
                        expected_features=eg["features"],
                        observed_features=[],
                        added_features=[],
                        removed_features=eg["features"],
                    )
                )
            elif eg is not None and og is not None and (eg["features"] != og["features"] or eg["route"] != og["route"]):
                ef = eg["features"]
                of = og["features"]
                changed_nodes.append(
                    dict(
                        package=og["package"],
                        version=og["version"],
                        change_kind="build_or_proc_feature_set_changed" if ef != of else "build_or_proc_route_changed",
                        dependency_path=og["route"],
                        dependency_path_str=" -> ".join(og["route"]),
                        expected_features=ef,
                        observed_features=of,
                        added_features=sorted(set(of) - set(ef)),
                        removed_features=sorted(set(ef) - set(of)),
                    )
                )
        divergences.append(
            dict(
                code="ArchClosureDrift",
                target=target,
                expected_digest=exp["closure_sha256"],
                observed_digest=obs["closure_sha256"],
                changed_nodes=changed_nodes,
            )
        )

    status = (
        "drift"
        if changed_targets
        else "unavailable"
        if (missing_targets or not all_targets)
        else "matched"
    )
    return dict(
        schema="cargo-dual-arch-diff-v1",
        status=status,
        unchanged_targets=unchanged_targets,
        changed_targets=changed_targets,
        missing_targets=missing_targets,
        divergences=divergences,
    )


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
    parser.add_argument("--dual-arch", action="store_true",
                        help="resolve per-target closures independently for two or more --target triples")
    parser.add_argument("--target-features", action="append", default=[],
                        help="TARGET=FEAT1,FEAT2 per-target feature override for --dual-arch")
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
    if args.dual_arch:
        require(len(args.manifest_path) == 1 and len(args.package) == 1 and not args.member)
        require(len(args.target) >= 2 and len(args.target) == len(set(args.target)))
        for t in args.target:
            require(t != "all" and re.fullmatch(r"[A-Za-z0-9_.-]+", t))
        args.manifest_path = args.manifest_path[0]
        args.package = args.package[0]
        require(bool(args.package) and all(value.strip() for value in args.features))
        base_feats = ",".join(args.features)
        per_target = {t: base_feats for t in args.target}
        for spec in args.target_features:
            tgt, sep, feats = spec.partition("=")
            require(sep == "=" and tgt in per_target and feats.strip() != "")
            per_target[tgt] = f"{per_target[tgt]},{feats}" if per_target[tgt] else feats
        args.per_target_features = per_target
        return args
    require(not args.target_features)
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
    if args.dual_arch:
        result = resolve_dual_arch_closures(
            args.manifest_path,
            args.package,
            args.target,
            target_features=args.per_target_features,
            no_default_features=args.no_default_features,
        )
        print(json.dumps(result, sort_keys=True))
        return {"observed": 0, "conflict": 1, "unavailable": 2}[result["status"]]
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
