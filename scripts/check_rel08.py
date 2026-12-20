#!/usr/bin/env python3
"""REL.08 G3 (fos-rke9l: fos-hv4, fos-v6r, fos-285) Nerve reference generator & manual example gate.

Implements plan §23.4 and §31.7:
  - Parses real `.nerve` interface definitions (e.g. `nerve/lease.nerve`) and generates
    deterministic agent/human command references (`fos <noun> <method> --<arg> ...`).
  - Detects reference syntax drift whenever a versioned Nerve argument changes while old
    documentation is retained (`fos-hv4` -> `ReferenceSyntaxDrift`).
  - Enforces §23.4 intent-correction rules: unique edit-distance-1 correction with warning
    ONLY for public local R0 discovery commands; never corrects R1+/write/authority flags
    and rejects any typo alias colliding with a real command (`AliasCollision`).
  - Executes manual examples in an isolated temporary profile directory via real subprocesses
    and fails closed on any renamed/stale option, reporting the exact stale instruction and
    actual exit status (`fos-v6r` -> `StaleManualExample`).
  - Strict C5 three-state verdicts: `passed` (0), `failed` (1), `did-not-run` (2).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import secrets
import select
import shlex
import subprocess
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

CANONICAL_TOP_LEVEL_NOUNS: frozenset[str] = frozenset({
    "zone", "graft", "image", "session", "agent", "swarm", "mux", "pane",
    "mission", "mail", "lease", "slot", "workspace", "budget", "approve",
    "warden", "audit", "secret", "mediation", "attest", "situation", "verify",
    "atlas", "witness", "depot", "update", "config", "net", "device", "run",
    "git", "pool", "debug", "console", "wait", "explain", "trace", "metrics",
    "crash", "transfer", "memory", "skill", "connector", "mcp", "doctor",
    "capabilities", "robot-docs",
})

_INTERFACE_RE = re.compile(r"^\s*interface\s+([a-zA-Z0-9_.]+)@(\d+)\s*;", re.MULTILINE)
_SERVICE_RE = re.compile(r"^\s*service\s+([A-Za-z0-9_]+)\s*\{", re.MULTILINE)
_METHOD_RE = re.compile(
    r"method\s+([a-zA-Z0-9_]+)\s*\(([^)]*)\)\s*->\s*([^{]+?)\s*\{([^}]*)\}",
    re.DOTALL,
)
_EFFECT_RE = re.compile(r"\beffect\s+(R[0-3])\s*;")
_TIER_RE = re.compile(r"\btier\s+([a-zA-Z0-9_]+)\s*;")


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _strict_json_loads(raw: str | bytes) -> Any:
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw

    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {token!r}")

    return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)


def sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _kebab(name: str) -> str:
    return name.strip().replace("_", "-")


def _split_params(raw_params: str) -> list[dict[str, Any]]:
    params: list[dict[str, Any]] = []
    if not raw_params.strip():
        return params
    # Split on commas outside angle brackets `<...>`.
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in raw_params:
        if ch == "<":
            depth += 1
            cur.append(ch)
        elif ch == ">":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        tail = "".join(cur).strip()
        if tail:
            parts.append(tail)

    for item in parts:
        if ":" not in item:
            raise ValueError(f"malformed Nerve parameter: {item!r}")
        name_part, type_part = item.split(":", 1)
        pname = name_part.strip()
        default_val: str | None = None
        if "=" in type_part:
            t_str, d_str = type_part.split("=", 1)
            ptype = t_str.strip()
            default_val = d_str.strip()
        else:
            ptype = type_part.strip()
        optional = ptype.startswith("Option<") or default_val is not None
        params.append({
            "name": pname,
            "flag": f"--{_kebab(pname)}",
            "type": ptype,
            "optional": optional,
            "default": default_val,
        })
    return params


def parse_nerve_text(text: str, source_name: str = "inline.nerve") -> dict[str, Any]:
    iface_m = _INTERFACE_RE.search(text)
    if not iface_m:
        raise ValueError(f"{source_name}: missing `interface <ns>@<ver>;` header")
    interface_name = iface_m.group(1)
    version = int(iface_m.group(2))
    noun = interface_name.split(".")[-1]
    if noun not in CANONICAL_TOP_LEVEL_NOUNS:
        raise ValueError(f"{source_name}: top-level noun {noun!r} not in §23.4 registry")

    svc_m = _SERVICE_RE.search(text)
    if not svc_m:
        raise ValueError(f"{source_name}: missing `service <Name>` block")
    service_name = svc_m.group(1)

    methods: list[dict[str, Any]] = []
    for m in _METHOD_RE.finditer(text):
        mname = m.group(1).strip()
        params = _split_params(m.group(2))
        ret_type = m.group(3).strip()
        body = m.group(4)
        eff_m = _EFFECT_RE.search(body)
        if not eff_m:
            raise ValueError(f"{source_name}: method `{mname}` missing `effect R0..R3;`")
        effect = eff_m.group(1)
        has_idem = "idempotency key;" in body
        has_dry_run = "dry_run;" in body
        tier_m = _TIER_RE.search(body)
        tier = tier_m.group(1) if tier_m else "core"

        flags = [p["flag"] for p in params]
        if has_idem:
            flags.append("--idempotency-key")
        if has_dry_run:
            flags.append("--dry-run")
        flags.append("--format")

        synopsis_parts = ["fos", noun, _kebab(mname)]
        for p in params:
            tok = f"{p['flag']} <{p['type']}>"
            synopsis_parts.append(f"[{tok}]" if p["optional"] else tok)
        if has_idem:
            synopsis_parts.append("[--idempotency-key <Key>]")
        if has_dry_run:
            synopsis_parts.append("[--dry-run]")
        synopsis_parts.append("[--format toon|json|human]")

        methods.append({
            "method": mname,
            "subcommand": _kebab(mname),
            "command": f"fos {noun} {_kebab(mname)}",
            "effect": effect,
            "tier": tier,
            "idempotency": has_idem,
            "dry_run": has_dry_run,
            "return_type": ret_type,
            "params": params,
            "flags": sorted(set(flags)),
            "synopsis": " ".join(synopsis_parts),
        })

    if not methods:
        raise ValueError(f"{source_name}: service `{service_name}` has no methods")

    seen_subcmds: set[str] = set()
    for m in methods:
        if m["subcommand"] in seen_subcmds:
            raise ValueError(f"{source_name}: duplicate method subcommand `{m['subcommand']}`")
        seen_subcmds.add(m["subcommand"])
    methods.sort(key=lambda item: item["subcommand"])
    return {
        "schema": "fos.rel08.nerve_ref.v1",
        "source": source_name,
        "interface": interface_name,
        "version": version,
        "noun": noun,
        "service": service_name,
        "methods": methods,
    }


def render_command_reference(parsed: dict[str, Any]) -> dict[str, Any]:
    lines = [
        f"# `fos {parsed['noun']}` Reference ({parsed['interface']}@{parsed['version']})",
        "",
        f"Generated deterministically from `{parsed['source']}`.",
        "",
    ]
    method_index: dict[str, dict[str, Any]] = {}
    for m in parsed["methods"]:
        lines.append(f"## `{m['command']}`")
        lines.append(f"- Effect: `{m['effect']}` | Tier: `{m['tier']}` | Returns: `{m['return_type']}`")
        lines.append(f"- Synopsis: `{m['synopsis']}`")
        lines.append(f"- Flags: `{', '.join(m['flags'])}`")
        defaults = {p["flag"]: p["default"] for p in m["params"] if p["default"] is not None}
        for flag, default in defaults.items():
            lines.append(f"- `{flag}` defaults to `{default}`")
        lines.append("")
        method_index[m["subcommand"]] = {
            "command": m["command"],
            "effect": m["effect"],
            "flags": m["flags"],
            "required_flags": sorted(p["flag"] for p in m["params"] if not p["optional"]),
            "defaults": defaults,
            "synopsis": m["synopsis"],
        }
    markdown = "\n".join(lines)
    return {
        "interface": parsed["interface"],
        "version": parsed["version"],
        "noun": parsed["noun"],
        "methods": method_index,
        "markdown": markdown,
        "reference_digest": sha256_text(markdown),
    }


def verify_reference_matches_nerve(
    nerve_text: str,
    documented_reference: dict[str, Any],
    source_name: str = "nerve/lease.nerve",
) -> dict[str, Any]:
    """Compare live Nerve definition against documented reference (`fos-hv4`)."""
    parsed = parse_nerve_text(nerve_text, source_name)
    regenerated = render_command_reference(parsed)

    if not isinstance(documented_reference, dict):
        return {
            "status": "failed",
            "code": "ReferenceSyntaxDrift",
            "interface": f"{regenerated['interface']}@{regenerated['version']}",
            "expected_digest": regenerated["reference_digest"],
            "documented_digest": None,
            "drifts": [{"kind": "MalformedReference"}],
        }

    drifts: list[dict[str, Any]] = []
    for field in ("interface", "noun"):
        if documented_reference.get(field) != regenerated[field]:
            drifts.append({"kind": "BindingMismatch", "field": field})
    doc_ver = documented_reference.get("version")
    if type(doc_ver) is not int or doc_ver != regenerated["version"]:
        drifts.append({
            "kind": "VersionMismatch",
            "expected": regenerated["version"],
            "documented": doc_ver,
        })

    doc_methods = documented_reference.get("methods")
    if not isinstance(doc_methods, dict):
        return {
            "status": "failed",
            "code": "ReferenceSyntaxDrift",
            "interface": f"{regenerated['interface']}@{regenerated['version']}",
            "expected_digest": regenerated["reference_digest"],
            "documented_digest": documented_reference.get("reference_digest"),
            "drifts": drifts + [{"kind": "MalformedMethods"}],
        }
    for subcmd, expected in regenerated["methods"].items():
        doc_m = doc_methods.get(subcmd)
        if not isinstance(doc_m, dict):
            drifts.append({
                "kind": "MissingMethodDoc",
                "command": expected["command"],
            })
            continue
        raw_doc_flags = doc_m.get("flags")
        if not isinstance(raw_doc_flags, list) or not all(isinstance(f, str) for f in raw_doc_flags):
            drifts.append({
                "kind": "ReferenceSyntaxDrift",
                "interface": f"{regenerated['interface']}@{regenerated['version']}",
                "command": expected["command"],
                "detail": "documented flags must be a list of strings",
            })
            continue
        exp_flags = set(expected["flags"])
        doc_flags = set(raw_doc_flags)
        missing_in_doc = sorted(exp_flags - doc_flags)
        stale_in_doc = sorted(doc_flags - exp_flags)
        if (missing_in_doc or stale_in_doc or doc_m.get("synopsis") != expected["synopsis"]
                or doc_m.get("defaults") != expected["defaults"]):
            drifts.append({
                "kind": "ReferenceSyntaxDrift",
                "interface": f"{regenerated['interface']}@{regenerated['version']}",
                "command": expected["command"],
                "missing_documented_flags": missing_in_doc,
                "stale_documented_flags": stale_in_doc,
                "expected_synopsis": expected["synopsis"],
                "documented_synopsis": doc_m.get("synopsis"),
            })

    extra_doc_methods = sorted(set(doc_methods.keys()) - set(regenerated["methods"].keys()))
    for subcmd in extra_doc_methods:
        drifts.append({
            "kind": "StaleMethodDoc",
            "command": f"fos {regenerated['noun']} {subcmd}",
        })

    if (drifts or documented_reference.get("reference_digest") != regenerated["reference_digest"]
            or documented_reference.get("markdown") != regenerated["markdown"]
            or doc_methods != regenerated["methods"]):
        return {
            "status": "failed",
            "code": "ReferenceSyntaxDrift",
            "interface": f"{regenerated['interface']}@{regenerated['version']}",
            "expected_digest": regenerated["reference_digest"],
            "documented_digest": documented_reference.get("reference_digest"),
            "drifts": drifts,
        }
    return {
        "status": "passed",
        "code": "ReferenceInSync",
        "interface": f"{regenerated['interface']}@{regenerated['version']}",
        "reference_digest": regenerated["reference_digest"],
        "methods_verified": len(regenerated["methods"]),
    }


def check_generated_reference(binary: Path, source: Path, directory: Path | None, rename: bool) -> dict[str, Any]:
    """Check published bytes, the compiler output and the independently parsed source."""
    text = source.read_text(encoding="utf-8")
    parsed = parse_nerve_text(text, source.name)
    expected = render_command_reference(parsed)
    scratch = Path(tempfile.mkdtemp(prefix="rel08-ref-"))
    fresh = scratch / "bundle"

    def compile_bundle(src: Path, dest: Path) -> None:
        proc = subprocess.run([str(binary), "generate", str(src), "--out", str(dest)],
                              capture_output=True, timeout=20, check=False)
        if proc.returncode or _strict_json_loads(proc.stdout).get("status") != "passed":
            raise ValueError("Nerve compiler rejected the input")

    compile_bundle(source, fresh)
    published = directory if directory is not None else fresh
    if not published.is_dir():
        return {"status": "did-not-run", "code": "MissingBundle"}
    inventory = subprocess.run([str(binary), "verify-bundle", "--dir", str(published)],
                               capture_output=True, timeout=20, check=False)
    if inventory.returncode or _strict_json_loads(inventory.stdout).get("status") != "passed":
        return {"status": "failed", "code": "InvalidBundle"}
    if rename:
        changed = text.replace("rel_path: RelPath", "subtree_path: RelPath", 1)
        if changed == text:
            return {"status": "failed", "code": "MissingMutationTarget"}
        altered = scratch / "changed.nerve"
        altered.write_text(changed, encoding="utf-8")
        fresh = scratch / "changed"
        compile_bundle(altered, fresh)
        parsed = parse_nerve_text(changed, source.name)
        text = changed

    def inspect_bundle(dirname: Path, contract: dict[str, Any]) -> str:
        md = (dirname / "reference.md").read_text(encoding="utf-8")
        cli = _strict_json_loads((dirname / "cli_surface.json").read_bytes())
        rows = cli["commands"]
        signatures = [line[1:-1] for line in md.splitlines() if line.startswith("`fos ") and line.endswith("`")]
        methods = contract["methods"]
        version = f"{contract['interface']}@{contract['version']}"
        if (not rows or cli["interface"] != version or len(rows) != len(methods)
                or sorted(signatures) != sorted(m["synopsis"] for m in methods)):
            raise ValueError("command count, version or synopsis mismatch")
        for method, row in zip(methods, sorted(rows, key=lambda r: r["command"]), strict=True):
            flags = [p["flag"] for p in row["flags"]]
            schema = row["schema"]
            params = [{k: p[k] for k in ("name", "type", "optional", "default")} for p in schema["params"]]
            expected_params = [{k: p[k] for k in ("name", "type", "optional", "default")} for p in method["params"]]
            if (schema["interface"] != version or schema["service"] != contract["service"]
                    or schema["method"] != method["method"] or schema["effect"] != method["effect"]
                    or schema["idempotency_key"] != method["idempotency"] or schema["dry_run"] != method["dry_run"]
                    or schema["tier"] != method["tier"] or params != expected_params):
                raise ValueError("machine schema differs from Nerve")
            heading = f"### `{method['method']}` (`{method['effect']}`)\n"
            if md.count(heading) != 1:
                raise ValueError("missing or duplicate method heading")
            section = md.partition(heading)[2].split("\n### ", 1)[0]
            for param, flag, wire in zip(method["params"], row["flags"][:len(params)], schema["params"], strict=True):
                line = f"  - `{param['name']}` uses `{param['type']}` (`{wire['wire_encoding']}`)"
                if param["default"] is not None:
                    line += f", default `{param['default']}`"
                if (line not in section.splitlines() or flag["name"] != param["name"]
                        or flag["flag"] != param["flag"] or flag["nerve_type"] != param["type"]
                        or flag["wire_encoding"] != wire["wire_encoding"] or flag["optional"] != param["optional"]):
                    raise ValueError("incorrect flag or parameter documentation")
            if (row["command"] != method["command"] or row["effect"] != method["effect"]
                    or sorted([*flags, "--format"]) != method["flags"]
                    or row["schema"]["returns"] != method["return_type"]
                    or sorted(p["flag"] for p in row["flags"] if not p["optional"])
                    != sorted(p["flag"] for p in method["params"] if not p["optional"])):
                raise ValueError("inconsistent machine command")
        return sha256_text(md)

    live_digest = inspect_bundle(fresh, parsed)
    drift = verify_reference_matches_nerve(text, expected, source.name)
    for name in ("reference.md", "cli_surface.json", "manifest.json"):
        if not (published / name).is_file():
            raise ValueError(f"published reference bundle missing {name}")
    unequal = [name for name in ("reference.md", "cli_surface.json", "manifest.json")
               if (published / name).read_bytes() != (fresh / name).read_bytes()]
    if unequal or drift["status"] != "passed":
        return {"status": "failed", "code": "ReferenceSyntaxDrift", "different": unequal,
                "drifts": drift.get("drifts", []), "expected_digest": live_digest,
                "documented_digest": sha256_text((published / "reference.md").read_text(encoding="utf-8"))}
    return dict(drift, reference_digest=live_digest)


def _edit_distance_one(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    short, long = (a, b) if len(a) < len(b) else (b, a)
    i = j = diffs = 0
    while i < len(short) and j < len(long):
        if short[i] == long[j]:
            i += 1
            j += 1
        else:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
    return True


def check_typo_alias_policy(
    reference: dict[str, Any],
    candidate_aliases: dict[str, str],
) -> dict[str, Any]:
    """Enforce §23.4 intent-correction and alias-collision rules (`fos-v6r`)."""
    methods = reference["methods"]
    real_subcommands = set(methods.keys())
    errors: list[dict[str, Any]] = []
    admitted: dict[str, str] = {}
    for alias, target in sorted(candidate_aliases.items()):
        if alias in real_subcommands:
            errors.append({"code": "AliasCollision", "alias": alias, "target": target})
            continue
        if target not in methods:
            errors.append({"code": "UnknownAliasTarget", "alias": alias, "target": target})
            continue
        if methods[target]["effect"] != "R0":
            errors.append({
                "code": "NonR0IntentCorrectionForbidden",
                "alias": alias,
                "target": target,
                "effect": methods[target]["effect"],
            })
            continue
        if not _edit_distance_one(alias, target):
            errors.append({"code": "EditDistanceExceedsOne", "alias": alias, "target": target})
            continue
        if methods[target].get("local_r0_discovery") is not True or sum(_edit_distance_one(alias, m) for m in methods) != 1:
            errors.append({"code": "NotPublicDiscovery", "alias": alias, "target": target})
            continue
        admitted[alias] = target
    return {
        "status": "passed" if not errors else "failed",
        "code": "AliasPolicyClean" if not errors else errors[0]["code"],
        "admitted_r0_aliases": admitted,
        "errors": errors,
    }


def manual_examples(path: Path) -> list[str]:
    # This one published block is the fixture. Never execute it via a shell.
    text = path.read_text(encoding="utf-8")
    heading = "### Try a lease in a fresh Hosted sample"
    if text.count(heading) != 1:
        raise ValueError("missing or duplicate lease walkthrough")
    section = text.split(heading, 1)[1].split("\n##", 1)[0]
    blocks = re.findall(r"^```sh\n([^\x60]*)^```$", section, flags=re.MULTILINE)
    if len(blocks) != 1:
        raise ValueError("missing or ambiguous lease command block")
    return blocks[0].splitlines()


def run_manual_examples_in_isolated_profile(
    nerve_path: Path, examples: list[str], *, binary: Path,
) -> dict[str, Any]:
    """Run the manual against one real foreground sample without host credentials."""
    base = {"evidence_class": "Hosted", "qualifies_g3_release": False}
    if not nerve_path.is_file() or not binary.is_file():
        return dict(base, status="did-not-run", code="MissingNerveInput" if not nerve_path.is_file()
                    else "MissingExternalCliBinary")
    if len(examples) != 5:
        return dict(base, status="failed", code="IncompleteManual", examples_total=len(examples))
    # This walkthrough has two shell variables and otherwise literal words.
    # Check the source spelling before shlex removes single quotes and escapes.
    commands = []
    for index, line in enumerate(examples, 1):
        words = line.split()
        uses_key = index == 3 or (index == 5 and "--idempotency-key" in words)
        if (words[:5] != ["nervec", "fos", "--socket", '"$SOCKET"', "lease"]
                or any(word in words[4:] for word in ("--socket", "--nerve", "--read-foreign-stdin"))
                or any(word != '"$KEY"' and not re.fullmatch(r"[A-Za-z0-9_./-]+", word) for word in words[5:])
                or words.count("--idempotency-key") != int(uses_key)
                or words.count('"$KEY"') != int(uses_key)
                or (uses_key and words[words.index('"$KEY"') - 1] != "--idempotency-key")):
            return dict(base, status="failed", code="InvalidManualBinding", step=index)
        commands.append(shlex.split(line))
    root = Path(tempfile.mkdtemp(prefix="rel08-profile-"))
    binary = binary.resolve()
    isolated = {"cwd": root, "env": {"HOME": str(root), "TMPDIR": str(root), "LC_ALL": "C"}}
    results: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []
    key = secrets.token_hex(16)
    checks = [
        lambda p: p.get("empty") is True,
        lambda p: p["dry_run"] is True and type(p["mutations"]) is int and p["mutations"] == 0 and p["planned_path"]["text"] == "src/net",
        lambda p: p["id"] == "lease-0001" and p["token"] == str((1 << 53) + 1) and p["replayed"] is False,
        lambda p: p["id"] == "lease-0001" and p["path"]["value"]["untrusted"] == "src/net" and "reason" not in p,
        lambda p: p["lease"] == "lease-0001" and p["dry_run"] is True and p["handoff"] == "SyncPending"
                  and p["previous"] == str((1 << 53) + 1) and p["advanced"] == str((1 << 53) + 2),
    ]
    with subprocess.Popen([str(binary), "hosted-sample", "--serve"], **isolated, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
        try:
            if not select.select([server.stdout], [], [], 10)[0]:
                raise ValueError("sample did not start within timeout")
            ready = _strict_json_loads(server.stdout.readline())
            if (ready["status"] != "ready" or ready["embedding"] != "Hosted"
                    or ready["scope"] != "single-session-fixture"):
                raise ValueError("invalid sample identity")
            for index, (parts, check) in enumerate(zip(commands, checks, strict=True), 1):
                # Untrusted documentation cannot select a binary, endpoint or input stream.
                argv = [str(binary), "fos", "--nerve", str(nerve_path.resolve()), "--socket", ready["socket"],
                        *(key if word == "$KEY" else word for word in parts[4:])]
                try:
                    proc = subprocess.run(argv, **isolated, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
                except subprocess.TimeoutExpired as exc:
                    raise ValueError(f"manual step {index} timed out") from exc
                if key.encode() in proc.stdout + proc.stderr:
                    raise ValueError("private key disclosed")
                ok = False
                error = "UnexpectedResult"
                try:
                    if index == 1 and proc.returncode == 0:
                        lines = proc.stdout.decode().splitlines()
                        data = {"empty": (lines[:1] == ["ok: true"] and "  leases[0]:" in lines
                                          and "  embedding: Hosted" in lines and "  schema: fos.lease.list.v1" in lines)}
                    else:
                        reply = _strict_json_loads(proc.stdout)
                        if proc.returncode or reply["ok"] is not True or reply["meta"]["embedding"] != "Hosted":
                            error = reply.get("error", {}).get("code", error)
                            raise ValueError("failed invocation")
                        data = reply["data"]
                    ok = not proc.stderr and check(data)
                except (ValueError, TypeError, KeyError, AttributeError):
                    ok = False
                # Keep option spellings, never literal keys, paths, or reason text.
                safe = " ".join(word if re.fullmatch(r"--[a-z][a-z0-9-]*", word) or word in
                                ("nervec", "fos", "lease", "list", "acquire", "show", "revoke", "acquir", "lst",
                                 "$SOCKET", "$KEY", "toon", "json") else "<value>" for word in parts)
                results.append({"step": index, "instruction": safe, "exit_code": proc.returncode, "ok": ok})
                if not ok:
                    stale.append({"step": index, "stale_instruction": safe,
                                  "actual_exit_status": proc.returncode, "error_code": error})
            try:
                before_close = subprocess.run([str(binary), "fos", "--socket", ready["socket"], "lease", "list",
                                               "--format", "json"], **isolated, stdin=subprocess.DEVNULL,
                                              capture_output=True, timeout=20)
            except subprocess.TimeoutExpired as exc:
                raise ValueError("before_close lease list timed out") from exc
            if key.encode() in before_close.stdout + before_close.stderr:
                raise ValueError("private key disclosed in before_close")
            before_close_reply = _strict_json_loads(before_close.stdout)
            rows = before_close_reply["data"]["leases"]
            if (before_close.returncode or before_close.stderr
                    or before_close_reply.get("ok") is not True
                    or before_close_reply.get("meta", {}).get("embedding") != "Hosted"
                    or len(rows) != 1
                    or rows[0]["id"] != "lease-0001" or rows[0]["token"] != str((1 << 53) + 1)):
                raise ValueError("preview changed the live lease")
            try:
                recovered = subprocess.run([str(binary), "fos", "--socket", ready["socket"], "lease", "status",
                                            "--idempotency-key", key, "--format", "json"], **isolated,
                                           stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
            except subprocess.TimeoutExpired as exc:
                raise ValueError("recovered lease status timed out") from exc
            receipt = _strict_json_loads(recovered.stdout)
            if (recovered.returncode or recovered.stderr or key.encode() in recovered.stdout + recovered.stderr
                    or receipt["ok"] is not True or receipt["meta"]["embedding"] != "Hosted"
                    or receipt["data"]["replayed"] is not True or receipt["data"]["live_binding"] is not True
                    or any(receipt["data"][k] != rows[0][k] for k in ("id", "token", "expires"))):
                raise ValueError("saved key did not recover the original lease")
        finally:
            if server.stdin is not None:
                server.stdin.close()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
        if server.returncode or server.stdout.read() or server.stderr.read():
            raise ValueError("sample teardown failed")
    return dict(base, status="failed" if stale else "passed",
                code="StaleManualExample" if stale else "ManualExamplesVerified",
                examples_total=len(results), examples_passed=len(results) - len(stale),
                stale_failures=stale, results=results)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REL.08 G3 Nerve reference generator and manual example gate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ref = sub.add_parser("check-ref", help="Generate and check Nerve reference drift (fos-hv4)")
    p_ref.add_argument("--nerve", default=str(ROOT / "nerve" / "lease.nerve"))
    p_ref.add_argument("--bin", type=Path)
    p_ref.add_argument("--dir", type=Path)
    p_ref.add_argument("--mutate", default="none", choices=("none", "rename-arg-stale-doc", "alias-collision", "non-r0-alias"))

    p_man = sub.add_parser("check-manual", help="Execute manual examples in isolated profile (fos-v6r)")
    p_man.add_argument("--nerve", default=str(ROOT / "nerve" / "lease.nerve"))
    p_man.add_argument("--bin", type=Path)
    p_man.add_argument("--manual", type=Path, default=ROOT / "docs" / "spec" / "nerve.md")
    p_man.add_argument("--mutate", default="none", choices=("none", "renamed-option", "write-typo-refused",
                                                            "read-typo", "live-revoke"))

    args = parser.parse_args(argv)

    nerve_path = Path(args.nerve)
    if not nerve_path.is_file():
        res = {
            "status": "did-not-run",
            "code": "MissingNerveInput",
            "path": str(nerve_path),
            "evidence_class": "Hosted",
            "qualifies_g3_release": False,
        }
        print(json.dumps(res, indent=2, sort_keys=True))
        return 2

    if args.cmd == "check-ref":
        try:
            orig_text = nerve_path.read_text(encoding="utf-8")
            orig_ref = render_command_reference(parse_nerve_text(orig_text, nerve_path.name))
        except (OSError, ValueError):
            print(json.dumps({"status": "failed", "code": "InvalidNerveInput", "qualifies_g3_release": False}))
            return 1
        if args.mutate == "alias-collision":
            res = check_typo_alias_policy(orig_ref, {"show": "list"})
        elif args.mutate == "non-r0-alias":
            res = check_typo_alias_policy(orig_ref, {"acquir": "acquire"})
        else:
            if not args.bin or not args.bin.is_file():
                res = {"status": "did-not-run", "code": "MissingExternalCliBinary"}
            else:
                try:
                    res = check_generated_reference(args.bin.resolve(), nerve_path.resolve(), args.dir,
                                                    args.mutate == "rename-arg-stale-doc")
                except (ValueError, TypeError, KeyError, AttributeError):
                    res = {"status": "failed", "code": "InvalidGeneratedReference"}
                except (OSError, subprocess.TimeoutExpired):
                    res = {"status": "did-not-run", "code": "CompilerUnavailable"}
        res["evidence_class"] = "Hosted"
        res["qualifies_g3_release"] = False
    else:
        if not args.bin or not args.bin.is_file():
            res = {"status": "did-not-run", "code": "MissingExternalCliBinary"}
        elif not args.manual.is_file():
            res = {"status": "did-not-run", "code": "MissingManual"}
        else:
            try:
                examples = manual_examples(args.manual)
                if args.mutate == "renamed-option":
                    examples[1] = examples[1].replace("--rel-path", "--old-subtree")
                elif args.mutate == "write-typo-refused":
                    examples[1] = examples[1].replace(" acquire ", " acquir ")
                elif args.mutate == "read-typo":
                    examples[0] = examples[0].replace(" list ", " lst ")
                elif args.mutate == "live-revoke":
                    examples[4] = examples[4].replace("--dry-run", '--idempotency-key "$KEY"')
                res = run_manual_examples_in_isolated_profile(nerve_path, examples, binary=args.bin)
            except (ValueError, IndexError, TypeError, KeyError, AttributeError):
                res = {"status": "failed", "code": "InvalidManualOrSample"}
            except (OSError, subprocess.TimeoutExpired):
                res = {"status": "did-not-run", "code": "SampleUnavailable"}
        res["evidence_class"] = "Hosted"
        res["qualifies_g3_release"] = False

    print(json.dumps(res, indent=2, sort_keys=True))
    if res["status"] == "passed":
        return 0
    if res["status"] == "did-not-run":
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
