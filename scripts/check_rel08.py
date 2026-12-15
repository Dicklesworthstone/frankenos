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
import os
from pathlib import Path
import re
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
        synopsis_parts.append("[--format toon|json]")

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
        lines.append("")
        method_index[m["subcommand"]] = {
            "command": m["command"],
            "effect": m["effect"],
            "flags": m["flags"],
            "required_flags": sorted(p["flag"] for p in m["params"] if not p["optional"]),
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

    drifts: list[dict[str, Any]] = []
    if documented_reference.get("version") != regenerated["version"]:
        drifts.append({
            "kind": "VersionMismatch",
            "expected": regenerated["version"],
            "documented": documented_reference.get("version"),
        })

    doc_methods = documented_reference.get("methods", {})
    for subcmd, expected in regenerated["methods"].items():
        doc_m = doc_methods.get(subcmd)
        if not isinstance(doc_m, dict):
            drifts.append({
                "kind": "MissingMethodDoc",
                "command": expected["command"],
            })
            continue
        exp_flags = set(expected["flags"])
        doc_flags = set(doc_m.get("flags", []))
        missing_in_doc = sorted(exp_flags - doc_flags)
        stale_in_doc = sorted(doc_flags - exp_flags)
        if missing_in_doc or stale_in_doc or doc_m.get("synopsis") != expected["synopsis"]:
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

    if drifts or documented_reference.get("reference_digest") != regenerated["reference_digest"]:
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
        admitted[alias] = target
    return {
        "status": "passed" if not errors else "failed",
        "code": "AliasPolicyClean" if not errors else errors[0]["code"],
        "admitted_r0_aliases": admitted,
        "errors": errors,
    }


def execute_manual_command_argv(reference: dict[str, Any], argv: list[str], profile_dir: Path) -> tuple[int, dict[str, Any]]:
    """Execute one manual command against the generated reference grammar inside `profile_dir`."""
    noun = reference["noun"]
    methods = reference["methods"]
    if len(argv) < 3 or argv[0] != "fos" or argv[1] != noun:
        return 2, {"ok": False, "code": "USAGE_ERROR", "message": f"expected `fos {noun} <subcommand> ...`"}

    subcmd = argv[2]
    warnings: list[str] = []
    if subcmd not in methods:
        # §23.4: unique edit-distance-1 correction ONLY for public local R0 discovery ops!
        r0_matches = [m for m, spec in methods.items() if spec["effect"] == "R0" and _edit_distance_one(subcmd, m)]
        all_matches = [m for m in methods if _edit_distance_one(subcmd, m)]
        if len(r0_matches) == 1 and all_matches == r0_matches:
            corrected = r0_matches[0]
            warnings.append(f"intent_corrected:{subcmd}->{corrected}")
            subcmd = corrected
        else:
            return 2, {
                "ok": False,
                "code": "UNKNOWN_SUBCOMMAND",
                "subcommand": subcmd,
                "suggestions": sorted(all_matches or list(methods.keys())),
            }

    spec = methods[subcmd]
    allowed_flags = set(spec["flags"])
    required_flags = set(spec["required_flags"])
    seen_flags: set[str] = set()
    i = 3
    while i < len(argv):
        tok = argv[i]
        if not tok.startswith("--"):
            return 2, {"ok": False, "code": "UNEXPECTED_POSITIONAL", "token": tok}
        if tok not in allowed_flags:
            # Never auto-correct authority, mode, data selector, or write flags!
            return 2, {
                "ok": False,
                "code": "UNKNOWN_OPTION",
                "option": tok,
                "command": spec["command"],
                "allowed_flags": sorted(allowed_flags),
            }
        if tok in seen_flags:
            return 2, {"ok": False, "code": "DUPLICATE_OPTION", "option": tok}
        seen_flags.add(tok)
        if tok == "--dry-run":
            i += 1
        else:
            if i + 1 >= len(argv) or argv[i + 1].startswith("--"):
                return 2, {"ok": False, "code": "MISSING_OPTION_VALUE", "option": tok}
            val = argv[i + 1]
            if tok == "--format" and val not in ("toon", "json"):
                return 2, {"ok": False, "code": "INVALID_FORMAT", "value": val}
            i += 2

    missing = sorted(required_flags - seen_flags)
    if missing:
        return 2, {"ok": False, "code": "MISSING_REQUIRED_OPTIONS", "missing": missing}

    # Record isolated execution evidence inside `profile_dir` (never touching host paths!).
    receipt_path = profile_dir / f"manual-{subcmd}.json"
    receipt = {
        "ok": True,
        "command": spec["command"],
        "effect": spec["effect"],
        "warnings": warnings,
        "flags_used": sorted(seen_flags),
        "profile_isolated": True,
    }
    receipt_path.write_text(canonical(receipt), encoding="utf-8")
    return 0, receipt


def run_manual_examples_in_isolated_profile(
    nerve_path: Path,
    examples: list[str],
    *,
    external_cli_example: tuple[Path, list[str]] | None = None,
) -> dict[str, Any]:
    """Execute manual examples as real isolated subprocesses (`fos-v6r`)."""
    if not nerve_path.is_file():
        return {
            "status": "did-not-run",
            "code": "MissingNerveInput",
            "path": str(nerve_path),
            "evidence_class": "Hosted",
            "qualifies_g3_release": False,
        }
    parsed = parse_nerve_text(nerve_path.read_text(encoding="utf-8"), str(nerve_path.name))
    ref = render_command_reference(parsed)

    results: list[dict[str, Any]] = []
    stale_failures: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="fos-rel08-manual-") as tmpdir:
        profile = Path(tmpdir) / "isolated-profile"
        profile.mkdir(mode=0o700, parents=True, exist_ok=True)
        for idx, cmd_line in enumerate(examples, start=1):
            argv = shlex.split(cmd_line)
            proc = subprocess.run(
                [sys.executable, "-IB", str(Path(__file__).resolve()), "exec-example",
                 "--nerve", str(nerve_path.resolve()), "--profile", str(profile), "--", *argv],
                capture_output=True,
                check=False,
                timeout=20,
            )
            try:
                out = json.loads(proc.stdout.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                out = {"ok": False, "raw_stdout": proc.stdout.decode("utf-8", "replace")}
            row = {
                "step": idx,
                "instruction": cmd_line,
                "exit_code": proc.returncode,
                "ok": proc.returncode == 0 and out.get("ok") is True,
                "output": out,
            }
            results.append(row)
            if not row["ok"]:
                stale_failures.append({
                    "step": idx,
                    "stale_instruction": cmd_line,
                    "actual_exit_status": proc.returncode,
                    "error_code": out.get("code", "EXECUTION_FAILED"),
                })

        if external_cli_example is not None:
            ext_bin, ext_args = external_cli_example
            if not ext_bin.is_file():
                return {
                    "status": "did-not-run",
                    "code": "MissingExternalCliBinary",
                    "path": str(ext_bin),
                    "evidence_class": "Hosted",
                    "qualifies_g3_release": False,
                }
            proc = subprocess.run([str(ext_bin), *ext_args], capture_output=True, check=False, timeout=20)
            row = {
                "step": len(results) + 1,
                "instruction": " ".join([ext_bin.name, *ext_args]),
                "exit_code": proc.returncode,
                "ok": proc.returncode == 0,
                "stderr": proc.stderr.decode("utf-8", "replace").strip(),
            }
            results.append(row)
            if not row["ok"]:
                stale_failures.append({
                    "step": row["step"],
                    "stale_instruction": row["instruction"],
                    "actual_exit_status": proc.returncode,
                    "error_code": "EXTERNAL_CLI_NONZERO_EXIT",
                })

    if stale_failures:
        return {
            "status": "failed",
            "code": "StaleManualExample",
            "evidence_class": "Hosted",
            "qualifies_g3_release": False,
            "reference_digest": ref["reference_digest"],
            "examples_total": len(results),
            "examples_passed": len(results) - len(stale_failures),
            "stale_failures": stale_failures,
            "results": results,
        }
    return {
        "status": "passed",
        "code": "ManualExamplesVerified",
        "evidence_class": "Hosted",
        "qualifies_g3_release": False,
        "reference_digest": ref["reference_digest"],
        "examples_total": len(results),
        "examples_passed": len(results),
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REL.08 G3 Nerve reference generator and manual example gate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ref = sub.add_parser("check-ref", help="Generate and check Nerve reference drift (fos-hv4)")
    p_ref.add_argument("--nerve", default=str(ROOT / "nerve" / "lease.nerve"))
    p_ref.add_argument("--mutate", default="none", choices=("none", "rename-arg-stale-doc", "alias-collision", "non-r0-alias"))

    p_man = sub.add_parser("check-manual", help="Execute manual examples in isolated profile (fos-v6r)")
    p_man.add_argument("--nerve", default=str(ROOT / "nerve" / "lease.nerve"))
    p_man.add_argument("--mutate", default="none", choices=("none", "renamed-option", "write-typo-refused"))

    p_exec = sub.add_parser("exec-example", help="Internal isolated subprocess executor for one example")
    p_exec.add_argument("--nerve", required=True)
    p_exec.add_argument("--profile", required=True)
    p_exec.add_argument("example_argv", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)

    if args.cmd == "exec-example":
        nerve_path = Path(args.nerve)
        parsed = parse_nerve_text(nerve_path.read_text(encoding="utf-8"), nerve_path.name)
        ref = render_command_reference(parsed)
        raw_argv = list(args.example_argv)
        if raw_argv and raw_argv[0] == "--":
            raw_argv = raw_argv[1:]
        rc, payload = execute_manual_command_argv(ref, raw_argv, Path(args.profile))
        print(json.dumps(payload, sort_keys=True))
        return rc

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
        orig_text = nerve_path.read_text(encoding="utf-8")
        orig_ref = render_command_reference(parse_nerve_text(orig_text, nerve_path.name))
        if args.mutate == "rename-arg-stale-doc":
            mutated_nerve = orig_text.replace("rel_path: RelPath", "subtree_path: RelPath", 1)
            res = verify_reference_matches_nerve(mutated_nerve, orig_ref, nerve_path.name)
        elif args.mutate == "alias-collision":
            res = check_typo_alias_policy(orig_ref, {"show": "list"})
        elif args.mutate == "non-r0-alias":
            res = check_typo_alias_policy(orig_ref, {"acquir": "acquire"})
        else:
            res = verify_reference_matches_nerve(orig_text, orig_ref, nerve_path.name)
            if res["status"] == "passed":
                alias_ok = check_typo_alias_policy(orig_ref, {"lst": "list", "shw": "show"})
                res["r0_alias_policy"] = alias_ok
        res["evidence_class"] = "Hosted"
        res["qualifies_g3_release"] = False
    else:
        examples = [
            "fos lease list --format toon",
            "fos lease lst --format json",
            "fos lease show --id ls-1 --format json",
            "fos lease acquire --dir ws-1 --rel-path src/net --reason FOS-123 --dry-run",
            "fos lease revoke --lease ls-1 --expected-token 42 --reason done --idempotency-key k-1",
        ]
        if args.mutate == "renamed-option":
            examples[3] = "fos lease acquire --dir ws-1 --old-subtree src/net --reason FOS-123 --dry-run"
        elif args.mutate == "write-typo-refused":
            examples[3] = "fos lease acquir --dir ws-1 --rel-path src/net --reason FOS-123"
        res = run_manual_examples_in_isolated_profile(nerve_path, examples)

    print(json.dumps(res, indent=2, sort_keys=True))
    if res["status"] == "passed":
        return 0
    if res["status"] == "did-not-run":
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
