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
import hmac
import json
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any


def _finalize_scratch(scratch: Path, result: dict[str, Any]) -> dict[str, Any]:
    """Remove scratch dir unless the check failed; on failure keep and name it."""
    if result.get("status") == "failed":
        if scratch.exists():
            out = dict(result)
            out["scratch_dir"] = str(scratch)
            return out
        return result
    shutil.rmtree(scratch, ignore_errors=True)
    return result


def _attach_scratch(exc: BaseException, scratch: Path) -> None:
    """Attach scratch_dir to an escaping exception if the directory still exists."""
    if not scratch.exists():
        return
    if not getattr(exc, "scratch_dir", None):
        setattr(exc, "scratch_dir", str(scratch))
    elif getattr(exc, "scratch_dir", None) != str(scratch):
        setattr(exc, "parent_scratch_dir", str(scratch))


def _with_exc_scratch(result: dict[str, Any], exc: BaseException) -> dict[str, Any]:
    out = dict(result)
    for key in ("scratch_dir", "parent_scratch_dir"):
        val = getattr(exc, key, None)
        if isinstance(val, str) and val and Path(val).exists():
            out[key] = val
    return out


def _discard_exc_scratch(exc: BaseException) -> None:
    for key in ("scratch_dir", "parent_scratch_dir"):
        val = getattr(exc, key, None)
        if isinstance(val, str) and val:
            shutil.rmtree(val, ignore_errors=True)


def _run_with_scratch(prefix: str, fn: Any) -> dict[str, Any]:
    """Run fn(scratch), removing scratch unless failed and naming it on failure."""
    scratch = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        result = fn(scratch)
    except Exception as exc:
        _attach_scratch(exc, scratch)
        raise
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)
        raise
    return _finalize_scratch(scratch, result)

ROOT = Path(__file__).resolve().parent.parent

CANONICAL_TOP_LEVEL_NOUNS: frozenset[str] = frozenset({
    "zone", "graft", "image", "session", "agent", "swarm", "mux", "pane",
    "mission", "mail", "lease", "slot", "workspace", "budget", "approve",
    "warden", "audit", "secret", "mediation", "attest", "situation", "verify",
    "atlas", "witness", "depot", "update", "config", "net", "device", "run",
    "git", "pool", "debug", "console", "wait", "explain", "trace", "metrics",
    "crash", "transfer", "memory", "skill", "connector", "mcp", "doctor",
    "capabilities", "robot-docs", "plane",
})

# Appendix D.2 canonical exit-code <-> error-class dictionary (shared with nervec/src/contract_kit.rs).
APPENDIX_D2_ERROR_DICTIONARY: dict[str, int] = {
    "ok": 0,
    "usage": 2,
    "not_found": 3,
    "conflict": 4,
    "denied": 5,
    "budget": 6,
    "unavailable": 7,
    "deadline": 8,
    "upstream": 9,
    "partial": 10,
    "unknown_outcome": 11,
    "pending": 12,
    "findings": 13,
    "integrity": 14,
    "unsupported": 15,
    "internal": 16,
    "challenge": 91,
    "sandbox": 92,
    "suspend": 93,
    "terminate": 94,
    "quarantine": 95,
}

# Frozen floor of shipped Nerve interface files in this repository (fos-i8poc).
SHIPPED_NERVE_MINIMUM: frozenset[str] = frozenset({
    "lease.nerve",
    "plane.nerve",
    "workspace.nerve",
})

# Frozen expected manual headings & minimum command counts (deleting/hiding must not shrink denominator).
EXPECTED_NERVE_MANUAL_SECTIONS: tuple[tuple[str, str, int], ...] = (
    ("### Check the generated command reference", "Hosted", 2),
    ("### Try a lease in a fresh Hosted sample", "Hosted", 5),
)

_REQUIRES_RE = re.compile(r"\brequires\s+([a-zA-Z0-9_]+)\s*:\s*([a-zA-Z0-9_]+)\s*\(\s*([a-zA-Z0-9_]+)\s*\)\s*;")
_ERRORS_STMT_RE = re.compile(r"\berrors\s+([^;]+);")
_ERROR_DECL_RE = re.compile(r"^\s*error\s+([A-Za-z0-9_]+)\s*:\s*([a-zA-Z0-9_]+)\s*\{", re.MULTILINE)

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
    try:
        text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 JSON: {exc}") from exc

    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {token!r}")

    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _is_safe_single_name(name: Any) -> bool:
    return (
        type(name) is str
        and bool(name)
        and name not in (".", "..")
        and "/" not in name
        and "\\" not in name
        and "\x00" not in name
        and Path(name).name == name
    )


def _contains_in_json(obj: Any, needle: str) -> bool:
    if isinstance(obj, str):
        return needle in obj
    if isinstance(obj, list):
        return any(_contains_in_json(item, needle) for item in obj)
    if isinstance(obj, dict):
        return any(_contains_in_json(k, needle) or _contains_in_json(v, needle) for k, v in obj.items())
    return False


def _secret_leaked(raw_bytes: bytes, secret: str) -> bool:
    if secret.encode("utf-8") in raw_bytes:
        return True
    try:
        decoded = _strict_json_loads(raw_bytes)
    except ValueError:
        return False
    return _contains_in_json(decoded, secret)


def sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _kebab(name: str) -> str:
    return name.strip().replace("_", "-")


def _unquote_nerve_default(raw: str) -> str:
    """Decode a Nerve parameter default literal identically to `nervec/src/parser.rs`."""
    raw = raw.strip()
    if not raw.startswith('"'):
        return raw
    if len(raw) < 2 or not raw.endswith('"'):
        raise ValueError(f"unterminated Nerve string default: {raw!r}")
    out: list[str] = []
    i = 1
    end = len(raw) - 1
    while i < end:
        ch = raw[i]
        if ch == "\\":
            if i + 1 >= end:
                raise ValueError(f"unterminated escape in Nerve string default: {raw!r}")
            i += 1
            esc = raw[i]
            if esc == '"':
                out.append('"')
            elif esc == "\\":
                out.append("\\")
            elif esc == "n":
                out.append("\n")
            elif esc == "r":
                out.append("\r")
            elif esc == "t":
                out.append("\t")
            else:
                raise ValueError(f"invalid escape \\{esc} in Nerve string default: {raw!r}")
        elif ch == '"':
            raise ValueError(f"unescaped quote in Nerve string default: {raw!r}")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _split_params(raw_params: str) -> list[dict[str, Any]]:
    params: list[dict[str, Any]] = []
    if not raw_params.strip():
        return params
    # Split on commas outside angle brackets `<...>` and quoted strings `"..."`.
    parts: list[str] = []
    depth = 0
    in_str = False
    escaped = False
    cur: list[str] = []
    for ch in raw_params:
        if in_str:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch == "<":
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
            default_val = _unquote_nerve_default(d_str)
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


def _strip_nerve_comments(text: str) -> str:
    """Strip `//` line comments without touching quoted string literals."""
    out: list[str] = []
    for line in text.splitlines():
        in_str = False
        escaped = False
        cut = len(line)
        i = 0
        while i < len(line):
            ch = line[i]
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                    cut = i
                    break
            i += 1
        out.append(line[:cut])
    return "\n".join(out)


def _extract_braced_blocks(text: str, keyword: str) -> list[tuple[str, str]]:
    """Extract top-level `<keyword> <Name> { ... }` blocks with balanced braces."""
    pat = re.compile(rf"\b{keyword}\s+([A-Za-z0-9_]+)\s*\{{")
    blocks: list[tuple[str, str]] = []
    pos = 0
    while True:
        m = pat.search(text, pos)
        if not m:
            break
        name = m.group(1)
        brace_start = m.end() - 1
        depth = 0
        in_str = False
        escaped = False
        end = -1
        for idx in range(brace_start, len(text)):
            ch = text[idx]
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end = idx
                        break
        if end < 0:
            raise ValueError(f"unterminated `{keyword} {name}` block")
        blocks.append((name, text[brace_start + 1:end]))
        pos = end + 1
    return blocks


def parse_nerve_interface(text: str, source_name: str = "inline.nerve") -> dict[str, Any]:
    """Independent multi-service Nerve parser covering all shipped interfaces (`fos-i8poc`)."""
    clean = _strip_nerve_comments(text)
    iface_m = _INTERFACE_RE.search(clean)
    if not iface_m:
        raise ValueError(f"{source_name}: missing `interface <ns>@<ver>;` header")
    interface_name = iface_m.group(1)
    version = int(iface_m.group(2))
    noun = interface_name.split(".")[-1]
    if noun not in CANONICAL_TOP_LEVEL_NOUNS:
        raise ValueError(f"{source_name}: top-level noun {noun!r} not in §23.4 registry")

    declared_errors: dict[str, str] = {}
    for em in _ERROR_DECL_RE.finditer(clean):
        ename, eclass = em.group(1), em.group(2)
        if ename in declared_errors:
            raise ValueError(f"{source_name}: duplicate error declaration `{ename}`")
        declared_errors[ename] = eclass

    svc_blocks = _extract_braced_blocks(clean, "service")
    if not svc_blocks:
        raise ValueError(f"{source_name}: missing `service <Name>` block")

    services: list[str] = []
    methods: list[dict[str, Any]] = []
    seen_commands: set[str] = set()
    for svc_name, svc_body in svc_blocks:
        services.append(svc_name)
        svc_lower = svc_name.lower()
        svc_kebab = _kebab(svc_lower)
        svc_method_count = 0
        for m in _METHOD_RE.finditer(svc_body):
            svc_method_count += 1
            mname = m.group(1).strip()
            params = _split_params(m.group(2))
            ret_type = " ".join(m.group(3).split())
            body = m.group(4)
            eff_m = _EFFECT_RE.search(body)
            if not eff_m:
                raise ValueError(f"{source_name}: method `{svc_name}.{mname}` missing `effect R0..R3;`")
            effect = eff_m.group(1)
            has_idem = "idempotency key;" in body
            has_dry_run = "dry_run;" in body
            tier_m = _TIER_RE.search(body)
            tier = tier_m.group(1) if tier_m else "core"
            requires = [
                {"param": rm.group(1), "kind": rm.group(2), "right": rm.group(3)}
                for rm in _REQUIRES_RE.finditer(body)
            ]
            requires_str = (
                ",".join(f"{r['param']}:{r['kind']}({r['right']})" for r in requires)
                if requires
                else "none"
            )
            method_errors: list[str] = []
            for err_stmt in _ERRORS_STMT_RE.finditer(body):
                for tok in err_stmt.group(1).split(","):
                    tok = tok.strip()
                    if tok:
                        method_errors.append(tok)

            flags = [p["flag"] for p in params]
            if has_idem:
                flags.append("--idempotency-key")
            if has_dry_run:
                flags.append("--dry-run")
            flags.append("--format")

            cli_command = f"fos {svc_lower} {mname}"
            cli_kebab_path = f"fos {svc_kebab} {_kebab(mname)}"
            if cli_command in seen_commands:
                raise ValueError(f"{source_name}: duplicate command `{cli_command}`")
            seen_commands.add(cli_command)

            synopsis_parts = ["fos", svc_lower, mname]
            for p in params:
                tok = f"{p['flag']} <{p['type']}>"
                synopsis_parts.append(f"[{tok}]" if p["optional"] else tok)
            param_names = {p["name"] for p in params}
            if has_idem and "idempotency_key" not in param_names:
                synopsis_parts.append("[--idempotency-key <Key>]")
            if has_dry_run and "dry_run" not in param_names:
                synopsis_parts.append("[--dry-run]")
            synopsis_parts.append("[--format toon|json|human]")

            methods.append({
                "service": svc_name,
                "method": mname,
                "subcommand": _kebab(mname),
                "command": cli_command,
                "cli_path": cli_kebab_path,
                "effect": effect,
                "tier": tier,
                "idempotency": has_idem,
                "dry_run": has_dry_run,
                "return_type": ret_type,
                "params": params,
                "defaults": {p["flag"]: p["default"] for p in params if p["default"] is not None},
                "flags": sorted(set(flags)),
                "requires": requires,
                "requires_str": requires_str,
                "errors": method_errors,
                "synopsis": " ".join(synopsis_parts),
            })
        if svc_method_count == 0:
            raise ValueError(f"{source_name}: service `{svc_name}` has no methods")

    methods.sort(key=lambda item: (item["service"].lower(), item["method"]))
    return {
        "schema": "fos.rel08.nerve_interface.v2",
        "source": source_name,
        "source_sha256": sha256_text(text),
        "interface": interface_name,
        "version": version,
        "interface_version": f"{interface_name}@{version}",
        "noun": noun,
        "services": services,
        "declared_errors": declared_errors,
        "methods": methods,
    }


def discover_shipped_nerve_files(nerve_dir: Path) -> list[Path]:
    """Discover all shipped `.nerve` definitions and fail closed if directory is empty."""
    if nerve_dir.is_symlink():
        raise ValueError(f"symlink nerve directory not permitted: {nerve_dir}")
    if not nerve_dir.is_dir():
        raise FileNotFoundError(f"missing nerve directory: {nerve_dir}")
    files: list[Path] = []
    for p in sorted(nerve_dir.iterdir()):
        if p.suffix != ".nerve":
            continue
        if p.is_symlink():
            raise ValueError(f"symlink nerve definition not permitted: {p.name}")
        if p.is_file():
            files.append(p)
    if not files:
        raise ValueError(f"no .nerve files found in {nerve_dir}")
    return files


def build_error_dictionary(parsed_interfaces: list[dict[str, Any]]) -> dict[str, Any]:
    """Build deterministic Appendix D.2 + per-interface error dictionary."""
    iface_errors: dict[str, dict[str, Any]] = {}
    for iface in sorted(parsed_interfaces, key=lambda x: x["interface_version"]):
        method_errors: dict[str, list[str]] = {}
        for m in iface["methods"]:
            method_errors[m["command"]] = list(m["errors"])
        iface_errors[iface["interface_version"]] = {
            "declared_errors": dict(sorted(iface["declared_errors"].items())),
            "method_errors": dict(sorted(method_errors.items())),
        }
    return {
        "schema": "fos.rel08.error_dictionary.v1",
        "appendix_d2": dict(sorted(APPENDIX_D2_ERROR_DICTIONARY.items())),
        "interfaces": iface_errors,
    }


def install_reference_bundle(
    binary: Path,
    nerve_dir: Path,
    install_root: Path,
    *,
    edition: str = "2024",
) -> dict[str, Any]:
    """Generate and install all shipped Nerve reference bundles + standalone binary copy."""
    nerve_files = discover_shipped_nerve_files(nerve_dir)
    bin_dir = install_root / "bin"
    ref_root = install_root / "share" / "frankenos" / "reference"
    bin_dir.mkdir(parents=True, exist_ok=True)
    ref_root.mkdir(parents=True, exist_ok=True)

    installed_bin = bin_dir / "nervec"
    shutil.copy2(binary.resolve(), installed_bin)
    installed_bin.chmod(0o755)

    parsed_interfaces: list[dict[str, Any]] = []
    installed_entries: list[dict[str, Any]] = []
    for nf in nerve_files:
        text = nf.read_text(encoding="utf-8")
        parsed = parse_nerve_interface(text, nf.name)
        parsed_interfaces.append(parsed)
        out_dir = ref_root / nf.stem
        proc = subprocess.run(
            [str(installed_bin), "generate", str(nf.resolve()), "--out", str(out_dir)],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise ValueError(f"nervec generate failed for {nf.name}: rc={proc.returncode}")
        gen = _strict_json_loads(proc.stdout)
        if gen.get("status") != "passed":
            raise ValueError(f"nervec generate returned non-passed for {nf.name}")
        file_digests: dict[str, str] = {}
        for p in sorted(out_dir.iterdir()):
            if p.is_file():
                file_digests[p.name] = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
        installed_entries.append({
            "stem": nf.stem,
            "source_name": nf.name,
            "interface": parsed["interface_version"],
            "source_sha256": parsed["source_sha256"],
            "manifest_sha256": gen["manifest_sha256"],
            "method_count": len(parsed["methods"]),
            "services": parsed["services"],
            "files": file_digests,
        })

    err_dict = build_error_dictionary(parsed_interfaces)
    err_dict_text = json.dumps(err_dict, indent=2, sort_keys=True) + "\n"
    err_dict_path = ref_root / "error_dictionary.json"
    err_dict_path.write_text(err_dict_text, encoding="utf-8")

    # Compute method-table digest for workspace + plane when both are present.
    table_digest: str | None = None
    table_methods = 0
    ws_plane = [nf for nf in nerve_files if nf.name in ("workspace.nerve", "plane.nerve")]
    if len(ws_plane) == 2:
        ws_plane.sort(key=lambda p: 0 if p.name == "workspace.nerve" else 1)
        mt = subprocess.run(
            [str(installed_bin), "method-table", *(str(p.resolve()) for p in ws_plane)],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if mt.returncode != 0:
            raise ValueError(f"nervec method-table failed: rc={mt.returncode}")
        mt_text = mt.stdout.decode("utf-8")
        table_digest = sha256_text(mt_text)
        m_cnt = re.search(r"pub\(crate\)\s+const\s+CONTRACTS:\s*\[Contract;\s*(\d+)\]", mt_text)
        if m_cnt:
            table_methods = int(m_cnt.group(1))

    manifest = {
        "schema": "fos.rel08.installed_reference.v1",
        "edition": edition,
        "interfaces_count": len(installed_entries),
        "methods_total": sum(e["method_count"] for e in installed_entries),
        "method_table_methods": table_methods,
        "method_table_sha256": table_digest,
        "error_dictionary_sha256": sha256_text(err_dict_text),
        "interfaces": installed_entries,
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    (ref_root / "installed_manifest.json").write_text(manifest_text, encoding="utf-8")
    return {
        "installed_bin": installed_bin,
        "ref_root": ref_root,
        "installed_manifest_sha256": sha256_text(manifest_text),
        "manifest": manifest,
    }


def _verify_single_bundle_against_parsed(
    bundle_dir: Path,
    parsed: dict[str, Any],
    *,
    installed_bin: Path,
) -> list[dict[str, Any]]:
    """Verify one generated 8-artifact bundle against an independent parse of its `.nerve`."""
    drifts: list[dict[str, Any]] = []
    if bundle_dir.is_symlink():
        return [{"code": "SymlinkNotPermitted", "interface": parsed["interface_version"], "detail": "bundle dir is symlink"}]
    if not bundle_dir.is_dir():
        return [{"code": "MissingInterface", "interface": parsed["interface_version"], "detail": "bundle dir missing"}]
    for req_name in ("reference.md", "cli_surface.json", "mcp_tools.json"):
        if (bundle_dir / req_name).is_symlink():
            return [{"code": "SymlinkNotPermitted", "interface": parsed["interface_version"], "file": req_name}]

    vb = subprocess.run(
        [str(installed_bin), "verify-bundle", "--dir", str(bundle_dir)],
        cwd=str(bundle_dir.parent),
        env={"HOME": str(bundle_dir.parent), "TMPDIR": str(bundle_dir.parent), "LC_ALL": "C"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=20,
        check=False,
    )
    if vb.returncode != 0:
        return [{"code": "InvalidBundle", "interface": parsed["interface_version"], "exit_code": vb.returncode}]
    try:
        vb_json = _strict_json_loads(vb.stdout)
        if not isinstance(vb_json, dict) or vb_json.get("status") != "passed":
            return [{"code": "InvalidBundle", "interface": parsed["interface_version"]}]
        md = (bundle_dir / "reference.md").read_text(encoding="utf-8")
        cli = _strict_json_loads((bundle_dir / "cli_surface.json").read_bytes())
        mcp = _strict_json_loads((bundle_dir / "mcp_tools.json").read_bytes())
    except (OSError, ValueError) as exc:
        return [{"code": "MalformedBundle", "interface": parsed["interface_version"], "detail": str(exc)}]
    if not isinstance(cli, dict) or not isinstance(mcp, dict):
        return [{"code": "MalformedBundle", "interface": parsed["interface_version"], "detail": "cli/mcp surface must be JSON object"}]

    if cli.get("interface") != parsed["interface_version"] or mcp.get("interface") != parsed["interface_version"]:
        drifts.append({
            "code": "VersionMismatch",
            "interface": parsed["interface_version"],
            "cli_interface": cli.get("interface"),
            "mcp_interface": mcp.get("interface"),
        })

    rows = cli.get("commands")
    if not isinstance(rows, list):
        return drifts + [{"code": "MalformedBundle", "interface": parsed["interface_version"]}]

    obs_by_cmd: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            drifts.append({"code": "MalformedBundle", "interface": parsed["interface_version"], "detail": "command row must be object"})
            continue
        cmd = row.get("command")
        if type(cmd) is not str or not cmd or cmd in obs_by_cmd:
            drifts.append({"code": "DuplicateOrInvalidCommand", "interface": parsed["interface_version"], "command": cmd})
            continue
        obs_by_cmd[cmd] = row

    exp_by_cmd = {m["command"]: m for m in parsed["methods"]}
    for extra in sorted(set(obs_by_cmd) - set(exp_by_cmd)):
        drifts.append({"code": "AddedMethod", "interface": parsed["interface_version"], "command": extra})
    for missing in sorted(set(exp_by_cmd) - set(obs_by_cmd)):
        drifts.append({"code": "MissingMethodDoc", "interface": parsed["interface_version"], "command": missing})

    signatures = [line[1:-1] for line in md.splitlines() if line.startswith("`fos ") and line.endswith("`")]
    exp_signatures = [m["synopsis"] for m in parsed["methods"]]
    if sorted(signatures) != sorted(exp_signatures):
        drifts.append({
            "code": "ReferenceSyntaxDrift",
            "interface": parsed["interface_version"],
            "expected_synopses": len(exp_signatures),
            "observed_synopses": len(signatures),
        })

    for cmd, m in sorted(exp_by_cmd.items()):
        row = obs_by_cmd.get(cmd)
        if row is None:
            continue
        schema = row.get("schema")
        if not isinstance(schema, dict):
            drifts.append({"code": "MalformedBundle", "command": cmd, "detail": "schema must be an object"})
            continue
        if row.get("effect") != m["effect"] or schema.get("effect") != m["effect"]:
            drifts.append({"code": "EffectMismatch", "command": cmd, "expected": m["effect"], "observed": row.get("effect")})
        if schema.get("returns") != m["return_type"]:
            drifts.append({"code": "ReturnMismatch", "command": cmd, "expected": m["return_type"], "observed": schema.get("returns")})
        raw_flags = row.get("flags")
        if not isinstance(raw_flags, list) or not all(isinstance(f, dict) and type(f.get("flag")) is str for f in raw_flags):
            drifts.append({"code": "InvalidOption", "command": cmd, "detail": "malformed flags list"})
        else:
            obs_flags = sorted({*(f["flag"] for f in raw_flags), "--format"})
            if obs_flags != m["flags"]:
                drifts.append({
                    "code": "InvalidOption",
                    "command": cmd,
                    "missing_flags": sorted(set(m["flags"]) - set(obs_flags)),
                    "extra_flags": sorted(set(obs_flags) - set(m["flags"])),
                })
        raw_params = schema.get("params")
        if not isinstance(raw_params, list) or not all(isinstance(p, dict) and type(p.get("name")) is str for p in raw_params):
            drifts.append({"code": "DefaultMismatch", "command": cmd, "detail": "malformed params list"})
        else:
            obs_defaults = {
                f"--{_kebab(p['name'])}": p["default"]
                for p in raw_params
                if p.get("default") is not None
            }
            try:
                defaults_match = canonical(obs_defaults) == canonical(m["defaults"])
            except (TypeError, ValueError):
                defaults_match = False
            if not defaults_match:
                drifts.append({
                    "code": "DefaultMismatch",
                    "command": cmd,
                    "expected": m["defaults"],
                    "observed": obs_defaults,
                })
        raw_reqs = schema.get("requires")
        if not isinstance(raw_reqs, list) or not all(
            isinstance(r, dict) and all(type(r.get(k)) is str for k in ("param", "kind", "right")) for r in raw_reqs
        ):
            drifts.append({"code": "AuthorityMismatch", "command": cmd, "detail": "malformed requires list"})
        else:
            obs_reqs = [
                {"param": r["param"], "kind": r["kind"], "right": r["right"]}
                for r in raw_reqs
            ]
            if obs_reqs != m["requires"]:
                drifts.append({"code": "AuthorityMismatch", "command": cmd, "expected": m["requires"], "observed": obs_reqs})
        raw_errs = schema.get("errors")
        if not isinstance(raw_errs, list) or not all(type(e) is str for e in raw_errs):
            drifts.append({"code": "StaleErrorCode", "command": cmd, "detail": "malformed errors list"})
        elif list(raw_errs) != m["errors"]:
            drifts.append({"code": "StaleErrorCode", "command": cmd, "expected": m["errors"], "observed": list(raw_errs)})
    return drifts


def verify_installed_bundle_offline(installed_bin: Path, install_root: Path) -> dict[str, Any]:
    """Verify an installed reference prefix strictly outside any source checkout (`fos-i8poc`)."""
    ref_root = install_root / "share" / "frankenos" / "reference"
    manifest_path = ref_root / "installed_manifest.json"
    err_dict_path = ref_root / "error_dictionary.json"
    symlink_paths = (
        install_root,
        install_root / "bin",
        installed_bin,
        install_root / "share",
        install_root / "share" / "frankenos",
        ref_root,
        manifest_path,
        err_dict_path,
    )
    if any(p.is_symlink() for p in symlink_paths):
        detail = "symlink installed reference path not permitted"
        return {
            "status": "failed",
            "code": "SymlinkNotPermitted",
            "detail": detail,
            "drifts": [{"code": "SymlinkNotPermitted", "detail": detail}],
            "evidence_class": "Hosted",
            "qualifies_g3_release": False,
        }
    if not installed_bin.is_file() or not manifest_path.is_file() or not err_dict_path.is_file():
        detail = "installed binary, manifest, or error dictionary is missing"
        return {
            "status": "did-not-run",
            "code": "MissingInstalledReference",
            "detail": detail,
            "drifts": [{"code": "MissingInstalledReference", "detail": detail}],
            "evidence_class": "Hosted",
            "qualifies_g3_release": False,
        }

    # Isolated environment with ZERO repository paths; cwd is the install prefix itself.
    offline_env = {"HOME": str(install_root), "TMPDIR": str(install_root), "LC_ALL": "C"}
    try:
        manifest = _strict_json_loads(manifest_path.read_bytes())
        err_dict_raw = err_dict_path.read_text(encoding="utf-8")
        err_dict = _strict_json_loads(err_dict_raw)
    except (OSError, ValueError) as exc:
        detail = str(exc)
        return {
            "status": "failed",
            "code": "MalformedInstalledManifest",
            "detail": detail,
            "drifts": [{"code": "MalformedInstalledManifest", "detail": detail}],
            "evidence_class": "Hosted",
            "qualifies_g3_release": False,
        }
    if not isinstance(manifest, dict) or not isinstance(err_dict, dict):
        detail = "installed_manifest.json and error_dictionary.json must be JSON objects"
        return {
            "status": "failed",
            "code": "MalformedInstalledManifest",
            "detail": detail,
            "drifts": [{"code": "MalformedInstalledManifest", "detail": detail}],
            "evidence_class": "Hosted",
            "qualifies_g3_release": False,
        }

    drifts: list[dict[str, Any]] = []
    if manifest.get("schema") != "fos.rel08.installed_reference.v1":
        drifts.append({"code": "MalformedInstalledManifest", "detail": f"unexpected schema {manifest.get('schema')!r}"})
    exp_ed_sha = manifest.get("error_dictionary_sha256")
    if type(exp_ed_sha) is not str or not hmac.compare_digest(exp_ed_sha, sha256_text(err_dict_raw)):
        drifts.append({"code": "StaleErrorCode", "detail": "error_dictionary.json digest mismatch"})
    obs_d2 = err_dict.get("appendix_d2")
    try:
        d2_matches = isinstance(obs_d2, dict) and canonical(obs_d2) == canonical(APPENDIX_D2_ERROR_DICTIONARY)
    except (TypeError, ValueError):
        d2_matches = False
    if not d2_matches:
        drifts.append({"code": "StaleErrorCode", "detail": "Appendix D.2 exit-class dictionary mismatch"})

    interfaces = manifest.get("interfaces")
    if not isinstance(interfaces, list) or not interfaces:
        drifts.append({"code": "MissingInterface", "detail": "installed manifest has no interfaces"})
        interfaces = []
    else:
        ifaces_count = manifest.get("interfaces_count")
        if type(ifaces_count) is not int or ifaces_count != len(interfaces):
            drifts.append({
                "code": "MalformedInstalledManifest",
                "detail": f"interfaces_count={ifaces_count!r} disagrees with len(interfaces)={len(interfaces)}",
            })

    ref_root_resolved = ref_root.resolve()
    required_bundle_files = frozenset({"manifest.json", "reference.md", "cli_surface.json", "mcp_tools.json"})
    seen_stems: set[str] = set()
    verified_ifaces = 0
    verified_methods = 0
    for idx, entry in enumerate(interfaces):
        if not isinstance(entry, dict):
            drifts.append({"code": "MalformedInstalledManifest", "detail": f"interfaces[{idx}] must be an object"})
            continue
        stem = entry.get("stem")
        if not _is_safe_single_name(stem):
            drifts.append({"code": "UnsafePath", "interface": entry.get("interface"), "stem": stem})
            continue
        if stem in seen_stems:
            drifts.append({"code": "DuplicateInterface", "interface": entry.get("interface"), "stem": stem})
            continue
        seen_stems.add(stem)
        bdir = ref_root / stem
        if bdir.is_symlink():
            drifts.append({"code": "SymlinkNotPermitted", "interface": entry.get("interface"), "stem": stem})
            continue
        if not bdir.is_dir():
            drifts.append({"code": "MissingInterface", "interface": entry.get("interface"), "stem": stem})
            continue
        bdir_resolved = bdir.resolve()
        if bdir_resolved.parent != ref_root_resolved:
            drifts.append({"code": "UnsafePath", "interface": entry.get("interface"), "stem": stem})
            continue
        files_map = entry.get("files")
        if not isinstance(files_map, dict) or not files_map:
            drifts.append({"code": "EmptyBundleFiles", "interface": entry.get("interface"), "stem": stem})
            continue
        missing_core = sorted(required_bundle_files - set(files_map.keys()))
        if missing_core:
            drifts.append({"code": "MissingBundleArtifact", "interface": entry.get("interface"), "files": missing_core})

        entry_bad = bool(missing_core)
        for fname, exp_sha in files_map.items():
            if not _is_safe_single_name(fname):
                drifts.append({"code": "UnsafePath", "interface": entry.get("interface"), "file": fname})
                entry_bad = True
                continue
            if type(exp_sha) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}", exp_sha):
                drifts.append({"code": "InstalledArtifactTampered", "interface": entry.get("interface"), "file": fname})
                entry_bad = True
                continue
            fp = bdir / fname
            if fp.is_symlink():
                drifts.append({"code": "SymlinkNotPermitted", "interface": entry.get("interface"), "file": fname})
                entry_bad = True
                continue
            if not fp.is_file() or fp.resolve().parent != bdir_resolved:
                drifts.append({"code": "MissingBundleArtifact", "interface": entry.get("interface"), "file": fname})
                entry_bad = True
                continue
            got_sha = "sha256:" + hashlib.sha256(fp.read_bytes()).hexdigest()
            if not hmac.compare_digest(got_sha, exp_sha):
                drifts.append({"code": "InstalledArtifactTampered", "interface": entry.get("interface"), "file": fname})
                entry_bad = True

        for disk_entry in sorted(bdir.iterdir()):
            if disk_entry.is_symlink():
                drifts.append({"code": "SymlinkNotPermitted", "interface": entry.get("interface"), "file": disk_entry.name})
                entry_bad = True
            elif not disk_entry.is_file() or disk_entry.name not in files_map:
                drifts.append({"code": "UnexpectedBundleArtifact", "interface": entry.get("interface"), "file": disk_entry.name})
                entry_bad = True

        if not entry_bad:
            vb = subprocess.run(
                [str(installed_bin.resolve()), "verify-bundle", "--dir", str(bdir_resolved)],
                cwd=str(install_root.resolve()),
                env=offline_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=20,
                check=False,
            )
            try:
                vb_obj = _strict_json_loads(vb.stdout) if vb.returncode == 0 else None
            except ValueError:
                vb_obj = None
            if vb.returncode != 0 or not isinstance(vb_obj, dict) or vb_obj.get("status") != "passed":
                drifts.append({"code": "InvalidBundle", "interface": entry.get("interface"), "exit_code": vb.returncode})
                continue

        mc = entry.get("method_count")
        if type(mc) is not int or mc <= 0:
            drifts.append({"code": "MalformedInstalledManifest", "interface": entry.get("interface"), "method_count": mc})
            continue
        if not entry_bad:
            verified_ifaces += 1
            verified_methods += mc

    methods_total = manifest.get("methods_total")
    if interfaces and verified_ifaces == len(interfaces):
        if type(methods_total) is not int or methods_total != verified_methods:
            drifts.append({
                "code": "MalformedInstalledManifest",
                "detail": f"methods_total={methods_total!r} disagrees with verified_methods={verified_methods}",
            })

    return {
        "status": "passed" if not drifts else "failed",
        "code": "InstalledBundleOfflineClean" if not drifts else drifts[0]["code"],
        "evidence_class": "Hosted",
        "qualifies_g3_release": False,
        "source_checkout_used": False,
        "interfaces_verified": verified_ifaces,
        "methods_verified": verified_methods,
        "drifts": drifts,
    }


def check_cli_discovery_and_formats(
    binary: Path,
    nerve_path: Path,
    parsed: dict[str, Any],
    *,
    work_dir: Path,
    inject_hidden_leak: bool = False,
    inject_renamed_alias: bool = False,
) -> dict[str, Any]:
    """Exercise `capabilities` & `robot-docs guide` without a TTY in toon/json/human for broad & narrow grants."""
    iso_env = {"HOME": str(work_dir), "TMPDIR": str(work_dir), "LC_ALL": "C"}
    is_lease = parsed["interface_version"] == "fos.lease@1"
    drifts: list[dict[str, Any]] = []
    formats_checked: list[str] = []
    audience_reports: dict[str, dict[str, Any]] = {}

    for audience, extra in (("broad", []), ("narrow", ["--narrow-clearance"])):
        # Run capabilities across json, toon, human with stdin=DEVNULL (no TTY).
        cap_json: dict[str, Any] | None = None
        for fmt in ("json", "toon", "human"):
            proc = subprocess.run(
                [str(binary), "fos", "--nerve", str(nerve_path), *extra, "capabilities", "--format", fmt],
                cwd=str(work_dir),
                env=iso_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=20,
                check=False,
            )
            out = proc.stdout.decode("utf-8", errors="replace")
            if proc.returncode != 0 or proc.stderr:
                drifts.append({"code": "CliDiscoveryFailed", "audience": audience, "format": fmt, "exit_code": proc.returncode})
                continue
            if fmt == "json":
                try:
                    rep = _strict_json_loads(out)
                except ValueError:
                    rep = None
                if (
                    not isinstance(rep, dict)
                    or rep.get("ok") is not True
                    or not isinstance(rep.get("meta"), dict)
                    or rep["meta"].get("schema") != "fos.capabilities.v1"
                    or not isinstance(rep.get("data"), dict)
                ):
                    drifts.append({"code": "InvalidCapabilitiesEnvelope", "audience": audience})
                else:
                    cap_json = rep["data"]
            elif fmt == "toon":
                if not out.startswith("ok: true\n") or "schema: fos.capabilities.v1" not in out:
                    drifts.append({"code": "InvalidToonProjection", "audience": audience, "cmd": "capabilities"})
            else:
                if not out.strip() or out.lstrip().startswith("{"):
                    drifts.append({"code": "InvalidHumanProjection", "audience": audience, "cmd": "capabilities"})
            formats_checked.append(f"{audience}:capabilities:{fmt}")

        rd_json: dict[str, Any] | None = None
        for fmt in ("json", "toon", "human"):
            proc = subprocess.run(
                [str(binary), "fos", "--nerve", str(nerve_path), *extra, "robot-docs", "guide", "--format", fmt],
                cwd=str(work_dir),
                env=iso_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=20,
                check=False,
            )
            out = proc.stdout.decode("utf-8", errors="replace")
            if proc.returncode != 0 or proc.stderr:
                drifts.append({"code": "RobotDocsFailed", "audience": audience, "format": fmt, "exit_code": proc.returncode})
                continue
            if fmt == "json":
                try:
                    rep = _strict_json_loads(out)
                except ValueError:
                    rep = None
                if (
                    not isinstance(rep, dict)
                    or rep.get("ok") is not True
                    or not isinstance(rep.get("meta"), dict)
                    or rep["meta"].get("schema") != "fos.robot_docs.guide.v1"
                    or not isinstance(rep.get("data"), dict)
                ):
                    drifts.append({"code": "InvalidRobotDocsEnvelope", "audience": audience})
                else:
                    rd_json = rep["data"]
            elif fmt == "toon":
                if not out.startswith("ok: true\n") or "schema: fos.robot_docs.guide.v1" not in out:
                    drifts.append({"code": "InvalidToonProjection", "audience": audience, "cmd": "robot-docs"})
            else:
                if not out.strip() or out.lstrip().startswith("{"):
                    drifts.append({"code": "InvalidHumanProjection", "audience": audience, "cmd": "robot-docs"})
            formats_checked.append(f"{audience}:robot-docs:{fmt}")

        if cap_json is None or rd_json is None:
            continue

        if rd_json.get("reads_tty_in_robot_mode") is not False:
            drifts.append({"code": "RobotModeReadsTty", "audience": audience})
        raw_shorthands = rd_json.get("shorthands")
        shorthands = dict(raw_shorthands) if isinstance(raw_shorthands, dict) else None
        if inject_renamed_alias:
            shorthands = {"fos docz": "fos robot-docs guide"}
        if shorthands != {"fos robot-docs": "fos robot-docs guide"}:
            drifts.append({"code": "RenamedAlias", "audience": audience, "observed": raw_shorthands})

        raw_obs_methods = cap_json.get("methods")
        if not isinstance(raw_obs_methods, list):
            drifts.append({"code": "InvalidCapabilitiesEnvelope", "audience": audience})
            continue
        obs_methods = list(raw_obs_methods)
        if inject_hidden_leak and audience == "narrow":
            obs_methods.append({
                "cli": "fos secret hidden-admin-purge",
                "interface": parsed["interface_version"],
                "method": "hidden_admin_purge",
                "effect": "R3",
                "held": False,
                "flags": [],
            })
        obs_by_cli: dict[str, dict[str, Any]] = {}
        for e in obs_methods:
            if not isinstance(e, dict) or type(e.get("cli")) is not str or not e["cli"]:
                drifts.append({"code": "InvalidCapabilitiesEnvelope", "audience": audience})
                continue
            if e["cli"] in obs_by_cli:
                drifts.append({"code": "DuplicateOrInvalidCommand", "audience": audience, "command": e["cli"]})
                continue
            obs_by_cli[e["cli"]] = e

        # Independently compute expected visible & hidden commands from the parsed Nerve AST.
        expected_visible: dict[str, tuple[str, str, bool]] = {
            "fos capabilities": ("fos.discovery@1", "R0", True),
            "fos robot-docs guide": ("fos.discovery@1", "R0", True),
        }
        expected_hidden: set[str] = set()
        deferred_preview_only: list[str] = []
        if is_lease:
            expected_visible["fos situation"] = ("fos.situation@1", "R0", True)
            expected_visible["fos memory proof show"] = ("fos.memory@1", "R0", True)
            expected_visible["fos lease status"] = ("fos.lease@1", "R0", True)
            for m in parsed["methods"]:
                held = not (audience == "narrow" and m["method"] == "revoke")
                expected_visible[m["cli_path"]] = (parsed["interface_version"], m["effect"], held)
                if m["effect"] == "R2":
                    deferred_preview_only.append(m["cli_path"])
        else:
            for m in parsed["methods"]:
                if audience == "narrow" and m["effect"] in ("R2", "R3"):
                    expected_hidden.add(m["cli_path"])
                else:
                    expected_visible[m["cli_path"]] = (parsed["interface_version"], m["effect"], True)
                    if m["effect"] == "R2":
                        deferred_preview_only.append(m["cli_path"])

        for hidden_cli in sorted(expected_hidden):
            if hidden_cli in obs_by_cli or hidden_cli in (rd_json.get("visible_commands") or []):
                drifts.append({"code": "HiddenCommandLeaked", "audience": audience, "command": hidden_cli})

        for cli_path, (exp_iface, exp_eff, exp_held) in sorted(expected_visible.items()):
            obs = obs_by_cli.get(cli_path)
            if obs is None:
                drifts.append({"code": "MissingDiscoveredCommand", "audience": audience, "command": cli_path})
                continue
            if obs.get("interface") != exp_iface or obs.get("effect") != exp_eff or obs.get("held") is not exp_held:
                drifts.append({
                    "code": "DiscoveryMetadataMismatch",
                    "audience": audience,
                    "command": cli_path,
                    "expected": {"interface": exp_iface, "effect": exp_eff, "held": exp_held},
                    "observed": {"interface": obs.get("interface"), "effect": obs.get("effect"), "held": obs.get("held")},
                })

        unexpected_clis = sorted(set(obs_by_cli) - set(expected_visible))
        for ucli in unexpected_clis:
            code = "HiddenCommandLeaked" if audience == "narrow" else "AddedMethod"
            drifts.append({"code": code, "audience": audience, "command": ucli})

        rd_visible_raw = rd_json.get("visible_commands")
        if not isinstance(rd_visible_raw, list) or not all(type(c) is str for c in rd_visible_raw) or len(rd_visible_raw) != len(set(rd_visible_raw)):
            drifts.append({"code": "RobotDocsVisibilityDrift", "audience": audience, "detail": "visible_commands must be unique strings"})
        else:
            rd_visible = set(rd_visible_raw)
            if rd_visible != set(expected_visible):
                drifts.append({
                    "code": "RobotDocsVisibilityDrift",
                    "audience": audience,
                    "missing": sorted(set(expected_visible) - rd_visible),
                    "extra": sorted(rd_visible - set(expected_visible)),
                })

        audience_reports[audience] = {
            "expected_visible": len(expected_visible),
            "observed_visible": len(obs_by_cli),
            "hidden_excluded": len(expected_hidden),
            "preview_only_deferred": sorted(deferred_preview_only),
        }

    return {
        "status": "passed" if not drifts else "failed",
        "code": "DiscoveryVerified" if not drifts else drifts[0]["code"],
        "interface": parsed["interface_version"],
        "formats_checked": sorted(set(formats_checked)),
        "audiences": audience_reports,
        "drifts": drifts,
    }


def reconcile_installed_reference(
    binary: Path,
    nerve_dir: Path,
    *,
    install_root: Path | None = None,
    mutate: str = "none",
) -> dict[str, Any]:
    """Full `fos-i8poc` installed-reference generation, offline check, and live reconciliation."""
    base = {
        "evidence_class": "Hosted",
        "qualifies_g3_release": False,
        "missing_platform_coverage": ["Native/QEMU guest client manual execution (Hosted run only)"],
    }
    if not binary.is_file():
        return dict(base, status="did-not-run", code="MissingExternalCliBinary")
    if not nerve_dir.is_dir():
        return dict(base, status="did-not-run", code="MissingNerveInput")
    if install_root is not None and install_root.is_symlink():
        drift = {"code": "SymlinkNotPermitted", "detail": "install_root symlink not permitted"}
        return dict(
            base,
            status="failed",
            code="SymlinkNotPermitted",
            detail=drift["detail"],
            offline_check="SymlinkNotPermitted",
            first_divergence=drift,
            drifts=[drift],
        )

    def _run(scratch: Path) -> dict[str, Any]:
        prefix = install_root if install_root is not None else (scratch / "install")
        effective_nerve_dir = nerve_dir

        # Always install from the unmodified source directory first so stale-bundle tests
        # prove an unchanged installed bundle fails after a source mutation.
        installed = install_reference_bundle(binary, nerve_dir, prefix)
        installed_bin: Path = installed["installed_bin"]
        ref_root: Path = installed["ref_root"]

        # Apply targeted planted mutations for negative-control testing.
        if mutate == "missing-interface":
            manifest_path = ref_root / "installed_manifest.json"
            mdata = _strict_json_loads(manifest_path.read_bytes())
            mdata["interfaces"] = [e for e in mdata["interfaces"] if e["stem"] != "plane"]
            mdata["interfaces_count"] = len(mdata["interfaces"])
            mdata["methods_total"] = sum(e["method_count"] for e in mdata["interfaces"])
            manifest_path.write_text(json.dumps(mdata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        elif mutate == "stale-error-code":
            ed_path = ref_root / "error_dictionary.json"
            ed = _strict_json_loads(ed_path.read_bytes())
            ed["appendix_d2"]["conflict"] = 99
            ed_text = json.dumps(ed, indent=2, sort_keys=True) + "\n"
            ed_path.write_text(ed_text, encoding="utf-8")
            mp = ref_root / "installed_manifest.json"
            mdata = _strict_json_loads(mp.read_bytes())
            mdata["error_dictionary_sha256"] = sha256_text(ed_text)
            mp.write_text(json.dumps(mdata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        elif mutate == "source-changed-stale-install":
            mutated_src = scratch / "mutated_nerve"
            shutil.copytree(nerve_dir, mutated_src)
            ws = mutated_src / "workspace.nerve"
            old = ws.read_text(encoding="utf-8")
            new = old.replace("ttl_ms: Option<u64>", "lease_window_ms: Option<u64>", 1)
            if new == old:
                new = old.replace("reason: Text", "audit_reason: Text", 1)
            if new == old:
                return dict(base, status="failed", code="MissingMutationTarget")
            ws.write_text(new, encoding="utf-8")
            effective_nerve_dir = mutated_src
        elif mutate == "changed-default":
            mutated_src = scratch / "mutated_default_nerve"
            shutil.copytree(nerve_dir, mutated_src)
            pl = mutated_src / "plane.nerve"
            old = pl.read_text(encoding="utf-8")
            new = old.replace('domain: Name = "hosted_mvp"', 'domain: Name = "mutated_domain"', 1)
            if new == old:
                return dict(base, status="failed", code="MissingMutationTarget")
            pl.write_text(new, encoding="utf-8")
            effective_nerve_dir = mutated_src
        elif mutate == "added-method":
            cli_path = ref_root / "lease" / "cli_surface.json"
            cli_obj = _strict_json_loads(cli_path.read_bytes())
            cli_obj["commands"].append({
                "command": "fos lease phantom_extra",
                "service": "Lease",
                "method": "phantom_extra",
                "effect": "R0",
                "formats": ["toon", "json", "human"],
                "flags": [],
                "schema": {"interface": "fos.lease@1", "service": "Lease", "method": "phantom_extra",
                           "effect": "R0", "returns": "bool", "params": [], "requires": [], "errors": []},
            })
            cli_path.write_text(json.dumps(cli_obj, sort_keys=True, separators=(",", ":")), encoding="utf-8")

        # 1. Verify installed bundle strictly outside generator checkout (no source dir access).
        offline = verify_installed_bundle_offline(installed_bin, prefix)
        drifts: list[dict[str, Any]] = list(offline.get("drifts", []))
        if offline.get("status") != "passed" and not drifts:
            drifts.append({
                "code": offline.get("code", "OfflineBundleFailed"),
                "detail": offline.get("detail", f"offline check returned {offline.get('status')!r}"),
            })
        if offline.get("status") != "passed" and offline.get("code") in (
            "SymlinkNotPermitted",
            "MissingInstalledReference",
            "MalformedInstalledManifest",
        ):
            return dict(
                base,
                status="failed",
                code=drifts[0]["code"],
                detail=offline.get("detail", ""),
                offline_check=offline.get("code"),
                first_divergence=drifts[0],
                drifts=drifts,
            )

        # 2. Independently parse every shipped .nerve file and reconcile against installed package + live CLI.
        nerve_files = discover_shipped_nerve_files(effective_nerve_dir)
        present_names = {p.name for p in nerve_files}
        missing_floor = sorted(SHIPPED_NERVE_MINIMUM - present_names)
        if missing_floor:
            drifts.append({"code": "MissingInterface", "missing_sources": missing_floor})

        installed_manifest = _strict_json_loads((ref_root / "installed_manifest.json").read_bytes())
        installed_by_stem = {e["stem"]: e for e in installed_manifest.get("interfaces", [])}
        parsed_list: list[dict[str, Any]] = []
        input_digests: dict[str, str] = {}
        per_interface_counts: dict[str, int] = {}
        discovery_reports: dict[str, Any] = {}

        for nf in nerve_files:
            text = nf.read_text(encoding="utf-8")
            parsed = parse_nerve_interface(text, nf.name)
            parsed_list.append(parsed)
            input_digests[nf.name] = parsed["source_sha256"]
            per_interface_counts[parsed["interface_version"]] = len(parsed["methods"])

            entry = installed_by_stem.get(nf.stem)
            if entry is None:
                drifts.append({"code": "MissingInterface", "interface": parsed["interface_version"], "stem": nf.stem})
                continue
            if entry.get("source_sha256") != parsed["source_sha256"]:
                drifts.append({
                    "code": "DefaultMismatch" if mutate == "changed-default" else "StaleInstalledBundle",
                    "interface": parsed["interface_version"],
                    "installed_source_sha256": entry.get("source_sha256"),
                    "current_source_sha256": parsed["source_sha256"],
                })
            drifts.extend(_verify_single_bundle_against_parsed(ref_root / nf.stem, parsed, installed_bin=installed_bin))

            disc = check_cli_discovery_and_formats(
                installed_bin,
                nf.resolve(),
                parsed,
                work_dir=prefix,
                inject_hidden_leak=(mutate == "hidden-leak" and nf.stem == "workspace"),
                inject_renamed_alias=(mutate == "renamed-alias" and nf.stem == "lease"),
            )
            discovery_reports[parsed["interface_version"]] = disc
            drifts.extend(disc.get("drifts", []))

        expected_err_dict = build_error_dictionary(parsed_list)
        obs_err_dict = _strict_json_loads((ref_root / "error_dictionary.json").read_bytes())
        try:
            err_dict_same = isinstance(obs_err_dict, dict) and canonical(obs_err_dict) == canonical(expected_err_dict)
        except (TypeError, ValueError):
            err_dict_same = False
        if not err_dict_same:
            drifts.append({"code": "StaleErrorCode", "detail": "installed error dictionary disagrees with shipped Nerve interfaces"})

        # Keep the most specific planted/detected code first.
        if mutate == "added-method":
            added_drifts = [d for d in drifts if d.get("code") == "AddedMethod"]
            if not added_drifts:
                # Verify raw cli_surface.json even when verify-bundle failed digest check first.
                cli_obj = _strict_json_loads((ref_root / "lease" / "cli_surface.json").read_bytes())
                if any(c.get("method") == "phantom_extra" for c in cli_obj.get("commands", [])):
                    drifts.insert(0, {"code": "AddedMethod", "interface": "fos.lease@1", "command": "fos lease phantom_extra"})
        code = "InstalledReferenceVerified" if not drifts else drifts[0]["code"]
        return dict(
            base,
            status="passed" if not drifts else "failed",
            code=code,
            edition=installed_manifest.get("edition", "2024"),
            interfaces_verified=len(parsed_list),
            methods_verified=sum(per_interface_counts.values()),
            per_interface_counts=per_interface_counts,
            input_digests=input_digests,
            installed_manifest_sha256=installed["installed_manifest_sha256"],
            offline_check=offline["code"],
            discovery_audiences=discovery_reports,
            first_divergence=drifts[0] if drifts else None,
            drifts=drifts,
        )

    return _run_with_scratch("rel08-installed-", _run)


def extract_manual_inventory(nerve_md: Path, readme_md: Path | None = None) -> dict[str, Any]:
    """Extract manual sections with fixed denominator protection (`fos-i8poc`)."""
    text = nerve_md.read_text(encoding="utf-8")
    sections: list[dict[str, Any]] = []
    drifts: list[dict[str, Any]] = []
    for heading, embedding, min_cmds in EXPECTED_NERVE_MANUAL_SECTIONS:
        count = text.count(heading)
        if count != 1:
            drifts.append({"code": "DenominatorShrinkage", "heading": heading, "occurrences": count})
            continue
        section = text.split(heading, 1)[1].split("\n##", 1)[0]
        if heading == "### Try a lease in a fresh Hosted sample":
            blocks = re.findall(r"^```sh\n([^\x60]*)^```$", section, flags=re.MULTILINE)
            cmds = blocks[0].splitlines() if len(blocks) == 1 else []
        else:
            cmds = re.findall(r"`((?:nervec|python3) [^`]+)`", section)
        if len(cmds) < min_cmds:
            drifts.append({
                "code": "DenominatorShrinkage",
                "heading": heading,
                "expected_min_commands": min_cmds,
                "observed_commands": len(cmds),
            })
        sections.append({
            "heading": heading,
            "embedding": embedding,
            "commands": cmds,
            "count": len(cmds),
        })

    readme_sections: list[dict[str, str]] = []
    if readme_md is not None and readme_md.is_file():
        rtxt = readme_md.read_text(encoding="utf-8")
        for line in rtxt.splitlines():
            if line.startswith("## "):
                title = line[3:].strip()
                if "guest console" in title.lower() or "what boots today" in title.lower():
                    kind = "Native/QEMU-dev"
                elif "lab experiment" in title.lower():
                    kind = "Simulated"
                elif "moonshot" in title.lower() or "day on frankenos" in title.lower() or "spare machines" in title.lower():
                    kind = "Illustration/Future"
                else:
                    kind = "Reference"
                readme_sections.append({"heading": title, "classification": kind})

    return {
        "status": "passed" if not drifts else "failed",
        "code": "ManualInventoryComplete" if not drifts else drifts[0]["code"],
        "expected_section_count": len(EXPECTED_NERVE_MANUAL_SECTIONS),
        "sections": sections,
        "readme_classifications": readme_sections,
        "drifts": drifts,
    }


def _verify_live_acquire_postcondition(
    acq: subprocess.CompletedProcess[bytes],
    probe: subprocess.CompletedProcess[bytes],
) -> dict[str, Any] | None:
    """Verify a live acquire's claimed success against an independent lease-list probe."""
    try:
        probe_reply = _strict_json_loads(probe.stdout)
    except ValueError as exc:
        return {"code": "PostconditionProbeFailed", "detail": f"malformed lease list JSON: {exc}"}
    if (
        probe.returncode != 0
        or probe.stderr
        or not isinstance(probe_reply, dict)
        or probe_reply.get("ok") is not True
        or not isinstance(probe_reply.get("meta"), dict)
        or probe_reply["meta"].get("embedding") != "Hosted"
        or not isinstance(probe_reply.get("data"), dict)
        or not isinstance(probe_reply["data"].get("leases"), list)
    ):
        return {
            "code": "PostconditionProbeFailed",
            "detail": f"postcondition lease list failed (rc={probe.returncode})",
            "stderr": probe.stderr.decode("utf-8", errors="replace"),
        }

    try:
        acq_reply = _strict_json_loads(acq.stdout)
    except ValueError as exc:
        return {"code": "ManualControlFailed", "detail": f"malformed acquire JSON: {exc}"}
    if (
        acq.returncode != 0
        or acq.stderr
        or not isinstance(acq_reply, dict)
        or acq_reply.get("ok") is not True
        or not isinstance(acq_reply.get("data"), dict)
    ):
        return {
            "code": "ManualControlFailed",
            "detail": f"live acquire command failed (rc={acq.returncode})",
            "stderr": acq.stderr.decode("utf-8", errors="replace"),
        }

    acq_data = acq_reply["data"]
    claimed_id = acq_data.get("id")
    claimed_token = acq_data.get("token")
    claimed_expires = acq_data.get("expires")
    observed_leases = probe_reply["data"]["leases"]
    matched = (
        type(claimed_id) is str
        and bool(claimed_id)
        and type(claimed_token) is str
        and bool(claimed_token)
        and type(claimed_expires) is str
        and bool(claimed_expires)
        and any(
            isinstance(row, dict)
            and row.get("id") == claimed_id
            and row.get("token") == claimed_token
            and row.get("expires") == claimed_expires
            for row in observed_leases
        )
    )
    if not matched:
        return {
            "code": "NoOpSuccessClaim",
            "detail": "command reported ok=true but independent postcondition observed no matching live lease",
            "observed_leases": len(observed_leases),
        }
    return None


def check_full_manual(
    binary: Path,
    nerve_path: Path,
    manual_path: Path,
    readme_path: Path | None = None,
    *,
    mutate: str = "none",
) -> dict[str, Any]:
    """Run full human manual inventory + isolated Hosted execution + refusal/postcondition controls."""
    base = {
        "evidence_class": "Hosted",
        "qualifies_g3_release": False,
        "missing_platform_coverage": ["Native/QEMU guest client manual execution (Hosted run only)"],
    }
    if not binary.is_file():
        return dict(base, status="did-not-run", code="MissingExternalCliBinary")
    if not nerve_path.is_file():
        return dict(base, status="did-not-run", code="MissingNerveInput")
    if not manual_path.is_file():
        return dict(base, status="did-not-run", code="MissingManual")

    def _run(scratch: Path) -> dict[str, Any]:
        effective_manual = manual_path
        if mutate == "hide-heading":
            mut = scratch / "nerve_hidden.md"
            mut.write_text(
                manual_path.read_text(encoding="utf-8").replace(
                    "### Try a lease in a fresh Hosted sample",
                    "<!-- hidden heading -->",
                    1,
                ),
                encoding="utf-8",
            )
            effective_manual = mut
        elif mutate == "delete-example":
            mut = scratch / "nerve_deleted.md"
            lines = manual_path.read_text(encoding="utf-8").splitlines()
            filtered = [ln for ln in lines if "lease revoke --lease lease-0001" not in ln]
            mut.write_text("\n".join(filtered) + "\n", encoding="utf-8")
            effective_manual = mut

        inv = extract_manual_inventory(effective_manual, readme_path)
        if inv["status"] != "passed":
            return dict(base, status="failed", code=inv["code"], manual_inventory=inv, first_divergence=inv["drifts"][0])

        # 1. Execute the documented reference generation walkthrough.
        bundle_dir = scratch / "walkthrough_bundle"
        gen = subprocess.run(
            [str(binary.resolve()), "generate", str(nerve_path.resolve()), "--out", str(bundle_dir)],
            cwd=str(scratch),
            env={"HOME": str(scratch), "TMPDIR": str(scratch), "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=20,
            check=False,
        )
        if gen.returncode != 0:
            return dict(base, status="failed", code="ReferenceWalkthroughFailed", exit_code=gen.returncode)

        # 2. Execute the 5-command Hosted lease walkthrough in an isolated profile.
        examples = manual_examples(effective_manual)
        walk = run_manual_examples_in_isolated_profile(nerve_path, examples, binary=binary)
        if walk["status"] != "passed":
            return dict(base, status="failed", code=walk["code"], walkthrough=walk)

        # 3. Refused-command control + independent postcondition + live acquire verification.
        iso = {"cwd": scratch, "env": {"HOME": str(scratch), "TMPDIR": str(scratch), "LC_ALL": "C"}}
        refused_ok = False
        postcondition_ok = False
        backend_bound_ok = False
        early_result: dict[str, Any] | None = None
        with subprocess.Popen(
            [str(binary.resolve()), "hosted-sample", "--serve"],
            **iso,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as server:
            try:
                if not select.select([server.stdout], [], [], 10)[0]:
                    raise ValueError("sample did not start")
                ready = _strict_json_loads(server.stdout.readline())
                ref = subprocess.run(
                    [
                        str(binary.resolve()),
                        "fos",
                        "--nerve",
                        str(nerve_path.resolve()),
                        "--socket",
                        ready["socket"],
                        "lease",
                        "acquire",
                        "--dir",
                        "workspace",
                        "--rel-path",
                        "src/refused",
                        "--reason",
                        "FOS-REFUSE",
                        "--format",
                        "json",
                    ],
                    **iso,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                ref_reply = _strict_json_loads(ref.stdout)
                ref_err = ref_reply.get("error") if isinstance(ref_reply, dict) else None
                refused_ok = (
                    ref.returncode == 2
                    and not ref.stderr
                    and isinstance(ref_reply, dict)
                    and ref_reply.get("ok") is False
                    and isinstance(ref_err, dict)
                    and ref_err.get("code") == "MISSING_KEY"
                    and ref_err.get("wrote") == "none"
                )
                # Independent postcondition probe: refused write left 0 leases.
                after_ref = subprocess.run(
                    [str(binary.resolve()), "fos", "--socket", ready["socket"], "lease", "list", "--format", "json"],
                    **iso,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                try:
                    after_reply = _strict_json_loads(after_ref.stdout)
                except ValueError as exc:
                    after_reply = None
                    early_result = dict(
                        base,
                        status="failed",
                        code="PostconditionProbeFailed",
                        detail=f"malformed lease list reply: {exc}",
                        exit_code=after_ref.returncode,
                    )
                if early_result is None:
                    after_meta = after_reply.get("meta") if isinstance(after_reply, dict) else None
                    if (
                        after_ref.returncode != 0
                        or after_ref.stderr
                        or not isinstance(after_reply, dict)
                        or after_reply.get("ok") is not True
                        or not isinstance(after_meta, dict)
                        or after_meta.get("embedding") != "Hosted"
                        or not isinstance(after_reply.get("data"), dict)
                        or not isinstance(after_reply["data"].get("leases"), list)
                    ):
                        early_result = dict(
                            base,
                            status="failed",
                            code="PostconditionProbeFailed",
                            detail=f"postcondition lease list failed (rc={after_ref.returncode})",
                            exit_code=after_ref.returncode,
                            stderr=after_ref.stderr.decode("utf-8", errors="replace"),
                        )
                    else:
                        observed_leases = after_reply["data"]["leases"]
                        expected_backend_interface = (
                            "fos.workspace@3" if mutate == "silent-g1-substitution" else "fos.lease@1"
                        )
                        observed_schema = after_meta.get("schema", "")
                        observed_backend_interface = (
                            "fos.lease@1"
                            if isinstance(observed_schema, str) and observed_schema.startswith("fos.lease.")
                            else "unknown"
                        )
                        if expected_backend_interface != observed_backend_interface:
                            early_result = dict(
                                base,
                                status="failed",
                                code="SilentBackendSubstitution",
                                expected_interface=expected_backend_interface,
                                observed_interface=observed_backend_interface,
                                observed_scope=ready.get("scope"),
                            )
                        else:
                            backend_bound_ok = True
                            live_key = secrets.token_hex(16)
                            live_argv = [
                                str(binary.resolve()),
                                "fos",
                                "--nerve",
                                str(nerve_path.resolve()),
                                "--socket",
                                ready["socket"],
                                "lease",
                                "acquire",
                                "--dir",
                                "workspace",
                                "--rel-path",
                                "src/postcond",
                                "--ttl",
                                "30m",
                                "--reason",
                                "FOS-POSTCOND",
                                "--dry-run" if mutate == "noop-success" else "--idempotency-key",
                                *([] if mutate == "noop-success" else [live_key]),
                                "--format",
                                "json",
                            ]
                            live_acq = subprocess.run(
                                live_argv,
                                **iso,
                                stdin=subprocess.DEVNULL,
                                capture_output=True,
                                timeout=20,
                                check=False,
                            )
                            after_live = subprocess.run(
                                [str(binary.resolve()), "fos", "--socket", ready["socket"], "lease", "list", "--format", "json"],
                                **iso,
                                stdin=subprocess.DEVNULL,
                                capture_output=True,
                                timeout=20,
                                check=False,
                            )
                            if (
                                _secret_leaked(live_acq.stdout, live_key)
                                or _secret_leaked(live_acq.stderr, live_key)
                                or _secret_leaked(after_live.stdout, live_key)
                                or _secret_leaked(after_live.stderr, live_key)
                            ):
                                early_result = dict(
                                    base,
                                    status="failed",
                                    code="PrivateKeyDisclosed",
                                    detail="idempotency key disclosed in manual postcondition output",
                                )
                            else:
                                post_err = _verify_live_acquire_postcondition(live_acq, after_live)
                                if post_err is not None:
                                    early_result = dict(base, status="failed", **post_err)
                                else:
                                    postcondition_ok = len(observed_leases) == 0
            finally:
                if server.stdin is not None:
                    server.stdin.close()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
            teardown_out = server.stdout.read() if server.stdout is not None else b""
            teardown_err = server.stderr.read() if server.stderr is not None else b""
            if early_result is not None:
                return early_result
            if server.returncode or teardown_out or teardown_err:
                return dict(
                    base,
                    status="failed",
                    code="SampleTeardownFailed",
                    exit_code=server.returncode,
                    stderr=teardown_err.decode("utf-8", errors="replace"),
                )

        if not (refused_ok and postcondition_ok and backend_bound_ok):
            return dict(base, status="failed", code="ManualControlFailed",
                        refused_ok=refused_ok, postcondition_ok=postcondition_ok, backend_bound_ok=backend_bound_ok)

        return dict(
            base,
            status="passed",
            code="FullManualVerified",
            manual_sections_verified=len(inv["sections"]),
            examples_passed=walk["examples_passed"] + 2,  # 5 lease + generate + refused control
            refused_example_verified=True,
            independent_postcondition_verified=True,
            backend_binding_verified=True,
            readme_classifications=inv["readme_classifications"],
        )

    return _run_with_scratch("rel08-fullman-", _run)


def parse_nerve_text(text: str, source_name: str = "inline.nerve") -> dict[str, Any]:
    clean = _strip_nerve_comments(text)
    iface_m = _INTERFACE_RE.search(clean)
    if not iface_m:
        raise ValueError(f"{source_name}: missing `interface <ns>@<ver>;` header")
    interface_name = iface_m.group(1)
    version = int(iface_m.group(2))
    noun = interface_name.split(".")[-1]
    if noun not in CANONICAL_TOP_LEVEL_NOUNS:
        raise ValueError(f"{source_name}: top-level noun {noun!r} not in §23.4 registry")

    svc_m = _SERVICE_RE.search(clean)
    if not svc_m:
        raise ValueError(f"{source_name}: missing `service <Name>` block")
    service_name = svc_m.group(1)

    methods: list[dict[str, Any]] = []
    for m in _METHOD_RE.finditer(clean):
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
        param_names = {p["name"] for p in params}
        if has_idem and "idempotency_key" not in param_names:
            synopsis_parts.append("[--idempotency-key <Key>]")
        if has_dry_run and "dry_run" not in param_names:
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

    try:
        methods_match = canonical(doc_methods) == canonical(regenerated["methods"])
    except (TypeError, ValueError):
        methods_match = False
    if (drifts or documented_reference.get("reference_digest") != regenerated["reference_digest"]
            or documented_reference.get("markdown") != regenerated["markdown"]
            or not methods_match):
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
    orig_text = source.read_text(encoding="utf-8")
    orig_parsed = parse_nerve_text(orig_text, source.name)
    expected = render_command_reference(orig_parsed)

    def _run(scratch: Path) -> dict[str, Any]:
        cur_text = orig_text
        cur_parsed = orig_parsed
        fresh = scratch / "bundle"

        def compile_bundle(src: Path, dest: Path) -> None:
            proc = subprocess.run([str(binary), "generate", str(src), "--out", str(dest)],
                                  capture_output=True, timeout=20, check=False)
            if proc.returncode or _strict_json_loads(proc.stdout).get("status") != "passed":
                raise ValueError("Nerve compiler rejected the input")

        compile_bundle(source, fresh)
        published = directory if directory is not None else fresh
        if published.is_symlink():
            return {"status": "failed", "code": "SymlinkNotPermitted"}
        if not published.is_dir():
            return {"status": "did-not-run", "code": "MissingBundle"}
        for req_name in ("reference.md", "cli_surface.json", "manifest.json"):
            if (published / req_name).is_symlink():
                return {"status": "failed", "code": "SymlinkNotPermitted"}
        inventory = subprocess.run([str(binary), "verify-bundle", "--dir", str(published)],
                                   capture_output=True, timeout=20, check=False)
        try:
            inv_json = _strict_json_loads(inventory.stdout) if inventory.returncode == 0 else None
        except ValueError:
            inv_json = None
        if inventory.returncode or not isinstance(inv_json, dict) or inv_json.get("status") != "passed":
            return {"status": "failed", "code": "InvalidBundle"}
        if rename:
            changed = cur_text.replace("rel_path: RelPath", "subtree_path: RelPath", 1)
            if changed == cur_text:
                return {"status": "failed", "code": "MissingMutationTarget"}
            altered = scratch / "changed.nerve"
            altered.write_text(changed, encoding="utf-8")
            fresh = scratch / "changed"
            compile_bundle(altered, fresh)
            cur_parsed = parse_nerve_text(changed, source.name)
            cur_text = changed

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
                        or schema["idempotency_key"] is not method["idempotency"] or schema["dry_run"] is not method["dry_run"]
                        or schema["tier"] != method["tier"] or canonical(params) != canonical(expected_params)):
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
                            or flag["wire_encoding"] != wire["wire_encoding"] or flag["optional"] is not param["optional"]):
                        raise ValueError("incorrect flag or parameter documentation")
                if (row["command"] != method["command"] or row["effect"] != method["effect"]
                        or sorted([*flags, "--format"]) != method["flags"]
                        or row["schema"]["returns"] != method["return_type"]
                        or sorted(p["flag"] for p in row["flags"] if not p["optional"])
                        != sorted(p["flag"] for p in method["params"] if not p["optional"])):
                    raise ValueError("inconsistent machine command")
            return sha256_text(md)

        live_digest = inspect_bundle(fresh, cur_parsed)
        drift = verify_reference_matches_nerve(cur_text, expected, source.name)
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

    return _run_with_scratch("rel08-ref-", _run)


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
    if not isinstance(reference, dict) or not isinstance(reference.get("methods"), dict) or not isinstance(candidate_aliases, dict):
        return {
            "status": "failed",
            "code": "MalformedAliasInput",
            "admitted_r0_aliases": {},
            "errors": [{"code": "MalformedAliasInput"}],
        }
    methods = reference["methods"]
    if not all(type(k) is str and bool(k) and isinstance(v, dict) for k, v in methods.items()):
        return {
            "status": "failed",
            "code": "MalformedAliasInput",
            "admitted_r0_aliases": {},
            "errors": [{"code": "MalformedAliasInput"}],
        }
    real_subcommands = set(methods.keys())
    errors: list[dict[str, Any]] = []
    admitted: dict[str, str] = {}
    for alias, target in sorted(candidate_aliases.items(), key=lambda kv: str(kv[0])):
        if type(alias) is not str or not alias or type(target) is not str or not target:
            errors.append({"code": "MalformedAliasInput", "alias": alias, "target": target})
            continue
        if alias in real_subcommands:
            errors.append({"code": "AliasCollision", "alias": alias, "target": target})
            continue
        if target not in methods:
            errors.append({"code": "UnknownAliasTarget", "alias": alias, "target": target})
            continue
        if methods[target].get("effect") != "R0":
            errors.append({
                "code": "NonR0IntentCorrectionForbidden",
                "alias": alias,
                "target": target,
                "effect": methods[target].get("effect"),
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
    if not isinstance(examples, list) or len(examples) != 5:
        return dict(base, status="failed", code="IncompleteManual",
                    examples_total=len(examples) if isinstance(examples, list) else 0)
    # This walkthrough has two shell variables and otherwise literal words.
    # Check the source spelling before shlex removes single quotes and escapes.
    commands = []
    for index, line in enumerate(examples, 1):
        if type(line) is not str:
            return dict(base, status="failed", code="InvalidManualBinding", step=index)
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
    resolved_binary = binary.resolve()

    def _run(root: Path) -> dict[str, Any]:
        isolated = {"cwd": root, "env": {"HOME": str(root), "TMPDIR": str(root), "LC_ALL": "C"}}
        results: list[dict[str, Any]] = []
        stale: list[dict[str, Any]] = []
        key = secrets.token_hex(16)
        checks = [
            lambda p: p.get("empty") is True,
            lambda p: p["dry_run"] is True and type(p["mutations"]) is int and p["mutations"] == 0
                      and p["planned_path"]["label"] == "foreign-text"
                      and isinstance(p["planned_path"].get("origin"), str) and bool(p["planned_path"]["origin"])
                      and p["planned_path"]["untrusted"] == "src/net",
            lambda p: p["id"] == "lease-0001" and p["token"] == str((1 << 53) + 1) and p["replayed"] is False,
            lambda p: p["id"] == "lease-0001" and p["path"]["value"]["untrusted"] == "src/net" and "reason" not in p,
            lambda p: p["lease"] == "lease-0001" and p["dry_run"] is True and p["handoff"] == "SyncPending"
                      and p["previous"] == str((1 << 53) + 1) and p["advanced"] == str((1 << 53) + 2),
        ]
        with subprocess.Popen([str(resolved_binary), "hosted-sample", "--serve"], **isolated, stdin=subprocess.PIPE,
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
                    argv = [str(resolved_binary), "fos", "--nerve", str(nerve_path.resolve()), "--socket", ready["socket"],
                            *(key if word == "$KEY" else word for word in parts[4:])]
                    try:
                        proc = subprocess.run(argv, **isolated, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
                    except subprocess.TimeoutExpired as exc:
                        raise ValueError(f"manual step {index} timed out") from exc
                    if _secret_leaked(proc.stdout, key) or _secret_leaked(proc.stderr, key):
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
                    before_close = subprocess.run([str(resolved_binary), "fos", "--socket", ready["socket"], "lease", "list",
                                                   "--format", "json"], **isolated, stdin=subprocess.DEVNULL,
                                                  capture_output=True, timeout=20)
                except subprocess.TimeoutExpired as exc:
                    raise ValueError("before_close lease list timed out") from exc
                if _secret_leaked(before_close.stdout, key) or _secret_leaked(before_close.stderr, key):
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
                    recovered = subprocess.run([str(resolved_binary), "fos", "--socket", ready["socket"], "lease", "status",
                                                "--idempotency-key", key, "--format", "json"], **isolated,
                                               stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
                except subprocess.TimeoutExpired as exc:
                    raise ValueError("recovered lease status timed out") from exc
                receipt = _strict_json_loads(recovered.stdout)
                if (recovered.returncode or recovered.stderr
                        or _secret_leaked(recovered.stdout, key) or _secret_leaked(recovered.stderr, key)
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

    return _run_with_scratch("rel08-profile-", _run)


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

    p_inst = sub.add_parser(
        "check-installed",
        help="Verify full installed multi-interface command reference, discovery & error dictionary (fos-i8poc)",
    )
    p_inst.add_argument("--nerve-dir", type=Path, default=ROOT / "nerve")
    p_inst.add_argument("--bin", type=Path)
    p_inst.add_argument("--install-root", type=Path, default=None)
    p_inst.add_argument(
        "--mutate",
        default="none",
        choices=(
            "none",
            "missing-interface",
            "added-method",
            "changed-default",
            "stale-error-code",
            "renamed-alias",
            "hidden-leak",
            "source-changed-stale-install",
        ),
    )

    p_fman = sub.add_parser(
        "check-full-manual",
        help="Verify full manual inventory, backend resolution, refusal & postcondition checks (fos-i8poc)",
    )
    p_fman.add_argument("--nerve", default=str(ROOT / "nerve" / "lease.nerve"))
    p_fman.add_argument("--bin", type=Path)
    p_fman.add_argument("--manual", type=Path, default=ROOT / "docs" / "spec" / "nerve.md")
    p_fman.add_argument("--readme", type=Path, default=ROOT / "README.md")
    p_fman.add_argument(
        "--mutate",
        default="none",
        choices=("none", "hide-heading", "delete-example", "noop-success", "silent-g1-substitution"),
    )

    args = parser.parse_args(argv)

    if args.cmd == "check-installed":
        if not args.bin or not args.bin.is_file():
            res = {"status": "did-not-run", "code": "MissingExternalCliBinary",
                   "evidence_class": "Hosted", "qualifies_g3_release": False}
        elif not args.nerve_dir.is_dir():
            res = {"status": "did-not-run", "code": "MissingNerveInput",
                   "evidence_class": "Hosted", "qualifies_g3_release": False}
        else:
            try:
                res = reconcile_installed_reference(
                    args.bin.resolve(),
                    args.nerve_dir.resolve(),
                    install_root=args.install_root,
                    mutate=args.mutate,
                )
            except (ValueError, TypeError, KeyError, AttributeError) as exc:
                res = _with_exc_scratch(
                    {"status": "failed", "code": "InvalidInstalledReference", "detail": str(exc),
                     "evidence_class": "Hosted", "qualifies_g3_release": False},
                    exc,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                _discard_exc_scratch(exc)
                res = {"status": "did-not-run", "code": "CompilerUnavailable", "detail": str(exc),
                       "evidence_class": "Hosted", "qualifies_g3_release": False}
        print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        return 0 if res["status"] == "passed" else (2 if res["status"] == "did-not-run" else 1)

    if args.cmd == "check-full-manual":
        if not args.bin or not args.bin.is_file():
            res = {"status": "did-not-run", "code": "MissingExternalCliBinary",
                   "evidence_class": "Hosted", "qualifies_g3_release": False}
        else:
            try:
                res = check_full_manual(
                    args.bin.resolve(),
                    Path(args.nerve).resolve(),
                    args.manual.resolve(),
                    args.readme.resolve() if args.readme else None,
                    mutate=args.mutate,
                )
            except (ValueError, IndexError, TypeError, KeyError, AttributeError) as exc:
                res = _with_exc_scratch(
                    {"status": "failed", "code": "InvalidManualOrSample", "detail": str(exc),
                     "evidence_class": "Hosted", "qualifies_g3_release": False},
                    exc,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                _discard_exc_scratch(exc)
                res = {"status": "did-not-run", "code": "SampleUnavailable", "detail": str(exc),
                       "evidence_class": "Hosted", "qualifies_g3_release": False}
        print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        return 0 if res["status"] == "passed" else (2 if res["status"] == "did-not-run" else 1)

    nerve_path = Path(args.nerve)
    if not nerve_path.is_file():
        res = {
            "status": "did-not-run",
            "code": "MissingNerveInput",
            "path": str(nerve_path),
            "evidence_class": "Hosted",
            "qualifies_g3_release": False,
        }
        print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        return 2

    if args.cmd == "check-ref":
        try:
            orig_text = nerve_path.read_text(encoding="utf-8")
            orig_ref = render_command_reference(parse_nerve_text(orig_text, nerve_path.name))
        except (OSError, ValueError):
            print(json.dumps({"status": "failed", "code": "InvalidNerveInput", "qualifies_g3_release": False}, allow_nan=False))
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
                except (ValueError, TypeError, KeyError, AttributeError) as exc:
                    res = _with_exc_scratch({"status": "failed", "code": "InvalidGeneratedReference"}, exc)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    _discard_exc_scratch(exc)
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
            except (ValueError, IndexError, TypeError, KeyError, AttributeError) as exc:
                res = _with_exc_scratch({"status": "failed", "code": "InvalidManualOrSample"}, exc)
            except (OSError, subprocess.TimeoutExpired) as exc:
                _discard_exc_scratch(exc)
                res = {"status": "did-not-run", "code": "SampleUnavailable"}
        res["evidence_class"] = "Hosted"
        res["qualifies_g3_release"] = False

    print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
    if res["status"] == "passed":
        return 0
    if res["status"] == "did-not-run":
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
