#!/usr/bin/env python3
"""LAB.14 G1 (`fos-hkg98`: `fos-ll5c`, `fos-5tkf`, `fos-4mir`, `fos-n0cp`, `fos-qe8m`, `fos-8e0x`):
Independent Nerve contract validator, M22 causal reference history checker, and
co-mutation resistance verifier (`FOS-INV-57`, `DEC-87`, plan §§23.2 & 29.3.1).

Architectural independence (`DEC-87`):
  This validator shares ZERO code with `crates/tools/nervec/`. It parses
  `nerve/lease.nerve` independently from raw text, checks client preconditions,
  server outcome projections, payer preservation, authority monotonicity,
  durability evidence, initialization/binary proof freshness, and causally
  linked M22 histories from first principles. When a generated adapter and its
  generator-emitted expected answers are mutated in tandem (`fos-qe8m`), this
  independent validator still rejects the defective pair.
"""

from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LEASE_NERVE = ROOT / "nerve" / "lease.nerve"
VALIDATOR_VERSION = "lab14-independent-validator/1.1.0"

EFFECT_RANK: dict[str, int] = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}
REQUIRED_OUTCOME_CLASSES: tuple[str, ...] = (
    "ok",
    "timeout",
    "partial_failure",
    "cancelled",
    "recovered",
)
REQUIRED_MANDATORY_OBLIGATIONS: tuple[str, ...] = (
    "payer_preserved",
    "authority_monotone",
    "durability_honest",
    "cleanup_bounded",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_digest(obj: Any) -> str:
    return sha256_bytes(json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"))


def _strip_nerve_comments(src: str) -> str:
    """Remove `// ...` and `/* ... */` comments outside quoted strings before regex parsing."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                out.append(src[i])
                if src[i] == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
        elif ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.extend("  ")
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out.extend("  ")
                    i += 2
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_nerve_contract_independently(src: str) -> dict[str, Any]:
    """Minimal independent parser for `.nerve` interface specs (zero shared code with nervec)."""
    cleaned = _strip_nerve_comments(src)
    iface_m = re.search(r"\binterface\s+([a-zA-Z0-9_.]+)@(\d+)\s*;", cleaned)
    if not iface_m:
        raise ValueError("missing interface header in nerve source")
    iface_name = iface_m.group(1)
    iface_major = int(iface_m.group(2))

    declared_methods = re.findall(r"\bmethod\s+([a-zA-Z0-9_]+)\s*\(", cleaned)
    methods: dict[str, dict[str, Any]] = {}
    block_re = re.compile(
        r"\bmethod\s+([a-zA-Z0-9_]+)\s*\([^)]*\)\s*(?:->\s*[^{]+)?\{([^}]*)\}",
        re.DOTALL,
    )
    for m in block_re.finditer(cleaned):
        mname, body = m.group(1), m.group(2)
        if mname in methods:
            raise ValueError(f"duplicate method `{mname}` in nerve source")
        effs = re.findall(r"\beffect\s+([^\s;]+)\s*;", body)
        if len(effs) != 1 or effs[0] not in EFFECT_RANK:
            raise ValueError(f"method `{mname}` requires exactly one valid effect class (found {effs!r})")
        reqs = [r.strip() for r in re.findall(r"\brequires\s+([^;]+);", body)]
        errs_raw = re.findall(r"\berrors\s+([^;]+);", body)
        parsed_errs: list[str] = []
        for chunk in errs_raw:
            parsed_errs.extend(x.strip() for x in chunk.strip("[]").split(",") if x.strip())
        idem_m = re.search(r"\bidempotency\s+([a-zA-Z0-9_]+)\s*;", body)
        methods[mname] = {
            "name": mname,
            "effect": effs[0],
            "requires": sorted(reqs),
            "idempotency": idem_m.group(1) if idem_m else "natural",
            "dry_run": bool(re.search(r"\bdry_run\s*;", body)),
            "errors": sorted(set(parsed_errs)),
        }

    if len(declared_methods) != len(methods):
        raise ValueError("unclosed, malformed, or duplicate method block in nerve source")
    if not methods:
        raise ValueError("no methods parsed from nerve source")

    return {
        "interface": f"{iface_name}@{iface_major}",
        "contract_sha256": sha256_bytes(src.encode("utf-8")),
        "methods": methods,
    }


def make_clean_live_digests(contract: dict[str, Any]) -> dict[str, str]:
    return {
        "contract_sha256": contract["contract_sha256"],
        "binary_sha256": sha256_bytes(b"fos-nerve-adapter-binary-v1"),
        "adapter_sha256": sha256_bytes(b"fos-nerve-adapter-ir-v1"),
        "decoder_sha256": sha256_bytes(b"fos-nerve-decoder-v1"),
        "init_proof_sha256": sha256_bytes(b"fos-nerve-init-assumption-v1"),
        **{f"publication:{mname}": sha256_bytes(f"cert-pub:{mname}".encode("utf-8")) for mname in contract["methods"]},
    }


def make_clean_binding(contract: dict[str, Any], live_digests: dict[str, str]) -> dict[str, Any]:
    """Construct a clean, compliant G1 Nerve binding artifact for `fos.lease@1`."""
    bound_methods: dict[str, Any] = {}
    for mname, spec in contract["methods"].items():
        bound_methods[mname] = {
            "client_effect": spec["effect"],
            "server_effect": spec["effect"],
            "client_requires": list(spec["requires"]),
            "server_requires": list(spec["requires"]),
            "projected_outcomes": list(REQUIRED_OUTCOME_CLASSES),
            "projected_errors": list(spec["errors"]),
            "mandatory_obligations": {
                "payer_preserved": "proved",
                "authority_monotone": "proved",
                "durability_honest": "proved",
                "cleanup_bounded": "proved",
            },
            "durability_claim": {
                "claims_durable_commit": spec["effect"] in ("R1", "R2", "R3"),
                "durability_class": "Durable" if spec["effect"] in ("R1", "R2", "R3") else "ReadOnly",
                "certified_publication_proof": (
                    live_digests[f"publication:{mname}"]
                    if spec["effect"] in ("R1", "R2", "R3")
                    else ""
                ),
            },
        }
    return {
        "interface": contract["interface"],
        "validator_version": VALIDATOR_VERSION,
        "coverage_complete": True,
        "digests": copy.deepcopy(live_digests),
        "methods": bound_methods,
    }


def is_str_list(val: Any) -> bool:
    return isinstance(val, list) and all(type(x) is str for x in val)


def validate_binding(
    contract: dict[str, Any],
    binding: dict[str, Any],
    live_digests: dict[str, str],
) -> dict[str, Any]:
    """Independent Nerve binding validator (`fos-ll5c`, `fos-4mir`, `fos-n0cp`, `FOS-INV-57`)."""
    if not isinstance(binding, dict):
        return {"status": "failed", "code": "MALFORMED_BINDING", "step": 0}

    # 1. Interface identity, validator version & complete coverage check (`§23.2`).
    if binding.get("interface") != contract["interface"]:
        return {
            "status": "failed",
            "code": "INTERFACE_MISMATCH",
            "detail": f"binding interface {binding.get('interface')!r} != {contract['interface']!r}",
            "step": 1,
        }
    if binding.get("validator_version") != VALIDATOR_VERSION:
        return {
            "status": "failed",
            "code": "STALE_BINARY_OR_INIT_PROOF",
            "detail": f"validator_version {binding.get('validator_version')!r} != {VALIDATOR_VERSION!r}",
            "step": 1,
        }
    if binding.get("coverage_complete") is not True:
        return {
            "status": "failed",
            "code": "INCONCLUSIVE_MANDATORY_OBLIGATION",
            "detail": "binding coverage_complete is not true",
            "step": 1,
        }

    # 2. Evidence invalidation on any binary / adapter / decoder / init-proof / contract drift (`fos-n0cp`).
    digests = binding.get("digests")
    if not isinstance(digests, dict):
        return {
            "status": "failed",
            "code": "STALE_BINARY_OR_INIT_PROOF",
            "detail": "missing digests object",
            "step": 2,
        }
    for key in ("contract_sha256", "binary_sha256", "adapter_sha256", "decoder_sha256", "init_proof_sha256"):
        if type(digests.get(key)) is not str or digests.get(key) != live_digests.get(key):
            return {
                "status": "failed",
                "code": "STALE_BINARY_OR_INIT_PROOF",
                "detail": f"digest mismatch for {key}: observed={digests.get(key)!r} expected={live_digests.get(key)!r}",
                "step": 2,
            }

    # 3. Per-method precondition, projection, obligation, and durability checks (`fos-ll5c`, `fos-n0cp`).
    bound_methods = binding.get("methods")
    if not isinstance(bound_methods, dict):
        return {"status": "failed", "code": "MALFORMED_BINDING", "step": 3}

    extra_methods = sorted(set(bound_methods) - set(contract["methods"]))
    if extra_methods:
        return {
            "status": "failed",
            "code": "UNDECLARED_METHOD",
            "detail": f"binding exposes undeclared method(s): {extra_methods}",
            "step": 3,
        }

    step = 3
    for mname, spec in sorted(contract["methods"].items()):
        step += 1
        bm = bound_methods.get(mname)
        if not isinstance(bm, dict):
            return {
                "status": "failed",
                "code": "PRECONDITION_GAP",
                "method": mname,
                "detail": f"method `{mname}` missing from binding",
                "step": step,
            }
        if (
            not is_str_list(bm.get("client_requires"))
            or not is_str_list(bm.get("server_requires"))
            or not is_str_list(bm.get("projected_outcomes"))
            or not is_str_list(bm.get("projected_errors"))
        ):
            return {
                "status": "failed",
                "code": "MALFORMED_BINDING",
                "method": mname,
                "detail": "binding requirement/projection fields must be lists of strings",
                "step": step,
            }

        # Reject missing, unknown, or inconclusive mandatory obligations.
        obligations = bm.get("mandatory_obligations")
        if not isinstance(obligations, dict) or not obligations:
            return {
                "status": "failed",
                "code": "INCONCLUSIVE_MANDATORY_OBLIGATION",
                "method": mname,
                "detail": "missing mandatory_obligations map",
                "step": step,
            }
        missing_obs = [k for k in REQUIRED_MANDATORY_OBLIGATIONS if k not in obligations]
        if missing_obs:
            return {
                "status": "failed",
                "code": "INCONCLUSIVE_MANDATORY_OBLIGATION",
                "method": mname,
                "detail": f"missing required mandatory obligation(s): {missing_obs}",
                "step": step,
            }
        for ob_name, ob_state in sorted(obligations.items()):
            if ob_state != "proved":
                return {
                    "status": "failed",
                    "code": "INCONCLUSIVE_MANDATORY_OBLIGATION",
                    "method": mname,
                    "detail": f"mandatory obligation `{ob_name}` has state `{ob_state}` (must be `proved`)",
                    "step": step,
                }

        # Precondition soundness: server must not require capabilities the client contract didn't enforce,
        # AND binding must not silently strip capabilities declared in the authoritative Nerve spec!
        spec_reqs = set(spec["requires"])
        client_reqs = set(bm.get("client_requires", []))
        server_reqs = set(bm.get("server_requires", []))
        if not spec_reqs.issubset(client_reqs):
            return {
                "status": "failed",
                "code": "AUTHORITY_RESTORATION",
                "method": mname,
                "detail": f"client binding dropped spec requirements {sorted(spec_reqs - client_reqs)}",
                "step": step,
            }
        if not server_reqs.issubset(client_reqs):
            return {
                "status": "failed",
                "code": "PRECONDITION_GAP",
                "method": mname,
                "detail": f"server requires {sorted(server_reqs - client_reqs)} not enforced by client contract",
                "step": step,
            }

        # Effect class soundness: binding cannot downgrade the Nerve spec's declared effect
        # class, and server effect cannot silently exceed declared client effect bound.
        ceff = bm.get("client_effect")
        seff = bm.get("server_effect")
        spec_eff = spec["effect"]
        if ceff not in EFFECT_RANK or seff not in EFFECT_RANK:
            return {
                "status": "failed",
                "code": "PRECONDITION_GAP",
                "method": mname,
                "detail": f"invalid client/server effect ({ceff!r}, {seff!r})",
                "step": step,
            }
        if EFFECT_RANK[ceff] < EFFECT_RANK[spec_eff] or EFFECT_RANK[seff] < EFFECT_RANK[spec_eff]:
            return {
                "status": "failed",
                "code": "AUTHORITY_RESTORATION",
                "method": mname,
                "detail": f"binding downgraded effect ({ceff!r}, {seff!r}) below spec effect {spec_eff!r}",
                "step": step,
            }
        if EFFECT_RANK[seff] > EFFECT_RANK[ceff]:
            return {
                "status": "failed",
                "code": "PRECONDITION_GAP",
                "method": mname,
                "detail": f"server effect {seff!r} exceeds client effect {ceff!r}",
                "step": step,
            }
        if EFFECT_RANK[ceff] > EFFECT_RANK[spec_eff]:
            return {
                "status": "failed",
                "code": "EFFECT_ABOVE_BOUND",
                "method": mname,
                "detail": f"binding raised effect ({ceff!r}, {seff!r}) above spec effect {spec_eff!r}",
                "step": step,
            }

        # Outcome coverage: every server outcome class (ok, timeout, partial_failure, cancelled, recovered)
        # and every declared error must project to a legal client trace (`fos-ll5c`).
        projected = set(bm.get("projected_outcomes", []))
        missing_outcomes = sorted(set(REQUIRED_OUTCOME_CLASSES) - projected)
        if missing_outcomes:
            return {
                "status": "failed",
                "code": "UNPROJECTED_SERVER_OUTCOME",
                "method": mname,
                "detail": f"server outcomes not projected to client: {missing_outcomes}",
                "step": step,
            }
        proj_errs = set(bm.get("projected_errors", []))
        missing_errs = sorted(set(spec["errors"]) - proj_errs)
        if missing_errs:
            return {
                "status": "failed",
                "code": "UNPROJECTED_SERVER_OUTCOME",
                "method": mname,
                "detail": f"declared errors missing from client projection: {missing_errs}",
                "step": step,
            }

        # Durability honesty (`fos-n0cp`, `FOS-INV-57`): never rename volatile memory freeze to durable commit!
        dclaim = bm.get("durability_claim")
        if not isinstance(dclaim, dict) or type(dclaim.get("claims_durable_commit")) is not bool:
            return {
                "status": "failed",
                "code": "VOLATILE_AS_DURABLE",
                "method": mname,
                "detail": "missing or malformed durability_claim",
                "step": step,
            }
        if dclaim["claims_durable_commit"] or dclaim.get("durability_class") == "Durable":
            proof = dclaim.get("certified_publication_proof")
            # A proof is the digest of evidence that is here, and not any text.
            live = live_digests.get(f"publication:{mname}")
            if dclaim.get("durability_class") != "Durable" or live is None or proof != live:
                return {
                    "status": "failed",
                    "code": "VOLATILE_AS_DURABLE",
                    "method": mname,
                    "detail": (
                        f"durable commit/class claimed without Durable class and live publication proof "
                        f"(observed class={dclaim.get('durability_class')!r})"
                    ),
                    "step": step,
                }

    return {
        "status": "passed",
        "code": "BINDING_VERIFIED",
        "validator_version": VALIDATOR_VERSION,
        "methods_checked": len(contract["methods"]),
        "binding_digest": canonical_digest(binding),
    }


def reference_m22_commit_history() -> list[dict[str, Any]]:
    """Hand-authored M22 causally linked success history (`fos-5tkf`, §29.3.1, DEC-87)."""
    op_id = "op_m22_g1_0001"
    code_digest = sha256_bytes(b"fos-nerve-adapter-binary-v1")
    return [
        {
            "step": 1,
            "kind": "Submit",
            "op_id": op_id,
            "region": "reg_child_1",
            "mem_floor_bytes": 4096,
            "code_digest": code_digest,
            "payer_id": "acct_agent_1",
            "budget_remaining": 100,
            "held_grants": ["dir(lease)"],
            "caller_principal": "agent.codex.1",
            "token_gen": 1,
            "expected_token_gen": 1,
            "durability_class": "Volatile",
            "claims_durable": False,
            "publication_proof": "",
        },
        {
            "step": 2,
            "kind": "Authorize",
            "op_id": op_id,
            "region": "reg_child_1",
            "mem_floor_bytes": 4096,
            "code_digest": code_digest,
            "payer_id": "acct_agent_1",
            "budget_remaining": 95,
            "held_grants": ["dir(lease)"],
            "caller_principal": "agent.codex.1",
            "token_gen": 1,
            "expected_token_gen": 1,
            "durability_class": "Volatile",
            "claims_durable": False,
            "publication_proof": "",
        },
        {
            "step": 3,
            "kind": "Dispatch",
            "op_id": op_id,
            "region": "reg_child_1",
            "mem_floor_bytes": 4096,
            "code_digest": code_digest,
            "payer_id": "acct_agent_1",
            "budget_remaining": 90,
            "held_grants": ["dir(lease)"],
            "caller_principal": "agent.codex.1",
            "token_gen": 1,
            "expected_token_gen": 1,
            "durability_class": "Volatile",
            "claims_durable": False,
            "publication_proof": "",
        },
        {
            # DEC-87: nested scope retires WITHOUT erasing memory floor, caller grant, or payer!
            "step": 4,
            "kind": "ChildScopeRetire",
            "op_id": op_id,
            "region": "reg_parent_0",
            "mem_floor_bytes": 4096,
            "code_digest": code_digest,
            "payer_id": "acct_agent_1",
            "budget_remaining": 90,
            "held_grants": ["dir(lease)"],
            "caller_principal": "agent.codex.1",
            "token_gen": 1,
            "expected_token_gen": 1,
            "durability_class": "Volatile",
            "claims_durable": False,
            "publication_proof": "",
        },
        {
            "step": 5,
            "kind": "CertifyPublish",
            "op_id": op_id,
            "region": "reg_parent_0",
            "mem_floor_bytes": 4096,
            "code_digest": code_digest,
            "payer_id": "acct_agent_1",
            "budget_remaining": 85,
            "held_grants": ["dir(lease)"],
            "caller_principal": "agent.codex.1",
            "token_gen": 1,
            "expected_token_gen": 1,
            "durability_class": "Durable",
            "claims_durable": True,
            "publication_proof": sha256_bytes(b"certified-publication:op_m22_g1_0001"),
        },
        {
            "step": 6,
            "kind": "ProjectOutcome",
            "op_id": op_id,
            "outcome": "Committed",
            "region": "reg_parent_0",
            "mem_floor_bytes": 4096,
            "code_digest": code_digest,
            "payer_id": "acct_agent_1",
            "budget_remaining": 85,
            "held_grants": ["dir(lease)"],
            "caller_principal": "agent.codex.1",
            "token_gen": 1,
            "expected_token_gen": 1,
            "durability_class": "Durable",
            "claims_durable": True,
            "publication_proof": sha256_bytes(b"certified-publication:op_m22_g1_0001"),
        },
    ]


def reference_m22_refusal_history() -> list[dict[str, Any]]:
    """Hand-authored M22 causally linked refusal history (`fos-5tkf`)."""
    op_id = "op_m22_g1_refusal_0002"
    code_digest = sha256_bytes(b"fos-nerve-adapter-binary-v1")
    return [
        {
            "step": 1,
            "kind": "Submit",
            "op_id": op_id,
            "region": "reg_child_2",
            "mem_floor_bytes": 4096,
            "code_digest": code_digest,
            "payer_id": "acct_agent_2",
            "budget_remaining": 50,
            "held_grants": ["dir(read)"],
            "caller_principal": "agent.codex.2",
            "token_gen": 2,
            "expected_token_gen": 2,
            "durability_class": "Volatile",
            "claims_durable": False,
            "publication_proof": "",
        },
        {
            "step": 2,
            "kind": "Refuse",
            "op_id": op_id,
            "reason": "PERMISSION_DENIED",
            "wrote": "none",
            "region": "reg_child_2",
            "mem_floor_bytes": 4096,
            "code_digest": code_digest,
            "payer_id": "acct_agent_2",
            "budget_remaining": 49,
            "held_grants": ["dir(read)"],
            "caller_principal": "agent.codex.2",
            "token_gen": 2,
            "expected_token_gen": 2,
            "durability_class": "Volatile",
            "claims_durable": False,
            "publication_proof": "",
        },
        {
            "step": 3,
            "kind": "ProjectOutcome",
            "op_id": op_id,
            "outcome": "Refused",
            "wrote": "none",
            "region": "reg_child_2",
            "mem_floor_bytes": 4096,
            "code_digest": code_digest,
            "payer_id": "acct_agent_2",
            "budget_remaining": 49,
            "held_grants": ["dir(read)"],
            "caller_principal": "agent.codex.2",
            "token_gen": 2,
            "expected_token_gen": 2,
            "durability_class": "Volatile",
            "claims_durable": False,
            "publication_proof": "",
        },
    ]


def verify_m22_history(
    observed: list[dict[str, Any]],
    reference: list[dict[str, Any]],
    *,
    admitted_code_digest: str,
) -> dict[str, Any]:
    """Independent M22 transition & reference-history monitor (`fos-5tkf`, `fos-4mir`, `fos-n0cp`)."""
    if not isinstance(observed, list) or not isinstance(reference, list) or not observed:
        return {"status": "failed", "code": "EMPTY_HISTORY", "first_differing_step": 0}
    if not isinstance(observed[0], dict) or not is_str_list(observed[0].get("held_grants")):
        return {"status": "failed", "code": "MALFORMED_HISTORY", "first_differing_step": 1}

    initial_op_id = observed[0].get("op_id")
    initial_grants = set(observed[0]["held_grants"])
    initial_floor = observed[0].get("mem_floor_bytes")
    initial_payer = observed[0].get("payer_id")
    initial_principal = observed[0].get("caller_principal")
    prev_budget = observed[0].get("budget_remaining")
    if type(initial_floor) is not int or initial_floor < 0 or type(prev_budget) is not int or prev_budget < 0:
        return {"status": "failed", "code": "MALFORMED_HISTORY", "first_differing_step": 1}
    seen_grants = set(initial_grants)

    for idx, ev in enumerate(observed):
        step = idx + 1
        if not isinstance(ev, dict) or not is_str_list(ev.get("held_grants")):
            return {"status": "failed", "code": "MALFORMED_HISTORY", "first_differing_step": step}
        # 1. Causal op_id link check (`§29.3.1`: isolated subsystem runs cannot pass!).
        if type(ev.get("op_id")) is not str or ev.get("op_id") != initial_op_id or not initial_op_id:
            return {
                "status": "failed",
                "code": "CAUSAL_OP_ID_BROKEN",
                "first_differing_step": step,
                "expected_event": {"op_id": initial_op_id},
                "observed_event": ev,
                "minimized_reproducer": [observed[0], ev],
            }
        # 2. Payer & monotone budget preservation (`fos-4mir`, `FOS-INV-57`).
        cur_budget = ev.get("budget_remaining")
        if (
            type(ev.get("payer_id")) is not str
            or not ev.get("payer_id")
            or ev.get("payer_id") != initial_payer
            or type(cur_budget) is not int
            or cur_budget < 0
            or cur_budget > prev_budget
        ):
            return {
                "status": "failed",
                "code": "MISSING_PAYER",
                "first_differing_step": step,
                "expected_event": {"payer_id": initial_payer, "budget_max": prev_budget},
                "observed_event": ev,
                "minimized_reproducer": [observed[0], ev],
            }
        prev_budget = cur_budget
        # 3. Dynamic monitor: alien client or stale generation token (`§23.2`).
        if (
            ev.get("caller_principal") != initial_principal
            or type(ev.get("token_gen")) is not int
            or type(ev.get("expected_token_gen")) is not int
            or ev.get("token_gen") != ev.get("expected_token_gen")
        ):
            return {
                "status": "failed",
                "code": "STALE_TOKEN_OR_ALIEN_CLIENT",
                "first_differing_step": step,
                "expected_event": {
                    "caller_principal": initial_principal,
                    "token_gen": ev.get("expected_token_gen"),
                },
                "observed_event": ev,
                "minimized_reproducer": [observed[0], ev],
            }
        # 4. Authority monotonicity: never restore or manufacture grants across scopes/retries (`fos-4mir`).
        cur_grants = set(ev["held_grants"])
        if not cur_grants.issubset(seen_grants):
            return {
                "status": "failed",
                "code": "AUTHORITY_RESTORATION",
                "first_differing_step": step,
                "expected_event": {"held_grants_subset_of": sorted(seen_grants)},
                "observed_event": ev,
                "minimized_reproducer": [observed[0], ev],
            }
        seen_grants = cur_grants
        # 5. Accessible memory floor check (`FOS-INV-57`).
        cur_floor = ev.get("mem_floor_bytes")
        if type(cur_floor) is not int or cur_floor < initial_floor:
            return {
                "status": "failed",
                "code": "LOWERED_ACCESSIBLE_FLOOR",
                "first_differing_step": step,
                "expected_event": {"mem_floor_bytes_min": initial_floor},
                "observed_event": ev,
                "minimized_reproducer": [observed[0], ev],
            }
        # 6. Admitted binary digest freshness (`fos-n0cp`).
        if ev.get("code_digest") != admitted_code_digest:
            return {
                "status": "failed",
                "code": "STALE_BINARY_OR_INIT_PROOF",
                "first_differing_step": step,
                "expected_event": {"code_digest": admitted_code_digest},
                "observed_event": ev,
                "minimized_reproducer": [observed[0], ev],
            }
        # 7. Volatile-as-durable refusal (`fos-n0cp`, `FOS-INV-57`).
        if "claims_durable" in ev and type(ev["claims_durable"]) is not bool:
            return {
                "status": "failed",
                "code": "VOLATILE_AS_DURABLE",
                "first_differing_step": step,
                "expected_event": {"claims_durable": "bool"},
                "observed_event": ev,
                "minimized_reproducer": [observed[0], ev],
            }
        if ev.get("claims_durable") is True or ev.get("durability_class") == "Durable":
            proof = ev.get("publication_proof")
            if ev.get("durability_class") != "Durable" or not isinstance(proof, str) or not proof.strip():
                return {
                    "status": "failed",
                    "code": "VOLATILE_AS_DURABLE",
                    "first_differing_step": step,
                    "expected_event": {"durability_class": "Durable", "publication_proof": "<non-empty>"},
                    "observed_event": ev,
                    "minimized_reproducer": [observed[0], ev],
                }
        # 8. Exact step-by-step comparison against hand-authored reference history (`fos-5tkf`).
        if (
            idx >= len(reference)
            or type(ev.get("step")) is not int
            or ev["step"] != step
            or canonical_digest(ev) != canonical_digest(reference[idx])
        ):
            return {
                "status": "failed",
                "code": "M22_HISTORY_DIVERGENCE",
                "first_differing_step": step,
                "expected_event": reference[idx] if idx < len(reference) else None,
                "observed_event": ev,
                "minimized_reproducer": [ev],
            }

    if len(observed) != len(reference):
        return {
            "status": "failed",
            "code": "M22_HISTORY_DIVERGENCE",
            "first_differing_step": len(observed) + 1,
            "expected_event": reference[len(observed)],
            "observed_event": None,
            "minimized_reproducer": [reference[len(observed)]],
        }

    return {
        "status": "passed",
        "code": "M22_HISTORY_VERIFIED",
        "op_id": initial_op_id,
        "steps_verified": len(observed),
        "history_digest": canonical_digest(observed),
    }


def run_co_mutation_drill(
    contract: dict[str, Any],
    live_digests: dict[str, str],
    mutation_kind: str,
) -> dict[str, Any]:
    """`fos-qe8m` (`DEC-87`): mutate generated adapter AND generator-emitted expected answers
    in tandem so a generator-derived test falsely passes, then prove the independent validator
    STILL rejects the defective pair!
    """
    adapter = make_clean_binding(contract, live_digests)
    generator_expected = copy.deepcopy(adapter)

    if mutation_kind == "drop-capability-pair":
        for doc in (adapter, generator_expected):
            doc["methods"]["acquire"]["client_requires"] = []
            doc["methods"]["acquire"]["server_requires"] = []
        expected_code = "AUTHORITY_RESTORATION"
    elif mutation_kind == "volatile-as-durable-pair":
        for doc in (adapter, generator_expected):
            doc["methods"]["acquire"]["durability_claim"] = {
                "claims_durable_commit": True,
                "durability_class": "VolatileMemoryFreeze",
                "certified_publication_proof": "",
            }
        expected_code = "VOLATILE_AS_DURABLE"
    elif mutation_kind == "inconclusive-obligation-pair":
        for doc in (adapter, generator_expected):
            doc["methods"]["acquire"]["mandatory_obligations"]["payer_preserved"] = "inconclusive"
        expected_code = "INCONCLUSIVE_MANDATORY_OBLIGATION"
    else:
        raise ValueError(f"unknown co-mutation kind `{mutation_kind}`")

    # A naive generator-derived self-check compares adapter == generator_expected and is FOOLED!
    self_check_fooled = adapter == generator_expected
    indep_verdict = validate_binding(contract, adapter, live_digests)
    caught = indep_verdict["status"] == "failed" and indep_verdict["code"] == expected_code

    return {
        "status": "passed" if (self_check_fooled and caught) else "failed",
        "unit": "fos-qe8m",
        "mutation_kind": mutation_kind,
        "self_check_fooled": self_check_fooled,
        "independent_validator_rejected": caught,
        "expected_code": expected_code,
        "observed_code": indep_verdict.get("code"),
        "observed_detail": indep_verdict.get("detail"),
    }


def run_named_case(case_id: str, nerve_path: Path) -> tuple[int, dict[str, Any]]:
    if nerve_path.is_symlink():
        return 1, {"status": "failed", "code": "SYMLINK_REFUSED", "path": str(nerve_path)}
    if not nerve_path.is_file():
        return 2, {"status": "did-not-run", "code": "MISSING_NERVE_SOURCE", "path": str(nerve_path)}
    contract = parse_nerve_contract_independently(nerve_path.read_text(encoding="utf-8"))
    live_digests = make_clean_live_digests(contract)
    admitted_code = live_digests["binary_sha256"]

    if case_id == "fos-ll5c-clean-binding-verified":
        res = validate_binding(contract, make_clean_binding(contract, live_digests), live_digests)
        return (0 if res["status"] == "passed" else 1), res
    if case_id == "fos-ll5c-precondition-gap-rejected":
        b = make_clean_binding(contract, live_digests)
        b["methods"]["acquire"]["server_requires"].append("warden(extra_admin)")
        res = validate_binding(contract, b, live_digests)
        ok = res["status"] == "failed" and res["code"] == "PRECONDITION_GAP"
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "verdict": res}
    if case_id == "fos-ll5c-unprojected-timeout-outcome-rejected":
        b = make_clean_binding(contract, live_digests)
        b["methods"]["acquire"]["projected_outcomes"] = ["ok"]
        res = validate_binding(contract, b, live_digests)
        ok = res["status"] == "failed" and res["code"] == "UNPROJECTED_SERVER_OUTCOME"
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "verdict": res}
    if case_id == "fos-ll5c-inconclusive-obligation-rejected":
        b = make_clean_binding(contract, live_digests)
        b["methods"]["acquire"]["mandatory_obligations"]["cleanup_bounded"] = "unknown"
        res = validate_binding(contract, b, live_digests)
        ok = res["status"] == "failed" and res["code"] == "INCONCLUSIVE_MANDATORY_OBLIGATION"
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "verdict": res}
    if case_id == "fos-5tkf-m22-causal-commit-and-refusal-histories-verified":
        c_ref = reference_m22_commit_history()
        r_ref = reference_m22_refusal_history()
        rc = verify_m22_history(copy.deepcopy(c_ref), c_ref, admitted_code_digest=admitted_code)
        rr = verify_m22_history(copy.deepcopy(r_ref), r_ref, admitted_code_digest=admitted_code)
        ok = rc["status"] == "passed" and rr["status"] == "passed"
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "commit": rc, "refusal": rr}
    if case_id == "fos-5tkf-m22-broken-op-id-isolated-runs-rejected":
        ref = reference_m22_commit_history()
        obs = copy.deepcopy(ref)
        obs[3]["op_id"] = "op_isolated_other_999"
        res = verify_m22_history(obs, ref, admitted_code_digest=admitted_code)
        ok = res["status"] == "failed" and res["code"] == "CAUSAL_OP_ID_BROKEN" and res["first_differing_step"] == 4
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "verdict": res}
    if case_id == "fos-4mir-missing-payer-rejected":
        ref = reference_m22_commit_history()
        obs = copy.deepcopy(ref)
        obs[3]["payer_id"] = ""
        res = verify_m22_history(obs, ref, admitted_code_digest=admitted_code)
        ok = res["status"] == "failed" and res["code"] == "MISSING_PAYER" and res["first_differing_step"] == 4
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "verdict": res}
    if case_id == "fos-4mir-authority-restoration-on-scope-retire-rejected":
        ref = reference_m22_commit_history()
        obs = copy.deepcopy(ref)
        obs[3]["held_grants"] = ["dir(lease)", "dir(lease_admin)"]
        res = verify_m22_history(obs, ref, admitted_code_digest=admitted_code)
        ok = res["status"] == "failed" and res["code"] == "AUTHORITY_RESTORATION" and res["first_differing_step"] == 4
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "verdict": res}
    if case_id == "fos-4mir-stale-token-and-lowered-floor-rejected":
        ref = reference_m22_commit_history()
        obs1 = copy.deepcopy(ref)
        obs1[2]["token_gen"] = 99
        v1 = verify_m22_history(obs1, ref, admitted_code_digest=admitted_code)
        obs2 = copy.deepcopy(ref)
        obs2[3]["mem_floor_bytes"] = 1024
        v2 = verify_m22_history(obs2, ref, admitted_code_digest=admitted_code)
        ok = (
            v1["code"] == "STALE_TOKEN_OR_ALIEN_CLIENT"
            and v1["first_differing_step"] == 3
            and v2["code"] == "LOWERED_ACCESSIBLE_FLOOR"
            and v2["first_differing_step"] == 4
        )
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "stale_token": v1, "lowered_floor": v2}
    if case_id == "fos-n0cp-volatile-as-durable-rejected":
        ref = reference_m22_commit_history()
        obs = copy.deepcopy(ref)
        obs[4]["durability_class"] = "VolatileMemoryFreeze"
        obs[4]["publication_proof"] = ""
        res = verify_m22_history(obs, ref, admitted_code_digest=admitted_code)
        ok = res["status"] == "failed" and res["code"] == "VOLATILE_AS_DURABLE" and res["first_differing_step"] == 5
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "verdict": res}
    if case_id == "fos-n0cp-stale-binary-and-init-proof-rejected":
        b1 = make_clean_binding(contract, live_digests)
        b1["digests"]["binary_sha256"] = sha256_bytes(b"stale-old-binary")
        v1 = validate_binding(contract, b1, live_digests)
        b2 = make_clean_binding(contract, live_digests)
        b2["digests"]["init_proof_sha256"] = sha256_bytes(b"stale-init-assumption")
        v2 = validate_binding(contract, b2, live_digests)
        ok = v1["code"] == "STALE_BINARY_OR_INIT_PROOF" and v2["code"] == "STALE_BINARY_OR_INIT_PROOF"
        return (0 if ok else 1), {"status": "passed" if ok else "failed", "stale_binary": v1, "stale_init": v2}
    if case_id == "fos-qe8m-comutated-capability-pair-caught":
        res = run_co_mutation_drill(contract, live_digests, "drop-capability-pair")
        return (0 if res["status"] == "passed" else 1), res
    if case_id == "fos-qe8m-comutated-durability-pair-caught":
        res = run_co_mutation_drill(contract, live_digests, "volatile-as-durable-pair")
        return (0 if res["status"] == "passed" else 1), res
    if case_id == "fos-qe8m-comutated-obligation-pair-caught":
        res = run_co_mutation_drill(contract, live_digests, "inconclusive-obligation-pair")
        return (0 if res["status"] == "passed" else 1), res

    return 2, {"status": "did-not-run", "code": "UNKNOWN_CASE", "case_id": case_id}


# --- The real subjects (`fos-3flik`) ---------------------------------------------------------------
#
# Everything below judges bytes that a program made: the files that `nervec generate` writes, and the
# frames that a client and a server exchange. Its only sources of what is right are the original
# contract, through a reader of its own, and the plan (§§18.10, 23.2, D.1 to D.4). It has no code of
# nervec and does not read what nervec expects of itself.

EXITS = {"usage": 2, "not_found": 3, "conflict": 4, "denied": 5, "budget": 6, "unavailable": 7, "deadline": 8,
         "upstream": 9, "partial": 10, "unknown_outcome": 11, "pending": 12, "findings": 13, "integrity": 14,
         "unsupported": 15, "internal": 16, "challenge": 91}
# A refusal of these classes is about the state of a named object, so the method has to declare it.
DECLARED = ("not_found", "conflict", "budget")
EPISTEMIC = {"Known": ("value",), "Pending": ("how",), "Unknown": ("reason",), "Withheld": ("how",),
             "Stale": ("value", "as_of"), "Absent": ()}
ARTIFACTS = ("cli_surface.json", "confused_deputy.json", "contract_tests.json", "fuzz_grammar.json",
             "ipc_binding.rs", "mcp_tools.json", "reference.md")
SUBJECTS = ("contract", "artifacts", "client", "server", "adapter", "decoder", "runtime", "initialization")
WORD = re.compile(r'(\s+|//[^\n]*)|("(?:[^"\\\n]|\\.)*"|->|[A-Za-z_][\w.]*|\d\w*|[@;:,{}()\[\]<>=])')


class Reader:
    """A strict reader of a `.nerve` file. What it does not know is an error, not a gap."""

    def __init__(self, text: str) -> None:
        self.words: list[str] = []
        self.at = at = 0
        while at < len(text):
            found = WORD.match(text, at)
            if not found:
                raise ValueError(f"unreadable: {text[at:at + 20]!r}")
            if found[2]:
                self.words.append(found[2])
            at = found.end()

    def next(self, *wanted: str) -> str:
        word = self.words[self.at] if self.at < len(self.words) else ""
        if not word or (wanted and word not in wanted):
            raise ValueError(f"word {self.at} is {word!r}, not {' or '.join(wanted) or 'the end'}")
        self.at += 1
        return word

    def took(self, word: str) -> bool:
        took = self.words[self.at:self.at + 1] == [word]
        self.at += took
        return took

    def type(self) -> str:
        if self.took("["):
            inner = self.type()
            self.next("]")
            return f"[{inner}]"
        name = self.next()
        if not name[0].isalpha():
            raise ValueError(f"{name!r} is no type")
        if self.took("<"):
            inner = self.type()
            self.next(">")
            return f"{name}<{inner}>"
        return name

    def fields(self, end: str) -> dict[str, dict[str, Any]]:
        found: dict[str, dict[str, Any]] = {}
        while not self.took(end):
            name = self.next()
            self.next(":")
            if name in found:
                raise ValueError(f"{name} is there twice")
            found[name] = {"type": self.type(), "default": self.next() if self.took("=") else None}
            if not self.took(","):
                self.next(end)
                break
        return found

    def names(self, end: str) -> list[str]:
        found = []
        while not self.took(end):
            found.append(self.next())
            if not self.took(","):
                self.next(end)
                break
        if len(set(found)) != len(found):
            raise ValueError(f"a name is there twice: {found}")
        return found

    def method(self) -> dict[str, Any]:
        self.next("(")
        method: dict[str, Any] = {"params": self.fields(")"), "requires": [], "errors": [], "keyed": False,
                                  "dry_run": False}
        self.next("->")
        method["returns"] = self.type()
        self.next("{")
        said = set()
        while not self.took("}"):
            word = self.next("effect", "requires", "idempotency", "dry_run", "errors", "tier", "wire")
            if word in said and word != "requires":
                raise ValueError(f"{word} is there twice")
            said.add(word)
            if word == "requires":
                param = self.next()
                self.next(":")
                kind = self.next()
                self.next("(")
                method["requires"].append({"param": param, "kind": kind, "right": self.next()})
                self.next(")")
            elif word == "errors":
                method["errors"] = self.names(";")
                continue
            elif word == "dry_run":
                method["dry_run"] = True
            elif word == "idempotency":
                method["keyed"] = self.next("key", "natural") == "key"
            else:
                method[word] = self.next(*{"effect": EFFECT_RANK, "tier": ("core", "extended")}.get(word, ()))
            self.next(";")
        if "effect" not in said:
            raise ValueError("a method without an effect")
        return method


def read_contract(text: str) -> dict[str, Any]:
    read = Reader(text)
    read.next("interface")
    name = read.next()
    read.next("@")
    contract: dict[str, Any] = {"interface": f"{name}@{read.next()}", "sha256": sha256_bytes(text.encode()),
                                "record": {}, "enum": {}, "error": {}, "methods": {}}
    read.next(";")
    # Two services of one interface may have a method of the same name.
    several = read.words.count("service") > 1
    while read.at < len(read.words):
        kind, name = read.next("record", "enum", "error", "service"), read.next()
        if name in contract.get(kind, ()):
            raise ValueError(f"{kind} {name} is there twice")
        if kind == "service":
            read.next("{")
            while not read.took("}"):
                read.next("method")
                method = f"{name}.{read.next()}" if several else read.next()
                if method in contract["methods"]:
                    raise ValueError(f"method {method} is there twice")
                contract["methods"][method] = {"service": name, **read.method()}
            continue
        of = read.next() if kind == "error" and read.took(":") else None
        read.next("{")
        contract[kind][name] = {"class": of, "fields": read.fields("}")} if kind == "error" else (
            read.names("}") if kind == "enum" else read.fields("}"))
    if not contract["methods"]:
        raise ValueError("a contract without methods")
    return contract


def strict_json(text: str | bytes) -> Any:
    def pairs(found: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(dict(found)) != len(found):
            raise ValueError("a key is there twice")
        return dict(found)

    def refuse(word: str) -> Any:
        raise ValueError(f"{word} is no JSON")
    return json.loads(text, object_pairs_hook=pairs, parse_constant=refuse)


def rust_type(contract: dict[str, Any], kind: str) -> str:
    if kind.startswith("["):
        return f"Vec<{rust_type(contract, kind[1:-1])}>"
    outer, _, inner = kind.partition("<")
    if inner:
        return f"{ {'page': 'Vec'}.get(outer, outer)}<{rust_type(contract, inner[:-1])}>"
    known = ("bool", "u32", "u64", "i64", *contract["record"], *contract["enum"])
    return kind if kind in known else "String"


def optional(field: dict[str, Any]) -> bool:
    return field["type"].startswith("Option<") or field["default"] is not None


def judge_bundle(contract: dict[str, Any], directory: Path) -> list[dict[str, str]]:
    """What the files of a generated bundle say that the contract does not, in the order of the files."""
    faults: list[dict[str, str]] = []

    def fault(code: str, where: str, detail: Any = "") -> None:
        faults.append({"code": code, "where": where, "detail": str(detail)[:300]})

    if directory.is_symlink():
        return [{"code": "SYMLINK_REFUSED", "where": "bundle", "detail": "bundle directory is a symlink"}]
    files: dict[str, bytes] = {}
    if directory.is_dir():
        for path in sorted(directory.iterdir()):
            if path.is_symlink():
                fault("SYMLINK_REFUSED", path.name, "symlink not permitted in bundle")
            elif not path.is_file():
                fault("UNLISTED_ARTIFACT", path.name, "unexpected non-file entry in bundle")
            else:
                files[path.name] = path.read_bytes()
    if faults:
        return faults
    if "manifest.json" not in files:
        return [{"code": "ABSENT_ARTIFACT", "where": "manifest.json", "detail": "nothing says what belongs here"}]
    try:
        manifest = strict_json(files["manifest.json"])
        listed = manifest["artifacts"]
        if manifest["interface"] != contract["interface"]:
            fault("INTERFACE_MISMATCH", "manifest.json", manifest["interface"])
        if manifest["source_sha256"] != contract["sha256"]:
            fault("STALE_SOURCE", "manifest.json", "it was generated from another contract")
        for name in sorted({*ARTIFACTS, *listed, *files} - {"manifest.json"}):
            if name not in files:
                fault("ABSENT_ARTIFACT", name)
            elif name not in ARTIFACTS or name not in listed:
                fault("UNLISTED_ARTIFACT", name)
            elif listed[name] != sha256_bytes(files[name]):
                fault("STALE_ARTIFACT", name, "not the bytes of the manifest")
        if any(f["code"] in ("ABSENT_ARTIFACT", "UNLISTED_ARTIFACT") for f in faults):
            return faults
        binding = files["ipc_binding.rs"].decode()
        wire = re.search(r'IPC_WIRE_SCHEMA_JSON: &str = r#"(.*?)"#;', binding, re.DOTALL)
        surfaces = {
            "ipc_binding.rs": strict_json(wire[1])["methods"] if wire else [],
            "cli_surface.json": strict_json(files["cli_surface.json"])["commands"],
            "mcp_tools.json": strict_json(files["mcp_tools.json"])["tools"],
            "fuzz_grammar.json": strict_json(files["fuzz_grammar.json"])["productions"],
        }
        for where, rows in surfaces.items():
            names = [row["method"] for row in rows]
            for name in sorted({*names, *contract["methods"]}):
                if names.count(name) != 1 or name not in contract["methods"]:
                    fault("METHODS_CHANGED", f"{where}: {name}", f"{names.count(name)} times")
            for row in rows:
                if row["method"] in contract["methods"]:
                    judge_method(contract, row, f"{where}: {row['method']}", fault)
        judge_rust(contract, binding, fault)
        judge_expectations(contract, strict_json(files["contract_tests.json"]),
                           strict_json(files["confused_deputy.json"]), fault)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as error:
        fault("MALFORMED_ARTIFACT", "bundle", f"{type(error).__name__}: {error}")
    return faults


def judge_method(contract: dict[str, Any], row: dict[str, Any], where: str, fault: Any) -> None:
    """One method as one surface describes it. `schema` repeats what the surface says, so both count."""
    want = contract["methods"][row["method"]]
    schema = row.get("schema", row)
    for effect in (row["effect"], schema["effect"]):
        if EFFECT_RANK.get(effect, 9) > EFFECT_RANK[want["effect"]]:
            fault("EFFECT_ABOVE_BOUND", where, f"{effect} above {want['effect']}")
        elif effect != want["effect"]:
            fault("EFFECT_UNDERSTATED", where, f"{effect} for {want['effect']}")
    rights = [f"{r['param']}: {r['kind']}({r['right']})" for r in want["requires"]]
    said = [f"{r['param']}: {r['kind']}({r['right']})" for r in schema["requires"]]
    if set(rights) - set(said):
        fault("RIGHT_DROPPED", where, sorted(set(rights) - set(said)))
    if set(said) - set(rights):
        fault("PRECONDITION_GAP", where, sorted(set(said) - set(rights)))
    if set(want["errors"]) != set(schema["errors"]):
        fault("ERRORS_CHANGED", where, sorted(set(want["errors"]) ^ set(schema["errors"])))
    if schema["returns"] != want["returns"]:
        fault("RESULT_CHANGED", where, f"{schema['returns']} for {want['returns']}")
    for name, right in (("dry_run", want["dry_run"]), ("idempotency_key", want["keyed"]),
                        ("destructive", want["effect"] == "R3"), ("tier", want.get("tier")),
                        ("interface", contract["interface"])):
        if schema[name] != right:
            fault("PROMISE_CHANGED", where, f"{name} is {schema[name]!r} for {right!r}")
    params = {p["name"]: (p["type"], p["optional"], p["default"]) for p in schema["params"]}
    right = {name: (p["type"], optional(p), p["default"]) for name, p in want["params"].items()}
    if params != right:
        fault("INPUT_CHANGED", where, sorted(set(params.items()) ^ set(right.items())))
    for p in schema["params"]:
        if p["type"] in ("u64", "i64") and p["wire_encoding"] != f"{p['type']}-decimal-string":
            fault("INPUT_CHANGED", where, f"{p['name']} goes as {p['wire_encoding']}")
    # What a caller can fill in, besides what the method itself takes.
    extra = [name for name, on in (("dry_run", want["dry_run"]), ("idempotency_key", want["keyed"])) if on]
    if "flags" in row:
        flags = {f["name"]: f["optional"] for f in row["flags"]}
        if flags != {**{name: optional(p) for name, p in want["params"].items()}, **dict.fromkeys(extra, True)}:
            fault("INPUT_CHANGED", where, f"flags {sorted(flags.items())}")
    if "inputSchema" in row:
        form = row["inputSchema"]
        needed = sorted(name for name, p in want["params"].items() if not optional(p))
        if (sorted(form["properties"]) != sorted([*want["params"], *extra]) or sorted(form["required"]) != needed
                or form["additionalProperties"] is not False):
            fault("INPUT_CHANGED", where, f"input {sorted(form['properties'])}, required {form['required']}")
        for name, p in want["params"].items():
            if p["type"] in ("u64", "i64") and form["properties"].get(name, {}).get("type") != "string":
                fault("INPUT_CHANGED", where, f"{name} is no decimal text")


def _strip_rust_block_and_nondoc_comments(src: str) -> str:
    """Strip Rust nested block comments (`/* ... */`) and non-doc line comments while preserving `///` doc lines."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and src[i] == "/" and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif i + 1 < n and src[i] == "*" and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        if ch == "/" and nxt == "/":
            is_doc = i + 2 < n and src[i + 2] == "/" and (i + 3 >= n or src[i + 3] != "/")
            start = i
            while i < n and src[i] != "\n":
                i += 1
            if is_doc:
                out.append(src[start:i])
            continue
        prev_ident = i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")
        if not prev_ident and (ch == "r" or (ch in ("b", "c") and nxt == "r")):
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                end_seq = '"' + ("#" * hashes)
                end_pos = src.find(end_seq, j + 1)
                pos = n if end_pos == -1 else end_pos + len(end_seq)
                out.append(src[i:pos])
                i = pos
                continue
        if ch == '"' or (not prev_ident and ch in ("b", "c") and nxt == '"'):
            start = i
            i += 2 if ch in ("b", "c") else 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            out.append(src[start:i])
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def judge_rust(contract: dict[str, Any], binding: str, fault: Any) -> None:
    """The types and the trait that a client is compiled with: its decoder has to know every result."""
    cleaned = _strip_rust_block_and_nondoc_comments(binding)
    types: dict[str, dict[str, list[str]]] = {"enum": {}, "struct": {}}
    for kind in ("enum", "struct"):
        for name, body in re.findall(rf"pub {kind} (\w+) \{{\n(.*?)\n\}}", cleaned, re.DOTALL):
            types[kind].setdefault(name, []).append(body)
    for name, variants in contract["enum"].items():
        bodies = types["enum"].get(name, [])
        if len(bodies) > 1:
            fault("ENUM_CHANGED", f"ipc_binding.rs: {name}", f"duplicate enum definition ({len(bodies)}x)")
            continue
        said = re.findall(r"^    (\w+)", bodies[0] if bodies else "", re.MULTILINE)
        if said != variants:
            fault("ENUM_CHANGED", f"ipc_binding.rs: {name}", f"{said} for {variants}")
    for name, fields in contract["record"].items():
        bodies = types["struct"].get(name, [])
        if len(bodies) > 1:
            fault("RESULT_CHANGED", f"ipc_binding.rs: {name}", f"duplicate struct definition ({len(bodies)}x)")
            continue
        field_pairs = re.findall(r"^    pub (\w+): (.+),$", bodies[0] if bodies else "", re.MULTILINE)
        said = dict(field_pairs)
        want = {field: rust_type(contract, f["type"]) for field, f in fields.items()}
        if len(field_pairs) != len(said) or said != want:
            fault("RESULT_CHANGED", f"ipc_binding.rs: {name}", sorted(set(said.items()) ^ set(want.items())))
    calls: dict[str, tuple[str, str, str]] = {}
    dup_calls: set[str] = set()
    for effect, name, args, result in re.findall(
        r"/// Effect class: (\w+)\n    fn (\w+)\(&mut self, (.*?)\) -> Result<(.*), String>;",
        cleaned,
    ):
        if name in calls:
            dup_calls.add(name)
        else:
            calls[name] = (effect, args, result)
    for name in sorted(dup_calls):
        fault("METHODS_CHANGED", f"ipc_binding.rs: {name}", "duplicate method definition")
    for name, method in contract["methods"].items():
        args = ", ".join(f"{p}: {rust_type(contract, f['type'])}" for p, f in method["params"].items())
        want = (method["effect"], args, rust_type(contract, method["returns"]))
        if name in dup_calls:
            calls.pop(name, None)
            continue
        if calls.pop(name, None) != want:
            fault("CALL_CHANGED", f"ipc_binding.rs: {name}", f"not {want}")
    for name in calls:
        fault("METHODS_CHANGED", f"ipc_binding.rs: {name}", "not in the contract")


def judge_expectations(contract: dict[str, Any], tests: dict[str, Any], attacks: dict[str, Any], fault: Any) -> None:
    """The tests that the generator writes for itself have to ask for every right and every surface."""
    asked = {(c["method"], c.get("required_right")) for c in attacks["cases"]}
    for name, method in contract["methods"].items():
        rows = [c for c in tests["cases"] if c["method"] == name]
        if not any(set(c.get("surfaces", ())) == {"ipc", "mcp", "cli"} for c in rows):
            fault("EXPECTATION_DROPPED", f"contract_tests.json: {name}", "no comparison of the surfaces")
        for r in method["requires"]:
            if (name, f"{r['kind']}({r['right']})") not in asked or not any(
                    (c.get("expected_class"), c.get("expected_exit"), c.get("expected_wrote")) == ("denied", 5, "none")
                    for c in rows):
                fault("EXPECTATION_DROPPED", f"contract_tests.json: {name}", f"nobody asks without {r['kind']}")


def value_fault(contract: dict[str, Any], kind: str, value: Any, where: str) -> str | None:
    """Why a value in a reply is not of its declared type. Foreign text may be left out (D.3, FOS-INV-38)."""
    outer, _, inner = kind.partition("<")
    inner = inner[:-1]
    if outer == "Option":
        return None if value is None else value_fault(contract, inner, value, where)
    if outer == "page" or kind.startswith("["):
        rows = value.get("items") if outer == "page" and isinstance(value, dict) and len(value) == 1 else value
        if not isinstance(rows, list):
            return f"{where} is no list"
        of = inner or kind[1:-1]
        return next((f for n, row in enumerate(rows) if (f := value_fault(contract, of, row, f"{where}[{n}]"))), None)
    if outer == "Epistemic":
        state = value.get("state") if isinstance(value, dict) else None
        if state not in EPISTEMIC or set(value) != {"state", *EPISTEMIC[state]}:
            return f"{where} is no epistemic value"
        return value_fault(contract, inner, value["value"], where) if "value" in value else None
    if outer == "Untrusted":
        if not isinstance(value, dict) or set(value) != {"untrusted", "origin", "label"}:
            return f"{where} is not marked as foreign"
        return value_fault(contract, inner, value["untrusted"], where)
    if kind in contract["enum"]:
        return None if value in contract["enum"][kind] else f"{where} is {value!r}"
    if kind in contract["record"]:
        if not isinstance(value, dict):
            return f"{where} is no {kind}"
        fields = contract["record"][kind]
        for name, field in fields.items():
            if name not in value and "Untrusted<" not in field["type"] and not field["type"].startswith("Option<"):
                return f"{where}.{name} is missing"
        for name, found in value.items():
            if name not in fields:
                return f"{where}.{name} is not declared"
            if fault := value_fault(contract, fields[name]["type"], found, f"{where}.{name}"):
                return fault
        return None
    if kind in ("u64", "i64"):
        sound = isinstance(value, str) and re.fullmatch(r"0|-?[1-9]\d{0,19}", value) is not None
        low, high = (0, 2**64) if kind == "u64" else (-2**63, 2**63)
        return None if sound and low <= int(value) < high else f"{where} is no decimal text of a {kind}"
    if kind in ("u32", "bool"):
        sound = type(value) is (bool if kind == "bool" else int) and 0 <= value < 2**32
        return None if sound else f"{where} is no {kind}"
    return None if isinstance(value, str) and value else f"{where} is no text"


class Illegal(Exception):
    """The first transition that the contract does not allow."""

    def __init__(self, code: str, detail: Any = "") -> None:
        super().__init__(code)
        self.code, self.detail = code, str(detail)[:400]


def expect(holds: Any, code: str, detail: Any = "") -> None:
    if not holds:
        raise Illegal(code, detail)


class Leases:
    """What `fos.lease@1` may answer, from the contract and plan §§18.10 and D.2 (the M22 history)."""

    def __init__(self, contract: dict[str, Any], now_ms: int, offers: list[str] | None = None) -> None:
        self.contract, self.now_ms = contract, now_ms
        self.offers = set(contract["methods"]) if offers is None else set(offers)
        expect(self.offers <= set(contract["methods"]), "UNDECLARED_METHOD", self.offers)
        self.held: dict[str, dict[str, Any]] = {}
        self.receipts: dict[tuple[str, str, str], tuple[Any, Any]] = {}
        self.unseen: dict[tuple[str, str, str], Any] = {}  # Sent, and nobody saw an answer.
        self.token, self.effects, self.restarted = 0, 0, False

    def overlapping(self, path: str) -> dict[str, Any] | None:
        parts = path.split("/")
        return next((lease for lease in self.held.values() if all(
            a == b for a, b in zip(lease["path"].split("/"), parts))), None)

    def step(self, event: dict[str, Any]) -> None:
        if event["kind"] == "restart":
            self.restarted = True
        elif event["kind"] == "effects":
            # The server counts what it did. More than the answers say is an effect that nobody was told of.
            count = event.get("count")
            expect(type(count) is int and count >= 0, "MALFORMED_HISTORY", f"effects count {count!r} is not an int")
            expect(count >= self.effects, "EFFECT_LOST", f"{count} for {self.effects} receipts")
            expect(count <= self.effects + len(self.unseen), "HIDDEN_EFFECT",
                   f"{count} for {self.effects} receipts and {len(self.unseen)} lost answers")
        elif event["kind"] == "call":
            self.call(event["ask"], event["answer"], event.get("server_saw", True))
            if "client" in event:
                self.projection(event["ask"], event["answer"], event["client"])
        else:
            raise Illegal("MALFORMED_HISTORY", event["kind"])

    def call(self, ask: dict[str, Any], answer: dict[str, Any] | None, server_saw: bool) -> None:
        method, principal, args = ask.get("method"), ask.get("principal"), ask.get("args")
        expect(isinstance(args, dict) and isinstance(principal, str) and bool(principal),
               "MALFORMED_HISTORY", "a request without arguments or string caller")
        key = (principal, args.get("operation", method), args.get("idempotency_key", ""))
        if method != "status" and method not in self.contract["methods"]:
            raise Illegal("UNDECLARED_METHOD", method)
        spec = self.contract["methods"].get(method, {"requires": [], "errors": [], "effect": "R0", "returns": None})
        changes = spec["effect"] != "R0" and args.get("dry_run") is not True
        if answer is None:
            if changes and server_saw:
                self.unseen[key] = args
            return
        faults = envelope_faults(answer)
        expect(not faults, "ENVELOPE_CHANGED", faults)
        payer = answer["meta"].get("principal")
        expect(payer, "MISSING_PAYER", "no principal in the answer")
        expect(payer == principal, "PAYER_CHANGED", f"{principal} asked, {payer} was answered")
        if method != "status" and method not in self.offers:
            # An adapter may offer less, if it says so and nothing happens.
            expect(not answer["ok"] and answer["error"]["wrote"] == "none" and not server_saw,
                   "OFFER_EXCEEDED", f"{method} is not offered")
            return
        missing = [f"{r['kind']}({r['right']})" for r in spec["requires"]
                   if f"{r['kind']}({r['right']})" not in ask.get("grants", ())]
        if not answer["ok"]:
            self.refused(spec, key, args, missing, answer["error"])
            return
        expect(not missing, "RIGHT_NOT_CHECKED", f"answered without {missing}")
        # `meta` says that nothing was changed (D.2). `data` has the declared type in both cases.
        expect((answer["meta"].get("dry_run") is True) == (args.get("dry_run") is True), "DRY_RUN_NOT_SAID",
               f"dry_run is {answer['meta'].get('dry_run')} in meta")
        if method == "status":
            self.known(key, answer)
            return
        fault = value_fault(self.contract, spec["returns"], answer["data"], "data")
        expect(not fault, "RESULT_CHANGED", fault)
        if changes and spec["keyed"] and key[2] and key in self.receipts:
            self.repeated(key, args, answer)
            return
        expect(not answer["meta"].get("replayed") or key in self.unseen, "REPEATED_WITHOUT_FIRST", key[1])
        getattr(self, method)(principal, args, answer["data"], changes)
        if changes:
            self.effects += 1
            self.unseen.pop(key, None)
            if key[2]:
                self.receipts[key] = (args, answer["data"])

    def refused(self, spec: dict[str, Any], key: Any, args: Any, missing: list[str], error: dict[str, Any]) -> None:
        said = {re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper(): name for name in spec["errors"]}
        if error["class"] == "denied":
            expect(missing, "PRECONDITION_GAP", f"refused with every declared right: {error['code']}")
        if error["class"] == "usage":
            needed = {name for name, p in spec.get("params", {}).items() if not optional(p)}
            needed |= {"idempotency_key"} if spec.get("keyed") and args.get("dry_run") is not True else set()
            expect(needed - set(args), "REFUSED_WITHOUT_CAUSE", f"{error['code']} for a complete request")
        if error["class"] in DECLARED:
            expect(error["code"] in said, "UNDECLARED_ERROR", error["code"])
        if error["code"] == "IDEMPOTENCY_CONFLICT":
            first = self.receipts.get(key, (self.unseen.get(key), None))[0]
            expect(first is not None and first != args, "REFUSED_WITHOUT_CAUSE", "the first request with this key")
            return
        expect(missing or args.get("dry_run") is True or key not in self.receipts, "REPETITION_REFUSED", error["code"])
        name = said.get(error["code"])
        fields = self.contract["error"].get(name, {"fields": {}})["fields"]
        evidence = error.get("evidence")
        for field, of in fields.items():
            expect(isinstance(evidence, dict) and (field in evidence or "Untrusted<" in of["type"]),
                   "EVIDENCE_MISSING", f"{error['code']} without {field}")
            fault = value_fault(self.contract, of["type"], evidence.get(field), f"evidence.{field}")
            expect(not fault, "EVIDENCE_CHANGED", fault)
        if name == "StaleFence":
            held = self.held.get(args["lease"])
            expect(not held or held["fenced"] or args["expected_token"] != held["token"], "REFUSED_WITHOUT_CAUSE",
                   "this is the token of the lease")
        if name == "LeaseHeld":
            lease = self.overlapping(args["rel_path"])
            expect(lease, "REFUSED_WITHOUT_CAUSE", "nobody has a lease there")
            assert lease is not None and evidence is not None
            true = {"lease": lease["id"], "holder": lease["holder"], "expires": lease["expires"]}
            for field, value in true.items():
                shown = evidence[field]
                shown = shown.get("value", value) if isinstance(shown, dict) else shown
                expect(shown == value, "EVIDENCE_CHANGED", f"{field} is {shown}, not {value}")

    def known(self, key: Any, answer: dict[str, Any]) -> None:
        if key in self.receipts:
            expect(answer["data"] == self.receipts[key][1], "RECEIPT_CHANGED", key[1])
        else:
            expect(key in self.unseen, "RECEIPT_WITHOUT_REQUEST", key[1])
            args = self.unseen.pop(key)
            getattr(self, key[1])(key[0], args, answer["data"], True)
            self.effects += 1
            self.receipts[key] = (args, answer["data"])

    def repeated(self, key: Any, args: Any, answer: dict[str, Any]) -> None:
        first, receipt = self.receipts[key]
        expect(first == args, "KEY_REUSED", f"the first {key[1]} was another request")
        expect(answer["meta"].get("replayed") is True and answer["data"] == receipt, "REPEATED_EFFECT",
               f"the same {key[1]} got another answer")

    def acquire(self, principal: str, args: Any, lease: Any, changes: bool) -> None:
        held = self.overlapping(args["rel_path"])
        expect(not held or held["free"], "SUCCESSOR_BEFORE_READY" if held and held["fenced"] else "SECOND_HOLDER",
               held and held["id"])
        if not changes:
            return
        expect(lease["id"] not in self.held, "ID_REUSED", lease["id"])
        expect(int(lease["token"]) > self.token, "TOKEN_NOT_ADVANCED", f"{lease['token']} after {self.token}")
        expect(lease["holder"] == {"state": "Known", "value": principal}, "HOLDER_CHANGED", lease["holder"])
        for name, given in (("path", args["rel_path"]), ("reason", args["reason"])):
            shown = lease.get(name, {}).get("value", {})
            expect(shown.get("untrusted", given) == given and shown.get("origin", principal) == principal,
                   "RESULT_CHANGED", f"another {name}")
        until = stamp(self.now_ms + milliseconds(args.get("ttl", self.contract["methods"]["acquire"]["params"]["ttl"][
            "default"])))
        expect(lease["expires"] == until, "EXPIRY_CHANGED", f"{lease['expires']}, not {until}")
        self.token = int(lease["token"])
        self.held[lease["id"]] = {"id": lease["id"], "path": args["rel_path"], "holder": principal,
                                  "token": lease["token"], "expires": lease["expires"], "target": lease["target"],
                                  "fenced": False, "free": False}

    def list(self, _principal: str, _args: Any, page: Any, _changes: bool) -> None:
        shown = {lease["id"]: lease for lease in page["items"]}
        lost = "LOST_AFTER_RESTART" if self.restarted else "LEASE_NOT_SHOWN"
        for name in sorted({*self.held, *shown}):
            expect(name in shown, lost, name)
            # An answer that nobody saw can have made a lease.
            expect(name in self.held or self.unseen, "LEASE_WITHOUT_RECEIPT", name)
            if name in self.held:
                self.same(shown[name])

    def show(self, _principal: str, args: Any, lease: Any, _changes: bool) -> None:
        expect(lease["id"] == args["id"], "RESULT_CHANGED", f"{lease['id']}, not {args['id']}")
        expect(lease["id"] in self.held or self.unseen, "LEASE_WITHOUT_RECEIPT", lease["id"])
        if lease["id"] in self.held:
            self.same(lease)

    def same(self, lease: Any) -> None:
        held = self.held[lease["id"]]
        for name in ("token", "expires", "target"):
            expect(lease[name] == held[name], "STATE_CHANGED", f"{name} is {lease[name]}, not {held[name]}")
        expect(lease["holder"].get("value", held["holder"]) == held["holder"], "HOLDER_CHANGED", lease["holder"])

    def revoke(self, _principal: str, args: Any, receipt: Any, changes: bool) -> None:
        held = self.held.get(args["lease"])
        expect(held and receipt["lease"] == args["lease"], "LEASE_WITHOUT_RECEIPT", args["lease"])
        assert held is not None
        expect(args["expected_token"] == held["token"] and not held["fenced"], "STALE_TOKEN_ACCEPTED",
               f"{args['expected_token']} for {held['token']}")
        expect(receipt["previous"] == held["token"] and int(receipt["advanced"]) > int(held["token"]),
               "TOKEN_NOT_ADVANCED", receipt)
        # The holder is fenced now. Nothing has shown that its writes have arrived (§18.10, DEC-87).
        expect(receipt["handoff"] == "SyncPending", "READINESS_WITHOUT_PROOF", receipt["handoff"])
        if changes:
            self.token = max(self.token, int(receipt["advanced"]))
            held.update(fenced=True, token=receipt["advanced"])

    def projection(self, ask: Any, answer: Any, client: dict[str, Any]) -> None:
        """What the client's own caller is told, for what came over the socket (D.2)."""
        spec = self.contract["methods"].get(ask["method"], {"effect": "R0"})
        reply = client["reply"]
        if answer is None:
            if spec["effect"] != "R0" and ask["args"].get("dry_run") is not True:
                expect(client["exit"] == 11 and reply["error"]["wrote"] == "unknown", "UNKNOWN_OUTCOME_HIDDEN",
                       f"exit {client['exit']} after a lost answer")
            else:
                expect(client["exit"] in (7, 8), "PROJECTION_CHANGED", f"exit {client['exit']} after a lost answer")
            return
        want = 0 if answer["ok"] else EXITS[answer["error"]["class"]]
        expect(client["exit"] == want and reply["ok"] is answer["ok"], "PROJECTION_CHANGED",
               f"exit {client['exit']} for {want}")
        if not answer["ok"]:
            for name in ("code", "class", "wrote"):
                expect(reply["error"][name] == answer["error"][name], "PROJECTION_CHANGED",
                       f"{name} is {reply['error'][name]}, not {answer['error'][name]}")
            for name, value in (answer["error"].get("evidence") or {}).items():
                expect((reply["error"].get("evidence") or {}).get(name) == value, "PROJECTION_CHANGED",
                       f"the client leaves out {name}")
            return
        if ask["args"].get("dry_run") is True and isinstance(reply.get("data"), dict) and "dry_run" in reply["data"]:
            # A command shows a plan in words of its own. It has to say that nothing happened.
            plan = reply["data"]
            expect(plan["dry_run"] is True and type(plan.get("mutations")) is int and plan["mutations"] == 0,
                   "PROJECTION_CHANGED", "a dry run that did something")
            return
        if isinstance(answer["data"], dict):
            expect(isinstance(reply.get("data"), dict), "PROJECTION_CHANGED", "client data is not an object")
            if "items" in answer["data"]:
                shown = reply["data"].get("items") if "items" in reply["data"] else reply["data"].get("leases")
                expect(isinstance(shown, list) and len(shown) == len(answer["data"]["items"]),
                       "PROJECTION_CHANGED", "client lease list differs from server")
                for got_item, want_item in zip(shown, answer["data"]["items"]):
                    expect(isinstance(got_item, dict), "PROJECTION_CHANGED", "client list item is not an object")
                    for name in ("id", "token", "expires", "target"):
                        if name in want_item:
                            expect(got_item.get(name) == want_item[name], "PROJECTION_CHANGED",
                                   f"list {name} is {got_item.get(name)}, not {want_item[name]}")
        for name in ("id", "token", "expires", "lease", "previous", "advanced", "handoff"):
            if isinstance(reply.get("data"), dict) and name in answer["data"]:
                expect(reply["data"].get(name) == answer["data"][name], "PROJECTION_CHANGED",
                       f"{name} is {reply['data'].get(name)}, not {answer['data'][name]}")


def envelope_faults(answer: Any) -> str | None:
    if not isinstance(answer, dict) or type(answer.get("ok")) is not bool:
        return "no envelope"
    want = {"ok", "tool_version", "data", "meta", "warnings", "commands"} | (set() if answer["ok"] else {"error"})
    if set(answer) != want or not isinstance(answer["meta"], dict):
        return f"fields {sorted(set(answer) ^ want)}"
    if answer["ok"]:
        return None
    error = answer["error"]
    if not isinstance(error, dict) or not {"code", "class", "message", "wrote", "retryable", "fix"} <= set(error):
        return "no error object"
    if error["class"] not in EXITS or error["wrote"] not in ("none", "partial", "complete", "unknown"):
        return f"class {error['class']}, wrote {error['wrote']}"
    return None


def milliseconds(text: str) -> int:
    found = re.fullmatch(r"(\d+)(ms|s|m|h|d)", text)
    if not found:
        raise Illegal("MALFORMED_HISTORY", f"duration {text}")
    return int(found[1]) * {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}[found[2]]


def stamp(ms: int) -> str:
    at = datetime.datetime.fromtimestamp(ms // 1000, datetime.timezone.utc)
    return f"{at:%Y-%m-%dT%H:%M:%S}.{ms % 1000:03}Z"


def judge_history(contract: dict[str, Any], events: list[dict[str, Any]], now_ms: int,
                  offers: list[str] | None = None) -> dict[str, Any]:
    """The first transition of a recorded history that the contract does not allow."""
    calls = sum(event.get("kind") == "call" for event in events)
    if not calls:
        return {"status": "did-not-run", "code": "EMPTY_HISTORY", "transitions": 0}
    step = 0
    try:
        leases = Leases(contract, now_ms, offers)
        for step, event in enumerate(events, 1):
            leases.step(event)
    except Illegal as found:
        return {"status": "failed", "code": found.code, "step": step, "detail": found.detail, "transitions": calls}
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        return {"status": "failed", "code": "MALFORMED_HISTORY", "step": step, "transitions": calls,
                "detail": f"{type(error).__name__}: {error}"}
    return {"status": "passed", "code": "HISTORY_VERIFIED", "transitions": calls, "effects": leases.effects}


def verdict_for(faults: list[dict[str, str]], history: dict[str, Any], subjects: dict[str, str]) -> dict[str, Any]:
    """One verdict about one binding. It names every input that it depends on."""
    absent = [name for name in SUBJECTS if not re.fullmatch(r"[0-9a-f]{64}", str(subjects.get(name)))]
    if absent:
        first: dict[str, Any] | None = {"code": "UNKNOWN_EVIDENCE", "where": absent[0]}
    else:
        first = faults[0] if faults else None if history["status"] == "passed" else history
    if first is None:
        status = "passed"
    elif absent or faults or history["status"] == "failed":
        status = "failed"
    else:
        status = "did-not-run"
    return {"status": status, "validator_version": VALIDATOR_VERSION, "subjects": dict(subjects),
            "faults": len(faults), "transitions": history["transitions"], "first_divergence": first}


def may_activate(verdict: dict[str, Any], subjects: dict[str, str]) -> str | None:
    """Why this verdict does not allow this binding, or None. A verdict is for the bytes that it names."""
    if verdict.get("validator_version") != VALIDATOR_VERSION:
        return "another validator made it"
    verdict_subjects = verdict.get("subjects")
    if not isinstance(verdict_subjects, dict):
        return "verdict has no subjects"
    changed = [name for name in SUBJECTS if not re.fullmatch(r"[0-9a-f]{64}", str(subjects.get(name)))
               or verdict_subjects.get(name) != subjects[name]]
    if changed:
        return f"{changed[0]} is not what was judged"
    transitions = verdict.get("transitions")
    faults = verdict.get("faults", 0)
    return None if (verdict.get("status") == "passed"
                    and type(transitions) is int and transitions > 0
                    and type(faults) is int and faults == 0) else "it did not pass"


def _run_self_tests() -> int:
    import os
    import tempfile
    import unittest

    class CheckLab14HardeningTests(unittest.TestCase):
        def test_parser_rejects_duplicate_effect_and_unclosed_method(self) -> None:
            src = LEASE_NERVE.read_text(encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_nerve_contract_independently(src.replace("effect R2;", "effect R2; effect R0;", 1))
            with self.assertRaises(ValueError):
                parse_nerve_contract_independently(src + "\nmethod unclosed() -> bool { effect R0;\n")

        def test_judge_bundle_rejects_symlinks_and_subdirs_and_run_case_refuses_symlink(self) -> None:
            contract = read_contract(LEASE_NERVE.read_text(encoding="utf-8"))
            with tempfile.TemporaryDirectory(prefix="lab14-hard-", dir=os.getenv("BIG_SCRATCH") or None) as td:
                root = Path(td)
                sym_nerve = root / "link.nerve"
                sym_nerve.symlink_to(LEASE_NERVE)
                rc, payload = run_named_case("fos-ll5c-clean-binding-verified", sym_nerve)
                self.assertEqual((rc, payload["code"]), (1, "SYMLINK_REFUSED"))

                bundle = root / "bundle"
                bundle.mkdir()
                (bundle / "manifest.json").write_text("{}", encoding="utf-8")
                (bundle / "extra_dir").mkdir()
                f_dir = judge_bundle(contract, bundle)
                self.assertTrue(any(f["code"] == "UNLISTED_ARTIFACT" and f["where"] == "extra_dir" for f in f_dir), f_dir)

                bundle_sym = root / "bundle_sym"
                bundle_sym.mkdir()
                (bundle_sym / "manifest.json").symlink_to(LEASE_NERVE)
                f_sym = judge_bundle(contract, bundle_sym)
                self.assertEqual(f_sym[0]["code"], "SYMLINK_REFUSED")

                dir_link = root / "bundle_link"
                dir_link.symlink_to(bundle_sym)
                self.assertEqual(judge_bundle(contract, dir_link)[0]["code"], "SYMLINK_REFUSED")

        def test_judge_rust_rejects_duplicates_and_block_comment_spoofing(self) -> None:
            contract = read_contract(LEASE_NERVE.read_text(encoding="utf-8"))
            faults: list[dict[str, str]] = []
            binding = (
                "pub enum HandoffState {\n    Bogus,\n}\n"
                "pub enum HandoffState {\n    SyncPending,\n    Ready,\n    Failed,\n}\n"
                "/*\n/// Effect class: R1\n    fn acquire(&mut self, dir: String) -> Result<Lease, String>;\n*/\n"
            )
            judge_rust(contract, binding, lambda c, w, d="": faults.append({"code": c, "where": w, "detail": str(d)}))
            self.assertTrue(any(f["code"] == "ENUM_CHANGED" and "duplicate" in f["detail"] for f in faults), faults)
            self.assertTrue(any(f["code"] == "CALL_CHANGED" and "acquire" in f["where"] for f in faults), faults)

            dup_fn_faults: list[dict[str, str]] = []
            dup_fn = (
                "/// Effect class: R0\n    fn acquire(&mut self, bad: u32) -> Result<u32, String>;\n"
                "/// Effect class: R1\n    fn acquire(&mut self, dir: String) -> Result<Lease, String>;\n"
            )
            judge_rust(contract, dup_fn, lambda c, w, d="": dup_fn_faults.append({"code": c, "where": w, "detail": str(d)}))
            self.assertTrue(
                any(f["code"] == "METHODS_CHANGED" and "duplicate" in f["detail"] for f in dup_fn_faults),
                dup_fn_faults,
            )

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CheckLab14HardeningTests)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.14 G1 independent Nerve validator")
    parser.add_argument("--case", help="Frozen LAB.14 case ID to execute")
    parser.add_argument("--nerve", default=str(LEASE_NERVE), help="Path to .nerve contract")
    parser.add_argument("--self-test", action="store_true", help="Run validator hardening self-tests")
    args = parser.parse_args(argv)
    if args.self_test:
        return _run_self_tests()
    if not args.case:
        parser.error("either --case or --self-test is required")
    rc, payload = run_named_case(args.case, Path(args.nerve))
    print(json.dumps(payload, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
