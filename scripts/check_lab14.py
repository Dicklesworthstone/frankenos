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
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LEASE_NERVE = ROOT / "nerve" / "lease.nerve"
VALIDATOR_VERSION = "lab14-independent-validator/1.0.0"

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


def parse_nerve_contract_independently(src: str) -> dict[str, Any]:
    """Minimal independent parser for `.nerve` interface specs (zero shared code with nervec)."""
    iface_m = re.search(r"interface\s+([a-zA-Z0-9_.]+)@(\d+)\s*;", src)
    if not iface_m:
        raise ValueError("missing interface header in nerve source")
    iface_name = iface_m.group(1)
    iface_major = int(iface_m.group(2))

    methods: dict[str, dict[str, Any]] = {}
    block_re = re.compile(
        r"\bmethod\s+([a-zA-Z0-9_]+)\s*\([^)]*\)\s*(?:->\s*[^{]+)?\{([^}]*)\}",
        re.DOTALL,
    )
    for m in block_re.finditer(src):
        mname, body = m.group(1), m.group(2)
        eff = re.search(r"\beffect\s+(R[0-3])\s*;", body)
        if not eff:
            raise ValueError(f"method `{mname}` missing required effect class")
        reqs = [r.strip() for r in re.findall(r"\brequires\s+([^;]+);", body)]
        errs_raw = re.findall(r"\berrors\s+([^;]+);", body)
        parsed_errs: list[str] = []
        for chunk in errs_raw:
            parsed_errs.extend(x.strip() for x in chunk.strip("[]").split(",") if x.strip())
        idem_m = re.search(r"\bidempotency\s+([a-zA-Z0-9_]+)\s*;", body)
        methods[mname] = {
            "name": mname,
            "effect": eff.group(1),
            "requires": sorted(reqs),
            "idempotency": idem_m.group(1) if idem_m else "natural",
            "dry_run": bool(re.search(r"\bdry_run\s*;", body)),
            "errors": sorted(set(parsed_errs)),
        }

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
                    sha256_bytes(f"cert-pub:{mname}".encode("utf-8"))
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
        if dclaim["claims_durable_commit"]:
            proof = dclaim.get("certified_publication_proof")
            if dclaim.get("durability_class") != "Durable" or not isinstance(proof, str) or not proof.strip():
                return {
                    "status": "failed",
                    "code": "VOLATILE_AS_DURABLE",
                    "method": mname,
                    "detail": (
                        f"claims_durable_commit=true without Durable class and certified_publication_proof "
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
        if ev.get("claims_durable") is True:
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAB.14 G1 independent Nerve validator")
    parser.add_argument("--case", required=True, help="Frozen LAB.14 case ID to execute")
    parser.add_argument("--nerve", default=str(LEASE_NERVE), help="Path to .nerve contract")
    args = parser.parse_args(argv)
    rc, payload = run_named_case(args.case, Path(args.nerve))
    print(json.dumps(payload, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
