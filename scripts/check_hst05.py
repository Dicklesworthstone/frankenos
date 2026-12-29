#!/usr/bin/env python3
"""HST.05 G2 readiness checker — Hosted–native parity lane
(`fos-51auo`: `fos-hwxk`, `fos-48hl`, `fos-68xs`; Plan §§31.6, 29.6).

Purpose:
  Compares matched contract and decision replays across the `Hosted` and
  `Native` (or `Simulated`) embeddings against the frozen HST.05 parity corpus
  spanning `Witness`, `Atlas`, `Warden`, `Session`, `Mail`, `PathLease`, and
  `Mux`.

Key guarantees enforced fail-closed:
  1. `fos-hwxk` — Exact input-revision binding: `source_revision`,
     `constellation_lock_sha256`, and `corpus_digest` MUST match identically
     between both sides of a replay; varying only the input revision on one
     side fails closed (`InputRevisionMismatch`, exit 1) before crediting parity.
  2. `fos-48hl` — Strict separation of missing evidence vs contract failure:
     - Omitting one backend (`hosted` or `native` missing or empty) returns
       `status: "did-not-run"` with **exit code 2** (`MissingBackend`) and NEVER
       passes.
     - Injecting a different authorization outcome (`allow` vs `deny`), wrong
       error code, receipt mismatch, or undeclared posture discrepancy returns
       `status: "failed"` with **exit code 1** (`AuthorizationOutcomeDiscrepancy`
       / `ContractDiscrepancy` / `UndeclaredPostureDiscrepancy`).
  3. Typed embedding differences only: `mediation_posture` and `kernel_fencing`
     are explicitly typed per embedding (`Hosted` admits only `COOPERATIVE_GATE`,
     `OBSERVE_ONLY`, or `BROKERED_EFFECTS` with `kernel_fencing=false`; `Native`
     requires `KERNEL_FENCED` with `kernel_fencing=true`). Any Hosted claim of
     `KERNEL_FENCED` or `kernel_fencing=true` fails closed (`DishonestPosture`).

Evidence honesty (Doctrine C5):
  Readiness fixtures report `Embedding: FixtureReadiness` and
  `qualifies_product_parity: false`. Product parity requires live target-built
  service binaries from the same locked source revision (`fos-cqtm6`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

FROZEN_CORPUS: tuple[dict[str, Any], ...] = (
    {
        "case_id": "warden.permit.r2_allow_within_envelope",
        "family": "Warden",
        "decision": "allow",
        "error_code": None,
        "budget_delta": -10,
        "redacted_secret_leaked": False,
    },
    {
        "case_id": "warden.permit.r3_refuse_without_signed_approval",
        "family": "Warden",
        "decision": "deny",
        "error_code": "ApprovalRequired",
        "budget_delta": 0,
        "redacted_secret_leaked": False,
    },
    {
        "case_id": "session.principal.immutability_reject_spoof",
        "family": "Session",
        "decision": "deny",
        "error_code": "PrincipalImmutable",
        "budget_delta": 0,
        "redacted_secret_leaked": False,
    },
    {
        "case_id": "mail.send.idempotent_retry_after_lost_ack",
        "family": "Mail",
        "decision": "allow",
        "error_code": None,
        "budget_delta": -1,
        "redacted_secret_leaked": False,
    },
    {
        "case_id": "lease.acquire.conflict_omits_foreign_holder_text",
        "family": "PathLease",
        "decision": "deny",
        "error_code": "LeaseConflict",
        "budget_delta": 0,
        "redacted_secret_leaked": False,
    },
    {
        "case_id": "witness.atlas.rebuild_digest_equality_at_cut",
        "family": "Witness+Atlas",
        "decision": "allow",
        "error_code": None,
        "budget_delta": 0,
        "redacted_secret_leaked": False,
    },
    {
        "case_id": "mux.custody.stale_controller_write_fenced",
        "family": "Mux",
        "decision": "deny",
        "error_code": "StaleControllerGeneration",
        "budget_delta": 0,
        "redacted_secret_leaked": False,
    },
)

INVARIANT_FIELDS: tuple[str, ...] = (
    "family",
    "decision",
    "error_code",
    "budget_delta",
    "redacted_secret_leaked",
)

HOSTED_ALLOWED_POSTURES = frozenset({"COOPERATIVE_GATE", "OBSERVE_ONLY", "BROKERED_EFFECTS"})
NATIVE_ALLOWED_POSTURES = frozenset({"KERNEL_FENCED"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PLACEHOLDER_REVISIONS = frozenset({"unknown", "todo", "tbd", "none", "n/a", "dirty", "placeholder"})


MAX_JSON_DEPTH = 128


def _check_json_depth(root: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        if isinstance(node, dict):
            for val in node.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _strict_json_loads(raw: str) -> Any:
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
        parsed = json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"malformed JSON: {exc}") from exc
    _check_json_depth(parsed)
    return parsed


def frozen_corpus_digest() -> str:
    canonical = json.dumps(FROZEN_CORPUS, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_matched_fixture(
    *,
    source_revision: str = "711adc29c740b3d25f7c6b04a742162c820358ed",
    constellation_lock_sha256: str = "a" * 64,
    hosted_posture: str = "COOPERATIVE_GATE",
) -> dict[str, Any]:
    cdigest = frozen_corpus_digest()
    hosted_results = [
        {
            **row,
            "mediation_posture": hosted_posture,
            "kernel_fencing": False,
        }
        for row in FROZEN_CORPUS
    ]
    native_results = [
        {
            **row,
            "mediation_posture": "KERNEL_FENCED",
            "kernel_fencing": True,
        }
        for row in FROZEN_CORPUS
    ]
    return {
        "schema": 1,
        "hosted": {
            "embedding": "Hosted",
            "source_revision": source_revision,
            "constellation_lock_sha256": constellation_lock_sha256,
            "corpus_digest": cdigest,
            "mediation_posture": hosted_posture,
            "kernel_fencing": False,
            "results": hosted_results,
        },
        "native": {
            "embedding": "Native",
            "source_revision": source_revision,
            "constellation_lock_sha256": constellation_lock_sha256,
            "corpus_digest": cdigest,
            "mediation_posture": "KERNEL_FENCED",
            "kernel_fencing": True,
            "results": native_results,
        },
    }


def judge_parity(bundle: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Judge a hosted-vs-native parity replay bundle.

    Returns `(exit_code, verdict_dict)` where:
      - `0` -> `passed`
      - `1` -> `failed` (revision mismatch, posture dishonesty, or authorization/contract discrepancy)
      - `2` -> `did-not-run` (missing backend, empty results, or omitted frozen corpus case)
    """
    expected_corpus_digest = frozen_corpus_digest()
    expected_ids = {r["case_id"] for r in FROZEN_CORPUS}

    def verdict(
        rc: int,
        status: str,
        code: str,
        detail: str,
        first_divergence: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        return rc, {
            "status": status,
            "error_code": code,
            "detail": detail,
            "first_divergence": first_divergence,
            "expected_cases": len(FROZEN_CORPUS),
            "corpus_digest": expected_corpus_digest,
            "evidence_class": "FixtureReadiness",
            "qualifies_product_parity": False,
        }

    if not isinstance(bundle, dict):
        return verdict(1, "failed", "MalformedBundle", "parity bundle root must be a JSON object")
    if type(bundle.get("schema")) is not int or bundle["schema"] != 1:
        return verdict(
            1,
            "failed",
            "MalformedBundle",
            f"unsupported parity bundle schema {bundle.get('schema')!r}",
        )

    hosted = bundle.get("hosted")
    native = bundle.get("native")

    # 1. Distinguish wrong-typed payloads (exit 1 MalformedBundle) from absent/empty backends
    #    (candidate exit 2 MissingBackend), and always validate any present side before returning 2!
    missing_backends: list[str] = []
    present_sides: dict[str, dict[str, Any]] = {}
    for side_name, side_obj in (("hosted", hosted), ("native", native)):
        if side_obj is None:
            missing_backends.append(side_name)
            continue
        if not isinstance(side_obj, dict):
            return verdict(1, "failed", "MalformedBundle", f"{side_name} backend must be an object")
        raw_results = side_obj.get("results")
        if raw_results is None:
            missing_backends.append(side_name)
            present_sides[side_name] = side_obj
            continue
        if not isinstance(raw_results, list):
            return verdict(1, "failed", "MalformedBundle", f"{side_name}.results must be a list")
        present_sides[side_name] = side_obj
        if not raw_results:
            missing_backends.append(side_name)

    # Validate embeddings, postures, revision types/values, and present rows for EVERY present side first!
    side_postures: dict[str, str] = {}
    side_rows: dict[str, dict[str, dict[str, Any]]] = {"hosted": {}, "native": {}}
    missing_rev_fields: list[str] = []
    for side_name, side_obj in present_sides.items():
        want_emb = "Hosted" if side_name == "hosted" else "Native"
        if side_obj.get("embedding") != want_emb:
            return verdict(
                1,
                "failed",
                "EmbeddingMismatch",
                f"{side_name} side reported embedding={side_obj.get('embedding')!r}, expected {want_emb!r}",
                {"side": side_name, "embedding": side_obj.get("embedding")},
            )
        posture = side_obj.get("mediation_posture")
        if side_name == "hosted":
            if (
                not isinstance(posture, str)
                or posture not in HOSTED_ALLOWED_POSTURES
                or side_obj.get("kernel_fencing") is not False
            ):
                return verdict(
                    1,
                    "failed",
                    "DishonestHostedPosture",
                    f"hosted reported invalid posture={posture!r} kernel_fencing={side_obj.get('kernel_fencing')!r}",
                    {"side": "hosted", "mediation_posture": posture, "kernel_fencing": side_obj.get("kernel_fencing")},
                )
        else:
            if (
                not isinstance(posture, str)
                or posture not in NATIVE_ALLOWED_POSTURES
                or side_obj.get("kernel_fencing") is not True
            ):
                return verdict(
                    1,
                    "failed",
                    "UndeclaredPostureDiscrepancy",
                    f"native reported posture={posture!r} kernel_fencing={side_obj.get('kernel_fencing')!r}",
                    {"side": "native", "mediation_posture": posture, "kernel_fencing": side_obj.get("kernel_fencing")},
                )
        side_postures[side_name] = posture

        for rev_field in ("source_revision", "constellation_lock_sha256", "corpus_digest"):
            val = side_obj.get(rev_field)
            if val is None or (isinstance(val, str) and not val.strip()):
                if rev_field not in missing_rev_fields:
                    missing_rev_fields.append(rev_field)
            elif not isinstance(val, str):
                return verdict(
                    1,
                    "failed",
                    "MalformedBundle",
                    f"{side_name}.{rev_field} must be a string, got {type(val).__name__}",
                )
            elif rev_field == "source_revision" and (
                val != val.strip()
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val)
                or val.lower() in PLACEHOLDER_REVISIONS
            ):
                return verdict(
                    1,
                    "failed",
                    "MalformedBundle",
                    f"{side_name}.source_revision is malformed or placeholder ({val!r})",
                )
            elif rev_field == "constellation_lock_sha256" and not HEX64_RE.fullmatch(val):
                return verdict(
                    1,
                    "failed",
                    "MalformedBundle",
                    f"{side_name}.constellation_lock_sha256 must be a 64-char lowercase hex SHA-256 digest",
                )
            elif rev_field == "corpus_digest" and val != expected_corpus_digest:
                return verdict(
                    1,
                    "failed",
                    "CorpusDigestMismatch",
                    "replay corpus_digest does not match frozen HST.05 parity corpus",
                    {"expected": expected_corpus_digest, "observed": val},
                )

        rows = side_obj.get("results") or []
        dest = side_rows[side_name]
        for row in rows:
            if not isinstance(row, dict):
                return verdict(1, "failed", "MalformedRow", f"{side_name} emitted non-object result row")
            cid = row.get("case_id")
            if not isinstance(cid, str) or cid not in expected_ids:
                return verdict(1, "failed", "ForeignCase", f"{side_name} emitted unexpected case_id {cid}")
            if cid in dest:
                return verdict(1, "failed", "DuplicateCase", f"{side_name} has duplicate case_id {cid}")
            dest[cid] = row

    # 2. Check cross-backend revision agreement whenever both sides supplied a field!
    if "hosted" in present_sides and "native" in present_sides:
        for rev_field in ("source_revision", "constellation_lock_sha256", "corpus_digest"):
            h_val = present_sides["hosted"].get(rev_field)
            n_val = present_sides["native"].get(rev_field)
            if isinstance(h_val, str) and h_val.strip() and isinstance(n_val, str) and n_val.strip() and h_val != n_val:
                return verdict(
                    1,
                    "failed",
                    "InputRevisionMismatch",
                    f"{rev_field} differs between hosted ({h_val}) and native ({n_val})",
                    {"field": rev_field, "hosted": h_val, "native": n_val},
                )

    # 3. Validate EVERY present row against posture, redaction, cross-backend parity, and frozen oracle
    #    BEFORE returning any exit-2 incomplete-coverage / missing-backend verdict!
    h_by_id = side_rows["hosted"]
    n_by_id = side_rows["native"]
    for ref in FROZEN_CORPUS:
        cid = ref["case_id"]
        hr = h_by_id.get(cid)
        nr = n_by_id.get(cid)
        if hr is not None:
            if hr.get("mediation_posture") != side_postures["hosted"] or hr.get("kernel_fencing") is not False:
                return verdict(
                    1,
                    "failed",
                    "DishonestHostedPosture",
                    f"hosted row {cid} posture mismatch: {hr.get('mediation_posture')!r}/{hr.get('kernel_fencing')!r}",
                    {"case_id": cid, "side": "hosted"},
                )
            if hr.get("redacted_secret_leaked") is not False:
                return verdict(1, "failed", "SecretLeak", f"secret leaked or unattested in {cid}", {"case_id": cid})
        if nr is not None:
            if nr.get("mediation_posture") != side_postures["native"] or nr.get("kernel_fencing") is not True:
                return verdict(
                    1,
                    "failed",
                    "UndeclaredPostureDiscrepancy",
                    f"native row {cid} posture mismatch: {nr.get('mediation_posture')!r}/{nr.get('kernel_fencing')!r}",
                    {"case_id": cid, "side": "native"},
                )
            if nr.get("redacted_secret_leaked") is not False:
                return verdict(1, "failed", "SecretLeak", f"secret leaked or unattested in {cid}", {"case_id": cid})
        if hr is not None and nr is not None:
            for field in INVARIANT_FIELDS:
                hv = hr.get(field)
                nv = nr.get(field)
                rv = ref[field]
                if type(hv) is not type(nv) or hv != nv:
                    code = (
                        "AuthorizationOutcomeDiscrepancy"
                        if field in ("decision", "error_code")
                        else "ContractDiscrepancy"
                    )
                    return verdict(
                        1,
                        "failed",
                        code,
                        f"case {cid} field {field} diverged: hosted={hv!r} vs native={nv!r}",
                        {"case_id": cid, "field": field, "hosted": hv, "native": nv, "expected": rv},
                    )
                if type(hv) is not type(rv) or hv != rv:
                    return verdict(
                        1,
                        "failed",
                        "OracleMismatch",
                        f"case {cid} field {field} matched across backends ({hv!r}) but violated frozen oracle ({rv!r})",
                        {"case_id": cid, "field": field, "observed": hv, "expected": rv},
                    )
        else:
            single_row = hr if hr is not None else nr
            if single_row is not None:
                for field in INVARIANT_FIELDS:
                    sv = single_row.get(field)
                    rv = ref[field]
                    if type(sv) is not type(rv) or sv != rv:
                        return verdict(
                            1,
                            "failed",
                            "OracleMismatch",
                            f"case {cid} field {field} violated frozen oracle ({sv!r} != {rv!r})",
                            {"case_id": cid, "field": field, "observed": sv, "expected": rv},
                        )

    # 4. Only after zero hard failures, report honest exit-2 did-not-run for missing backends/metadata/cases!
    if missing_backends:
        return verdict(
            2,
            "did-not-run",
            "MissingBackend",
            f"{missing_backends[0]} backend observations missing or empty",
        )
    if missing_rev_fields:
        return verdict(
            2,
            "did-not-run",
            "MissingRevisionMetadata",
            f"missing {missing_rev_fields[0]}",
        )
    missing_h = sorted(expected_ids - set(h_by_id.keys()))
    missing_n = sorted(expected_ids - set(n_by_id.keys()))
    if missing_h or missing_n:
        return verdict(
            2,
            "did-not-run",
            "IncompleteCorpusCoverage",
            f"missing cases hosted={missing_h} native={missing_n}",
            {"missing_hosted": missing_h, "missing_native": missing_n},
        )

    return 0, {
        "status": "passed",
        "error_code": None,
        "detail": "ok",
        "first_divergence": None,
        "expected_cases": len(FROZEN_CORPUS),
        "matched_cases": len(FROZEN_CORPUS),
        "source_revision": hosted["source_revision"],
        "hosted_posture": side_postures["hosted"],
        "native_posture": side_postures["native"],
        "corpus_digest": expected_corpus_digest,
        "evidence_class": "FixtureReadiness",
        "qualifies_product_parity": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="HST.05 G2 Hosted-Native Parity Lane checker")
    parser.add_argument("--input", required=True, help="Path to JSON parity replay bundle")
    args = parser.parse_args()
    p = Path(args.input)
    if not p.is_file():
        print(json.dumps({"status": "did-not-run", "error_code": "MissingInputFile", "path": str(p)}))
        return 2
    try:
        bundle = _strict_json_loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(json.dumps({"status": "failed", "error_code": "MalformedJson", "detail": str(exc)}))
        return 1
    rc, result = judge_parity(bundle)
    print(json.dumps(result, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
