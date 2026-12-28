#!/usr/bin/env python3
"""SEC.09 G2 readiness (fos-4chd2: fos-xzlj, fos-uvkq, fos-rlog) executable admission fixture gate.

Demonstrates sealed-source two-phase executable admission and refusal fixtures on the
candidate interface (`plan §22.9`, `§9.3`, `FOS-INV-11`, `FOS-INV-22`, `FOS-INV-26`):
  - Immutable execution manifests authenticated from root -> channel key (with expiry,
    revocation list, and anti-rollback floor) -> content-addressed executable & interpreter
    digests (`fos-xzlj`).
  - Two-phase sealed-source admission (`check` -> `map_rx`) enforcing `FOS-INV-11` (zero
    writable CPU/handle/DMA/pager aliases, sealed object) and exact `sealed_generation`
    equality across check and candidate mapping (`fos-uvkq`).
  - Strict C5 three-state verdicts: `passed` (0), `failed` (1), `did-not-run` (2),
    strictly labeled `FixtureReadiness` (`qualifies_g2_integration=false`).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import sys
from typing import Any


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sign_mac(key: bytes, domain: str, payload: dict[str, Any]) -> str:
    msg = (domain + "\0" + canonical(payload)).encode("utf-8")
    return "mac256:" + hmac.new(key, msg, hashlib.sha256).hexdigest()


def _safe_sign_mac(key: bytes, domain: str, payload: dict[str, Any]) -> str | None:
    try:
        return sign_mac(key, domain, payload)
    except (ValueError, TypeError, OverflowError, RecursionError):
        return None


def build_clean_fixture() -> dict[str, Any]:
    """Construct an independent, self-consistent sealed executable admission fixture."""
    root_key = b"FOS-SEC09-FIXTURE-ROOT-KEY-V1"
    release_key = b"FOS-SEC09-FIXTURE-RELEASE-KEY-ALPHA"
    admission_key = b"FOS-SEC09-FIXTURE-ADMISSION-TOKEN-KEY"

    binary_bytes = b"\x7fELF\x02\x01\x01\x00FRANKENOS-FIXTURE-SERVICE-BIN-V1"
    interp_bytes = b"\x7fELF\x02\x01\x01\x00FRANKENOS-FIXTURE-LD-INTERP-V1"
    binary_digest = sha256_bytes(binary_bytes)
    interp_digest = sha256_bytes(interp_bytes)

    channel_cert_body = {
        "channel": "stable",
        "key_id": "rel-key-2026-a",
        "expires_epoch": 2000,
        "key_digest": sha256_bytes(release_key),
    }
    channel_cert = {
        "body": channel_cert_body,
        "root_sig": sign_mac(root_key, "FOS-ROOT-CERT-V1", channel_cert_body),
    }

    manifest_body = {
        "artifact_id": "depot://system/ffsd@1.0.0",
        "artifact_digest": binary_digest,
        "interpreter_id": "depot://system/ld-fos@1.0.0",
        "interpreter_digest": interp_digest,
        "manifest_version": 12,
        "channel_key_id": "rel-key-2026-a",
        "object_id": "memobj-4096",
        "sealed_generation": 7,
    }
    manifest = {
        "body": manifest_body,
        "release_sig": sign_mac(release_key, "FOS-EXEC-MANIFEST-V1", manifest_body),
    }

    return {
        "root_key_hex": root_key.hex(),
        "release_key_hex": release_key.hex(),
        "admission_key_hex": admission_key.hex(),
        "now_epoch": 1500,
        "anti_rollback_floor": 10,
        "revoked_key_ids": ["rel-key-2025-old"],
        "channel_cert": channel_cert,
        "manifest": manifest,
        "observed_artifact_digest": binary_digest,
        "observed_interpreter_digest": interp_digest,
        "source_object_at_check": {
            "object_id": "memobj-4096",
            "sealed": True,
            "sealed_generation": 7,
            "writable_cpu_aliases": 0,
            "writable_handle_aliases": 0,
            "writable_dma_aliases": 0,
            "writable_pager_aliases": 0,
        },
        "source_object_at_map": {
            "object_id": "memobj-4096",
            "sealed": True,
            "sealed_generation": 7,
            "writable_cpu_aliases": 0,
            "writable_handle_aliases": 0,
            "writable_dma_aliases": 0,
            "writable_pager_aliases": 0,
        },
        "requested_mapping_perms": "RX",
        "debug_authority_granted": False,
    }


def _const_eq(a: Any, b: Any) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _strict_int(val: Any) -> int | None:
    return val if type(val) is int else None


def _decode_nonempty_hex(val: Any) -> bytes | None:
    if not isinstance(val, str) or not val:
        return None
    try:
        raw = bytes.fromhex(val)
    except ValueError:
        return None
    return raw if raw else None


def _has_writable_alias_or_invalid(obj: dict[str, Any]) -> bool:
    for field in (
        "writable_cpu_aliases",
        "writable_handle_aliases",
        "writable_dma_aliases",
        "writable_pager_aliases",
    ):
        if field not in obj:
            return True
        val = obj[field]
        if type(val) is not int or val != 0:
            return True
    return False


def evaluate_admission_fixture(fixture: dict[str, Any]) -> dict[str, Any]:
    """Run Phase 1 (manifest & sealed-source check) + Phase 2 (generation-bound RX map)."""
    if not isinstance(fixture, dict):
        return _refuse("MalformedFixture", "fixture must be a JSON object")
    required_top = ("root_key_hex", "release_key_hex", "admission_key_hex", "channel_cert", "manifest",
                    "source_object_at_check", "source_object_at_map")
    for k in required_top:
        if k not in fixture or fixture[k] is None:
            return {
                "status": "did-not-run",
                "code": "MissingFixturePrerequisite",
                "missing_field": k,
                "execute_granted": False,
                "evidence_class": "FixtureReadiness",
                "qualifies_g2_integration": False,
            }

    root_key = _decode_nonempty_hex(fixture["root_key_hex"])
    release_key = _decode_nonempty_hex(fixture["release_key_hex"])
    admission_key = _decode_nonempty_hex(fixture["admission_key_hex"])
    if root_key is None or release_key is None or admission_key is None:
        return _refuse("MalformedFixture", "signing keys must be non-empty hex strings")
    now_epoch = _strict_int(fixture.get("now_epoch"))
    floor = _strict_int(fixture.get("anti_rollback_floor"))
    if now_epoch is None or floor is None or now_epoch < 0 or floor < 0:
        return _refuse("MalformedFixture", "now_epoch and anti_rollback_floor must be non-negative integers")
    if "revoked_key_ids" not in fixture:
        return _refuse("MalformedFixture", "revoked_key_ids must be explicitly present")
    raw_revoked = fixture["revoked_key_ids"]
    if not isinstance(raw_revoked, list) or not all(isinstance(x, str) for x in raw_revoked):
        return _refuse("MalformedFixture", "revoked_key_ids must be a list of strings")
    revoked = set(raw_revoked)
    if "debug_authority_granted" not in fixture:
        return _refuse("MalformedFixture", "debug_authority_granted must be explicitly present")
    debug_auth = fixture["debug_authority_granted"]
    if type(debug_auth) is not bool:
        return _refuse("MalformedFixture", "debug_authority_granted must be a boolean")
    if debug_auth:
        return _refuse(
            "DebugAuthorityRefused",
            "FOS-INV-11 forbids unapproved debug code-modification authority on sealed executable admission",
        )

    cert = fixture["channel_cert"]
    cert_body = cert.get("body") if isinstance(cert, dict) else None
    if not isinstance(cert, dict) or not isinstance(cert_body, dict):
        return _refuse("MalformedFixture", "channel_cert and body must be objects")
    expected_root_sig = _safe_sign_mac(root_key, "FOS-ROOT-CERT-V1", cert_body)
    if expected_root_sig is None:
        return _refuse("MalformedFixture", "channel_cert body is not canonical JSON")
    if not _const_eq(cert.get("root_sig"), expected_root_sig):
        return _refuse("InvalidChannelCertSignature", "root signature mismatch")
    cert_key_id = cert_body.get("key_id")
    if not isinstance(cert_key_id, str) or not cert_key_id:
        return _refuse("MalformedFixture", "channel_cert key_id must be a non-empty string")
    if cert_key_id in revoked:
        return _refuse("RevokedSigningKey", f"key {cert_key_id} is revoked")
    expires_epoch = _strict_int(cert_body.get("expires_epoch"))
    if expires_epoch is None or expires_epoch < 0:
        return _refuse("MalformedFixture", "expires_epoch must be a non-negative integer")
    if now_epoch > expires_epoch:
        return _refuse("ExpiredReleaseKey", f"expired at {expires_epoch}")
    if not _const_eq(cert_body.get("key_digest"), sha256_bytes(release_key)):
        return _refuse("ReleaseKeyDigestMismatch", "release key does not match cert")

    manifest = fixture["manifest"]
    m_body = manifest.get("body") if isinstance(manifest, dict) else None
    if not isinstance(manifest, dict) or not isinstance(m_body, dict):
        return _refuse("MalformedFixture", "manifest and body must be objects")
    if m_body.get("channel_key_id") != cert_key_id:
        return _refuse("ManifestKeyIdMismatch", "manifest channel_key_id mismatch")
    expected_rel_sig = _safe_sign_mac(release_key, "FOS-EXEC-MANIFEST-V1", m_body)
    if expected_rel_sig is None:
        return _refuse("MalformedFixture", "manifest body is not canonical JSON")
    if not _const_eq(manifest.get("release_sig"), expected_rel_sig):
        return _refuse("InvalidManifestSignature", "manifest release signature mismatch")
    manifest_version = _strict_int(m_body.get("manifest_version"))
    if manifest_version is None or manifest_version < 0:
        return _refuse("MalformedFixture", "manifest_version must be a non-negative integer")
    if manifest_version < floor:
        return _refuse(
            "RollbackFloorViolation",
            f"manifest_version {manifest_version} < floor {floor}",
        )

    # `fos-xzlj`: verify immutable executable & interpreter digests BEFORE activation!
    art_digest = m_body.get("artifact_digest")
    interp_digest = m_body.get("interpreter_digest")
    if not isinstance(art_digest, str) or not art_digest or not _const_eq(fixture.get("observed_artifact_digest"), art_digest):
        return _refuse("ArtifactDigestMismatch", "observed artifact digest differs from sealed manifest")
    if not isinstance(interp_digest, str) or not interp_digest or not _const_eq(fixture.get("observed_interpreter_digest"), interp_digest):
        return _refuse("InterpreterDigestMismatch", "observed interpreter digest changed after manifest seal")

    # Phase 1: check sealed source & zero writable aliases (`FOS-INV-11`, §9.3).
    obj_check = fixture["source_object_at_check"]
    if not isinstance(obj_check, dict):
        return _refuse("MalformedFixture", "source_object_at_check must be an object")
    m_obj_id = m_body.get("object_id")
    if not isinstance(m_obj_id, str) or not m_obj_id or obj_check.get("object_id") != m_obj_id:
        return _refuse("SourceObjectIdMismatch", "check object_id differs from manifest")
    if obj_check.get("sealed") is not True:
        return _refuse("UnsealedExecutableSource", "source object is not sealed at check")
    if _has_writable_alias_or_invalid(obj_check):
        return _refuse("WritableAliasPresent", "FOS-INV-11 forbids writable aliases on executable source")
    check_gen = _strict_int(obj_check.get("sealed_generation"))
    manifest_gen = _strict_int(m_body.get("sealed_generation"))
    if check_gen is None or manifest_gen is None or check_gen <= 0 or check_gen != manifest_gen:
        return _refuse("ManifestSealedGenerationMismatch", "source sealed_generation differs from manifest")

    # Mint Phase-1 generation-bound admission token.
    art_id = m_body.get("artifact_id")
    if not isinstance(art_id, str) or not art_id:
        return _refuse("MalformedFixture", "artifact_id must be a non-empty string")
    token_body = {
        "artifact_id": art_id,
        "object_id": obj_check["object_id"],
        "sealed_generation": check_gen,
        "manifest_digest": sha256_bytes(canonical(m_body).encode("utf-8")),
    }
    token_mac = sign_mac(admission_key, "FOS-ADMISSION-TOKEN-V1", token_body)

    # Phase 2: bind candidate RX mapping to exact sealed generation & W^X (`fos-uvkq`).
    if "requested_mapping_perms" not in fixture:
        return _refuse("InvalidMappingPerms", "requested_mapping_perms must be explicitly present")
    raw_perms = fixture["requested_mapping_perms"]
    if not isinstance(raw_perms, str):
        return _refuse("InvalidMappingPerms", "mapping perms must be a string")
    perms_upper = raw_perms.upper()
    if "W" in perms_upper and "X" in perms_upper:
        return _refuse("WXViolation", "FOS-INV-11 forbids simultaneous W+X mapping")
    if raw_perms not in ("RX", "X"):
        return _refuse("InvalidMappingPerms", f"unsupported executable mapping perms {raw_perms!r}")
    obj_map = fixture["source_object_at_map"]
    if not isinstance(obj_map, dict):
        return _refuse("MalformedFixture", "source_object_at_map must be an object")
    if obj_map.get("object_id") != token_body["object_id"]:
        return _refuse("MappingObjectIdMismatch", "candidate mapping object_id mismatch")
    if obj_map.get("sealed") is not True:
        return _refuse("UnsealedAtMapping", "candidate source lost sealed status before map")
    if _has_writable_alias_or_invalid(obj_map):
        return _refuse("WritableAliasAtMapping", "FOS-INV-11 writable alias appeared before RX map")
    map_gen = _strict_int(obj_map.get("sealed_generation"))
    if map_gen is None or map_gen != token_body["sealed_generation"]:
        return _refuse(
            "StaleSealedGeneration",
            f"generation changed from {token_body['sealed_generation']} to {obj_map.get('sealed_generation')} between check and map",
        )

    return {
        "status": "passed",
        "code": "SealedExecutableAdmitted",
        "execute_granted": True,
        "artifact_id": art_id,
        "sealed_generation": map_gen,
        "admission_token_mac": token_mac,
        "witness_exec_hash": art_digest,
        "evidence_class": "FixtureReadiness",
        "qualifies_g2_integration": False,
    }


def _refuse(code: str, detail: str) -> dict[str, Any]:
    return {
        "status": "failed",
        "code": code,
        "detail": detail,
        "execute_granted": False,
        "evidence_class": "FixtureReadiness",
        "qualifies_g2_integration": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SEC.09 G2 executable admission fixture checker")
    parser.add_argument(
        "--mutate",
        default="none",
        choices=(
            "none",
            "changed-interpreter-digest",
            "changed-artifact-digest",
            "revoked-release-key",
            "rollback-floor-violation",
            "replaced-sealed-generation",
            "writable-dma-alias",
            "wx-mapping-requested",
            "missing-manifest",
        ),
    )
    args = parser.parse_args(argv)
    fx = build_clean_fixture()
    if args.mutate == "changed-interpreter-digest":
        fx["observed_interpreter_digest"] = sha256_bytes(b"TAMPERED-INTERPRETER-ELF")
    elif args.mutate == "changed-artifact-digest":
        fx["observed_artifact_digest"] = sha256_bytes(b"TAMPERED-SERVICE-ELF")
    elif args.mutate == "revoked-release-key":
        fx["revoked_key_ids"].append("rel-key-2026-a")
    elif args.mutate == "rollback-floor-violation":
        fx["anti_rollback_floor"] = 20
    elif args.mutate == "replaced-sealed-generation":
        fx["source_object_at_map"]["sealed_generation"] = 8
    elif args.mutate == "writable-dma-alias":
        fx["source_object_at_map"]["writable_dma_aliases"] = 1
    elif args.mutate == "wx-mapping-requested":
        fx["requested_mapping_perms"] = "RWX"
    elif args.mutate == "missing-manifest":
        fx["manifest"] = None

    res = evaluate_admission_fixture(fx)
    print(json.dumps(res, indent=2, sort_keys=True))
    if res["status"] == "passed":
        return 0
    if res["status"] == "did-not-run":
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
