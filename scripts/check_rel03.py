#!/usr/bin/env python3
"""REL.03 G2 local DSR release pipeline builder and independent bundle verifier
(`fos-d7iry`: `fos-fyhu`, `fos-xbbp`, `fos-uugx`; Plan §§32.9, 31.8).

Standing policy (AGENTS.md):
  DSR Only — Never GitHub Actions. Any bundle carrying GitHub Actions provenance
  or workflow-runner attestation is rejected fail-closed (`PolicyViolation`).

Design:
  1. Assembles a local DSR release bundle from a clean source snapshot using
     deterministic settings (`CARGO_INCREMENTAL=0`, `SOURCE_DATE_EPOCH=0`).
     When `--fos-image-bin` is supplied, invokes the compiled `fos-image` binary
     to generate real GPT/Ed25519 guest images for `x86_64` and `aarch64` and
     verifies them independently.
  2. Lists every §32.9 required artifact:
       - `guest-x86_64.img`
       - `guest-aarch64.img`
       - `installer.img`
       - `hosted-plane-linux`
       - `hosted-plane-macos`
       - `fos-sdk.tar`
     plus sidecars & ledgers:
       - `constellation.lock`
       - `unsafe_ledger.toml`
       - `c_census.toml`
       - `qualification_table.json` (§31.8 three-state verdicts)
       - `build_witness.json` (Merkle DAG binding source, targets, tools, lock,
         artifacts, ledgers, and receipts — never hashing its own signature!)
  3. Each artifact signature binds `(build_id, candidate_digest, artifact_name,
     artifact_sha256, build_witness_root)` under a domain-separated key so
     pairing a valid checksum with a signature from another build fails closed
     (`CrossBuildSignatureMismatch`, `fos-xbbp`).
  4. Omitting any required artifact blocks publication (`published: false`,
     `status: "failed"`, exit 1) while retaining its explicit missing status in
     `qualification_table.json` (`fos-fyhu`).

Evidence honesty (Doctrine C5):
  Reports `Embedding: Hosted` (`qualifies_production_release: false` unless
  signed by hardware/production release keys and all G2/G3 criteria pass).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tomllib
import zlib
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_ARTIFACTS: tuple[str, ...] = (
    "guest-x86_64.img",
    "guest-aarch64.img",
    "installer.img",
    "hosted-plane-linux",
    "hosted-plane-macos",
    "fos-sdk.tar",
)

REQUIRED_EVIDENCE_FILES: tuple[str, ...] = (
    "constellation.lock",
    "unsafe_ledger.toml",
    "c_census.toml",
    "qualification_table.json",
    "build_witness.json",
)

VALID_THREE_STATES = frozenset({"passed", "failed", "did not run"})
FORBIDDEN_PROVENANCE_TOKENS = (
    "github",
    "gha",
    "actions",
    "workflow",
    ".github/workflows",
)
EXPECTED_BUILD_WITNESS_ENV: dict[str, Any] = {
    "CARGO_INCREMENTAL": "0",
    "SOURCE_DATE_EPOCH": "0",
    "remap_path_prefix": True,
    "codegen_units": 1,
}


def is_allowed_dsr_provenance(tool: Any) -> bool:
    """Enforce Standing Policy: DSR only — explicit allowlist plus forbidden-token rejection."""
    if not isinstance(tool, str):
        return False
    norm = tool.strip().lower()
    if not norm or any(tok in norm for tok in FORBIDDEN_PROVENANCE_TOKENS):
        return False
    return norm == "dsr" or norm.startswith("dsr-")

# Fixture-only DSR signing key (distinct from G0 probe key; never a production key).
FIXTURE_DSR_SIGNING_KEY = b"FOS-REL03-LOCAL-DSR-FIXTURE-SIGNING-KEY-V1"

CANDIDATE_SCHEMA = 2
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
FIXTURE_TEXT_PREFIX = b"FRANKENOS-DSR-ARTIFACT-V1"
FIXTURE_C_CENSUS_MARKER = "# C census snapshot (fixture)"
MIN_IMAGE_BYTES = 524_288
MIN_BINARY_BYTES = 4096

CANDIDATE_EVIDENCE_FILES: tuple[str, ...] = (
    "constellation.lock",
    "Cargo.lock",
    "unsafe_ledger.toml",
    "unsafe-crates.toml",
    "c_census.toml",
    "qualification_table.json",
    "payload_commitment.json",
    "build_witness.json",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def _const_eq(a: Any, b: Any) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def compute_merkle_root(leaves: list[tuple[str, str]]) -> str:
    """Compute a deterministic Merkle DAG root over sorted `(label, sha256_hex)` leaves."""
    if not leaves:
        return sha256_bytes(b"FOS-BUILD-WITNESS-EMPTY-V1")
    level = [
        hashlib.sha256(f"leaf:{label}:{digest}".encode("utf-8")).digest()
        for label, digest in sorted(leaves)
    ]
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"node:" + left + right).digest())
        level = next_level
    return level[0].hex()


def sign_artifact_record(
    key: bytes,
    *,
    build_id: str,
    candidate_digest: str,
    artifact_name: str,
    artifact_sha256: str,
    build_witness_root: str,
) -> str:
    """Sign an artifact bound tightly to its exact build_id, candidate_digest, and witness root."""
    msg = (
        f"FOS-REL03-ARTIFACT-SIG-V1\n"
        f"build_id={build_id}\n"
        f"candidate_digest={candidate_digest}\n"
        f"artifact={artifact_name}\n"
        f"sha256={artifact_sha256}\n"
        f"build_witness_root={build_witness_root}\n"
    ).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def sign_bundle_envelope(key: bytes, envelope_body: dict[str, Any]) -> str:
    canonical = json.dumps(
        envelope_body, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hmac.new(key, b"FOS-REL03-BUNDLE-ENV-V1\0" + canonical, hashlib.sha256).hexdigest()


def assemble_dsr_release(
    out_dir: Path,
    *,
    build_id: str,
    source_commit: str,
    fos_image_bin: Path | None = None,
    omit_artifacts: tuple[str, ...] = (),
    provenance_tool: str = "dsr-local",
    signing_key: bytes = FIXTURE_DSR_SIGNING_KEY,
) -> dict[str, Any]:
    """Assemble a local DSR release bundle into `out_dir`.

    Never invokes GitHub Actions. When `omit_artifacts` is non-empty, blocks
    publication (`published: false`) and records each omitted artifact's exact
    missing status in `qualification_table.json` (`fos-fyhu`).
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    omit_set = set(omit_artifacts)

    # 1. Read pinned repo ledgers or deterministic fixture fallbacks.
    lock_path = ROOT / "constellation.lock"
    lock_bytes = lock_path.read_bytes() if lock_path.is_file() else b"schema = 1\n"
    unsafe_path = ROOT / "registries/unsafe_ledger.toml"
    unsafe_bytes = unsafe_path.read_bytes() if unsafe_path.is_file() else b"schema = 1\n"
    c_census_path = ROOT / "registries/c_census.toml"
    c_census_bytes = (
        c_census_path.read_bytes()
        if c_census_path.is_file()
        else b"# C census snapshot (fixture)\nschema = 1\nlinked_c_units = []\n"
    )
    (out_dir / "constellation.lock").write_bytes(lock_bytes)
    (out_dir / "unsafe_ledger.toml").write_bytes(unsafe_bytes)
    (out_dir / "c_census.toml").write_bytes(c_census_bytes)

    # 2. Generate required artifacts (real `fos-image` guest images when binary supplied).
    present_artifacts: dict[str, str] = {}
    missing_artifacts: list[str] = []
    for name in REQUIRED_ARTIFACTS:
        if name in omit_set:
            missing_artifacts.append(name)
            continue
        target = out_dir / name
        if fos_image_bin is not None and name in ("guest-x86_64.img", "guest-aarch64.img"):
            arch = "x86_64" if name == "guest-x86_64.img" else "aarch64"
            cmd = [str(fos_image_bin), "build", "--arch", arch, "--out", str(target)]
            if lock_path.is_file():
                cmd.extend(["--lock", str(lock_path)])
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
            if proc.returncode != 0:
                raise RuntimeError(f"fos-image build {arch} failed: {proc.stderr}")
        else:
            # Deterministic reproducible fixture payload for local DSR check.
            payload = (
                f"FRANKENOS-DSR-ARTIFACT-V1\n"
                f"name={name}\n"
                f"build_id={build_id}\n"
                f"source_commit={source_commit}\n"
                f"SOURCE_DATE_EPOCH=0\n"
                f"CARGO_INCREMENTAL=0\n"
            ).encode("utf-8")
            target.write_bytes(payload)
        digest = sha256_file(target)
        present_artifacts[name] = digest
        (out_dir / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")

    # 3. Build qualification table (§31.8 three-state verdicts — missing artifacts NEVER pass!).
    qual_rows: list[dict[str, Any]] = []
    for name in REQUIRED_ARTIFACTS:
        if name in present_artifacts:
            qual_rows.append(
                {
                    "criterion": f"artifact:{name}",
                    "verdict": "passed",
                    "sha256": present_artifacts[name],
                    "decision": "included",
                }
            )
        else:
            qual_rows.append(
                {
                    "criterion": f"artifact:{name}",
                    "verdict": "failed",
                    "sha256": None,
                    "decision": "missing_required_artifact",
                }
            )
    qual_rows.extend(
        [
            {
                "criterion": "provenance:dsr_only_no_github_actions",
                "verdict": "passed" if is_allowed_dsr_provenance(provenance_tool) else "failed",
                "decision": provenance_tool,
            },
            {
                "criterion": "reproducibility:double_build_g3",
                "verdict": "did not run",
                "decision": "deferred_to_g3_cross_host_check",
            },
        ]
    )
    qual_doc = {
        "schema": 1,
        "build_id": build_id,
        "source_commit": source_commit,
        "missing_artifacts": missing_artifacts,
        "rows": qual_rows,
    }
    qual_bytes = (json.dumps(qual_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "qualification_table.json").write_bytes(qual_bytes)

    # 4. Build Witness Merkle DAG (commits payload & ledgers BEFORE signing; never self-hashes!).
    dag_leaves: list[tuple[str, str]] = [
        ("source_commit", sha256_bytes(source_commit.encode("utf-8"))),
        ("constellation.lock", sha256_bytes(lock_bytes)),
        ("unsafe_ledger.toml", sha256_bytes(unsafe_bytes)),
        ("c_census.toml", sha256_bytes(c_census_bytes)),
        ("qualification_table.json", sha256_bytes(qual_bytes)),
    ]
    for name, digest in sorted(present_artifacts.items()):
        dag_leaves.append((f"artifact:{name}", digest))
    build_witness_root = compute_merkle_root(dag_leaves)

    candidate_digest = sha256_bytes(
        f"FOS-CANDIDATE-V1:{build_id}:{source_commit}:{build_witness_root}".encode("utf-8")
    )

    build_witness = {
        "schema": 1,
        "provenance_tool": provenance_tool,
        "env": {
            "CARGO_INCREMENTAL": "0",
            "SOURCE_DATE_EPOCH": "0",
            "remap_path_prefix": True,
            "codegen_units": 1,
        },
        "build_id": build_id,
        "source_commit": source_commit,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "leaves": [{"label": k, "sha256": v} for k, v in sorted(dag_leaves)],
    }
    (out_dir / "build_witness.json").write_text(
        json.dumps(build_witness, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    # 5. Sign each present artifact bound to `(build_id, candidate_digest, build_witness_root)`.
    artifact_sigs: dict[str, str] = {}
    for name, digest in sorted(present_artifacts.items()):
        sig = sign_artifact_record(
            signing_key,
            build_id=build_id,
            candidate_digest=candidate_digest,
            artifact_name=name,
            artifact_sha256=digest,
            build_witness_root=build_witness_root,
        )
        artifact_sigs[name] = sig
        sig_doc = {
            "schema": 1,
            "build_id": build_id,
            "candidate_digest": candidate_digest,
            "artifact": name,
            "sha256": digest,
            "build_witness_root": build_witness_root,
            "signature": sig,
        }
        (out_dir / f"{name}.sig.json").write_text(
            json.dumps(sig_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    # 6. Publication gate: block publication if ANY required artifact is missing or provenance violates DSR-only!
    provenance_bad = not is_allowed_dsr_provenance(provenance_tool)
    published = (len(missing_artifacts) == 0) and (not provenance_bad)

    manifest_body = {
        "schema": 1,
        "provenance_tool": provenance_tool,
        "build_id": build_id,
        "source_commit": source_commit,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "published": published,
        "missing_artifacts": missing_artifacts,
        "artifacts": present_artifacts,
        "artifact_signatures": artifact_sigs,
        "evidence_files": {
            "constellation.lock": sha256_bytes(lock_bytes),
            "unsafe_ledger.toml": sha256_bytes(unsafe_bytes),
            "c_census.toml": sha256_bytes(c_census_bytes),
            "qualification_table.json": sha256_bytes(qual_bytes),
        },
        "embedding": "Hosted",
        "qualifies_production_release": False,
    }
    manifest_sig = sign_bundle_envelope(signing_key, manifest_body)
    manifest = {
        "envelope": manifest_body,
        "signature": manifest_sig,
    }
    (out_dir / "release_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {
        "status": "passed" if published else "failed",
        "published": published,
        "build_id": build_id,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "missing_artifacts": missing_artifacts,
        "reason": "ok"
        if published
        else (
            "PolicyViolation:GitHubActionsForbidden"
            if provenance_bad
            else f"MissingRequiredArtifacts:{','.join(missing_artifacts)}"
        ),
    }


def _default_source_commit() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    commit = proc.stdout.strip()
    return commit if proc.returncode == 0 and len(commit) == 40 else "unbound"


def _load_json_object(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if path.is_symlink():
        return None, f"{path.name}: symlink not permitted"

    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    try:
        parsed = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_reject_constant,
        )
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return None, f"{path.name}: {exc}"
    if not isinstance(parsed, dict):
        return None, f"{path.name}: expected JSON object"
    return parsed, None


def verify_dsr_release(
    bundle_dir: Path,
    *,
    fos_image_bin: Path | None = None,
    signing_key: bytes = FIXTURE_DSR_SIGNING_KEY,
) -> dict[str, Any]:
    """Independently verify a local DSR release bundle (checksums, cross-build
    signatures, Build Witness Merkle DAG, DSR-only provenance, and required artifacts)."""
    def fail(code: str, detail: str, stage: str, missing: list[str] | None = None) -> dict[str, Any]:
        return {
            "status": "failed",
            "published": False,
            "error_code": code,
            "stage": stage,
            "detail": detail,
            "missing_artifacts": missing or [],
            "evidence_class": "Hosted",
            "qualifies_production_release": False,
        }

    manifest_path = bundle_dir / "release_manifest.json"
    if manifest_path.is_symlink():
        return fail("SymlinkNotPermitted", f"symlink release manifest not permitted: {manifest_path}", "manifest")
    if not manifest_path.is_file():
        return {
            "status": "did-not-run",
            "published": False,
            "error_code": "MissingManifest",
            "stage": "preflight",
            "detail": f"missing {manifest_path}",
            "missing_artifacts": list(REQUIRED_ARTIFACTS),
            "evidence_class": "Hosted",
            "qualifies_production_release": False,
        }

    raw, err = _load_json_object(manifest_path)
    if raw is None:
        return fail("MalformedManifest", err or "invalid manifest json", "manifest")
    env_body = raw.get("envelope")
    env_sig = raw.get("signature", "")
    if not isinstance(env_body, dict) or not isinstance(env_sig, str):
        return fail("MalformedManifest", "missing envelope or signature", "manifest")

    # 1. Verify outer bundle signature and schema.
    try:
        expected_env_sig = sign_bundle_envelope(signing_key, env_body)
    except ValueError as exc:
        return fail("MalformedManifest", f"envelope cannot be canonically encoded: {exc}", "manifest")
    if not _const_eq(expected_env_sig, env_sig):
        return fail("BundleSignatureInvalid", "outer release manifest signature mismatch", "manifest")
    if type(env_body.get("schema")) is not int or env_body["schema"] != 1:
        return fail("MalformedManifest", f"unsupported manifest schema {env_body.get('schema')!r}", "manifest")
    if signing_key == FIXTURE_DSR_SIGNING_KEY and env_body.get("qualifies_production_release") is not False:
        return fail(
            "DishonestReleaseQualification",
            "fixture-signed bundle must set qualifies_production_release=false",
            "manifest",
        )
    if env_body.get("embedding") != "Hosted":
        return fail(
            "EmbeddingMismatch",
            f"fixture-signed bundle reported embedding={env_body.get('embedding')!r}, expected 'Hosted'",
            "manifest",
        )

    # 2. Enforce Standing Policy: DSR Only — Never GitHub Actions!
    raw_prov = env_body.get("provenance_tool")
    if not is_allowed_dsr_provenance(raw_prov):
        return fail(
            "PolicyViolation",
            f"forbidden or missing provenance_tool={raw_prov!r}; DSR only",
            "provenance",
        )
    prov = raw_prov.strip().lower()

    # 3. Verify all required §32.9 artifacts and evidence files exist (`fos-fyhu`).
    for name in REQUIRED_ARTIFACTS:
        if (bundle_dir / name).is_symlink():
            return fail("SymlinkNotPermitted", f"symlink artifact not permitted: {name}", "artifacts")
    missing_art = [name for name in REQUIRED_ARTIFACTS if not (bundle_dir / name).is_file()]
    raw_declared_missing = env_body.get("missing_artifacts")
    if not isinstance(raw_declared_missing, list) or not all(
        isinstance(x, str) for x in raw_declared_missing
    ):
        return fail("MalformedManifest", "missing_artifacts must be a list of strings", "manifest")
    declared_missing = list(raw_declared_missing)
    all_missing = sorted(set(missing_art) | set(declared_missing))
    if all_missing or env_body.get("published") is not True:
        return fail(
            "MissingRequiredArtifact",
            f"publication blocked; missing required artifacts: {all_missing}",
            "artifacts",
            missing=all_missing,
        )

    for ev_name in REQUIRED_EVIDENCE_FILES:
        ev_path = bundle_dir / ev_name
        if ev_path.is_symlink():
            return fail("SymlinkNotPermitted", f"symlink evidence file not permitted: {ev_name}", "evidence")
        if not ev_path.is_file():
            return fail("MissingEvidenceFile", f"missing required evidence file {ev_name}", "evidence")

    for field in ("build_id", "source_commit", "candidate_digest", "build_witness_root"):
        val = env_body.get(field)
        if not isinstance(val, str) or not val:
            return fail("MalformedManifest", f"missing or invalid {field}", "manifest")
    build_id = env_body["build_id"]
    source_commit = env_body["source_commit"]
    candidate_digest = env_body["candidate_digest"]
    declared_root = env_body["build_witness_root"]

    env_artifacts = env_body.get("artifacts")
    env_sigs = env_body.get("artifact_signatures")
    if not isinstance(env_artifacts, dict) or not isinstance(env_sigs, dict):
        return fail("MalformedManifest", "missing or invalid artifacts/artifact_signatures maps", "manifest")
    required_set = set(REQUIRED_ARTIFACTS)
    extra_art = sorted(set(env_artifacts.keys()) - required_set)
    extra_sig = sorted(set(env_sigs.keys()) - required_set)
    if extra_art or extra_sig:
        return fail(
            "UnexpectedArtifactEntry",
            f"unexpected manifest artifact/signature entries: artifacts={extra_art} signatures={extra_sig}",
            "manifest",
        )

    # 3b. Verify manifest evidence_files digests match disk bytes.
    declared_evidence = env_body.get("evidence_files")
    if not isinstance(declared_evidence, dict):
        return fail("MalformedManifest", "missing evidence_files map", "evidence")
    expected_ev_keys = {"constellation.lock", "unsafe_ledger.toml", "c_census.toml", "qualification_table.json"}
    extra_ev = sorted(set(declared_evidence.keys()) - expected_ev_keys)
    if extra_ev:
        return fail(
            "UnexpectedEvidenceEntry",
            f"unexpected manifest evidence_files entries: {extra_ev}",
            "evidence",
        )
    for ev_name in ("constellation.lock", "unsafe_ledger.toml", "c_census.toml", "qualification_table.json"):
        actual_ev_sha = sha256_file(bundle_dir / ev_name)
        if not _const_eq(actual_ev_sha, declared_evidence.get(ev_name)):
            return fail(
                "EvidenceFileDigestMismatch",
                f"evidence file {ev_name} digest does not match manifest",
                "evidence",
            )

    # 4. Verify qualification table uses strict three-state verdicts, matches identity,
    #    covers every required artifact + DSR provenance, and has zero failed criteria.
    qual_doc, qerr = _load_json_object(bundle_dir / "qualification_table.json")
    if qual_doc is None:
        return fail("MalformedQualificationTable", qerr or "invalid qualification_table.json", "qualification")
    if type(qual_doc.get("schema")) is not int or qual_doc["schema"] != 1:
        return fail("MalformedQualificationTable", "unsupported qualification_table schema", "qualification")
    if qual_doc.get("build_id") != build_id or qual_doc.get("source_commit") != source_commit:
        return fail(
            "QualificationIdentityMismatch",
            "qualification_table build_id/source_commit differs from manifest",
            "qualification",
        )
    qual_missing = qual_doc.get("missing_artifacts")
    if not isinstance(qual_missing, list) or qual_missing:
        return fail(
            "IncompleteQualificationTable",
            f"qualification_table reports missing_artifacts={qual_missing!r}",
            "qualification",
            missing=[str(x) for x in qual_missing] if isinstance(qual_missing, list) else [],
        )
    rows = qual_doc.get("rows")
    if not isinstance(rows, list) or not rows:
        return fail("IncompleteQualificationTable", "qualification_table rows missing or empty", "qualification")
    rows_by_criterion: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            return fail("MalformedQualificationTable", "qualification row is not an object", "qualification")
        v = row.get("verdict")
        if v not in VALID_THREE_STATES:
            return fail("InvalidVerdictState", f"invalid three-state verdict {v!r}", "qualification")
        if v == "failed":
            return fail(
                "QualificationCriterionFailed",
                f"qualification criterion failed: {row.get('criterion')}",
                "qualification",
            )
        crit = row.get("criterion")
        if not isinstance(crit, str) or not crit:
            return fail("MalformedQualificationTable", "qualification row missing criterion", "qualification")
        if crit in rows_by_criterion:
            return fail("DuplicateQualificationCriterion", f"duplicate qualification criterion {crit!r}", "qualification")
        rows_by_criterion[crit] = row
    prov_row = rows_by_criterion.get("provenance:dsr_only_no_github_actions")
    if not prov_row or prov_row.get("verdict") != "passed" or prov_row.get("decision") != raw_prov:
        return fail(
            "IncompleteQualificationTable",
            "qualification_table missing matching passing DSR-only provenance row",
            "qualification",
        )

    # 5. Independently verify Build Witness Merkle DAG and ensure no self-hash of manifest signature.
    try:
        bw_text = (bundle_dir / "build_witness.json").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return fail("MalformedBuildWitness", f"build_witness.json: {exc}", "witness")
    if env_sig in bw_text:
        return fail("SelfReferentialBuildWitness", "build witness contains enclosing signature", "witness")
    bw_doc, bw_err = _load_json_object(bundle_dir / "build_witness.json")
    if bw_doc is None:
        return fail("MalformedBuildWitness", bw_err or "invalid build_witness.json", "witness")
    if type(bw_doc.get("schema")) is not int or bw_doc["schema"] != 1:
        return fail("MalformedBuildWitness", "unsupported build_witness schema", "witness")
    raw_bw_prov = bw_doc.get("provenance_tool")
    if not is_allowed_dsr_provenance(raw_bw_prov) or raw_bw_prov.strip().lower() != prov:
        return fail(
            "PolicyViolation",
            f"build_witness provenance_tool={raw_bw_prov!r} violates DSR-only or disagrees with manifest",
            "witness",
        )
    bw_env = bw_doc.get("env")
    if not isinstance(bw_env, dict) or bw_env != EXPECTED_BUILD_WITNESS_ENV or any(
        type(bw_env.get(k)) is not type(v) for k, v in EXPECTED_BUILD_WITNESS_ENV.items()
    ):
        return fail(
            "BuildWitnessEnvMismatch",
            f"build_witness env tampered or non-deterministic: {bw_env!r}",
            "witness",
        )
    if (
        bw_doc.get("build_id") != build_id
        or bw_doc.get("source_commit") != source_commit
        or bw_doc.get("candidate_digest") != candidate_digest
        or bw_doc.get("build_witness_root") != declared_root
    ):
        return fail("BuildWitnessIdentityMismatch", "build_witness identity differs from manifest", "witness")

    recomputed_leaves: list[tuple[str, str]] = [
        ("source_commit", sha256_bytes(source_commit.encode("utf-8"))),
        ("constellation.lock", sha256_file(bundle_dir / "constellation.lock")),
        ("unsafe_ledger.toml", sha256_file(bundle_dir / "unsafe_ledger.toml")),
        ("c_census.toml", sha256_file(bundle_dir / "c_census.toml")),
        ("qualification_table.json", sha256_file(bundle_dir / "qualification_table.json")),
    ]

    # 6. Independently verify every artifact's file SHA-256, `.sha256` sidecar, qualification row,
    #    AND cross-build signature (`fos-xbbp`)!
    for name in REQUIRED_ARTIFACTS:
        art_path = bundle_dir / name
        sha_path = bundle_dir / f"{name}.sha256"
        sig_path = bundle_dir / f"{name}.sig.json"
        if sha_path.is_symlink() or sig_path.is_symlink():
            return fail("SymlinkNotPermitted", f"symlink sidecar not permitted for {name}", "sidecar")
        if not sha_path.is_file() or not sig_path.is_file():
            return fail("MissingSidecar", f"missing checksum or signature sidecar for {name}", "sidecar")

        actual_sha = sha256_file(art_path)
        try:
            sha_raw = sha_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return fail("ChecksumMismatch", f"{name}.sha256 unreadable: {exc}", "checksum")
        sha_lines = sha_raw.splitlines()
        sha_line = sha_lines[0].strip().split() if len(sha_lines) == 1 else []
        if len(sha_line) != 2 or not _const_eq(sha_line[0], actual_sha) or sha_line[1] != name:
            return fail("ChecksumMismatch", f"{name}.sha256 does not match disk bytes", "checksum")
        if not _const_eq(env_artifacts.get(name), actual_sha):
            return fail("ManifestChecksumMismatch", f"manifest digest mismatch for {name}", "checksum")
        qrow = rows_by_criterion.get(f"artifact:{name}")
        if not qrow or qrow.get("verdict") != "passed" or not _const_eq(qrow.get("sha256"), actual_sha):
            return fail(
                "IncompleteQualificationTable",
                f"qualification_table missing matching passed row for artifact:{name}",
                "qualification",
            )

        sig_doc, serr = _load_json_object(sig_path)
        if sig_doc is None:
            return fail("MalformedSignature", serr or f"invalid {name}.sig.json", "signature")
        if type(sig_doc.get("schema")) is not int or sig_doc["schema"] != 1:
            return fail("MalformedSignature", f"unsupported {name}.sig.json schema", "signature")
        # Catch pairing a valid checksum with a signature from another build (`fos-xbbp`)!
        if (
            not _const_eq(sig_doc.get("build_id"), build_id)
            or not _const_eq(sig_doc.get("candidate_digest"), candidate_digest)
            or not _const_eq(sig_doc.get("build_witness_root"), declared_root)
            or not _const_eq(sig_doc.get("artifact"), name)
            or not _const_eq(sig_doc.get("sha256"), actual_sha)
        ):
            return fail(
                "CrossBuildSignatureMismatch",
                f"{name}.sig.json is bound to build_id={sig_doc.get('build_id')!r}, expected {build_id!r}",
                "signature",
            )
        expected_sig = sign_artifact_record(
            signing_key,
            build_id=build_id,
            candidate_digest=candidate_digest,
            artifact_name=name,
            artifact_sha256=actual_sha,
            build_witness_root=declared_root,
        )
        if not _const_eq(expected_sig, sig_doc.get("signature")):
            return fail("ArtifactSignatureInvalid", f"invalid cryptographic signature for {name}", "signature")
        if not _const_eq(expected_sig, env_sigs.get(name)):
            return fail("ManifestSignatureMismatch", f"manifest signature differs from {name}.sig.json", "signature")

        # If `fos-image` binary is provided, also run real GPT/Ed25519 verification on guest images!
        if fos_image_bin is not None and name in ("guest-x86_64.img", "guest-aarch64.img"):
            arch = "x86_64" if name == "guest-x86_64.img" else "aarch64"
            proc = subprocess.run(
                [str(fos_image_bin), "verify", "--image", str(art_path), "--arch", arch],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            if proc.returncode != 0:
                return fail("GuestImageVerifyFailed", f"fos-image verify {name} failed: {proc.stderr}", "guest-image")

        recomputed_leaves.append((f"artifact:{name}", actual_sha))

    expected_leaves = [{"label": k, "sha256": v} for k, v in sorted(recomputed_leaves)]
    if bw_doc.get("leaves") != expected_leaves:
        return fail("BuildWitnessLeavesMismatch", "build_witness.json leaves disagree with verified inputs", "witness")

    recomputed_root = compute_merkle_root(recomputed_leaves)
    if not _const_eq(recomputed_root, declared_root):
        return fail("BuildWitnessRootMismatch", "recomputed Merkle root does not match declared root", "witness")

    expected_cand = sha256_bytes(
        f"FOS-CANDIDATE-V1:{build_id}:{source_commit}:{recomputed_root}".encode("utf-8")
    )
    if not _const_eq(expected_cand, candidate_digest):
        return fail("CandidateDigestMismatch", "recomputed candidate_digest mismatch", "witness")

    return {
        "status": "passed",
        "published": True,
        "build_id": build_id,
        "source_commit": source_commit,
        "candidate_digest": candidate_digest,
        "build_witness_root": recomputed_root,
        "verified_artifacts": list(REQUIRED_ARTIFACTS),
        "missing_artifacts": [],
        "evidence_class": "Hosted",
        "qualifies_production_release": False,
    }


def _validate_gpt_image(path: Path, expected_role: str) -> tuple[bool, dict[str, Any], str]:
    """Independently verify a GPT disk image header (Protective MBR + LBA 1 EFI PART + CRC32)."""
    data = path.read_bytes()
    if data.startswith(FIXTURE_TEXT_PREFIX):
        return False, {}, f"{expected_role}: text fixture payload rejected in candidate mode"
    if len(data) < MIN_IMAGE_BYTES:
        return False, {}, f"{expected_role}: image too small ({len(data)} < {MIN_IMAGE_BYTES} bytes)"
    if data[510:512] != b"\x55\xaa":
        return False, {}, f"{expected_role}: missing Protective MBR boot signature 0x55AA"
    hdr = data[512:512 + 92]
    if len(hdr) < 92 or hdr[0:8] != b"EFI PART":
        return False, {}, f"{expected_role}: missing GPT 'EFI PART' signature at LBA 1"
    hdr_size = struct.unpack_from("<I", hdr, 12)[0]
    if hdr_size < 92 or hdr_size > 512 or 512 + hdr_size > len(data):
        return False, {}, f"{expected_role}: invalid GPT header size {hdr_size}"
    stored_crc = struct.unpack_from("<I", hdr, 16)[0]
    hdr_full = bytearray(data[512:512 + hdr_size])
    hdr_full[16:20] = b"\x00\x00\x00\x00"
    calc_crc = zlib.crc32(bytes(hdr_full)) & 0xFFFFFFFF
    if calc_crc != stored_crc:
        return False, {}, f"{expected_role}: GPT header CRC32 mismatch (stored={stored_crc:#x} calc={calc_crc:#x})"
    num_parts, part_sz = struct.unpack_from("<II", hdr, 80)
    if num_parts == 0 or part_sz < 128:
        return False, {}, f"{expected_role}: invalid GPT partition table geometry"
    return True, {
        "format": "gpt-disk-image",
        "target": expected_role,
        "entry_point": "gpt:lba1:EFI_PART",
        "size_bytes": len(data),
        "gpt_header_size": hdr_size,
        "partition_entries": num_parts,
    }, "ok"


def _validate_linux_elf(path: Path) -> tuple[bool, dict[str, Any], str]:
    """Independently verify a 64-bit Linux ELF executable (magic, class, machine, entry, mode)."""
    st = path.stat()
    if (st.st_mode & 0o111) == 0:
        return False, {}, "hosted-plane-linux: missing executable permission bit"
    data = path.read_bytes()
    if data.startswith(FIXTURE_TEXT_PREFIX):
        return False, {}, "hosted-plane-linux: text fixture payload rejected in candidate mode"
    if len(data) < MIN_BINARY_BYTES:
        return False, {}, f"hosted-plane-linux: binary too small ({len(data)} < {MIN_BINARY_BYTES} bytes)"
    if data[0:4] != b"\x7fELF":
        return False, {}, "hosted-plane-linux: not a Linux ELF executable"
    if data[4] != 2 or data[5] != 1:
        return False, {}, f"hosted-plane-linux: expected 64-bit little-endian ELF (class={data[4]}, endian={data[5]})"
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type not in (2, 3):
        return False, {}, f"hosted-plane-linux: expected ET_EXEC/ET_DYN, got e_type={e_type}"
    machine_names = {62: "x86_64-unknown-linux-gnu", 183: "aarch64-unknown-linux-gnu"}
    if e_machine not in machine_names:
        return False, {}, f"hosted-plane-linux: unsupported ELF e_machine={e_machine}"
    e_entry = struct.unpack_from("<Q", data, 24)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    if e_entry == 0 and e_phnum == 0:
        return False, {}, "hosted-plane-linux: missing entry point and program headers"
    return True, {
        "format": "elf64",
        "target": machine_names[e_machine],
        "entry_point": f"elf:0x{e_entry:x}",
        "size_bytes": len(data),
        "mode_octal": oct(stat.S_IMODE(st.st_mode)),
    }, "ok"


def _validate_macos_macho(path: Path) -> tuple[bool, dict[str, Any], str]:
    """Independently verify a 64-bit or Universal Mach-O executable (magic, filetype, mode)."""
    st = path.stat()
    if (st.st_mode & 0o111) == 0:
        return False, {}, "hosted-plane-macos: missing executable permission bit"
    data = path.read_bytes()
    if data.startswith(FIXTURE_TEXT_PREFIX):
        return False, {}, "hosted-plane-macos: text fixture payload rejected in candidate mode"
    if len(data) < MIN_BINARY_BYTES:
        return False, {}, f"hosted-plane-macos: binary too small ({len(data)} < {MIN_BINARY_BYTES} bytes)"
    magic_be = struct.unpack_from(">I", data, 0)[0]
    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le == 0xFEEDFACF:
        cputype, _cpusub, filetype, ncmds = struct.unpack_from("<IIII", data, 4)
        if filetype != 2 or ncmds == 0:
            return False, {}, f"hosted-plane-macos: expected MH_EXECUTE with load commands (filetype={filetype}, ncmds={ncmds})"
        cpu_map = {0x0100000C: "aarch64-apple-darwin", 0x01000007: "x86_64-apple-darwin"}
        if cputype not in cpu_map:
            return False, {}, f"hosted-plane-macos: unsupported Mach-O cputype=0x{cputype:x}"
        return True, {
            "format": "macho64",
            "target": cpu_map[cputype],
            "entry_point": f"macho:ncmds={ncmds}",
            "size_bytes": len(data),
            "mode_octal": oct(stat.S_IMODE(st.st_mode)),
        }, "ok"
    if magic_be == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 8:
            return False, {}, f"hosted-plane-macos: invalid universal Mach-O slice count {nfat}"
        return True, {
            "format": "macho-universal",
            "target": "universal-apple-darwin",
            "entry_point": f"macho-fat:slices={nfat}",
            "size_bytes": len(data),
            "mode_octal": oct(stat.S_IMODE(st.st_mode)),
        }, "ok"
    return False, {}, "hosted-plane-macos: not a 64-bit or universal Mach-O executable"


def _validate_sdk_tar(path: Path) -> tuple[bool, dict[str, Any], str]:
    """Independently verify a POSIX tar archive for `fos-sdk.tar` with safe paths and SDK entries."""
    raw = path.read_bytes()
    if raw.startswith(FIXTURE_TEXT_PREFIX):
        return False, {}, "fos-sdk.tar: text fixture payload rejected in candidate mode"
    try:
        with tarfile.open(path, "r:") as tf:
            members = tf.getmembers()
    except (OSError, tarfile.TarError) as exc:
        return False, {}, f"fos-sdk.tar: unreadable tar archive ({exc})"
    if not members:
        return False, {}, "fos-sdk.tar: archive is empty"
    names: list[str] = []
    for m in members:
        if m.issym() or m.islnk() or m.isdev() or m.isfifo():
            return False, {}, f"fos-sdk.tar: forbidden link or special entry {m.name!r}"
        norm = m.name.lstrip("./")
        parts = Path(m.name).parts
        if m.name.startswith("/") or ".." in parts:
            return False, {}, f"fos-sdk.tar: unsafe path traversal entry {m.name!r}"
        names.append(norm)
    has_manifest = any(n in ("sdk-manifest.json", "Cargo.toml") or n.endswith("/Cargo.toml") for n in names)
    has_payload = any(
        n.startswith(("crates/", "include/", "sdk/", "src/")) and not n.endswith("/")
        for n in names
    )
    if not has_manifest or not has_payload:
        return False, {}, "fos-sdk.tar: missing expected SDK entry points (manifest/Cargo.toml and sdk payload files)"
    return True, {
        "format": "posix-tar",
        "target": "sdk-portable",
        "entry_point": "tar:sdk-manifest",
        "size_bytes": len(raw),
        "member_count": len(members),
    }, "ok"


def validate_candidate_artifact(
    name: str,
    path: Path,
    *,
    fos_image_bin: Path | None = None,
) -> tuple[bool, dict[str, Any], str]:
    """Validate type, target, size, permissions, and entry points for one §32.9 candidate payload."""
    if path.is_symlink():
        return False, {}, f"{name}: symlink artifact not permitted"
    if not path.is_file():
        return False, {}, f"{name}: artifact file missing"
    if name in ("guest-x86_64.img", "guest-aarch64.img"):
        ok, meta, err = _validate_gpt_image(path, name)
        if not ok:
            return False, {}, err
        if fos_image_bin is not None:
            arch = "x86_64" if name == "guest-x86_64.img" else "aarch64"
            proc = subprocess.run(
                [str(fos_image_bin), "verify", "--image", str(path), "--arch", arch],
                capture_output=True, text=True, check=False, timeout=30,
            )
            if proc.returncode != 0:
                return False, {}, f"{name}: fos-image verify failed: {proc.stderr.strip()}"
        return True, meta, "ok"
    if name == "installer.img":
        return _validate_gpt_image(path, "installer.img")
    if name == "hosted-plane-linux":
        return _validate_linux_elf(path)
    if name == "hosted-plane-macos":
        return _validate_macos_macho(path)
    if name == "fos-sdk.tar":
        return _validate_sdk_tar(path)
    return False, {}, f"unexpected artifact name {name!r}"


def validate_candidate_ledgers(
    ledger_paths: dict[str, Path],
    expected_source_tree: str,
) -> tuple[bool, dict[str, str], str]:
    """Verify non-placeholder ledgers: constellation.lock, Cargo.lock, unsafe_ledger, unsafe-crates, measured c_census."""
    required = ("constellation.lock", "Cargo.lock", "unsafe_ledger.toml", "unsafe-crates.toml", "c_census.toml")
    digests: dict[str, str] = {}
    for name in required:
        p = ledger_paths.get(name)
        if p is None or p.is_symlink() or not p.is_file():
            return False, {}, f"missing or symlink required ledger {name}"
        raw = p.read_bytes()
        if not raw.strip():
            return False, {}, f"empty ledger {name}"
        digests[name] = sha256_bytes(raw)

    try:
        unsafe_doc = tomllib.loads(ledger_paths["unsafe_ledger.toml"].read_text(encoding="utf-8"))
        crates_doc = tomllib.loads(ledger_paths["unsafe-crates.toml"].read_text(encoding="utf-8"))
        cargo_doc = tomllib.loads(ledger_paths["Cargo.lock"].read_text(encoding="utf-8"))
        census_text = ledger_paths["c_census.toml"].read_text(encoding="utf-8")
        census_doc = tomllib.loads(census_text)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return False, {}, f"malformed ledger TOML: {exc}"

    if not isinstance(unsafe_doc.get("sites"), list) or not unsafe_doc["sites"]:
        return False, {}, "unsafe_ledger.toml lacks recorded [[sites]] entries (placeholder rejected)"
    if not isinstance(crates_doc.get("crates"), list) or not crates_doc["crates"]:
        return False, {}, "unsafe-crates.toml lacks admitted [[crates]] allowlist entries"
    if not isinstance(cargo_doc.get("package"), list) or not cargo_doc["package"]:
        return False, {}, "Cargo.lock lacks [[package]] dependency closure entries"
    if FIXTURE_C_CENSUS_MARKER in census_text:
        return False, {}, "c_census.toml is a fixture placeholder, not a measured C census"
    if census_doc.get("measured") is not True or census_doc.get("source_tree") != expected_source_tree:
        return False, {}, "c_census.toml must declare measured=true bound to the exact source_tree"
    if not isinstance(census_doc.get("linked_c_units"), list):
        return False, {}, "c_census.toml must include linked_c_units list"
    return True, digests, "ok"


def _is_valid_dsr_invocation(inv: Any) -> tuple[bool, str]:
    if not isinstance(inv, dict):
        return False, "dsr_invocation must be an object"
    tool = inv.get("tool")
    if not is_allowed_dsr_provenance(tool):
        return False, f"forbidden or invalid dsr_invocation.tool={tool!r}"
    cmd = inv.get("command")
    if not isinstance(cmd, str) or not cmd.strip() or any(t in cmd.lower() for t in FORBIDDEN_PROVENANCE_TOKENS):
        return False, "invalid or forbidden dsr_invocation.command"
    if inv.get("mode") != "local-nonpublishing":
        return False, f"expected dsr_invocation.mode='local-nonpublishing', got {inv.get('mode')!r}"
    if (
        inv.get("no_github_actions") is not True
        or inv.get("public_publish") is not False
        or inv.get("external_upload") is not False
        or inv.get("device_writes") is not False
    ):
        return False, "dsr_invocation violates nonpublishing/local/no-GHA guardrails"
    return True, "ok"


def assemble_candidate_release(
    out_dir: Path,
    *,
    build_id: str,
    source_commit: str,
    source_tree: str,
    dsr_invocation: dict[str, Any],
    toolchain: dict[str, Any],
    targets: list[str],
    features: list[str],
    artifact_inputs: dict[str, dict[str, Any]],
    ledger_paths: dict[str, Path],
    signing_boundary: str = "unavailable",
    signing_key: bytes | None = None,
    fos_image_bin: Path | None = None,
) -> dict[str, Any]:
    """Assemble an isolated REL.03 G2 local DSR candidate bundle from real built payloads (`fos-mirt9`).

    Separates payload commitment (`payload_commitment.json`) from attestation, rejects
    placeholder ledgers/fixtures/mixed builds, truthfully names unavailable producers as
    `did not run` (exit 2), and never claims `published=true`, `signed=true` without an
    authorized non-fixture signer, or `qualified_production_release=true`.
    """
    if not HEX40_RE.fullmatch(source_commit) or not HEX40_RE.fullmatch(source_tree):
        return {
            "status": "failed",
            "error_code": "InvalidSourceIdentity",
            "detail": "candidate release requires explicit 40-hex source_commit and source_tree",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    inv_ok, inv_err = _is_valid_dsr_invocation(dsr_invocation)
    if not inv_ok:
        return {
            "status": "failed",
            "error_code": "PolicyViolation",
            "detail": inv_err,
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    if not isinstance(toolchain, dict) or not toolchain.get("rustc") or not toolchain.get("host"):
        return {
            "status": "failed",
            "error_code": "InvalidToolchain",
            "detail": "toolchain must declare rustc and host",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    if not targets or not all(isinstance(t, str) and t for t in targets):
        return {
            "status": "failed",
            "error_code": "InvalidTargets",
            "detail": "targets must be a non-empty list of target triples",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    if signing_boundary == "fixture" or (signing_key is not None and signing_key == FIXTURE_DSR_SIGNING_KEY):
        return {
            "status": "failed",
            "error_code": "FixtureSignerForbiddenForCandidate",
            "detail": "fixture signing key cannot attest a G2 candidate bundle",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    ledgers_ok, ledger_digests, ledger_err = validate_candidate_ledgers(ledger_paths, source_tree)
    if not ledgers_ok:
        return {
            "status": "failed",
            "error_code": "InvalidOrPlaceholderLedger",
            "detail": ledger_err,
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    if out_dir.exists() and any(out_dir.iterdir()):
        return {
            "status": "failed",
            "error_code": "NonEmptyOutputDirectory",
            "detail": "candidate bundle must be emitted into a new isolated empty directory",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    out_dir.mkdir(parents=True, exist_ok=True)

    # Copy validated non-placeholder ledgers.
    for lname, lpath in ledger_paths.items():
        if lname in ("constellation.lock", "Cargo.lock", "unsafe_ledger.toml", "unsafe-crates.toml", "c_census.toml"):
            (out_dir / lname).write_bytes(lpath.read_bytes())

    extra_inputs = sorted(set(artifact_inputs.keys()) - set(REQUIRED_ARTIFACTS))
    failures: list[dict[str, str]] = []
    unrun_producers: list[str] = []
    if extra_inputs:
        failures.append({"artifact": ",".join(extra_inputs), "error_code": "UnexpectedArtifactEntry", "detail": f"unexpected inputs: {extra_inputs}"})

    committed_artifacts: dict[str, dict[str, Any]] = {}
    seen_digests: dict[str, str] = {}
    seen_inodes: dict[tuple[int, int], str] = {}

    for name in REQUIRED_ARTIFACTS:
        spec = artifact_inputs.get(name)
        if spec is None or spec.get("available") is False:
            unrun_producers.append(name)
            continue
        src_path = Path(spec["path"]) if spec.get("path") else None
        p_commit = spec.get("source_commit")
        p_tree = spec.get("source_tree")
        p_receipt = spec.get("producer_receipt_sha256")
        if p_commit != source_commit or p_tree != source_tree:
            failures.append({"artifact": name, "error_code": "MixedBuildSourceMismatch", "detail": f"{name} source {p_commit}/{p_tree} != {source_commit}/{source_tree}"})
            continue
        if not isinstance(p_receipt, str) or not HEX64_RE.fullmatch(p_receipt):
            failures.append({"artifact": name, "error_code": "MissingProducerReceipt", "detail": f"{name} missing 64-hex producer_receipt_sha256"})
            continue
        if src_path is None:
            unrun_producers.append(name)
            continue
        if src_path.is_symlink():
            failures.append({"artifact": name, "error_code": "SymlinkNotPermitted", "detail": f"{name} source path is a symlink"})
            continue
        if not src_path.is_file():
            unrun_producers.append(name)
            continue
        st = src_path.stat()
        inode_key = (st.st_dev, st.st_ino)
        if inode_key in seen_inodes:
            failures.append({"artifact": name, "error_code": "DuplicateOrLinkedArtifact", "detail": f"{name} shares inode with {seen_inodes[inode_key]}"})
            continue
        seen_inodes[inode_key] = name

        ok, meta, err = validate_candidate_artifact(name, src_path, fos_image_bin=fos_image_bin)
        if not ok:
            failures.append({"artifact": name, "error_code": "InvalidArtifactFormat", "detail": err})
            continue

        digest = sha256_file(src_path)
        if digest in seen_digests:
            failures.append({"artifact": name, "error_code": "DuplicateArtifactDigest", "detail": f"{name} duplicates bytes of {seen_digests[digest]}"})
            continue
        seen_digests[digest] = name

        dest = out_dir / name
        dest.write_bytes(src_path.read_bytes())
        os.chmod(dest, stat.S_IMODE(st.st_mode))
        (out_dir / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")
        committed_artifacts[name] = {
            "sha256": digest,
            "producer_receipt_sha256": p_receipt,
            "source_commit": p_commit,
            "source_tree": p_tree,
            **meta,
        }

    # Three-state qualification table (§31.8): independent failures dominate incomplete observations!
    qual_rows: list[dict[str, Any]] = []
    failed_by_name = {f["artifact"]: f for f in failures}
    for name in REQUIRED_ARTIFACTS:
        if name in committed_artifacts:
            qual_rows.append({"criterion": f"artifact:{name}", "verdict": "passed", "sha256": committed_artifacts[name]["sha256"], "decision": "verified_real_payload"})
        elif name in failed_by_name:
            qual_rows.append({"criterion": f"artifact:{name}", "verdict": "failed", "sha256": None, "decision": failed_by_name[name]["error_code"]})
        else:
            qual_rows.append({"criterion": f"artifact:{name}", "verdict": "did not run", "sha256": None, "decision": "unavailable_producer"})

    signed = bool(signing_boundary == "authorized" and signing_key is not None and not failures and not unrun_producers)
    qual_rows.extend([
        {"criterion": "provenance:dsr_only_no_github_actions", "verdict": "passed", "decision": dsr_invocation["tool"]},
        {"criterion": "ledgers:non_placeholder_and_measured_c_census", "verdict": "passed", "decision": "verified"},
        {"criterion": "signing:authorized_release_boundary", "verdict": "passed" if signed else "did not run", "decision": signing_boundary},
        {"criterion": "reproducibility:double_build_g3", "verdict": "did not run", "decision": "independent_g3_obligation"},
        {"criterion": "hardware:bare_metal_qualification", "verdict": "did not run", "decision": "independent_hardware_obligation"},
        {"criterion": "release:production_publication", "verdict": "did not run", "decision": "local_nonpublishing_mode"},
    ])
    qual_doc = {
        "schema": CANDIDATE_SCHEMA,
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "missing_artifacts": sorted(set(unrun_producers) | set(f["artifact"] for f in failures if f["artifact"] in REQUIRED_ARTIFACTS)),
        "unrun_producers": sorted(unrun_producers),
        "failed_checks": failures,
        "rows": qual_rows,
    }
    qual_bytes = (json.dumps(qual_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "qualification_table.json").write_bytes(qual_bytes)

    # Detached payload commitment (STRICTLY separate from attestation/signatures!).
    commitment_doc = {
        "schema": CANDIDATE_SCHEMA,
        "kind": "payload_commitment",
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "dsr_invocation": dsr_invocation,
        "toolchain": toolchain,
        "targets": sorted(targets),
        "features": sorted(features),
        "ledgers": ledger_digests,
        "artifacts": committed_artifacts,
    }
    commitment_bytes = (json.dumps(commitment_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "payload_commitment.json").write_bytes(commitment_bytes)
    payload_commitment_sha256 = sha256_bytes(commitment_bytes)

    # Detached Build Witness Merkle DAG (commits source, DSR invocation, toolchain, ledgers, commitment, payloads).
    dag_leaves: list[tuple[str, str]] = [
        ("source_commit", sha256_bytes(source_commit.encode("utf-8"))),
        ("source_tree", sha256_bytes(source_tree.encode("utf-8"))),
        ("dsr_invocation", sha256_bytes(json.dumps(dsr_invocation, sort_keys=True, separators=(",", ":")).encode("utf-8"))),
        ("toolchain", sha256_bytes(json.dumps(toolchain, sort_keys=True, separators=(",", ":")).encode("utf-8"))),
        ("targets", sha256_bytes(json.dumps(sorted(targets), separators=(",", ":")).encode("utf-8"))),
        ("features", sha256_bytes(json.dumps(sorted(features), separators=(",", ":")).encode("utf-8"))),
        ("qualification_table.json", sha256_bytes(qual_bytes)),
        ("payload_commitment.json", payload_commitment_sha256),
    ]
    for lname, ldig in sorted(ledger_digests.items()):
        dag_leaves.append((f"ledger:{lname}", ldig))
    for aname, ainfo in sorted(committed_artifacts.items()):
        dag_leaves.append((f"artifact:{aname}", ainfo["sha256"]))
    build_witness_root = compute_merkle_root(dag_leaves)
    candidate_digest = sha256_bytes(
        f"FOS-G2-CANDIDATE-V2:{build_id}:{source_commit}:{source_tree}:{build_witness_root}".encode("utf-8")
    )

    build_witness = {
        "schema": CANDIDATE_SCHEMA,
        "provenance_tool": dsr_invocation["tool"],
        "dsr_invocation": dsr_invocation,
        "env": dict(EXPECTED_BUILD_WITNESS_ENV),
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "toolchain": toolchain,
        "targets": sorted(targets),
        "features": sorted(features),
        "payload_commitment_sha256": payload_commitment_sha256,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "leaves": [{"label": k, "sha256": v} for k, v in sorted(dag_leaves)],
    }
    (out_dir / "build_witness.json").write_text(json.dumps(build_witness, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Separate attestation file (unsigned when authorized signing boundary is unavailable).
    artifact_sigs: dict[str, str] = {}
    if signed and signing_key is not None:
        for name, ainfo in sorted(committed_artifacts.items()):
            sig = sign_artifact_record(
                signing_key,
                build_id=build_id,
                candidate_digest=candidate_digest,
                artifact_name=name,
                artifact_sha256=ainfo["sha256"],
                build_witness_root=build_witness_root,
            )
            artifact_sigs[name] = sig
            (out_dir / f"{name}.sig.json").write_text(
                json.dumps({
                    "schema": CANDIDATE_SCHEMA,
                    "build_id": build_id,
                    "candidate_digest": candidate_digest,
                    "artifact": name,
                    "sha256": ainfo["sha256"],
                    "build_witness_root": build_witness_root,
                    "signature": sig,
                }, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

    attestation_doc = {
        "schema": CANDIDATE_SCHEMA,
        "signing_boundary": signing_boundary,
        "signed": signed,
        "signing_status": "passed" if signed else "did not run",
        "payload_commitment_sha256": payload_commitment_sha256,
        "build_witness_root": build_witness_root,
        "candidate_digest": candidate_digest,
        "artifact_signatures": artifact_sigs,
        "envelope_signature": (
            sign_bundle_envelope(signing_key, {
                "build_id": build_id,
                "candidate_digest": candidate_digest,
                "payload_commitment_sha256": payload_commitment_sha256,
                "build_witness_root": build_witness_root,
            }) if signed and signing_key is not None else None
        ),
    }
    (out_dir / "attestation.json").write_text(json.dumps(attestation_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Overall status: independent failures ALWAYS dominate incomplete/unrun producers!
    if failures:
        status = "failed"
    elif unrun_producers:
        status = "did-not-run"
    else:
        status = "passed"

    summary = {
        "schema": CANDIDATE_SCHEMA,
        "status": status,
        "local": True,
        "signed": signed,
        "signing_status": "passed" if signed else "did not run",
        "published": False,
        "qualified_g2": bool(status == "passed" and signed),
        "qualified_g3_reproducible": False,
        "qualified_production_release": False,
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "payload_commitment_sha256": payload_commitment_sha256,
        "candidate_digest": candidate_digest,
        "build_witness_root": build_witness_root,
        "verified_artifacts": sorted(committed_artifacts.keys()),
        "unrun_producers": sorted(unrun_producers),
        "failures": failures,
        "embedding": "Hosted",
    }
    (out_dir / "candidate_manifest.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def verify_candidate_release(
    bundle_dir: Path,
    *,
    signing_key: bytes | None = None,
    fos_image_bin: Path | None = None,
) -> dict[str, Any]:
    """Independently verify a G2 candidate bundle (`fos-mirt9`): formats, targets, permissions,
    ledgers, commitment/attestation separation, Merkle DAG, and unexpected files."""
    def fail(code: str, detail: str, stage: str) -> dict[str, Any]:
        return {
            "status": "failed",
            "error_code": code,
            "stage": stage,
            "detail": detail,
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    if not bundle_dir.is_dir():
        return {
            "status": "did-not-run",
            "error_code": "MissingBundleDir",
            "stage": "preflight",
            "detail": f"missing {bundle_dir}",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    manifest_path = bundle_dir / "candidate_manifest.json"
    if not manifest_path.is_file():
        return {
            "status": "did-not-run",
            "error_code": "MissingCandidateManifest",
            "stage": "preflight",
            "detail": f"missing {manifest_path}",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    c_doc, c_err = _load_json_object(manifest_path)
    if c_doc is None:
        return fail("MalformedCandidateManifest", c_err or "invalid json", "manifest")
    if c_doc.get("schema") != CANDIDATE_SCHEMA:
        return fail("MalformedCandidateManifest", f"unexpected schema {c_doc.get('schema')!r}", "manifest")
    if c_doc.get("published") is not False or c_doc.get("qualified_production_release") is not False:
        return fail("DishonestReleaseClaim", "local G2 candidate cannot claim published=true or qualified_production_release=true", "manifest")

    # Reject any unexpected extra files in the bundle directory!
    allowed_names = (
        set(REQUIRED_ARTIFACTS)
        | {f"{a}.sha256" for a in REQUIRED_ARTIFACTS}
        | {f"{a}.sig.json" for a in REQUIRED_ARTIFACTS}
        | set(CANDIDATE_EVIDENCE_FILES)
        | {"attestation.json", "candidate_manifest.json"}
    )
    actual_entries = {p.name for p in bundle_dir.iterdir()}
    unexpected_files = sorted(actual_entries - allowed_names)
    if unexpected_files:
        return fail("UnexpectedBundleFiles", f"unexpected files in candidate bundle: {unexpected_files}", "bundle")

    for ev in (*CANDIDATE_EVIDENCE_FILES, "attestation.json"):
        ep = bundle_dir / ev
        if ep.is_symlink():
            return fail("SymlinkNotPermitted", f"symlink evidence file {ev}", "evidence")
        if not ep.is_file():
            return fail("MissingEvidenceFile", f"missing required candidate evidence file {ev}", "evidence")

    pc_doc, pc_err = _load_json_object(bundle_dir / "payload_commitment.json")
    bw_doc, bw_err = _load_json_object(bundle_dir / "build_witness.json")
    att_doc, att_err = _load_json_object(bundle_dir / "attestation.json")
    qual_doc, q_err = _load_json_object(bundle_dir / "qualification_table.json")
    if not pc_doc or not bw_doc or not att_doc or not qual_doc:
        return fail("MalformedEvidence", pc_err or bw_err or att_err or q_err or "invalid json", "evidence")

    # Payload commitment MUST remain strictly separate from attestation/signatures!
    for forbidden_key in ("signature", "signatures", "artifact_signatures", "envelope_signature"):
        if forbidden_key in pc_doc:
            return fail("CommitmentAttestationConflation", f"payload_commitment.json contains attestation key {forbidden_key!r}", "commitment")

    source_commit = pc_doc.get("source_commit", "")
    source_tree = pc_doc.get("source_tree", "")
    build_id = pc_doc.get("build_id", "")
    if not HEX40_RE.fullmatch(str(source_commit)) or not HEX40_RE.fullmatch(str(source_tree)) or not build_id:
        return fail("InvalidSourceIdentity", "invalid source_commit/source_tree/build_id", "commitment")

    inv_ok, inv_err = _is_valid_dsr_invocation(pc_doc.get("dsr_invocation"))
    if not inv_ok:
        return fail("PolicyViolation", inv_err, "provenance")
    if bw_doc.get("dsr_invocation") != pc_doc.get("dsr_invocation"):
        return fail("BuildWitnessMismatch", "build_witness dsr_invocation differs from payload_commitment", "witness")

    ledgers_ok, ledger_digests, ledger_err = validate_candidate_ledgers(
        {k: bundle_dir / k for k in ("constellation.lock", "Cargo.lock", "unsafe_ledger.toml", "unsafe-crates.toml", "c_census.toml")},
        source_tree,
    )
    if not ledgers_ok:
        return fail("InvalidOrPlaceholderLedger", ledger_err, "ledgers")
    if pc_doc.get("ledgers") != ledger_digests:
        return fail("LedgerDigestMismatch", "payload_commitment ledgers disagree with disk bytes", "ledgers")

    # Verify every present artifact on disk for format, target, size, permissions, uniqueness, and digest.
    committed = pc_doc.get("artifacts")
    if not isinstance(committed, dict):
        return fail("MalformedCommitment", "artifacts must be a dict", "commitment")
    seen_digests: dict[str, str] = {}
    unrun_producers: list[str] = []
    for name in REQUIRED_ARTIFACTS:
        ap = bundle_dir / name
        if name not in committed:
            if ap.exists() or ap.is_symlink():
                return fail("UncommittedArtifactOnDisk", f"{name} exists on disk without commitment entry", "artifacts")
            unrun_producers.append(name)
            continue
        ok, meta, err = validate_candidate_artifact(name, ap, fos_image_bin=fos_image_bin)
        if not ok:
            return fail("InvalidArtifactFormat", err, "artifacts")
        actual_sha = sha256_file(ap)
        if actual_sha in seen_digests:
            return fail("DuplicateArtifactDigest", f"{name} duplicates bytes of {seen_digests[actual_sha]}", "artifacts")
        seen_digests[actual_sha] = name
        cinfo = committed[name]
        if not isinstance(cinfo, dict) or not _const_eq(cinfo.get("sha256"), actual_sha):
            return fail("ArtifactDigestMismatch", f"{name} digest disagrees with payload_commitment", "artifacts")
        if cinfo.get("source_commit") != source_commit or cinfo.get("source_tree") != source_tree:
            return fail("MixedBuildSourceMismatch", f"{name} source identity disagrees with bundle", "artifacts")
        if cinfo.get("format") != meta["format"] or cinfo.get("target") != meta["target"]:
            return fail("ArtifactMetadataMismatch", f"{name} format/target disagrees with inspected binary", "artifacts")
        sha_path = bundle_dir / f"{name}.sha256"
        if sha_path.is_symlink() or not sha_path.is_file():
            return fail("MissingSidecar", f"missing {name}.sha256", "sidecar")
        sha_parts = sha_path.read_text(encoding="utf-8").strip().split()
        if len(sha_parts) != 2 or not _const_eq(sha_parts[0], actual_sha) or sha_parts[1] != name:
            return fail("ChecksumMismatch", f"{name}.sha256 mismatch", "checksum")

    # Verify Build Witness Merkle DAG, env, leaves, and ensure attestation never leaks into commitment or witness.
    pc_text = (bundle_dir / "payload_commitment.json").read_text(encoding="utf-8")
    bw_text = (bundle_dir / "build_witness.json").read_text(encoding="utf-8")
    env_sig_val = att_doc.get("envelope_signature")
    if isinstance(env_sig_val, str) and env_sig_val and (env_sig_val in pc_text or env_sig_val in bw_text):
        return fail("SelfReferentialBuildWitness", "attestation signature leaked into payload_commitment or build_witness", "witness")
    bw_env = bw_doc.get("env")
    if not isinstance(bw_env, dict) or bw_env != EXPECTED_BUILD_WITNESS_ENV or any(
        type(bw_env.get(k)) is not type(v) for k, v in EXPECTED_BUILD_WITNESS_ENV.items()
    ):
        return fail("BuildWitnessEnvMismatch", f"build_witness env tampered: {bw_env!r}", "witness")
    pc_sha = sha256_file(bundle_dir / "payload_commitment.json")
    if not _const_eq(bw_doc.get("payload_commitment_sha256"), pc_sha):
        return fail("CommitmentDigestMismatch", "build_witness payload_commitment_sha256 disagrees with disk bytes", "witness")
    qual_sha = sha256_file(bundle_dir / "qualification_table.json")
    recomputed_leaves: list[tuple[str, str]] = [
        ("source_commit", sha256_bytes(source_commit.encode("utf-8"))),
        ("source_tree", sha256_bytes(source_tree.encode("utf-8"))),
        ("dsr_invocation", sha256_bytes(json.dumps(pc_doc["dsr_invocation"], sort_keys=True, separators=(",", ":")).encode("utf-8"))),
        ("toolchain", sha256_bytes(json.dumps(pc_doc["toolchain"], sort_keys=True, separators=(",", ":")).encode("utf-8"))),
        ("targets", sha256_bytes(json.dumps(sorted(pc_doc["targets"]), separators=(",", ":")).encode("utf-8"))),
        ("features", sha256_bytes(json.dumps(sorted(pc_doc["features"]), separators=(",", ":")).encode("utf-8"))),
        ("qualification_table.json", qual_sha),
        ("payload_commitment.json", pc_sha),
    ]
    for lname, ldig in sorted(ledger_digests.items()):
        recomputed_leaves.append((f"ledger:{lname}", ldig))
    for aname in sorted(committed.keys()):
        recomputed_leaves.append((f"artifact:{aname}", committed[aname]["sha256"]))
    expected_leaves = [{"label": k, "sha256": v} for k, v in sorted(recomputed_leaves)]
    if bw_doc.get("leaves") != expected_leaves:
        return fail("BuildWitnessLeavesMismatch", "build_witness.json leaves disagree with verified inputs", "witness")
    recomputed_root = compute_merkle_root(recomputed_leaves)
    if not _const_eq(bw_doc.get("build_witness_root"), recomputed_root):
        return fail("BuildWitnessRootMismatch", "recomputed Merkle root disagrees with build_witness.json", "witness")
    expected_cand = sha256_bytes(
        f"FOS-G2-CANDIDATE-V2:{build_id}:{source_commit}:{source_tree}:{recomputed_root}".encode("utf-8")
    )
    if not _const_eq(bw_doc.get("candidate_digest"), expected_cand):
        return fail("CandidateDigestMismatch", "recomputed candidate_digest disagrees with build_witness.json", "witness")

    # Verify attestation independently without letting fixture signers claim signed=True!
    att_signed = att_doc.get("signed") is True
    if att_doc.get("signing_boundary") == "fixture" and att_signed:
        return fail("FixtureSignerForbiddenForCandidate", "fixture signer cannot assert signed=true", "attestation")
    if att_signed and unrun_producers:
        return fail("SignedIncompleteBundle", f"signed candidate cannot omit required producers: {unrun_producers}", "attestation")
    if att_signed:
        if signing_key is None or signing_key == FIXTURE_DSR_SIGNING_KEY:
            return fail("SigningKeyUnavailableForSignedBundle", "signed bundle requires matching non-fixture verification key", "attestation")
        exp_env = sign_bundle_envelope(signing_key, {
            "build_id": build_id,
            "candidate_digest": expected_cand,
            "payload_commitment_sha256": pc_sha,
            "build_witness_root": recomputed_root,
        })
        if not _const_eq(att_doc.get("envelope_signature"), exp_env):
            return fail("AttestationSignatureInvalid", "attestation envelope signature mismatch", "attestation")
        for aname, ainfo in sorted(committed.items()):
            sig_path = bundle_dir / f"{aname}.sig.json"
            if sig_path.is_symlink() or not sig_path.is_file():
                return fail("MissingSidecar", f"missing {aname}.sig.json for signed bundle", "attestation")
            sdoc, serr = _load_json_object(sig_path)
            if not sdoc:
                return fail("MalformedSignature", serr or "invalid sig json", "attestation")
            exp_asig = sign_artifact_record(
                signing_key,
                build_id=build_id,
                candidate_digest=expected_cand,
                artifact_name=aname,
                artifact_sha256=ainfo["sha256"],
                build_witness_root=recomputed_root,
            )
            if not _const_eq(sdoc.get("signature"), exp_asig) or not _const_eq(att_doc.get("artifact_signatures", {}).get(aname), exp_asig):
                return fail("ArtifactSignatureInvalid", f"{aname} attestation signature mismatch", "attestation")

    qual_failures = [r for r in qual_doc.get("rows", []) if isinstance(r, dict) and r.get("verdict") == "failed"]
    if qual_failures:
        return fail("QualificationCriterionFailed", f"qualification failed: {qual_failures[0].get('criterion')}", "qualification")

    status = "did-not-run" if unrun_producers else "passed"
    return {
        "status": status,
        "local": True,
        "signed": att_signed,
        "signing_status": "passed" if att_signed else "did not run",
        "published": False,
        "qualified_g2": bool(status == "passed" and att_signed),
        "qualified_g3_reproducible": False,
        "qualified_production_release": False,
        "build_id": build_id,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "payload_commitment_sha256": pc_sha,
        "candidate_digest": expected_cand,
        "build_witness_root": recomputed_root,
        "verified_artifacts": sorted(committed.keys()),
        "unrun_producers": sorted(unrun_producers),
        "embedding": "Hosted",
    }


CANDIDATE_CONSUMER_SPECS: dict[str, dict[str, str]] = {
    "guest-x86_64.img": {"platform": "x86_64-unknown-uefi", "consumer_kind": "qemu-boot-x86_64"},
    "guest-aarch64.img": {"platform": "aarch64-unknown-uefi", "consumer_kind": "qemu-boot-aarch64"},
    "installer.img": {"platform": "installer-isolated-image", "consumer_kind": "installer-open-isolated"},
    "hosted-plane-linux": {"platform": "x86_64-unknown-linux-gnu", "consumer_kind": "hosted-launch-linux"},
    "hosted-plane-macos": {"platform": "aarch64-apple-darwin", "consumer_kind": "hosted-launch-macos"},
    "fos-sdk.tar": {"platform": "sdk-tar-portable", "consumer_kind": "sdk-unpack-build-sample"},
}


def verify_candidate_consumers(
    bundle_dir: Path,
    consumer_receipts: list[dict[str, Any]],
    *,
    signing_key: bytes | None = None,
    fos_image_bin: Path | None = None,
) -> dict[str, Any]:
    """Bind each required role, declared platform, build receipt, exact bytes, and independent consumer observation
    (`fos-mirt9` AC4, `fos-1e6x4`).

    Catches:
      - Rotated consumer-to-artifact bindings while total inventory & individual digests remain valid
      - Equivalent role from an older build (`build_id`, `source_commit`, `source_tree`, or digest mismatch)
      - Consumer reading an artifact outside the relocated candidate directory (`$PATH` or previous build dir)
      - Failed consumer erased by a later successful artifact (failures ALWAYS dominate unavailability/success)
      - Per-platform unavailability kept strictly separate (`did-not-run`, exit 2) from proven mismatches (`failed`, exit 1)
      - Interrupted assembly (missing manifest/marker) isolated without granting signing or publication.
    """
    bundle_resolved = bundle_dir.resolve()
    if (bundle_resolved / ".assembling.in_progress").exists():
        return {
            "status": "failed",
            "error_code": "InterruptedCandidateAssembly",
            "detail": "partial candidate assembly marker .assembling.in_progress present; candidate isolated",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    base = verify_candidate_release(bundle_resolved, signing_key=signing_key, fos_image_bin=fos_image_bin)
    if base.get("status") == "failed":
        return base

    pc_doc, pc_err = _load_json_object(bundle_resolved / "payload_commitment.json")
    if pc_doc is None:
        return {
            "status": "failed",
            "error_code": "MalformedCommitment",
            "detail": pc_err or "missing payload_commitment.json",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }
    committed = pc_doc.get("artifacts") if isinstance(pc_doc.get("artifacts"), dict) else {}
    expected_build_id = base["build_id"]
    expected_commit = base["source_commit"]
    expected_tree = base["source_tree"]

    if not isinstance(consumer_receipts, list):
        return {
            "status": "failed",
            "error_code": "MalformedConsumerReceipts",
            "detail": "consumer_receipts must be a list",
            "local": True,
            "signed": False,
            "published": False,
            "qualified_g2": False,
            "qualified_production_release": False,
        }

    receipts_by_role: dict[str, dict[str, Any]] = {}
    mismatches: list[dict[str, Any]] = []
    failed_consumers: list[str] = []
    unavailable_consumers: list[str] = []
    verified_consumers: list[str] = []
    deliverable_rows: list[dict[str, Any]] = []

    for idx, rcpt in enumerate(consumer_receipts):
        if not isinstance(rcpt, dict):
            mismatches.append({"code": "MalformedConsumerReceipt", "index": idx, "detail": "receipt must be an object"})
            continue
        role = str(rcpt.get("role") or "")
        if role not in CANDIDATE_CONSUMER_SPECS:
            mismatches.append({"code": "UnexpectedConsumerRole", "role": role, "detail": f"unknown role {role!r}"})
            continue
        if role in receipts_by_role:
            mismatches.append({"code": "DuplicateConsumerRole", "role": role, "detail": f"duplicate consumer receipt for {role}"})
            continue
        receipts_by_role[role] = rcpt

    for role in REQUIRED_ARTIFACTS:
        spec = CANDIDATE_CONSUMER_SPECS[role]
        rcpt = receipts_by_role.get(role)
        cinfo = committed.get(role)
        if rcpt is None:
            unavailable_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "did-not-run", "reason": "missing_consumer_receipt"})
            continue

        r_status = str(rcpt.get("status") or "")
        if r_status == "did-not-run":
            unavailable_consumers.append(role)
            deliverable_rows.append({
                "role": role,
                "platform": spec["platform"],
                "status": "did-not-run",
                "reason": str(rcpt.get("reason") or "platform_unavailable"),
            })
            continue

        # Check build identity (catches equivalent role from an older build!).
        r_build = rcpt.get("build_id")
        r_commit = rcpt.get("source_commit")
        r_tree = rcpt.get("source_tree")
        if r_build != expected_build_id or r_commit != expected_commit or r_tree != expected_tree:
            mismatches.append({
                "code": "OlderBuildConsumerReceipt",
                "role": role,
                "expected_build_id": expected_build_id,
                "observed_build_id": r_build,
                "expected_source_commit": expected_commit,
                "observed_source_commit": r_commit,
                "expected_source_tree": expected_tree,
                "observed_source_tree": r_tree,
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "older_build_receipt"})
            continue

        # Check declared platform & invocation kind (catches rotated consumer bindings!).
        r_plat = rcpt.get("platform")
        r_kind = rcpt.get("consumer_kind")
        if r_plat != spec["platform"] or r_kind != spec["consumer_kind"]:
            mismatches.append({
                "code": "ConsumerBindingMismatch",
                "role": role,
                "expected_platform": spec["platform"],
                "observed_platform": r_plat,
                "expected_consumer_kind": spec["consumer_kind"],
                "observed_consumer_kind": r_kind,
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "platform_or_invocation_mismatch"})
            continue

        # Verify consumer opened the EXACT file inside the (possibly relocated) candidate bundle directory!
        consumed_path_raw = rcpt.get("consumed_path")
        if not isinstance(consumed_path_raw, str) or not consumed_path_raw.strip():
            mismatches.append({"code": "MissingConsumedPath", "role": role, "detail": "consumed_path is required"})
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "missing_consumed_path"})
            continue
        expected_file = (bundle_resolved / role).resolve()
        raw_path_obj = Path(consumed_path_raw)
        try:
            consumed_resolved = raw_path_obj.resolve()
        except OSError:
            consumed_resolved = Path("/__invalid__")
        if raw_path_obj.is_symlink() or consumed_resolved != expected_file:
            mismatches.append({
                "code": "ConsumerPathOutsideBundle",
                "role": role,
                "expected_path": str(expected_file),
                "observed_path": str(consumed_resolved),
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "path_outside_bundle"})
            continue

        # Verify exact observed bytes match the committed artifact bytes for THIS role!
        obs_sha = rcpt.get("observed_sha256")
        if not isinstance(cinfo, dict) or not _const_eq(obs_sha, cinfo.get("sha256")):
            mismatches.append({
                "code": "ConsumerBindingMismatch",
                "role": role,
                "expected_sha256": cinfo.get("sha256") if isinstance(cinfo, dict) else None,
                "observed_sha256": obs_sha,
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "artifact_digest_mismatch"})
            continue

        if r_status == "failed":
            mismatches.append({
                "code": "ConsumerExecutionFailed",
                "role": role,
                "detail": str(rcpt.get("reason") or "consumer_failed"),
            })
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": str(rcpt.get("reason") or "consumer_failed")})
            continue

        if r_status != "passed":
            mismatches.append({"code": "InvalidConsumerStatus", "role": role, "observed_status": r_status})
            failed_consumers.append(role)
            deliverable_rows.append({"role": role, "platform": spec["platform"], "status": "failed", "reason": "invalid_status"})
            continue

        verified_consumers.append(role)
        deliverable_rows.append({
            "role": role,
            "platform": spec["platform"],
            "consumer_kind": spec["consumer_kind"],
            "status": "passed",
            "observed_sha256": obs_sha,
        })

    # Hard failures / mismatches ALWAYS dominate unavailable platforms or later passing artifacts!
    if mismatches or failed_consumers:
        overall_status = "failed"
        err_code = mismatches[0]["code"] if mismatches else "ConsumerExecutionFailed"
    elif base["status"] == "did-not-run" or unavailable_consumers:
        overall_status = "did-not-run"
        err_code = "ConsumerOrProducerUnavailable"
    else:
        overall_status = "passed"
        err_code = None

    return {
        "status": overall_status,
        "error_code": err_code,
        "local": True,
        "signed": base["signed"] if overall_status != "failed" else False,
        "signing_status": base["signing_status"],
        "published": False,
        "qualified_g2": bool(overall_status == "passed" and base["signed"]),
        "qualified_g3_reproducible": False,
        "qualified_production_release": False,
        "build_id": expected_build_id,
        "source_commit": expected_commit,
        "source_tree": expected_tree,
        "candidate_digest": base["candidate_digest"],
        "build_witness_root": base["build_witness_root"],
        "verified_consumers": verified_consumers,
        "failed_consumers": failed_consumers,
        "unavailable_consumers": unavailable_consumers,
        "unrun_producers": base["unrun_producers"],
        "deliverable_rows": deliverable_rows,
        "mismatches": mismatches,
        "first_mismatch": mismatches[0] if mismatches else None,
        "embedding": "Hosted",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.03 G2 local DSR release assembler and verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_asm = sub.add_parser("assemble")
    p_asm.add_argument("--out", required=True)
    p_asm.add_argument("--build-id", required=True)
    p_asm.add_argument("--source-commit", default=None)
    p_asm.add_argument("--fos-image-bin", default=None)
    p_asm.add_argument("--omit", action="append", default=[])
    p_asm.add_argument("--provenance", default="dsr-local")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--bundle", required=True)
    p_ver.add_argument("--fos-image-bin", default=None)

    p_vc = sub.add_parser("verify-candidate")
    p_vc.add_argument("--bundle", required=True)
    p_vc.add_argument("--consumers", default=None, help="Path to JSON list of independent consumer receipts (fos-1e6x4)")
    p_vc.add_argument("--fos-image-bin", default=None)

    args = parser.parse_args()
    if args.cmd == "assemble":
        res = assemble_dsr_release(
            Path(args.out),
            build_id=args.build_id,
            source_commit=args.source_commit or _default_source_commit(),
            fos_image_bin=Path(args.fos_image_bin) if args.fos_image_bin else None,
            omit_artifacts=tuple(args.omit),
            provenance_tool=args.provenance,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["status"] == "passed" else 1

    if args.cmd == "verify-candidate":
        if args.consumers:
            cpath = Path(args.consumers)
            if not cpath.is_file():
                res = {"status": "did-not-run", "error_code": "MissingConsumerReceiptsFile", "published": False, "qualified_production_release": False}
            else:
                try:
                    c_payload = json.loads(cpath.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, ValueError) as exc:
                    res = {
                        "status": "failed",
                        "error_code": "MalformedConsumerReceipts",
                        "detail": str(exc),
                        "published": False,
                        "qualified_production_release": False,
                    }
                else:
                    res = verify_candidate_consumers(
                        Path(args.bundle),
                        c_payload,
                        fos_image_bin=Path(args.fos_image_bin) if args.fos_image_bin else None,
                    )
        else:
            res = verify_candidate_release(
                Path(args.bundle),
                fos_image_bin=Path(args.fos_image_bin) if args.fos_image_bin else None,
            )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["status"] == "passed" else (2 if res["status"] == "did-not-run" else 1)

    res = verify_dsr_release(
        Path(args.bundle),
        fos_image_bin=Path(args.fos_image_bin) if args.fos_image_bin else None,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    if res["status"] == "passed":
        return 0
    if res["status"] == "did-not-run":
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
