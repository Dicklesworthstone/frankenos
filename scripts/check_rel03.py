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
from pathlib import Path
import subprocess
import sys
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
