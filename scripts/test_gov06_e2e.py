#!/usr/bin/env python3
"""GOV.06 G1 integrated end-to-end verification harness (`fos-oiv1l`).

Exercises:
1. `registry-check --check-deps / --deps-closure-tsv` against `registries/deps.toml`
   and good / single-defect dependency closure matrices (substituting an unreviewed
   transitive dependency in a permitted family, Tokio injection, external kernel
   crate injection, smuggled crate under [OPEN], missing reviewer, invalid open
   due date, forbidden native C, missing §32.5 area, missing registry, empty TSV).
2. `fos-kernel-crypto-verify` (`#![no_std]`, `#![forbid(unsafe_code)]` kernel BLAKE3
   and RFC 8032 Ed25519 scalar verifier) against published official vectors and
   independent bad-signature / non-canonical-scalar / mutated-digest negative controls.

Outputs machine-readable JSONL events keyed by run, attempt, case and ordered step,
redacts protected canary values, reconciles planned cases to terminal outcomes,
and tears down isolated scratch artifacts cleanly.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[1]

# Frozen case inventory: case -> (expected_rc, required_tokens, target_label)
CASES: dict[str, tuple[int, tuple[str, ...], str]] = {
    "gov06-clean-live-deps-registry": (
        0,
        (
            "status=passed",
            "deps=checked",
            "deps_decisions=11",
            "deps_open=6",
            "deps_tools=3",
            "deps_edges=0",
        ),
        "registry-check",
    ),
    "gov06-reviewed-family-closure-control": (
        0,
        (
            "status=passed",
            "deps=checked",
            "deps_decisions=11",
            "deps_open=4",
            "deps_tools=3",
            "deps_edges=3",
        ),
        "registry-check",
    ),
    "gov06-substituted-unreviewed-transitive-dep-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=3",
            "key=DEP-COMPRESS/unreviewed-zlib-ng-sys",
            "reason=UnreviewedTransitiveDep",
        ),
        "registry-check",
    ),
    "gov06-tokio-in-permitted-family-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=2",
            "key=DEP-SVC-CRYPTO/tokio-runtime",
            "reason=ForbiddenTokioCrate",
        ),
        "registry-check",
    ),
    "gov06-kernel-external-crate-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=1",
            "key=DEP-KERNEL-CRYPTO/rand_core",
            "reason=KernelExternalCrate",
        ),
        "registry-check",
    ),
    "gov06-open-family-smuggled-crate-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=1",
            "key=DEP-CERTS/x509-parser",
            "reason=UnreviewedTransitiveDep",
        ),
        "registry-check",
    ),
    "gov06-pending-digest-on-decided-row-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=1",
            "key=DEP-KERNEL-CRYPTO",
            "reason=InvalidClosureSpec",
        ),
        "registry-check",
    ),
    "gov06-decided-row-missing-reviewer-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=1",
            "key=DEP-KERNEL-CRYPTO",
            "reason=MissingReviewer",
        ),
        "registry-check",
    ),
    "gov06-decided-row-missing-review-evidence-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=1",
            "key=DEP-KERNEL-CRYPTO",
            "reason=MissingReviewer",
        ),
        "registry-check",
    ),
    "gov06-open-row-missing-due-date-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=6",
            "key=DEP-FONTS",
            "reason=MissingOpenMetadata",
        ),
        "registry-check",
    ),
    "gov06-native-c-codec-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=4",
            "key=DEP-COMPRESS",
            "reason=ForbiddenNativeC",
        ),
        "registry-check",
    ),
    "gov06-missing-required-area-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "key=shader-frontend",
            "reason=MissingRequiredArea",
        ),
        "registry-check",
    ),
    "gov06-missing-deps-registry-unavailable": (
        2,
        (
            "status=unavailable",
            "group=Deps",
            "key=deps.toml",
            "reason=MissingFile",
        ),
        "registry-check",
    ),
    "gov06-empty-closure-tsv-unavailable": (
        2,
        (
            "status=unavailable",
            "group=Deps",
            "reason=MissingEvidence",
        ),
        "registry-check",
    ),
    "gov06-kernel-blake3-official-65536-vector": (
        0,
        (
            "status=passed",
            "primitive=blake3",
            "len=65536",
            "digest=68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-blake3-mutated-digest-rejected": (
        1,
        (
            "status=failed",
            "primitive=blake3",
            "reason=DigestMismatch",
            "len=1025",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-ed25519-rfc8032-test1-valid": (
        0,
        ("status=passed", "primitive=ed25519", "msg_len=0"),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-ed25519-rfc8032-sha-abc-valid": (
        0,
        ("status=passed", "primitive=ed25519", "msg_len=64"),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-ed25519-bad-signature-rejected": (
        1,
        ("status=failed", "primitive=ed25519", "reason=SignatureMismatch"),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-ed25519-noncanonical-scalar-rejected": (
        1,
        ("status=failed", "primitive=ed25519", "reason=NonCanonicalScalar"),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-chacha20poly1305-rfc8439-valid": (
        0,
        ("status=passed", "primitive=chacha20poly1305", "len=114"),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-chacha20poly1305-tampered-tag-rejected": (
        1,
        (
            "status=failed",
            "primitive=chacha20poly1305",
            "reason=AeadAuthenticationFailed",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-hpke-rfc9180-a21-valid": (
        0,
        (
            "status=passed",
            "primitive=hpke",
            "suite=X25519-HKDF-SHA256-ChaCha20Poly1305",
            "len=29",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-swap-aead-roundtrip-valid": (
        0,
        ("status=passed", "primitive=swap-aead", "mode=roundtrip"),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-swap-aead-slot-swap-rejected": (
        1,
        (
            "status=failed",
            "primitive=swap-aead",
            "mode=slot-swap",
            "reason=SwapIntegrityFault",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-swap-aead-reboot-mismatch-rejected": (
        1,
        (
            "status=failed",
            "primitive=swap-aead",
            "mode=reboot-mismatch",
            "reason=SwapBootIncarnationMismatch",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-swap-aead-gen-exhausted-rejected": (
        1,
        (
            "status=failed",
            "primitive=swap-aead",
            "mode=gen-exhausted",
            "reason=SwapGenerationExhausted",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-crash-seal-prearmed-roundtrip-valid": (
        0,
        (
            "status=passed",
            "primitive=crash-seal",
            "mode=roundtrip",
            "wiped=true",
            "record_id=9001",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-crash-seal-nested-fault-rejected": (
        1,
        (
            "status=failed",
            "primitive=crash-seal",
            "mode=nested-fault",
            "reason=CrashSlotAlreadyConsumed",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-crash-seal-corrupt-marker-rejected": (
        1,
        (
            "status=failed",
            "primitive=crash-seal",
            "mode=corrupt-marker",
            "reason=CrashCorruptCompletionMarker",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-crash-seal-incomplete-record-rejected": (
        1,
        (
            "status=failed",
            "primitive=crash-seal",
            "mode=incomplete-record",
            "reason=CrashIncompleteRecord",
        ),
        "fos-kernel-crypto",
    ),
    "gov06-kernel-crash-seal-wrong-recipient-rejected": (
        1,
        (
            "status=failed",
            "primitive=crash-seal",
            "mode=wrong-recipient",
            "reason=CrashInnerAuthenticationFailed",
        ),
        "fos-kernel-crypto",
    ),
    "gov09-g2-tool-genmc-record-matches-open-ledger": (
        0,
        (
            "status=passed",
            "deps=checked",
            "deps_decisions=11",
            "deps_open=6",
            "deps_tools=3",
            "genmc_tools=checked",
            "genmc_tools_decided=0",
            "genmc_tools_open=2",
        ),
        "registry-check",
    ),
    "gov09-g2-tool-genmc-record-require-decided-rejects-open": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=9",
            "key=DEP-TOOL-GENMC",
            "reason=UnreviewedDevTool",
        ),
        "registry-check",
    ),
    "gov09-g2-tool-genmc-record-reviewed-fixture-decided-passes": (
        0,
        (
            "status=passed",
            "deps=checked",
            "deps_decisions=11",
            "deps_open=4",
            "deps_tools=3",
            "genmc_tools=checked",
            "genmc_tools_decided=2",
            "genmc_tools_open=0",
        ),
        "registry-check",
    ),
    "gov09-g2-tool-drifted-genmc-pin-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=9",
            "key=dev-tool/genmc",
            "reason=UnledgeredDevTool",
        ),
        "registry-check",
    ),
    "gov09-g2-tool-drifted-proof-rustc-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=10",
            "key=dev-tool/proof_rustc",
            "reason=UnledgeredDevTool",
        ),
        "registry-check",
    ),
    "gov09-g2-tool-missing-ledger-row-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=1",
            "key=dev-tool/genmc",
            "reason=UnledgeredDevTool",
        ),
        "registry-check",
    ),
    "gov09-g2-tool-shipping-dev-tool-rejected": (
        1,
        (
            "status=failed",
            "group=Deps",
            "row=9",
            "key=DEP-TOOL-GENMC",
            "reason=InvalidToolRow",
        ),
        "registry-check",
    ),
    "gov09-g2-tool-duplicate-json-key-unavailable": (
        2,
        (
            "status=unavailable",
            "group=Deps",
            "key=genmc-record",
            "reason=MalformedGenmcRecord",
        ),
        "registry-check",
    ),
    "gov09-g2-tool-missing-record-file-unavailable": (
        2,
        (
            "status=unavailable",
            "group=Deps",
            "key=genmc-record",
            "reason=MissingFile",
        ),
        "registry-check",
    ),
    "gov06-repeat-clean-determinism-control": (
        0,
        (
            "status=passed",
            "deps=checked",
            "deps_decisions=11",
            "deps_open=6",
            "deps_tools=3",
            "deps_edges=0",
        ),
        "registry-check",
    ),
}

SAMPLE_GENMC_RECORD = (
    '{"case":"publication-release",'
    '"compiler":"rustc 1.100.0-nightly (908501772 2026-08-30)",'
    '"coverage":"bounded","diagnostics":[],'
    '"digest":"56df42786f145dfd56df42786f145dfd56df42786f145dfd56df42786f145dfd",'
    '"genmc":"v0.20.0 fab5bba","genmc_llvm":"21.1.8",'
    '"harness_sha256":"1111111111111111111111111111111111111111111111111111111111111111",'
    '"intrinsics":[],'
    '"ir_sha256":"2222222222222222222222222222222222222222222222222222222222222222",'
    '"model":"rc11","proof_llvm":"21.1.8",'
    '"proof_rustc":"1.93.0 (254b59607 2026-01-19)",'
    '"result":"executions=2 blocked=0","schema":2,'
    '"spec_sha256":"3333333333333333333333333333333333333333333333333333333333333333",'
    '"subject_receipt":"4444444444444444444444444444444444444444444444444444444444444444",'
    '"subject_sha256":"5555555555555555555555555555555555555555555555555555555555555555",'
    '"threads":1,"trace_divergent":[],"trace_matched":["Wrlx"],'
    '"trace_uncompared":[],"trace_unexercised":[],'
    '"unroll":2,"verdict":"bounded-clean","warnings":[]}\n'
)

CLEAN_EDGES_TSV = (
    "fos-lab\tfos-seam\tnormal\n"
    "fos-lab\tfos-reference\tnormal\n"
    "fos-seam-hosted\tfos-seam\tnormal\n"
    "fos-seam-hosted\tfos-lab\tdev\n"
)

CLEAN_DEPS_CLOSURE_TSV = (
    "# canary: {canary}\n"
    "DEP-SVC-CRYPTO\tfgit-ssh\tfgit-ssh\n"
    "DEP-SVC-CRYPTO\tasupersync\tasupersync\n"
    "DEP-COMPRESS\tfgit-deflate\tfgit-deflate\n"
)

RFC8032_TEST1 = (
    "# canary: {canary}\n"
    "public_key=d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n"
    "message=\n"
    "signature=e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b\n"
)

RFC8032_SHA_ABC = (
    "# canary: {canary}\n"
    "public_key=ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf\n"
    "message=ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f\n"
    "signature=dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
    "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704\n"
)

# Independently mutated RFC 8032 TEST 1 signature (flipped lowest bit of last byte: 0x0b -> 0x0a).
RFC8032_BAD_SIG = (
    "# canary: {canary}\n"
    "public_key=d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n"
    "message=\n"
    "signature=e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100a\n"
)

# Non-canonical scalar S == L (group order) must be rejected before scalar multiplication.
RFC8032_NONCANON_SCALAR = (
    "# canary: {canary}\n"
    "public_key=d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n"
    "message=\n"
    "signature=e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010\n"
)

# RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 official test vector (cross-verified with OpenSSL 4.1.0).
RFC8439_AEAD_VALID = (
    "# canary: {canary}\n"
    "key=808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\n"
    "nonce=070000004041424344454647\n"
    "aad=50515253c0c1c2c3c4c5c6c7\n"
    "plaintext="
    + b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".hex()
    + "\n"
    "ciphertext=d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b6116\n"
    "tag=1ae10b594f09e26a7e902ecbd0600691\n"
)

RFC8439_AEAD_BAD_TAG = RFC8439_AEAD_VALID.replace(
    "tag=1ae10b594f09e26a7e902ecbd0600691",
    "tag=1ae10b594f09e26a7e902ecbd0600690",
)

# RFC 9180 Appendix A.2.1 (DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20Poly1305, seq=0).
RFC9180_A21_HPKE = (
    "# canary: {canary}\n"
    "ikm_e=909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b\n"
    "sk_r=8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb\n"
    "pk_r=4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a\n"
    "info=4f6465206f6e2061204772656369616e2055726e\n"
    "aad=436f756e742d30\n"
    "plaintext=" + b"Beauty is truth, truth beauty".hex() + "\n"
    "expected_enc=1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a\n"
    "expected_ct_tag=1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28\n"
)


def sha_tree(directory: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(f for f in directory.rglob("*") if f.is_file() and not f.is_symlink()):
        h.update(p.relative_to(directory).as_posix().encode())
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def tree_identity() -> str:
    env_src = os.getenv("RCH_BUILD_SOURCE")
    if env_src:
        return env_src
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "snapshot"


def copy_base_registries(dst_root: Path, *, include_deps: bool = True) -> Path:
    reg_dir = dst_root / "registries"
    reg_dir.mkdir(parents=True, exist_ok=True)
    files = [
        "invariants.toml",
        "unsafe-crates.toml",
        "unsafe_ledger.toml",
        "proof_manifest.toml",
        "linux_abi.toml",
        "linux_abi_observations.json",
        "linux_abi_layouts.json",
        "linux_abi_constants.json",
        "linux_abi_census.json",
    ]
    if include_deps:
        files.append("deps.toml")
    for name in files:
        shutil.copy2(ROOT / "registries" / name, reg_dir / name)
    # Every case observes no unsafe sites (an empty sites.tsv), so the fixture's ledger lists none:
    # registry-check reports each ledger row without an observed site as stale. GOV.02 checks the
    # real ledger against the real compiled census; these cases check dependency decisions.
    ledger = reg_dir / "unsafe_ledger.toml"
    header = ledger.read_text(encoding="utf-8").split("\n[[sites]]")[0]
    ledger.write_text(header.rstrip("\n") + "\n", encoding="utf-8")
    return reg_dir


def make_synthetic_reviewed_deps(text: str) -> str:
    """Promote DEP-SVC-CRYPTO and DEP-COMPRESS to synthetic reviewed rows in a
    test fixture so transitive-closure enforcement is exercised without fabricating
    owner approvals in the live `registries/deps.toml`."""
    svc_old = (
        'id = "DEP-SVC-CRYPTO"\n'
        'area = "service-crypto"\n'
        'need = "TLS, SSH, signatures, key exchange and authenticated encryption for services"\n'
        'status = "open"\n'
        'owner = "owner"\n'
        'review_due = "2026-12-31"\n'
        'deciding_gate = "G2"\n'
        'scope = "service"\n'
        'why_no_suite = "[OPEN] Candidate reuse of suite fgit-ssh and asupersync tls-core/crypto_provider hooks remains open until constellation.lock pins revisions and owner reviews the ring-free pure-Rust closure."\n'
        'admitted_crates = []\n'
        'transitive_closure = []\n'
        'unsafe_digest = "none"'
    )
    svc_new = (
        'id = "DEP-SVC-CRYPTO"\n'
        'area = "service-crypto"\n'
        'need = "TLS, SSH, signatures, key exchange and authenticated encryption for services"\n'
        'status = "decided"\n'
        'reviewer = "synthetic-e2e-reviewer"\n'
        'review_evidence = "synthetic-reviewed-fixture-g2"\n'
        'scope = "service"\n'
        'why_no_suite = "Synthetic reviewed fixture for transitive closure verification."\n'
        'admitted_crates = ["fgit-ssh", "asupersync"]\n'
        'transitive_closure = ["fgit-ssh", "asupersync"]\n'
        'unsafe_digest = "1111111111111111111111111111111111111111111111111111111111111111"'
    )
    comp_old = (
        'id = "DEP-COMPRESS"\n'
        'area = "compression"\n'
        'need = "DEFLATE for git packs and Depot layers, pure-Rust zstd for image layers, fast memory codec"\n'
        'status = "open"\n'
        'owner = "owner"\n'
        'review_due = "2026-12-31"\n'
        'deciding_gate = "G1"\n'
        'scope = "service"\n'
        'why_no_suite = "[OPEN] Candidate suite fgit-deflate, confined pure-Rust zstd decoder and in-house fast memory codec remain open until constellation.lock pins revisions and owner reviews transitive closures; no C codec natively."\n'
        'admitted_crates = []\n'
        'transitive_closure = []\n'
        'unsafe_digest = "none"'
    )
    comp_new = (
        'id = "DEP-COMPRESS"\n'
        'area = "compression"\n'
        'need = "DEFLATE for git packs and Depot layers, pure-Rust zstd for image layers, fast memory codec"\n'
        'status = "decided"\n'
        'reviewer = "synthetic-e2e-reviewer"\n'
        'review_evidence = "synthetic-reviewed-fixture-g1"\n'
        'scope = "service"\n'
        'why_no_suite = "Synthetic reviewed fixture for transitive closure verification."\n'
        'admitted_crates = ["fgit-deflate"]\n'
        'transitive_closure = ["fgit-deflate"]\n'
        'unsafe_digest = "2222222222222222222222222222222222222222222222222222222222222222"'
    )
    if svc_old not in text or comp_old not in text:
        raise ValueError("live registries/deps.toml did not match expected open blocks for synthetic fixture")
    return text.replace(svc_old, svc_new, 1).replace(comp_old, comp_new, 1)


def make_synthetic_reviewed_tools_deps(text: str) -> str:
    """Promote DEP-TOOL-GENMC and DEP-TOOL-PROOF-RUSTC to synthetic reviewed rows
    in a test fixture without fabricating owner review in the live registry."""
    genmc_old = (
        'id = "DEP-TOOL-GENMC"\n'
        'area = "dev-tool"\n'
        'tool = "genmc"\n'
        'pin = "v0.20.0 fab5bba"\n'
        'llvm = "21.1.8"\n'
        'source = "https://github.com/MPI-SWS/genmc"\n'
        'ships = false\n'
        'need = "Bounded RC11/IMM stateless model checking of reduced Rust protocols at pinned LLVM IR (GOV.09 G2 / LAB.10)"\n'
        'status = "open"\n'
        'owner = "owner"\n'
        'review_due = "2026-12-31"\n'
        'deciding_gate = "G2"'
    )
    genmc_new = (
        'id = "DEP-TOOL-GENMC"\n'
        'area = "dev-tool"\n'
        'tool = "genmc"\n'
        'pin = "v0.20.0 fab5bba"\n'
        'llvm = "21.1.8"\n'
        'source = "https://github.com/MPI-SWS/genmc"\n'
        'ships = false\n'
        'need = "Bounded RC11/IMM stateless model checking of reduced Rust protocols at pinned LLVM IR (GOV.09 G2 / LAB.10)"\n'
        'status = "decided"\n'
        'reviewer = "synthetic-e2e-tool-reviewer"\n'
        'review_evidence = "synthetic-reviewed-g2-genmc-pin"'
    )
    proof_old = (
        'id = "DEP-TOOL-PROOF-RUSTC"\n'
        'area = "dev-tool"\n'
        'tool = "proof_rustc"\n'
        'pin = "1.93.0 (254b59607 2026-01-19)"\n'
        'llvm = "21.1.8"\n'
        'source = "https://static.rust-lang.org/dist/rust-1.93.0"\n'
        'ships = false\n'
        'need = "Separately pinned Rust proof compiler whose LLVM major matches GenMC v0.20.0 (LLVM 21.1.8 vs workspace nightly LLVM 23; plan §29.11)"\n'
        'status = "open"\n'
        'owner = "owner"\n'
        'review_due = "2026-12-31"\n'
        'deciding_gate = "G2"'
    )
    proof_new = (
        'id = "DEP-TOOL-PROOF-RUSTC"\n'
        'area = "dev-tool"\n'
        'tool = "proof_rustc"\n'
        'pin = "1.93.0 (254b59607 2026-01-19)"\n'
        'llvm = "21.1.8"\n'
        'source = "https://static.rust-lang.org/dist/rust-1.93.0"\n'
        'ships = false\n'
        'need = "Separately pinned Rust proof compiler whose LLVM major matches GenMC v0.20.0 (LLVM 21.1.8 vs workspace nightly LLVM 23; plan §29.11)"\n'
        'status = "decided"\n'
        'reviewer = "synthetic-e2e-tool-reviewer"\n'
        'review_evidence = "synthetic-reviewed-g2-proof-rustc-pin"'
    )
    if genmc_old not in text or proof_old not in text:
        raise ValueError("live registries/deps.toml did not match expected open tool rows")
    return text.replace(genmc_old, genmc_new, 1).replace(proof_old, proof_new, 1)


def prepare_case(
    case: str,
    case_dir: Path,
    canary: str,
    reg_bin: Path,
    crypto_bin: Path,
) -> list[str]:
    if CASES[case][2] == "fos-kernel-crypto":
        if case == "gov06-kernel-blake3-official-65536-vector":
            (case_dir / "note.txt").write_text(f"# canary: {canary}\n", encoding="utf-8")
            return [
                str(crypto_bin),
                "blake3",
                "--pattern-len",
                "65536",
                "--expected",
                "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe",
            ]
        if case == "gov06-kernel-blake3-mutated-digest-rejected":
            (case_dir / "note.txt").write_text(f"# canary: {canary}\n", encoding="utf-8")
            return [
                str(crypto_bin),
                "blake3",
                "--pattern-len",
                "1025",
                "--expected",
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8445",
            ]
        if case == "gov06-kernel-chacha20poly1305-rfc8439-valid":
            vec_file = case_dir / "chacha20poly1305.vec"
            vec_file.write_text(RFC8439_AEAD_VALID.format(canary=canary), encoding="utf-8")
            return [str(crypto_bin), "chacha20poly1305", "--vector-file", str(vec_file)]
        if case == "gov06-kernel-chacha20poly1305-tampered-tag-rejected":
            vec_file = case_dir / "chacha20poly1305.vec"
            vec_file.write_text(RFC8439_AEAD_BAD_TAG.format(canary=canary), encoding="utf-8")
            return [str(crypto_bin), "chacha20poly1305", "--vector-file", str(vec_file)]
        if case == "gov06-kernel-hpke-rfc9180-a21-valid":
            vec_file = case_dir / "hpke.vec"
            vec_file.write_text(RFC9180_A21_HPKE.format(canary=canary), encoding="utf-8")
            return [str(crypto_bin), "hpke", "--vector-file", str(vec_file)]
        if case.startswith("gov06-kernel-swap-aead-"):
            payload_file = case_dir / "swap_page.bin"
            payload_file.write_bytes(
                f"swap-page-canary:{canary}:".encode("utf-8") + (b"S" * 3968)
            )
            mode_map = {
                "gov06-kernel-swap-aead-roundtrip-valid": "roundtrip",
                "gov06-kernel-swap-aead-slot-swap-rejected": "slot-swap",
                "gov06-kernel-swap-aead-reboot-mismatch-rejected": "reboot-mismatch",
                "gov06-kernel-swap-aead-gen-exhausted-rejected": "gen-exhausted",
            }
            return [
                str(crypto_bin),
                "swap-aead",
                "--mode",
                mode_map[case],
                "--payload-file",
                str(payload_file),
            ]
        if case.startswith("gov06-kernel-crash-seal-"):
            payload_file = case_dir / "crash_payload.bin"
            payload_file.write_bytes(
                f"crash-record-canary:{canary}:sanitized-panic-frame".encode("utf-8")
            )
            mode_map = {
                "gov06-kernel-crash-seal-prearmed-roundtrip-valid": "roundtrip",
                "gov06-kernel-crash-seal-nested-fault-rejected": "nested-fault",
                "gov06-kernel-crash-seal-corrupt-marker-rejected": "corrupt-marker",
                "gov06-kernel-crash-seal-incomplete-record-rejected": "incomplete-record",
                "gov06-kernel-crash-seal-wrong-recipient-rejected": "wrong-recipient",
            }
            return [
                str(crypto_bin),
                "crash-seal",
                "--mode",
                mode_map[case],
                "--payload-file",
                str(payload_file),
            ]
        vec_file = case_dir / "ed25519.vec"
        if case == "gov06-kernel-ed25519-rfc8032-test1-valid":
            vec_file.write_text(RFC8032_TEST1.format(canary=canary), encoding="utf-8")
        elif case == "gov06-kernel-ed25519-rfc8032-sha-abc-valid":
            vec_file.write_text(RFC8032_SHA_ABC.format(canary=canary), encoding="utf-8")
        elif case == "gov06-kernel-ed25519-bad-signature-rejected":
            vec_file.write_text(RFC8032_BAD_SIG.format(canary=canary), encoding="utf-8")
        elif case == "gov06-kernel-ed25519-noncanonical-scalar-rejected":
            vec_file.write_text(RFC8032_NONCANON_SCALAR.format(canary=canary), encoding="utf-8")
        else:
            raise ValueError(f"unhandled crypto case: {case}")
        return [str(crypto_bin), "ed25519", "--vector-file", str(vec_file)]

    # Registry-check GOV.06 cases.
    include_deps = case != "gov06-missing-deps-registry-unavailable"
    reg_dir = copy_base_registries(case_dir, include_deps=include_deps)
    edges_tsv = case_dir / "edges.tsv"
    edges_tsv.write_text(CLEAN_EDGES_TSV, encoding="utf-8")
    sites_tsv = case_dir / "sites.tsv"
    sites_tsv.write_text("", encoding="utf-8")
    closure_tsv = case_dir / "deps_closure.tsv"
    use_closure_tsv = False
    genmc_record_file = case_dir / "genmc_record.json"
    use_genmc_record = False
    require_decided_tools = False

    if case in ("gov06-clean-live-deps-registry", "gov06-repeat-clean-determinism-control"):
        (case_dir / "note.txt").write_text(f"# canary: {canary}\n", encoding="utf-8")
    elif case == "gov06-reviewed-family-closure-control":
        deps_path = reg_dir / "deps.toml"
        deps_path.write_text(
            make_synthetic_reviewed_deps(deps_path.read_text(encoding="utf-8")),
            encoding="utf-8",
        )
        closure_tsv.write_text(CLEAN_DEPS_CLOSURE_TSV.format(canary=canary), encoding="utf-8")
        use_closure_tsv = True
    elif case == "gov06-substituted-unreviewed-transitive-dep-rejected":
        deps_path = reg_dir / "deps.toml"
        deps_path.write_text(
            make_synthetic_reviewed_deps(deps_path.read_text(encoding="utf-8")),
            encoding="utf-8",
        )
        closure_tsv.write_text(
            f"# canary: {canary}\n"
            "DEP-SVC-CRYPTO\tfgit-ssh\tfgit-ssh\n"
            "DEP-SVC-CRYPTO\tasupersync\tasupersync\n"
            "DEP-COMPRESS\tfgit-deflate\tunreviewed-zlib-ng-sys\n",
            encoding="utf-8",
        )
        use_closure_tsv = True
    elif case == "gov06-tokio-in-permitted-family-rejected":
        deps_path = reg_dir / "deps.toml"
        deps_path.write_text(
            make_synthetic_reviewed_deps(deps_path.read_text(encoding="utf-8")),
            encoding="utf-8",
        )
        closure_tsv.write_text(
            f"# canary: {canary}\n"
            "DEP-SVC-CRYPTO\tfgit-ssh\tfgit-ssh\n"
            "DEP-SVC-CRYPTO\tasupersync\ttokio-runtime\n",
            encoding="utf-8",
        )
        use_closure_tsv = True
    elif case == "gov06-kernel-external-crate-rejected":
        closure_tsv.write_text(
            f"# canary: {canary}\n"
            "DEP-KERNEL-CRYPTO\trand_core\trand_core\n",
            encoding="utf-8",
        )
        use_closure_tsv = True
    elif case == "gov06-open-family-smuggled-crate-rejected":
        closure_tsv.write_text(
            f"# canary: {canary}\n"
            "DEP-CERTS\tx509-parser\tx509-parser\n",
            encoding="utf-8",
        )
        use_closure_tsv = True
    elif case == "gov06-pending-digest-on-decided-row-rejected":
        deps_path = reg_dir / "deps.toml"
        text = f"# canary: {canary}\n" + deps_path.read_text(encoding="utf-8")
        deps_path.write_text(
            text.replace('unsafe_digest = "none"', 'unsafe_digest = "pending-constellation-lock"', 1),
            encoding="utf-8",
        )
    elif case == "gov06-decided-row-missing-reviewer-rejected":
        deps_path = reg_dir / "deps.toml"
        text = f"# canary: {canary}\n" + deps_path.read_text(encoding="utf-8")
        deps_path.write_text(
            text.replace('reviewer = "plan-C2-zero-external-crates"', 'reviewer = ""', 1),
            encoding="utf-8",
        )
    elif case == "gov06-decided-row-missing-review-evidence-rejected":
        deps_path = reg_dir / "deps.toml"
        text = f"# canary: {canary}\n" + deps_path.read_text(encoding="utf-8")
        deps_path.write_text(
            text.replace(
                'review_evidence = "known-answer-vectors-only:blake3-b3sum-1.8.7,ed25519-rfc8032,sha256-fips180-4,hkdf-rfc5869,chacha20poly1305-rfc8439,x25519-rfc7748,hpke-rfc9180-a21-openssl-4.1.0;independent-crypto-audit-pending"',
                'review_evidence = ""',
                1,
            ),
            encoding="utf-8",
        )
    elif case == "gov06-open-row-missing-due-date-rejected":
        deps_path = reg_dir / "deps.toml"
        text = f"# canary: {canary}\n" + deps_path.read_text(encoding="utf-8")
        marker = 'id = "DEP-FONTS"'
        idx = text.index(marker)
        mutated = text[:idx] + text[idx:].replace(
            'review_due = "2026-12-31"', 'review_due = "soon"', 1
        )
        deps_path.write_text(mutated, encoding="utf-8")
    elif case == "gov06-native-c-codec-rejected":
        deps_path = reg_dir / "deps.toml"
        text = f"# canary: {canary}\n" + deps_path.read_text(encoding="utf-8")
        marker = 'id = "DEP-COMPRESS"'
        idx = text.index(marker)
        mutated = text[:idx] + text[idx:].replace("no_c = true", "no_c = false", 1)
        deps_path.write_text(mutated, encoding="utf-8")
    elif case == "gov06-missing-required-area-rejected":
        deps_path = reg_dir / "deps.toml"
        text = f"# canary: {canary}\n" + deps_path.read_text(encoding="utf-8")
        cut = text.index('\n[[decisions]]\nid = "DEP-SHADER-FRONTEND"')
        deps_path.write_text(text[:cut] + "\n", encoding="utf-8")
    elif case == "gov06-missing-deps-registry-unavailable":
        (case_dir / "note.txt").write_text(f"# canary: {canary}\n", encoding="utf-8")
    elif case == "gov06-empty-closure-tsv-unavailable":
        closure_tsv.write_text(f"# canary: {canary}\n# empty\n", encoding="utf-8")
        use_closure_tsv = True
    elif case == "gov09-g2-tool-genmc-record-matches-open-ledger":
        (case_dir / "note.txt").write_text(f"# canary: {canary}\n", encoding="utf-8")
        genmc_record_file.write_text(SAMPLE_GENMC_RECORD, encoding="utf-8")
        use_genmc_record = True
    elif case == "gov09-g2-tool-genmc-record-require-decided-rejects-open":
        (case_dir / "note.txt").write_text(f"# canary: {canary}\n", encoding="utf-8")
        genmc_record_file.write_text(SAMPLE_GENMC_RECORD, encoding="utf-8")
        use_genmc_record = True
        require_decided_tools = True
    elif case == "gov09-g2-tool-genmc-record-reviewed-fixture-decided-passes":
        (case_dir / "note.txt").write_text(f"# canary: {canary}\n", encoding="utf-8")
        deps_path = reg_dir / "deps.toml"
        deps_path.write_text(
            make_synthetic_reviewed_tools_deps(deps_path.read_text(encoding="utf-8")),
            encoding="utf-8",
        )
        genmc_record_file.write_text(SAMPLE_GENMC_RECORD, encoding="utf-8")
        use_genmc_record = True
        require_decided_tools = True
    elif case == "gov09-g2-tool-drifted-genmc-pin-rejected":
        genmc_record_file.write_text(
            SAMPLE_GENMC_RECORD.replace(
                '"genmc":"v0.20.0 fab5bba"', f'"genmc":"v0.20.0 {canary}"', 1
            ),
            encoding="utf-8",
        )
        use_genmc_record = True
    elif case == "gov09-g2-tool-drifted-proof-rustc-rejected":
        genmc_record_file.write_text(
            SAMPLE_GENMC_RECORD.replace(
                '"proof_rustc":"1.93.0 (254b59607 2026-01-19)"',
                f'"proof_rustc":"1.100.0-nightly ({canary[:9]} 2026-08-30)"',
                1,
            ),
            encoding="utf-8",
        )
        use_genmc_record = True
    elif case == "gov09-g2-tool-missing-ledger-row-rejected":
        deps_path = reg_dir / "deps.toml"
        text = f"# canary: {canary}\n" + deps_path.read_text(encoding="utf-8")
        cut = text.index('\n[[decisions]]\nid = "DEP-TOOL-GENMC"')
        deps_path.write_text(text[:cut] + "\n", encoding="utf-8")
        genmc_record_file.write_text(SAMPLE_GENMC_RECORD, encoding="utf-8")
        use_genmc_record = True
    elif case == "gov09-g2-tool-shipping-dev-tool-rejected":
        deps_path = reg_dir / "deps.toml"
        text = f"# canary: {canary}\n" + deps_path.read_text(encoding="utf-8")
        deps_path.write_text(
            text.replace("\nships = false\n", "\nships = true\n", 1),
            encoding="utf-8",
        )
        genmc_record_file.write_text(SAMPLE_GENMC_RECORD, encoding="utf-8")
        use_genmc_record = True
    elif case == "gov09-g2-tool-duplicate-json-key-unavailable":
        genmc_record_file.write_text(
            SAMPLE_GENMC_RECORD.replace(
                '"genmc":"v0.20.0 fab5bba"',
                f'"genmc":"v0.20.0 {canary}","genmc":"v0.20.0 fab5bba"',
                1,
            ),
            encoding="utf-8",
        )
        use_genmc_record = True
    elif case == "gov09-g2-tool-missing-record-file-unavailable":
        (case_dir / "note.txt").write_text(f"# canary: {canary}\n", encoding="utf-8")
        use_genmc_record = True
    else:
        raise ValueError(f"unhandled GOV.06 case: {case}")

    cmd = [
        str(reg_bin),
        "--root",
        str(case_dir),
        "--edges-tsv",
        str(edges_tsv),
        "--unsafe-sites-tsv",
        str(sites_tsv),
    ]
    if use_closure_tsv:
        cmd.extend(["--deps-closure-tsv", str(closure_tsv)])
    elif use_genmc_record:
        cmd.extend(["--genmc-record", str(genmc_record_file)])
        if require_decided_tools:
            cmd.append("--require-decided-tools")
    else:
        cmd.append("--check-deps")
    return cmd


_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})")


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _unescape_unicode_sequences(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        hex_code = match.group(1) or match.group(2)
        codepoint = int(hex_code, 16)
        if 0 <= codepoint <= 0x10FFFF:
            return chr(codepoint)
        return match.group(0)

    return _UNICODE_ESCAPE_RE.sub(_repl, text)


def _contains_canary(text: str, canary: str) -> bool:
    if not canary or not text:
        return False
    needle = canary.casefold()
    if needle in text.casefold():
        return True
    if "\\u" in text or "\\U" in text:
        decoded = _unescape_unicode_sequences(text)
        if needle in decoded.casefold():
            return True
    return False


def _obj_contains_canary(obj: object, canary: str) -> bool:
    if not canary:
        return False
    stack: list[object] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _contains_canary(cur, canary):
                return True
        elif isinstance(cur, dict):
            stack.extend(cur.keys())
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False


def _output_matches_case(
    expected_rc: int,
    required_tokens: tuple[str, ...],
    stdout: str,
    stderr: str,
) -> bool:
    if bool(stdout.strip()) != (expected_rc == 0):
        return False
    primary_stream = stdout if expected_rc == 0 else stderr
    output_tokens = set(primary_stream.split())
    return all(tok in output_tokens for tok in required_tokens)


def _coerce_output_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _run_case_command(cmd: list[str], *, timeout: int = 60) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        out = _coerce_output_text(exc.stdout)
        err = _coerce_output_text(exc.stderr)
        timeout_note = f"command timed out after {timeout}s"
        err = f"{err}\n{timeout_note}".strip() if err else timeout_note
        return -1, out, err
    except OSError as exc:
        return -1, "", f"failed to execute command: {exc}"


def reconcile_events(
    events_path: Path,
    expected_cases: dict[str, tuple[int, tuple[str, ...], str]],
    run_id: str,
    attempt_id: str,
    tree: str,
    *,
    canary: str | None = None,
) -> dict[str, object]:
    """Reconcile planned cases against terminal JSONL events, rejecting duplicates,
    foreign cases, mixed runs/attempts, malformed steps, or missing coverage."""
    if events_path.is_symlink():
        return {
            "run": run_id,
            "attempt": attempt_id,
            "tree": tree,
            "embedding": "Static",
            "expected": len(expected_cases),
            "passed": 0,
            "failed": [],
            "unrun": list(expected_cases),
            "duplicates": [],
            "foreign": ["symlink-events-path"],
        }
    raw_lines = [
        line
        for line in events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    seen: list[str] = []
    duplicates: list[str] = []
    foreign: list[str] = []
    failed: list[str] = []
    passed = 0

    for idx, line in enumerate(raw_lines, 1):
        try:
            row = json.loads(
                line,
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
            )
        except (json.JSONDecodeError, ValueError, RecursionError):
            foreign.append(f"malformed-event:{idx}")
            continue
        if not isinstance(row, dict):
            foreign.append(f"non-object-event:{idx}")
            continue
        case = row.get("case", "")
        case_label = case if isinstance(case, str) and case else str(idx)
        if row.get("run") != run_id or row.get("attempt") != attempt_id or row.get("tree") != tree:
            foreign.append(f"mixed-envelope:{case_label}")
            continue
        if not isinstance(case, str) or case not in expected_cases:
            foreign.append(str(case))
            continue
        if case in seen:
            duplicates.append(case)
            continue
        seen.append(case)
        exp_rc, exp_tokens, exp_target = expected_cases[case]
        fixture = row.get("fixture")
        step = row.get("step")
        expected = row.get("expected")
        observed = row.get("observed")
        elapsed_ok = ("elapsed_ms" not in row) or (
            type(row["elapsed_ms"]) is int and row["elapsed_ms"] >= 0
        )
        canary_clean = (not canary) or (
            not _contains_canary(line, canary) and not _obj_contains_canary(row, canary)
        )
        if (
            type(step) is int
            and step == idx
            and row.get("target") == exp_target
            and row.get("embedding") == "Static"
            and row.get("matched") is True
            and row.get("leaked_canary") is False
            and canary_clean
            and elapsed_ok
            and type(expected) is int
            and expected == exp_rc
            and type(observed) is int
            and observed == exp_rc
            and row.get("reason") == ",".join(exp_tokens)
            and isinstance(fixture, str)
            and len(fixture) == 64
            and all(ch in "0123456789abcdef" for ch in fixture)
        ):
            passed += 1
        else:
            failed.append(case)

    unrun = [c for c in expected_cases if c not in seen]
    return {
        "run": run_id,
        "attempt": attempt_id,
        "tree": tree,
        "embedding": "Static",
        "expected": len(expected_cases),
        "passed": passed,
        "failed": failed,
        "unrun": unrun,
        "duplicates": duplicates,
        "foreign": foreign,
    }


class Gov06ReconcileUnitTests(unittest.TestCase):
    def _sample_subset_and_rows(self) -> tuple[dict[str, tuple[int, tuple[str, ...], str]], list[dict[str, object]]]:
        subset = {
            "c1": (0, ("status=passed",), "registry-check"),
            "c2": (1, ("status=failed",), "fos-kernel-crypto"),
        }
        good_rows: list[dict[str, object]] = [
            {
                "run": "r1",
                "attempt": "a1",
                "tree": "t1",
                "step": 1,
                "case": "c1",
                "target": "registry-check",
                "embedding": "Static",
                "fixture": "a" * 64,
                "expected": 0,
                "observed": 0,
                "reason": "status=passed",
                "matched": True,
                "leaked_canary": False,
            },
            {
                "run": "r1",
                "attempt": "a1",
                "tree": "t1",
                "step": 2,
                "case": "c2",
                "target": "fos-kernel-crypto",
                "embedding": "Static",
                "fixture": "b" * 64,
                "expected": 1,
                "observed": 1,
                "reason": "status=failed",
                "matched": True,
                "leaked_canary": False,
            },
        ]
        return subset, good_rows

    def test_reconcile_accepts_complete_run_and_rejects_duplicate_foreign_and_mixed_attempt(self) -> None:
        subset, good_rows = self._sample_subset_and_rows()
        with tempfile.TemporaryDirectory(prefix="fos-gov06-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            ev = Path(td) / "events.jsonl"
            ev.write_text("\n".join(json.dumps(r) for r in good_rows) + "\n", encoding="utf-8")
            rep = reconcile_events(ev, subset, "r1", "a1", "t1")
            self.assertEqual(rep["passed"], 2)
            self.assertEqual(rep["failed"], [])
            self.assertEqual(rep["unrun"], [])
            self.assertEqual(rep["duplicates"], [])
            self.assertEqual(rep["foreign"], [])

            # Duplicate case rejected.
            dup_rows = [good_rows[0], good_rows[0]]
            ev.write_text("\n".join(json.dumps(r) for r in dup_rows) + "\n", encoding="utf-8")
            rep_dup = reconcile_events(ev, subset, "r1", "a1", "t1")
            self.assertEqual(rep_dup["duplicates"], ["c1"])
            self.assertEqual(rep_dup["unrun"], ["c2"])

            # Mixed attempt rejected as foreign.
            mixed_rows = [good_rows[0], {**good_rows[1], "attempt": "a-other"}]
            ev.write_text("\n".join(json.dumps(r) for r in mixed_rows) + "\n", encoding="utf-8")
            rep_mix = reconcile_events(ev, subset, "r1", "a1", "t1")
            self.assertEqual(rep_mix["foreign"], ["mixed-envelope:c2"])
            self.assertEqual(rep_mix["unrun"], ["c2"])

            # Canary leak fails reconciliation.
            leak_rows = [good_rows[0], {**good_rows[1], "leaked_canary": True}]
            ev.write_text("\n".join(json.dumps(r) for r in leak_rows) + "\n", encoding="utf-8")
            rep_leak = reconcile_events(ev, subset, "r1", "a1", "t1")
            self.assertEqual(rep_leak["failed"], ["c2"])

            # Case-insensitive and Unicode-escaped canary leaks caught even if leaked_canary=False.
            sample_canary = "a1b2c3d4" * 8
            self.assertFalse(_contains_canary("status=passed clean output", sample_canary))
            self.assertTrue(_contains_canary(sample_canary.upper(), sample_canary))
            escaped_canary = f"\\u0061{sample_canary[1:]}"
            self.assertTrue(_contains_canary(escaped_canary, sample_canary))
            wide_escaped = f"\\U00000061{sample_canary[1:]}"
            self.assertTrue(_contains_canary(wide_escaped, sample_canary))

            ev.write_text("\n".join(json.dumps(r) for r in good_rows) + "\n", encoding="utf-8")
            rep_clean_c = reconcile_events(ev, subset, "r1", "a1", "t1", canary=sample_canary)
            self.assertEqual(rep_clean_c["passed"], 2)

            hidden_upper = [good_rows[0], {**good_rows[1], "diagnostic": f"leak={sample_canary.upper()}"}]
            ev.write_text("\n".join(json.dumps(r) for r in hidden_upper) + "\n", encoding="utf-8")
            rep_upper = reconcile_events(ev, subset, "r1", "a1", "t1", canary=sample_canary)
            self.assertEqual(rep_upper["failed"], ["c2"])

            hidden_uni = json.dumps(good_rows[0]) + "\n" + json.dumps(
                {**good_rows[1], "diagnostic": "placeholder"}
            ).replace('"placeholder"', f'"leak={escaped_canary}"') + "\n"
            ev.write_text(hidden_uni, encoding="utf-8")
            rep_uni = reconcile_events(ev, subset, "r1", "a1", "t1", canary=sample_canary)
            self.assertEqual(rep_uni["failed"], ["c2"])

            # Symlinked events path refused cleanly.
            sym = Path(td) / "events-link.jsonl"
            sym.symlink_to(ev)
            rep_sym = reconcile_events(sym, subset, "r1", "a1", "t1")
            self.assertEqual(rep_sym["passed"], 0)
            self.assertEqual(rep_sym["foreign"], ["symlink-events-path"])
            self.assertEqual(rep_sym["unrun"], ["c1", "c2"])

    def test_reconcile_rejects_bool_float_nonhex_duplicate_key_and_malformed_rows(self) -> None:
        subset, good_rows = self._sample_subset_and_rows()
        with tempfile.TemporaryDirectory(prefix="fos-gov06-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            ev = Path(td) / "events.jsonl"
            # Python bools and floats compare equal to 0/1; all must fail closed.
            bad_mutations = [
                ("bool-step", 0, {"step": True}),
                ("bool-expected-0", 0, {"expected": False}),
                ("bool-observed-0", 0, {"observed": False}),
                ("bool-expected-1", 1, {"expected": True}),
                ("bool-observed-1", 1, {"observed": True}),
                ("float-observed", 0, {"observed": 0.0}),
                ("non-hex-fixture", 0, {"fixture": "g" * 64}),
                ("uppercase-fixture", 0, {"fixture": "A" * 64}),
                ("wrong-reason", 0, {"reason": "status=wrong"}),
                ("missing-reason", 1, {"reason": None}),
            ]
            for label, idx, patch in bad_mutations:
                with self.subTest(mutation=label):
                    rows = [dict(good_rows[0]), dict(good_rows[1])]
                    rows[idx].update(patch)
                    ev.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
                    rep = reconcile_events(ev, subset, "r1", "a1", "t1")
                    self.assertEqual(rep["passed"], 1)
                    self.assertEqual(rep["failed"], [f"c{idx + 1}"])

            # Duplicate JSON keys, non-dict rows, corrupt JSON, and unhashable case must fail closed.
            dup_key_line = json.dumps(good_rows[0])[:-1] + ', "matched": true}'
            ev.write_text(dup_key_line + "\n" + json.dumps(good_rows[1]) + "\n", encoding="utf-8")
            rep_dup_key = reconcile_events(ev, subset, "r1", "a1", "t1")
            self.assertEqual(rep_dup_key["foreign"], ["malformed-event:1"])
            self.assertEqual(rep_dup_key["unrun"], ["c1"])

            ev.write_text("[]\n{bad-json\n", encoding="utf-8")
            rep_bad = reconcile_events(ev, subset, "r1", "a1", "t1")
            self.assertEqual(rep_bad["foreign"], ["non-object-event:1", "malformed-event:2"])
            self.assertEqual(rep_bad["unrun"], ["c1", "c2"])

            unhashable = [{**good_rows[0], "case": ["c1"]}, good_rows[1]]
            ev.write_text("\n".join(json.dumps(r) for r in unhashable) + "\n", encoding="utf-8")
            rep_unhash = reconcile_events(ev, subset, "r1", "a1", "t1")
            self.assertEqual(rep_unhash["foreign"], ["['c1']"])
            self.assertEqual(rep_unhash["unrun"], ["c1"])

            # Non-finite JSON constants (NaN/Infinity), RecursionError, and invalid elapsed_ms fail closed.
            from unittest import mock

            for bad_const in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(bad_const=bad_const):
                    bad_line = json.dumps(good_rows[0])[:-1] + f', "elapsed_ms": {bad_const}}}'
                    ev.write_text(bad_line + "\n" + json.dumps(good_rows[1]) + "\n", encoding="utf-8")
                    rep_const = reconcile_events(ev, subset, "r1", "a1", "t1")
                    self.assertEqual(rep_const["foreign"], ["malformed-event:1"])
                    self.assertEqual(rep_const["unrun"], ["c1"])

            ev.write_text(json.dumps(good_rows[0]) + "\n" + json.dumps(good_rows[1]) + "\n", encoding="utf-8")
            with mock.patch.object(json, "loads", side_effect=RecursionError("maximum recursion depth exceeded")):
                rep_rec = reconcile_events(ev, subset, "r1", "a1", "t1")
            self.assertEqual(rep_rec["foreign"], ["malformed-event:1", "malformed-event:2"])
            self.assertEqual(rep_rec["unrun"], ["c1", "c2"])

            for bad_elapsed in (True, -1, 1.5, "5"):
                with self.subTest(bad_elapsed=bad_elapsed):
                    bad_el_rows = [{**good_rows[0], "elapsed_ms": bad_elapsed}, good_rows[1]]
                    ev.write_text("\n".join(json.dumps(r) for r in bad_el_rows) + "\n", encoding="utf-8")
                    rep_el = reconcile_events(ev, subset, "r1", "a1", "t1")
                    self.assertEqual(rep_el["failed"], ["c1"])
            ok_el_rows = [{**good_rows[0], "elapsed_ms": 12}, {**good_rows[1], "elapsed_ms": 0}]
            ev.write_text("\n".join(json.dumps(r) for r in ok_el_rows) + "\n", encoding="utf-8")
            self.assertEqual(reconcile_events(ev, subset, "r1", "a1", "t1")["passed"], 2)

    def test_run_case_command_handles_timeout_and_oserror_cleanly(self) -> None:
        from unittest import mock

        with mock.patch.object(
            subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["fake"], timeout=60, output=b"out-canary", stderr=b"err"),
        ):
            rc, out, err = _run_case_command(["fake"], timeout=60)
            self.assertEqual(rc, -1)
            self.assertEqual(out, "out-canary")
            self.assertIn("command timed out after 60s", err)

        with mock.patch.object(subprocess, "run", side_effect=OSError("no such binary")):
            rc, out, err = _run_case_command(["fake"], timeout=60)
            self.assertEqual(rc, -1)
            self.assertEqual(out, "")
            self.assertIn("failed to execute command", err)

        # Exact stream + whitespace-delimited token matching prevents substring and wrong-stream bypasses.
        self.assertTrue(_output_matches_case(0, ("status=passed", "deps_open=6"), "registry-check status=passed deps_open=6\n", ""))
        self.assertTrue(_output_matches_case(1, ("status=failed", "row=1"), "", "registry-check status=failed row=1\n"))
        self.assertFalse(_output_matches_case(0, ("status=passed", "deps_open=6"), "registry-check status=passed deps_open=60\n", ""))
        self.assertFalse(_output_matches_case(1, ("status=failed", "row=1"), "", "registry-check status=failed row=10\n"))
        self.assertFalse(_output_matches_case(0, ("status=passed",), "ok\n", "status=passed\n"))
        self.assertFalse(_output_matches_case(1, ("status=failed",), "status=failed\n", "status=failed\n"))


def main() -> int:
    parser = argparse.ArgumentParser(description="GOV.06 G1 integrated E2E verifier (fos-oiv1l)")
    parser.add_argument("--unit", action="store_true", help="Run reconciliation self-tests only")
    parser.add_argument("--registry-check-bin", type=Path, help="Path to registry-check binary")
    parser.add_argument("--crypto-bin", type=Path, help="Path to fos-kernel-crypto-verify binary")
    parser.add_argument("--keep-artifacts", action="store_true", help="Keep isolated temp dir after run")
    args, extra = parser.parse_known_args()

    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Gov06ReconcileUnitTests)
        runner = unittest.TextTestRunner(verbosity=2 if "-v" in extra else 1)
        return 0 if runner.run(suite).wasSuccessful() else 1

    if extra:
        parser.error(f"unrecognized arguments: {' '.join(extra)}")

    if not args.registry_check_bin or not args.crypto_bin:
        print(
            json.dumps({"status": "unavailable", "error": "both --registry-check-bin and --crypto-bin are required"}),
            file=sys.stderr,
        )
        return 2

    reg_bin = args.registry_check_bin.resolve()
    crypto_bin = args.crypto_bin.resolve()
    if (
        not reg_bin.is_file()
        or not os.access(reg_bin, os.X_OK)
        or not crypto_bin.is_file()
        or not os.access(crypto_bin, os.X_OK)
    ):
        print(
            json.dumps({"status": "unavailable", "error": "verifier binary not found or not executable"}),
            file=sys.stderr,
        )
        return 2

    tree = tree_identity()
    run_id = str(uuid.uuid4())
    canary = hashlib.sha256(b"gov06-g1-redaction-control").hexdigest()
    scratch_base = os.getenv("BIG_SCRATCH") or None
    work_dir = Path(tempfile.mkdtemp(prefix="fos-gov06-e2e-", dir=scratch_base))
    attempt_id = work_dir.name
    events_path = work_dir / "events.jsonl"
    replay_cmd = (
        "python3 -IB scripts/test_gov06_e2e.py "
        "--registry-check-bin target/debug/registry-check "
        "--crypto-bin crates/lab/fos-kernel-crypto/target/debug/fos-kernel-crypto"
    )
    print(f"run={run_id} tree={tree} embedding=Static events={events_path.name}", flush=True)

    first_divergence: str | None = None
    try:
        with events_path.open("x", encoding="utf-8") as events:
            for step, (case, (expected_rc, required_tokens, target_label)) in enumerate(CASES.items(), 1):
                started = time.monotonic()
                case_dir = work_dir / case
                case_dir.mkdir()
                cmd = prepare_case(case, case_dir, canary, reg_bin, crypto_bin)
                fixture_digest = sha_tree(case_dir)
                returncode, stdout, stderr = _run_case_command(cmd, timeout=60)
                combined = (stdout + "\n" + stderr).strip()
                leaked_canary = (
                    _contains_canary(stdout, canary)
                    or _contains_canary(stderr, canary)
                    or _contains_canary(replay_cmd, canary)
                )
                joined = " ; ".join(ln.strip() for ln in combined.splitlines() if ln.strip())
                output_ok = _output_matches_case(expected_rc, required_tokens, stdout, stderr)
                matched = (
                    (returncode == expected_rc)
                    and output_ok
                    and not leaked_canary
                )
                if not matched and first_divergence is None:
                    first_divergence = case
                safe_diag = "<redacted-canary-leak>" if leaked_canary else joined
                event = {
                    "run": run_id,
                    "attempt": attempt_id,
                    "tree": tree,
                    "step": step,
                    "case": case,
                    "target": target_label,
                    "embedding": "Static",
                    "fixture": fixture_digest,
                    "expected": expected_rc,
                    "observed": returncode,
                    "matched": matched,
                    "leaked_canary": leaked_canary,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "reason": ",".join(required_tokens),
                    "first_divergence": first_divergence,
                    "diagnostic": safe_diag,
                    "replay_cmd": replay_cmd,
                }
                encoded = json.dumps(event, sort_keys=True, allow_nan=False)
                if _contains_canary(encoded, canary):
                    if first_divergence is None:
                        first_divergence = case
                    event["leaked_canary"] = True
                    event["matched"] = False
                    event["first_divergence"] = first_divergence
                    event["diagnostic"] = "<redacted-canary-leak>"
                    encoded = json.dumps(event, sort_keys=True, allow_nan=False)
                events.write(encoded + "\n")
                print(f"row=gov06 {encoded}", flush=True)

        summary = reconcile_events(events_path, CASES, run_id, attempt_id, tree, canary=canary)
        summary["events"] = events_path.name
        summary["replay_cmd"] = replay_cmd
        print(f"row=gov06-summary {json.dumps(summary, sort_keys=True, allow_nan=False)}", flush=True)

        ok = (
            summary["passed"] == len(CASES)
            and not summary["failed"]
            and not summary["unrun"]
            and not summary["duplicates"]
            and not summary["foreign"]
        )
        return 0 if ok else 1
    finally:
        if not args.keep_artifacts:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
