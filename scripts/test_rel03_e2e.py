#!/usr/bin/env python3
"""REL.03 G2 unit + two-attempt integrated E2E harness (`fos-d7iry`: `fos-fyhu`, `fos-xbbp`, `fos-uugx`).

Invocation:
  python3 -IB scripts/test_rel03_e2e.py --unit
  python3 -IB scripts/test_rel03_e2e.py [--fos-image-bin PATH]
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_rel03 as rel03

CHECKER = ROOT / "scripts/check_rel03.py"

FROZEN_CASES: tuple[tuple[str, str], ...] = (
    ("fos-fyhu-clean-local-dsr-release-and-verify", "fos-fyhu"),
    ("fos-fyhu-omitted-required-artifact-blocks-publication", "fos-fyhu"),
    ("fos-xbbp-cross-build-signature-paired-with-valid-checksum-rejected", "fos-xbbp"),
    ("fos-xbbp-github-actions-provenance-rejected", "fos-xbbp"),
    ("fos-xbbp-tampered-build-witness-provenance-rejected", "fos-xbbp"),
    ("fos-xbbp-empty-qualification-table-rejected", "fos-xbbp"),
    ("fos-uugx-missing-manifest-returns-did-not-run-exit2", "fos-uugx"),
)


class Rel03UnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="fos-rel03-unit-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_clean_dsr_release_assembles_and_verifies(self) -> None:
        bundle = self.tmp / "clean"
        asm = rel03.assemble_dsr_release(bundle, build_id="dsr-2026-001", source_commit="abc123")
        self.assertEqual(asm["status"], "passed")
        self.assertTrue(asm["published"])
        ver = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver["status"], "passed")
        self.assertEqual(ver["missing_artifacts"], [])

    def test_fos_fyhu_omit_required_artifact_blocks_publication_and_retains_missing(self) -> None:
        bundle = self.tmp / "omitted"
        asm = rel03.assemble_dsr_release(
            bundle,
            build_id="dsr-2026-002",
            source_commit="abc123",
            omit_artifacts=("installer.img",),
        )
        self.assertEqual(asm["status"], "failed")
        self.assertFalse(asm["published"])
        self.assertEqual(asm["missing_artifacts"], ["installer.img"])
        qual = json.loads((bundle / "qualification_table.json").read_text(encoding="utf-8"))
        self.assertEqual(qual["missing_artifacts"], ["installer.img"])
        ver = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver["status"], "failed")
        self.assertEqual(ver["error_code"], "MissingRequiredArtifact")
        self.assertIn("installer.img", ver["missing_artifacts"])

    def test_fos_xbbp_valid_checksum_paired_with_other_build_signature_rejected(self) -> None:
        b1 = self.tmp / "build1"
        b2 = self.tmp / "build2"
        rel03.assemble_dsr_release(b1, build_id="dsr-build-A", source_commit="abc123")
        rel03.assemble_dsr_release(b2, build_id="dsr-build-B", source_commit="abc123")
        # Keep build A's valid artifact AND valid .sha256 checksum intact, and pair it
        # with a cryptographically valid signature minted under build B!
        sig_b = json.loads((b2 / "fos-sdk.tar.sig.json").read_text(encoding="utf-8"))
        a_sha = rel03.sha256_file(b1 / "fos-sdk.tar")
        bw_b = json.loads((b2 / "build_witness.json").read_text(encoding="utf-8"))
        sig_b["sha256"] = a_sha
        sig_b["signature"] = rel03.sign_artifact_record(
            rel03.FIXTURE_DSR_SIGNING_KEY,
            build_id=bw_b["build_id"],
            candidate_digest=bw_b["candidate_digest"],
            artifact_name="fos-sdk.tar",
            artifact_sha256=a_sha,
            build_witness_root=bw_b["build_witness_root"],
        )
        (b1 / "fos-sdk.tar.sig.json").write_text(json.dumps(sig_b), encoding="utf-8")
        ver = rel03.verify_dsr_release(b1)
        self.assertEqual(ver["status"], "failed")
        self.assertEqual(ver["error_code"], "CrossBuildSignatureMismatch")

    def test_github_actions_provenance_rejected(self) -> None:
        bundle = self.tmp / "gha"
        asm = rel03.assemble_dsr_release(
            bundle,
            build_id="dsr-gha",
            source_commit="abc123",
            provenance_tool="github-actions-ubuntu-latest",
        )
        self.assertEqual(asm["status"], "failed")
        self.assertFalse(asm["published"])
        ver = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver["status"], "failed")
        self.assertEqual(ver["error_code"], "PolicyViolation")

    def test_tampered_build_witness_provenance_and_leaves_rejected(self) -> None:
        bundle = self.tmp / "bw-tamper"
        rel03.assemble_dsr_release(bundle, build_id="dsr-bw", source_commit="abc123")
        bw_path = bundle / "build_witness.json"
        bw_doc = json.loads(bw_path.read_text(encoding="utf-8"))
        bw_doc["provenance_tool"] = "github-actions"
        bw_path.write_text(json.dumps(bw_doc), encoding="utf-8")
        ver = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver["status"], "failed")
        self.assertEqual(ver["error_code"], "PolicyViolation")

        bw_doc["provenance_tool"] = "dsr-local"
        bw_doc["leaves"] = bw_doc["leaves"][:-1]
        bw_path.write_text(json.dumps(bw_doc), encoding="utf-8")
        ver2 = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver2["status"], "failed")
        self.assertEqual(ver2["error_code"], "BuildWitnessLeavesMismatch")

    def test_tampered_evidence_and_empty_qualification_table_rejected(self) -> None:
        bundle = self.tmp / "ev-tamper"
        rel03.assemble_dsr_release(bundle, build_id="dsr-ev", source_commit="abc123")
        (bundle / "constellation.lock").write_bytes(b"tampered-lock\n")
        ver = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver["status"], "failed")
        self.assertEqual(ver["error_code"], "EvidenceFileDigestMismatch")

        bundle2 = self.tmp / "qual-empty"
        rel03.assemble_dsr_release(bundle2, build_id="dsr-q", source_commit="abc123")
        qpath = bundle2 / "qualification_table.json"
        qdoc = json.loads(qpath.read_text(encoding="utf-8"))
        qdoc["rows"] = []
        qbytes = (json.dumps(qdoc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        qpath.write_bytes(qbytes)
        # Re-sign manifest with empty qualification rows so only qualification completeness catches it.
        mpath = bundle2 / "release_manifest.json"
        mdoc = json.loads(mpath.read_text(encoding="utf-8"))
        mdoc["envelope"]["evidence_files"]["qualification_table.json"] = rel03.sha256_bytes(qbytes)
        mdoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, mdoc["envelope"])
        mpath.write_text(json.dumps(mdoc), encoding="utf-8")
        ver2 = rel03.verify_dsr_release(bundle2)
        self.assertEqual(ver2["status"], "failed")
        self.assertEqual(ver2["error_code"], "IncompleteQualificationTable")

    def test_malformed_json_fails_closed(self) -> None:
        bundle = self.tmp / "bad-json"
        rel03.assemble_dsr_release(bundle, build_id="dsr-j", source_commit="abc123")
        (bundle / "release_manifest.json").write_text("{truncated", encoding="utf-8")
        ver = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver["status"], "failed")
        self.assertEqual(ver["error_code"], "MalformedManifest")

        # Missing required manifest fields fail closed instead of raising KeyError.
        bundle_missing = self.tmp / "missing-field"
        rel03.assemble_dsr_release(bundle_missing, build_id="dsr-mf", source_commit="abc123")
        mpath = bundle_missing / "release_manifest.json"
        mdoc = json.loads(mpath.read_text(encoding="utf-8"))
        del mdoc["envelope"]["build_id"]
        mdoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, mdoc["envelope"])
        mpath.write_text(json.dumps(mdoc), encoding="utf-8")
        ver_mf = rel03.verify_dsr_release(bundle_missing)
        self.assertEqual(ver_mf["status"], "failed")
        self.assertEqual(ver_mf["error_code"], "MalformedManifest")

        # Extra unverified artifact entries in manifest fail closed.
        bundle_extra = self.tmp / "extra-art"
        rel03.assemble_dsr_release(bundle_extra, build_id="dsr-ex", source_commit="abc123")
        epath = bundle_extra / "release_manifest.json"
        edoc = json.loads(epath.read_text(encoding="utf-8"))
        edoc["envelope"]["artifacts"]["rogue.bin"] = "0" * 64
        edoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, edoc["envelope"])
        epath.write_text(json.dumps(edoc), encoding="utf-8")
        ver_ex = rel03.verify_dsr_release(bundle_extra)
        self.assertEqual(ver_ex["status"], "failed")
        self.assertEqual(ver_ex["error_code"], "UnexpectedArtifactEntry")

        # Trailing garbage in .sha256 sidecar fails closed.
        bundle_sha = self.tmp / "bad-sha"
        rel03.assemble_dsr_release(bundle_sha, build_id="dsr-sha", source_commit="abc123")
        spath = bundle_sha / "fos-sdk.tar.sha256"
        spath.write_text(spath.read_text(encoding="utf-8").strip() + " extra\n", encoding="utf-8")
        ver_sha = rel03.verify_dsr_release(bundle_sha)
        self.assertEqual(ver_sha["status"], "failed")
        self.assertEqual(ver_sha["error_code"], "ChecksumMismatch")

        # Non-ASCII signature fails closed instead of crashing hmac.compare_digest.
        bundle_uni = self.tmp / "uni-sig"
        rel03.assemble_dsr_release(bundle_uni, build_id="dsr-uni", source_commit="abc123")
        upath = bundle_uni / "release_manifest.json"
        udoc = json.loads(upath.read_text(encoding="utf-8"))
        udoc["signature"] = "é" * 64
        upath.write_text(json.dumps(udoc), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_uni)["error_code"], "BundleSignatureInvalid")

        # Null provenance_tool fails closed as PolicyViolation instead of coercing to "none".
        bundle_np = self.tmp / "null-prov"
        rel03.assemble_dsr_release(bundle_np, build_id="dsr-np", source_commit="abc123")
        npath = bundle_np / "release_manifest.json"
        ndoc = json.loads(npath.read_text(encoding="utf-8"))
        ndoc["envelope"]["provenance_tool"] = None
        ndoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, ndoc["envelope"])
        npath.write_text(json.dumps(ndoc), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_np)["error_code"], "PolicyViolation")

        # Duplicate qualification criteria cannot shadow an earlier did-not-run row.
        bundle_dup = self.tmp / "dup-qual"
        rel03.assemble_dsr_release(bundle_dup, build_id="dsr-dup", source_commit="abc123")
        dqpath = bundle_dup / "qualification_table.json"
        dqdoc = json.loads(dqpath.read_text(encoding="utf-8"))
        dqdoc["rows"].insert(0, {"criterion": "artifact:fos-sdk.tar", "verdict": "did not run"})
        dqbytes = (json.dumps(dqdoc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        dqpath.write_bytes(dqbytes)
        dmpath = bundle_dup / "release_manifest.json"
        dmdoc = json.loads(dmpath.read_text(encoding="utf-8"))
        dmdoc["envelope"]["evidence_files"]["qualification_table.json"] = rel03.sha256_bytes(dqbytes)
        dmdoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, dmdoc["envelope"])
        dmpath.write_text(json.dumps(dmdoc), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_dup)["error_code"], "DuplicateQualificationCriterion")

        # Duplicate JSON keys, symlinked artifacts, rogue evidence_files, multi-line .sha256,
        # and fixture-signed qualifies_production_release=True must all fail closed.
        bundle_dupkey = self.tmp / "dup-json-key"
        rel03.assemble_dsr_release(bundle_dupkey, build_id="dsr-dk", source_commit="abc123")
        (bundle_dupkey / "release_manifest.json").write_text('{"envelope":{},"envelope":{},"signature":"x"}', encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_dupkey)["error_code"], "MalformedManifest")

        bundle_sym = self.tmp / "sym-art"
        rel03.assemble_dsr_release(bundle_sym, build_id="dsr-sym", source_commit="abc123")
        ext_target = self.tmp / "external-payload"
        ext_target.write_bytes((bundle_sym / "fos-sdk.tar").read_bytes())
        (bundle_sym / "fos-sdk.tar").unlink()
        (bundle_sym / "fos-sdk.tar").symlink_to(ext_target)
        self.assertEqual(rel03.verify_dsr_release(bundle_sym)["error_code"], "SymlinkNotPermitted")

        bundle_ml = self.tmp / "multiline-sha"
        rel03.assemble_dsr_release(bundle_ml, build_id="dsr-ml", source_commit="abc123")
        sha_hex = rel03.sha256_file(bundle_ml / "fos-sdk.tar")
        (bundle_ml / "fos-sdk.tar.sha256").write_text(f"{sha_hex}\nfos-sdk.tar\n", encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_ml)["error_code"], "ChecksumMismatch")

        bundle_ev = self.tmp / "extra-ev"
        rel03.assemble_dsr_release(bundle_ev, build_id="dsr-eev", source_commit="abc123")
        evpath = bundle_ev / "release_manifest.json"
        evdoc = json.loads(evpath.read_text(encoding="utf-8"))
        evdoc["envelope"]["evidence_files"]["rogue.toml"] = "0" * 64
        evdoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, evdoc["envelope"])
        evpath.write_text(json.dumps(evdoc), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_ev)["error_code"], "UnexpectedEvidenceEntry")

        bundle_prod = self.tmp / "dishonest-prod"
        rel03.assemble_dsr_release(bundle_prod, build_id="dsr-prod", source_commit="abc123")
        ppath = bundle_prod / "release_manifest.json"
        pdoc = json.loads(ppath.read_text(encoding="utf-8"))
        pdoc["envelope"]["qualifies_production_release"] = True
        pdoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, pdoc["envelope"])
        ppath.write_text(json.dumps(pdoc), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_prod)["error_code"], "DishonestReleaseQualification")


def run_cli(args: list[str], canary: str) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    env["FOS_REL03_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-IB", str(CHECKER), *args],
        cwd=str(ROOT),
        capture_output=True,
        env=env,
        check=False,
        timeout=30,
    )
    ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    return proc.returncode, out, err, ms, (canary in out or canary in err)


def run_e2e(fos_image_bin: Path | None) -> int:
    run_id = f"rel03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL03_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    step = 0
    failed = False
    img_args = ["--fos-image-bin", str(fos_image_bin)] if fos_image_bin else []

    for attempt_idx in (1, 2):
        attempt = f"attempt-{attempt_idx}"
        tmp = Path(tempfile.mkdtemp(prefix=f"fos-rel03-e2e-{attempt_idx}-"))
        try:
            for case_id, unit in FROZEN_CASES:
                step += 1
                ok = False
                detail = "ok"
                payload: dict[str, Any] = {}
                ms = 0
                leaked = False

                if case_id == "fos-fyhu-clean-local-dsr-release-and-verify":
                    bdir = tmp / "clean"
                    rc1, out1, err1, m1, l1 = run_cli(
                        ["assemble", "--out", str(bdir), "--build-id", "dsr-clean-1", *img_args], canary
                    )
                    rc2, out2, err2, m2, l2 = run_cli(
                        ["verify", "--bundle", str(bdir), *img_args], canary
                    )
                    ms = m1 + m2
                    leaked = l1 or l2
                    if rc1 == 0 and rc2 == 0:
                        payload = json.loads(out2)
                        ok = payload.get("status") == "passed" and payload.get("published") is True
                    else:
                        detail = f"rc1={rc1} err1={err1} rc2={rc2} err2={err2}"

                elif case_id == "fos-fyhu-omitted-required-artifact-blocks-publication":
                    bdir = tmp / "omit"
                    rc1, out1, _, m1, l1 = run_cli(
                        ["assemble", "--out", str(bdir), "--build-id", "dsr-omit-1", "--omit", "hosted-plane-linux"],
                        canary,
                    )
                    rc2, out2, _, m2, l2 = run_cli(["verify", "--bundle", str(bdir)], canary)
                    ms = m1 + m2
                    leaked = l1 or l2
                    p1 = json.loads(out1)
                    p2 = json.loads(out2)
                    payload = p2
                    ok = (
                        rc1 == 1
                        and p1.get("published") is False
                        and rc2 == 1
                        and p2.get("error_code") == "MissingRequiredArtifact"
                        and "hosted-plane-linux" in p2.get("missing_artifacts", [])
                    )
                    if not ok:
                        detail = f"unexpected omit outcome rc1={rc1} p1={p1} rc2={rc2} p2={p2}"

                elif case_id == "fos-xbbp-cross-build-signature-paired-with-valid-checksum-rejected":
                    ba = tmp / "ba"
                    bb = tmp / "bb"
                    rc1, _, _, m1, l1 = run_cli(["assemble", "--out", str(ba), "--build-id", "dsr-A"], canary)
                    rc2, _, _, m2, l2 = run_cli(["assemble", "--out", str(bb), "--build-id", "dsr-B"], canary)
                    # Transplant build B's signature with build A's valid artifact checksum!
                    a_sha = rel03.sha256_file(ba / "fos-sdk.tar")
                    bw_b = json.loads((bb / "build_witness.json").read_text(encoding="utf-8"))
                    sig_b = json.loads((bb / "fos-sdk.tar.sig.json").read_text(encoding="utf-8"))
                    sig_b["sha256"] = a_sha
                    sig_b["signature"] = rel03.sign_artifact_record(
                        rel03.FIXTURE_DSR_SIGNING_KEY,
                        build_id=bw_b["build_id"],
                        candidate_digest=bw_b["candidate_digest"],
                        artifact_name="fos-sdk.tar",
                        artifact_sha256=a_sha,
                        build_witness_root=bw_b["build_witness_root"],
                    )
                    (ba / "fos-sdk.tar.sig.json").write_text(json.dumps(sig_b), encoding="utf-8")
                    rc3, out3, _, m3, l3 = run_cli(["verify", "--bundle", str(ba)], canary)
                    ms = m1 + m2 + m3
                    leaked = l1 or l2 or l3
                    payload = json.loads(out3)
                    ok = rc1 == 0 and rc2 == 0 and rc3 == 1 and payload.get("error_code") == "CrossBuildSignatureMismatch"
                    if not ok:
                        detail = f"cross-build sig not rejected rc3={rc3} p={payload}"

                elif case_id == "fos-xbbp-github-actions-provenance-rejected":
                    bdir = tmp / "gha"
                    rc1, out1, _, m1, l1 = run_cli(
                        ["assemble", "--out", str(bdir), "--build-id", "dsr-gha", "--provenance", "github-actions"],
                        canary,
                    )
                    rc2, out2, _, m2, l2 = run_cli(["verify", "--bundle", str(bdir)], canary)
                    ms = m1 + m2
                    leaked = l1 or l2
                    payload = json.loads(out2)
                    ok = rc1 == 1 and rc2 == 1 and payload.get("error_code") == "PolicyViolation"
                    if not ok:
                        detail = f"gha provenance not rejected rc1={rc1} rc2={rc2} p={payload}"

                elif case_id == "fos-xbbp-tampered-build-witness-provenance-rejected":
                    bdir = tmp / "bw-prov"
                    rc1, _, _, m1, l1 = run_cli(["assemble", "--out", str(bdir), "--build-id", "dsr-bw"], canary)
                    bw_path = bdir / "build_witness.json"
                    bw_doc = json.loads(bw_path.read_text(encoding="utf-8"))
                    bw_doc["provenance_tool"] = "github-actions"
                    bw_path.write_text(json.dumps(bw_doc), encoding="utf-8")
                    rc2, out2, _, m2, l2 = run_cli(["verify", "--bundle", str(bdir)], canary)
                    ms = m1 + m2
                    leaked = l1 or l2
                    payload = json.loads(out2)
                    ok = rc1 == 0 and rc2 == 1 and payload.get("error_code") == "PolicyViolation"
                    if not ok:
                        detail = f"tampered build_witness provenance not rejected rc1={rc1} rc2={rc2} p={payload}"

                elif case_id == "fos-xbbp-empty-qualification-table-rejected":
                    bdir = tmp / "qual-empty"
                    rc1, _, _, m1, l1 = run_cli(["assemble", "--out", str(bdir), "--build-id", "dsr-qe"], canary)
                    qpath = bdir / "qualification_table.json"
                    qdoc = json.loads(qpath.read_text(encoding="utf-8"))
                    qdoc["rows"] = []
                    qbytes = (json.dumps(qdoc, indent=2, sort_keys=True) + "\n").encode("utf-8")
                    qpath.write_bytes(qbytes)
                    mpath = bdir / "release_manifest.json"
                    mdoc = json.loads(mpath.read_text(encoding="utf-8"))
                    mdoc["envelope"]["evidence_files"]["qualification_table.json"] = rel03.sha256_bytes(qbytes)
                    mdoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, mdoc["envelope"])
                    mpath.write_text(json.dumps(mdoc), encoding="utf-8")
                    rc2, out2, _, m2, l2 = run_cli(["verify", "--bundle", str(bdir)], canary)
                    ms = m1 + m2
                    leaked = l1 or l2
                    payload = json.loads(out2)
                    ok = rc1 == 0 and rc2 == 1 and payload.get("error_code") == "IncompleteQualificationTable"
                    if not ok:
                        detail = f"empty qualification table not rejected rc1={rc1} rc2={rc2} p={payload}"

                elif case_id == "fos-uugx-missing-manifest-returns-did-not-run-exit2":
                    empty_dir = tmp / "empty"
                    empty_dir.mkdir()
                    rc, out, _, m1, l1 = run_cli(["verify", "--bundle", str(empty_dir)], canary)
                    ms = m1
                    leaked = l1
                    payload = json.loads(out)
                    ok = rc == 2 and payload.get("status") == "did-not-run"
                    if not ok:
                        detail = f"expected exit 2 did-not-run, got rc={rc} p={payload}"

                if leaked:
                    ok = False
                    detail = "canary leaked"
                if not ok:
                    failed = True

                events.append(
                    {
                        "run": run_id,
                        "attempt": attempt,
                        "step": step,
                        "unit": unit,
                        "case": case_id,
                        "status": "passed" if ok else "failed",
                        "detail": detail,
                        "elapsed_ms": ms,
                        "leaked_canary": leaked,
                        "fixture_digest": hashlib.sha256(
                            json.dumps(payload, sort_keys=True).encode("utf-8")
                        ).hexdigest()[:16],
                        "evidence_class": "Hosted",
                        "qualifies_production_release": False,
                        "replay_cmd": "python3 -IB scripts/test_rel03_e2e.py",
                    }
                )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    expected = {c for c, _ in FROZEN_CASES}
    counts: dict[str, Counter[str]] = {}
    for ev in events:
        counts.setdefault(ev["attempt"], Counter())[ev["case"]] += 1
    missing = [
        f"{att}:{cid}(count={counts.get(att, Counter()).get(cid, 0)})"
        for att in ("attempt-1", "attempt-2")
        for cid in sorted(expected)
        if counts.get(att, Counter()).get(cid, 0) != 1
    ]
    if missing:
        failed = True

    print(
        json.dumps(
            {
                "run": run_id,
                "status": "failed" if failed else "passed",
                "evidence_class": "Hosted",
                "qualifies_production_release": False,
                "fos_image_integrated": fos_image_bin is not None,
                "attempts": 2,
                "total_events": len(events),
                "missing": missing,
                "events": events,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.03 G2 unit + E2E harness")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--fos-image-bin", default=None)
    args = parser.parse_args()
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel03UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    bin_path = Path(args.fos_image_bin).resolve() if args.fos_image_bin else None
    return run_e2e(bin_path)


if __name__ == "__main__":
    sys.exit(main())
