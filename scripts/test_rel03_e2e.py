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
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import uuid
import zlib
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

    def _make_valid_gpt(self, path: Path, salt: bytes) -> Path:
        buf = bytearray(524_288)
        buf[510:512] = b"\x55\xaa"
        hdr = bytearray(92)
        hdr[0:8] = b"EFI PART"
        struct.pack_into("<I", hdr, 8, 0x00010000)
        struct.pack_into("<I", hdr, 12, 92)
        struct.pack_into("<Q", hdr, 24, 1)
        struct.pack_into("<Q", hdr, 32, 1023)
        struct.pack_into("<Q", hdr, 40, 34)
        struct.pack_into("<Q", hdr, 48, 990)
        hdr[56:72] = hashlib.sha256(salt).digest()[:16]
        struct.pack_into("<Q", hdr, 72, 2)
        struct.pack_into("<I", hdr, 80, 128)
        struct.pack_into("<I", hdr, 84, 128)
        crc = zlib.crc32(bytes(hdr)) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 16, crc)
        buf[512:512 + 92] = hdr
        buf[4096:4096 + len(salt)] = salt
        path.write_bytes(bytes(buf))
        return path

    def _make_valid_elf(self, path: Path, *, machine: int = 62, mode: int = 0o755) -> Path:
        buf = bytearray(8192)
        buf[0:4] = b"\x7fELF"
        buf[4] = 2  # ELFCLASS64
        buf[5] = 1  # ELFDATA2LSB
        buf[6] = 1
        struct.pack_into("<HH", buf, 16, 3, machine)  # ET_DYN
        struct.pack_into("<Q", buf, 24, 0x401000)  # e_entry
        struct.pack_into("<H", buf, 56, 2)  # e_phnum
        path.write_bytes(bytes(buf))
        os.chmod(path, mode)
        return path

    def _make_valid_macho(self, path: Path, *, mode: int = 0o755) -> Path:
        buf = bytearray(8192)
        struct.pack_into("<IIIII", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 4)  # MH_MAGIC_64, arm64, MH_EXECUTE, 4 cmds
        path.write_bytes(bytes(buf))
        os.chmod(path, mode)
        return path

    def _make_valid_sdk_tar(self, path: Path, *, bad_path: str | None = None) -> Path:
        src = self.tmp / f"sdk-src-{uuid.uuid4().hex[:6]}"
        (src / "crates" / "fos-sdk").mkdir(parents=True)
        (src / "sdk-manifest.json").write_text('{"schema":1,"sdk":"fos-sdk"}\n', encoding="utf-8")
        (src / "crates" / "fos-sdk" / "lib.rs").write_text("pub fn sdk_ready() -> bool { true }\n", encoding="utf-8")
        with tarfile.open(path, "w:") as tf:
            tf.add(src / "sdk-manifest.json", arcname="sdk-manifest.json")
            tf.add(src / "crates" / "fos-sdk" / "lib.rs", arcname=bad_path or "crates/fos-sdk/lib.rs")
        return path

    def _candidate_fixture_inputs(self) -> tuple[str, str, dict[str, Any], dict[str, Any], dict[str, Path]]:
        commit = "a" * 40
        tree = "b" * 40
        stage = self.tmp / f"cand-inputs-{uuid.uuid4().hex[:6]}"
        stage.mkdir()
        inputs = {
            "guest-x86_64.img": {
                "path": self._make_valid_gpt(stage / "guest-x86_64.img", b"x86_64-guest"),
                "source_commit": commit, "source_tree": tree,
                "producer_receipt_sha256": rel03.sha256_bytes(b"rcpt-x86"),
            },
            "guest-aarch64.img": {
                "path": self._make_valid_gpt(stage / "guest-aarch64.img", b"aarch64-guest"),
                "source_commit": commit, "source_tree": tree,
                "producer_receipt_sha256": rel03.sha256_bytes(b"rcpt-arm"),
            },
            "installer.img": {
                "path": self._make_valid_gpt(stage / "installer.img", b"installer-gpt"),
                "source_commit": commit, "source_tree": tree,
                "producer_receipt_sha256": rel03.sha256_bytes(b"rcpt-inst"),
            },
            "hosted-plane-linux": {
                "path": self._make_valid_elf(stage / "hosted-plane-linux"),
                "source_commit": commit, "source_tree": tree,
                "producer_receipt_sha256": rel03.sha256_bytes(b"rcpt-linux"),
            },
            "hosted-plane-macos": {
                "path": self._make_valid_macho(stage / "hosted-plane-macos"),
                "source_commit": commit, "source_tree": tree,
                "producer_receipt_sha256": rel03.sha256_bytes(b"rcpt-macos"),
            },
            "fos-sdk.tar": {
                "path": self._make_valid_sdk_tar(stage / "fos-sdk.tar"),
                "source_commit": commit, "source_tree": tree,
                "producer_receipt_sha256": rel03.sha256_bytes(b"rcpt-sdk"),
            },
        }
        c_census = stage / "c_census.toml"
        c_census.write_text(
            f'schema = 1\nmeasured = true\nsource_tree = "{tree}"\nlinked_c_units = []\n',
            encoding="utf-8",
        )
        ledgers = {
            "constellation.lock": ROOT / "constellation.lock",
            "Cargo.lock": ROOT / "Cargo.lock",
            "unsafe_ledger.toml": ROOT / "registries/unsafe_ledger.toml",
            "unsafe-crates.toml": ROOT / "registries/unsafe-crates.toml",
            "c_census.toml": c_census,
        }
        dsr_inv = {
            "tool": "dsr-local",
            "command": "dsr build --local --nonpublishing",
            "mode": "local-nonpublishing",
            "no_github_actions": True,
            "public_publish": False,
            "external_upload": False,
            "device_writes": False,
        }
        return commit, tree, dsr_inv, inputs, ledgers

    def test_fos_mirt9_candidate_contract_unsigned_signed_and_unavailable_producer(self) -> None:
        commit, tree, dsr_inv, inputs, ledgers = self._candidate_fixture_inputs()
        tc = {"rustc": "rustc 1.90.0-nightly", "host": "aarch64-apple-darwin"}
        targets = ["x86_64-unknown-uefi", "aarch64-unknown-uefi", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]

        # 1. All 6 real payloads with unavailable signing boundary -> verifies cleanly with
        #    local=True, signed=False, published=False, qualified_g2=False, qualified_production_release=False!
        out_u = self.tmp / "cand-unsigned"
        asm_u = rel03.assemble_candidate_release(
            out_u, build_id="dsr-cand-unsigned", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, signing_boundary="unavailable",
        )
        self.assertEqual(asm_u["status"], "passed")
        self.assertTrue(asm_u["local"])
        self.assertFalse(asm_u["signed"])
        self.assertEqual(asm_u["signing_status"], "did not run")
        self.assertFalse(asm_u["published"])
        self.assertFalse(asm_u["qualified_g2"])
        self.assertFalse(asm_u["qualified_production_release"])
        ver_u = rel03.verify_candidate_release(out_u)
        self.assertEqual(ver_u["status"], "passed")
        self.assertFalse(ver_u["signed"])
        self.assertFalse(ver_u["published"])
        self.assertFalse(ver_u["qualified_production_release"])

        # 2. Separate non-fixture authorized signer verifies commitment + detached attestation cleanly,
        #    while STILL keeping local nonpublishing published=False and qualified_production_release=False!
        auth_key = b"FOS-TEST-AUTHORIZED-NON-FIXTURE-SIGNER-KEY-V2"
        out_s = self.tmp / "cand-signed"
        asm_s = rel03.assemble_candidate_release(
            out_s, build_id="dsr-cand-signed", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, signing_boundary="authorized", signing_key=auth_key,
        )
        self.assertEqual(asm_s["status"], "passed")
        self.assertTrue(asm_s["signed"])
        self.assertFalse(asm_s["published"])
        self.assertFalse(asm_s["qualified_production_release"])
        ver_s = rel03.verify_candidate_release(out_s, signing_key=auth_key)
        self.assertEqual(ver_s["status"], "passed")
        self.assertTrue(ver_s["signed"])
        self.assertFalse(ver_s["published"])

        # 3. Unavailable producer -> explicitly named in unrun_producers and status=did-not-run!
        partial_inputs = dict(inputs)
        partial_inputs["hosted-plane-linux"] = {"available": False}
        out_p = self.tmp / "cand-partial"
        asm_p = rel03.assemble_candidate_release(
            out_p, build_id="dsr-cand-partial", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=partial_inputs, ledger_paths=ledgers, signing_boundary="unavailable",
        )
        self.assertEqual(asm_p["status"], "did-not-run")
        self.assertEqual(asm_p["unrun_producers"], ["hosted-plane-linux"])
        self.assertFalse(asm_p["published"])
        ver_p = rel03.verify_candidate_release(out_p)
        self.assertEqual(ver_p["status"], "did-not-run")
        self.assertEqual(ver_p["unrun_producers"], ["hosted-plane-linux"])

    def test_fos_mirt9_rejects_text_fixtures_swaps_links_permissions_extra_files_and_placeholders(self) -> None:
        commit, tree, dsr_inv, inputs, ledgers = self._candidate_fixture_inputs()
        tc = {"rustc": "rustc 1.90.0-nightly", "host": "aarch64-apple-darwin"}
        targets = ["x86_64-unknown-uefi", "aarch64-unknown-uefi", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]

        # 1. 161-byte text fixture masquerading as installer.img or hosted-plane-linux -> rejected!
        bad_text = self.tmp / "fake-fixture.bin"
        bad_text.write_bytes(b"FRANKENOS-DSR-ARTIFACT-V1\nname=installer.img\n" + b"x" * 120)
        os.chmod(bad_text, 0o755)
        inp_txt = {k: dict(v) for k, v in inputs.items()}
        inp_txt["installer.img"]["path"] = bad_text
        res_txt = rel03.assemble_candidate_release(
            self.tmp / "bad-txt", build_id="dsr-b1", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inp_txt, ledger_paths=ledgers,
        )
        self.assertEqual(res_txt["status"], "failed")
        self.assertEqual(res_txt["failures"][0]["error_code"], "InvalidArtifactFormat")

        # 2. Target swap: Linux ELF placed in hosted-plane-macos slot -> rejected!
        inp_swap = {k: dict(v) for k, v in inputs.items()}
        elf_copy = self.tmp / "elf-as-macos"
        elf_copy.write_bytes(Path(inputs["hosted-plane-linux"]["path"]).read_bytes())
        os.chmod(elf_copy, 0o755)
        inp_swap["hosted-plane-macos"]["path"] = elf_copy
        res_swap = rel03.assemble_candidate_release(
            self.tmp / "bad-swap", build_id="dsr-b2", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inp_swap, ledger_paths=ledgers,
        )
        self.assertEqual(res_swap["status"], "failed")
        self.assertEqual(res_swap["failures"][0]["error_code"], "InvalidArtifactFormat")

        # 3. Duplicate guest bytes copied into installer.img -> DuplicateArtifactDigest!
        inp_dup = {k: dict(v) for k, v in inputs.items()}
        dup_img = self.tmp / "dup-installer.img"
        dup_img.write_bytes(Path(inputs["guest-x86_64.img"]["path"]).read_bytes())
        inp_dup["installer.img"]["path"] = dup_img
        res_dup = rel03.assemble_candidate_release(
            self.tmp / "bad-dup", build_id="dsr-b3", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inp_dup, ledger_paths=ledgers,
        )
        self.assertEqual(res_dup["status"], "failed")
        self.assertEqual(res_dup["failures"][0]["error_code"], "DuplicateArtifactDigest")

        # 4. Missing executable permission bit on hosted-plane-linux -> rejected!
        inp_perm = {k: dict(v) for k, v in inputs.items()}
        non_exec = self._make_valid_elf(self.tmp / "non-exec-linux", mode=0o644)
        inp_perm["hosted-plane-linux"]["path"] = non_exec
        res_perm = rel03.assemble_candidate_release(
            self.tmp / "bad-perm", build_id="dsr-b4", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inp_perm, ledger_paths=ledgers,
        )
        self.assertEqual(res_perm["status"], "failed")
        self.assertEqual(res_perm["failures"][0]["error_code"], "InvalidArtifactFormat")

        # 5. Path traversal inside fos-sdk.tar -> rejected!
        inp_tar = {k: dict(v) for k, v in inputs.items()}
        inp_tar["fos-sdk.tar"]["path"] = self._make_valid_sdk_tar(self.tmp / "bad-sdk.tar", bad_path="../escape.rs")
        res_tar = rel03.assemble_candidate_release(
            self.tmp / "bad-tar", build_id="dsr-b5", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inp_tar, ledger_paths=ledgers,
        )
        self.assertEqual(res_tar["status"], "failed")
        self.assertEqual(res_tar["failures"][0]["error_code"], "InvalidArtifactFormat")

        # 6. Mixed-build source_tree on one artifact -> MixedBuildSourceMismatch!
        inp_mix = {k: dict(v) for k, v in inputs.items()}
        inp_mix["fos-sdk.tar"]["source_tree"] = "c" * 40
        res_mix = rel03.assemble_candidate_release(
            self.tmp / "bad-mix", build_id="dsr-b6", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inp_mix, ledger_paths=ledgers,
        )
        self.assertEqual(res_mix["status"], "failed")
        self.assertEqual(res_mix["failures"][0]["error_code"], "MixedBuildSourceMismatch")

        # 7. Placeholder 61-byte c_census.toml -> InvalidOrPlaceholderLedger!
        bad_census = self.tmp / "fixture-census.toml"
        bad_census.write_text("# C census snapshot (fixture)\nschema = 1\nlinked_c_units = []\n", encoding="utf-8")
        res_cen = rel03.assemble_candidate_release(
            self.tmp / "bad-cen", build_id="dsr-b7", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=dict(ledgers, **{"c_census.toml": bad_census}),
        )
        self.assertEqual(res_cen["status"], "failed")
        self.assertEqual(res_cen["error_code"], "InvalidOrPlaceholderLedger")

        # 8. Fixture signer forbidden for candidate bundle + unexpected file in verified bundle rejected!
        res_fix = rel03.assemble_candidate_release(
            self.tmp / "bad-fix", build_id="dsr-b8", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers,
            signing_boundary="fixture", signing_key=rel03.FIXTURE_DSR_SIGNING_KEY,
        )
        self.assertEqual(res_fix["status"], "failed")
        self.assertEqual(res_fix["error_code"], "FixtureSignerForbiddenForCandidate")

        out_extra = self.tmp / "cand-extra-file"
        rel03.assemble_candidate_release(
            out_extra, build_id="dsr-b9", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers,
        )
        (out_extra / "rogue-extra.bin").write_bytes(b"rogue")
        ver_extra = rel03.verify_candidate_release(out_extra)
        self.assertEqual(ver_extra["status"], "failed")
        self.assertEqual(ver_extra["error_code"], "UnexpectedBundleFiles")

        # 9. GitHub Actions or copied tool name in dsr_invocation -> PolicyViolation!
        bad_inv = dict(dsr_inv, tool="dsr-github-actions")
        res_gha = rel03.assemble_candidate_release(
            self.tmp / "bad-gha", build_id="dsr-b10", source_commit=commit, source_tree=tree,
            dsr_invocation=bad_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers,
        )
        self.assertEqual(res_gha["status"], "failed")
        self.assertEqual(res_gha["error_code"], "PolicyViolation")

        # 10. Commitment/attestation conflation and CLI verify-candidate exit codes (0, 2, 1)!
        out_conf = self.tmp / "cand-conflate"
        rel03.assemble_candidate_release(
            out_conf, build_id="dsr-b11", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers,
        )
        rc_ok, _, _, _, _ = run_cli(["verify-candidate", "--bundle", str(out_conf)], "CANARY")
        self.assertEqual(rc_ok, 0)
        rc_miss, _, _, _, _ = run_cli(["verify-candidate", "--bundle", str(self.tmp / "does-not-exist")], "CANARY")
        self.assertEqual(rc_miss, 2)
        pc_path = out_conf / "payload_commitment.json"
        pc_doc = json.loads(pc_path.read_text(encoding="utf-8"))
        pc_doc["signature"] = "smuggled-attestation"
        pc_path.write_text(json.dumps(pc_doc, indent=2, sort_keys=True), encoding="utf-8")
        ver_conf = rel03.verify_candidate_release(out_conf)
        self.assertEqual(ver_conf["status"], "failed")
        self.assertEqual(ver_conf["error_code"], "CommitmentAttestationConflation")
        rc_fail, _, _, _, _ = run_cli(["verify-candidate", "--bundle", str(out_conf)], "CANARY")
        self.assertEqual(rc_fail, 1)

    def test_fos_mirt9_1e6x4_consumer_binding_rotation_relocation_and_interruption(self) -> None:
        src_commit, src_tree, dsr_inv, artifacts, ledgers = self._candidate_fixture_inputs()
        out_dir = self.tmp / "c1e6x4-bundle"
        asm = rel03.assemble_candidate_release(
            out_dir,
            build_id="dsr-cand-consumer-1",
            source_commit=src_commit,
            source_tree=src_tree,
            dsr_invocation=dsr_inv,
            toolchain={"rustc": "rustc 1.90.0-nightly", "host": "aarch64-apple-darwin"},
            targets=["x86_64-unknown-uefi", "aarch64-unknown-uefi", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            features=["default"],
            artifact_inputs=artifacts,
            ledger_paths=ledgers,
            signing_boundary="unavailable",
        )
        self.assertEqual(asm["status"], "passed", asm)

        def make_receipts(bdir: Path) -> list[dict[str, Any]]:
            rcpts = []
            for role in rel03.REQUIRED_ARTIFACTS:
                spec = rel03.CANDIDATE_CONSUMER_SPECS[role]
                ap = (bdir / role).resolve()
                rcpts.append({
                    "role": role,
                    "platform": spec["platform"],
                    "consumer_kind": spec["consumer_kind"],
                    "build_id": "dsr-cand-consumer-1",
                    "source_commit": src_commit,
                    "source_tree": src_tree,
                    "consumed_path": str(ap),
                    "observed_sha256": rel03.sha256_file(ap),
                    "status": "passed",
                })
            return rcpts

        # 1. Clean 6-role independent consumer verification passes (still unsigned -> qualified_g2=False, published=False).
        clean_rcpts = make_receipts(out_dir)
        res_ok = rel03.verify_candidate_consumers(out_dir, clean_rcpts)
        self.assertEqual(res_ok["status"], "passed", res_ok)
        self.assertEqual(len(res_ok["verified_consumers"]), 6)
        self.assertEqual(len(res_ok["deliverable_rows"]), 6)
        self.assertFalse(res_ok["published"])
        self.assertFalse(res_ok["qualified_production_release"])

        # 2. Rotate TWO consumer-to-artifact bindings while keeping total inventory & all individual digests valid!
        rotated = json.loads(json.dumps(clean_rcpts))
        rotated[0]["observed_sha256"], rotated[1]["observed_sha256"] = rotated[1]["observed_sha256"], rotated[0]["observed_sha256"]
        res_rot = rel03.verify_candidate_consumers(out_dir, rotated)
        self.assertEqual(res_rot["status"], "failed")
        self.assertEqual(res_rot["error_code"], "ConsumerBindingMismatch")
        self.assertEqual(res_rot["first_mismatch"]["role"], "guest-x86_64.img")
        self.assertFalse(res_rot["signed"])

        # 3. Equivalent role from an older build rejected cleanly naming the role!
        older = json.loads(json.dumps(clean_rcpts))
        older[3]["build_id"] = "dsr-cand-older-0"
        res_old = rel03.verify_candidate_consumers(out_dir, older)
        self.assertEqual(res_old["status"], "failed")
        self.assertEqual(res_old["error_code"], "OlderBuildConsumerReceipt")
        self.assertEqual(res_old["first_mismatch"]["role"], "hosted-plane-linux")

        # 4. Relocate the ENTIRE unchanged candidate to a brand-new empty directory:
        #    - receipts still pointing to the old build dir (or $PATH) MUST fail closed!
        #    - fresh receipts rooted in the relocated dir pass cleanly!
        reloc_dir = self.tmp / "c1e6x4-relocated-empty" / "candidate"
        shutil.copytree(out_dir, reloc_dir)
        res_stale_path = rel03.verify_candidate_consumers(reloc_dir, clean_rcpts)
        self.assertEqual(res_stale_path["status"], "failed")
        self.assertEqual(res_stale_path["error_code"], "ConsumerPathOutsideBundle")
        res_reloc_ok = rel03.verify_candidate_consumers(reloc_dir, make_receipts(reloc_dir))
        self.assertEqual(res_reloc_ok["status"], "passed", res_reloc_ok)

        # 5. Per-platform unavailability yields did-not-run (exit 2), separate from proven failure;
        #    a later successful artifact NEVER erases an earlier failed consumer!
        unavail = json.loads(json.dumps(clean_rcpts))
        unavail[4]["status"] = "did-not-run"
        unavail[4]["reason"] = "macos_host_unavailable"
        res_unavail = rel03.verify_candidate_consumers(out_dir, unavail)
        self.assertEqual(res_unavail["status"], "did-not-run")
        self.assertEqual(res_unavail["unavailable_consumers"], ["hosted-plane-macos"])
        self.assertEqual(res_unavail["failed_consumers"], [])

        failed_plus_later_pass = json.loads(json.dumps(unavail))
        failed_plus_later_pass[0]["status"] = "failed"
        failed_plus_later_pass[0]["reason"] = "qemu_boot_trap_failed"
        res_fdom = rel03.verify_candidate_consumers(out_dir, failed_plus_later_pass)
        self.assertEqual(res_fdom["status"], "failed")
        self.assertEqual(res_fdom["failed_consumers"], ["guest-x86_64.img"])
        self.assertEqual(res_fdom["unavailable_consumers"], ["hosted-plane-macos"])
        self.assertFalse(res_fdom["qualified_g2"])

        # 6. CLI verify-candidate --consumers returns exit 0 / 2 / 1 truthfully!
        c_ok_p = self.tmp / "c_ok.json"
        c_un_p = self.tmp / "c_un.json"
        c_bad_p = self.tmp / "c_bad.json"
        c_ok_p.write_text(json.dumps(clean_rcpts), encoding="utf-8")
        c_un_p.write_text(json.dumps(unavail), encoding="utf-8")
        c_bad_p.write_text(json.dumps(rotated), encoding="utf-8")
        for cfile, exp_rc in ((c_ok_p, 0), (c_un_p, 2), (c_bad_p, 1)):
            rc, out_s, err_s, _, _ = run_cli(["verify-candidate", "--bundle", str(out_dir), "--consumers", str(cfile)], "CANARY")
            self.assertEqual(rc, exp_rc, out_s + err_s)

        # 7. Interrupted assembly marker isolates partial candidate (never passes or signs)!
        interrupted_dir = self.tmp / "c1e6x4-interrupted"
        shutil.copytree(out_dir, interrupted_dir)
        (interrupted_dir / ".assembling.in_progress").write_text("interrupted\n", encoding="utf-8")
        res_int = rel03.verify_candidate_consumers(interrupted_dir, make_receipts(interrupted_dir))
        self.assertEqual(res_int["status"], "failed")
        self.assertEqual(res_int["error_code"], "InterruptedCandidateAssembly")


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
