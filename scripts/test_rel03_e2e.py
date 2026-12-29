#!/usr/bin/env python3
"""REL.03 G2 unit + two-attempt integrated E2E harness (`fos-d7iry`: `fos-fyhu`, `fos-xbbp`, `fos-uugx`).

Invocation:
  python3 -IB scripts/test_rel03_e2e.py --unit
  python3 -IB scripts/test_rel03_e2e.py --sdk NEW_DIRECTORY --source-commit COMMIT
  python3 -IB scripts/test_rel03_e2e.py [--fos-image-bin PATH]
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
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


def _parse_strict_json(text: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant {token!r}")

    return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)


def _contains_in_json(obj: Any, needle: str) -> bool:
    if isinstance(obj, str):
        return needle in obj
    if isinstance(obj, list):
        return any(_contains_in_json(item, needle) for item in obj)
    if isinstance(obj, dict):
        return any(_contains_in_json(k, needle) or _contains_in_json(v, needle) for k, v in obj.items())
    return False


def _canary_leaked(text: str, canary: str) -> bool:
    if canary in text:
        return True
    try:
        decoded = _parse_strict_json(text)
    except (ValueError, RecursionError):
        return False
    return _contains_in_json(decoded, canary)


def _normalize_tmp_for_digest(value: Any, tmp_str: str) -> Any:
    if isinstance(value, str):
        return value.replace(tmp_str, "<TMP>")
    if isinstance(value, list):
        return [_normalize_tmp_for_digest(v, tmp_str) for v in value]
    if isinstance(value, dict):
        return {k: _normalize_tmp_for_digest(v, tmp_str) for k, v in value.items()}
    return value


class Rel03UnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="fos-rel03-unit-", dir=os.getenv("BIG_SCRATCH") or None))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_release_record(
        self,
        arch: str,
        *,
        opt_level: str = "3",
        codegen_units: str = "1",
        remap_path_prefix: str = "/src=/fos",
        lto: str = "fat",
        link_args: str = "/DEBUG:NONE",
        source_dir: str = "/work/crates/frame/fos-boot",
        efi_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        target = f"{arch}-unknown-uefi"
        esp_path = "EFI/BOOT/BOOTX64.EFI" if arch == "x86_64" else "EFI/BOOT/BOOTAA64.EFI"
        efi_sha = (
            rel03.sha256_bytes(efi_bytes)
            if efi_bytes is not None
            else rel03.sha256_bytes(f"efi-kernel-{arch}".encode("utf-8"))
        )
        efi_len = len(efi_bytes) if efi_bytes is not None else 4096
        return {
            "schema": 1,
            "status": "passed",
            "command": "build",
            "mode": "release",
            "arch": arch,
            "target": target,
            "kernel": {
                "role": "efi_kernel",
                "esp_path": esp_path,
                "sha256": efi_sha,
                "bytes": efi_len,
                "esp_a_sha256": rel03.sha256_bytes(f"esp-a-{arch}".encode("utf-8")),
                "esp_b_sha256": rel03.sha256_bytes(f"esp-b-{arch}".encode("utf-8")),
                "readback_verified": True,
            },
            "slot_elf": {
                "sha256": rel03.sha256_bytes(f"slot-placeholder-{arch}".encode("utf-8")),
                "executed": False,
                "status": "placeholder_not_started",
            },
            "compiler_settings": {
                "source": "cargo_build_verbose_rustc",
                "build_log_sha256": rel03.sha256_bytes(
                    f"{target}:{opt_level}:{codegen_units}:{remap_path_prefix}:{lto}:{link_args}:{source_dir}".encode("utf-8")
                ),
                "crate_name": "fos_boot",
                "rustc_lines_total": 3,
                "fos_boot_rustc_lines": 2,
                "target": target,
                "opt_level": opt_level,
                "codegen_units": codegen_units,
                "remap_path_prefix": remap_path_prefix,
                "lto": lto,
                "link_args": link_args,
                "source_dir": source_dir,
            },
        }

    def _make_test_pe32_plus_efi(self, arch: str, rdata_payload: bytes) -> bytes:
        machine = 0x8664 if arch == "x86_64" else 0xAA64
        pe_off = 0x80
        opt_size = 240
        sec_off = pe_off + 24 + opt_size
        text_off, text_size = 0x200, 0x200
        rdata_off, rdata_size = 0x400, 0x200
        buf = bytearray(rdata_off + rdata_size)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, pe_off)
        buf[pe_off:pe_off + 4] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", buf, pe_off + 4, machine, 2, 0, 0, 0, opt_size, 0x0022)
        struct.pack_into("<H", buf, pe_off + 24, 0x020B)
        struct.pack_into("<H", buf, pe_off + 24 + 68, 10)
        buf[sec_off:sec_off + 8] = b".text\0\0\0"
        struct.pack_into("<IIII", buf, sec_off + 8, text_size, 0x1000, text_size, text_off)
        buf[sec_off + 40:sec_off + 48] = b".rdata\0\0"
        struct.pack_into("<IIII", buf, sec_off + 48, rdata_size, 0x2000, rdata_size, rdata_off)
        buf[text_off:text_off + 8] = b"TEXTBODY"
        buf[rdata_off:rdata_off + len(rdata_payload)] = rdata_payload
        return bytes(buf)

    def _default_release_records(self, **overrides: Any) -> dict[str, dict[str, Any]]:
        return {
            "guest-x86_64.img": self._make_release_record("x86_64", **overrides),
            "guest-aarch64.img": self._make_release_record("aarch64", **overrides),
        }

    def test_clean_dsr_release_assembles_and_verifies(self) -> None:
        bundle = self.tmp / "clean"
        recs = self._default_release_records()
        asm = rel03.assemble_dsr_release(
            bundle, build_id="dsr-2026-001", source_commit="abc123", release_records=recs
        )
        self.assertEqual(asm["status"], "passed")
        self.assertTrue(asm["fixture_complete"])
        self.assertFalse(asm["published"])
        self.assertFalse(asm["qualified_g2"])
        ver = rel03.verify_dsr_release(bundle, release_records=recs)
        self.assertEqual(ver["status"], "passed")
        self.assertEqual(ver["missing_artifacts"], [])
        self.assertEqual(ver["verified_artifacts"], list(rel03.REQUIRED_ARTIFACTS))
        self.assertEqual(ver["compiler_settings"]["guest-x86_64.img"]["codegen_units"], "1")
        self.assertEqual(ver["compiler_settings"]["guest-aarch64.img"]["remap_path_prefix"], "/src=/fos")
        self.assertTrue(ver["fixture_complete"])
        self.assertFalse(ver["published"])
        self.assertFalse(ver["qualified_g2"])
        path = bundle / "release_manifest.json"
        doc = json.loads(path.read_text())
        doc["envelope"]["published"] = True
        doc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, doc["envelope"])
        path.write_text(json.dumps(doc))
        self.assertEqual(rel03.verify_dsr_release(bundle)["error_code"], "DishonestReleaseQualification")

    def test_fos_fyhu_omit_required_artifact_blocks_publication_and_retains_missing(self) -> None:
        bundle = self.tmp / "omitted"
        asm = rel03.assemble_dsr_release(
            bundle,
            build_id="dsr-2026-002",
            source_commit="abc123",
            omit_artifacts=("installer.img",),
            release_records=self._default_release_records(),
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
        recs = self._default_release_records()
        rel03.assemble_dsr_release(b1, build_id="dsr-build-A", source_commit="abc123", release_records=recs)
        rel03.assemble_dsr_release(b2, build_id="dsr-build-B", source_commit="abc123", release_records=recs)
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
            release_records=self._default_release_records(),
        )
        self.assertEqual(asm["status"], "failed")
        self.assertFalse(asm["published"])
        ver = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver["status"], "failed")
        self.assertEqual(ver["error_code"], "PolicyViolation")

    def test_tampered_build_witness_provenance_and_leaves_rejected(self) -> None:
        bundle = self.tmp / "bw-tamper"
        rel03.assemble_dsr_release(
            bundle, build_id="dsr-bw", source_commit="abc123", release_records=self._default_release_records()
        )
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
        recs = self._default_release_records()
        rel03.assemble_dsr_release(bundle, build_id="dsr-ev", source_commit="abc123", release_records=recs)
        (bundle / "constellation.lock").write_bytes(b"tampered-lock\n")
        ver = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver["status"], "failed")
        self.assertEqual(ver["error_code"], "EvidenceFileDigestMismatch")

        bundle2 = self.tmp / "qual-empty"
        rel03.assemble_dsr_release(bundle2, build_id="dsr-q", source_commit="abc123", release_records=recs)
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
        recs = self._default_release_records()
        bundle = self.tmp / "bad-json"
        rel03.assemble_dsr_release(bundle, build_id="dsr-j", source_commit="abc123", release_records=recs)
        (bundle / "release_manifest.json").write_text("{truncated", encoding="utf-8")
        ver = rel03.verify_dsr_release(bundle)
        self.assertEqual(ver["status"], "failed")
        self.assertEqual(ver["error_code"], "MalformedManifest")

        # Missing required manifest fields fail closed instead of raising KeyError.
        bundle_missing = self.tmp / "missing-field"
        rel03.assemble_dsr_release(bundle_missing, build_id="dsr-mf", source_commit="abc123", release_records=recs)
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
        rel03.assemble_dsr_release(bundle_extra, build_id="dsr-ex", source_commit="abc123", release_records=recs)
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
        rel03.assemble_dsr_release(bundle_sha, build_id="dsr-sha", source_commit="abc123", release_records=recs)
        spath = bundle_sha / "fos-sdk.tar.sha256"
        spath.write_text(spath.read_text(encoding="utf-8").strip() + " extra\n", encoding="utf-8")
        ver_sha = rel03.verify_dsr_release(bundle_sha)
        self.assertEqual(ver_sha["status"], "failed")
        self.assertEqual(ver_sha["error_code"], "ChecksumMismatch")

        # Non-ASCII signature fails closed instead of crashing hmac.compare_digest.
        bundle_uni = self.tmp / "uni-sig"
        rel03.assemble_dsr_release(bundle_uni, build_id="dsr-uni", source_commit="abc123", release_records=recs)
        upath = bundle_uni / "release_manifest.json"
        udoc = json.loads(upath.read_text(encoding="utf-8"))
        udoc["signature"] = "é" * 64
        upath.write_text(json.dumps(udoc), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_uni)["error_code"], "BundleSignatureInvalid")

        # Null provenance_tool fails closed as PolicyViolation instead of coercing to "none".
        bundle_np = self.tmp / "null-prov"
        rel03.assemble_dsr_release(bundle_np, build_id="dsr-np", source_commit="abc123", release_records=recs)
        npath = bundle_np / "release_manifest.json"
        ndoc = json.loads(npath.read_text(encoding="utf-8"))
        ndoc["envelope"]["provenance_tool"] = None
        ndoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, ndoc["envelope"])
        npath.write_text(json.dumps(ndoc), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_np)["error_code"], "PolicyViolation")

        # Duplicate qualification criteria cannot shadow an earlier did-not-run row.
        bundle_dup = self.tmp / "dup-qual"
        rel03.assemble_dsr_release(bundle_dup, build_id="dsr-dup", source_commit="abc123", release_records=recs)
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
        rel03.assemble_dsr_release(bundle_dupkey, build_id="dsr-dk", source_commit="abc123", release_records=recs)
        (bundle_dupkey / "release_manifest.json").write_text('{"envelope":{},"envelope":{},"signature":"x"}', encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_dupkey)["error_code"], "MalformedManifest")

        bundle_sym = self.tmp / "sym-art"
        rel03.assemble_dsr_release(bundle_sym, build_id="dsr-sym", source_commit="abc123", release_records=recs)
        ext_target = self.tmp / "external-payload"
        ext_target.write_bytes((bundle_sym / "fos-sdk.tar").read_bytes())
        (bundle_sym / "fos-sdk.tar").unlink()
        (bundle_sym / "fos-sdk.tar").symlink_to(ext_target)
        self.assertEqual(rel03.verify_dsr_release(bundle_sym)["error_code"], "SymlinkNotPermitted")

        bundle_ml = self.tmp / "multiline-sha"
        rel03.assemble_dsr_release(bundle_ml, build_id="dsr-ml", source_commit="abc123", release_records=recs)
        sha_hex = rel03.sha256_file(bundle_ml / "fos-sdk.tar")
        (bundle_ml / "fos-sdk.tar.sha256").write_text(f"{sha_hex}\nfos-sdk.tar\n", encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_ml)["error_code"], "ChecksumMismatch")

        bundle_ev = self.tmp / "extra-ev"
        rel03.assemble_dsr_release(bundle_ev, build_id="dsr-eev", source_commit="abc123", release_records=recs)
        evpath = bundle_ev / "release_manifest.json"
        evdoc = json.loads(evpath.read_text(encoding="utf-8"))
        evdoc["envelope"]["evidence_files"]["rogue.toml"] = "0" * 64
        evdoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, evdoc["envelope"])
        evpath.write_text(json.dumps(evdoc), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_ev)["error_code"], "UnexpectedEvidenceEntry")

        bundle_prod = self.tmp / "dishonest-prod"
        rel03.assemble_dsr_release(bundle_prod, build_id="dsr-prod", source_commit="abc123", release_records=recs)
        ppath = bundle_prod / "release_manifest.json"
        pdoc = json.loads(ppath.read_text(encoding="utf-8"))
        pdoc["envelope"]["qualifies_production_release"] = True
        pdoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, pdoc["envelope"])
        ppath.write_text(json.dumps(pdoc), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(bundle_prod)["error_code"], "DishonestReleaseQualification")

    def test_fos_xfzvr_compiler_settings_from_release_record_fail_when_missing_unset_or_changed(self) -> None:
        # 1. Hardcoded EXPECTED_BUILD_WITNESS_ENV constant must no longer exist.
        self.assertFalse(hasattr(rel03, "EXPECTED_BUILD_WITNESS_ENV"))

        # 2. Omitting release_records fails closed in both fixture and candidate assembly.
        asm_no_rec = rel03.assemble_dsr_release(
            self.tmp / "no-rec", build_id="dsr-norec", source_commit="abc123", release_records=None
        )
        self.assertEqual(asm_no_rec["status"], "failed")
        self.assertEqual(asm_no_rec["error_code"], "MissingCompilerSettings")

        commit, tree, dsr_inv, inputs, ledgers = self._candidate_fixture_inputs()
        tc = {"rustc": "rustc 1.90.0-nightly", "host": "aarch64-apple-darwin"}
        targets = ["x86_64-unknown-uefi", "aarch64-unknown-uefi", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]
        cand_no_rec = rel03.assemble_candidate_release(
            self.tmp / "cand-no-rec", build_id="dsr-cnorec", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, release_records=None,
        )
        self.assertEqual(cand_no_rec["status"], "failed")
        self.assertEqual(cand_no_rec["error_code"], "MissingCompilerSettings")

        # 3. Record with empty/missing compiler_settings fails closed.
        bad_empty = self._default_release_records()
        del bad_empty["guest-x86_64.img"]["compiler_settings"]
        asm_empty = rel03.assemble_dsr_release(
            self.tmp / "empty-cs", build_id="dsr-ecs", source_commit="abc123", release_records=bad_empty
        )
        self.assertEqual(asm_empty["status"], "failed")
        self.assertEqual(asm_empty["error_code"], "MissingCompilerSettings")

        # 4. Release record with an unset required setting ("not set") or wrong codegen_units fails
        #    and reports the exact observed settings found.
        for label, overrides, bad_field in (
            ("cgu-not-set", {"codegen_units": "not set"}, "codegen_units"),
            ("cgu-16", {"codegen_units": "16"}, "codegen_units"),
            ("remap-not-set", {"remap_path_prefix": "not set"}, "remap_path_prefix"),
            ("opt-not-set", {"opt_level": "not set"}, "opt_level"),
            ("debug-none-missing", {"link_args": "not set"}, "link_args"),
            ("debug-none-wrong", {"link_args": "/BREPRO"}, "link_args"),
        ):
            recs_bad = self._default_release_records(**overrides)
            bdir = self.tmp / f"noncompliant-{label}"
            asm_nc = rel03.assemble_dsr_release(
                bdir, build_id=f"dsr-{label}", source_commit="abc123", release_records=recs_bad
            )
            self.assertEqual(asm_nc["status"], "failed", label)
            self.assertEqual(asm_nc["error_code"], "CompilerSettingsNonCompliant", label)
            self.assertEqual(
                asm_nc["compiler_settings"]["guest-x86_64.img"][bad_field],
                overrides[bad_field],
            )
            self.assertTrue(any(f["field"] == bad_field for f in asm_nc["compiler_settings_findings"]))

            cdir = self.tmp / f"cand-noncompliant-{label}"
            cand_nc = rel03.assemble_candidate_release(
                cdir, build_id=f"cand-{label}", source_commit=commit, source_tree=tree,
                dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
                artifact_inputs=inputs, ledger_paths=ledgers, release_records=recs_bad,
            )
            self.assertEqual(cand_nc["status"], "failed", label)
            self.assertTrue(any(f["error_code"] == "CompilerSettingsNonCompliant" for f in cand_nc["failures"]))
            ver_nc = rel03.verify_candidate_release(cdir)
            self.assertEqual(ver_nc["status"], "failed", label)
            self.assertEqual(ver_nc["error_code"], "CompilerSettingsNonCompliant", label)
            self.assertEqual(
                ver_nc["compiler_settings"]["guest-x86_64.img"][bad_field],
                overrides[bad_field],
            )

        # 5. Changing ANY setting between assembly and verification fails closed!
        good_recs = self._default_release_records()
        clean_b = self.tmp / "clean-cs-diff"
        rel03.assemble_dsr_release(clean_b, build_id="dsr-diff", source_commit="abc123", release_records=good_recs)
        ver_with_rec = rel03.verify_dsr_release(clean_b, release_records=good_recs)
        self.assertEqual(ver_with_rec["status"], "passed")
        self.assertEqual(ver_with_rec["compiler_settings_compared_with"], "release_record")
        self.assertIn("release_record", ver_with_rec["reason"])
        ver_without_rec = rel03.verify_dsr_release(clean_b)
        self.assertEqual(ver_without_rec["status"], "passed")
        self.assertEqual(ver_without_rec["compiler_settings_compared_with"], "nothing")
        self.assertIn("nothing", ver_without_rec["reason"])
        for field, new_val in (
            ("lto", "thin"),
            ("opt_level", "s"),
            ("remap_path_prefix", "/other=/fos"),
            ("codegen_units", "4"),
            ("link_args", "/DEBUG:NONE; /BREPRO"),
            ("source_dir", "/other/crates/frame/fos-boot"),
        ):
            changed_recs = self._default_release_records(**{field: new_val})
            ver_diff = rel03.verify_dsr_release(clean_b, release_records=changed_recs)
            self.assertEqual(ver_diff["status"], "failed", field)
            self.assertEqual(ver_diff["error_code"], "CompilerSettingsMismatch", field)
            self.assertEqual(ver_diff["compiler_settings_compared_with"], "release_record", field)
            self.assertIn("release_record", ver_diff["reason"], field)

        # Mutating a single setting directly inside build_witness.json breaks Merkle leaf verification!
        bw_p = clean_b / "build_witness.json"
        bw_orig = bw_p.read_text(encoding="utf-8")
        bw_mut = json.loads(bw_orig)
        bw_mut["compiler_settings"]["guest-x86_64.img"]["lto"] = "thin"
        bw_p.write_text(json.dumps(bw_mut), encoding="utf-8")
        ver_mut = rel03.verify_dsr_release(clean_b)
        self.assertEqual(ver_mut["status"], "failed")
        self.assertEqual(ver_mut["error_code"], "BuildWitnessLeavesMismatch")

        # Replacing compiler_settings with legacy hardcoded env constant fails closed!
        bw_legacy = json.loads(bw_orig)
        del bw_legacy["compiler_settings"]
        bw_legacy["env"] = {"CARGO_INCREMENTAL": "0", "SOURCE_DATE_EPOCH": "0", "remap_path_prefix": True, "codegen_units": 1}
        bw_p.write_text(json.dumps(bw_legacy), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(clean_b)["error_code"], "ConstantBuildWitnessEnvRejected")

        # Removing compiler_settings entirely fails closed!
        del bw_legacy["env"]
        bw_p.write_text(json.dumps(bw_legacy), encoding="utf-8")
        self.assertEqual(rel03.verify_dsr_release(clean_b)["error_code"], "MissingCompilerSettings")

        # Same check on candidate bundle: verdict reports compared_with (release_record vs nothing)
        # and changing a setting in payload_commitment vs build_witness or record fails!
        clean_c = self.tmp / "cand-cs-diff"
        rel03.assemble_candidate_release(
            clean_c, build_id="cand-diff", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, release_records=good_recs,
        )
        ver_c_rec = rel03.verify_candidate_release(clean_c, release_records=good_recs)
        self.assertEqual(ver_c_rec["status"], "passed")
        self.assertEqual(ver_c_rec["compiler_settings_compared_with"], "release_record")
        self.assertIn("release_record", ver_c_rec["reason"])
        ver_c_none = rel03.verify_candidate_release(clean_c)
        self.assertEqual(ver_c_none["status"], "passed")
        self.assertEqual(ver_c_none["compiler_settings_compared_with"], "nothing")
        self.assertIn("nothing", ver_c_none["reason"])
        ver_c_diff = rel03.verify_candidate_release(
            clean_c, release_records=self._default_release_records(lto="thin")
        )
        self.assertEqual(ver_c_diff["status"], "failed")
        self.assertEqual(ver_c_diff["error_code"], "CompilerSettingsMismatch")
        self.assertEqual(ver_c_diff["compiler_settings_compared_with"], "release_record")
        self.assertIn("release_record", ver_c_diff["reason"])

        # 6. Release record claiming slot_elf == kernel or executed=True is rejected.
        conflated = self._default_release_records()
        conflated["guest-x86_64.img"]["slot_elf"]["sha256"] = conflated["guest-x86_64.img"]["kernel"]["sha256"]
        asm_conf = rel03.assemble_dsr_release(
            self.tmp / "conflated-slot", build_id="dsr-conf", source_commit="abc123", release_records=conflated
        )
        self.assertEqual(asm_conf["status"], "failed")
        self.assertEqual(asm_conf["error_code"], "MissingCompilerSettings")

        # 7. Comparing two release records:
        #    - Different source_dir -> named finding "different source folder", never unexplained "not reproducible".
        efi_a = self._make_test_pe32_plus_efi("x86_64", b"PDBHASH_AAAAAAAA")
        efi_b = self._make_test_pe32_plus_efi("x86_64", b"PDBHASH_BBBBBBBB")
        rec_dir_a = self._make_release_record("x86_64", source_dir="/tree-a/crates/frame/fos-boot", efi_bytes=efi_a)
        rec_dir_b = self._make_release_record("x86_64", source_dir="/tree-b/crates/frame/fos-boot", efi_bytes=efi_b)
        cmp_diff_dir = rel03.compare_release_records(rec_dir_a, rec_dir_b, efi_a=efi_a, efi_b=efi_b)
        self.assertEqual(cmp_diff_dir["status"], "failed")
        self.assertEqual(cmp_diff_dir["error_code"], "DifferentSourceFolder")
        self.assertEqual(cmp_diff_dir["finding"], "different source folder")
        self.assertIsNone(cmp_diff_dir["reproducible"])

        #    - Missing source_dir ("not set") -> named finding "missing source folder".
        rec_no_dir = self._make_release_record("x86_64", source_dir="not set", efi_bytes=efi_a)
        cmp_no_dir = rel03.compare_release_records(rec_dir_a, rec_no_dir, efi_a=efi_a, efi_b=efi_a)
        self.assertEqual(cmp_no_dir["status"], "failed")
        self.assertEqual(cmp_no_dir["error_code"], "MissingSourceFolder")
        self.assertEqual(cmp_no_dir["finding"], "missing source folder")

        #    - Same source_dir + 8 differing bytes in .rdata -> names ".rdata" and exact file offset!
        rec_same_a = self._make_release_record("x86_64", source_dir="/fixed/crates/frame/fos-boot", efi_bytes=efi_a)
        rec_same_b = self._make_release_record("x86_64", source_dir="/fixed/crates/frame/fos-boot", efi_bytes=efi_b)
        cmp_rdata = rel03.compare_release_records(rec_same_a, rec_same_b, efi_a=efi_a, efi_b=efi_b)
        self.assertEqual(cmp_rdata["status"], "failed")
        self.assertEqual(cmp_rdata["error_code"], "EfiBytesDiffer")
        self.assertEqual(cmp_rdata["first_diff_section"], ".rdata")
        self.assertEqual(cmp_rdata["first_diff_offset"], 0x400 + 8)
        rdata_sec = next(s for s in cmp_rdata["pe_diff"]["sections"] if s["name"] == ".rdata")
        self.assertEqual(rdata_sec["differing_bytes"], 8)
        self.assertEqual(rdata_sec["first_file_offset"], 0x400 + 8)

        #    - Same source_dir + identical EFI + compliant flags (/DEBUG:NONE, cgu=1, remap) -> passes!
        cmp_ok = rel03.compare_release_records(rec_same_a, rec_same_a, efi_a=efi_a, efi_b=efi_a)
        self.assertEqual(cmp_ok["status"], "passed")
        self.assertTrue(cmp_ok["identical"])

        #    - Same source_dir + identical EFI WITHOUT /DEBUG:NONE -> fails CompilerSettingsNonCompliant!
        rec_no_dbg = self._make_release_record(
            "x86_64", source_dir="/fixed/crates/frame/fos-boot", link_args="not set", efi_bytes=efi_a
        )
        cmp_no_dbg = rel03.compare_release_records(rec_no_dbg, rec_no_dbg, efi_a=efi_a, efi_b=efi_a)
        self.assertEqual(cmp_no_dbg["status"], "failed")
        self.assertEqual(cmp_no_dbg["error_code"], "CompilerSettingsNonCompliant")
        self.assertTrue(any(f["field"] == "link_args" for f in cmp_no_dbg["compiler_settings_findings"]))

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
        recs = self._default_release_records()
        out_u = self.tmp / "cand-unsigned"
        asm_u = rel03.assemble_candidate_release(
            out_u, build_id="dsr-cand-unsigned", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, signing_boundary="unavailable",
            release_records=recs,
        )
        self.assertEqual(asm_u["status"], "passed")
        self.assertTrue(asm_u["local"])
        self.assertFalse(asm_u["signed"])
        self.assertEqual(asm_u["signing_status"], "did not run")
        self.assertFalse(asm_u["published"])
        self.assertFalse(asm_u["qualified_g2"])
        self.assertFalse(asm_u["qualified_production_release"])
        ver_u = rel03.verify_candidate_release(out_u, release_records=recs)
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
            release_records=recs,
        )
        self.assertEqual(asm_s["status"], "passed")
        self.assertTrue(asm_s["signed"])
        self.assertFalse(asm_s["qualified_g2"])
        self.assertFalse(asm_s["published"])
        self.assertFalse(asm_s["qualified_production_release"])
        ver_s = rel03.verify_candidate_release(out_s, signing_key=auth_key, release_records=recs)
        self.assertEqual(ver_s["status"], "passed")
        self.assertTrue(ver_s["signed"])
        self.assertFalse(ver_s["qualified_g2"])
        self.assertFalse(ver_s["published"])

        # 3. Unavailable producer -> explicitly named in unrun_producers and status=did-not-run!
        partial_inputs = dict(inputs)
        partial_inputs["hosted-plane-linux"] = {"available": False}
        out_p = self.tmp / "cand-partial"
        asm_p = rel03.assemble_candidate_release(
            out_p, build_id="dsr-cand-partial", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=partial_inputs, ledger_paths=ledgers, signing_boundary="unavailable",
            release_records=recs,
        )
        self.assertEqual(asm_p["status"], "did-not-run")
        self.assertEqual(asm_p["unrun_producers"], ["hosted-plane-linux"])
        self.assertFalse(asm_p["published"])
        ver_p = rel03.verify_candidate_release(out_p)
        self.assertEqual(ver_p["status"], "did-not-run")
        self.assertEqual(ver_p["unrun_producers"], ["hosted-plane-linux"])

    def test_fos_fqgs5_sdk_resolves_after_relocation_with_both_locks(self) -> None:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, cwd=ROOT, timeout=30).strip()
        archive = self.tmp / "fos-sdk.tar"
        result = rel03.pack_hosted_sdk(archive, commit)
        self.assertFalse(result["qualified_g2"])
        self.assertEqual(result["sha256"], rel03.pack_hosted_sdk(self.tmp / "second.tar", commit)["sha256"])
        relocated = self.tmp / "different" / "package"
        relocated.mkdir(parents=True)
        with tarfile.open(archive) as tar:
            tar.extractall(relocated, filter="data")
        home = self.tmp / "empty"
        home.mkdir()
        graph = rel03.check_hosted_sdk(relocated, home)
        self.assertEqual(graph, result["graphs"])
        self.assertIn("fos-lab", graph["crates/lab/fos-seam-hosted"])
        self.assertEqual(graph["sdk/sample"], ["fos-sdk-sample", "fos-seam", "fos-seam-hosted"])
        log = "fos-sdk-sample ok t0=1 t1=2 entropy_nonzero=true cancelled=true"
        for end in ("selection_unconfirmed", "completion_unconfirmed", "refused", "unrecognized"):
            with self.subTest(end=end), self.assertRaisesRegex(ValueError, "unconfirmed SDK worker completion"):
                rel03.verify_sdk_run(archive, {"rch_log": log, "offload": {"end": end}})
        completed = {"end": "completed", "attempt": "rchw-12345678-1234-1234-1234-123456789abc",
                     "state": None, "phase": None}
        with self.assertRaisesRegex(ValueError, "unconfirmed SDK worker sources"):
            rel03.verify_sdk_run(archive, {"rch_log": log, "offload": completed})
        for bad in ("crates/lab/fos-lab/Cargo.toml", "sdk/sample/Cargo.lock", "Cargo.lock"):
            incomplete = self.tmp / f"missing-{bad.replace('/', '-')}"
            with tarfile.open(archive) as tar:
                tar.extractall(incomplete, members=[m for m in tar if m.name != bad], filter="data")
            with self.subTest(missing=bad), self.assertRaisesRegex(ValueError, "Cargo"):
                rel03.check_hosted_sdk(incomplete, home)

    def test_fos_fqgs5_sample_cannot_borrow_a_checkout_or_a_cached_library(self) -> None:
        """Simulated Cargo/RCH trace over the real extracted SDK. No execution credit."""
        import landing_gate as gate

        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, cwd=ROOT, timeout=30).strip()
        archive = self.tmp / "fos-sdk.tar"
        packed = rel03.pack_hosted_sdk(archive, commit)
        remote = "/private/isolated/sdk-run"
        with tarfile.open(archive) as tar:
            files = [dict(path=m.name, sha256=hashlib.sha256(tar.extractfile(m).read()).hexdigest(),
                          byte_count=m.size, executable=False) for m in tar if m.isfile()]
        cargo = gate.shell_join(rel03.SDK_RUN[rel03.SDK_RUN.index("--") + 1:])
        receipt = dict(schema="rch.source_content_receipt.v1", worker_id="simulated", build_id=7,
                       command_exit_code=0, command_sha256=hashlib.sha256(cargo.encode()).hexdigest(),
                       root_count=1, roots=[dict(is_primary=True, remote_root=remote,
                                                file_count=len(files), files=files)])
        receipt["receipt_root"] = hashlib.sha256(json.dumps(receipt, separators=(",", ":")).encode()).hexdigest()
        lines = []
        for name, crate in (("fos_seam", "crates/lab/fos-seam"), ("fos_seam_hosted", "crates/lab/fos-seam-hosted"),
                            ("fos-sdk-sample", "sdk/sample")):
            binary = name == "fos-sdk-sample"
            target = dict(name=name, kind=["bin" if binary else "lib"],
                          src_path=f"{remote}/{crate}/src/" + ("main.rs" if binary else "lib.rs"))
            record = dict(reason="compiler-artifact", target=target,
                          manifest_path=f"{remote}/{crate}/Cargo.toml", fresh=False,
                          executable=f"{remote}/target/debug/fos-sdk-sample" if binary else None)
            lines.append(json.dumps(record, separators=(",", ":")))
        lines += ['{"reason":"build-finished","success":true}',
                  "fos-sdk-sample ok t0=2 t1=3 entropy_nonzero=true cancelled=true",
                  "[RCH] remote simulated (1.0s)", "[RCH] source content receipt: " + json.dumps(receipt)]
        log = "\n".join(lines)
        finished = dict(end="completed", attempt="rchw-12345678-1234-1234-1234-123456789abc",
                        state=None, phase=None)

        def replay(text: str) -> dict[str, Any]:
            return rel03.verify_sdk_run(archive, {"rch_log": text, "offload": finished})

        self.assertEqual(replay(log)["archive_sha256"], packed["sha256"])
        self.assertEqual(replay(log)["source_commit"], commit)
        self.assertEqual(replay(log)["source_tree"], packed["source_tree"])
        with self.assertRaisesRegex(ValueError, "foreign SDK source"):
            run_sdk_sample(archive, self.tmp, {"source_commit": "9" * 40, "source_tree": packed["source_tree"]})
        self.assertFalse((self.tmp / "extracted").exists())
        for before, after in (('"fresh":false', '"fresh":true'),
                              (remote + "/crates/lab/fos-seam/src/lib.rs", "/checkout/src/lib.rs"),
                              (remote + "/crates/lab/fos-seam-hosted/Cargo.toml", "/checkout/Cargo.toml"),
                              (remote + "/sdk/sample/src/main.rs", "/checkout/sdk/sample/src/main.rs"),
                              (lines[3], ""), (lines[3], '{"reason":"build-finished","success":false}'),
                              (lines[3], "error: could not compile sample\n" + lines[3]),
                              (lines[2], lines[2] + "\n" + lines[2])):
            with self.subTest(before=before, after=after):
                self.assertIn(before, log)
                with self.assertRaises(ValueError):
                    replay(log.replace(before, after, 1))
        # Wave 11: duplicate source content receipt, malformed compiler-message, and missing receipt raise ValueError (never StopIteration).
        fake_rcpt_line = "[RCH] source content receipt: " + json.dumps(receipt)
        with self.assertRaises(ValueError):
            replay(fake_rcpt_line + "\n" + log)
        with self.assertRaises(ValueError):
            replay('{"reason":"compiler-message","message":{}}\n' + log)
        with self.assertRaises(ValueError):
            replay("\n".join(ln for ln in lines if not ln.startswith("[RCH] source content receipt: ")))

    def test_fos_fqgs5_execution_replay_requires_resolved_producer_and_observation(self) -> None:
        commit, tree, inv, inputs, ledgers = self._candidate_fixture_inputs()
        inv["command"] = "dsr build frankenos --jobs 1"
        tc = {"rustc": "rustc test", "host": "aarch64-apple-darwin"}
        targets = sorted({"x86_64-unknown-uefi", "aarch64-unknown-uefi", "x86_64-unknown-linux-gnu", tc["host"]})
        opts = dict(build_id="test-run", source_commit=commit, source_tree=tree, dsr_invocation=inv,
                    toolchain=tc, targets=targets, features=["default"])
        evidence = self.tmp / "evidence"
        evidence.mkdir()
        target_map = {role: spec["platform"] for role, spec in rel03.CANDIDATE_CONSUMER_SPECS.items()}
        target_map.update({"installer.img": targets[-1], "fos-sdk.tar": tc["host"]})
        platforms = {"x86_64-unknown-uefi": "uefi/amd64", "aarch64-unknown-uefi": "uefi/arm64",
                     "x86_64-unknown-linux-gnu": "linux/amd64", tc["host"]: "darwin/arm64"}
        outputs = [{
            "name": role, "target": platforms[target_map[role]],
            "target_triple": target_map[role], "sha256": rel03.sha256_file(data["path"]),
            "size_bytes": data["path"].stat().st_size,
        } for role, data in inputs.items()]
        manifest = {
            "tool": "frankenos", "run_id": "test-run", "build_purpose": "release",
            "source": {"git_sha": commit}, "status": "success", "schema_version": "1.0.0",
            "summary": {"total": 4, "success": 4, "failed": 0},
            "build_environments": [
                {"target": platforms[t], "target_triple": t, "method": "native",
                 "host": "fixture", "build_influence_env": {}} for t in targets
            ], "artifacts": outputs,
        }
        mf = evidence / "dsr-manifest.json"
        mf.write_text(json.dumps(manifest))
        manifest_sha = rel03.sha256_file(mf)
        ledger_hashes = {name: rel03.sha256_file(path) for name, path in ledgers.items()}
        recs = self._default_release_records()
        ok_cs, observed_cs, err_cs = rel03.extract_compiler_settings_from_records(recs)
        self.assertTrue(ok_cs, err_cs)
        producers = []
        for output in outputs:
            role = output["name"]
            subject = {**opts, "compiler_settings": observed_cs, "ledgers": ledger_hashes, "role": role,
                       **rel03.CANDIDATE_CONSUMER_SPECS[role]}
            producer = {
                "role": role, "build_id": "test-run", "target": target_map[role], "exit": 0,
                "output_name": role, "output_sha256": output["sha256"], "dsr_manifest_sha256": manifest_sha,
                "input_sha256": hashlib.sha256(json.dumps(subject, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            }
            producers.append(producer)
            inputs[role]["producer_receipt_sha256"] = rel03.sha256_bytes(
                json.dumps(producer, sort_keys=True, separators=(",", ":")).encode()
            )
        bundle = self.tmp / "package"
        base = rel03.assemble_candidate_release(
            bundle, **opts, artifact_inputs=inputs, ledger_paths=ledgers, release_records=recs
        )
        self.assertEqual(base["status"], "passed", base)
        run = {
            **{k: base[k] for k in ("build_id", "candidate_digest", "source_commit", "source_tree",
                                    "payload_commitment_sha256", "build_witness_root")},
            "schema": "fos.rel03.g2.v1", "scope": "frankenos-local-nonpublishing",
            "qualification_sha256": rel03.sha256_file(bundle / "qualification_table.json"),
            "dsr_manifest_sha256": manifest_sha, "producers": producers, "consumers": [],
        }
        record = evidence / "execution.json"
        record.write_text(json.dumps(run))
        result = rel03.verify_candidate_execution(bundle, evidence)
        self.assertEqual(result["status"], "did-not-run", result)
        self.assertEqual(result["verified_producers"], [])
        self.assertEqual(result["verified_consumers"], [])
        self.assertFalse(result["qualified_g2"])
        self.assertIn("independent DSR public key", result["unavailable"])
        moved = self.tmp / "moved"
        shutil.copytree(evidence, moved / "proof")
        shutil.copytree(bundle, moved / "package")
        self.assertEqual(rel03.verify_candidate_execution(moved / "package", moved / "proof"), result)
        self.assertEqual(rel03.verify_candidate_execution(bundle, evidence, trusted_public_key=mf)["status"], "failed")

        def reject(trial, expected_subject):
            record.write_text(json.dumps(trial))
            checked = rel03.verify_candidate_execution(bundle, evidence)
            self.assertEqual(checked["status"], "failed", checked)
            self.assertFalse(checked["qualified_g2"])
            self.assertEqual(checked["first_mismatch"]["subject"], expected_subject)

        reject(dict(run, qualification_sha256="1" * 64), "execution.json")
        reject(dict(run, producers=producers + producers[:1]), "producers")
        for field, changed in (("exit", False), ("input_sha256", "0" * 64), ("target", tc["host"]),
                               ("output_name", "guest-aarch64.img"), ("build_id", "another")):
            reject(dict(run, producers=[dict(producers[0], **{field: changed}), *producers[1:]]),
                   "producers/guest-x86_64.img")
        role = "hosted-plane-linux"
        item = next(o for o in outputs if o["name"] == role)
        use = {
            **rel03.CANDIDATE_CONSUMER_SPECS[role], "role": role, "input": role, "exit": 0,
            "before_sha256": item["sha256"], "after_sha256": item["sha256"], "executor_sha256": item["sha256"],
            "source_commit": commit, "source_tree": tree, "candidate_digest": base["candidate_digest"],
            "build_id": "test-run", "observation": {"all_passed": True, "status": "passed"},
        }
        for field, changed in (("exit", False), ("input", str(bundle / role)), ("platform", tc["host"]),
                               ("executor_sha256", outputs[-1]["sha256"]), ("build_id", "another"),
                               ("observation", use["observation"])):
            reject(dict(run, consumers=[dict(use, **{field: changed})]), "consumers/" + role)
        mf.write_text("not a retained manifest")
        reject(run, "dsr-manifest.json")

        # Exercise collection from files. Only the Git inputs are real. The
        # synthetic DSR inventory and consumer never earn execution credit.
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=30).strip()
        source = subprocess.check_output(["git", "rev-parse", f"{head}^{{tree}}"], cwd=ROOT, text=True, timeout=30).strip()
        manifest["source"]["git_sha"] = head
        mf.write_text(json.dumps(manifest))
        stage = inputs["installer.img"]["path"].parent
        census = self.tmp / "measured.toml"
        census.write_text(f'measured = true\nsource_tree = "{source}"\nlinked_c_units = []\n')
        config = self.tmp / "inputs.json"
        rec_files = {}
        for rname, rdoc in recs.items():
            rp = self.tmp / f"rec-{rname}.json"
            rp.write_text(json.dumps(rdoc), encoding="utf-8")
            rec_files[rname] = str(rp)
        config.write_text(json.dumps(dict(source_commit=head, dsr_invocation=inv,
                                          toolchain=tc, features=["default"], outputs={r: r for r in inputs},
                                          release_records=rec_files)))

        def command(mode, out, expected, *args):
            result = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), mode, "--out", out, "--manifest", mf, *args],
                cwd=self.tmp, capture_output=True, text=True, timeout=90, check=False,
            )
            self.assertEqual(result.returncode, expected, result.stderr or result.stdout[:600])
            answer = _parse_strict_json(result.stdout)
            self.assertFalse(answer["qualified_g2"])
            self.assertFalse(answer["published"])
            return answer

        build = ("--artifacts", stage, "--inputs", config, "--census", census)
        package = self.tmp / "selected"
        assembled = command("assemble-candidate", package, 0, *build)
        self.assertEqual((assembled["source_commit"], assembled["source_tree"]), (head, source))
        proof = self.tmp / "retained"
        captured = command("collect-candidate", proof, 2, "--bundle", package)
        self.assertEqual(captured["first_mismatch"], None)
        self.assertEqual(captured["checked_observations"], [])
        self.assertEqual((proof / "dsr-manifest.json").read_bytes(), mf.read_bytes())
        held = json.loads((proof / "execution.json").read_bytes())
        self.assertEqual({p["role"] for p in held["producers"]}, set(inputs))
        self.assertEqual(held["consumers"], [])
        bad_use = self.tmp / "observation.json"
        bad_use.write_text(json.dumps(use))
        unlinked = command("collect-candidate", self.tmp / "mixed", 1,
                           "--bundle", package, "--observation", bad_use)
        self.assertEqual(unlinked["first_mismatch"]["subject"], "consumers/" + role)
        for label, bad in (
            ("no-env", dict(manifest, build_environments=[])),
            ("wrong-target", dict(manifest, artifacts=[dict(outputs[0], target="other"), *outputs[1:]])),
            ("repeated", dict(manifest, artifacts=outputs + outputs[:1])),
            ("other-payload", dict(manifest, artifacts=[dict(outputs[0], sha256="0" * 64), *outputs[1:]])),
        ):
            mf.write_text(json.dumps(bad))
            command("assemble-candidate", self.tmp / label, 1, *build)


    def test_fos_fqgs5_signed_headers_and_metadata_never_qualify(self) -> None:
        commit, tree, inv, inputs, ledgers = self._candidate_fixture_inputs()
        for artifact in inputs.values():
            artifact["producer_receipt_sha256"] = "0" * 64
        key = b"FOS-TEST-AUTHORIZED-NON-FIXTURE-SIGNER-KEY-V2"
        out = self.tmp / "unexecuted"
        asm = rel03.assemble_candidate_release(
            out, build_id="unexecuted", source_commit=commit, source_tree=tree,
            dsr_invocation=inv, toolchain={"rustc": "rustc 1.90.0-nightly", "host": "aarch64-apple-darwin"},
            targets=["x86_64-unknown-uefi", "aarch64-unknown-uefi", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            features=["default"], artifact_inputs=inputs, ledger_paths=ledgers,
            signing_boundary="authorized", signing_key=key,
            release_records=self._default_release_records(),
        )
        for integrity in (asm, rel03.verify_candidate_release(out, signing_key=key)):
            self.assertEqual(integrity["status"], "passed", integrity)
            self.assertTrue(integrity["signed"])
            self.assertFalse(integrity["qualified_g2"])
            self.assertEqual(integrity["evidence_class"], "artifact-integrity")
        rows = [
            dict(role=name, **rel03.CANDIDATE_CONSUMER_SPECS[name], build_id=asm["build_id"],
                 source_commit=commit, source_tree=tree, consumed_path=str(out / name),
                 observed_sha256=rel03.sha256_file(out / name), status="passed")
            for name in rel03.REQUIRED_ARTIFACTS
        ]

        def check(records):
            report = rel03.verify_candidate_consumers(out, records, signing_key=key)
            self.assertFalse(report["qualified_g2"])
            self.assertFalse(report["published"])
            self.assertFalse(report["qualified_production_release"])
            return report

        result = check(rows)
        self.assertEqual(result["status"], "did-not-run")
        self.assertEqual(result["verified_consumers"], [])
        self.assertEqual(check(rows + [rows[1]])["error_code"], "DuplicateConsumerRole")
        swapped = [*rows[:3], dict(rows[3], platform=rows[4]["platform"]), *rows[4:]]
        self.assertEqual(check(swapped)["first_mismatch"]["role"], "hosted-plane-linux")
        self.assertEqual(check(rows[:-1])["unavailable_consumers"], ["fos-sdk.tar"])
        for name, code in [
            ("Cargo.lock", "LedgerDigestMismatch"), ("unsafe_ledger.toml", "LedgerDigestMismatch"),
            ("c_census.toml", "LedgerDigestMismatch"), ("hosted-plane-linux", "ArtifactDigestMismatch"),
        ]:
            with self.subTest(name=name):
                copy = self.tmp / f"changed-{name}"
                shutil.copytree(out, copy)
                with (copy / name).open("ab") as file:
                    file.write(b"\n# changed\n")
                self.assertEqual(rel03.verify_candidate_release(copy, signing_key=key)["error_code"], code)

    def test_fos_mirt9_rejects_text_fixtures_swaps_links_permissions_extra_files_and_placeholders(self) -> None:
        commit, tree, dsr_inv, inputs, ledgers = self._candidate_fixture_inputs()
        recs = self._default_release_records()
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
            artifact_inputs=inp_txt, ledger_paths=ledgers, release_records=recs,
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
            artifact_inputs=inp_swap, ledger_paths=ledgers, release_records=recs,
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
            artifact_inputs=inp_dup, ledger_paths=ledgers, release_records=recs,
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
            artifact_inputs=inp_perm, ledger_paths=ledgers, release_records=recs,
        )
        self.assertEqual(res_perm["status"], "failed")
        self.assertEqual(res_perm["failures"][0]["error_code"], "InvalidArtifactFormat")

        # 5. Path traversal inside fos-sdk.tar -> rejected!
        inp_tar = {k: dict(v) for k, v in inputs.items()}
        inp_tar["fos-sdk.tar"]["path"] = self._make_valid_sdk_tar(self.tmp / "bad-sdk.tar", bad_path="../escape.rs")
        res_tar = rel03.assemble_candidate_release(
            self.tmp / "bad-tar", build_id="dsr-b5", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inp_tar, ledger_paths=ledgers, release_records=recs,
        )
        self.assertEqual(res_tar["status"], "failed")
        self.assertEqual(res_tar["failures"][0]["error_code"], "InvalidArtifactFormat")

        # 6. Mixed-build source_tree on one artifact -> MixedBuildSourceMismatch!
        inp_mix = {k: dict(v) for k, v in inputs.items()}
        inp_mix["fos-sdk.tar"]["source_tree"] = "c" * 40
        res_mix = rel03.assemble_candidate_release(
            self.tmp / "bad-mix", build_id="dsr-b6", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inp_mix, ledger_paths=ledgers, release_records=recs,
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
            release_records=recs,
        )
        self.assertEqual(res_cen["status"], "failed")
        self.assertEqual(res_cen["error_code"], "InvalidOrPlaceholderLedger")

        # 8. Fixture signer forbidden for candidate bundle + unexpected file in verified bundle rejected!
        res_fix = rel03.assemble_candidate_release(
            self.tmp / "bad-fix", build_id="dsr-b8", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers,
            signing_boundary="fixture", signing_key=rel03.FIXTURE_DSR_SIGNING_KEY,
            release_records=recs,
        )
        self.assertEqual(res_fix["status"], "failed")
        self.assertEqual(res_fix["error_code"], "FixtureSignerForbiddenForCandidate")
        # Calling the public fixture key authorized cannot make it a candidate signer.
        fake = rel03.assemble_candidate_release(
            self.tmp / "mislabelled-key", build_id="dsr-b8", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers,
            signing_boundary="authorized", signing_key=rel03.FIXTURE_DSR_SIGNING_KEY,
            release_records=recs,
        )
        self.assertEqual(fake["error_code"], "FixtureSignerForbiddenForCandidate")

        out_extra = self.tmp / "cand-extra-file"
        rel03.assemble_candidate_release(
            out_extra, build_id="dsr-b9", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, release_records=recs,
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
            artifact_inputs=inputs, ledger_paths=ledgers, release_records=recs,
        )
        self.assertEqual(res_gha["status"], "failed")
        self.assertEqual(res_gha["error_code"], "PolicyViolation")

        # 10. Commitment/attestation conflation and CLI verify-candidate exit codes (0, 2, 1)!
        out_conf = self.tmp / "cand-conflate"
        rel03.assemble_candidate_release(
            out_conf, build_id="dsr-b11", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, release_records=recs,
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
            release_records=self._default_release_records(),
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

        # 1. All six paths bind, but no consumer has run.
        clean_rcpts = make_receipts(out_dir)
        res_ok = rel03.verify_candidate_consumers(out_dir, clean_rcpts)
        self.assertEqual(res_ok["status"], "did-not-run", res_ok)
        self.assertEqual(res_ok["error_code"], "MissingExecutionEvidence")
        self.assertEqual(res_ok["bound_artifacts"], list(rel03.REQUIRED_ARTIFACTS))
        self.assertEqual(res_ok["verified_consumers"], [])
        self.assertEqual(res_ok["unobserved_consumers"], list(rel03.REQUIRED_ARTIFACTS))
        self.assertFalse(res_ok["qualified_g2"])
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
        #    - current paths still bind after relocation, without claiming execution.
        reloc_dir = self.tmp / "c1e6x4-relocated-empty" / "candidate"
        shutil.copytree(out_dir, reloc_dir)
        res_stale_path = rel03.verify_candidate_consumers(reloc_dir, clean_rcpts)
        self.assertEqual(res_stale_path["status"], "failed")
        self.assertEqual(res_stale_path["error_code"], "ConsumerPathOutsideBundle")
        res_reloc_ok = rel03.verify_candidate_consumers(reloc_dir, make_receipts(reloc_dir))
        self.assertEqual(res_reloc_ok["status"], "did-not-run", res_reloc_ok)
        self.assertEqual(res_reloc_ok["bound_artifacts"], list(rel03.REQUIRED_ARTIFACTS))
        self.assertFalse(res_reloc_ok["qualified_g2"])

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

        # 6. CLI metadata can identify a failure, but cannot produce a successful use.
        c_ok_p = self.tmp / "c_ok.json"
        c_un_p = self.tmp / "c_un.json"
        c_bad_p = self.tmp / "c_bad.json"
        c_ok_p.write_text(json.dumps(clean_rcpts), encoding="utf-8")
        c_un_p.write_text(json.dumps(unavail), encoding="utf-8")
        c_bad_p.write_text(json.dumps(rotated), encoding="utf-8")
        for cfile, exp_rc in ((c_ok_p, 2), (c_un_p, 2), (c_bad_p, 1)):
            rc, out_s, err_s, _, _ = run_cli(["verify-candidate", "--bundle", str(out_dir), "--consumers", str(cfile)], "CANARY")
            self.assertEqual(rc, exp_rc, out_s + err_s)

        # 7. Interrupted assembly marker isolates partial candidate (never passes or signs)!
        interrupted_dir = self.tmp / "c1e6x4-interrupted"
        shutil.copytree(out_dir, interrupted_dir)
        (interrupted_dir / ".assembling.in_progress").write_text("interrupted\n", encoding="utf-8")
        res_int = rel03.verify_candidate_consumers(interrupted_dir, make_receipts(interrupted_dir))
        self.assertEqual(res_int["status"], "failed")
        self.assertEqual(res_int["error_code"], "InterruptedCandidateAssembly")

    def test_wave4_rel03_hardening_controls(self) -> None:
        # R1: Partial single-arch release_records / compiler_settings map must fail closed (no denominator shrinkage).
        recs = self._default_release_records()
        one_arch = {"guest-x86_64.img": recs["guest-x86_64.img"]}
        ok_one, _, err_one = rel03.extract_compiler_settings_from_records(one_arch)
        self.assertFalse(ok_one)
        self.assertIn("guest-aarch64.img", err_one)
        asm_one = rel03.assemble_dsr_release(
            self.tmp / "one-arch", build_id="dsr-one", source_commit="abc123", release_records=one_arch
        )
        self.assertEqual(asm_one["status"], "failed")
        self.assertEqual(asm_one["error_code"], "MissingCompilerSettings")

        # R2: Authorized signing boundary without signing key fails closed; unsigned bundle with key fails closed.
        commit, tree, dsr_inv, inputs, ledgers = self._candidate_fixture_inputs()
        tc = {"rustc": "rustc 1.90.0-nightly", "host": "aarch64-apple-darwin"}
        targets = ["x86_64-unknown-uefi", "aarch64-unknown-uefi", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]
        res_nokey = rel03.assemble_candidate_release(
            self.tmp / "auth-no-key", build_id="dsr-nokey", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, signing_boundary="authorized", signing_key=None,
            release_records=recs,
        )
        self.assertEqual(res_nokey["status"], "failed")
        self.assertEqual(res_nokey["error_code"], "MissingAuthorizedSigningKey")

        out_unsigned = self.tmp / "unsigned-vs-key"
        asm_u = rel03.assemble_candidate_release(
            out_unsigned, build_id="dsr-u-key", source_commit=commit, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, signing_boundary="unavailable",
            release_records=recs,
        )
        self.assertEqual(asm_u["status"], "passed")
        ver_u_with_key = rel03.verify_candidate_release(out_unsigned, signing_key=b"NON-FIXTURE-AUTH-KEY-V2")
        self.assertEqual(ver_u_with_key["status"], "failed")
        self.assertEqual(ver_u_with_key["error_code"], "UnsignedBundleWithVerificationKey")

        # R3: Symlinked --consumers file and NaN/duplicate keys fail closed; --release-record forwarded to consumers.
        bad_cons = self.tmp / "bad-cons.json"
        bad_cons.write_text('[{"role":"guest-x86_64.img","role":"guest-x86_64.img"}]', encoding="utf-8")
        rc_dup, out_dup, _, _, _ = run_cli(
            ["verify-candidate", "--bundle", str(out_unsigned), "--consumers", str(bad_cons)], "CANARY"
        )
        self.assertEqual(rc_dup, 1)
        self.assertEqual(_parse_strict_json(out_dup)["error_code"], "MalformedConsumerReceipts")
        sym_cons = self.tmp / "sym-cons.json"
        sym_cons.symlink_to(bad_cons)
        rc_sym, out_sym, _, _, _ = run_cli(
            ["verify-candidate", "--bundle", str(out_unsigned), "--consumers", str(sym_cons)], "CANARY"
        )
        self.assertEqual(rc_sym, 1)
        self.assertEqual(_parse_strict_json(out_sym)["error_code"], "SymlinkNotPermitted")
        mismatch_recs = self._default_release_records(lto="thin")
        ver_cons_mismatch = rel03.verify_candidate_consumers(out_unsigned, [], release_records=mismatch_recs)
        self.assertEqual(ver_cons_mismatch["status"], "failed")
        self.assertEqual(ver_cons_mismatch["error_code"], "CompilerSettingsMismatch")

        # R5: Zero digests, case-varied "Not Set", malformed remap_path_prefix, relative source_dir, corrupted EFI.
        zero_recs = self._default_release_records()
        zero_recs["guest-x86_64.img"]["kernel"]["sha256"] = "0" * 64
        self.assertFalse(rel03.extract_compiler_settings_from_records(zero_recs)[0])
        bad_commit = rel03.assemble_candidate_release(
            self.tmp / "zero-commit", build_id="dsr-zero", source_commit="0" * 40, source_tree=tree,
            dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
            artifact_inputs=inputs, ledger_paths=ledgers, release_records=recs,
        )
        self.assertEqual(bad_commit["status"], "failed")
        self.assertEqual(bad_commit["error_code"], "InvalidSourceIdentity")
        for bad_ov, expected_field in (
            ({"opt_level": "Not Set"}, "opt_level"),
            ({"remap_path_prefix": "  NOT SET  "}, "remap_path_prefix"),
            ({"remap_path_prefix": "/no-equals-sign"}, "remap_path_prefix"),
            ({"remap_path_prefix": "=/rhs-only"}, "remap_path_prefix"),
            ({"link_args": "NOT SET"}, "link_args"),
        ):
            _, obs_bad, _ = rel03.extract_compiler_settings_from_records(self._default_release_records(**bad_ov))
            ok_flags, fnds = rel03.check_reproducible_compiler_settings(obs_bad)
            self.assertFalse(ok_flags, bad_ov)
            self.assertTrue(any(f["field"] == expected_field for f in fnds), (bad_ov, fnds))
        rel_rec = self._make_release_record("x86_64", source_dir="relative/path/fos-boot")
        cmp_rel = rel03.compare_release_records(rel_rec, rel_rec)
        self.assertEqual(cmp_rel["status"], "failed")
        self.assertEqual(cmp_rel["error_code"], "MissingSourceFolder")
        corrupt_efi = b"NOT-A-PE-BINARY" * 16
        corrupt_rec = self._make_release_record("x86_64", source_dir="/abs/fos-boot", efi_bytes=corrupt_efi)
        cmp_corrupt = rel03.compare_release_records(corrupt_rec, corrupt_rec, efi_a=corrupt_efi, efi_b=corrupt_efi)
        self.assertEqual(cmp_corrupt["status"], "failed")
        self.assertEqual(cmp_corrupt["error_code"], "InvalidEfiBinary")

        # R6: Interrupted assembly marker fails verify_candidate_release even without candidate_manifest.json;
        #     Java .class (0xCAFEBABE) rejected by _validate_macos_macho; valid universal Mach-O accepted;
        #     _dsr_outputs rejects --dry-run=true, -nq, and empty host.
        int_only = self.tmp / "interrupted-only"
        int_only.mkdir()
        (int_only / ".assembling.in_progress").write_text("partial\n", encoding="utf-8")
        ver_int = rel03.verify_candidate_release(int_only)
        self.assertEqual(ver_int["status"], "failed")
        self.assertEqual(ver_int["error_code"], "InterruptedCandidateAssembly")

        java_class = self.tmp / "Fake.class"
        jbuf = bytearray(8192)
        struct.pack_into(">II", jbuf, 0, 0xCAFEBABE, 2)
        java_class.write_bytes(bytes(jbuf))
        os.chmod(java_class, 0o755)
        ok_java, _, _ = rel03._validate_macos_macho(java_class)
        self.assertFalse(ok_java)

        uni_macho = self.tmp / "universal-macho"
        ubuf = bytearray(8192)
        struct.pack_into(">II", ubuf, 0, 0xCAFEBABE, 1)
        struct.pack_into(">IIIII", ubuf, 8, 0x0100000C, 0, 4096, 4096, 12)
        struct.pack_into("<IIIII", ubuf, 4096, 0xFEEDFACF, 0x0100000C, 0, 2, 3)
        uni_macho.write_bytes(bytes(ubuf))
        os.chmod(uni_macho, 0o755)
        ok_uni, uni_meta, uni_err = rel03._validate_macos_macho(uni_macho)
        self.assertTrue(ok_uni, uni_err)
        self.assertEqual(uni_meta["format"], "macho-universal")

        base_manifest = {
            "schema_version": "1.0.0", "tool": "frankenos", "status": "success",
            "run_id": "r1", "build_purpose": "release", "source": {"git_sha": commit},
            "summary": {"total": 1, "success": 1, "failed": 0},
            "build_environments": [{"target": "linux/amd64", "target_triple": "x86_64-unknown-linux-gnu",
                                    "method": "native", "host": "   ", "build_influence_env": {}}],
            "artifacts": [],
        }
        for bad_cmd in ("dsr build frankenos --dry-run=true", "dsr build frankenos -nq"):
            with self.assertRaises(ValueError):
                rel03._dsr_outputs(base_manifest, {"build_id": "r1", "source_commit": commit,
                                                   "dsr_invocation": {"command": bad_cmd}})
        with self.assertRaises(ValueError):
            rel03._dsr_outputs(base_manifest, {"build_id": "r1", "source_commit": commit,
                                               "dsr_invocation": {"command": "dsr build frankenos"}})
        # Positive control: non-empty host + clean command passes _dsr_outputs!
        good_manifest = dict(base_manifest, build_environments=[
            dict(base_manifest["build_environments"][0], host="builder-1")
        ])
        self.assertEqual(
            rel03._dsr_outputs(good_manifest, {"build_id": "r1", "source_commit": commit,
                                               "dsr_invocation": {"command": "dsr build frankenos"}}),
            {},
        )

        # T1: Strict JSON parser rejects NaN and duplicate keys.
        with self.assertRaises(ValueError):
            _parse_strict_json('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            _parse_strict_json('{"a": NaN}')
        self.assertEqual(_parse_strict_json('{"a": 1}'), {"a": 1})

        # Wave 11 fail-open, security, and type-confusion regressions:
        # W1: Multi-entry remap_path_prefix validates EVERY ;-separated mapping.
        _, ok_multi_cs, _ = rel03.extract_compiler_settings_from_records(
            self._default_release_records(remap_path_prefix="/a=/b; /c=/d")
        )
        self.assertTrue(rel03.check_reproducible_compiler_settings(ok_multi_cs)[0])
        for bad_multi in ("/a=/b; bogus_no_eq", "/a=/b; =rhs", "/a=/b; "):
            _, bad_multi_cs, _ = rel03.extract_compiler_settings_from_records(
                self._default_release_records(remap_path_prefix=bad_multi)
            )
            self.assertFalse(rel03.check_reproducible_compiler_settings(bad_multi_cs)[0], bad_multi)

        # W2: PE32 (0x010B) rejected as non-PE32+, non-Path/non-bytes efi_a rejected cleanly,
        #     and unnormalized ".." source_dir rejected as MissingSourceFolder.
        pe32_bad = bytearray(self._make_test_pe32_plus_efi("x86_64", b"PAYLOAD123456789"))
        struct.pack_into("<H", pe32_bad, 0x80 + 24, 0x010B)
        pe32_rec = self._make_release_record("x86_64", source_dir="/abs/fos-boot", efi_bytes=bytes(pe32_bad))
        cmp_pe32 = rel03.compare_release_records(pe32_rec, pe32_rec, efi_a=bytes(pe32_bad), efi_b=bytes(pe32_bad))
        self.assertEqual(cmp_pe32["error_code"], "InvalidEfiBinary")
        cmp_str_efi = rel03.compare_release_records(pe32_rec, pe32_rec, efi_a="not-bytes", efi_b=bytes(pe32_bad))  # type: ignore[arg-type]
        self.assertEqual(cmp_str_efi["error_code"], "InvalidEfiBinary")
        dotdot_rec = self._make_release_record("x86_64", source_dir="/a/../b/fos-boot")
        self.assertEqual(rel03.compare_release_records(dotdot_rec, dotdot_rec)["error_code"], "MissingSourceFolder")

        # W3: Newline injection in build_id and symlink out_dir rejected in assemble_dsr_release.
        self.assertEqual(
            rel03.assemble_dsr_release(
                self.tmp / "nl-bid", build_id="dsr-1\nartifact=evil", source_commit="abc123", release_records=recs
            )["error_code"],
            "InvalidSourceIdentity",
        )
        real_out = self.tmp / "real-out-dir"
        real_out.mkdir()
        sym_out = self.tmp / "sym-out-dir"
        sym_out.symlink_to(real_out)
        self.assertEqual(
            rel03.assemble_dsr_release(sym_out, build_id="dsr-symout", source_commit="abc123", release_records=recs)["error_code"],
            "SymlinkNotPermitted",
        )
        self.assertEqual(
            rel03.assemble_candidate_release(
                sym_out, build_id="dsr-csym", source_commit=commit, source_tree=tree,
                dsr_invocation=dsr_inv, toolchain=tc, targets=targets, features=["default"],
                artifact_inputs=inputs, ledger_paths=ledgers, release_records=recs,
            )["error_code"],
            "NonEmptyOutputDirectory",
        )

        # W4: _validate_sdk_tar rejects non-canonical "./" entry and dir/file name collisions.
        dot_tar = self.tmp / "dot-sdk.tar"
        with tarfile.open(dot_tar, "w:") as tf:
            ti = tarfile.TarInfo("./sdk-manifest.json")
            payload = b'{"schema":1}\n'
            ti.size = len(payload)
            tf.addfile(ti, fileobj=rel03.io.BytesIO(payload))
        self.assertFalse(rel03._validate_sdk_tar(dot_tar)[0])
        collide_tar = self.tmp / "collide-sdk.tar"
        with tarfile.open(collide_tar, "w:") as tf:
            dinfo = tarfile.TarInfo("sdk-manifest.json")
            dinfo.type = tarfile.DIRTYPE
            tf.addfile(dinfo)
            finfo = tarfile.TarInfo("sdk-manifest.json")
            finfo.size = len(payload)
            tf.addfile(finfo, fileobj=rel03.io.BytesIO(payload))
        self.assertFalse(rel03._validate_sdk_tar(collide_tar)[0])

        # W5: _same_json fails closed on NaN; _dsr_outputs rejects non-list artifacts; verify_sdk_run never raises StopIteration.
        self.assertFalse(rel03._same_json({"a": float("nan")}, {"a": float("nan")}))
        with self.assertRaises(ValueError):
            rel03._dsr_outputs(dict(good_manifest, artifacts="not-a-list"),
                               {"build_id": "r1", "source_commit": commit, "dsr_invocation": {"command": "dsr build frankenos"}})
        with self.assertRaises(ValueError):
            rel03._dsr_outputs(dict(good_manifest, artifacts=["not-a-dict"]),
                               {"build_id": "r1", "source_commit": commit, "dsr_invocation": {"command": "dsr build frankenos"}})

        # W6: verify_candidate_consumers rejects relative consumed_path, .. traversal, and non-string status.
        rel_rcpt = {
            "role": "guest-x86_64.img", **rel03.CANDIDATE_CONSUMER_SPECS["guest-x86_64.img"],
            "build_id": "dsr-u-key", "source_commit": commit, "source_tree": tree,
            "consumed_path": "guest-x86_64.img",
            "observed_sha256": rel03.sha256_file(out_unsigned / "guest-x86_64.img"), "status": "passed",
        }
        self.assertEqual(rel03.verify_candidate_consumers(out_unsigned, [rel_rcpt])["error_code"], "ConsumerPathOutsideBundle")
        dotdot_rcpt = dict(rel_rcpt, consumed_path=str(out_unsigned / ".." / out_unsigned.name / "guest-x86_64.img"))
        self.assertEqual(rel03.verify_candidate_consumers(out_unsigned, [dotdot_rcpt])["error_code"], "ConsumerPathOutsideBundle")
        int_status_rcpt = dict(rel_rcpt, consumed_path=str((out_unsigned / "guest-x86_64.img").resolve()), status=123)
        self.assertEqual(rel03.verify_candidate_consumers(out_unsigned, [int_status_rcpt])["error_code"], "InvalidConsumerStatus")

        # W7: Unicode-escaped JSON canary detected cleanly while clean JSON passes.
        self.assertTrue(_canary_leaked('{"detail": "\\u0043ANARY_REL03_esc"}', "CANARY_REL03_esc"))
        self.assertFalse(_canary_leaked('{"detail": "clean"}', "CANARY_REL03_esc"))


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
    return proc.returncode, out, err, ms, (_canary_leaked(out, canary) or _canary_leaked(err, canary))


def run_e2e(fos_image_bin: Path | None) -> int:
    run_id = f"rel03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_REL03_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    step = 0
    failed = False
    img_args = ["--fos-image-bin", str(fos_image_bin)] if fos_image_bin else []

    for attempt_idx in (1, 2):
        attempt = f"attempt-{attempt_idx}"
        tmp = Path(tempfile.mkdtemp(prefix=f"fos-rel03-e2e-{attempt_idx}-", dir=os.getenv("BIG_SCRATCH") or None))
        try:
            rec_args: list[str] = []
            for role, arch in rel03.RELEASE_IMAGE_ROLES.items():
                esp_path = "EFI/BOOT/BOOTX64.EFI" if arch == "x86_64" else "EFI/BOOT/BOOTAA64.EFI"
                rec_path = tmp / f"record-{arch}.json"
                rec_path.write_text(
                    json.dumps({
                        "schema": 1,
                        "status": "passed",
                        "command": "build",
                        "mode": "release",
                        "arch": arch,
                        "target": f"{arch}-unknown-uefi",
                        "kernel": {
                            "role": "efi_kernel",
                            "esp_path": esp_path,
                            "sha256": rel03.sha256_bytes(f"e2e-efi-{arch}".encode("utf-8")),
                            "bytes": 4096,
                            "esp_a_sha256": rel03.sha256_bytes(f"e2e-espa-{arch}".encode("utf-8")),
                            "esp_b_sha256": rel03.sha256_bytes(f"e2e-espb-{arch}".encode("utf-8")),
                            "readback_verified": True,
                        },
                        "slot_elf": {
                            "sha256": rel03.sha256_bytes(f"e2e-slot-{arch}".encode("utf-8")),
                            "executed": False,
                            "status": "placeholder_not_started",
                        },
                        "compiler_settings": {
                            "source": "cargo_build_verbose_rustc",
                            "build_log_sha256": rel03.sha256_bytes(f"e2e-log-{arch}".encode("utf-8")),
                            "crate_name": "fos_boot",
                            "rustc_lines_total": 3,
                            "fos_boot_rustc_lines": 2,
                            "target": f"{arch}-unknown-uefi",
                            "opt_level": "3",
                            "codegen_units": "1",
                            "remap_path_prefix": "/src=/fos",
                            "lto": "fat",
                            "link_args": "/DEBUG:NONE",
                            "source_dir": "/work/crates/frame/fos-boot",
                        },
                    }),
                    encoding="utf-8",
                )
                rec_args.extend(["--release-record", f"{role}={rec_path}"])

            for case_id, unit in FROZEN_CASES:
                step += 1
                ok = False
                detail = "ok"
                payload: dict[str, Any] = {}
                ms = 0
                leaked = False

                try:
                    if case_id == "fos-fyhu-clean-local-dsr-release-and-verify":
                        bdir = tmp / "clean"
                        rc1, out1, err1, m1, l1 = run_cli(
                            ["assemble", "--out", str(bdir), "--build-id", "dsr-clean-1", *rec_args, *img_args], canary
                        )
                        rc2, out2, err2, m2, l2 = run_cli(
                            ["verify", "--bundle", str(bdir), *rec_args, *img_args], canary
                        )
                        ms = m1 + m2
                        leaked = l1 or l2
                        if rc1 == 0 and rc2 == 0:
                            payload = _parse_strict_json(out2)
                            ok = (
                                payload.get("status") == "passed" and payload.get("fixture_complete") is True
                                and payload.get("verified_artifacts") == list(rel03.REQUIRED_ARTIFACTS)
                                and payload.get("published") is False and payload.get("qualified_g2") is False
                            )
                        else:
                            detail = f"rc1={rc1} err1={err1} rc2={rc2} err2={err2}"

                    elif case_id == "fos-fyhu-omitted-required-artifact-blocks-publication":
                        bdir = tmp / "omit"
                        rc1, out1, _, m1, l1 = run_cli(
                            ["assemble", "--out", str(bdir), "--build-id", "dsr-omit-1", "--omit", "hosted-plane-linux", *rec_args],
                            canary,
                        )
                        rc2, out2, _, m2, l2 = run_cli(["verify", "--bundle", str(bdir)], canary)
                        ms = m1 + m2
                        leaked = l1 or l2
                        p1 = _parse_strict_json(out1)
                        p2 = _parse_strict_json(out2)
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
                        rc1, _, err1, m1, l1 = run_cli(["assemble", "--out", str(ba), "--build-id", "dsr-A", *rec_args], canary)
                        rc2, _, err2, m2, l2 = run_cli(["assemble", "--out", str(bb), "--build-id", "dsr-B", *rec_args], canary)
                        if rc1 != 0 or rc2 != 0:
                            ms = m1 + m2
                            leaked = l1 or l2
                            detail = f"assemble failed rc1={rc1} err1={err1} rc2={rc2} err2={err2}"
                        else:
                            # Transplant build B's signature with build A's valid artifact checksum!
                            a_sha = rel03.sha256_file(ba / "fos-sdk.tar")
                            bw_b = _parse_strict_json((bb / "build_witness.json").read_text(encoding="utf-8"))
                            sig_b = _parse_strict_json((bb / "fos-sdk.tar.sig.json").read_text(encoding="utf-8"))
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
                            payload = _parse_strict_json(out3)
                            ok = rc3 == 1 and payload.get("error_code") == "CrossBuildSignatureMismatch"
                            if not ok:
                                detail = f"cross-build sig not rejected rc3={rc3} p={payload}"

                    elif case_id == "fos-xbbp-github-actions-provenance-rejected":
                        bdir = tmp / "gha"
                        rc1, out1, _, m1, l1 = run_cli(
                            ["assemble", "--out", str(bdir), "--build-id", "dsr-gha", "--provenance", "github-actions", *rec_args],
                            canary,
                        )
                        rc2, out2, _, m2, l2 = run_cli(["verify", "--bundle", str(bdir)], canary)
                        ms = m1 + m2
                        leaked = l1 or l2
                        payload = _parse_strict_json(out2)
                        ok = rc1 == 1 and rc2 == 1 and payload.get("error_code") == "PolicyViolation"
                        if not ok:
                            detail = f"gha provenance not rejected rc1={rc1} rc2={rc2} p={payload}"

                    elif case_id == "fos-xbbp-tampered-build-witness-provenance-rejected":
                        bdir = tmp / "bw-prov"
                        rc1, _, err1, m1, l1 = run_cli(["assemble", "--out", str(bdir), "--build-id", "dsr-bw", *rec_args], canary)
                        if rc1 != 0:
                            ms = m1
                            leaked = l1
                            detail = f"assemble failed rc1={rc1} err1={err1}"
                        else:
                            bw_path = bdir / "build_witness.json"
                            bw_doc = _parse_strict_json(bw_path.read_text(encoding="utf-8"))
                            bw_doc["provenance_tool"] = "github-actions"
                            bw_path.write_text(json.dumps(bw_doc), encoding="utf-8")
                            rc2, out2, _, m2, l2 = run_cli(["verify", "--bundle", str(bdir)], canary)
                            ms = m1 + m2
                            leaked = l1 or l2
                            payload = _parse_strict_json(out2)
                            ok = rc2 == 1 and payload.get("error_code") == "PolicyViolation"
                            if not ok:
                                detail = f"tampered build_witness provenance not rejected rc1={rc1} rc2={rc2} p={payload}"

                    elif case_id == "fos-xbbp-empty-qualification-table-rejected":
                        bdir = tmp / "qual-empty"
                        rc1, _, err1, m1, l1 = run_cli(["assemble", "--out", str(bdir), "--build-id", "dsr-qe", *rec_args], canary)
                        if rc1 != 0:
                            ms = m1
                            leaked = l1
                            detail = f"assemble failed rc1={rc1} err1={err1}"
                        else:
                            qpath = bdir / "qualification_table.json"
                            qdoc = _parse_strict_json(qpath.read_text(encoding="utf-8"))
                            qdoc["rows"] = []
                            qbytes = (json.dumps(qdoc, indent=2, sort_keys=True) + "\n").encode("utf-8")
                            qpath.write_bytes(qbytes)
                            mpath = bdir / "release_manifest.json"
                            mdoc = _parse_strict_json(mpath.read_text(encoding="utf-8"))
                            mdoc["envelope"]["evidence_files"]["qualification_table.json"] = rel03.sha256_bytes(qbytes)
                            mdoc["signature"] = rel03.sign_bundle_envelope(rel03.FIXTURE_DSR_SIGNING_KEY, mdoc["envelope"])
                            mpath.write_text(json.dumps(mdoc), encoding="utf-8")
                            rc2, out2, _, m2, l2 = run_cli(["verify", "--bundle", str(bdir)], canary)
                            ms = m1 + m2
                            leaked = l1 or l2
                            payload = _parse_strict_json(out2)
                            ok = rc2 == 1 and payload.get("error_code") == "IncompleteQualificationTable"
                            if not ok:
                                detail = f"empty qualification table not rejected rc1={rc1} rc2={rc2} p={payload}"

                    elif case_id == "fos-uugx-missing-manifest-returns-did-not-run-exit2":
                        empty_dir = tmp / "empty"
                        empty_dir.mkdir()
                        rc, out, _, m1, l1 = run_cli(["verify", "--bundle", str(empty_dir)], canary)
                        ms = m1
                        leaked = l1
                        payload = _parse_strict_json(out)
                        ok = rc == 2 and payload.get("status") == "did-not-run"
                        if not ok:
                            detail = f"expected exit 2 did-not-run, got rc={rc} p={payload}"
                except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
                    ok = False
                    detail = f"{type(exc).__name__}: {exc}"

                if leaked:
                    ok = False
                    detail = "canary leaked"
                if not ok:
                    failed = True

                norm_payload = _normalize_tmp_for_digest(payload, str(tmp))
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
                            json.dumps(norm_payload, sort_keys=True, allow_nan=False).encode("utf-8")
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
    digests_by_attempt: dict[str, dict[str, str]] = {}
    for ev in events:
        counts.setdefault(ev["attempt"], Counter())[ev["case"]] += 1
        digests_by_attempt.setdefault(ev["attempt"], {})[ev["case"]] = ev["fixture_digest"]
    missing = [
        f"{att}:{cid}(count={counts.get(att, Counter()).get(cid, 0)})"
        for att in ("attempt-1", "attempt-2")
        for cid in sorted(expected)
        if counts.get(att, Counter()).get(cid, 0) != 1
    ]
    determinism_mismatches = [
        cid
        for cid in sorted(expected)
        if digests_by_attempt.get("attempt-1", {}).get(cid)
        != digests_by_attempt.get("attempt-2", {}).get(cid)
    ]
    if missing or determinism_mismatches:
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
                "determinism_mismatches": determinism_mismatches,
                "events": events,
            },
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
    )
    return 1 if failed else 0


def observe_role(bundle: Path, role: str, digest: str, scratch: Path, image_tool: Path | None) -> tuple[int, dict[str, Any]]:
    """Use the exact operator-selected bytes in a fresh directory, never an executable from a receipt."""
    result = {"status": "did-not-run", "qualified_g2": False, "published": False, "role": role,
              "expected": 1, "passed": 0, "first_mismatch": None}
    try:
        base = rel03.verify_candidate_release(bundle)
        if base["status"] != "passed":
            return (1 if base["status"] == "failed" else 2), base
        if base["candidate_digest"] != digest:
            raise ValueError("candidate differs from requested digest")
        result.update(source_commit=base["source_commit"], source_tree=base["source_tree"])
        scratch.mkdir(mode=0o700)
        subject = scratch / role
        source = bundle / role
        raw = source.read_bytes()
        pc, pc_err = rel03._load_json_object(bundle / "payload_commitment.json")
        if pc is None:
            raise ValueError(pc_err or "invalid payload_commitment.json")
        if (rel03.sha256_file(bundle / "payload_commitment.json") != base["payload_commitment_sha256"]
                or rel03.sha256_bytes(raw) != pc["artifacts"][role]["sha256"]):
            raise ValueError("candidate changed before use")
        with subject.open("xb") as file:
            file.write(raw)
        row = {
            **{k: base[k] for k in ("candidate_digest", "build_id", "source_commit", "source_tree")},
            **rel03.CANDIDATE_CONSUMER_SPECS[role], "role": role, "input": role,
            "before_sha256": rel03.sha256_file(subject),
        }

        def invoke(executable: Path, *arguments: str) -> dict[str, Any]:
            try:
                proc = subprocess.run(
                    [str(executable), *arguments], cwd=scratch, capture_output=True, timeout=60,
                    env={"PATH": os.defpath, "HOME": str(scratch), "TMPDIR": str(scratch)},
                )
            except subprocess.TimeoutExpired as exc:
                raise ValueError(f"{executable.name} {arguments[0]} timed out") from exc
            row["exit"] = proc.returncode
            if proc.returncode:
                raise ValueError(f"{executable.name} {arguments[0]} exit {proc.returncode}")
            parsed = _parse_strict_json(proc.stdout.decode("utf-8", errors="strict"))
            if not isinstance(parsed, dict):
                raise ValueError(f"{executable.name} {arguments[0]} returned non-object JSON")
            return parsed

        if role.startswith("hosted-"):
            platform_id = {"Linux": "linux", "Darwin": "macos"}.get(platform.system())
            if role != f"hosted-plane-{platform_id}" or platform.machine() not in (
                ("x86_64", "amd64") if platform_id == "linux" else ("arm64", "aarch64")
            ):
                raise FileNotFoundError("matching Hosted platform unavailable")
            subject.chmod(0o500)
            row["executor_sha256"] = rel03.sha256_file(subject)
            row["observation"] = invoke(subject, "hst02", "--profile", "profile", "--run", base["build_id"], "--attempt", "1")
            if any((scratch / "profile" / s).exists() for s in ("nerve.sock", "oper.sock", "mcp.sock")):
                raise ValueError("Hosted socket survived cleanup")
        elif role == "fos-sdk.tar":
            row["executor_sha256"] = rel03.sha256_file(Path(__file__))
            row["observation"] = run_sdk_sample(subject, scratch, result)
            row["exit"] = result["rch_exit"]
        else:
            if image_tool is None:
                raise FileNotFoundError("requires --fos-image-bin")
            arch = "aarch64" if role == "guest-aarch64.img" else "x86_64"
            tool = image_tool.resolve()
            row["executor_sha256"] = rel03.sha256_file(tool)
            verify = invoke(tool, "verify", "--image", str(subject), "--arch", arch)
            rel03._require_fields(verify, {"status": "passed", "arch": arch, "command": "verify"})
            if role == "installer.img":
                journal = invoke(tool, "inspect-journal", "--image", str(subject))
                row["observation"] = {"verify": verify, "journal": journal}
            else:
                import frame_evidence as frame
                import test_frm02_e2e as boot
                import test_rel01_e2e as disk

                qemu = shutil.which(f"qemu-system-{arch}")
                firmware = boot.lab06.find_edk2_firmware(arch)
                if not qemu or not firmware:
                    raise FileNotFoundError("QEMU or EDK2 unavailable")
                slot = disk.partition_start(raw, "SLOT-A")
                envelope = raw[slot:slot + 368]
                if not envelope.startswith(b"FOS-SLOT-ENV-V1\0"):
                    raise ValueError("missing v1 slot envelope")
                selector = disk.initial_selector(raw, dict(verify, image_sha256=row["before_sha256"],
                                                            envelope_sha256=rel03.sha256_bytes(envelope)))
                attempt = rel03.guest_attempt(raw)
                machine, cpu = frame.REL_PROFILE[arch]
                row["executor_sha256"] = rel03.sha256_file(Path(qemu))
                guest = boot.run_qemu_case(arch, machine, qemu, firmware, subject, cpu, [], attempt,
                                           rel01_selector=selector)
                if guest["unreached"]:
                    raise FileNotFoundError("firmware did not enter the guest")
                row["exit"] = guest["returncode"]
                row["observation"] = dict(machine=machine, cpu=cpu, attempt=attempt, slot_lines=guest["slot_lines"],
                                          markers=guest["marker_lines"], firmware_sha256=rel03.sha256_file(Path(firmware)))
        row["after_sha256"] = rel03.sha256_file(subject)
        with (scratch / "observation.json").open("x", encoding="utf-8") as file:
            json.dump(row, file, sort_keys=True, allow_nan=False)
        rel03._check_use(role, bundle, row, base)
        return 0, dict(result, status="passed", passed=1, candidate_digest=digest,
                       embedding="Native" if role.startswith("guest-") else "Hosted",
                       observed_sha256=row["before_sha256"], after_sha256=row["after_sha256"],
                       executor_sha256=row["executor_sha256"])
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return 2, dict(result, first_mismatch=str(exc)[:220])
    except (OSError, ValueError, TypeError, KeyError, tarfile.TarError, struct.error) as exc:
        return 1, dict(result, status="failed", first_mismatch=str(exc)[:220])


def run_sdk_sample(archive: Path, scratch: Path, report: dict[str, Any]) -> dict[str, Any]:
    import landing_gate as gate

    _, source = rel03.sdk_sources(archive)
    if any(report.get(k) != value for k, value in source.items()):
        raise ValueError("foreign SDK source revision")
    root = scratch / "extracted"
    root.mkdir(mode=0o700)
    home = scratch / "new-home"
    home.mkdir(mode=0o700)
    with tarfile.open(archive) as tar:
        tar.extractall(root, filter="data")
    report["graphs"] = rel03.check_hosted_sdk(root, home)
    env = {k: v for k, v in gate.fixture_git_env().items()
           if not k.startswith(("CARGO_", "RUSTFLAGS", "RUSTC_", "RUSTDOC"))}
    env.update(RCH_NO_SELF_HEALING="1", RCH_DISABLE_TARGET_REUSE="1", CARGO_HOME=str(home / "cargo"))
    log, rc, ended = gate.run_rch(rel03.SDK_RUN, 2400, cwd=root, env=env)
    report.update(rch_exit=rc, offload=ended)
    with (scratch / "sample.log").open("x", encoding="utf-8") as output:
        output.write(log)
    if gate.COMMAND_FAILED.search(log) or (rc and gate.settled(rc, ended, log)):
        raise ValueError("remote sample run failed")
    if ended["end"] != "completed":
        raise FileNotFoundError(f"RCH {ended['end']}")
    return {"rch_log": log, "offload": ended}


def exercise_sdk(commit: str, scratch: Path) -> tuple[int, dict[str, Any]]:
    """Build exactly the independently extracted Hosted sample. No signer or publication."""
    report = {
        "status": "did-not-run", "qualified_g2": False, "published": False,
        "evidence_class": "Hosted", "cases_total": 1, "cases_passed": 0, "source_commit": commit,
    }
    try:
        scratch.mkdir(mode=0o700)
        archive = scratch / "fos-sdk.tar"
        pack = rel03.pack_hosted_sdk(archive, commit)
        report.update(source_tree=pack["source_tree"], archive_sha256=pack["sha256"])
        observed = run_sdk_sample(archive, scratch, report)
        if report["graphs"] != pack["graphs"] or rel03.sha256_file(archive) != pack["sha256"]:
            raise ValueError("source or package graph changed after extraction")
        observation = rel03.verify_sdk_run(archive, observed)
        return 0, dict(report, status="passed", cases_passed=1, observation=observation, first_mismatch=None)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return 2, dict(report, first_mismatch=str(exc)[:320])
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, tarfile.TarError) as exc:
        return 1, dict(report, status="failed", first_mismatch=str(exc)[:320])


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.03 G2 unit + E2E harness")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--fos-image-bin", default=None)
    parser.add_argument("--sdk", type=Path, help="Exercise the packaged Hosted sample in a new private directory")
    parser.add_argument("--source-commit")
    parser.add_argument("--observe", type=Path, help="Candidate directory containing explicitly selected inputs")
    parser.add_argument("--role", choices=rel03.REQUIRED_ARTIFACTS)
    parser.add_argument("--expected-digest", help="Independently selected candidate digest")
    parser.add_argument("--scratch", type=Path, help="New private directory for one observation")
    args = parser.parse_args()
    if args.observe:
        if not (args.role and args.scratch and args.expected_digest) or args.sdk or args.unit:
            parser.error("--observe requires --role, --scratch and --expected-digest")
        rc, report = observe_role(args.observe, args.role, args.expected_digest, args.scratch.absolute(),
                                  Path(args.fos_image_bin) if args.fos_image_bin else None)
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
        return rc
    if args.sdk:
        if not args.source_commit or args.unit or args.fos_image_bin:
            parser.error("--sdk requires --source-commit and runs independently")
        rc, report = exercise_sdk(args.source_commit, args.sdk.absolute())
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
        return rc
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel03UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1
    bin_path = Path(args.fos_image_bin).resolve() if args.fos_image_bin else None
    return run_e2e(bin_path)


if __name__ == "__main__":
    sys.exit(main())
