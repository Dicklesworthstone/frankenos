#!/usr/bin/env python3
"""REL.08 G3 (fos-rke9l: fos-hv4, fos-v6r, fos-285) integrated unit + E2E harness.

Prerequisites:
  - Python 3.11+ (stdlib only)
  - Repository Nerve definitions under `nerve/lease.nerve`

Invocation:
  python3 -IB scripts/test_rel08_e2e.py --bin PATH_TO_NERVEC [--unit] [--e2e]

Each attempt creates private scratch directories and a new service. Closing
the lifetime pipe tears down the service. A passing check removes its scratch
directory; a failing check keeps it and names it in its report.
The reference unit covers fos-hv4. The command and alias unit covers fos-v6r.
The repeated subprocess matrix below joins both and includes missing inputs.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
import platform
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
sys.path.insert(0, str(ROOT / "scripts"))
import check_rel08 as rel08  # noqa: E402

CHECKER = ROOT / "scripts" / "check_rel08.py"
MANUAL = ROOT / "docs" / "spec" / "nerve.md"
README = ROOT / "README.md"
NERVE_DIR = ROOT / "nerve"
SOURCE = NERVE_DIR / "lease.nerve"


def _strip_scratch_dirs(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_scratch_dirs(v)
            for k, v in obj.items()
            if k not in ("scratch_dir", "parent_scratch_dir")
        }
    if isinstance(obj, list):
        return [_strip_scratch_dirs(v) for v in obj]
    return obj


def _cleanup_scratch_dirs(obj: Any) -> None:
    if isinstance(obj, dict):
        for key in ("scratch_dir", "parent_scratch_dir"):
            val = obj.get(key)
            if isinstance(val, str) and val:
                shutil.rmtree(val, ignore_errors=True)
        for v in obj.values():
            _cleanup_scratch_dirs(v)
    elif isinstance(obj, list):
        for v in obj:
            _cleanup_scratch_dirs(v)

# Frozen fos-i8poc installed-reference & full-manual E2E matrix (separate from fos-rke9l 12-case matrix
# so existing agt01.rs `cases_passed == 24` contract stays 100% intact while --suite installed|all runs all).
INSTALLED_FROZEN_CASES: tuple[tuple[str, list[str], int, str], ...] = (
    ("fos-i8poc-installed-all-shipped-interfaces-clean", ["check-installed", "--mutate", "none"], 0, "InstalledReferenceVerified"),
    ("fos-i8poc-missing-whole-interface-rejected", ["check-installed", "--mutate", "missing-interface"], 1, "MissingInterface"),
    ("fos-i8poc-added-method-rejected", ["check-installed", "--mutate", "added-method"], 1, "AddedMethod"),
    ("fos-i8poc-changed-default-rejected", ["check-installed", "--mutate", "changed-default"], 1, "DefaultMismatch"),
    ("fos-i8poc-stale-error-code-rejected", ["check-installed", "--mutate", "stale-error-code"], 1, "StaleErrorCode"),
    ("fos-i8poc-renamed-alias-rejected", ["check-installed", "--mutate", "renamed-alias"], 1, "RenamedAlias"),
    ("fos-i8poc-hidden-command-leak-rejected", ["check-installed", "--mutate", "hidden-leak"], 1, "HiddenCommandLeaked"),
    ("fos-i8poc-stale-installed-bundle-after-source-change", ["check-installed", "--mutate", "source-changed-stale-install"], 1, "StaleInstalledBundle"),
    ("fos-i8poc-full-manual-and-refusal-controls-pass", ["check-full-manual", "--mutate", "none"], 0, "FullManualVerified"),
    ("fos-i8poc-hidden-manual-heading-denominator-protected", ["check-full-manual", "--mutate", "hide-heading"], 1, "DenominatorShrinkage"),
    ("fos-i8poc-deleted-manual-example-denominator-protected", ["check-full-manual", "--mutate", "delete-example"], 1, "DenominatorShrinkage"),
    ("fos-i8poc-noop-success-without-work-rejected", ["check-full-manual", "--mutate", "noop-success"], 1, "NoOpSuccessClaim"),
    ("fos-i8poc-silent-g1-sample-substitution-rejected", ["check-full-manual", "--mutate", "silent-g1-substitution"], 1, "SilentBackendSubstitution"),
    ("fos-i8poc-missing-nerve-dir-did-not-run", ["check-installed", "--nerve-dir", "/nonexistent/nerve"], 2, "MissingNerveInput"),
    ("fos-i8poc-missing-binary-did-not-run", ["check-installed"], 2, "MissingExternalCliBinary"),
)

FROZEN_CASES: tuple[tuple[str, list[str], int, str], ...] = (
    ("fos-hv4-nerve-reference-in-sync", ["check-ref", "--mutate", "none"], 0, "ReferenceInSync"),
    ("fos-hv4-renamed-nerve-arg-stale-doc-rejected", ["check-ref", "--mutate", "rename-arg-stale-doc"], 1, "ReferenceSyntaxDrift"),
    ("fos-v6r-alias-collision-rejected", ["check-ref", "--mutate", "alias-collision"], 1, "AliasCollision"),
    ("fos-v6r-non-r0-typo-alias-rejected", ["check-ref", "--mutate", "non-r0-alias"], 1, "NonR0IntentCorrectionForbidden"),
    ("fos-v6r-clean-manual-examples-pass", ["check-manual", "--mutate", "none"], 0, "ManualExamplesVerified"),
    ("fos-v6r-renamed-option-stale-manual-rejected", ["check-manual", "--mutate", "renamed-option"], 1, "StaleManualExample"),
    ("fos-v6r-write-command-typo-refused", ["check-manual", "--mutate", "write-typo-refused"], 1, "StaleManualExample"),
    ("fos-285-missing-nerve-did-not-run-exit-2", ["check-ref", "--nerve", "/nonexistent/missing.nerve"], 2, "MissingNerveInput"),
    ("fos-v6r-nondiscovery-read-typo-refused", ["check-manual", "--mutate", "read-typo"], 1, "StaleManualExample"),
    ("fos-v6r-live-revoke-refused", ["check-manual", "--mutate", "live-revoke"], 1, "StaleManualExample"),
    ("fos-285-missing-binary", ["check-manual"], 2, "MissingExternalCliBinary"),
    ("fos-285-missing-manual", ["check-manual", "--manual", "/nonexistent/missing.md"], 2, "MissingManual"),
)


class Rel08UnitTests(unittest.TestCase):
    binary: Path

    def test_fos_hv4_nerve_parse_and_drift_detection(self) -> None:
        nerve_text = (ROOT / "nerve" / "lease.nerve").read_text(encoding="utf-8")
        parsed = rel08.parse_nerve_text(nerve_text, "lease.nerve")
        self.assertEqual(parsed["interface"], "fos.lease")
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(len(parsed["methods"]), 4)

        ref1 = rel08.render_command_reference(parsed)
        ref2 = rel08.render_command_reference(parsed)
        self.assertEqual(ref1["reference_digest"], ref2["reference_digest"])

        ok = rel08.verify_reference_matches_nerve(nerve_text, ref1, "lease.nerve")
        self.assertEqual(ok["status"], "passed")

        # Change versioned Nerve argument while keeping old reference -> ReferenceSyntaxDrift!
        mutated = nerve_text.replace("expected_token: u64", "fence_epoch: u64", 1)
        drift = rel08.verify_reference_matches_nerve(mutated, ref1, "lease.nerve")
        self.assertEqual(drift["status"], "failed")
        self.assertEqual(drift["code"], "ReferenceSyntaxDrift")
        self.assertIn("--fence-epoch", drift["drifts"][0]["missing_documented_flags"])
        self.assertIn("--expected-token", drift["drifts"][0]["stale_documented_flags"])
        for source, reference in [
            (nerve_text.replace("Duration = 30m", "Duration = 5m"), ref1),
            (nerve_text, dict(ref1, interface="other.lease")),
            (nerve_text, dict(ref1, noun="other")),
        ]:
            self.assertEqual(rel08.verify_reference_matches_nerve(source, reference, "lease.nerve")["code"],
                             "ReferenceSyntaxDrift")
        changed = dict(ref1, markdown=ref1["markdown"].replace("--rel-path", "--obsolete"))
        self.assertEqual(rel08.verify_reference_matches_nerve(nerve_text, changed, "lease.nerve")["status"], "failed")
        self.assertEqual(
            rel08.verify_reference_matches_nerve(nerve_text, dict(ref1, version=True), "lease.nerve")["code"],
            "ReferenceSyntaxDrift",
        )
        self.assertEqual(
            rel08.verify_reference_matches_nerve(nerve_text, dict(ref1, methods=None), "lease.nerve")["code"],
            "ReferenceSyntaxDrift",
        )
        # Wave 11: commented-out method declarations must not pollute parse_nerve_text; strict JSON & Unicode canary checks.
        commented = nerve_text + "\n// method phantom(x: Text) -> bool { effect R0; }\n"
        self.assertEqual(len(rel08.parse_nerve_text(commented, "lease.nerve")["methods"]), 4)
        self.assertEqual(rel08.verify_reference_matches_nerve(nerve_text, ["not-a-dict"], "lease.nerve")["code"], "ReferenceSyntaxDrift")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            rel08._strict_json_loads('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            rel08._strict_json_loads('{"a": NaN}')
        self.assertTrue(rel08._secret_leaked(b'{"leak": "\\u0052EL08_CANARY_x"}', "REL08_CANARY_x"))
        self.assertFalse(rel08._secret_leaked(b'{"leak": "clean"}', "REL08_CANARY_x"))
        real = rel08.check_generated_reference(self.binary, SOURCE, None, False)
        self.assertEqual(real["methods_verified"], 4)
        renamed = rel08.check_generated_reference(self.binary, SOURCE, None, True)
        self.assertIn("reference.md", renamed["different"])
        self.assertIn("cli_surface.json", renamed["different"])
        self.assertEqual(renamed["drifts"][0]["missing_documented_flags"], ["--subtree-path"])
        _cleanup_scratch_dirs(renamed)

    def test_fos_v6r_intent_correction_and_stale_manual_rejection(self) -> None:
        nerve_path = ROOT / "nerve" / "lease.nerve"
        parsed = rel08.parse_nerve_text(nerve_path.read_text(encoding="utf-8"), "lease.nerve")
        ref = rel08.render_command_reference(parsed)

        public = {"methods": {"capabilities": {"effect": "R0", "local_r0_discovery": True}}}
        self.assertEqual(rel08.check_typo_alias_policy(public, {"capabilitie": "capabilities"})["status"], "passed")
        fake_public = {"methods": {"capabilities": {"effect": "R0", "local_r0_discovery": "false"}}}
        self.assertEqual(rel08.check_typo_alias_policy(fake_public, {"capabilitie": "capabilities"})["code"], "NotPublicDiscovery")
        self.assertEqual(rel08.check_typo_alias_policy(ref, {"lst": "list"})["code"], "NotPublicDiscovery")
        self.assertEqual(rel08.check_typo_alias_policy(ref, {"show": "list"})["code"], "AliasCollision")
        self.assertEqual(rel08.check_typo_alias_policy(ref, {"revok": "revoke"})["code"], "NonR0IntentCorrectionForbidden")
        # Wave 11: malformed inputs to typo-alias policy & manual runner fail closed without uncaught exceptions.
        self.assertEqual(rel08.check_typo_alias_policy(None, {"a": "b"})["code"], "MalformedAliasInput")  # type: ignore[arg-type]
        self.assertEqual(rel08.check_typo_alias_policy({"methods": {"list": "not-a-dict"}}, {"lst": "list"})["code"], "MalformedAliasInput")
        self.assertEqual(rel08.check_typo_alias_policy(ref, {123: "list"})["code"], "MalformedAliasInput")  # type: ignore[dict-item]
        self.assertEqual(rel08.run_manual_examples_in_isolated_profile(nerve_path, "abcde", binary=self.binary)["code"], "IncompleteManual")  # type: ignore[arg-type]
        self.assertEqual(rel08.run_manual_examples_in_isolated_profile(nerve_path, [1, 2, 3, 4, 5], binary=self.binary)["code"], "InvalidManualBinding")  # type: ignore[list-item]

        # Manual example with renamed option fails with actual exit status & stale instruction!
        examples = rel08.manual_examples(MANUAL)
        self.assertEqual(len(examples), 5)
        for original, replacement in [
            ('"$KEY"', "'$KEY'"), ('"$KEY"', "private-literal"), ('"$KEY"', "$KEY"),
            ('"$SOCKET"', "'$SOCKET'"), ('"$SOCKET"', "$SOCKET"),
            ('--idempotency-key "$KEY"', "--idempotency-key=private-literal"),
        ]:
            broken = examples.copy()
            broken[2] = broken[2].replace(original, replacement)
            denied = rel08.run_manual_examples_in_isolated_profile(nerve_path, broken, binary=self.binary)
            self.assertEqual(denied["code"], "InvalidManualBinding")
            self.assertNotIn("private-literal", json.dumps(denied))
        self.assertEqual(rel08.run_manual_examples_in_isolated_profile(nerve_path, [], binary=self.binary)["status"], "failed")
        examples[1] = examples[1].replace("--rel-path", "--renamed-path")
        stale = rel08.run_manual_examples_in_isolated_profile(nerve_path, examples, binary=self.binary)
        self.assertEqual(stale["status"], "failed")
        self.assertEqual(stale["code"], "StaleManualExample")
        self.assertEqual(stale["stale_failures"][0]["actual_exit_status"], 2)
        self.assertIn("--renamed-path", stale["stale_failures"][0]["stale_instruction"])
        _cleanup_scratch_dirs(stale)

    def test_fos_i8poc_full_shipped_inventory_and_negative_controls(self) -> None:
        # Discover and independently parse ALL shipped Nerve definitions (lease + workspace + plane = 115 methods).
        files = rel08.discover_shipped_nerve_files(NERVE_DIR)
        names = {p.name for p in files}
        self.assertTrue(rel08.SHIPPED_NERVE_MINIMUM.issubset(names))
        parsed = [rel08.parse_nerve_interface(p.read_text(encoding="utf-8"), p.name) for p in files]
        by_iface = {p["interface_version"]: p for p in parsed}
        self.assertEqual(len(by_iface["fos.lease@1"]["methods"]), 4)
        self.assertEqual(len(by_iface["fos.workspace@3"]["methods"]), 39)
        self.assertEqual(len(by_iface["fos.plane@1"]["methods"]), 72)
        self.assertGreaterEqual(sum(len(p["methods"]) for p in parsed), 115)

        # Clean full installed reference outside source checkout + broad/narrow toon/json/human discovery.
        clean = rel08.reconcile_installed_reference(self.binary, NERVE_DIR, mutate="none")
        self.assertEqual(clean["status"], "passed", json.dumps(clean, indent=2))
        self.assertEqual(clean["code"], "InstalledReferenceVerified")
        self.assertEqual(clean["offline_check"], "InstalledBundleOfflineClean")
        self.assertGreaterEqual(clean["interfaces_verified"], 3)
        self.assertGreaterEqual(clean["methods_verified"], 115)
        self.assertIs(clean["qualifies_g3_release"], False)

        # Planted negative controls required by fos-i8poc acceptance criteria.
        for mutation, expected_code in (
            ("missing-interface", "MissingInterface"),
            ("added-method", "AddedMethod"),
            ("changed-default", "DefaultMismatch"),
            ("stale-error-code", "StaleErrorCode"),
            ("renamed-alias", "RenamedAlias"),
            ("hidden-leak", "HiddenCommandLeaked"),
            ("source-changed-stale-install", "StaleInstalledBundle"),
        ):
            bad = rel08.reconcile_installed_reference(self.binary, NERVE_DIR, mutate=mutation)
            self.assertEqual(bad["status"], "failed", f"{mutation} unexpectedly passed: {bad}")
            self.assertEqual(bad["code"], expected_code, f"{mutation} returned wrong code: {bad}")
            _cleanup_scratch_dirs(bad)

        # Wave 11 offline security & fail-closed regressions on verify_installed_bundle_offline.
        with tempfile.TemporaryDirectory(prefix="fos-rel08-w11-") as td:
            base_prefix = Path(td) / "base"
            inst = rel08.install_reference_bundle(self.binary, NERVE_DIR, base_prefix)
            ok_off = rel08.verify_installed_bundle_offline(inst["installed_bin"], base_prefix)
            self.assertEqual(ok_off["status"], "passed", ok_off)
            self.assertEqual(ok_off["code"], "InstalledBundleOfflineClean")

            def clone_prefix(tag: str) -> tuple[Path, Path, Path]:
                dst = Path(td) / tag
                shutil.copytree(base_prefix, dst)
                return dst, dst / "bin" / "nervec", dst / "share" / "frankenos" / "reference"

            # 1. Path traversal in stem -> UnsafePath.
            p1, b1, r1 = clone_prefix("bad-stem")
            m1 = rel08._strict_json_loads((r1 / "installed_manifest.json").read_bytes())
            m1["interfaces"][0]["stem"] = "../escape"
            (r1 / "installed_manifest.json").write_text(json.dumps(m1), encoding="utf-8")
            self.assertEqual(rel08.verify_installed_bundle_offline(b1, p1)["code"], "UnsafePath")

            # 2. Vacuous empty files map -> EmptyBundleFiles.
            p2, b2, r2 = clone_prefix("empty-files")
            m2 = rel08._strict_json_loads((r2 / "installed_manifest.json").read_bytes())
            m2["interfaces"][0]["files"] = {}
            (r2 / "installed_manifest.json").write_text(json.dumps(m2), encoding="utf-8")
            self.assertEqual(rel08.verify_installed_bundle_offline(b2, p2)["code"], "EmptyBundleFiles")

            # 3. Path traversal in fname -> UnsafePath.
            p3, b3, r3 = clone_prefix("bad-fname")
            m3 = rel08._strict_json_loads((r3 / "installed_manifest.json").read_bytes())
            m3["interfaces"][0]["files"]["../error_dictionary.json"] = "sha256:" + "0" * 64
            (r3 / "installed_manifest.json").write_text(json.dumps(m3), encoding="utf-8")
            self.assertEqual(rel08.verify_installed_bundle_offline(b3, p3)["code"], "UnsafePath")

            # 4. Untracked extra file inside bundle dir -> UnexpectedBundleArtifact.
            p4, b4, r4 = clone_prefix("extra-file")
            (r4 / "lease" / "rogue.txt").write_text("untracked", encoding="utf-8")
            self.assertEqual(rel08.verify_installed_bundle_offline(b4, p4)["code"], "UnexpectedBundleArtifact")

            # 5. Bool/int confusion in appendix_d2 ("ok": False == 0) -> StaleErrorCode.
            p5, b5, r5 = clone_prefix("bool-d2")
            ed5 = rel08._strict_json_loads((r5 / "error_dictionary.json").read_bytes())
            ed5["appendix_d2"]["ok"] = False
            ed5_txt = json.dumps(ed5, indent=2, sort_keys=True) + "\n"
            (r5 / "error_dictionary.json").write_text(ed5_txt, encoding="utf-8")
            m5 = rel08._strict_json_loads((r5 / "installed_manifest.json").read_bytes())
            m5["error_dictionary_sha256"] = rel08.sha256_text(ed5_txt)
            (r5 / "installed_manifest.json").write_text(json.dumps(m5), encoding="utf-8")
            self.assertEqual(rel08.verify_installed_bundle_offline(b5, p5)["code"], "StaleErrorCode")

            # 6. Bool method_count=True and non-dict manifest -> MalformedInstalledManifest (no crash).
            p6, b6, r6 = clone_prefix("bool-mc")
            m6 = rel08._strict_json_loads((r6 / "installed_manifest.json").read_bytes())
            m6["interfaces"][0]["method_count"] = True
            (r6 / "installed_manifest.json").write_text(json.dumps(m6), encoding="utf-8")
            self.assertEqual(rel08.verify_installed_bundle_offline(b6, p6)["code"], "MalformedInstalledManifest")

            p7, b7, r7 = clone_prefix("list-manifest")
            (r7 / "installed_manifest.json").write_text("[]", encoding="utf-8")
            self.assertEqual(rel08.verify_installed_bundle_offline(b7, p7)["code"], "MalformedInstalledManifest")

            # 7. Symlink installed_manifest.json -> SymlinkNotPermitted.
            p8, b8, r8 = clone_prefix("sym-manifest")
            real_m = p8 / "real_manifest.json"
            shutil.move(str(r8 / "installed_manifest.json"), str(real_m))
            (r8 / "installed_manifest.json").symlink_to(real_m)
            self.assertEqual(rel08.verify_installed_bundle_offline(b8, p8)["code"], "SymlinkNotPermitted")

    def test_fos_i8poc_full_manual_and_denominator_protection(self) -> None:
        clean = rel08.check_full_manual(self.binary, SOURCE, MANUAL, README, mutate="none")
        self.assertEqual(clean["status"], "passed", json.dumps(clean, indent=2))
        self.assertEqual(clean["code"], "FullManualVerified")
        self.assertTrue(clean["refused_example_verified"])
        self.assertTrue(clean["independent_postcondition_verified"])
        self.assertTrue(clean["backend_binding_verified"])
        self.assertIs(clean["qualifies_g3_release"], False)

        for mutation, expected_code in (
            ("hide-heading", "DenominatorShrinkage"),
            ("delete-example", "DenominatorShrinkage"),
            ("noop-success", "NoOpSuccessClaim"),
            ("silent-g1-substitution", "SilentBackendSubstitution"),
        ):
            bad = rel08.check_full_manual(self.binary, SOURCE, MANUAL, README, mutate=mutation)
            self.assertEqual(bad["status"], "failed", f"{mutation} unexpectedly passed: {bad}")
            self.assertEqual(bad["code"], expected_code, f"{mutation} returned wrong code: {bad}")
            _cleanup_scratch_dirs(bad)

    def test_symlink_install_root_and_manual_probe_and_teardown_failures_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rel08-symlink-root-") as td:
            root = Path(td)
            real_target = root / "real_prefix"
            real_target.mkdir()
            link_prefix = root / "link_prefix"
            link_prefix.symlink_to(real_target)

            # Public CLI entry: check-installed against a symlink --install-root must fail closed.
            proc = subprocess.run(
                [
                    sys.executable,
                    "-IB",
                    str(CHECKER),
                    "check-installed",
                    "--bin",
                    str(self.binary),
                    "--nerve-dir",
                    str(NERVE_DIR),
                    "--install-root",
                    str(link_prefix),
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, f"expected exit 1 for symlink install_root: {proc.stdout}\n{proc.stderr}")
            out = json.loads(proc.stdout)
            self.assertEqual(out["status"], "failed", out)
            self.assertEqual(out["code"], "SymlinkNotPermitted", out)
            self.assertFalse((real_target / "share").exists(), "symlink install_root must not be written through")

            # Direct reconcile_installed_reference with symlink install_root must also fail closed.
            direct = rel08.reconcile_installed_reference(self.binary, NERVE_DIR, install_root=link_prefix)
            self.assertEqual(direct["status"], "failed", direct)
            self.assertEqual(direct["code"], "SymlinkNotPermitted", direct)

            # verify_installed_bundle_offline early failures must carry non-empty drifts.
            off_sym = rel08.verify_installed_bundle_offline(self.binary, link_prefix)
            self.assertEqual(off_sym["code"], "SymlinkNotPermitted")
            self.assertTrue(off_sym.get("drifts"), off_sym)
            missing_dir = root / "empty_prefix"
            missing_dir.mkdir()
            off_miss = rel08.verify_installed_bundle_offline(self.binary, missing_dir)
            self.assertEqual(off_miss["code"], "MissingInstalledReference")
            self.assertTrue(off_miss.get("drifts"), off_miss)

            # Public CLI entry: check-full-manual must fail when the postcondition lease list
            # fails (nonzero exit + ok:false) OR when hosted-sample exits nonzero on teardown.
            def make_fault_shim(tag: str, mode: str) -> Path:
                state_file = root / f"{tag}.count"
                shim = root / f"nervec_{tag}.py"
                shim.write_text(
                    f"#!{sys.executable}\n"
                    "import json, subprocess, sys\n"
                    "from pathlib import Path\n"
                    f"REAL = {str(self.binary.resolve())!r}\n"
                    f"STATE = Path({str(state_file)!r})\n"
                    f"MODE = {mode!r}\n"
                    "argv = sys.argv[1:]\n"
                    "if argv[:2] == ['hosted-sample', '--serve']:\n"
                    "    n = int(STATE.read_text()) + 1 if STATE.exists() else 1\n"
                    "    STATE.write_text(str(n))\n"
                    "    proc = subprocess.run([REAL, *argv], check=False)\n"
                    "    if MODE == 'bad-teardown' and n == 2:\n"
                    "        sys.stderr.write('simulated server teardown error\\n')\n"
                    "        sys.exit(1)\n"
                    "    sys.exit(proc.returncode)\n"
                    "if MODE == 'bad-probe' and len(argv) >= 5 and argv[0] == 'fos' and argv[1] == '--socket' and argv[3:5] == ['lease', 'list']:\n"
                    "    n = int(STATE.read_text()) if STATE.exists() else 0\n"
                    "    if n == 2:\n"
                    "        sys.stdout.write(json.dumps({'ok': False, 'data': {'leases': []}, 'meta': {'embedding': 'Hosted', 'schema': 'fos.lease.list.v1'}}))\n"
                    "        sys.stdout.write('\\n')\n"
                    "        sys.exit(1)\n"
                    "proc = subprocess.run([REAL, *argv], check=False)\n"
                    "sys.exit(proc.returncode)\n",
                    encoding="utf-8",
                )
                shim.chmod(0o755)
                return shim

            for mode, exp_code in (
                ("bad-probe", "PostconditionProbeFailed"),
                ("bad-teardown", "SampleTeardownFailed"),
            ):
                shim = make_fault_shim(mode.replace("-", "_"), mode)
                res_proc = subprocess.run(
                    [
                        sys.executable,
                        "-IB",
                        str(CHECKER),
                        "check-full-manual",
                        "--bin",
                        str(shim),
                        "--nerve",
                        str(SOURCE),
                        "--manual",
                        str(MANUAL),
                        "--readme",
                        str(README),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(res_proc.returncode, 1, f"{mode}: {res_proc.stdout}\n{res_proc.stderr}")
                payload = json.loads(res_proc.stdout)
                self.assertEqual(payload["status"], "failed", payload)
                self.assertEqual(payload["code"], exp_code, payload)
                _cleanup_scratch_dirs(payload)

    def test_scratch_directories_removed_on_pass_and_retained_with_name_on_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rel08-scratch-lifecycle-") as td:
            root = Path(td)

            def run_isolated(label: str, cli_args: list[str]) -> tuple[subprocess.CompletedProcess[str], dict[str, Any], list[Path]]:
                case_tmp = root / label
                case_tmp.mkdir()
                env = os.environ.copy()
                env["TMPDIR"] = str(case_tmp)
                env["TEMP"] = str(case_tmp)
                env["TMP"] = str(case_tmp)
                proc = subprocess.run(
                    [sys.executable, "-IB", str(CHECKER), *cli_args, "--bin", str(self.binary)],
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=60,
                    check=False,
                )
                payload = rel08._strict_json_loads(proc.stdout)
                leftovers = sorted(case_tmp.glob("rel08-*"))
                return proc, payload, leftovers

            pass_cases = (
                ("pass-ref", ["check-ref", "--mutate", "none"], "ReferenceInSync"),
                ("pass-manual", ["check-manual", "--mutate", "none"], "ManualExamplesVerified"),
                ("pass-installed", ["check-installed", "--mutate", "none"], "InstalledReferenceVerified"),
                ("pass-full-manual", ["check-full-manual", "--mutate", "none"], "FullManualVerified"),
            )
            for label, args, exp_code in pass_cases:
                proc, payload, leftovers = run_isolated(label, args)
                self.assertEqual(proc.returncode, 0, f"{label}: {proc.stdout}\n{proc.stderr}")
                self.assertEqual(payload["code"], exp_code, payload)
                self.assertNotIn("scratch_dir", payload, f"{label} should not report scratch_dir on pass")
                self.assertEqual(leftovers, [], f"{label} left rel08-* folders in TMPDIR: {leftovers}")

            fail_cases = (
                ("fail-ref", ["check-ref", "--mutate", "rename-arg-stale-doc"], "ReferenceSyntaxDrift", "rel08-ref-"),
                ("fail-manual", ["check-manual", "--mutate", "renamed-option"], "StaleManualExample", "rel08-profile-"),
                ("fail-installed", ["check-installed", "--mutate", "missing-interface"], "MissingInterface", "rel08-installed-"),
                ("fail-full-manual", ["check-full-manual", "--mutate", "noop-success"], "NoOpSuccessClaim", "rel08-fullman-"),
            )
            for label, args, exp_code, prefix in fail_cases:
                proc, payload, leftovers = run_isolated(label, args)
                self.assertEqual(proc.returncode, 1, f"{label}: {proc.stdout}\n{proc.stderr}")
                self.assertEqual(payload["code"], exp_code, payload)
                named = payload.get("scratch_dir")
                self.assertIsInstance(named, str, f"{label} must name retained scratch_dir: {payload}")
                named_path = Path(named)
                self.assertTrue(named_path.is_dir(), f"{label} scratch_dir missing on disk: {named}")
                self.assertTrue(named_path.name.startswith(prefix), f"{label} unexpected prefix: {named}")
                self.assertEqual(
                    [p.resolve() for p in leftovers],
                    [named_path.resolve()],
                    f"{label} expected exactly the named scratch folder, found {leftovers}",
                )

            # Early failure on symlink install_root must not create any rel08-* scratch dir.
            real_target = root / "symlink-target"
            real_target.mkdir()
            link_prefix = root / "symlink-install-root"
            link_prefix.symlink_to(real_target)
            proc, payload, leftovers = run_isolated(
                "fail-symlink-install-root",
                ["check-installed", "--nerve-dir", str(NERVE_DIR), "--install-root", str(link_prefix)],
            )
            self.assertEqual(proc.returncode, 1, f"symlink: {proc.stdout}\n{proc.stderr}")
            self.assertEqual(payload["code"], "SymlinkNotPermitted", payload)
            self.assertNotIn("scratch_dir", payload, payload)
            self.assertEqual(leftovers, [], f"symlink install_root left rel08-* folders: {leftovers}")


def run_e2e(binary: Path, tree: str | None) -> int:
    run_id = f"rel08-{uuid.uuid4().hex[:10]}"
    canary = f"REL08_CANARY_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    attempt_digests: list[str] = []
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    fixture = hashlib.sha256(SOURCE.read_bytes() + b"\0" + MANUAL.read_bytes()).hexdigest()
    expected = Counter((f"attempt-{a}", name) for a in (1, 2) for name, *_ in FROZEN_CASES)
    if len(expected) != 24 or any(n != 1 for n in expected.values()):
        raise ValueError("incomplete or duplicated REL.08 case inventory")

    for attempt in (1, 2):
        step_digests: list[str] = []
        for step, (case_id, cli_args, exp_rc, exp_code) in enumerate(FROZEN_CASES, start=1):
            env = os.environ.copy()
            env["FOS_REL08_CANARY"] = canary
            t0 = time.monotonic()
            binary_args = [] if case_id == "fos-285-missing-binary" else ["--bin", str(binary)]
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), *cli_args, *binary_args],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                timeout=30,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = rel08._secret_leaked(proc.stdout, canary) or rel08._secret_leaked(proc.stderr, canary)
            divergence: str | None = None
            obs_code = None
            try:
                parsed_out = rel08._strict_json_loads(proc.stdout)
                payload = parsed_out if isinstance(parsed_out, dict) else None
                obs_code = payload.get("code") if payload is not None else None
            except ValueError:
                payload = None
            if leaked:
                divergence = "canary leaked"
            elif proc.returncode != exp_rc:
                divergence = f"expected exit {exp_rc}, observed {proc.returncode}"
            elif payload is None:
                divergence = "invalid JSON payload"
            elif obs_code != exp_code:
                divergence = f"expected code {exp_code}, observed {obs_code}"
            elif payload.get("qualifies_g3_release") is not False:
                divergence = "qualifies_g3_release must remain false"
            elif payload.get("status") != {0: "passed", 1: "failed", 2: "did-not-run"}[exp_rc]:
                divergence = "verdict disagrees with process status"
            elif exp_code == "ReferenceInSync" and (
                type(payload.get("methods_verified")) is not int or payload["methods_verified"] != 4
            ):
                divergence = "incomplete reference inventory"
            elif exp_code == "ReferenceSyntaxDrift" and (
                not isinstance(payload.get("different"), list) or "reference.md" not in payload["different"]
            ):
                divergence = "mutation did not change the generated reference"
            elif exp_code == "ManualExamplesVerified" and (
                type(payload.get("examples_passed")) is not int or payload["examples_passed"] != 5
            ):
                divergence = "the full manual did not execute"
            elif exp_code == "StaleManualExample" and (
                not isinstance(payload.get("stale_failures"), list)
                or len(payload["stale_failures"]) != 1
                or not isinstance(payload["stale_failures"][0], dict)
                or type(payload["stale_failures"][0].get("actual_exit_status")) is not int
                or payload["stale_failures"][0]["actual_exit_status"] != (15 if case_id.endswith("live-revoke-refused") else 2)
            ):
                divergence = "unexpected manual refusal count or exit"
            elif case_id == "fos-v6r-renamed-option-stale-manual-rejected":
                sf = payload.get("stale_failures")
                if (
                    not isinstance(sf, list)
                    or not sf
                    or not isinstance(sf[0], dict)
                    or type(sf[0].get("actual_exit_status")) is not int
                    or sf[0]["actual_exit_status"] != 2
                    or not isinstance(sf[0].get("stale_instruction"), str)
                    or "--old-subtree" not in sf[0]["stale_instruction"]
                ):
                    divergence = "missing stale instruction or exit status details"

            if payload is not None:
                norm = json.dumps(
                    _strip_scratch_dirs(payload),
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                )
                step_digests.append(hashlib.sha256(norm.encode("utf-8")).hexdigest())
            else:
                step_digests.append(hashlib.sha256(proc.stdout).hexdigest())
            if divergence is None and payload is not None:
                _cleanup_scratch_dirs(payload)
            events.append({
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": step,
                "case": case_id,
                "fixture_sha256": fixture,
                "evidence_class": "Hosted",
                "expected": {"exit": exp_rc, "code": exp_code},
                "observed": {"exit": proc.returncode, "code": obs_code},
                "details": {k: payload[k] for k in ("reference_digest", "documented_digest", "expected_digest",
                            "different", "drifts", "examples_passed", "stale_failures") if payload and k in payload},
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": "python3 -IB scripts/check_rel08.py " + " ".join(cli_args)
                              + (" --bin PATH_TO_NERVEC" if binary_args else ""),
            })
        attempt_digests.append(hashlib.sha256(":".join(step_digests).encode()).hexdigest())

    det_ok = len(attempt_digests) == 2 and attempt_digests[0] == attempt_digests[1]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    seen = Counter((e["attempt"], e["case"]) for e in events)
    gaps = sorted((expected - seen).elements())
    unexpected = sorted((seen - expected).elements())
    passed = failed == 0 and det_ok and not gaps and not unexpected and len(events) == 24
    summary = {
        "run": run_id,
        "target": f"{platform.machine()}-{sys.platform}",
        "tree": tree,
        "binary_sha256": binary_hash,
        "fixture_sha256": fixture,
        "evidence_class": "Hosted",
        "qualifies_g3_release": False,
        "attempts": 2,
        "cases_expected": len(expected),
        "cases_unrun": len(gaps),
        "missing": gaps,
        "unexpected_or_duplicate": unexpected,
        "cases_total": len(events),
        "cases_passed": len(events) - failed,
        "cases_failed": failed,
        "deterministic_attempts_match": det_ok,
        "status": "passed" if passed else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
    return 0 if passed else 1


def run_installed_e2e(binary: Path, tree: str | None) -> int:
    """Run the frozen fos-i8poc installed-reference & full-manual E2E matrix (2 deterministic attempts)."""
    run_id = f"rel08-i8poc-{uuid.uuid4().hex[:10]}"
    canary = f"REL08_I8POC_CANARY_{uuid.uuid4().hex[:10]}"
    events: list[dict[str, Any]] = []
    attempt_digests: list[str] = []
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    h = hashlib.sha256()
    for p in (*rel08.discover_shipped_nerve_files(NERVE_DIR), MANUAL, README):
        if p.is_file():
            h.update(p.name.encode("utf-8") + b"\0" + p.read_bytes() + b"\0")
    fixture = h.hexdigest()

    expected = Counter((f"attempt-{a}", name) for a in (1, 2) for name, *_ in INSTALLED_FROZEN_CASES)
    expected_total = len(INSTALLED_FROZEN_CASES) * 2
    if len(expected) != expected_total or any(n != 1 for n in expected.values()):
        raise ValueError("incomplete or duplicated fos-i8poc case inventory")

    for attempt in (1, 2):
        step_digests: list[str] = []
        for step, (case_id, cli_args, exp_rc, exp_code) in enumerate(INSTALLED_FROZEN_CASES, start=1):
            env = os.environ.copy()
            env["FOS_REL08_CANARY"] = canary
            t0 = time.monotonic()
            binary_args = [] if case_id == "fos-i8poc-missing-binary-did-not-run" else ["--bin", str(binary)]
            proc = subprocess.run(
                [sys.executable, "-IB", str(CHECKER), *cli_args, *binary_args],
                cwd=str(ROOT),
                capture_output=True,
                env=env,
                check=False,
                timeout=60,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            leaked = rel08._secret_leaked(proc.stdout, canary) or rel08._secret_leaked(proc.stderr, canary)
            divergence: str | None = None
            obs_code = None
            try:
                parsed_out = rel08._strict_json_loads(proc.stdout)
                payload = parsed_out if isinstance(parsed_out, dict) else None
                obs_code = payload.get("code") if payload is not None else None
            except ValueError:
                payload = None
            if leaked:
                divergence = "canary leaked"
            elif proc.returncode != exp_rc:
                divergence = f"expected exit {exp_rc}, observed {proc.returncode}"
            elif payload is None:
                divergence = "invalid JSON payload"
            elif obs_code != exp_code:
                divergence = f"expected code {exp_code}, observed {obs_code}"
            elif payload.get("qualifies_g3_release") is not False:
                divergence = "qualifies_g3_release must remain false"
            elif payload.get("status") != {0: "passed", 1: "failed", 2: "did-not-run"}[exp_rc]:
                divergence = "verdict disagrees with process status"
            elif exp_code == "InstalledReferenceVerified" and (
                type(payload.get("interfaces_verified")) is not int
                or payload["interfaces_verified"] < 3
                or type(payload.get("methods_verified")) is not int
                or payload["methods_verified"] < 115
            ):
                divergence = "incomplete installed interface or method coverage"
            elif exp_code == "FullManualVerified" and (
                type(payload.get("examples_passed")) is not int or payload["examples_passed"] < 7
            ):
                divergence = "incomplete full manual execution"

            # Canonicalize deterministic fields (strip temp path variations in offline check if any).
            det_basis = json.dumps(
                {
                    "rc": proc.returncode,
                    "status": payload.get("status") if payload else None,
                    "code": obs_code,
                    "interfaces_verified": payload.get("interfaces_verified") if payload else None,
                    "methods_verified": payload.get("methods_verified") if payload else None,
                    "per_interface_counts": payload.get("per_interface_counts") if payload else None,
                    "input_digests": payload.get("input_digests") if payload else None,
                    "examples_passed": payload.get("examples_passed") if payload else None,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            step_digests.append(hashlib.sha256(det_basis.encode("utf-8")).hexdigest())
            if divergence is None and payload is not None:
                _cleanup_scratch_dirs(payload)
            events.append({
                "run": run_id,
                "attempt": f"attempt-{attempt}",
                "step": step,
                "case": case_id,
                "fixture_sha256": fixture,
                "evidence_class": "Hosted",
                "expected": {"exit": exp_rc, "code": exp_code},
                "observed": {"exit": proc.returncode, "code": obs_code},
                "details": {
                    k: payload[k]
                    for k in (
                        "interfaces_verified",
                        "methods_verified",
                        "per_interface_counts",
                        "input_digests",
                        "installed_manifest_sha256",
                        "offline_check",
                        "examples_passed",
                        "first_divergence",
                    )
                    if payload and k in payload
                },
                "first_divergence": divergence,
                "leaked_canary": leaked,
                "elapsed_ms": elapsed_ms,
                "replay_cmd": "python3 -IB scripts/check_rel08.py " + " ".join(cli_args)
                              + (" --bin PATH_TO_NERVEC" if binary_args else ""),
            })
        attempt_digests.append(hashlib.sha256(":".join(step_digests).encode()).hexdigest())

    det_ok = len(attempt_digests) == 2 and attempt_digests[0] == attempt_digests[1]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    seen = Counter((e["attempt"], e["case"]) for e in events)
    gaps = sorted((expected - seen).elements())
    unexpected = sorted((seen - expected).elements())
    passed = failed == 0 and det_ok and not gaps and not unexpected and len(events) == expected_total
    summary = {
        "run": run_id,
        "suite": "fos-i8poc-installed",
        "target": f"{platform.machine()}-{sys.platform}",
        "tree": tree,
        "binary_sha256": binary_hash,
        "fixture_sha256": fixture,
        "evidence_class": "Hosted",
        "qualifies_g3_release": False,
        "attempts": 2,
        "cases_expected": len(expected),
        "cases_unrun": len(gaps),
        "missing": gaps,
        "unexpected_or_duplicate": unexpected,
        "cases_total": len(events),
        "cases_passed": len(events) - failed,
        "cases_failed": failed,
        "deterministic_attempts_match": det_ok,
        "status": "passed" if passed else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="REL.08 G3 unit and E2E harness")
    parser.add_argument("--unit", action="store_true")
    parser.add_argument("--e2e", action="store_true")
    parser.add_argument(
        "--suite",
        choices=("rke9l", "installed", "all"),
        default="rke9l",
        help="E2E suite: rke9l (24-case agt01 contract), installed (30-case fos-i8poc matrix), or all",
    )
    parser.add_argument("--bin", type=Path)
    parser.add_argument("--tree", default=os.environ.get("FOS_REL08_TREE"))
    args = parser.parse_args()
    if not args.bin or not args.bin.is_file() or not os.access(args.bin, os.X_OK) or not SOURCE.is_file() or not MANUAL.is_file():
        print(json.dumps({"status": "did-not-run", "code": "MissingPrerequisite", "cases_unrun": 24,
                          "cases_passed": 0, "qualifies_g3_release": False}))
        return 2
    Rel08UnitTests.binary = args.bin.resolve()
    if not args.unit and not args.e2e:
        args.unit = True
        args.e2e = True
    if args.unit:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Rel08UnitTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        if not res.wasSuccessful():
            return 1
    if args.e2e:
        if args.suite == "rke9l":
            return run_e2e(args.bin.resolve(), args.tree)
        if args.suite == "installed":
            return run_installed_e2e(args.bin.resolve(), args.tree)
        rc1 = run_e2e(args.bin.resolve(), args.tree)
        rc2 = run_installed_e2e(args.bin.resolve(), args.tree)
        return 0 if (rc1 == 0 and rc2 == 0) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
