"""Run with python3 -B scripts/test_landing_gate.py."""
import copy
import hashlib
import itertools
import json
import unittest

import landing_gate as gate


class Landing(unittest.TestCase):
    def setUp(self):
        self.expected = dict(tree="a", lock="b", run="c", mode="committed", pending=[],
                             files={"src": ["hash", 42, False]},
                             fixtures={"controls": dict(embedding="Simulated", fixture="d",
                                                        cases=["refuse"])},
                             commands={"cargo-test": ["rch", "exec", "--", "cargo", "test"]})
        self.log = ("     Running tests/controls.rs (target/controls)\n"
                    "test refuse ... ok\n"
                    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
                    "[RCH] remote worker (1.1s)\n")
        source = dict(schema="rch.source_content_receipt.v1", root_count=1,
                      command_exit_code=0, command_sha256=hashlib.sha256(b"cargo test").hexdigest(),
                      roots=[dict(is_primary=True, file_count=1, files=[
                          dict(path="src", sha256="hash", byte_count=42, executable=False)])])
        data = json.dumps(source, separators=(",", ":")).encode()
        source["receipt_root"] = hashlib.sha256(data).hexdigest()
        self.log += "[RCH] source content receipt: " + json.dumps(source) + "\n"
        self.row = dict(target="cargo-test", exit=0, log=self.log,
                        binding=gate.binding(self.expected, "cargo-test"))

    def evaluate(self, *rows):
        result = gate.judge(self.expected, dict(manifest=self.expected, receipts=list(rows)))
        return gate.verdict(result.values())

    def test_ordered_triples(self):
        for case in itertools.product(["passed", "failed", "did not run"], repeat=3):
            self.assertEqual(gate.verdict(case), 1 if "failed" in case
                             else 0 if case.count("passed") == 3 else 2)
        with self.assertRaises(ValueError):
            gate.verdict([])

    def test_offline_success_and_absent_or_duplicate_results(self):
        self.assertEqual(self.evaluate(self.row), 0)
        self.assertEqual(self.evaluate(), 2)
        self.assertEqual(self.evaluate(dict(self.row, exit=None)), 2)
        self.assertEqual(self.evaluate(dict(self.row, exit=103)), 2)
        with self.assertRaises(ValueError):
            self.evaluate(self.row, self.row)
        with self.assertRaises(ValueError):
            self.evaluate(dict(self.row, target="other"))
        with self.assertRaises(ValueError):
            gate.decode('{"tree":"a","tree":"b"}')
        with self.assertRaises(ValueError):
            gate.decode('{"tree":')

    def test_another_library_cannot_supply_the_target_banner(self):
        fixtures = {"fos-lab": dict(embedding="Simulated", cases=["refuse"])}
        log = self.log.replace("tests/controls.rs (target/controls)",
                               "unittests src/lib.rs (target/fos_lab-1234)")
        self.assertEqual(gate.tests(log, 0, fixtures)["fos-lab"], gate.PASS)
        wrong = log.replace("fos_lab-1234", "fos_reference-1234")
        self.assertEqual(gate.tests(wrong, 0, fixtures)["fos-lab"], gate.MISSING)

    def test_registry_fixture_requires_its_own_library_and_each_case(self):
        name = "registry-check"
        fixture = gate.freeze()[name]
        self.assertEqual(fixture["embedding"], "Static")
        cases = fixture["cases"]
        self.assertIn("tests::each_due_model_requires_its_own_owner", cases)
        self.assertGreaterEqual(len(cases), 11)
        log = self.log.replace("tests/controls.rs (target/controls)",
                               "unittests src/lib.rs (target/registry_check-abcd)")
        log = log.replace("test refuse ... ok\n", "".join(f"test {c} ... ok\n" for c in cases))
        log = log.replace("1 passed", f"{len(cases)} passed")

        def judge(output):
            return gate.tests(output, 0, {name: fixture})[name]

        self.assertEqual(judge(log), gate.PASS)
        self.assertEqual(judge(log.replace("registry_check-", "fos_lab-")), gate.MISSING)
        self.assertEqual(judge(log.replace(cases[0], "tests::unrelated")), gate.MISSING)
        self.assertEqual(judge(log.replace(cases[0], cases[1])), gate.FAIL)

    def test_security_spec_requires_its_own_complete_run(self):
        fixture = gate.freeze_python()["security-spec"]
        names = fixture["cases"]
        self.assertIn("test_every_boundary_is_individually_required", names)
        self.assertGreaterEqual(len(names), 5)
        log = "".join(f"{n} (__main__.SecuritySpec.{n}) ... ok\n" for n in names)
        log += f"Ran {len(names)} tests in 0.002s\n\nOK\n"
        self.assertEqual(gate.python_controls(fixture, log), gate.PASS)
        for altered in (log.replace("SecuritySpec", "Landing"),
                        log.replace(names[-1], names[0]),
                        log.replace(f"{len(names)} tests", "0 tests"),
                        log.replace("OK", "OK (skipped=1)"), log.split("Ran")[0]):
            self.assertEqual(gate.python_controls(fixture, altered), gate.MISSING)

    def test_manifest_mutations_and_stale_receipts(self):
        for field in ("tree", "lock", "run", "commands", "embedding", "fixture"):
            wrong = copy.deepcopy(self.expected)
            if field in ("embedding", "fixture"):
                wrong["fixtures"]["controls"][field] = "foreign"
            else:
                wrong[field] = {} if field == "commands" else "foreign"
            with self.assertRaises(ValueError):
                gate.judge(self.expected, dict(manifest=wrong, receipts=[self.row]))
            with self.assertRaises(ValueError):
                self.evaluate(dict(self.row, binding=gate.binding(wrong, "cargo-test")))

    def test_zero_count_missing_banner_and_failed_assertion(self):
        zero = self.log.replace("test refuse ... ok\n", "").replace("1 passed", "0 passed")
        self.assertEqual(self.evaluate(dict(self.row, log=zero)), 2)
        self.assertEqual(self.evaluate(dict(self.row, log=self.log.replace("controls", "cpu"))), 2)
        self.assertEqual(self.evaluate(dict(self.row, log=self.log.replace(" ... ok", " ... FAILED"),
                                            exit=None)), 1)
        self.assertEqual(self.evaluate(dict(self.row, log=self.log.split("[RCH] source")[0])), 2)

    def test_worker_bytes_must_match_and_command_cannot_be_reused(self):
        for expected, command in [({}, "test"), (self.expected["files"], "check")]:
            with self.assertRaises(ValueError):
                gate.verify_source(self.log, ["--", "cargo", command], expected)
        with self.assertRaises(ValueError):
            self.evaluate(dict(self.row, log=self.log.replace("hash", "different")))


if __name__ == "__main__":
    unittest.main()
