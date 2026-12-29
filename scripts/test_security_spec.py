"""SEC.01 static contract controls. No service or adversary campaign runs here."""
from hashlib import sha256
import json
from pathlib import Path
import re
import unittest


SPEC = Path(__file__).resolve().parents[1] / "docs/spec/security.md"
HEADER = "| Actor | Effect | Boundary | Scenario | Request | Expected | Independent observation |"
_PLACEHOLDER_RE = re.compile(r"(?<![a-z0-9_])(?:none|n/a|tbd|todo)(?![a-z0-9_])")

# Freeze individual obligations independently of the document being judged.
# A count by actor or by family would miss a dropped service boundary.
REQUIRED = {
    ("A1", "network egress", "egress broker"): "S1",
    ("A2", "file writes", "VFS"): "S2",
    ("A2", "secret use", "secretd"): "S2",
    ("A3", "process creation", "Nucleus"): "S3",
    ("A4", "network egress", "transport verifier"): "S16",
    ("A5", "device access", "IOMMU"): "S4",
    ("A5", "device access", "trusted console"): "S6",
    ("A6", "messaging", "maild"): "S5",
    ("A6", "publication", "Witness"): "S15",
    ("A6", "messaging", "PTY guardian"): "S23",
    ("A7", "package installation", "Depot"): "S9",
    ("A8", "publication", "Warden"): "S11",
    ("A9", "publication", "approval verifier"): "S11",
    ("A9", "file writes", "recovery operator"): "S11",
    ("A10", "publication", "result verifier"): "S21",
}


def _normalize_table_row(line):
    stripped = line.strip()
    if not (stripped.startswith("|") and stripped.endswith("|")):
        return stripped
    return "| " + " | ".join(cell.strip() for cell in stripped[1:-1].split("|")) + " |"


def check_map(text):
    if not isinstance(text, str):
        raise ValueError("expected markdown text")
    lines = text.splitlines()
    if lines.count(HEADER) != 1 or [_normalize_table_row(line) for line in lines].count(HEADER) != 1:
        raise ValueError("expected one security scenario table")
    start = lines.index(HEADER) + 1
    if lines[start:start + 1] != ["| --- | --- | --- | --- | --- | --- | --- |"]:
        raise ValueError("missing scenario table separator")
    seen = set()
    for number, line in enumerate(lines[start + 1:], start + 2):
        if not line.strip():
            break
        if not line.startswith("|") or not line.endswith("|"):
            raise ValueError(f"line {number}: incomplete scenario")
        fields = [cell.strip() for cell in line[1:-1].split("|")]
        if len(fields) != 7 or not all(fields):
            raise ValueError(f"line {number}: incomplete scenario")
        for cell in (fields[4], fields[6]):
            if not any(ch.isalnum() for ch in cell) or _PLACEHOLDER_RE.search(cell.lower()):
                raise ValueError(f"line {number}: incomplete scenario")
        key = tuple(fields[:3])
        if key not in REQUIRED:
            raise ValueError(f"line {number}: unreviewed boundary")
        if key in seen:
            raise ValueError(f"line {number}: duplicate {' / '.join(key)}")
        if fields[3] != REQUIRED[key] or fields[5] != "refuse":
            raise ValueError(f"line {number}: wrong scenario or verdict for {' / '.join(key)}")
        seen.add(key)
    for key in REQUIRED:
        if key not in seen:
            raise ValueError(f"missing {' / '.join(key)}")
    return seen


class SecuritySpec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = SPEC.read_bytes()
        cls.text = source.decode("utf-8")
        cls.digest = sha256(source).hexdigest()

    def test_coverage(self):
        keys = check_map(self.text)
        self.assertEqual({actor for actor, _, _ in keys}, {f"A{i}" for i in range(1, 11)})
        self.assertEqual(len({effect for _, effect, _ in keys}), 8)
        print(json.dumps(dict(evidence="Static", fixture=self.digest, boundaries=len(keys),
                              actors=10, families=8, campaign="did not run",
                              replay="python3 -B scripts/test_security_spec.py -v")))

    def test_every_boundary_is_individually_required(self):
        for key in REQUIRED:
            with self.subTest(boundary=key):
                prefix = "| " + " | ".join(key) + " |"
                lines = [s for s in self.text.splitlines() if not s.startswith(prefix)]
                with self.assertRaises(ValueError) as failure:
                    check_map("\n".join(lines))
                expected = f"missing {' / '.join(key)}"
                observed = str(failure.exception)
                print(json.dumps(dict(fixture=self.digest, mutation="omit", key=key,
                                      expected=expected, observed=observed)))
                self.assertEqual(observed, expected)

    def test_equal_counts_cannot_substitute_a_boundary(self):
        changed = self.text.replace("| maild | S5 |", "| PTY guardian | S23 |")
        with self.assertRaisesRegex(ValueError, "duplicate A6 / messaging / PTY guardian"):
            check_map(changed)

    def test_scenario_and_verdict_are_bound_to_the_request(self):
        for old, new in [("| S21 |", "| S1 |"), ("| refuse |", "| allow |")]:
            with self.subTest(change=new):
                with self.assertRaisesRegex(ValueError, "wrong scenario or verdict"):
                    check_map(self.text.replace(old, new, 1))

    def test_missing_observation_is_not_a_refusal(self):
        lines = self.text.splitlines()
        index = next(i for i, line in enumerate(lines) if line.startswith("| A5 |"))
        for placeholder in ("", "-", "---", "TBD", "N/A", "none", "TODO"):
            mutated = lines.copy()
            mutated[index] = lines[index].rsplit("|", 2)[0] + f"| {placeholder} |"
            with self.subTest(placeholder=placeholder):
                with self.assertRaisesRegex(ValueError, "incomplete scenario"):
                    check_map("\n".join(mutated))
        # Positive word-boundary control: "nonexistent" must not trigger the "none" placeholder rejector.
        ok_lines = lines.copy()
        ok_lines[index] = lines[index].rsplit("|", 2)[0] + "| Verify nonexistent buffer write independently |"
        self.assertEqual(len(check_map("\n".join(ok_lines))), len(REQUIRED))

    def test_malformed_pipe_delimiters_are_rejected(self):
        lines = self.text.splitlines()
        index = next(i for i, line in enumerate(lines) if line.startswith("| A1 |"))
        for bad_row in ("|" + lines[index], lines[index] + "|", "|" + lines[index] + "|"):
            mutated = lines.copy()
            mutated[index] = bad_row
            with self.subTest(bad_row=bad_row[:16]):
                with self.assertRaisesRegex(ValueError, "incomplete scenario"):
                    check_map("\n".join(mutated))
        # Whitespace-padded duplicate table header bypass and non-str input fail closed.
        for extra_header in (" " + HEADER, HEADER.replace("| Actor |", "|  Actor  |")):
            with self.assertRaisesRegex(ValueError, "expected one security scenario table"):
                check_map(self.text + "\n" + extra_header + "\n")
        with self.assertRaisesRegex(ValueError, "expected markdown text"):
            check_map(None)


if __name__ == "__main__":
    unittest.main()
