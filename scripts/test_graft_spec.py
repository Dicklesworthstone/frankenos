"""GFT.01 checks the two-ISA probe plan before consuming Linux evidence."""
import copy
from pathlib import Path
import tomllib
import unittest

import landing_gate


ROOT = Path(__file__).resolve().parents[1]
PROBE = "crates/tools/registry-check/tests/graft.rs"
ARCHES = ("x86_64", "aarch64")
PATHS = ("status", "limits", "statm", "uid_map")


def check_registry(rows):
    if set(rows) != {"schema", "paths", "policy"} or type(rows["schema"]) is not int or rows["schema"] != 1:
        raise ValueError("unsupported ABI registry")
    if set(rows["paths"]) != set(PATHS):
        raise ValueError("missing or unreviewed path")
    if rows["policy"] != dict(unknown_after_filter="absent:ENOSYS", missing_path="absent:ENOENT",
                              hidden_device="/dev/kvm", hidden_tier=4, hidden_result="refused:ENOENT"):
        raise ValueError("unknown or refused operation changed")
    required = set()
    for tier, name in enumerate(PATHS):
        row = rows["paths"][name]
        if type(row.get("tier")) is not int or row["tier"] != tier:
            raise ValueError(f"{name}: wrong tier")
        for isa in ARCHES:
            if row.get(isa) != f"{PROBE}#proc_{name}":
                raise ValueError(f"{name}: missing or wrong source for {isa}")
            for outcome in ("one_byte", "not_found"):
                required.add((isa, tier, name, outcome))
        if set(row) != {"tier", *ARCHES}:
            raise ValueError(f"{name}: unsupported ABI fact")
    return required


class GraftSpec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (ROOT / "registries/linux_abi.toml").open("rb") as source:
            cls.rows = tomllib.load(source)

    def test_probe_subjects_and_denominator(self):
        required = check_registry(self.rows)
        self.assertEqual(len(required), 16)
        for isa in ARCHES:
            for tier in range(4):
                self.assertEqual(sum(r[:2] == (isa, tier) for r in required), 2)
        self.assertEqual("crates/" + landing_gate.TARGETS["graft"][0], PROBE)
        self.assertCountEqual(landing_gate.CASES["graft"], ["proc_" + p for p in PATHS])

    def test_every_source_is_required_even_when_the_other_isa_is_present(self):
        for path in PATHS:
            for isa in ARCHES:
                rows = copy.deepcopy(self.rows)
                del rows["paths"][path][isa]
                with self.assertRaisesRegex(ValueError, f"{path}: missing or wrong source for {isa}"):
                    check_registry(rows)

    def test_path_cannot_establish_a_layout_or_another_subject(self):
        for name, value, reason in (("aarch64_stride", 16, "unsupported ABI fact"),
                                    ("x86_64", f"{PROBE}#proc_status", "wrong source"),
                                    ("tier", 0, "wrong tier")):
            rows = copy.deepcopy(self.rows)
            rows["paths"]["limits"][name] = value
            with self.assertRaisesRegex(ValueError, f"limits: .*{reason}"):
                check_registry(rows)

    def test_no_smaller_inventory_or_promoted_refusal(self):
        for path in PATHS:
            rows = copy.deepcopy(self.rows)
            del rows["paths"][path]
            with self.assertRaisesRegex(ValueError, "missing or unreviewed path"):
                check_registry(rows)
        for key in ("unknown_after_filter", "hidden_result", "missing_path"):
            rows = copy.deepcopy(self.rows)
            rows["policy"][key] = "supported"
            with self.assertRaisesRegex(ValueError, "refused operation changed"):
                check_registry(rows)


if __name__ == "__main__":
    unittest.main()
