"""GFT.01 checks the two-ISA probe plan before consuming Linux evidence."""
import copy
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_linux_abi as gen
import probe_linux_abi as probe


ROOT = Path(__file__).resolve().parents[1]
PROBE = "crates/tools/registry-check/tests/graft.rs"
ARCHES = ("x86_64", "aarch64")
PATHS = ("status", "limits", "statm", "uid_map")
REGISTRY = ROOT / "registries/linux_abi.toml"
# Independent expectations from open(2), NOTES, File access mode.
ACCESS = ("O_RDONLY", "O_WRONLY", "O_RDWR")
SOURCE = "https://man7.org/linux/man-pages/man2/open.2.html#NOTES"


def check_registry(rows):
    if (set(rows) != {"schema", "reference", "paths", "policy", "flags", "syscalls"}
            or type(rows["schema"]) is not int or rows["schema"] != 1 or rows["reference"] != "graft-v1"):
        raise ValueError("unsupported ABI registry")
    if (len(rows["syscalls"]) != 22 or {r["name"] for r in rows["syscalls"]} != set(probe.CALLS)
            or any(r["status"] != "absent" or set(r) != {
                "name", "status", "x86_64_nr", "x86_64_source", "aarch64_nr", "aarch64_source",
            } for r in rows["syscalls"])):
        raise ValueError("wrong syscall inventory")
    flags = rows["flags"]
    if not isinstance(flags, list) or len(flags) != len(ACCESS):
        raise ValueError("wrong access mode inventory")
    for value, name in enumerate(ACCESS):
        expected = {"group": "open", "name": name}
        for isa in ARCHES:
            expected.update({f"{isa}_value": value, f"{isa}_source": SOURCE})
        if not any(row == expected and all(type(row[f"{isa}_value"]) is int for isa in ARCHES)
                   for row in flags):
            raise ValueError(f"wrong access mode {name}")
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


def generated_modes(module, isa, digest):
    for key, value in (("ARCH", isa), ("REGISTRY_SHA256", digest)):
        if module.splitlines().count(f'pub const {key}: &str = "{value}";') != 1:
            raise ValueError(f"{isa}: wrong {key}")
    constants = re.findall(r"^pub const FLAG_(\w+): u64 = (\d+);$", module, re.M)
    if sorted(constants) != sorted((f"OPEN_{name}", str(i)) for i, name in enumerate(ACCESS)):
        raise ValueError(f"{isa}: wrong generated constants")
    entries = [line.strip() for line in module.splitlines() if line.strip().startswith("FlagEntry {")]
    expected = [f'FlagEntry {{ group: "open", name: "{name}", value: {i}, source: "{SOURCE}" }},'
                for i, name in enumerate(ACCESS)]
    if sorted(entries) != sorted(expected):
        raise ValueError(f"{isa}: wrong generated flag entries")
    return {key.removeprefix("OPEN_"): int(value) for key, value in constants}


def check_dispatch(module, isa, reference):
    """Walk the emitted number -> index -> entry chain, independently of extraction."""
    constants = re.findall(r"^pub const SYS_(\w+): u64 = (\d+);$", module, re.M)
    entries = re.findall(
        r'^    SyscallEntry \{ name: "(\w+)", tier: None, status: "absent", number: Some\((\d+)\), '
        r'handler: "", probe: None, source: "([^"]+)" \},$', module, re.M)
    arms = re.findall(r"^        SYS_(\w+) => SYSCALLS.get\((\d+)\),$", module, re.M)
    if (not len(constants) == len(arms) == len(entries) == len(reference) == 22
            or len(dict(arms)) != len(arms) or len(dict(constants)) != len(constants)
            or module.count("_ => None,") != 1):
        raise ValueError("incomplete generated dispatch")
    lookup = dict(arms)
    values = dict(constants)
    for name, number in reference.items():
        symbol = name.upper()
        index = int(lookup.get(symbol, len(entries)))
        if (values.get(symbol) != str(number) or index >= len(entries)
                or entries[index] != (name, str(number), f"probe:graft-v1-{isa}")):
            raise ValueError(f"wrong dispatch for {isa} {name}")


def probe_dispatch():
    try:
        observation = probe.observe()
        isa = observation["isa"]
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        module = gen.render_rust_module(gen.validate_and_extract(rows, isa), digest)
        check_dispatch(module, isa, probe.numbers(observation["events"]))
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=22, verified=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError):
        print(json.dumps(dict(status="failed", expected=22, verified=0)))
        return 1
    print(json.dumps(dict(observation, status="passed", expected=22, verified=22,
                          registry_sha256=digest, module_sha256=hashlib.sha256(module.encode()).hexdigest())))
    return 0


def probe_open_modes():
    isa = os.uname().machine
    if sys.platform != "linux" or isa not in ARCHES or sys.maxsize < 2**63 - 1 or not hasattr(os, "memfd_create"):
        print(json.dumps(dict(status="unavailable", isa=isa, expected=6, executed=0)))
        return 2
    try:
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        modes = generated_modes(gen.render_rust_module(gen.validate_and_extract(rows, isa), digest), isa, digest)
    except OSError:
        print(json.dumps(dict(status="unavailable", isa=isa, expected=6, executed=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError):
        print(json.dumps(dict(status="failed", isa=isa, reason="invalid_table", expected=6, executed=0)))
        return 1
    passed = executed = 0
    context = dict(embedding="Hosted", isa=isa, registry_sha256=digest,
                   generator_sha256=hashlib.sha256(Path(gen.__file__).read_bytes()).hexdigest(),
                   probe_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    try:
        for name in ACCESS:
            with os.fdopen(os.memfd_create("graft-mode"), "r+b", buffering=0) as seed:
                if seed.write(b"A") != 1:
                    raise OSError(errno.EIO, "short seed write")
                path = f"/proc/self/fd/{seed.fileno()}"
                # fdopen owns the reopened descriptor. Use raw pread/pwrite so a
                # refused operation reaches Linux even for the opposite mode.
                mode = {"O_RDONLY": "rb", "O_WRONLY": "wb", "O_RDWR": "r+b"}[name]
                with os.fdopen(os.open(path, modes[name]), mode, buffering=0) as reopened:
                    fd = reopened.fileno()
                    for op, allowed in (("read", name != "O_WRONLY"), ("write", name != "O_RDONLY")):
                        expected = "ok" if allowed else "EBADF"
                        try:
                            ok = os.pread(fd, 1, 0) == b"A" if op == "read" else os.pwrite(fd, b"B", 0) == 1
                            observed = "ok" if ok else "wrong_result"
                        except OSError as error:
                            observed = errno.errorcode.get(error.errno, "unknown_errno")
                        changed = op == "write" and allowed
                        if os.pread(seed.fileno(), 2, 0) != (b"B" if changed else b"A"):
                            observed = "unexpected_contents"
                        executed += 1
                        passed += expected == observed
                        print(json.dumps(dict(context, case=name, step=executed, operation=op,
                                              expected=expected, observed=observed)))
    except OSError as error:
        print(json.dumps(dict(context, status="unavailable", errno=error.errno, expected=6,
                              executed=executed, passed=passed)))
        return 1 if passed != executed else 2
    success = passed == executed == 6
    print(json.dumps(dict(context, status="passed" if success else "failed",
                          expected=6, executed=executed, passed=passed)))
    return 0 if success else 1


class GraftSpec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.digest = gen.load_toml_strict(REGISTRY)

    def test_access_mode_sources_and_values_are_per_isa(self):
        check_registry(self.rows)
        for index in range(len(ACCESS)):
            rows = copy.deepcopy(self.rows)
            del rows["flags"][index]
            with self.assertRaisesRegex(ValueError, "inventory"):
                check_registry(rows)
            for isa in ARCHES:
                for key, replacement in (("source", "man:unrelated"), ("value", False), ("value", 3)):
                    rows = copy.deepcopy(self.rows)
                    rows["flags"][index][f"{isa}_{key}"] = replacement
                    with self.assertRaisesRegex(ValueError, "wrong access mode"):
                        check_registry(rows)

    def test_generated_modes_on_both_architectures(self):
        for isa in ARCHES:
            module = gen.render_rust_module(gen.validate_and_extract(self.rows, isa), self.digest)
            self.assertEqual(len(generated_modes(module, isa, self.digest)), 3)
            for needle in ("pub const FLAG_OPEN_O_RDWR:", 'FlagEntry { group: "open", name: "O_WRONLY"'):
                omitted = "\n".join(line for line in module.splitlines() if needle not in line)
                with self.assertRaisesRegex(ValueError, f"{isa}: wrong generated"):
                    generated_modes(omitted, isa, self.digest)

    def test_probe_subjects_and_denominator(self):
        import landing_gate
        required = check_registry(self.rows)
        self.assertEqual(len(required), 16)
        for isa in ARCHES:
            for tier in range(4):
                self.assertEqual(sum(r[:2] == (isa, tier) for r in required), 2)
        self.assertEqual("crates/" + landing_gate.TARGETS["graft"][0], PROBE)
        self.assertCountEqual(landing_gate.CASES["graft"], ["proc_" + p for p in PATHS])

    def test_generated_dispatch_matches_every_observed_number(self):
        for isa in ARCHES:
            expected = gen.reference_numbers(isa)
            module = gen.render_rust_module(gen.validate_and_extract(self.rows, isa), self.digest)
            check_dispatch(module, isa, expected)
            for name in expected:
                needle = f"SYS_{name.upper()} =>"
                broken = "\n".join(line for line in module.splitlines() if needle not in line)
                with self.assertRaisesRegex(ValueError, "incomplete generated dispatch"):
                    check_dispatch(broken, isa, expected)
            with self.assertRaisesRegex(ValueError, "wrong dispatch"):
                check_dispatch(module.replace("SYSCALLS.get(0)", "SYSCALLS.get(1)"), isa, expected)

    def test_reference_requires_each_call_and_both_numbers(self):
        for i, call in enumerate(self.rows["syscalls"]):
            omitted = copy.deepcopy(self.rows)
            del omitted["syscalls"][i]
            for isa in ARCHES:
                with self.assertRaisesRegex(gen.ValidationError, "MissingSyscall"):
                    gen.validate_and_extract(omitted, isa)
                for field, bad, reason in (("nr", None, "MissingSyscallNumber"),
                                           ("nr", 99999, "WrongSyscallNumber"),
                                           ("source", "man:unrelated", "WrongObservation")):
                    rows = copy.deepcopy(self.rows)
                    key = f"{isa}_{field}"
                    if bad is None:
                        del rows["syscalls"][i][key]
                    else:
                        rows["syscalls"][i][key] = bad
                    with self.assertRaisesRegex(gen.ValidationError, f"syscalls.{call['name']} .*{reason}"):
                        gen.validate_and_extract(rows, isa)

    def test_trace_requires_one_complete_consistent_observation(self):
        events = json.loads(gen.OBSERVATIONS.read_text())["aarch64"]["events"]
        self.assertEqual(len(probe.numbers(events)), 22)
        for bad in (events[:-1], events + events[:1], events[::-1],
                    [events[0], [events[1][0], events[0][1]], *events[2:]],
                    [*events[:-1], [events[-1][0], 99999]]):
            with self.assertRaises(ValueError):
                probe.numbers(bad)

    def test_number_observation_cannot_prove_flags_or_a_handler(self):
        for isa in ARCHES:
            source = f"probe:graft-v1-{isa}"
            rows = copy.deepcopy(self.rows)
            rows["flags"][0][f"{isa}_source"] = source
            with self.assertRaisesRegex(gen.ValidationError, "WrongObservation"):
                gen.validate_and_extract(rows, isa)
            rows = copy.deepcopy(self.rows)
            rows["syscalls"][0].update(status="implemented", tier=0, handler="fixture::read")
            rows["syscalls"][0][f"{isa}_probe"] = source
            with self.assertRaisesRegex(gen.ValidationError, "UnsupportedAbiSource"):
                gen.validate_and_extract(rows, isa)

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
            with self.assertRaises(gen.ValidationError):
                gen.validate_and_extract(rows, "x86_64")

    def test_no_smaller_inventory_or_promoted_refusal(self):
        for path in PATHS:
            rows = copy.deepcopy(self.rows)
            del rows["paths"][path]
            with self.assertRaisesRegex(ValueError, "missing or unreviewed path"):
                check_registry(rows)
            with self.assertRaisesRegex(gen.ValidationError, "MissingPaths"):
                gen.validate_and_extract(rows, "aarch64")
        for key in ("unknown_after_filter", "hidden_result", "missing_path"):
            rows = copy.deepcopy(self.rows)
            rows["policy"][key] = "supported"
            with self.assertRaisesRegex(ValueError, "refused operation changed"):
                check_registry(rows)
            with self.assertRaisesRegex(gen.ValidationError, "InvalidPolicy"):
                gen.validate_and_extract(rows, "aarch64")


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe-syscalls"]:
        sys.exit(probe_dispatch())
    if sys.argv[1:] == ["--probe-open-modes"]:
        sys.exit(probe_open_modes())
    unittest.main()
