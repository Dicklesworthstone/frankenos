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
import probe_linux_constants as constant_probe
import probe_linux_layouts as layout_probe


ROOT = Path(__file__).resolve().parents[1]
PROBE = "crates/tools/registry-check/tests/graft.rs"
ARCHES = ("x86_64", "aarch64")
PATHS = ("status", "limits", "statm", "uid_map")
REGISTRY = ROOT / "registries/linux_abi.toml"
LAYOUTS = ROOT / "registries/linux_abi_layouts.json"
CONSTANTS = ROOT / "registries/linux_abi_constants.json"
TIER0 = ROOT / "crates/nucleus/fos-nucleus-region/src/graft_tier0.rs"
CONSUMER = ROOT / "crates/nucleus/fos-nucleus-region/src/graft_tier0/linux_abi.rs"
# The observed groups, read from the probe rather than the generator, and their Graft types.
CONSTANT_FLAGS = {"errno": tuple(n for n, _ in constant_probe.ERRNO), "open": constant_probe.OPEN,
                  "seek": constant_probe.SEEK, "poll": constant_probe.POLL, "ioctl": constant_probe.IOCTL}
CONSTANT_TYPES = {"errno": "i64", "open": "u64", "seek": "u64", "poll": "u32", "ioctl": "u64"}
ABI_NAME = re.compile(r"^(?:E[A-Z0-9]+|O_\w+|SEEK_\w+|POLL\w+|IOCTL_\w+|SYS_\w+|AT_\w+|TC\w+|TIOC\w+)$")
# Independent expectations from open(2), NOTES, File access mode.
ACCESS = ("O_RDONLY", "O_WRONLY", "O_RDWR")
SOURCE = "https://man7.org/linux/man-pages/man2/open.2.html#NOTES"


def check_registry(rows):
    if (set(rows) != {"schema", "reference", "paths", "policy", "flags", "syscalls", "layouts"}
            or type(rows["schema"]) is not int or rows["schema"] != 1 or rows["reference"] != "graft-v1"):
        raise ValueError("unsupported ABI registry")
    numbered = [r for r in rows["syscalls"] if r.get("x86_64_source") == "probe:graft-v1-x86_64"]
    if (len(numbered) != 22 or {r["name"] for r in numbered} != set(probe.CALLS)
            or any(r["status"] != "absent" or set(r) != {
                "name", "status", "x86_64_nr", "x86_64_source", "aarch64_nr", "aarch64_source",
            } for r in rows["syscalls"])):
        raise ValueError("wrong syscall inventory")
    observed = json.loads(CONSTANTS.read_text())
    check_constant_rows([r for r in rows["syscalls"] if r not in numbered], observed, "syscalls",
                        {"syscalls": constant_probe.SYSCALLS})
    flags = [r for r in rows["flags"] if r.get("group") == "open" and r.get("name") in ACCESS]
    check_constant_rows([r for r in rows["flags"] if r not in flags], observed, "flags", CONSTANT_FLAGS)
    if not isinstance(flags, list) or len(flags) != len(ACCESS):
        raise ValueError("wrong access mode inventory")
    for value, name in enumerate(ACCESS):
        expected = {"group": "open", "name": name}
        for isa in ARCHES:
            expected.update({f"{isa}_value": value, f"{isa}_source": SOURCE})
        if not any(row == expected and all(type(row[f"{isa}_value"]) is int for isa in ARCHES)
                   for row in flags):
            raise ValueError(f"wrong access mode {name}")
    check_layout_rows(rows["layouts"], json.loads(LAYOUTS.read_text()))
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


def check_constant_rows(rows, observed, section, groups):
    """One row per observed constant, each ISA bound to its own constants observation."""
    wanted = [(group, name) for group, names in groups.items() for name in names]
    if len(rows) != len(wanted):
        raise ValueError(f"wrong constant {section} inventory")
    key = "nr" if section == "syscalls" else "value"
    for group, name in wanted:
        expected = {"name": name, **({"status": "absent"} if section == "syscalls" else {"group": group})}
        for isa in ARCHES:
            expected.update({f"{isa}_{key}": observed[isa][group][name],
                             f"{isa}_source": f"probe:constants-v1-{isa}"})
        if sum(row == expected for row in rows) != 1:
            raise ValueError(f"wrong constant {group}.{name}")


def camel(name):
    return "".join(part.capitalize() for part in name.split("_"))


def check_consumer(module, rows):
    """Parse the consumed module independently: every row decodes on its ISA and every flag is typed."""
    variants = re.findall(r"^    (\w+),$", module.split("pub enum Syscall {", 1)[-1].split("}", 1)[0], re.M)
    if sorted(variants) != sorted(camel(r["name"]) for r in rows["syscalls"]):
        raise ValueError("wrong call set")
    for isa in ARCHES:
        block = module.split(f"\npub mod {isa} {{\n", 1)[-1].split("\n}\n", 1)[0]
        arms = re.findall(r"^            (\d+) => Some\(Syscall::(\w+)\),$", block, re.M)
        expected = sorted((str(r[f"{isa}_nr"]), camel(r["name"])) for r in rows["syscalls"])
        if sorted(arms) != expected or block.count("_ => None,") != 1:
            raise ValueError(f"{isa} lookup does not cover its rows")
    common = module.split("\npub mod common {\n", 1)[-1]
    consts = re.findall(r"^        pub const (\w+): (\w+) = (\d+);$", common, re.M)
    expected = []
    for row in rows["flags"]:
        values = {row[f"{isa}_value"] for isa in ARCHES}
        if len(values) == 1:
            expected.append((row["name"], CONSTANT_TYPES.get(row["group"], "u64"), str(values.pop())))
    if sorted(consts) != sorted(expected):
        raise ValueError("common flags differ from the registry")


def consumer_bypasses(text):
    """Every way Tier 0 could hold an ABI value outside the generated tables."""
    found = [f"line {i}: {m[1]}" for i, line in enumerate(text.splitlines(), 1)
             if (m := re.match(r"^\s*(?:pub(?:\([^)]*\))?\s+)?const\s+(\w+)\s*:", line)) and ABI_NAME.match(m[1])]
    found += [f"line {i}: numbered dispatch" for i, line in enumerate(text.splitlines(), 1)
              if re.search(r"TargetIsa::(?:X86_64|Aarch64)\s*,\s*\d", line)]
    for needle in ("pub mod linux_abi;", "linux_abi::x86_64::lookup(nr)", "linux_abi::aarch64::lookup(nr)",
                   "pub use linux_abi::Syscall as Tier0Call;"):
        if needle not in text:
            found.append(f"missing {needle}")
    return found


def check_layout_rows(rows, observed):
    """One row per observed stat field, each ISA bound to its own sentinel observation."""
    if not isinstance(rows, list) or len(rows) != len(layout_probe.FIELDS):
        raise ValueError("wrong layout inventory")
    for name in layout_probe.FIELDS:
        expected = {"name": "stat", "field": name}
        for isa in ARCHES:
            record = observed[isa]["layouts"]["stat"]
            expected.update({f"{isa}_offset": record["fields"][name]["offset"], f"{isa}_stride": record["stride"],
                             f"{isa}_align": record["align"], f"{isa}_source": f"probe:sentinel-v1-{isa}"})
        if sum(row == expected for row in rows) != 1:
            raise ValueError(f"wrong layout stat.{name}")


def generated_layouts(module, isa, layout):
    """Read the emitted offset constants back and compare them with one observation."""
    constants = dict(re.findall(r"^pub const LAYOUT_STAT_(\w+)_OFFSET: usize = (\d+);$", module, re.M))
    strides = set(re.findall(r"^pub const LAYOUT_STAT_\w+_STRIDE: usize = (\d+);$", module, re.M))
    expected = {name.upper(): str(field["offset"]) for name, field in layout["fields"].items()}
    if constants != expected or strides != {str(layout["stride"])}:
        raise ValueError(f"{isa}: wrong generated layout")
    return len(constants)


def generated_modes(module, isa, digest):
    for key, value in (("ARCH", isa), ("REGISTRY_SHA256", digest)):
        if module.splitlines().count(f'pub const {key}: &str = "{value}";') != 1:
            raise ValueError(f"{isa}: wrong {key}")
    constants = [(k, v) for k, v in re.findall(r"^pub const FLAG_(\w+): u64 = (\d+);$", module, re.M)
                 if k.removeprefix("OPEN_") in ACCESS]
    if sorted(constants) != sorted((f"OPEN_{name}", str(i)) for i, name in enumerate(ACCESS)):
        raise ValueError(f"{isa}: wrong generated constants")
    entries = [line.strip() for line in module.splitlines() if line.strip().startswith("FlagEntry {")
               and f'source: "{SOURCE}"' in line]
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
    if (not len(constants) == len(arms) == len(entries) == len(reference) == 24
            or len(dict(arms)) != len(arms) or len(dict(constants)) != len(constants)
            or module.count("_ => None,") != 1):
        raise ValueError("incomplete generated dispatch")
    lookup = dict(arms)
    values = dict(constants)
    for name, (number, source) in reference.items():
        symbol = name.upper()
        index = int(lookup.get(symbol, len(entries)))
        if (values.get(symbol) != str(number) or index >= len(entries)
                or entries[index] != (name, str(number), source)):
            raise ValueError(f"wrong dispatch for {isa} {name}")


def dispatch_reference(isa, numbers):
    """The 22 traced numbers plus the retained exit numbers, each with the source that proves it."""
    exits = json.loads(CONSTANTS.read_text())[isa]["syscalls"]
    return {**{n: (v, f"probe:graft-v1-{isa}") for n, v in numbers.items()},
            **{n: (v, f"probe:constants-v1-{isa}") for n, v in exits.items()}}


def probe_dispatch():
    try:
        observation = probe.observe()
        isa = observation["isa"]
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        module = gen.render_rust_module(gen.validate_and_extract(rows, isa), digest)
        check_dispatch(module, isa, dispatch_reference(isa, probe.numbers(observation["events"])))
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=24, verified=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError):
        print(json.dumps(dict(status="failed", expected=24, verified=0)))
        return 1
    print(json.dumps(dict(observation, status="passed", expected=24, verified=24,
                          registry_sha256=digest, module_sha256=hashlib.sha256(module.encode()).hexdigest())))
    return 0


def probe_layouts():
    """Observe struct stat afresh on this Linux ISA and compare it with the generated table."""
    try:
        observation = layout_probe.observe()
        isa = observation["isa"]
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        module = gen.render_rust_module(gen.validate_and_extract(rows, isa), digest)
        verified = generated_layouts(module, isa, observation["layouts"]["stat"])
        retained = json.loads(LAYOUTS.read_text())[isa]
        first = next((key for key in sorted(retained) if retained[key] != observation[key]), None)
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=len(layout_probe.FIELDS), verified=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError) as error:
        print(json.dumps(dict(status="failed", expected=len(layout_probe.FIELDS), verified=0,
                              reason=str(error).split(" ")[-1])))
        return 1
    print(json.dumps(dict(isa=isa, source=observation["source"], registry_sha256=digest,
                          observer_sha256=observation["observer_sha256"],
                          status="passed" if first is None else "failed", first_difference=first,
                          expected=len(layout_probe.FIELDS), verified=verified,
                          module_sha256=hashlib.sha256(module.encode()).hexdigest())))
    return 0 if first is None else 1


def probe_constants():
    """Observe every consumed constant afresh on this Linux ISA; compare with retained and generated."""
    total = sum(len(v) for v in CONSTANT_FLAGS.values()) + len(constant_probe.SYSCALLS)
    try:
        observation = constant_probe.observe()
        isa = observation["isa"]
        rows, digest = gen.load_toml_strict(REGISTRY)
        check_registry(rows)
        extracted = {target: gen.validate_and_extract(rows, target) for target in ARCHES}
        module = gen.render_consumer_module(extracted, digest)
        check_consumer(module, rows)
        retained = json.loads(CONSTANTS.read_text())[isa]
        first = next((key for key in sorted(retained) if retained[key] != observation[key]), None)
        if module != CONSUMER.read_text():
            first = first or "consumer_module"
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(status="unavailable", expected=total, verified=0)))
        return 2
    except (ValueError, gen.ValidationError, KeyError, TypeError) as error:
        print(json.dumps(dict(status="failed", expected=total, verified=0, reason=str(error).split(" ")[-1])))
        return 1
    print(json.dumps(dict(isa=isa, source=observation["source"], registry_sha256=digest,
                          observer_sha256=observation["observer_sha256"],
                          status="passed" if first is None else "failed", first_difference=first,
                          expected=total, verified=total if first is None else 0,
                          module_sha256=hashlib.sha256(module.encode()).hexdigest())))
    return 0 if first is None else 1


def synthetic_runs(offsets, stride, mutate=None):
    """Sentinel buffers a kernel with this layout would leave, for analysis controls."""
    runs = []
    for index, variant in enumerate(layout_probe.VARIANTS):
        view = dict(st_size=variant["size"], st_mode=0o100000 | variant["mode"], st_nlink=variant["links"],
                    st_uid=variant["uid"], st_gid=variant["gid"], st_atime=variant["atime"][0],
                    st_atime_nsec=variant["atime"][1], st_mtime=variant["mtime"][0],
                    st_mtime_nsec=variant["mtime"][1])
        record = bytearray(stride)
        for name, (offset, width) in offsets.items():
            record[offset:offset + width] = view[name].to_bytes(width, "little")
        buffers = {}
        for alignment in layout_probe.ALIGNMENTS:
            for sentinel in layout_probe.SENTINELS:
                raw = bytearray([sentinel] * layout_probe.BUFFER)
                raw[alignment:alignment + stride] = record
                if mutate:
                    mutate(index, alignment, sentinel, raw)
                buffers[alignment, sentinel] = bytes(raw)
        runs.append((view, buffers))
    return runs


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

    def test_layout_rows_trace_to_their_own_isa_observation(self):
        observed = json.loads(LAYOUTS.read_text())
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            self.assertEqual(len(gen.validate_and_extract(self.rows, isa)["layouts"]), 9)
            for index, row in enumerate(self.rows["layouts"]):
                field = row["field"]
                mine = observed[isa]["layouts"]["stat"]["fields"][field]["offset"]
                theirs = observed[other]["layouts"]["stat"]["fields"][field]["offset"]
                # An untraceable offset: the other ISA's where they diverge, else the next slot.
                for key, value, reason in ((f"{isa}_offset", theirs if theirs != mine else mine + 8,
                                            "UntraceableLayout"),
                                           (f"{isa}_source", f"probe:sentinel-v2-{isa}", "UntraceableLayout"),
                                           (f"{isa}_source", f"probe:sentinel-v1-{other}", "UnsupportedAbiSource"),
                                           (f"{isa}_source", "man:stat(3type)", "UnsupportedAbiSource")):
                    rows = copy.deepcopy(self.rows)
                    rows["layouts"][index][key] = value
                    with self.assertRaisesRegex(gen.ValidationError, f"layouts.stat.{field} .*{reason}"):
                        gen.validate_and_extract(rows, isa)
                    with self.assertRaisesRegex(ValueError, f"wrong layout stat.{field}"):
                        check_registry(rows)
                    self.assertEqual(len(gen.validate_and_extract(rows, other)["layouts"]), 9)
                rows = copy.deepcopy(self.rows)
                del rows["layouts"][index]
                with self.assertRaisesRegex(gen.ValidationError, f"layouts.stat.{field} .*MissingLayoutField"):
                    gen.validate_and_extract(rows, isa)
                with self.assertRaisesRegex(ValueError, "wrong layout inventory"):
                    check_registry(rows)

    def test_layouts_diverge_and_generated_offsets_match_each_observation(self):
        observed = json.loads(LAYOUTS.read_text())
        strides = {isa: observed[isa]["layouts"]["stat"]["stride"] for isa in ARCHES}
        self.assertNotEqual(strides["x86_64"], strides["aarch64"])
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            module = gen.render_rust_module(gen.validate_and_extract(self.rows, isa), self.digest)
            self.assertEqual(generated_layouts(module, isa, observed[isa]["layouts"]["stat"]), 9)
            with self.assertRaisesRegex(ValueError, f"{isa}: wrong generated layout"):
                generated_layouts(module, isa, observed[other]["layouts"]["stat"])

    def test_layout_observation_rechecks_its_own_derivation(self):
        import tempfile
        original = json.loads(LAYOUTS.read_text())

        def corrupt(edit):
            data = copy.deepcopy(original)
            edit(data)
            return json.dumps(data)

        def fields(data):
            return data["aarch64"]["layouts"]["stat"]["fields"]

        cases = (
            corrupt(lambda d: fields(d)["st_uid"].update(offset=fields(d)["st_uid"]["offset"] + 1)),
            corrupt(lambda d: d["aarch64"]["layouts"]["stat"].update(align=4)),
            corrupt(lambda d: d["aarch64"]["layouts"]["stat"].update(stride=124)),
            corrupt(lambda d: fields(d).pop("st_gid")),
            corrupt(lambda d: d["aarch64"].update(observer_sha256="0" * 64)),
            corrupt(lambda d: d["aarch64"].update(source="probe:sentinel-v1-x86_64")),
            corrupt(lambda d: d["aarch64"].update(alignments=[0])),
            corrupt(lambda d: d["aarch64"]["events"].pop()),
            corrupt(lambda d: d.pop("x86_64")),
            json.dumps(original)[:-1] + ', "aarch64": {}}',
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "layouts.json"
            saved = gen.LAYOUT_OBSERVATIONS
            gen.LAYOUT_OBSERVATIONS = path
            try:
                for text in cases:
                    path.write_text(text)
                    with self.assertRaisesRegex(gen.ValidationError, "layout_reference .*InvalidObservation"):
                        gen.validate_and_extract(self.rows, "aarch64")
                path.write_text(json.dumps(original))
                self.assertEqual(len(gen.validate_and_extract(self.rows, "aarch64")["layouts"]), 9)
            finally:
                gen.LAYOUT_OBSERVATIONS = saved

    def test_sentinel_analysis_names_each_field_once_or_rejects_the_record(self):
        observed = json.loads(LAYOUTS.read_text())["x86_64"]["layouts"]["stat"]
        offsets = {name: (field["offset"], layout_probe.natural(field["span"]))
                   for name, field in observed["fields"].items()}
        stride = observed["stride"]
        self.assertEqual(layout_probe.analyze(synthetic_runs(offsets, stride)), observed)

        def duplicate_uid(index, alignment, sentinel, raw):
            value = layout_probe.VARIANTS[index]["uid"].to_bytes(4, "little")
            raw[alignment + stride - 8:alignment + stride - 4] = value

        def overwrite(offset, value):
            return lambda index, alignment, sentinel, raw: raw.__setitem__(alignment + offset, value)

        for mutate, reason in ((duplicate_uid, "ambiguous_st_uid"),
                               (lambda i, a, s, raw: raw.__setitem__(a + 112, s), "unwritten_gap"),
                               (lambda i, a, s, raw: a == 8 and raw.__setitem__(a + stride, 0),
                                "inconsistent_stride"),
                               (lambda i, a, s, raw: raw.__setitem__(a + stride, 0), "stride_not_aligned"),
                               (lambda i, a, s, raw: a and raw.__setitem__(0, 0), "prefix_overwritten"),
                               (lambda i, a, s, raw: a == 3 and raw.__setitem__(a + 112, 7),
                                "nondeterministic_record"),
                               (overwrite(offsets["st_gid"][0], 0x77), "absent_st_gid")):
            with self.assertRaisesRegex(ValueError, f"^{reason}$"):
                layout_probe.analyze(synthetic_runs(offsets, stride, mutate))
        # Past every located field and two bytes off a four-byte boundary.
        free = max(offset + width for offset, width in offsets.values()) + 2
        shifted = dict(offsets, st_uid=(free, 4))
        with self.assertRaisesRegex(ValueError, "misaligned_st_uid"):
            layout_probe.analyze(synthetic_runs(shifted, stride))

    def test_layout_trace_names_one_call_and_number(self):
        events = json.loads(LAYOUTS.read_text())["aarch64"]["events"]
        number = layout_probe.numbers(events)
        self.assertEqual(len(events), layout_probe.EVENTS)
        for bad in (events[:-1], events + events[:1], [["newfstatat", number], *events[1:]],
                    [*events[:-1], ["fstat", number + 1]], [["fstat", -1]] * len(events)):
            with self.assertRaises(ValueError):
                layout_probe.numbers(bad)

    def test_access_mode_sources_and_values_are_per_isa(self):
        check_registry(self.rows)
        self.assertEqual([r["name"] for r in self.rows["flags"][:3]], list(ACCESS))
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
            expected = dispatch_reference(isa, gen.reference_numbers(isa))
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
            if call["x86_64_source"] != "probe:graft-v1-x86_64":
                continue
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

    def test_constant_rows_trace_to_their_own_isa_observation(self):
        observed = json.loads(CONSTANTS.read_text())
        check_registry(self.rows)
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            for section, key in (("syscalls", "nr"), ("flags", "value")):
                for index, row in enumerate(self.rows[section]):
                    if row[f"{isa}_source"] != f"probe:constants-v1-{isa}":
                        continue
                    label = f"{section}.{row['group']}.{row['name']}" if section == "flags" else \
                        f"syscalls.{row['name']}"
                    for field, value, reason in ((f"{isa}_{key}", row[f"{isa}_{key}"] + 1, "UntraceableConstant"),
                                                 (f"{isa}_source", f"probe:constants-v2-{isa}", "UntraceableConstant"),
                                                 (f"{isa}_source", f"probe:constants-v1-{other}",
                                                  "UnsupportedAbiSource")):
                        rows = copy.deepcopy(self.rows)
                        rows[section][index][field] = value
                        with self.assertRaisesRegex(gen.ValidationError, f"{re.escape(label)} .*{reason}"):
                            gen.validate_and_extract(rows, isa)
                        with self.assertRaisesRegex(ValueError, "wrong constant"):
                            check_registry(rows)
                        gen.validate_and_extract(rows, other)
                    rows = copy.deepcopy(self.rows)
                    del rows[section][index]
                    with self.assertRaisesRegex(gen.ValidationError, "MissingConstant"):
                        gen.validate_and_extract(rows, isa)
        self.assertEqual(observed["x86_64"]["errno"], observed["aarch64"]["errno"])
        self.assertNotEqual(observed["x86_64"]["syscalls"], observed["aarch64"]["syscalls"])

    def test_constant_observation_rechecks_its_own_derivation(self):
        import tempfile
        original = json.loads(CONSTANTS.read_text())

        def corrupt(edit):
            data = copy.deepcopy(original)
            edit(data)
            return json.dumps(data)

        cases = (
            corrupt(lambda d: d["aarch64"]["poll"].update(POLLIN=3)),
            corrupt(lambda d: d["aarch64"]["open"].update(O_TRUNC=d["aarch64"]["open"]["O_CREAT"])),
            corrupt(lambda d: d["aarch64"]["errno"].update(EPERM=d["aarch64"]["errno"]["ENOENT"])),
            corrupt(lambda d: d["aarch64"]["errno"].pop("ENOSYS")),
            corrupt(lambda d: d["aarch64"]["ioctl"].update(TCGETS=-1)),
            corrupt(lambda d: d["aarch64"].update(observer_sha256="0" * 64)),
            corrupt(lambda d: d["aarch64"].update(source="probe:constants-v1-x86_64")),
            corrupt(lambda d: d["aarch64"].update(extra=1)),
            corrupt(lambda d: d.pop("x86_64")),
            json.dumps(original)[:-1] + ', "aarch64": {}}',
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "constants.json"
            saved = gen.CONSTANT_OBSERVATIONS
            gen.CONSTANT_OBSERVATIONS = path
            try:
                for text in cases:
                    path.write_text(text)
                    with self.assertRaisesRegex(gen.ValidationError, "constant_reference .*InvalidObservation"):
                        gen.validate_and_extract(self.rows, "aarch64")
                path.write_text(json.dumps(original))
                self.assertEqual(len(gen.validate_and_extract(self.rows, "aarch64")["flags"]), 30)
            finally:
                gen.CONSTANT_OBSERVATIONS = saved

    def test_consumed_module_is_generated_and_covers_every_row(self):
        extracted = {isa: gen.validate_and_extract(self.rows, isa) for isa in ARCHES}
        module = gen.render_consumer_module(extracted, self.digest)
        self.assertEqual(CONSUMER.read_text(), module, "regenerate with gen_linux_abi.py --consumer")
        check_consumer(module, self.rows)
        self.assertIn(f"Registry SHA-256: {self.digest}", module)
        # Omit one registered number from the Arm table only: the x86 table still covers its rows.
        arm = module.replace("            94 => Some(Syscall::ExitGroup),\n", "")
        self.assertNotEqual(arm, module)
        with self.assertRaisesRegex(ValueError, "aarch64 lookup does not cover its rows"):
            check_consumer(arm, self.rows)
        # A hand edit to a consumed value, otherwise invisible to every Tier 0 harness.
        edited = module.replace("pub const EPERM: i64 = 1;", "pub const EPERM: i64 = 2;")
        self.assertNotEqual(edited, module)
        with self.assertRaisesRegex(ValueError, "common flags differ"):
            check_consumer(edited, self.rows)
        # A flag that diverges between ISAs leaves common, so a consumer of common stops compiling.
        rows = copy.deepcopy(self.rows)
        poll = next(r for r in rows["flags"] if r["name"] == "POLLIN")
        poll["aarch64_value"] = 2
        split = gen.render_consumer_module(
            {isa: gen.validate_and_extract(rows, isa) for isa in ("x86_64",)} | {
                "aarch64": dict(extracted["aarch64"], flags=[
                    (g, n, 2 if n == "POLLIN" else v, s) for g, n, v, s in extracted["aarch64"]["flags"]])},
            self.digest)
        self.assertNotIn("        pub const POLLIN: u32", split.split("pub mod common {", 1)[1])
        self.assertEqual(split.count("pub const POLLIN: u32"), 2)

    def test_tier0_consumes_only_generated_tables(self):
        text = TIER0.read_text()
        self.assertEqual(consumer_bypasses(text), [])
        for injected, needle in (("\npub const EPERM: i64 = 1;\n", "EPERM"),
                                 ("\nconst SYS_EXIT_AARCH64: u64 = 93;\n", "SYS_EXIT_AARCH64"),
                                 ("\npub(crate) const POLLRDNORM: u32 = 0x40;\n", "POLLRDNORM"),
                                 ("\n// (TargetIsa::Aarch64, 94) => exit\n", "numbered dispatch")):
            self.assertTrue(any(needle in f for f in consumer_bypasses(text + injected)), needle)
        bypass = text.replace("linux_abi::aarch64::lookup(nr)", "None")
        self.assertIn("missing linux_abi::aarch64::lookup(nr)", consumer_bypasses(bypass))
        # A status change is a registry fact the inventory check refuses.
        rows = copy.deepcopy(self.rows)
        next(r for r in rows["syscalls"] if r["name"] == "exit_group").update(status="refused", tier=4)
        with self.assertRaisesRegex(ValueError, "wrong syscall inventory"):
            check_registry(rows)

    def test_constants_probe_parses_only_a_complete_trace(self):
        lines = [
            '[   1] write(1, "K_BEGIN", 7) = 7',
            '[  16] ioctl(0x3, 0x40045431, 0x7ffc) = 0',
            '[   1] write(1, "K_GET", 5) = 5',
            '[  16] ioctl(0x4, 0x5401, 0x7ffc) = 0',
            '[   1] write(1, "K_SIZE", 6) = 6',
            '[  16] ioctl(0x4, 0x5413, 0x7ffc) = 0',
            '[   1] write(1, "K_THREAD", 8) = 8',
            '[pid   516] [  60] exit(0) = ?',
            '[pid   515] [   1] write(1, "K_END", 5) = 5',
            '[pid   515] [ 231] exit_group(23) = ?',
        ]
        requests, numbers = constant_probe.parse_trace("\n".join(lines))
        self.assertEqual(numbers, {"exit": 60, "exit_group": 231})
        self.assertEqual(requests, {"TCGETS": 0x5401, "TIOCGWINSZ": 0x5413})
        for bad, reason in ((lines[:7] + lines[8:], "thread_exit"),
                            (lines[:9], "process_exit"),
                            (lines[:3] + [lines[3].replace("0x4,", "0x5,")] + lines[4:], "ioctl_fd"),
                            (lines[:4] + lines[5:], "invalid_markers"),
                            (lines[:3] + [lines[3], lines[3]] + lines[4:], "ioctl_count"),
                            (lines[:9] + [lines[9].replace("231", "60")], "exit_collision")):
            with self.assertRaisesRegex(ValueError, f"^{reason}$"):
                constant_probe.parse_trace("\n".join(bad))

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
    if sys.argv[1:] == ["--probe-layouts"]:
        sys.exit(probe_layouts())
    if sys.argv[1:] == ["--probe-constants"]:
        sys.exit(probe_constants())
    unittest.main()
