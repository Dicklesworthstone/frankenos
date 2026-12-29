"""GOV.07 integrated unit + end-to-end verification script (fos-l1438).

Prerequisites:
  - Python 3.11+, Git, rustc (from pinned rust-toolchain.toml) with
    `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` targets installed
  - Clean-room procedure in `AGENTS.md`, `registries/linux_abi.toml`, `scripts/gen_linux_abi.py`

Invocation:
  python3 -IB scripts/test_gov07_e2e.py          # scripted 10-case E2E + dual-arch rustc compile
  python3 -IB scripts/test_gov07_e2e.py --unit   # focused unittest controls

Clean setup & teardown:
  Copies fixture registries into an isolated scratch directory under `$BIG_SCRATCH`
  (or system temp), never modifying repository files. Compiles generated `#![no_std]`
  `#![forbid(unsafe_code)]` Rust constant tables for BOTH `x86_64-unknown-linux-gnu`
  and `aarch64-unknown-linux-gnu` with `rustc --edition 2024 --crate-type lib -D warnings`.
  Retains `events.jsonl` and exits 0 only when every frozen case executed and matched
  (1 on failure, 2 on unrun).
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_linux_abi as gen
from landing_gate import reconcile_static_events, scenario_tree


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts/gen_linux_abi.py"
RUST_TARGETS = {
    "x86_64": "x86_64-unknown-linux-gnu",
    "aarch64": "aarch64-unknown-linux-gnu",
}

# Synthetic syntax and layout fixtures only. No Linux constants or observed
# layout values are enrolled by this test. The live registry is tested separately.
PERMITTED_FIXTURE = """
schema = 1

[paths.status]
tier = 0
x86_64 = "crates/tools/registry-check/tests/graft.rs#proc_status"
aarch64 = "crates/tools/registry-check/tests/graft.rs#proc_status"

[paths.limits]
tier = 1
x86_64 = "crates/tools/registry-check/tests/graft.rs#proc_limits"
aarch64 = "crates/tools/registry-check/tests/graft.rs#proc_limits"

[paths.statm]
tier = 2
x86_64 = "crates/tools/registry-check/tests/graft.rs#proc_statm"
aarch64 = "crates/tools/registry-check/tests/graft.rs#proc_statm"

[paths.uid_map]
tier = 3
x86_64 = "crates/tools/registry-check/tests/graft.rs#proc_uid_map"
aarch64 = "crates/tools/registry-check/tests/graft.rs#proc_uid_map"

[policy]
unknown_after_filter = "absent:ENOSYS"
missing_path = "absent:ENOENT"
hidden_device = "/dev/kvm"
hidden_tier = 4
hidden_result = "refused:ENOENT"

[[syscalls]]
name = "fixture_read"
tier = 0
status = "partial"
handler = "fixture::read"
x86_64_nr = 90001
x86_64_source = "probe:fixture-read-x86_64"
aarch64_nr = 90002
aarch64_source = "probe:fixture-read-aarch64"

[[syscalls]]
name = "fixture_absent"
status = "absent"
handler = ""
x86_64_nr = 90003
x86_64_source = "probe:fixture-absent-x86_64"
aarch64_source = "probe:fixture-absent-aarch64"

[[flags]]
group = "fixture"
name = "test_flag"
x86_64_value = 0
x86_64_source = "probe:fixture-flag-x86_64"
aarch64_value = 0
aarch64_source = "probe:fixture-flag-aarch64"

[[layouts]]
name = "fixture_event"
field = "data"
x86_64_offset = 4
x86_64_stride = 12
x86_64_align = 4
x86_64_source = "probe:sentinel-epoll-x86_64-v1"
aarch64_offset = 8
aarch64_stride = 16
aarch64_align = 8
aarch64_source = "probe:sentinel-epoll-aarch64-v1"
"""

# Frozen case inventory: case_id -> (expected_exit, required_substrings, compile_targets)
CASES = {
    "live-repo-registry-both-arches": (0, ("status=passed", "x86_64(", "aarch64("), ("x86_64", "aarch64")),
    "permitted-observations-both-arches": (0, ("status=passed", "layouts=1"), ("x86_64", "aarch64")),
    "missing-offset-provenance-x86_64": (
        1,
        ("status=failed", "target=x86_64", "row=layouts.fixture_event.data", "reason=MissingAbiSource"),
        (),
    ),
    "control-aarch64-still-passes-when-x86_64-missing": (
        0,
        ("status=passed", "aarch64("),
        ("aarch64",),
    ),
    "missing-offset-provenance-aarch64": (
        1,
        ("status=failed", "target=aarch64", "row=layouts.fixture_event.data", "reason=MissingAbiSource"),
        (),
    ),
    "control-x86_64-still-passes-when-aarch64-missing": (
        0,
        ("status=passed", "x86_64("),
        ("x86_64",),
    ),
    "forbidden-kernel-header-source": (
        1,
        ("status=failed", "target=x86_64", "row=layouts.fixture_event.data", "reason=UnsupportedAbiSource"),
        (),
    ),
    "proc-path-cannot-establish-layout": (
        1,
        ("status=failed", "target=aarch64", "row=layouts.fixture_event.data", "reason=UnsupportedAbiSource"),
        (),
    ),
    "missing-registry-input": (
        2,
        ("status=unavailable", "reason=MissingFile"),
        (),
    ),
    "missing-agents-procedure": (
        1,
        ("status=failed", "row=AGENTS.md", "reason=MissingCleanRoomProcedure"),
        (),
    ),
}


def sha_tree(directory: Path) -> str:
    hasher = hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"symlink forbidden in fixture tree: {path}")
        if not path.is_file():
            continue
        rel = path.relative_to(directory).as_posix()
        hasher.update(rel.encode())
        hasher.update(b"\0")
        hasher.update(path.read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest()


def _require_mutation(mutated: str, original: str, label: str) -> str:
    if mutated == original:
        raise RuntimeError(f"mutation anchor did not match for {label}")
    return mutated


def _dir_has_files(directory: Path) -> bool:
    return directory.exists() and any(directory.rglob("*"))


def _coerce_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def compile_generated(out_dir: Path, arch: str) -> tuple[bool, str]:
    triple = RUST_TARGETS.get(arch)
    if triple is None:
        return False, f"unsupported target {arch}"
    src = out_dir / f"{arch}.rs"
    if not src.is_file():
        return False, f"missing generated {arch}.rs"
    # Keep compiler temporaries in a private build directory, separate from
    # the generator outputs used to identify the fixture, and always clean up.
    scratch_base = os.getenv("RCH_TARGET_BASE") or os.getenv("BIG_SCRATCH") or None
    try:
        with tempfile.TemporaryDirectory(prefix="fos-abi-", dir=scratch_base) as build_dir:
            build = Path(build_dir)
            out_rlib = build / f"libfos_abi_{arch}.rlib"
            try:
                proc = subprocess.run(
                    [
                        "rustc",
                        "--edition",
                        "2024",
                        "--target",
                        triple,
                        "--crate-type",
                        "lib",
                        "--crate-name",
                        f"fos_abi_{arch}",
                        "-D",
                        "warnings",
                        str(src),
                        "-o",
                        str(out_rlib),
                    ],
                    cwd=ROOT,
                    env={**os.environ, "TMPDIR": str(build)},
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
            except subprocess.TimeoutExpired:
                return False, f"rustc({triple}) timed out"
            if proc.returncode != 0:
                return False, f"rustc({triple}) failed with exit {proc.returncode}"
            return True, f"compiled {arch}.rs for {triple}"
    except OSError as exc:
        return False, f"rustc({triple}) unavailable: {exc}"


class Gov07UnitControls(unittest.TestCase):
    def test_permitted_and_forbidden_sources(self):
        for src in ("probe:Linux/include/file", "man:open\n", "probe:fake\\path",
                    "crates/tools/registry-check/tests/graft.rs#unknown"):
            self.assertFalse(gen.is_permitted_source(src))
        self.assertTrue(gen.is_permitted_source("https://man7.org/linux/man-pages/man2/openat.2.html"))
        self.assertTrue(gen.is_permitted_source("man:openat(2)"))
        self.assertTrue(gen.is_permitted_source("posix:fcntl.h"))
        self.assertTrue(gen.is_permitted_source("probe:sentinel-epoll-x86_64-v1", is_layout=True))
        self.assertFalse(gen.is_permitted_source("linux/include/uapi/asm-generic/unistd.h"))
        self.assertFalse(gen.is_permitted_source("/usr/include/sys/epoll.h"))
        self.assertFalse(gen.is_permitted_source("https://man7.org/linux/man-pages/../include/uapi/a.h"))
        self.assertFalse(
            gen.is_permitted_source("crates/tools/registry-check/tests/graft.rs#proc_status", is_layout=True)
        )

    def test_agents_clean_room_procedure_present(self):
        gen.check_agents_procedure(ROOT / "AGENTS.md")

    def test_wrong_subject_overflow_and_symbol_collisions(self):
        for reason in ("UnsupportedAbiSource", "InvalidFlagValue", "DuplicateSymbol"):
            data = tomllib.loads(PERMITTED_FIXTURE)
            if reason == "UnsupportedAbiSource":
                data["paths"]["status"]["aarch64"] = gen.PROC_SOURCE + "limits"
            elif reason == "InvalidFlagValue":
                data["flags"][0]["aarch64_value"] = 2**64
            else:
                first = data["flags"][0]
                data["flags"].append(dict(first, name=first["name"].swapcase()))
            with self.assertRaises(gen.ValidationError) as caught:
                gen.validate_and_extract(data, "aarch64")
            self.assertEqual(caught.exception.reason, reason)

    def test_removing_one_offset_provenance_fails_only_that_target(self):
        base = tomllib.loads(PERMITTED_FIXTURE)
        del base["layouts"][0]["x86_64_source"]
        with self.assertRaises(gen.ValidationError) as ctx:
            gen.validate_and_extract(base, "x86_64")
        self.assertEqual(ctx.exception.target, "x86_64")
        self.assertEqual(ctx.exception.row, "layouts.fixture_event.data")
        self.assertEqual(ctx.exception.reason, "MissingAbiSource")
        # Other architecture remains valid as control.
        arm = gen.validate_and_extract(base, "aarch64")
        self.assertEqual(len(arm["layouts"]), 1)
        self.assertEqual(arm["layouts"][0][3], 16)

    def test_layout_needs_one_isa_and_one_record_shape(self):
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            data = tomllib.loads(PERMITTED_FIXTURE)
            layout = data["layouts"][0]
            for source in (layout[f"{other}_source"], "probe:sentinel-x86_64-aarch64",
                           "probe:sentinel-missing", "man:some_layout"):
                bad = dict(layout, **{f"{isa}_source": source})
                with self.assertRaisesRegex(gen.ValidationError, "UnsupportedAbiSource"):
                    gen.validate_and_extract(dict(data, layouts=[bad]), isa)
            data["layouts"].append(dict(layout, field="other", **{f"{isa}_stride": 32}))
            with self.assertRaisesRegex(gen.ValidationError, "InvalidLayoutMetrics"):
                gen.validate_and_extract(data, isa)
            self.assertEqual(len(gen.validate_and_extract(data, other)["layouts"]), 2)

    def test_substituted_probe_is_not_a_source_for_the_other_architecture(self):
        for table in ("flags", "syscalls", "layouts"):
            data = tomllib.loads(PERMITTED_FIXTURE)
            row = data[table][0]
            row["aarch64_source"] = row["x86_64_source"]
            with self.assertRaisesRegex(gen.ValidationError, "UnsupportedAbiSource"):
                gen.validate_and_extract(data, "aarch64")
            self.assertTrue(gen.validate_and_extract(data, "x86_64")[table])

    def test_implemented_calls_need_number_probe_and_handler_per_isa(self):
        data = tomllib.loads(PERMITTED_FIXTURE)
        call = data["syscalls"][0]
        call.update(status="implemented", x86_64_probe="probe:read-x86_64", aarch64_probe="probe:read-aarch64")
        for isa, other in (("x86_64", "aarch64"), ("aarch64", "x86_64")):
            module = gen.render_rust_module(gen.validate_and_extract(data, isa), "0" * 64)
            self.assertIn(f'probe: Some("probe:read-{isa}")', module)
            for key, reason in (("handler", "MissingHandler"), (f"{isa}_probe", "MissingProbe"),
                                (f"{isa}_nr", "MissingSyscallNumber")):
                bad = call.copy()
                del bad[key]
                with self.assertRaisesRegex(gen.ValidationError, reason):
                    gen.validate_and_extract(dict(data, syscalls=[bad]), isa)
            bad = dict(call, **{f"{isa}_probe": call[f"{other}_probe"]})
            with self.assertRaisesRegex(gen.ValidationError, "UnsupportedAbiSource"):
                gen.validate_and_extract(dict(data, syscalls=[bad]), isa)

    def test_architecture_local_numbers_absence_and_refusal(self):
        for isa, read_number in (("x86_64", 90001), ("aarch64", 90002)):
            data = tomllib.loads(PERMITTED_FIXTURE)
            call, absent = data["syscalls"]
            module = gen.render_rust_module(gen.validate_and_extract(data, isa), "0" * 64)
            self.assertIn('name: "fixture_absent", tier: None, status: "absent"', module)
            self.assertIn(f"pub const SYS_FIXTURE_READ: u64 = {read_number};", module)
            self.assertIn("SYS_FIXTURE_READ => SYSCALLS.get(0),", module)
            self.assertIn("_ => None,", module)
            self.assertEqual("SYS_FIXTURE_ABSENT => SYSCALLS.get(1)," in module, isa == "x86_64")
            self.assertEqual("pub const SYS_FIXTURE_ABSENT: u64 = 90003;" in module, isa == "x86_64")
            absent["tier"] = 0
            with self.assertRaisesRegex(gen.ValidationError, "InvalidTier"):
                gen.validate_and_extract(data, isa)
            del absent["tier"]
            call["tier"] = 4
            with self.assertRaisesRegex(gen.ValidationError, "InvalidTier"):
                gen.validate_and_extract(data, isa)
            call.update(status="refused", handler="")
            self.assertEqual(gen.validate_and_extract(data, isa)["syscalls"][0][1], 4)
            absent[f"{isa}_nr"] = read_number
            with self.assertRaisesRegex(gen.ValidationError, "DuplicateSyscallNumber"):
                gen.validate_and_extract(data, isa)

    def test_compile_generated_cleans_tempdir_and_handles_timeouts(self):
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="fos-gov07-unit-", dir=os.getenv("BIG_SCRATCH") or None) as td:
            out_dir = Path(td) / "gen"
            scratch = Path(td) / "scratch"
            out_dir.mkdir()
            scratch.mkdir()
            (out_dir / "x86_64.rs").write_text("#![no_std]\n", encoding="utf-8")

            env_patch = {"RCH_TARGET_BASE": "", "BIG_SCRATCH": str(scratch)}
            with mock.patch.dict(os.environ, env_patch, clear=False):
                # Positive control: success cleans tempdir placed in BIG_SCRATCH.
                seen_tmpdirs = []

                def fake_ok(cmd, **kwargs):
                    seen_tmpdirs.append(Path(kwargs["env"]["TMPDIR"]))
                    self.assertTrue(seen_tmpdirs[-1].is_relative_to(scratch))
                    return subprocess.CompletedProcess(cmd, 0, "", "")

                with mock.patch.object(subprocess, "run", side_effect=fake_ok):
                    ok, note = compile_generated(out_dir, "x86_64")
                self.assertTrue(ok)
                self.assertIn("compiled x86_64.rs", note)
                self.assertFalse(seen_tmpdirs[-1].exists())

                # Negative controls: timeout and OSError fail closed and clean tempdir.
                with mock.patch.object(
                    subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd=["rustc"], timeout=60)
                ):
                    ok, note = compile_generated(out_dir, "x86_64")
                self.assertFalse(ok)
                self.assertIn("timed out", note)
                self.assertEqual(list(scratch.iterdir()), [])

                with mock.patch.object(subprocess, "run", side_effect=OSError("missing rustc")):
                    ok, note = compile_generated(out_dir, "x86_64")
                self.assertFalse(ok)
                self.assertIn("unavailable", note)
                self.assertEqual(list(scratch.iterdir()), [])

                # Missing source, unsupported arch, and missing scratch dir fail closed without spawning rustc.
                ok, note = compile_generated(out_dir, "aarch64")
                self.assertFalse(ok)
                self.assertIn("missing generated aarch64.rs", note)

                ok_arch, note_arch = compile_generated(out_dir, "riscv64")
                self.assertFalse(ok_arch)
                self.assertIn("unsupported target riscv64", note_arch)

            with mock.patch.dict(os.environ, {"RCH_TARGET_BASE": str(Path(td) / "no-such-dir"), "BIG_SCRATCH": ""}, clear=False):
                ok_bad_tmp, note_bad_tmp = compile_generated(out_dir, "x86_64")
            self.assertFalse(ok_bad_tmp)
            self.assertIn("unavailable", note_bad_tmp)

            _require_mutation("b", "a", "ok")
            with self.assertRaises(RuntimeError):
                _require_mutation("same", "same", "noop")

            sym_dir = Path(td) / "sym"
            sym_dir.mkdir()
            (sym_dir / "escape").symlink_to(out_dir / "x86_64.rs")
            with self.assertRaises(ValueError):
                sha_tree(sym_dir)
            self.assertTrue(_dir_has_files(out_dir))
            self.assertFalse(_dir_has_files(Path(td) / "absent_dir"))


def run_e2e() -> int:
    if not GENERATOR.is_file():
        print(json.dumps(dict(status="unavailable", error="scripts/gen_linux_abi.py missing")), file=sys.stderr)
        return 2

    tree = scenario_tree("scripts/test_gov07_e2e.py", "scripts/gen_linux_abi.py", "AGENTS.md",
                         "registries/linux_abi.toml", "registries/linux_abi_observations.json",
                         "scripts/probe_linux_abi.py", "registries/linux_abi_layouts.json",
                         "scripts/probe_linux_layouts.py", "scripts/probe_linux_stat_raw.c",
                         "registries/linux_abi_constants.json",
                         "scripts/probe_linux_constants.py",
                         "registries/linux_abi_census.json",
                         "scripts/probe_linux_census.py",
                         "rust-toolchain.toml")
    run_id = str(uuid.uuid4())
    canary = uuid.uuid4().hex
    scratch_base = os.getenv("BIG_SCRATCH") or None
    work_dir = Path(tempfile.mkdtemp(prefix="fos-gov07-e2e-", dir=scratch_base))
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_gov07_e2e.py"
    print(f"run={run_id} tree={tree} embedding=Static events={events_path}", flush=True)

    failed: list[str] = []
    seen: set[str] = set()
    with events_path.open("x", encoding="utf-8") as events:
        for step, (case, (expected_rc, required_tokens, compile_targets)) in enumerate(CASES.items(), 1):
            started = time.monotonic()
            case_dir = work_dir / case
            out_dir = case_dir / "gen"
            case_dir.mkdir()
            reg_path = case_dir / "abi.toml"
            agents_arg = ["--check-agents", str(ROOT / "AGENTS.md")]
            target_arg = "both"

            if case == "live-repo-registry-both-arches":
                shutil.copy2(ROOT / "registries/linux_abi.toml", reg_path)
            elif case == "permitted-observations-both-arches":
                reg_path.write_text(PERMITTED_FIXTURE, encoding="utf-8")
            elif case == "missing-offset-provenance-x86_64":
                mutated = _require_mutation(
                    PERMITTED_FIXTURE.replace(
                        'x86_64_source = "probe:sentinel-epoll-x86_64-v1"\n', f"# canary {canary}\n", 1
                    ),
                    PERMITTED_FIXTURE,
                    case,
                )
                reg_path.write_text(mutated, encoding="utf-8")
            elif case == "control-aarch64-still-passes-when-x86_64-missing":
                mutated = _require_mutation(
                    PERMITTED_FIXTURE.replace('x86_64_source = "probe:sentinel-epoll-x86_64-v1"\n', "", 1),
                    PERMITTED_FIXTURE,
                    case,
                )
                reg_path.write_text(mutated, encoding="utf-8")
                target_arg = "aarch64"
            elif case == "missing-offset-provenance-aarch64":
                mutated = _require_mutation(
                    PERMITTED_FIXTURE.replace(
                        'aarch64_source = "probe:sentinel-epoll-aarch64-v1"\n', f"# canary {canary}\n", 1
                    ),
                    PERMITTED_FIXTURE,
                    case,
                )
                reg_path.write_text(mutated, encoding="utf-8")
            elif case == "control-x86_64-still-passes-when-aarch64-missing":
                mutated = _require_mutation(
                    PERMITTED_FIXTURE.replace('aarch64_source = "probe:sentinel-epoll-aarch64-v1"\n', "", 1),
                    PERMITTED_FIXTURE,
                    case,
                )
                reg_path.write_text(mutated, encoding="utf-8")
                target_arg = "x86_64"
            elif case == "forbidden-kernel-header-source":
                mutated = _require_mutation(
                    PERMITTED_FIXTURE.replace(
                        'x86_64_source = "probe:sentinel-epoll-x86_64-v1"',
                        f'x86_64_source = "linux/include/uapi/linux/eventpoll.h#{canary}"',
                        1,
                    ),
                    PERMITTED_FIXTURE,
                    case,
                )
                reg_path.write_text(mutated, encoding="utf-8")
            elif case == "proc-path-cannot-establish-layout":
                mutated = _require_mutation(
                    PERMITTED_FIXTURE.replace(
                        'aarch64_source = "probe:sentinel-epoll-aarch64-v1"',
                        'aarch64_source = "crates/tools/registry-check/tests/graft.rs#proc_status"',
                        1,
                    ),
                    PERMITTED_FIXTURE,
                    case,
                )
                reg_path.write_text(mutated, encoding="utf-8")
            elif case == "missing-registry-input":
                pass  # deliberately omit reg_path
            elif case == "missing-agents-procedure":
                reg_path.write_text(PERMITTED_FIXTURE, encoding="utf-8")
                fake_agents = case_dir / "AGENTS.md"
                fake_agents.write_text(f"# empty agents {canary}\n", encoding="utf-8")
                agents_arg = ["--check-agents", str(fake_agents)]
            else:
                raise ValueError(f"unhandled case {case}")

            fixture_digest = sha_tree(case_dir)
            cmd = [
                sys.executable,
                "-IB",
                str(GENERATOR),
                "--registry",
                str(reg_path),
                "--out-dir",
                str(out_dir),
                "--target",
                target_arg,
                *agents_arg,
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                observed_rc = proc.returncode
                combined = proc.stdout + proc.stderr
            except subprocess.TimeoutExpired as exc:
                observed_rc = -1
                combined = _coerce_text(exc.stdout) + _coerce_text(exc.stderr) + "\ngenerator timed out\n"
            except OSError as exc:
                observed_rc = -1
                combined = f"generator unavailable: {exc}\n"
            canary_low = canary.lower()
            leaked_canary = canary_low in combined.lower()
            tokens_ok = all(tok in combined for tok in required_tokens)
            compile_ok = True
            compile_notes = []
            compiled = []
            if observed_rc == 0 and compile_targets:
                for arch in compile_targets:
                    ok, note = compile_generated(out_dir, arch)
                    compile_notes.append(note)
                    if ok:
                        compiled.append(arch)
                    else:
                        compile_ok = False
            if out_dir.exists():
                for generated_file in sorted(p for p in out_dir.rglob("*") if p.is_file()):
                    if canary_low in generated_file.read_text(encoding="utf-8", errors="replace").lower():
                        leaked_canary = True
            if any(canary_low in note.lower() for note in compile_notes):
                leaked_canary = True
            no_stale_output = (expected_rc == 0) or not _dir_has_files(out_dir)
            matched = (
                (observed_rc == expected_rc)
                and tokens_ok
                and compile_ok
                and no_stale_output
                and not leaked_canary
            )
            if not matched:
                failed.append(case)
            if case in seen:
                raise RuntimeError(f"duplicate case {case}")
            seen.add(case)
            safe_diag = combined.strip().splitlines()[0] if combined.strip() else ""
            if not no_stale_output:
                safe_diag = f"{safe_diag} [stale output in gen/]".strip()
            if compile_notes:
                safe_diag = f"{safe_diag} [{', '.join(compile_notes)}]"
            if leaked_canary or canary_low in safe_diag.lower():
                safe_diag = "<redacted-canary-leak>"
            event = {
                "run": run_id,
                "attempt": work_dir.name,
                "case": case,
                "step": step,
                "tree": tree,
                "embedding": "Static",
                "target": "gen_linux_abi",
                "compiled": compiled,
                "fixture": fixture_digest,
                "expected": expected_rc,
                "observed": observed_rc,
                "reason": ",".join(required_tokens),
                "diagnostic": safe_diag,
                "leaked_canary": leaked_canary,
                "matched": matched,
                "elapsed_ms": round((time.monotonic() - started) * 1000),
                "first_divergence": failed[0] if failed else None,
                "replay_cmd": replay_cmd,
            }
            print(json.dumps(event, sort_keys=True), file=events, flush=True)
            print(
                f"step={step:02d} case={case} expected={expected_rc} observed={observed_rc} "
                f"{'matched' if matched else 'DIVERGED'} | {safe_diag}",
                flush=True,
            )

    failed, missing = reconcile_static_events(events_path, CASES, run_id, tree, "gen_linux_abi")
    summary = {
        "run": run_id,
        "tree": tree,
        "embedding": "Static",
        "expected": len(CASES),
        "passed": len(CASES) - len(missing) - len(failed),
        "failed": failed,
        "unrun": missing,
        "events": events_path.name,
        "replay_cmd": replay_cmd,
    }
    print(json.dumps(summary, sort_keys=True), flush=True)
    return 1 if failed else 2 if missing else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--unit"]:
        sys.argv.pop(1)
        unittest.main()
    if sys.argv[1:]:
        print(json.dumps(dict(status="unavailable", error=f"unexpected arguments: {sys.argv[1:]}")), file=sys.stderr)
        sys.exit(2)
    sys.exit(run_e2e())
