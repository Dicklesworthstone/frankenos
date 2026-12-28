#!/usr/bin/env python3
"""check_format.py: the pinned rustfmt looks at every Rust file of this tree. The landing gate's `fmt` lane (fos-4yd9l).

`cargo fmt --all` sees only the members of the root workspace. The kernel, the drivers and the services are workspaces
of their own, so it never looked at them. This check changes no file. It ends with 0 if each file is formatted, or is
one of `UNFORMATTED` and still is not. An entry that has become clean, or is gone, is an error too, and so is one in a
member of the root workspace, where nothing was ever excused. The gate knows the length of the list as
`STILL_UNFORMATTED`. Whoever formats a file takes it out and lowers that number in the same commit, and lets
registries/unsafe_ledger.toml follow. Without a rustfmt that answers it ends with 124, which the gate reads as did not run."""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUSTFMT = ["rustfmt", "--edition", "2024", "--config", "skip_children=true"]
AT_ONCE = 3
# graft_tier0/linux_abi.rs is written by scripts/gen_linux_abi.py, which has to format it before it can leave this list.
UNFORMATTED = frozenset("""
crates/frame/fos-frame-aarch64/tests/two_roots.rs
crates/frame/fos-frame-api/src/smp.rs
crates/frame/fos-frame-sync/src/lib.rs
crates/lab/fos-fuzz/src/nuc03_smp.rs
crates/lab/fos-fuzz/tests/nuc21_lab.rs
crates/lab/fos-mir-gate/src/analysis.rs
crates/lab/fos-mir-gate/src/genmc.rs
crates/lab/fos-mir-gate/src/lib.rs
crates/lab/fos-oracle-readiness/tests/lab04_lab11.rs
crates/lab/fos-oracle-readiness/tests/lab04_lab11_e2e.rs
crates/lab/fos-refine/src/lib.rs
crates/lab/fos-simdev/src/clock.rs
crates/lab/fos-simdev/src/devices_g1.rs
crates/lab/fos-simdev/src/faults.rs
crates/nucleus/fos-nucleus-region/src/channel.rs
crates/nucleus/fos-nucleus-region/src/containment.rs
crates/nucleus/fos-nucleus-region/src/drv_framework.rs
crates/nucleus/fos-nucleus-region/src/egress_broker.rs
crates/nucleus/fos-nucleus-region/src/fs_proto.rs
crates/nucleus/fos-nucleus-region/src/graft_tier0/linux_abi.rs
crates/nucleus/fos-nucleus-region/src/hybrid_rtm.rs
crates/nucleus/fos-nucleus-region/src/labels.rs
crates/nucleus/fos-nucleus-region/src/lib.rs
crates/nucleus/fos-nucleus-region/src/mcp_gateway.rs
crates/nucleus/fos-nucleus-region/src/model_adapter.rs
crates/nucleus/fos-nucleus-region/src/net_config.rs
crates/nucleus/fos-nucleus-region/src/netd_shards.rs
crates/nucleus/fos-nucleus-region/src/nuc02_steps.rs
crates/nucleus/fos-nucleus-region/src/proc_sys_dev.rs
crates/nucleus/fos-nucleus-region/src/pty_custody.rs
crates/nucleus/fos-nucleus-region/src/ring.rs
crates/nucleus/fos-nucleus-region/src/seccomp_landlock.rs
crates/nucleus/fos-nucleus-region/src/sessiond.rs
crates/nucleus/fos-nucleus-region/src/virtqueue_guard.rs
crates/nucleus/fos-nucleus-region/tests/gft17.rs
crates/nucleus/fos-nucleus-region/tests/net05.rs
crates/nucleus/fos-nucleus-region/tests/net13.rs
crates/nucleus/fos-nucleus-region/tests/nuc14.rs
crates/nucleus/fos-nucleus-region/tests/nuc15.rs
crates/nucleus/fos-nucleus-region/tests/nuc19_transport.rs
crates/nucleus/fos-nucleus-region/tests/nuc24.rs
crates/nucleus/fos-nucleus-sched/src/smp.rs
crates/nucleus/fos-nucleus-vm/src/fault.rs
crates/services/ffsd/src/ext4_fs.rs
crates/services/ffsd/src/recovery_binding.rs
crates/services/ffsd/tests/sto07.rs
crates/services/ffsd/tests/sto10.rs
crates/services/ffsd/tests/sto14.rs
crates/services/ffsd/tests/sto15.rs
crates/services/hosted-plane/src/lib.rs
crates/services/hosted-plane/src/methods/table.rs
crates/services/hosted-plane/src/migration.rs
crates/services/hosted-plane/tests/hst04.rs
crates/services/hosted-plane/tests/sec08.rs
crates/services/hosted-plane/tests/sta09.rs
crates/tools/fos-utils/src/main.rs
crates/tools/fos-utils/src/ssh.rs
crates/tools/fos-utils/src/utils.rs
crates/tools/fos-utils/tests/run02.rs
crates/tools/nervec/src/check.rs
crates/tools/nervec/src/parser.rs
crates/tools/nervec/src/validator.rs
crates/tools/nervec/tests/agt01.rs
""".split())


def rust_files(tree):
    """Every Rust file below `tree`, except in hidden folders and in those that builds and packages fill."""
    found = set()
    for folder, inside, names in os.walk(tree):
        inside[:] = [name for name in inside if name != "node_modules" and not name.startswith((".", "target"))]
        found.update((Path(folder) / name).relative_to(tree).as_posix() for name in names if name.endswith(".rs"))
    return found


def unformatted(tree, files):
    """Those of `files` that rustfmt would change."""
    def look(part):
        # From the repository, so that rust-toolchain.toml picks the pinned rustfmt.
        done = subprocess.run([*RUSTFMT, "--check", "-l", *(str(tree / name) for name in part)],
                              cwd=ROOT, capture_output=True, text=True, timeout=600)
        if done.returncode < 0:
            raise subprocess.CalledProcessError(done.returncode, RUSTFMT[0])
        named = done.stdout.splitlines()
        if done.stderr.strip() or done.returncode != (1 if named else 0):
            raise RuntimeError(f"rustfmt ended with {done.returncode}: {done.stderr.strip()[:2000]}")
        return named

    files = sorted(files)
    parts = [part for at in range(AT_ONCE) if (part := files[at::AT_ONCE])]
    with ThreadPoolExecutor(AT_ONCE) as pool:
        return {Path(name).relative_to(tree).as_posix() for named in pool.map(look, parts) for name in named}


def check(tree, listed):
    """How many files there are, and what is wrong with them."""
    tree = Path(tree).resolve()
    files = rust_files(tree)
    loose = unformatted(tree, files)
    fix = " ".join(RUSTFMT)
    members = tomllib.loads((tree / "Cargo.toml").read_text())["workspace"]["members"] if listed else []
    members = [folder for member in members for folder in tree.glob(member)]
    return len(files), [
        *(f"not formatted: {name} (repair: {fix} {name})" for name in sorted(loose - listed)),
        *(f"a member of the root workspace, take it out of UNFORMATTED: {name}" for name in sorted(listed)
          if any((tree / name).is_relative_to(member) for member in members)),
        *(f"formatted by now, take it out of UNFORMATTED: {name}" for name in sorted(listed & files - loose)),
        *(f"no such file, take it out of UNFORMATTED: {name}" for name in sorted(listed - files)),
        *(["no Rust file found"] if not files else []),
    ]


def main():
    try:
        # Without the component rustup's stand-in ends with 1, as rustfmt does for a file that it cannot read.
        subprocess.run([RUSTFMT[0], "--version"], cwd=ROOT, check=True, capture_output=True, timeout=600)
        count, wrong = check(ROOT, UNFORMATTED)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"fmt: did not run: {error}")
        return 124
    except RuntimeError as error:
        print(f"fmt: the check itself failed: {error}")
        return 1
    # The gate keeps only the lines of a log that it knows, and these by their first word.
    for line in wrong or [f"{count} files, {len(UNFORMATTED)} of them still unformatted"]:
        print(f"fmt: {line}")
    return 1 if wrong else 0


class FormatControls(unittest.TestCase):
    """Small trees with planted faults, for the rustfmt that the lane uses."""
    CLEAN = "fn main() {}\n"
    LOOSE = "fn  main( ) { }\n"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tree = Path(folder.name).resolve()
        self.write("Cargo.toml", '[workspace]\nmembers = ["crates/member"]\n')
        self.write("crates/member/src/lib.rs", self.CLEAN)
        self.write("crates/alone/src/main.rs", self.CLEAN)

    def write(self, name, text):
        path = self.tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_a_crate_outside_the_workspace_is_looked_at(self):
        self.assertEqual(check(self.tree, frozenset()), (2, []))
        self.write("crates/alone/src/main.rs", self.LOOSE)
        count, wrong = check(self.tree, frozenset())
        self.assertEqual((count, len(wrong)), (2, 1))
        self.assertTrue(wrong[0].startswith("not formatted: crates/alone/src/main.rs "), wrong)

    def test_a_module_that_no_file_names_is_looked_at_once(self):
        self.write("crates/alone/src/main.rs", "mod part;\nfn main() {}\n")
        self.write("crates/alone/src/part.rs", self.LOOSE)
        self.write("crates/alone/src/forgotten.rs", self.LOOSE)
        count, wrong = check(self.tree, frozenset())
        self.assertEqual((count, [line.split()[2] for line in wrong]),
                         (4, ["crates/alone/src/forgotten.rs", "crates/alone/src/part.rs"]))

    def test_the_list_excuses_only_what_it_names_and_only_as_long_as_needed(self):
        self.write("crates/alone/src/main.rs", self.LOOSE)
        listed = frozenset(["crates/alone/src/main.rs"])
        self.assertEqual(check(self.tree, listed), (2, []))
        self.write("crates/member/src/lib.rs", self.LOOSE)
        self.assertEqual([line.split(":")[0] for line in check(self.tree, listed)[1]], ["not formatted"])
        self.write("crates/member/src/lib.rs", self.CLEAN)
        self.write("crates/alone/src/main.rs", self.CLEAN)
        self.assertEqual(check(self.tree, listed)[1],
                         ["formatted by now, take it out of UNFORMATTED: crates/alone/src/main.rs"])
        self.assertEqual(check(self.tree, frozenset(["crates/gone.rs"]))[1],
                         ["no such file, take it out of UNFORMATTED: crates/gone.rs"])
        # `cargo fmt --all` refused a loose file in a member, and no list may excuse it.
        self.write("crates/member/src/lib.rs", self.LOOSE)
        self.assertEqual(check(self.tree, frozenset(["crates/member/src/lib.rs"]))[1],
                         ["a member of the root workspace, take it out of UNFORMATTED: crates/member/src/lib.rs"])

    def test_without_an_answer_from_rustfmt_the_lane_did_not_run(self):
        missing = subprocess.CalledProcessError(1, "rustfmt")

        def killed(command, **_):
            return subprocess.CompletedProcess(command, 0 if "--version" in command else -9, "", "")

        for end in (FileNotFoundError("rustfmt"), subprocess.TimeoutExpired("rustfmt", 600), missing, killed):
            with mock.patch.object(subprocess, "run", side_effect=end), contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(main(), 124)
            self.assertRegex(said.getvalue(), r"\Afmt: did not run: .+\n\Z")

    def test_a_file_that_rustfmt_cannot_read_and_an_empty_tree_are_no_success(self):
        self.write("crates/alone/src/main.rs", "fn main( {\n")
        with self.assertRaisesRegex(RuntimeError, "rustfmt ended with 1"):
            check(self.tree, frozenset())
        with tempfile.TemporaryDirectory() as empty:
            self.assertEqual(check(empty, frozenset()), (0, ["no Rust file found"]))


if __name__ == "__main__":
    sys.exit(main())
