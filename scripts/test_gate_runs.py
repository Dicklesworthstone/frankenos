"""The job that judges every commit (fos-gmu0o.11): `gate_runs.py` on histories in memory and on a scratch repository.

The scratch repository has a small gate of its own. It prints its verdicts with the source of the real gate's
functions, and everything else is real: git, check.sh, the job as a process, and br with a tracker of its own.
"""
import inspect
import itertools
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import advisory_audit
import gate_runs as job
import landing_gate as gate

P, F, M = job.PASS, job.FAIL, job.MISSING

SMALL_GATE = f'''import json, os, pathlib, sys, time
from collections import Counter
PASS, FAIL, MISSING = {P!r}, {F!r}, {M!r}
def require(good, why):
    if not good:
        raise ValueError(why)
{inspect.getsource(gate.verdict)}
{inspect.getsource(gate.announce)}
{inspect.getsource(gate.tell_times)}
root = pathlib.Path(__file__).resolve().parents[1]
told = pathlib.Path(os.environ["SMALL_GATE"])
product = json.loads((root / "product.json").read_text())
order = json.loads(told.read_text()) if told.exists() else {{}}
with (told.parent / "gates.txt").open("a") as f:
    f.write(sys.argv[1] + " " + str(os.getpid()) + "\\n")
if order.get("hang"):
    time.sleep(600)
if product.get("gate") == "broken":
    sys.exit("invalid gate inputs: duplicate key")
results = dict(build=PASS if product["builds"] else FAIL, unit=PASS if product["sum"] == 4 else FAIL,
               guest=PASS if product["sum"] == 4 else FAIL, kit=MISSING)
if not product["builds"]:
    results["unit"] = results["guest"] = MISSING
if order.get("lose") == "unit":
    results["unit"] = MISSING
tell_times("build", time.monotonic() - 9, 4)
report = root / "report.json"
report.write_text(json.dumps(results))
print("report=" + str(report))
sys.exit(announce(results))
'''


def run(verdicts):
    """One run of a tree: the lanes `a` and `b` as letters, `-` for a lane that the tree does not have."""
    lanes = {name: {"P": P, "F": F, "M": M}[state] for name, state in zip("ab", verdicts) if state != "-"}
    states = list(lanes.values())
    return dict(lanes=lanes, why="", verdict=F if F in states else M if M in states or not states else P)


def search(runs, truth):
    """Let the job go on until it wants nothing more. `truth(commit)` is what a run of the gate would say."""
    history, order = list(runs), []
    while (commit := job.next_commit(history, runs)) is not None:
        order.append(commit)
        assert len(order) < 99, order
        runs[commit].append(truth(commit))
    return order, job.breaks(history, runs)


class GateRuns(unittest.TestCase):
    def test_a_verdict_needs_lines_that_agree_with_the_exit_code(self):
        def said(results):
            with tempfile.TemporaryFile("w+") as out:
                old, sys.stdout = sys.stdout, out
                try:
                    code = gate.announce(results)
                finally:
                    sys.stdout = old
                out.seek(0)
                return code, "running fmt\n" + out.read()

        for results, how in (({"a": P}, P), ({"a": P, "b c": F, "d": M}, F), ({"a": P, "d": M}, M)):
            code, text = said(results)
            self.assertEqual(job.judged(code, text), (how, text.splitlines()[-1], results))
            for wrong in {0, 1, 2, 120, -9, None} - {code}:
                self.assertEqual(job.judged(wrong, text)[0::2], (M, {}), (results, wrong))
            cut = text[:text.rindex("\n", 0, -1)]
            self.assertEqual(job.judged(code, cut)[0::2], (M, {}))
            self.assertEqual(job.judged(code, text.replace("passed  a\n", ""))[0::2], (M, {}))
        self.assertEqual(job.judged(1, "x\ninvalid gate inputs: duplicate key\n")[0::2], (F, {job.THE_GATE: F}))
        for text in ("invalid gate inputs: [Errno 28] No space left on device", "Traceback\nTimeoutExpired: 60", ""):
            self.assertEqual(job.judged(1, text)[0::2], (M, {}))
        # Duplicate lane line must never overwrite an earlier failure, and bool exit codes are rejected.
        dup_text = f"{F}  a\n{P}  a\n{P}=1  {F}=0  {M}=0\n"
        self.assertEqual(job.judged(0, dup_text)[0::2], (M, {}))
        pass_code, pass_text = said({"a": P})
        self.assertEqual(pass_code, 0)
        self.assertEqual(job.judged(False, pass_text)[0::2], (M, {}))
        self.assertEqual(job.judged(True, "x\ninvalid gate inputs: duplicate key\n")[0::2], (M, {}))

    def test_halving_names_the_first_red_commit_and_never_one_it_could_not_test(self):
        """Every place of the defect among up to six skipped commits, with every set of them that cannot be tested."""
        cases = 0
        for skipped in range(7):
            for defect in range(1, skipped + 2):
                for many in range(skipped + 1):
                    for broken in itertools.combinations(range(1, skipped + 1), many):
                        runs = {at: [] for at in range(skipped + 2)}
                        runs[0].append(run("PP"))

                        def truth(at):
                            return run("") if at in broken else run("PF" if at >= defect else "PP")

                        order, found = search(runs, truth)
                        good = max(at for at in range(defect) if at not in broken)
                        bad = min(at for at in range(defect, skipped + 2) if at not in broken)
                        self.assertEqual(found, [(good, bad, ["b"])], (skipped, defect, broken))
                        self.assertEqual(order[0], skipped + 1)
                        self.assertTrue(all(len(runs[at]) <= job.TRIES for at in runs))
                        if not broken:
                            self.assertLessEqual(len(order), 1 + skipped.bit_length(), order)
                        cases += 1
        self.assertEqual(cases, sum((n + 1) * 2 ** n for n in range(7)))

    def test_what_a_red_lane_is_compared_with(self):
        def found(*rows):
            history = list(range(len(rows)))
            return job.breaks(history, {at: [run(row) for row in rows[at]] for at in history})

        self.assertEqual(found(["PP"], ["PP"]), [])
        self.assertEqual(found(["PP"], ["FP"], ["FF"]), [(0, 1, ["a"]), (1, 2, ["b"])])
        self.assertEqual(found(["PP"], ["FP"], ["PP"], ["FP"]), [(2, 3, ["a"])])
        self.assertEqual(found(["FP"], ["FP"]), [(-1, 0, ["a"])])
        # A lane that came with a commit was not red before. One without an answer says nothing.
        self.assertEqual(found(["P-"], ["PF"]), [(0, 1, ["b"])])
        self.assertEqual(found(["PP"], ["PM"], ["PF"]), [(0, 2, ["b"])])
        self.assertEqual(found(["PP"], ["PF"], ["PM"]), [(0, 1, ["b"])])
        self.assertEqual(found(["PP"], ["PF"], ["PM"], ["PP"]), [])
        # A tree is as red as its worst run.
        self.assertEqual(found(["PP"], ["PM", "PF", "PP"]), [(0, 1, ["b"])])
        broken = dict(lanes={job.THE_GATE: F}, verdict=F, why="")
        runs = {0: [run("PP")], 1: [broken], 2: [run("PF")]}
        self.assertEqual(job.breaks([0, 1, 2], runs), [(0, 2, ["b"])])

    def test_only_a_lane_that_can_answer_here_is_asked_again(self):
        def tries(first, *states):
            runs, answers = {0: [run(first)], 1: []}, iter(states)
            return len(search(runs, lambda at: run(next(answers)))[0])

        self.assertEqual(tries("PM", "PM"), 1)
        self.assertEqual(tries("PP", "PM", "PP"), 2)
        self.assertEqual(tries("PP", "PM", "PM", "PM"), job.TRIES)
        self.assertEqual(tries("PP", "", "", ""), job.TRIES)
        self.assertEqual(tries("PP", "PF"), 1)

    def test_every_scheduled_run_names_options_and_builds_that_exist(self):
        """A script without its images ends as did-not-run, night after night, and one without a control's image passes."""
        rows = tomllib.loads((HERE.parent / "registries/script_dispositions.toml").read_text())["scripts"]
        features = tomllib.loads((HERE.parent / "crates/frame/fos-boot/Cargo.toml").read_text())["features"]
        seen = set()
        for row in rows:
            source = (HERE.parent / row["path"]).read_text()
            runs = row.get("runs", [""])
            self.assertTrue(row["disposition"] == "scheduled" or "runs" not in row, row["path"])
            self.assertTrue(runs, row["path"])
            self.assertEqual(len(set(runs)), len(runs), row["path"])
            for run_ in runs:
                for word in shlex.split(run_):
                    if word.startswith("--"):
                        self.assertIn(f'"{word}"', source, row["path"])
                # A control whose image is the healthy one shows nothing.
                names = job.BUILT.findall(run_)
                self.assertEqual(len(set(names)), len(names), row["path"])
                for name in names:
                    kind, what, *more = name.split(":")
                    words, _ = job.recipe(name, gate.this_host(), gate.frame.efi_build)
                    seen.add(kind)
                    if kind == "efi":
                        self.assertIn(what, ("x86_64", "aarch64"))
                        self.assertLessEqual(set(more), set(features), row["path"])
                        self.assertEqual(words.count("--features"), len(more))
                    else:
                        crate = HERE.parent / what
                        source_of = f"tests/{more[0]}.rs" if kind == "test" else "src/main.rs"
                        self.assertTrue((crate / source_of).is_file(), name)
                        self.assertEqual(tomllib.loads((crate / "Cargo.toml").read_text())["package"]["name"]
                                         if kind == "bin" else more[0], more[0])
            # What a scheduled script takes as an image, some run of it gives.
            if row["disposition"] == "scheduled" and Path(row["path"]).name.startswith("test_"):
                for option in re.findall(r'add_argument\(\s*"(--(?:[\w-]+-)?(?:efi|bin))"', source):
                    # This one is for a program from before a change.
                    if option != "--compare-old-bin":
                        self.assertTrue(any(option in shlex.split(run_) for run_ in runs), f"{row['path']} {option}")
        self.assertEqual(seen, {"efi", "bin", "test"})
        # Planted-negative recipe validations: bad arch, flag injection, path/glob traversal, wrong arity.
        for bad_recipe in (
            "efi",
            "efi:riscv64",
            "efi:x86_64:--evil",
            "bin:../escape:prog",
            "bin:/abs/crate:prog",
            "bin:crates/a:prog*",
            "bin:crates/a:--evil",
            "test:crates/a:t1:extra",
            "bogus:crates/a:prog",
        ):
            with self.assertRaises(ValueError, msg=bad_recipe):
                job.recipe(bad_recipe, gate.this_host(), gate.frame.efi_build)
        # Atomic write() refuses NaN and does not follow a pre-existing predictable .part symlink.
        with tempfile.TemporaryDirectory(prefix="fos-gate-write-") as td:
            td_p = Path(td)
            victim = td_p / "victim.txt"
            victim.write_text("KEEP")
            (td_p / "out.part").symlink_to(victim)
            job.write(td_p / "out.json", {"ok": 1})
            self.assertEqual(victim.read_text(), "KEEP")
            self.assertEqual(json.loads((td_p / "out.json").read_text()), {"ok": 1})
            with self.assertRaises(ValueError):
                job.write(td_p / "nan.json", {"x": float("nan")})
        # end() tolerates a process that already exited before killpg (TOCTOU safe).
        exited = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
        exited.wait(timeout=10)
        job.end(exited)


# An rch that builds nothing. Its products say what they were built from, and `builds.json` how a build ends.
SMALL_RCH = f'''#!{sys.executable}
import json, os, pathlib, subprocess, sys, time
sys.path.insert(0, {str(HERE)!r})
import test_landing_gate as real
told = pathlib.Path(os.environ["SMALL_GATE"]).parent
words = sys.argv[1:]
if "show" in words:
    sys.exit(sys.stdout.buffer.write(real.NO_JOURNAL) and 1)
cargo = words[words.index("--") + 1:]
what = " ".join(cargo)
with (told / "rch.txt").open("a") as f:
    f.write(json.dumps(dict(words=words, at=os.getcwd(), pid=os.getpid(), only=os.environ["RCH_REQUIRE_REMOTE"])) + "\\n")
orders = json.loads((told / "builds.json").read_text())
how = next((how for part, how in orders.items() if part in what), 0)
other = how == "other"
if how == "hang":
    time.sleep(600)
if how in (0, "empty", "lost", "other"):
    target = cargo[cargo.index("--target") + 1]
    if "--release" in cargo:
        file = "release/fos-boot.efi"
    elif "--bin" in cargo:
        file = "debug/" + cargo[-1]
    else:
        file = "debug/deps/" + cargo[-1] + "-0123456789abcdef"
    file = pathlib.Path(os.environ["CARGO_TARGET_DIR"], target, file)
    file.parent.mkdir(parents=True)
    if how != "empty":
        file.write_text(what)
        file.with_suffix(".d").write_text("")
    if how == "lost":
        # Its file is there, but nobody knows whether the build had ended.
        sys.stdout.buffer.write(real.broken_off(
            "Ownership on worker remains uncertain and the command must not be replayed. "
            f"Inspect build 7 with `rch jobs show {{real.ATTEMPT}}`: remote execution completion is unconfirmed"))
        sys.exit(1)
    how = 0
if how == 0 and "--source-content-receipt" in words:
    names = subprocess.check_output(["git", "ls-files"], text=True).split()
    files = [(name, real.gate.sha(path), path.stat().st_size, bool(path.stat().st_mode & 0o111))
             for name in names for path in [pathlib.Path(name)]]
    # The other worker lacked a file.
    sys.stderr.write(real.signed(words, "", files=files[other:]))
sys.stdout.buffer.write(real.receipt("completed", how))
sys.exit(how)
'''


class GateRunsOnARepository(unittest.TestCase):
    def setUp(self):
        if not shutil.which("br"):
            self.skipTest("did not run: no br on this machine")
        scratch = tempfile.TemporaryDirectory(prefix="fos-gate-runs-", dir=os.getenv("BIG_SCRATCH"))
        self.addCleanup(scratch.cleanup)
        self.at = Path(scratch.name).resolve()
        for name in ("repo/scripts", "tracker", "exports"):
            (self.at / name).mkdir(parents=True)
        self.env = {**gate.fixture_git_env(),
                    "SMALL_GATE": str(self.at / "order.json"), "BIG_SCRATCH": str(self.at / "exports"),
                    **{f"GIT_{who}_{what}": f"job@{who}.invalid".lower() for who in ("AUTHOR", "COMMITTER")
                       for what in ("NAME", "EMAIL")}}
        self.env.pop("BEADS_DB", None)
        self.git("init", "-q", "-b", "main")
        # A staged check may have been launched through a caller-owned alternate
        # index. Guard the destination before the first fixture add/commit.
        self.assertEqual(Path(self.git("rev-parse", "--path-format=absolute", "--git-path", "index")).resolve(),
                         self.at / "repo/.git/index")
        (self.at / "repo/scripts/landing_gate.py").write_text(SMALL_GATE)
        (self.at / "repo/Cargo.lock").write_text(advisory_audit.CLEAN_LOCK)
        self.advisory_origin = self.at / "advisory-db-origin"
        self.advisory_commit = advisory_audit.make_fixture_advisory_db(
            self.advisory_origin, "2026-12-20T12:00:00Z"
        )
        subprocess.run(["br", "init", "--prefix", "t"], cwd=self.at / "tracker", env=self.env, check=True,
                       capture_output=True, timeout=60)
        self.commits = [self.commit(sum=4)]

    def git(self, *words):
        return subprocess.run(["git", *words], cwd=self.at / "repo", env=self.env, check=True, capture_output=True,
                              text=True, timeout=60).stdout.strip()

    def commit(self, **product):
        (self.at / "repo/product.json").write_text(json.dumps({"builds": True, **product}))
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def command(self, what, *words):
        extra = list(words)
        if what == "nightly" and "--advisory-db-url" not in extra and "--no-advisory-fetch" not in extra:
            extra.extend(["--advisory-db-url", str(self.advisory_origin)])
        return [sys.executable, "-IB", str(HERE / "gate_runs.py"), what, "--repo", str(self.at / "repo"), "--state",
                str(self.at / "state"), "--since", self.commits[0], *extra]

    def once(self, code, *words):
        ran = subprocess.run(self.command("once", "--tracker", str(self.at / "tracker"), "--min-free-gib", "0", *words),
                             env=self.env, capture_output=True, text=True, timeout=120)
        self.assertEqual(ran.returncode, code, ran.stdout + ran.stderr)
        return ran.stdout + ran.stderr

    def show(self, rev, code):
        ran = subprocess.run(self.command("show", rev), env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(ran.returncode, code, ran.stdout + ran.stderr)
        return json.loads(ran.stdout)

    def judged(self):
        """The commits that the gate ran on, in order, by their place in the history."""
        rows = (self.at / "gates.txt").read_text().split()[::2]
        return [self.commits.index(row) for row in rows]

    def beads(self):
        out = subprocess.run(["br", "list", "--json", "--all"], cwd=self.at / "tracker", env=self.env, check=True,
                             capture_output=True, text=True, timeout=60).stdout
        rows = json.loads(out)
        return rows if isinstance(rows, list) else rows["issues"]

    def test_the_second_of_three_skipped_commits_is_named_in_one_bead(self):
        # The lane `kit` never runs here, so the verdict of a healthy commit is `did not run`. That is no failure.
        said = self.once(2)
        first = self.show(self.commits[0], 2)
        self.assertEqual(first["runs"][0]["times"], {"build": {"ran_s": 4, "waited_s": 5}})
        report = self.at / "state/trees" / first["tree"] / "report-1.json"
        self.assertIn(f"status page: python3 -IB scripts/render_status.py --render --gate-report {report}\n", said)
        self.assertEqual(json.loads(report.read_text()), first["runs"][0]["lanes"])
        # A commit that changes no file has the tree and the verdict of the one before.
        self.commits += [self.commit(sum=4), self.commit(sum=4, more=1), self.commit(sum=5),
                         self.commit(sum=5, more=1), self.commit(sum=5, more=2)]
        self.assertEqual(self.show(self.commits[1], 2)["runs"], first["runs"])
        self.once(1)
        self.assertEqual(self.beads(), [])
        why = self.show(self.commits[2], 2)["why"]
        self.assertEqual(why, f"passed over for {self.commits[5][:12]}")
        # A commit in the middle is judged to find the first red one. The page is about the newest.
        self.assertNotIn("status page: ", self.once(1))
        self.assertIn("filed t-", self.once(1))
        self.assertEqual(self.judged(), [0, 5, 3, 2])
        # Nothing is left to do, and a pass that died right after `br create` has left no note.
        note, = (self.at / "state/beads").iterdir()
        note.unlink()
        self.once(1)
        self.once(1)
        self.assertEqual(self.judged(), [0, 5, 3, 2])
        bead, = self.beads()
        self.assertEqual(bead["title"], f"The gate is red since {self.commits[3][:12]}")
        self.assertIn("in 2 lanes:\n- guest\n- unit\n", bead["description"])
        self.assertIn(self.commits[2], bead["description"])
        self.assertNotIn(self.commits[4], bead["description"])
        for at, code in enumerate((2, 2, 2, 1, 2, 1)):
            row = self.show(self.commits[at], code)
            self.assertEqual(self.show(row["tree"], code)["runs"], row["runs"])
        # The index is a preview on top of HEAD. It has no verdict that belongs to another commit.
        refused = subprocess.run(["bash", str(HERE / "check.sh"), "--commit", self.commits[0], "--staged"],
                                 cwd=self.at / "repo", env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual((refused.returncode, "takes no --commit" in refused.stderr), (2, True))
        self.assertEqual(self.git("status", "--porcelain"), "")
        # Unknown show revision and invalid CLI flags/limits fail closed with exit 2 (no traceback).
        bad_rev = subprocess.run(self.command("show", "nonexistent_rev_xyz"), env=self.env, capture_output=True,
                                 text=True, timeout=60)
        self.assertEqual(bad_rev.returncode, 2)
        self.assertNotIn("Traceback", bad_rev.stderr)
        for bad_args in (
            ["once", "--repo", str(self.at / "repo"), "--state", str(self.at / "state"), "--since", self.commits[0], "--limit-s", "0"],
            ["once", "--repo", str(self.at / "repo"), "--state", str(self.at / "state"), "--since", self.commits[0], "--min-free-gib", "-1"],
            ["show", "--repo", str(self.at / "repo"), "--state", str(self.at / "state"), "--since", "--evil"],
            ["show", "--repo", str(self.at / "repo"), "--state", str(self.at / "state"), "--since", self.commits[0], "--branch", "--evil"],
        ):
            r = subprocess.run([sys.executable, "-IB", str(HERE / "gate_runs.py"), *bad_args],
                               env=self.env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2, (bad_args, r.stderr))
        # Corrupt run-1.json degrades cleanly to did-not-run without crashing show; _parse_times skips malformed lines.
        bad_state = self.at / "state-corrupt"
        tdir = bad_state / "trees" / first["tree"]
        tdir.mkdir(parents=True)
        (tdir / "log-1.txt").write_text("partial\n")
        (tdir / "run-1.json").write_text("{corrupt json")
        corrupt_show = subprocess.run(
            [sys.executable, "-IB", str(HERE / "gate_runs.py"), "show", self.commits[0],
             "--repo", str(self.at / "repo"), "--state", str(bad_state), "--since", self.commits[0]],
            env=self.env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(corrupt_show.returncode, 2, corrupt_show.stderr)
        self.assertEqual(json.loads(corrupt_show.stdout)["runs"][0]["why"], "corrupt result")
        self.assertEqual(
            job._parse_times('times=not-json\ntimes={"lane":123}\ntimes={"lane":"unit","ran_s":2}\n'),
            {"unit": {"ran_s": 2}},
        )
        # Symlink report= target must NEVER be copied into state/trees/.../report-*.json.
        sym_state = self.at / "state-sym"
        secret_json = self.at / "secret.json"
        secret_json.write_text('{"secret": true}\n')
        sym_link = self.at / "repo/sym_report.json"
        sym_link.symlink_to(secret_json)
        orig_gate = (self.at / "repo/scripts/landing_gate.py").read_text()
        (self.at / "repo/scripts/landing_gate.py").write_text(
            orig_gate.replace(
                'print("report=" + str(report))',
                f'print("times=not-json")\nprint("report={sym_link}")',
            )
        )
        sym_commit = self.commit(sum=4, sym=1)
        sym_ran = subprocess.run(
            [sys.executable, "-IB", str(HERE / "gate_runs.py"), "once",
             "--repo", str(self.at / "repo"), "--state", str(sym_state),
             "--since", sym_commit, "--min-free-gib", "0"],
            env=self.env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(sym_ran.returncode, 2, sym_ran.stdout + sym_ran.stderr)
        sym_tree = self.git("rev-parse", f"{sym_commit}^{{tree}}")
        self.assertFalse((sym_state / "trees" / sym_tree / "report-1.json").exists())
        self.assertTrue((sym_state / "trees" / sym_tree / "run-1.json").is_file())

    def test_a_newer_commit_goes_first_and_one_that_cannot_be_tested_is_not_blamed(self):
        self.once(2)
        self.commits += [self.commit(sum=4, more=1), self.commit(gate="broken", sum=5), self.commit(sum=5)]
        self.once(1)
        self.commits.append(self.commit(sum=5, builds=False))
        self.once(1)
        self.assertEqual(self.judged(), [0, 3, 4])
        for _ in range(3):
            self.once(1)
        self.assertEqual(self.judged(), [0, 3, 4, 1, 2])
        told = {bead["title"].split()[-1]: bead["description"] for bead in self.beads()}
        # The newest commit does not build, so its tests have no answer. They stay red since the earlier commit.
        self.assertEqual(sorted(told), sorted(self.commits[at][:12] for at in (3, 4)))
        self.assertIn("in 1 lanes:\n- build\n", told[self.commits[4][:12]])
        self.assertNotIn("could not be tested", told[self.commits[4][:12]])
        self.assertIn("in 2 lanes:\n- guest\n- unit\n", told[self.commits[3][:12]])
        self.assertIn(f"each of them may be the cause:\n- `{self.commits[2]}`\n\n", told[self.commits[3][:12]])

    def test_a_lost_worker_a_full_disk_and_a_timeout_are_no_verdict(self):
        order = self.at / "order.json"
        began = time.monotonic()
        self.once(2)
        # The gate that hangs must have started before it is stopped, on a busy machine too.
        limit = str(2 + 3 * int(time.monotonic() - began))
        self.commits.append(self.commit(sum=4, more=1))
        self.assertIn("did not start", self.once(2, "--min-free-gib", "999999999"))
        self.assertEqual(self.judged(), [0])
        order.write_text(json.dumps({"lose": "unit"}))
        self.once(2)
        order.write_text(json.dumps({"hang": True}))
        self.once(2, "--limit-s", limit)
        self.assertIn(f"longer than {limit} s", self.show(self.commits[1], 2)["why"])
        order.unlink()
        self.once(2)
        row = self.show(self.commits[1], 2)
        self.assertEqual([run["lanes"].get("unit") for run in row["runs"]], [M, None, P])
        self.once(2)
        self.assertEqual((self.judged(), self.beads()), ([0, 1, 1, 1], []))
        self.assertEqual(self.alive(), [])

    def alive(self):
        rows = (self.at / "gates.txt").read_text().split()[1::2] if (self.at / "gates.txt").exists() else []
        return [pid for pid in map(int, rows) if not subprocess.run(["kill", "-0", str(pid)], capture_output=True).returncode]

    def test_the_nightly_pass_lists_the_last_pass_of_every_scheduled_script(self):
        scripts = {"check_a": None, "test_a_e2e": 0, "test_b": 2, "test_c": 1, "test_d": 0, "test_gated": 1}
        for name, code in scripts.items():
            (self.at / f"repo/scripts/{name}.py").write_text(f"raise SystemExit({code or 0})\n")
        self.commits.append(self.commit(sum=4))
        old, known = "a" * 40, self.commits[-1]
        rows = [f'[[scripts]]\npath = "scripts/{name}.py"\n' + (
            'disposition = "gated"\n' if name == "test_gated" else
            f'disposition = "scheduled"\ncadence_days = 7\nlast_pass_commit = "{known if name == "test_d" else old}"\n'
            f'last_pass_date = "{"2026-12-20" if name == "test_d" else "2026-12-14"}"\n') for name in scripts]
        (self.at / "repo/registries").mkdir()
        (self.at / "repo/registries/script_dispositions.toml").write_text("\n".join(rows))
        self.commits.append(self.commit(sum=4))

        def nightly(today, code):
            ran = subprocess.run(self.command("nightly", "--min-free-gib", "0", "--today", today), env=self.env,
                                 capture_output=True, text=True, timeout=120)
            self.assertEqual(ran.returncode, code, ran.stdout + ran.stderr)
            kept = json.loads((self.at / f"state/nightly/{today}-{self.commits[-1][:12]}.json").read_text())
            self.assertEqual(kept["commit"], self.commits[-1])
            return {Path(row["script"]).stem: (row["ran"], row["last_pass"]["commit"], row["last_pass"]["date"],
                                               row["overdue"]) for row in kept["scripts"]}

        new, day = self.commits[-1], "2026-12-22"
        self.assertEqual(nightly(day, 1), {
            "check_a": ("with scripts/test_a_e2e.py", new, day, False), "test_a_e2e": (P, new, day, False),
            "test_b": (M, old, "2026-12-14", True), "test_c": (F, old, "2026-12-14", True),
            "test_d": ("not due", known, "2026-12-20", False)})
        # The next night has a new commit where nothing fails. What passed yesterday is not due.
        (self.at / "repo/scripts/test_c.py").write_text("raise SystemExit(0)\n")
        self.commits.append(self.commit(sum=4))
        told = nightly("2026-12-23", 2)
        self.assertEqual(told["test_a_e2e"], ("not due", new, day, False))
        self.assertEqual(told["test_c"], (P, self.commits[-1], "2026-12-23", False))
        self.assertEqual(told["test_b"][0::3], (M, True))
        self.assertEqual(list((self.at / "exports").iterdir()), [])
        # Without the space for a run nothing starts.
        full = subprocess.run(self.command("nightly", "--min-free-gib", str(1 << 40)), env=self.env, capture_output=True,
                              text=True, timeout=120)
        self.assertEqual((full.returncode, full.stdout), (2, ""))
        self.assertIn("did not start", full.stderr)
        # Multi-run companion check_*.py rollup must stay overdue when run #2 fails/never passed.
        (self.at / "repo/scripts/check_m.py").write_text("raise SystemExit(0)\n")
        (self.at / "repo/scripts/test_m_e2e.py").write_text(
            "import sys\nraise SystemExit(0 if '--ok' in sys.argv else 1)\n"
        )
        (self.at / "repo/registries/script_dispositions.toml").write_text(
            f'[[scripts]]\npath = "scripts/check_m.py"\ndisposition = "scheduled"\ncadence_days = 7\n'
            f'last_pass_commit = "{old}"\nlast_pass_date = "2026-12-14"\n\n'
            f'[[scripts]]\npath = "scripts/test_m_e2e.py"\ndisposition = "scheduled"\ncadence_days = 7\n'
            f'last_pass_commit = "{old}"\nlast_pass_date = "2026-12-14"\nruns = ["--ok", "--fail"]\n'
        )
        self.commits.append(self.commit(sum=4))
        m_ran = subprocess.run(self.command("nightly", "--min-free-gib", "0", "--today", "2026-12-24"),
                               env=self.env, capture_output=True, text=True, timeout=120)
        self.assertEqual(m_ran.returncode, 1, m_ran.stdout + m_ran.stderr)
        m_kept = json.loads((self.at / f"state/nightly/2026-12-24-{self.commits[-1][:12]}.json").read_text())
        check_m_row = next(r for r in m_kept["scripts"] if r["script"] == "scripts/check_m.py")
        self.assertTrue(check_m_row["overdue"])
        self.assertIsNone(check_m_row["last_pass"])
        # Path traversal and invalid cadence_days in script_dispositions.toml are rejected fail-closed.
        for bad_toml in (
            f'[[scripts]]\npath = "../escape.py"\ndisposition = "scheduled"\ncadence_days = 7\n'
            f'last_pass_commit = "{old}"\nlast_pass_date = "2026-12-14"\n',
            f'[[scripts]]\npath = "scripts/check_m.py"\ndisposition = "scheduled"\ncadence_days = 0\n'
            f'last_pass_commit = "{old}"\nlast_pass_date = "2026-12-14"\n',
        ):
            (self.at / "repo/registries/script_dispositions.toml").write_text(bad_toml)
            self.commits.append(self.commit(sum=4))
            bad_n = subprocess.run(self.command("nightly", "--min-free-gib", "0", "--today", "2026-12-24"),
                                   env=self.env, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(bad_n.returncode, 0)

    def scheduled(self, **runs):
        """A commit with these scheduled scripts and an rch. Each script notes what it was given, and where it ran."""
        for name in runs:
            (self.at / f"repo/scripts/{name}.py").write_text(
                "import json, os, pathlib, subprocess, sys\n"
                "head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()\n"
                "read = [pathlib.Path(w).read_text() if w.startswith('/') else w for w in sys.argv[1:]]\n"
                "with pathlib.Path(os.environ['SMALL_GATE']).with_name('ran.txt').open('a') as f:\n"
                f"    f.write(json.dumps(['{name}', head, read]) + '\\n')\n")
        self.commits.append(self.commit(sum=4))
        rows = [f'[[scripts]]\npath = "scripts/{name}.py"\ndisposition = "scheduled"\ncadence_days = 7\n'
                f'last_pass_commit = "{self.commits[-1]}"\nlast_pass_date = "2026-12-14"\n'
                + (f"runs = {json.dumps(words)}\n" if words else "") for name, words in runs.items()]
        (self.at / "repo/registries").mkdir()
        (self.at / "repo/registries/script_dispositions.toml").write_text("\n".join(rows))
        (self.at / "bin").mkdir()
        (self.at / "bin/rch").write_text(SMALL_RCH)
        (self.at / "bin/rch").chmod(0o755)
        self.env["PATH"] = f"{self.at / 'bin'}{os.pathsep}{self.env['PATH']}"
        self.commits.append(self.commit(sum=4))

    def lines(self, name):
        path = self.at / name
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_a_scheduled_script_gets_what_its_runs_name_or_does_not_start(self):
        self.scheduled(
            test_one=["--efi {efi:x86_64}"], test_two=["--efi {efi:x86_64}", "--kvm --efi {efi:x86_64:lab-x}"],
            test_three=["--bin {bin:crates/a:b}"], test_four=["--test {test:crates/a:c} --efi {efi:aarch64}"],
            test_five=["--bin {bin:crates/a:d}"], test_six=["--bin {bin:crates/a:e}"])
        (self.at / "builds.json").write_text(json.dumps(
            {"lab-x": "lost", "--bin b": 101, "--bin d": "empty", "--bin e": "other"}))

        def nightly(today, code):
            ran = subprocess.run(self.command("nightly", "--min-free-gib", "0", "--today", today), env=self.env,
                                 capture_output=True, text=True, timeout=120)
            self.assertEqual(ran.returncode, code, ran.stdout + ran.stderr)
            kept = json.loads((self.at / f"state/nightly/{today}-{self.commits[-1][:12]}.json").read_text())
            return {(Path(row["script"]).stem, row["run"][:5]): row for row in kept["scripts"]}, ran.stdout

        head = self.commits[-1]
        rows, said = nightly("2026-12-22", 2)
        self.assertEqual({key: row["ran"] for key, row in rows.items()}, {
            ("test_one", "--efi"): P, ("test_two", "--efi"): P, ("test_two", "--kvm"): M, ("test_three", "--bin"): M,
            ("test_four", "--tes"): P, ("test_five", "--bin"): M, ("test_six", "--bin"): M})
        # A script whose file is not there says which build is to blame, and it is never started.
        self.assertEqual(rows["test_two", "--kvm"]["why"],
                         "efi:x86_64:lab-x: the build has no result: completion_unconfirmed")
        self.assertEqual(rows["test_three", "--bin"]["why"], "bin:crates/a:b: the build failed with exit 101")
        self.assertEqual(rows["test_five", "--bin"]["why"], "bin:crates/a:d: the build left 0 files")
        self.assertEqual(rows["test_six", "--bin"]["why"], "bin:crates/a:e: the worker's receipt does not fit: "
                                                           "worker source does not match exported snapshot")
        self.assertIn("scripts/test_two.py --kvm --efi {efi:x86_64:lab-x}  did not run  efi:x86_64:lab-x: the build", said)
        # The registry does not say with which arguments its pass was made.
        for key in (("test_two", "--kvm"), ("test_three", "--bin")):
            self.assertEqual((rows[key]["last_pass"], rows[key]["overdue"]), (None, True))
        ran = self.lines("ran.txt")
        self.assertEqual([row[:2] for row in ran], [[name, head] for name in ("test_one", "test_two", "test_four")])
        self.assertIn("--target x86_64-unknown-uefi", ran[0][2][1])
        self.assertNotIn("lab-x", ran[0][2][1])
        self.assertEqual(ran[0][2], ran[1][2])
        self.assertIn("--test c", ran[2][2][1])
        self.assertIn("--target aarch64-unknown-uefi", ran[2][2][3])
        # One build for each file, from this commit and only on the workers.
        builds = self.lines("rch.txt")
        self.assertEqual(len(builds), 7)
        for build in builds:
            self.assertEqual(build["words"][:2], ["exec", "--json"])
            self.assertLessEqual({"--require-remote", "--clean-overlay", "--no-overlay"},
                                 set(build["words"][:build["words"].index("--")]))
            self.assertEqual(build["words"][build["words"].index("--base") + 1], head)
            self.assertEqual((build["at"], build["only"]), (str(self.at / "repo"), "1"))
        # The next night only what has not passed is due, and only that is built.
        (self.at / "builds.json").write_text("{}")
        rows, _ = nightly("2026-12-23", 0)
        self.assertEqual({key for key, row in rows.items() if row["ran"] == P},
                         {("test_two", "--kvm"), *((name, "--bin") for name in ("test_three", "test_five", "test_six"))})
        self.assertEqual(rows["test_two", "--efi"]["last_pass"]["date"], "2026-12-22")
        self.assertEqual(rows["test_two", "--kvm"]["last_pass"], dict(commit=head, date="2026-12-23"))
        self.assertEqual(len(self.lines("rch.txt")), 11)
        self.assertIn("--features lab-x", self.lines("ran.txt")[3][2][2])
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(list((self.at / "exports").iterdir()), [])

    def test_a_build_that_never_ends_costs_only_the_scripts_that_need_it(self):
        self.scheduled(test_one=["--efi {efi:x86_64}"], test_two=["--efi {efi:aarch64}"])
        (self.at / "builds.json").write_text(json.dumps({"x86_64": "hang"}))
        ran = subprocess.run(self.command("nightly", "--min-free-gib", "0", "--today", "2026-12-22", "--limit-s", "30"),
                             env=self.env, capture_output=True, text=True, timeout=120)
        self.assertEqual(ran.returncode, 2, ran.stdout + ran.stderr)
        self.assertRegex(ran.stdout, r"test_one\.py .*  did not run  efi:x86_64: the build had no answer after 30 s  ")
        self.assertRegex(ran.stdout, r"test_two\.py .*  passed  ")
        self.assertEqual([name for name, *_ in self.lines("ran.txt")], ["test_two"])

    def test_a_pass_from_the_registry_counts_only_for_a_script_without_arguments(self):
        self.scheduled(test_one=["--new"], test_two=[])
        ran =subprocess.run(self.command("nightly", "--min-free-gib", "0", "--today", "2026-12-16"), env=self.env,
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertRegex(ran.stdout, r"test_one\.py --new  passed  last pass \w{12} 2026-12-16\n")
        self.assertRegex(ran.stdout, rf"test_two\.py  not due  last pass {self.commits[-2][:12]} 2026-12-14\n")

    def test_a_pass_says_nothing_about_a_text_that_was_written_later(self):
        texts = {"test_uses": "import used\n", "test_names": "NAMED = 'scripts/named.py'\n", "test_alone": "", "test_lost": "",
                 "used": "", "named": "", "apart": ""}
        for name, text in texts.items():
            (self.at / f"repo/scripts/{name}.py").write_text(text)
        self.commits.append(self.commit(sum=4))
        (self.at / "repo/registries").mkdir()
        (self.at / "repo/registries/script_dispositions.toml").write_text("\n".join(
            f'[[scripts]]\npath = "scripts/{name}.py"\ndisposition = "scheduled"\ncadence_days = 7\nlast_pass_date = "2026-12-20"\n'
            f'last_pass_commit = "{"a" * 40 if name == "test_lost" else self.commits[-1]}"\n' for name in list(texts)[:4]))

        def ran(today, *changed):
            for name in changed:
                (self.at / f"repo/scripts/{name}.py").write_text(texts[name] + f"# {today}\n")
            self.commits.append(self.commit(sum=4))
            done = subprocess.run(self.command("nightly", "--min-free-gib", "0", "--today", today), env=self.env,
                                  capture_output=True, text=True, timeout=120)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            kept = json.loads((self.at / f"state/nightly/{today}-{self.commits[-1][:12]}.json").read_text())
            self.assertEqual({row["ran"] for row in kept["scripts"] if not row["why"]}, {"not due"})
            return {Path(row["script"]).stem: (row["ran"], row["why"]) for row in kept["scripts"] if row["why"]}

        since = "changed since its last pass: scripts/"
        self.assertEqual(ran("2026-12-21"), {"test_lost": (P, "its last pass is on a commit that is not here")})
        self.assertEqual(ran("2026-12-22", "used", "apart"), {"test_uses": (P, f"{since}used.py")})
        self.assertEqual(ran("2026-12-23", "named", "test_alone"), {
            "test_names": (P, f"{since}named.py"), "test_alone": (P, f"{since}test_alone.py")})
        self.assertEqual(ran("2026-12-24"), {})

    def test_a_nightly_pass_that_is_stopped_ends_its_builds(self):
        self.scheduled(test_one=["--efi {efi:x86_64}"])
        (self.at / "builds.json").write_text(json.dumps({"x86_64": "hang"}))
        pass_ = subprocess.Popen(self.command("nightly", "--min-free-gib", "0"), env=self.env,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        until = time.monotonic() + 60
        while not self.lines("rch.txt") and time.monotonic() < until:
            time.sleep(0.05)
        rch, = self.lines("rch.txt")
        self.assertEqual(subprocess.run(["kill", "-0", str(rch["pid"])], capture_output=True).returncode, 0)
        pass_.send_signal(signal.SIGTERM)
        pass_.wait(60)
        while not (gone := subprocess.run(["kill", "-0", str(rch["pid"])], capture_output=True).returncode) \
                and time.monotonic() < until:
            time.sleep(0.05)
        self.assertEqual(gone, 1)
        self.assertEqual(self.lines("ran.txt"), [])

    def test_a_job_that_is_stopped_or_killed_leaves_a_try_behind_and_no_second_gate(self):
        order = self.at / "order.json"
        order.write_text(json.dumps({"hang": True}))
        for number, how in ((1, signal.SIGTERM), (2, signal.SIGKILL)):
            pass_ = subprocess.Popen(self.command("once", "--min-free-gib", "0"), env=self.env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            until = time.monotonic() + 60
            while not self.alive() and time.monotonic() < until:
                time.sleep(0.05)
            self.assertEqual(len(self.alive()), 1)
            self.assertIn("another pass is running", self.once(2))
            pass_.send_signal(how)
            pass_.wait(60)
            if how == signal.SIGKILL:
                # Nobody was left to end the gate. It keeps the lock for as long as it runs.
                self.assertIn("another pass is running", self.once(2))
                os.kill(self.alive()[0], signal.SIGKILL)
            while self.alive() and time.monotonic() < until:
                time.sleep(0.05)
            self.assertEqual(self.alive(), [])
            row = self.show(self.commits[0], 2)
            self.assertEqual(len(row["runs"]), number)
            self.assertIn("killed", row["why"])
        order.unlink()
        self.once(2)
        self.assertEqual(self.show(self.commits[0], 2)["runs"][-1]["lanes"]["unit"], P)

    def test_nightly_advisory_audit_enforces_findings_exceptions_stale_and_db_health(self):
        """`fos-accut`: nightly job audits every tracked Cargo.lock against RustSec advisory-db."""
        if not shutil.which("cargo-audit"):
            self.skipTest("did not run: cargo-audit not installed")
        (self.at / "repo/scripts/test_ok.py").write_text("raise SystemExit(0)\n")
        (self.at / "repo/registries").mkdir(exist_ok=True)
        (self.at / "repo/registries/script_dispositions.toml").write_text(
            '[[scripts]]\npath = "scripts/test_ok.py"\ndisposition = "scheduled"\n'
            f'cadence_days = 7\nlast_pass_commit = "{"a" * 40}"\nlast_pass_date = "2026-12-14"\n'
        )
        # 1. Planted lock with curve25519-dalek 4.1.3 + unmaintained chrono -> fails with RUSTSEC-2026-0620.
        (self.at / "repo/Cargo.lock").write_text(advisory_audit.VULNERABLE_CURVE_LOCK)
        self.commits.append(self.commit(sum=4))

        def run_nightly(today, expected_code, *extra):
            ran = subprocess.run(
                self.command("nightly", "--min-free-gib", "0", "--today", today, *extra),
                env=self.env, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(ran.returncode, expected_code, ran.stdout + ran.stderr)
            kept = json.loads((self.at / f"state/nightly/{today}-{self.commits[-1][:12]}.json").read_text())
            return kept["advisories"], ran.stdout

        adv, out = run_nightly("2026-12-22", 1)
        self.assertEqual(adv["verdict"], F)
        self.assertEqual(adv["db_commit"], self.advisory_commit)
        self.assertTrue(adv["db_fetched"])
        self.assertEqual([f["id"] for f in adv["unexcused_findings"]], ["RUSTSEC-2026-0620"])
        self.assertIn("WARN[unmaintained]", out)
        self.assertIn("chrono", out)

        # 2. Same lock with a valid deps.toml exception -> passes (and reuses today's DB fetch).
        (self.at / "repo/registries/deps.toml").write_text(
            'schema = 1\n\n[[advisory_exceptions]]\n'
            'id = "RUSTSEC-2026-0620"\n'
            'crate = "curve25519-dalek"\n'
            'reason = "ed25519 scalar multiplication is never called by this service"\n'
            'bead = "fos-h114l"\n'
        )
        self.commits.append(self.commit(sum=4))
        adv, out = run_nightly("2026-12-22", 0)
        self.assertEqual(adv["verdict"], P)
        self.assertTrue(adv["db_reused_today"])
        self.assertEqual([f["id"] for f in adv["excused_findings"]], ["RUSTSEC-2026-0620"])
        self.assertIn("WARN[unmaintained]", out)

        # 3. Same lock excused via suite project row in constellation.lock -> passes.
        (self.at / "repo/registries/deps.toml").write_text("schema = 1\n")
        (self.at / "repo/constellation.lock").write_text(
            '[[project]]\nid = "asupersync"\n'
            'advisory_exceptions = [{ id = "RUSTSEC-2026-0620", crate = "curve25519-dalek", '
            'reason = "signing path is unused in service runtime", bead = "fos-h114l" }]\n'
        )
        self.commits.append(self.commit(sum=4))
        adv, _ = run_nightly("2026-12-22", 0)
        self.assertEqual(adv["verdict"], P)

        # 4. Removing the vulnerable crate while leaving the exception behind -> stale exception FAILS.
        (self.at / "repo/Cargo.lock").write_text(advisory_audit.CLEAN_LOCK)
        self.commits.append(self.commit(sum=4))
        adv, _ = run_nightly("2026-12-22", 1)
        self.assertEqual(adv["verdict"], F)
        self.assertEqual([s["id"] for s in adv["stale_exceptions"]], ["RUSTSEC-2026-0620"])

        # 5. Clean lock with exception removed -> passes; missing DB and >7-day-old DB -> did not run (exit 2).
        (self.at / "repo/constellation.lock").write_text('[[project]]\nid = "asupersync"\n')
        self.commits.append(self.commit(sum=4))
        adv, _ = run_nightly("2026-12-22", 0)
        self.assertEqual(adv["verdict"], P)

        adv, _ = run_nightly("2026-12-22", 2, "--no-advisory-fetch", "--advisory-db", str(self.at / "missing-db"))
        self.assertEqual(adv["verdict"], M)

        # Advisory DB committed on 2026-12-20 is 8 days old on 2026-12-28 -> did not run.
        adv, _ = run_nightly("2026-12-28", 2, "--no-advisory-fetch", "--advisory-db", str(self.advisory_origin))
        self.assertEqual(adv["verdict"], M)
        self.assertIn("8 days old", adv["why"])

        # Missing cargo-audit tool -> did not run.
        adv, _ = run_nightly("2026-12-22", 2, "--cargo-audit", "/nonexistent/cargo-audit")
        self.assertEqual(adv["verdict"], M)

        # Zero tracked Cargo.lock files -> did not run.
        self.git("rm", "-q", "Cargo.lock")
        self.commits.append(self.commit(sum=4))
        adv, _ = run_nightly("2026-12-22", 2)
        self.assertEqual(adv["verdict"], M)
        self.assertIn("zero tracked Cargo.lock", adv["why"])


if __name__ == "__main__":
    unittest.main()
