"""The job that judges every commit (fos-gmu0o.11): `gate_runs.py` on histories in memory and on a scratch repository.

The scratch repository has a small gate of its own. It prints its verdicts with the source of the real gate's
functions, and everything else is real: git, check.sh, the job as a process, and br with a tracker of its own.
"""
import inspect
import itertools
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

import gate_runs as job
import landing_gate as gate

HERE = Path(__file__).resolve().parent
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
        return [sys.executable, "-IB", str(HERE / "gate_runs.py"), what, "--repo", str(self.at / "repo"), "--state",
                str(self.at / "state"), "--since", self.commits[0], *words]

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
        self.once(2)
        self.commits.append(self.commit(sum=4, more=1))
        self.assertIn("did not start", self.once(2, "--min-free-gib", "999999999"))
        self.assertEqual(self.judged(), [0])
        order.write_text(json.dumps({"lose": "unit"}))
        self.once(2)
        order.write_text(json.dumps({"hang": True}))
        self.once(2, "--limit-s", "2")
        self.assertIn("longer than 2 s", self.show(self.commits[1], 2)["why"])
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
        old = "a" * 40
        rows = [f'[[scripts]]\npath = "scripts/{name}.py"\n' + (
            'disposition = "gated"\n' if name == "test_gated" else
            f'disposition = "scheduled"\ncadence_days = 7\nlast_pass_commit = "{old}"\n'
            f'last_pass_date = "{"2026-12-20" if name == "test_d" else "2026-12-14"}"\n') for name in scripts]
        (self.at / "repo/registries").mkdir()
        (self.at / "repo/registries/script_dispositions.toml").write_text("\n".join(rows))
        self.commits.append(self.commit(sum=4))

        def nightly(today, code):
            ran = subprocess.run(self.command("nightly", "--today", today), env=self.env, capture_output=True, text=True,
                                 timeout=120)
            self.assertEqual(ran.returncode, code, ran.stdout + ran.stderr)
            kept = json.loads((self.at / f"state/nightly/{today}-{self.commits[-1][:12]}.json").read_text())
            self.assertEqual(kept["commit"], self.commits[-1])
            return {Path(row["script"]).stem: (row["ran"], row["last_pass"]["commit"], row["last_pass"]["date"],
                                               row["overdue"]) for row in kept["scripts"]}

        new, day = self.commits[-1], "2026-12-22"
        self.assertEqual(nightly(day, 1), {
            "check_a": ("with scripts/test_a_e2e.py", new, day, False), "test_a_e2e": (P, new, day, False),
            "test_b": (M, old, "2026-12-14", True), "test_c": (F, old, "2026-12-14", True),
            "test_d": ("not due", old, "2026-12-20", False)})
        # The next night has a new commit where nothing fails. What passed yesterday is not due.
        (self.at / "repo/scripts/test_c.py").write_text("raise SystemExit(0)\n")
        self.commits.append(self.commit(sum=4))
        told = nightly("2026-12-23", 2)
        self.assertEqual(told["test_a_e2e"], ("not due", new, day, False))
        self.assertEqual(told["test_c"], (P, self.commits[-1], "2026-12-23", False))
        self.assertEqual(told["test_b"][0::3], (M, True))
        self.assertEqual(list((self.at / "exports").iterdir()), [])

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


if __name__ == "__main__":
    unittest.main()
