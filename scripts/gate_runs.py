"""Judge the commits of a branch with the landing gate, one at a time, and keep the verdict of each tree (plan §29.10).

  gate_runs.py once --repo CHECKOUT --state DIR --since COMMIT [--tracker DIR]   one pass of the job
  gate_runs.py nightly --repo CHECKOUT --state DIR --since COMMIT                the scheduled scripts
  gate_runs.py show --repo CHECKOUT --state DIR --since COMMIT [COMMIT|TREE]     what is known, without a run

dsr starts `once` and `nightly` from timers on the build host (checks in repos.d/frankenos.yaml, run by `dsr quality`).
A pass of `once` runs the gate at most once: on the newest commit, or, when a lane is red there, on a commit in the
middle of those that nobody tested, until the first red one is known. Then it files one bead. A newer commit always
goes first. `nightly` runs the scripts of registries/script_dispositions.toml that are due, on the newest commit. A script
is due too when its text, or that of a script it uses, changed since its last pass. A row may name its `runs`, each as a
line of arguments. `{efi:x86_64}` in one stands for a file that is built first (`recipe`).
After a complete run of the newest commit `once` prints the command that renders the status page from its report.

It never pushes, changes the checkout or deletes anything. Exit codes are those of the gate, for the newest commit or
the one asked for: 0 passed, 1 failed, 2 did not run. `nightly`: 1 if a script failed, 2 if one did not
run or is overdue.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import fcntl
import hashlib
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

PASS, FAIL, MISSING = "passed", "failed", "did not run"
EXIT = {PASS: 0, FAIL: 1, MISSING: 2}

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import advisory_audit  # noqa: E402
# A tree without a verdict is tried so often. A failure is final, because a test that fails sometimes is a defect.
TRIES = 3
# What a run that is stopped may take to cancel what it started.
GRACE_S = 20
# What the gate refuses because of this commit, and what only the machine is to blame for.
REFUSED = "invalid gate inputs: "
MACHINE = re.compile(r"No space left|timed out|Too many open files|Cannot allocate|Resource temporarily", re.I)
THE_GATE = "the gate itself"
LANE = re.compile(rf"({PASS}|{FAIL}|{MISSING})  (\S.*)")
COUNTS = re.compile(rf"{PASS}=(\d+)  {FAIL}=(\d+)  {MISSING}=(\d+)")
# What a run in the registry of scripts wants built, as `recipe` reads it.
BUILT = re.compile(r"\{([^{}]+)\}")
# How a script names another one that it uses: an import, or the name of the file.
USED = re.compile(r"^\s*(?:import|from)\s+(\w+)|[\"'/](\w+)\.py[\"']", re.M)
# `nightly` calls this file with this word for its builds. One of them may take so long on its worker.
BUILD, BUILD_LIMIT_S = "build", 1800
SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
LOG_NAME = re.compile(r"log-([1-9][0-9]*)\.txt")


def _strict_json_loads(raw):
    def _unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _reject_constant(token):
        raise ValueError(f"non-finite JSON constant {token!r}")

    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"malformed JSON: {exc}") from exc


def _parse_times(output):
    times = {}
    for line in output.splitlines():
        if not line.startswith("times="):
            continue
        try:
            row = _strict_json_loads(line.removeprefix("times="))
        except ValueError:
            continue
        if isinstance(row, dict) and isinstance(row.get("lane"), str) and row["lane"]:
            lane = row.pop("lane")
            times[lane] = row
    return times


def judged(code, output):
    """The verdict, its reason and the lanes of one gate run. Lines and exit code have to agree, or it did not run."""
    lines = [line for line in output.splitlines() if line.strip()]
    last = lines[-1] if lines else "no output"
    if type(code) is not int:
        return MISSING, f"no verdict, exit {code}: {last[:300]}", {}
    lanes = {}
    for line in lines:
        m = LANE.fullmatch(line)
        if not m:
            continue
        state, name = m.groups()
        if name in lanes:
            return MISSING, f"duplicate lane {name!r}: {last[:300]}", {}
        lanes[name] = state
    counts = COUNTS.fullmatch(last)
    states = list(lanes.values())
    if lanes and counts and [int(n) for n in counts.groups()] == [states.count(s) for s in (PASS, FAIL, MISSING)]:
        verdict = FAIL if FAIL in states else MISSING if MISSING in states else PASS
        if code == EXIT[verdict]:
            return verdict, last, lanes
    if code == 1 and last.startswith(REFUSED) and not MACHINE.search(last):
        return FAIL, last, {THE_GATE: FAIL}
    return MISSING, f"no verdict, exit {code}: {last[:300]}", {}


def verdict(runs):
    """A failure in any run counts. Without one, a pass does."""
    states = [run["verdict"] for run in runs]
    return FAIL if FAIL in states else PASS if PASS in states else MISSING


def lane_in(runs, lane):
    """How the lane ended on one tree, or None if the tree has no such lane yet."""
    states = [run["lanes"].get(lane, MISSING if THE_GATE in run["lanes"] else None) for run in runs if run["lanes"]]
    return next((state for state in (FAIL, PASS, MISSING) if state in states), None if states else MISSING)


def wants_run(history, runs):
    """Whether the newest commit needs a run. A lane that has never had an answer here is not worth another one."""
    mine = runs[history[-1]]
    if not mine or verdict(mine) != MISSING:
        return not mine
    answered = {name for commit in history for run in runs[commit] for name, state in run["lanes"].items()
                if state != MISSING}
    lost = {name for name, state in mine[-1]["lanes"].items() if state == MISSING}
    return len(mine) < TRIES and (not mine[-1]["lanes"] or bool(lost & answered))


def testable(runs):
    """Whether another run of this tree can tell more. A gate that refuses the tree refuses it again."""
    return len(runs) < TRIES and not any(THE_GATE in run["lanes"] for run in runs)


def breaks(history, runs):
    """For the lanes that are red: between which commits they broke. A lane is red until it passes again, so one
    without an answer on a newer commit is not forgotten.

    Yields (good, bad, lanes), as places in `history`. `bad` is the first commit known to be red, and `good` the last
    one before it where the lanes passed or did not exist, or -1."""
    found = {}
    for lane in sorted({name for commit in history for run in runs[commit] for name in run["lanes"]}):
        state = [lane_in(runs[commit], lane) for commit in history]
        good = max((at for at, how in enumerate(state) if how in (PASS, None)), default=-1)
        if FAIL in state[good + 1:]:
            found.setdefault((good, state.index(FAIL, good + 1)), []).append(lane)
    return [(good, bad, lanes) for (good, bad), lanes in sorted(found.items())]


def next_commit(history, runs):
    """The commit that this pass has to judge, or None."""
    if wants_run(history, runs):
        return history[-1]
    for good, bad, _ in breaks(history, runs):
        # The lanes have no answer on any commit between the two.
        between = [at for at in range(good + 1, bad) if testable(runs[history[at]])]
        if between:
            # One that nobody has tried first, then the one nearest to the middle.
            return history[min(between, key=lambda at: (len(runs[history[at]]), abs(2 * at - good - bad), at))]
    return None


def git(repo, *words):
    return subprocess.run(["git", "-C", str(repo), *words], check=True, capture_output=True, text=True,
                          timeout=60).stdout.strip()


class Job:
    def __init__(self, args):
        self.repo, self.state, self.tracker = args.repo.resolve(), args.state.resolve(), args.tracker
        since = git(self.repo, "rev-parse", "--verify", f"{args.since}^{{commit}}")
        rows = git(self.repo, "log", "--first-parent", "--reverse", "--format=%H %T", f"{since}..{args.branch}")
        first = git(self.repo, "log", "-1", "--format=%H %T", since)
        self.tree = dict(row.split() for row in [first, *rows.splitlines()])
        self.history = list(self.tree)
        # Two commits with the same tree have the same runs.
        kept = {tree: self.runs_of(tree) for tree in set(self.tree.values())}
        self.runs = {commit: kept[tree] for commit, tree in self.tree.items()}

    def runs_of(self, tree):
        """The runs of a tree, oldest first. A log without a result is a try as well."""
        place, runs = self.state / "trees" / tree, []
        numbers = sorted(int(m.group(1)) for p in place.glob("log-*.txt") if (m := LOG_NAME.fullmatch(p.name)))
        for number in range(1, 1 + (numbers[-1] if numbers else 0)):
            path = place / f"run-{number}.json"
            if not path.exists():
                runs.append(dict(tree=tree, verdict=MISSING,
                                 why="no result: it still runs, or the job was killed", lanes={}, times={}))
                continue
            try:
                parsed = _strict_json_loads(path.read_text(encoding="utf-8"))
                if (
                    not isinstance(parsed, dict)
                    or parsed.get("verdict") not in (PASS, FAIL, MISSING)
                    or not isinstance(parsed.get("lanes"), dict)
                ):
                    raise ValueError("malformed run record")
            except (OSError, UnicodeDecodeError, ValueError):
                runs.append(dict(tree=tree, verdict=MISSING, why="corrupt result", lanes={}, times={}))
            else:
                runs.append(parsed)
        return runs

    def judge(self, commit, lock, limit_s, min_free_gib, gate_args):
        """Run the gate on one commit and keep its output, its report and its verdict.

        The gate holds the lock too. If somebody kills this job, no other pass begins before that gate has ended."""
        tree = self.tree[commit]
        place = self.state / "trees" / tree
        place.mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(self.state).free >> 30
        if free < min_free_gib:
            print(f"did not start: {free} GiB free, and a run needs {min_free_gib}", file=sys.stderr)
            return
        number = 1 + max((int(m.group(1)) for p in place.glob("log-*.txt") if (m := LOG_NAME.fullmatch(p.name))),
                         default=0)
        log, began = place / f"log-{number}.txt", time.time()
        command = ["bash", str(Path(__file__).with_name("check.sh")), "--commit", commit, *gate_args]
        code = watched(command, self.repo, log, lock, limit_s)
        output = log.read_text(errors="replace")
        how, why, lanes = judged(code, output)
        if code is None:
            how, why, lanes = MISSING, f"it took longer than {limit_s} s", {}
        times = _parse_times(output)
        report = re.findall(r"(?m)^report=(.+)$", output)
        if report:
            rp = Path(report[-1])
            if not rp.is_symlink() and rp.is_file():
                try:
                    _strict_json_loads(rp.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, ValueError):
                    pass
                else:
                    kept = place / f"report-{number}.json"
                    shutil.copyfile(rp, kept)
                    if lanes and not gate_args and commit == self.history[-1]:
                        print(f"status page: python3 -IB scripts/render_status.py --render --gate-report {kept}")
        run = dict(commit=commit, tree=tree, began=stamp(began), ended=stamp(time.time()), verdict=how, why=why,
                   lanes=lanes, times=times)
        write(place / f"run-{number}.json", run)
        self.runs[commit].append(run)

    def nightly(self, lock, today, limit_s, min_free_gib, advisory_db=None, advisory_db_url=None,
                advisory_fetch=True, cargo_audit=None):
        """Run the scheduled scripts that are due, audit tracked Cargo.lock files, and list the last pass of each."""
        commit = self.history[-1]
        base = os.getenv("BIG_SCRATCH") or tempfile.gettempdir()
        free = shutil.disk_usage(base).free >> 30
        if free < min_free_gib:
            print(f"did not start: {free} GiB free, and a run needs {min_free_gib}", file=sys.stderr)
            return EXIT[MISSING]
        place = self.state / "nightly" / f"{today}-{commit[:12]}"
        db_dir = advisory_db if advisory_db is not None else self.state / "advisory-db"
        stamp_path = self.state / "advisory-db-fetched.json"
        with tempfile.TemporaryDirectory(prefix=f"frankenos-{self.tree[commit]}.", dir=base) as export:
            export_path = Path(export)
            rows = self.scheduled(export_path, commit, lock, today, limit_s, place)
            advisories = advisory_audit.audit_repository(
                export_path,
                db_dir,
                today,
                fetch=advisory_fetch,
                db_url=advisory_db_url or advisory_audit.DEFAULT_ADVISORY_DB_URL,
                stamp_path=stamp_path,
                cargo_audit=cargo_audit,
                timeout_s=min(limit_s, 300),
            )
        write(
            place.with_suffix(".json"),
            dict(commit=commit, tree=self.tree[commit], date=str(today), scripts=rows, advisories=advisories),
        )
        for row in rows:
            last = row["last_pass"]
            print(*filter(None, [
                " ".join([row["script"], *shlex.split(row["run"])]), row["ran"], row["why"],
                f"last pass {last['commit'][:12]} {last['date']}" if last else "never passed here",
                "overdue" if row["overdue"] else ""]), sep="  ")
        for line in advisory_audit.format_report_lines(advisories):
            print(line)
        if any(row["ran"] == FAIL for row in rows) or advisories["verdict"] == FAIL:
            return EXIT[FAIL]
        lost = (
            not rows
            or any(row["ran"] == MISSING or row["overdue"] for row in rows)
            or advisories["verdict"] == MISSING
        )
        return EXIT[MISSING if lost else PASS]

    def scheduled(self, export, commit, lock, today, limit_s, place=None):
        # A repository of its own, because some scripts ask git for the commit they run on. It borrows the objects, and
        # nothing that a script does there reaches the checkout.
        for words in (["clone", "--quiet", "--shared", "--no-checkout", str(self.repo), str(export)],
                      ["-C", str(export), "checkout", "--quiet", "--detach", commit]):
            subprocess.run(["git", *words], check=True, stdin=subprocess.DEVNULL, timeout=600)
        table = tomllib.loads((export / "registries/script_dispositions.toml").read_text())["scripts"]
        if place is None:
            place = self.state / "nightly" / f"{today}-{commit[:12]}"
        rows = []
        place.mkdir(parents=True, exist_ok=True)
        export_root = export.resolve()
        for row in (row for row in table if row["disposition"] == "scheduled"):
            raw_path = row.get("path")
            if not isinstance(raw_path, str) or not raw_path or raw_path.startswith("/") or ".." in Path(raw_path).parts:
                raise ValueError(f"invalid scheduled script path: {raw_path!r}")
            resolved_script = (export_root / raw_path).resolve()
            if not resolved_script.is_relative_to(export_root):
                raise ValueError(f"scheduled script escapes export root: {raw_path!r}")
            cadence = row.get("cadence_days")
            if type(cadence) is not int or cadence <= 0:
                raise ValueError(f"invalid cadence_days for {raw_path!r}: {cadence!r}")
            name = Path(raw_path).stem
            for run in row.get("runs") or [""]:
                mark = "-" + hashlib.sha256(run.encode()).hexdigest()[:12] if run else ""
                kept = self.state / "scripts" / f"{name}{mark}.json"
                # The registry does not say with which arguments its last pass was made. Where a script takes some, only
                # this job knows a pass.
                last = [] if "runs" in row else [dict(commit=row["last_pass_commit"], date=row["last_pass_date"])]
                if kept.exists():
                    try:
                        cached = _strict_json_loads(kept.read_text(encoding="utf-8"))
                        if isinstance(cached, dict) and isinstance(cached.get("commit"), str) and isinstance(cached.get("date"), str):
                            datetime.date.fromisoformat(cached["date"])
                            last.append(cached)
                    except (OSError, UnicodeDecodeError, ValueError):
                        pass
                last = max(last, key=lambda each: each["date"], default=None)
                due = last and datetime.date.fromisoformat(last["date"]) + datetime.timedelta(days=cadence)
                why = last and self.changed(export, raw_path, last["commit"], commit) or ""
                # A library `check_x.py` passes when the script that uses it does. It has nothing to run by itself.
                goes = name.startswith("test_") and (not due or due <= today or why != "")
                rows.append(dict(script=raw_path, run=run, ran=None if goes else "not due", why=why if goes else "",
                                 last_pass=last, overdue=not due or today > due, kept=kept))
        going = [row for row in rows if not row["ran"]]
        built = self.build(export, commit, sorted({name for row in going for name in BUILT.findall(row["run"])}), place,
                           lock, limit_s)
        for row in going:
            lacks = [f"{name}: {built[name]['why']}" for name in BUILT.findall(row["run"]) if not built[name]["file"]]
            if lacks:
                row.update(ran=MISSING, why="; ".join(dict.fromkeys(lacks)))
                continue
            words = [BUILT.sub(lambda name: built[name[1]]["file"], word) for word in shlex.split(row["run"])]
            log = place / f"{Path(row['script']).stem}-{time.time_ns()}.txt"
            code = watched([sys.executable, "-B", row["script"], *words], export, log, lock, limit_s)
            row["ran"] = {0: PASS, 2: MISSING, None: MISSING}.get(code, FAIL)
            if row["ran"] == PASS:
                row.update(last_pass=dict(commit=commit, date=str(today)), overdue=False)
                write(row["kept"], row["last_pass"])
        for row in rows:
            del row["kept"]
            test = row["script"].replace("/check_", "/test_").replace(".py", "_e2e.py")
            users = [each for each in rows if each["script"] == test]
            if row["ran"] == "not due" and users:
                overdue = any(u["overdue"] for u in users)
                last_pass = None if any(u["last_pass"] is None for u in users) else min(
                    (u["last_pass"] for u in users), key=lambda each: each["date"]
                )
                row.update(ran=f"with {test}", last_pass=last_pass, overdue=overdue)
        return rows

    def changed(self, export, script, since, commit):
        """Why a pass of `script` on `since` says nothing about `commit`: its text or that of a script it uses is another
        one now, or nobody knows that commit here. Otherwise nothing."""
        path = export / script
        body = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
        names = {f"scripts/{one or two}.py" for one, two in USED.findall(body)}
        ran = subprocess.run(["git", "diff", "--name-only", "--no-renames", since, commit, "--", script, *sorted(names)],
                             cwd=self.repo, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if ran.returncode:
            return "its last pass is on a commit that is not here"
        return ran.stdout and "changed since its last pass: " + " ".join(ran.stdout.split())

    def build(self, export, commit, names, place, lock, limit_s):
        """Build what `names` stand for. For each its file, or why there is none.

        A process of its own does it, so that a pass that is stopped ends its builds as it ends a script."""
        if not names:
            return {}
        number = time.time_ns()
        told, log = place / f"built-{number}.json", place / f"built-{number}.txt"
        command = [sys.executable, "-B", str(Path(__file__).resolve()), BUILD, commit, str(export), str(told), *names]
        code = watched(command, self.repo, log, lock, limit_s)
        why = f"the build had no answer after {limit_s} s" if code is None else f"the builds broke off with exit {code}"
        parsed = {}
        if told.exists():
            try:
                raw = _strict_json_loads(told.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    parsed = {
                        k: v for k, v in raw.items()
                        if isinstance(v, dict) and "file" in v and "why" in v
                    }
            except (OSError, UnicodeDecodeError, ValueError):
                parsed = {}
        return {name: dict(file=None, why=why) for name in names} | parsed

    def file_beads(self):
        """One bead for each commit that broke something, once nothing is left to test before it."""
        for good, bad, lanes in breaks(self.history, self.runs):
            commit, untested = self.history[bad], self.history[good + 1:bad]
            if any(testable(self.runs[each]) for each in untested):
                continue
            kept, title = self.state / "beads" / f"{commit}.json", f"The gate is red since {commit[:12]}"
            if kept.exists():
                bead = json.loads(kept.read_text())
                more = sorted(set(lanes) - set(bead["lanes"]))
                if more:
                    self.br("comments", "add", bead["id"], "Also red since this commit: " + ", ".join(more))
                    write(kept, {**bead, "lanes": bead["lanes"] + more})
                continue
            # A pass that was killed after `br create` has left no note of it.
            found = json.loads(self.br("list", "--json", "--all", "--title-contains", title))
            if isinstance(found, dict):
                found = found["issues"]
            text = [f"The landing gate fails at `{commit}` in {len(lanes)} lanes:", *(f"- {lane}" for lane in lanes), ""]
            if good < 0:
                text.append("The job knows no earlier commit where they passed.")
            else:
                text.append(f"The last commit where they passed, or did not exist, is `{self.history[good]}`.")
            if untested:
                text += ["The commits between the two could not be tested, so each of them may be the cause:",
                         *(f"- `{each}`" for each in untested)]
            text += ["", f"Again: `bash scripts/check.sh --commit {commit}`",
                     f"Logs and reports: `trees/{self.tree[commit]}` in the state of the job.", "",
                     "Done when these lanes pass on a later commit of the branch."]
            made = found[0]["id"] if found else self.br(
                "create", "--title", title, "--type", "bug", "--priority", "1", "--labels", "GOV,GOV-05",
                "--description", "\n".join(text), "--silent").strip()
            write(kept, dict(id=made, commit=commit, lanes=lanes, untested=untested))
            print(f"filed {made}: {title}")

    def br(self, *words):
        run = subprocess.run(["br", *words], cwd=self.tracker, capture_output=True, text=True, timeout=120,
                             stdin=subprocess.DEVNULL)
        if run.returncode:
            raise OSError(f"br {words[0]}: {run.stderr.strip()[-300:]}")
        return run.stdout

    def known(self, commit):
        runs, how = self.runs[commit], verdict(self.runs[commit])
        why = runs[-1]["why"] if runs else "nobody has run the gate on it"
        newer = [each for each in self.history[self.history.index(commit) + 1:] if self.runs[each]]
        if not runs and newer:
            why = f"passed over for {newer[0][:12]}"
        return dict(commit=commit, tree=self.tree[commit], verdict=how, why=why, runs=runs)


def recipe(name, host, efi_build):
    """How to build what a run of a scheduled script names, and where it then lies: `efi:ARCH[:FEATURE]` is the boot
    image, `bin:CRATE:NAME` a program for this machine and `test:CRATE:NAME` one of the crate's test programs."""
    if not isinstance(name, str) or ":" not in name:
        raise ValueError(f"malformed build recipe {name!r}")
    kind, what, *more = name.split(":")
    if kind == "efi":
        if what not in ("x86_64", "aarch64"):
            raise ValueError(f"unsupported efi arch {what!r}")
        for feature in more:
            if not SAFE_TOKEN.fullmatch(feature):
                raise ValueError(f"invalid efi feature {feature!r}")
        return [*efi_build(what), *(word for feature in more for word in ("--features", feature))], \
            f"{what}-unknown-uefi/release/fos-boot.efi"
    if kind not in ("bin", "test"):
        raise ValueError(f"unsupported build recipe kind {kind!r}")
    if len(more) != 1:
        raise ValueError(f"build recipe {name!r} requires exactly one target name")
    if (
        not what
        or what.startswith("/")
        or what.endswith("/")
        or "\\" in what
        or not all(part not in ("", ".", "..") and SAFE_TOKEN.fullmatch(part) for part in what.split("/"))
    ):
        raise ValueError(f"invalid crate path {what!r}")
    file = more[0]
    if file in (".", "..") or not SAFE_TOKEN.fullmatch(file):
        raise ValueError(f"invalid target name {file!r}")
    option = {"bin": "--bin", "test": "--test"}[kind]
    words = ["zigbuild" if host.endswith("-darwin") else "build", "-j", "1", "--locked", "--target", host,
             "--manifest-path", f"{what}/Cargo.toml", "--config", "unstable.build-dir-new-layout=false", option, file]
    return words, f"{host}/debug/{file}" if kind == "bin" else f"{host}/debug/deps/{file}-{'[0-9a-f]' * 16}"


def build(commit, export, told, *names):
    """Build `names` from `commit` on the workers, into `export`, and write what came of each to `told`.

    Only a build that rch says has ended by itself, with exit 0 and exactly one file, counts, and only if the worker's
    receipt names the sources of this commit."""
    # Only here: `once` has to judge a commit whose gate cannot even be imported.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import landing_gate as gate
    remote = ["rch", "exec", "--require-remote", "--base", commit, "--clean-overlay", "--source-content-receipt",
              "--no-overlay", "--", "cargo"]
    paths = {name: Path(export) / name for name in git(export, "ls-files", "-z").split("\0") if name}
    files = {name: [gate.sha(path), path.stat().st_size, bool(path.stat().st_mode & 0o111)]
             for name, path in paths.items()}

    def one(name):
        try:
            words, file = recipe(name, gate.this_host(), gate.frame.efi_build)
        except (ValueError, KeyError) as error:
            return dict(file=None, why=f"invalid build recipe: {error}")
        into = Path(export) / ("target-" + re.sub(r"[^A-Za-z0-9_]+", "-", name))
        try:
            log, code, ended = gate.offload(name, remote + words, {}, [], BUILD_LIMIT_S, into=into)
        except (OSError, subprocess.TimeoutExpired) as error:
            return dict(file=None, why=f"no answer from rch: {str(error)[:200]}")
        print(f"== {name}\n{log}", flush=True)
        if ended["end"] != "completed":
            return dict(file=None, why=f"the build has no result: {ended['end']}")
        if code:
            return dict(file=None, why=f"the build failed with exit {code}")
        try:
            if not gate.verify_source(log, remote + words, files):
                return dict(file=None, why="the worker did not say what it built from")
        except (ValueError, KeyError, TypeError) as error:
            return dict(file=None, why=f"the worker's receipt does not fit: {error}")
        found =[str(path) for path in into.glob(file) if path.is_file()]
        return dict(file=found[0], why="") if len(found) == 1 else dict(
            file=None, why=f"the build left {len(found)} files")

    done = {}
    with ThreadPoolExecutor(gate.OFFLOAD_AT_ONCE) as pool:
        asked = {pool.submit(one, name): name for name in names}
        for ended in as_completed(asked):
            done[asked[ended]] = ended.result()
            # After each one, so that a build that never ends does not take the others with it.
            write(Path(told), done)
    return 0


def watched(command, where, log, lock, limit_s):
    """Run a command to its end, with its output in `log`. Its exit code, or None if it took too long.

    It holds the lock of the job as well, and rch may not fall back to a build on this machine."""
    with log.open("x") as out:
        child = subprocess.Popen(command, cwd=where, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                 start_new_session=True, pass_fds=[lock.fileno()],
                                 env={**os.environ, "RCH_REQUIRE_REMOTE": "1"})
        try:
            return child.wait(limit_s)
        except subprocess.TimeoutExpired:
            return None
        finally:
            end(child)


def end(gate):
    """Nothing of a run stays behind. What the gate started gets time to cancel its builds, then it is killed."""
    def alive():
        gate.poll()
        try:
            os.killpg(gate.pid, 0)
        except (ProcessLookupError, PermissionError):
            return False
        return True

    for sign in (signal.SIGTERM, signal.SIGKILL):
        until = time.monotonic() + GRACE_S
        if alive():
            try:
                os.killpg(gate.pid, sign)
            except ProcessLookupError:
                pass
        while alive() and time.monotonic() < until:
            time.sleep(0.05)


def stamp(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def write(path, value):
    """Whole or not at all, so that a pass that is killed leaves nothing half done."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, indent=1, sort_keys=True, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main(argv=None):
    if sys.argv[1:2] == [BUILD]:
        return build(*sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=["once", "nightly", "show"])
    parser.add_argument("rev", nargs="?", help="show: a commit or a tree. Without one, a line for each commit")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--since", required=True, help="the first commit that the job answers for")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--tracker", type=Path, help="where to file a bead. Without it, none is filed")
    parser.add_argument("--limit-s", type=int, default=6 * 3600, help="for one gate or one script")
    parser.add_argument("--today", type=datetime.date.fromisoformat, help="nightly: the date in UTC")
    parser.add_argument("--min-free-gib", type=int, default=30)
    parser.add_argument("--gate-arg", action="append", default=[], help="passed on to check.sh")
    parser.add_argument("--advisory-db", type=Path, default=None, help="nightly: local RustSec advisory-db checkout")
    parser.add_argument("--advisory-db-url", default=advisory_audit.DEFAULT_ADVISORY_DB_URL,
                        help="nightly: git URL for the RustSec advisory database")
    parser.add_argument("--no-advisory-fetch", action="store_true",
                        help="nightly: inspect --advisory-db without fetching")
    parser.add_argument("--cargo-audit", default=None, help="nightly: explicit cargo-audit executable")
    args = parser.parse_args(argv)
    if args.limit_s <= 0:
        print(f"--limit-s must be positive, got {args.limit_s}", file=sys.stderr)
        return 2
    if args.min_free_gib < 0:
        print(f"--min-free-gib must be non-negative, got {args.min_free_gib}", file=sys.stderr)
        return 2
    for label, value in (("--since", args.since), ("--branch", args.branch), ("rev", args.rev)):
        if value is not None and value.startswith("-"):
            print(f"{label} must not start with '-': {value!r}", file=sys.stderr)
            return 2
    args.state.mkdir(parents=True, exist_ok=True)
    # So that a pass that is stopped ends its gate too.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(2))
    if args.what == "show":
        job = Job(args)
        if not args.rev:
            for commit in job.history:
                row = job.known(commit)
                print(f"{commit[:12]}  {row['tree'][:12]}  {row['verdict']}  {row['why']}")
            return EXIT[verdict(job.runs[job.history[-1]])]
        found = [commit for commit, tree in job.tree.items() if args.rev in (commit, tree)]
        if not found:
            try:
                named = git(job.repo, "rev-parse", "--verify", f"{args.rev}^{{commit}}")
            except subprocess.CalledProcessError:
                named = None
            found = [commit for commit in job.history if commit == named]
        if not found:
            print(f"{args.rev} is not on {args.branch} since {args.since}", file=sys.stderr)
            return 2
        row = job.known(found[-1])
        print(json.dumps(row, indent=1))
        return EXIT[row["verdict"]]
    with (args.state / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("another pass is running", file=sys.stderr)
            return 2
        job = Job(args)
        if args.what == "nightly":
            return job.nightly(
                lock,
                args.today or datetime.datetime.now(datetime.UTC).date(),
                args.limit_s,
                args.min_free_gib,
                advisory_db=args.advisory_db,
                advisory_db_url=args.advisory_db_url,
                advisory_fetch=not args.no_advisory_fetch,
                cargo_audit=args.cargo_audit,
            )
        commit = next_commit(job.history, job.runs)
        if commit:
            print(f"judging {commit}", flush=True)
            job.judge(commit, lock, args.limit_s, args.min_free_gib, args.gate_arg)
        if args.tracker:
            job.file_beads()
        row = job.known(job.history[-1])
        print(f"{row['commit'][:12]}  {row['verdict']}  {row['why']}")
        return EXIT[row["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
