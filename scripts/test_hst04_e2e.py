#!/usr/bin/env python3
"""HST.04 G1 end-to-end harness (`fos-074o`): Read-only mail/transcript archive import,
§23.7 compatibility aliases, and the comparison of the plane's leases with the
reservations of an old mail service (`fos-lfrzt.1`), also as one job for each day
(`fos-lfrzt.2`). The old service is a model here: no live host is touched.

Embedding: Hosted.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

PROTECTED_SECRET = "HST04_ARCHIVE_SECRET_TOKEN_3319"
FROZEN_CASES = ("fos-u8ad", "fos-koil", "fos-074o")


def host_os():
    s = platform.system().lower()
    return "macos" if s == "darwin" else s


HOUR = 3_600_000_000
DAY = 24 * HOUR
START = 1_793_491_200_000_000  # 2026-11-01T00:00:00Z, in microseconds
PATHS = ("src", "src/a.rs", "src/b.rs", "src/**", "src/sub/*", "src/sub/c.rs", "docs/x.md", "docs/**", "*.toml",
         "Cargo.lock")
PROJECTS = ("/srv/alpha-secret", "/srv/beta-secret")
# How each of them leaves a transcript. One leaves none.
AGENTS = {"RedLake": "claude", "BlueHill": "codex", "GreenFox": "claude", "GrayOwl": None}


def utc(us):
    return f"{datetime.fromtimestamp(us // 1_000_000, timezone.utc):%Y-%m-%dT%H:%M:%S}.{us % 1_000_000:06}Z"


class OldService:
    """Reservations as the old service documents them, and the files that it and its callers leave behind.

    It shares no code with the comparator. It refuses a path if somebody else holds an exclusive reservation
    whose pattern matches it, or the other way round, by fnmatch.
    """

    def __init__(self, seed, start=START):
        self.dice = random.Random(seed)
        self.now = start
        self.held = {}
        self.records = {}
        self.rows = {agent: [] for agent in AGENTS}
        self.counts = Counter()

    def tell(self, agent, tool, args, answer):
        """The call and its answer in the agent's transcript. The caller waited before the call."""
        kind = AGENTS[agent]
        asked, answered = self.now - self.dice.randrange(4_000_000), self.now + self.dice.randrange(200_000)
        call = f"call-{agent}-{len(self.rows[agent])}"
        text = [{"type": "text", "text": json.dumps(answer)}]
        if kind == "claude":
            use = {"type": "tool_use", "id": call, "name": f"mcp__mcp-agent-mail__{tool}", "input": args}
            result = {"type": "tool_result", "tool_use_id": call, "content": text}
            first = {"type": "assistant", "timestamp": utc(asked), "cost": 0.25, "message": {"content": [use]}}
            second = {"type": "user", "timestamp": utc(answered), "message": {"content": [result]}}
            copies = [{k: v for k, v in row.items() if k != "timestamp"} for row in (first, second)]
            self.rows[agent] += [first, second, *copies]
        elif kind == "codex":
            item = {"type": "McpToolCall", "id": call, "server": "mcp-agent-mail", "tool": tool, "arguments": args,
                    "result": {"content": text}, "status": "completed"}
            payload = {"type": "item_completed", "item": item, "started_at_ms": asked // 1000,
                       "completed_at_ms": answered // 1000 + 1}
            self.rows[agent].append({"timestamp": utc(answered), "type": "event_msg", "payload": payload})

    def reserve(self, project, agent):
        patterns = self.dice.sample(PATHS, self.dice.choice((1, 1, 2)))
        ttl, exclusive = self.dice.choice((60, 600, 1800)), self.dice.random() < 0.9
        granted, conflicts = [], []
        for pattern in patterns:
            holders = [lease for lease in self.held.values()
                       if lease["project"] == project and lease["agent"] != agent and lease["exclusive"]
                       and (fnmatch.fnmatchcase(pattern, lease["path_pattern"])
                            or fnmatch.fnmatchcase(lease["path_pattern"], pattern))]
            if holders:
                keep = ("agent", "path_pattern", "exclusive", "expires_ts")
                conflicts.append({"path": pattern, "holders": [{k: h[k] for k in keep} for h in holders]})
                self.counts["refusals" if AGENTS[agent] else "refusals nobody wrote down"] += 1
                continue
            number = len(self.records) + 1
            self.records[number] = self.held[number] = {
                "id": number, "project": project, "agent": agent, "path_pattern": pattern, "exclusive": exclusive,
                "reason": "secret-reason", "created_ts": utc(self.now), "expires_ts": utc(self.now + ttl * 1_000_000),
                "end": self.now + ttl * 1_000_000}
            granted.append({"id": number, "path_pattern": pattern, "exclusive": exclusive,
                            "expires_ts": utc(self.now + ttl * 1_000_000)})
            self.counts["grants"] += 1
            self.counts["grants_without_transcript"] += AGENTS[agent] is None
        # Callers also write absolute paths. The service stores them as relative ones.
        asked = [f"{project}/{p}" if self.dice.random() < 0.3 else p for p in patterns]
        answer = {"granted": granted, "conflicts": conflicts}
        if self.dice.random() < 0.2:
            args = {"human_key": project, "agent_name": agent, "file_reservation_paths": asked,
                    "file_reservation_ttl_seconds": ttl}
            # This call always asks for exclusive ones.
            if exclusive:
                return self.tell(agent, "macro_start_session", args,
                                 {"agent": {"name": agent}, "file_reservations": answer})
        args = {"project_key": project, "agent_name": agent, "paths": asked, "ttl_seconds": ttl,
                "exclusive": exclusive, "reason": "secret-reason"}
        self.tell(agent, "file_reservation_paths", args, answer)

    def step(self):
        self.now += self.dice.randrange(5_000_000, 240_000_000)
        self.held = {number: lease for number, lease in self.held.items() if lease["end"] > self.now}
        project, agent = self.dice.choice(PROJECTS), self.dice.choice(tuple(AGENTS))
        own = [lease for lease in self.held.values() if (lease["project"], lease["agent"]) == (project, agent)]
        names = {"project_key": project, "agent_name": agent}
        action = self.dice.random()
        if own and action < 0.2:
            rows = []
            for lease in own:
                before = lease["expires_ts"]
                lease["end"] += 600_000_000
                lease["expires_ts"] = utc(lease["end"])
                rows.append({"id": lease["id"], "path_pattern": lease["path_pattern"], "old_expires_ts": before,
                             "new_expires_ts": lease["expires_ts"]})
            self.tell(agent, "renew_file_reservations", {**names, "extend_seconds": 600},
                      {"renewed": len(rows), "file_reservations": rows})
        elif own and action < 0.45:
            lease = self.dice.choice(own)
            self.held.pop(lease["id"])["released_ts"] = utc(self.now)
            self.tell(agent, "release_file_reservations", {**names, "file_reservation_ids": [lease["id"]]},
                      {"released": 1, "released_ids": [lease["id"]]})
        else:
            self.reserve(project, agent)

    def leave(self, root):
        """Write everything as it is found on a real host, and take the right to write away."""
        for number, lease in self.records.items():
            where = root / "mail" / "projects" / lease["project"].strip("/").replace("/", "-") / "file_reservations"
            where.mkdir(parents=True, exist_ok=True)
            row = {k: v for k, v in lease.items() if k != "end"}
            (where / f"id-{number}.json").write_text(json.dumps(row), encoding="utf-8")
        for agent, rows in self.rows.items():
            where = root / "sessions" / agent
            where.mkdir(parents=True)
            text = "".join(json.dumps(row) + "\n" for row in rows)
            # A session that was continued starts with a copy of the first one.
            (where / "one.jsonl").write_text(text, encoding="utf-8")
            (where / "two.jsonl").write_text(text, encoding="utf-8")
        shell = {"type": "tool_use", "id": "sh", "name": "Bash", "input": {"command": "grep file_reservation_paths"}}
        noise = json.dumps({"type": "assistant", "timestamp": utc(START), "message": {"content": [shell]}})
        torn = '{"type":"assistant","message":{"content":[{"type":"tool_use","name":"file_reservation_paths"'
        (root / "sessions" / "noise.jsonl").write_text(f"{noise}\n{torn}\n", encoding="utf-8")
        for path in sorted(root.rglob("*"), reverse=True):
            path.chmod(0o555 if path.is_dir() else 0o444)


def tree(root):
    """Every path with its mode, its times and its bytes. No program can set a ctime, so it shows every write."""
    found = {}
    for path in (root, *sorted(root.rglob("*"))):
        stat = path.stat()
        found[str(path)] = (stat.st_mode, stat.st_mtime_ns, stat.st_ctime_ns,
                            path.read_bytes() if path.is_file() else None)
    return found


def run_plane(argv):
    run = subprocess.run([*map(str, argv)], capture_output=True, text=True, timeout=110, check=False)
    found = json.loads(run.stdout) if run.stdout.strip() else {}
    return run.returncode, found, run.stderr + run.stdout


def shadow_leases(binary, root, seed, steps):
    """Record what an old service left behind, compare it with real planes, and find what was changed by hand."""
    sources, service = root / "sources", OldService(seed)
    sources.mkdir()
    while service.now < START + 13 * HOUR:
        service.step()
    service.leave(sources)
    before = tree(sources)

    def plane(command, profile, *args):
        return run_plane((binary, command, "--profile", profile, *args))

    def record(profile, first, last):
        return plane("shadow-record", profile, "--archive", sources / "mail", "--transcripts", sources / "sessions",
                     "--from", (START + first * HOUR) // 1000, "--until", (START + last * HOUR) // 1000)

    def step(name, passed, seen):
        steps.append((name, passed, seen))

    code, _, said = record(sources / "mail" / "plane", 0, 6)
    step("a profile inside a source is refused", code == 2 and "inside a source" in said, said[:200])
    whole, parts, gap = root / "whole", root / "parts", root / "gap"
    code, head, said = record(whole, 0, 12)
    step("a recording is made of files that nobody can write", code == 0 and head.get("rows", 0) > 100, said[:300])
    codes = [record(profile, a, b)[0] for profile, a, b in ((parts, 0, 5), (parts, 5, 12), (gap, 0, 5), (gap, 7, 12))]
    step("the same time in parts, and with a gap", codes == [0] * 4, codes)
    code, _, said = record(whole, 0, 12)
    step("a recording is never written over", code == 2, said[:200])
    step("no source was changed", tree(sources) == before, len(before))
    # The two checks above mean something: a write is refused, and one that hides itself is seen.
    victim = next((sources / "mail").rglob("id-1.json"))
    if os.geteuid() != 0:
        try:
            victim.open("ab").close()
            refused = False
        except PermissionError:
            refused = True
        step("a write into a source is refused", refused, oct(victim.stat().st_mode))
    stat, text = victim.stat(), victim.read_bytes()
    victim.chmod(0o644)
    victim.write_bytes(text)
    victim.chmod(0o444)
    os.utime(victim, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    step("a write that hides itself would be seen", tree(sources) != before and victim.read_bytes() == text
         and victim.stat().st_mtime_ns == stat.st_mtime_ns, str(victim.name))
    if not whole.is_dir() or codes != [0] * 4:
        return

    # What the service did in the twelve hours, by its own count.
    truth, late = OldService(seed), START + 12 * HOUR
    while True:
        counts = Counter(truth.counts)
        truth.step()
        if truth.now >= late:
            break
    covered = head["coverage"]
    names = ("grants", "grants_without_transcript", "refusals")
    step("the coverage is what the service did", all(covered[n] == counts[n] > 0 for n in names),
         {n: (covered[n], counts[n]) for n in names})
    step("only the torn row could not be read", covered.get("transcript_rows_unread") == 1
         and not covered.get("answers_unread") and not covered.get("refusals_without_a_holder_in_the_archive"), covered)

    # A refusal that the plane cannot know, and grants over somebody who already holds the path.
    recording = next(whole.glob("leases-*.jsonl"))
    lines = [json.loads(line) for line in recording.read_text(encoding="utf-8").splitlines()]
    changed = [json.loads(json.dumps(line)) for line in lines]
    foreign = {n for n, row in enumerate(changed, 1) if row.get("event") == "refusal" and row["exclusive"]}
    for n in foreign:
        changed[n - 1]["claim"]["pattern"] = "nobody/holds/this"
    twice, doubled = [dict(lines[0])], 0
    for row in lines[1:]:
        twice.append(row)
        if row["event"] == "grant" and row["exclusive"] and not set("*?[{") & set(row["claim"]["pattern"]):
            doubled += 1
            claim = {**row["claim"], "agent": "somebody"}
            twice.append({**row, "id": 1_000_000 + doubled, "claim": claim})
    twice[0]["rows"] = len(twice) - 1
    for name, rows in (("foreign", changed), ("twice", twice)):
        (root / name).mkdir(mode=0o700)
        text = "".join(json.dumps(row) + "\n" for row in rows)
        (root / name / recording.name).write_text(text, encoding="utf-8")
    (root / "empty").mkdir(mode=0o700)
    (root / "cut").mkdir(mode=0o700)
    (root / "cut" / recording.name).write_text(recording.read_text(encoding="utf-8")[:-40], encoding="utf-8")
    profiles = (whole, parts, gap, root / "foreign", root / "twice", root / "empty", root / "cut")
    with ThreadPoolExecutor(len(profiles)) as pool:
        found = list(pool.map(lambda profile: plane("shadow-compare", profile), profiles))
    (code, report, said), in_parts, with_gap, wrong, theirs, nothing, cut = found

    step("the plane agrees with the service", code == 2 and report.get("verdict") == "not_yet"
         and report.get("disagreed") == 0, {k: report.get(k) for k in ("verdict", "disagreed", "details")} or said[:300])
    compared, apart = report.get("compared", {}), report.get("apart", {})
    step("each kind of event was compared", all(compared.get(k, 0) > 2 for k in
                                                ("grant", "refusal", "renewal", "release", "end")), compared)
    started = sum(row.get("at_ms", 0) >= START // 1000 for row in lines[1:])
    step("no event is left out without a reason", sum(compared.values()) - compared.get("end", 0)
         + sum(apart.values()) == started, {"events": started, "compared": compared, "apart": apart})
    step("half a day is no day", report.get("days_left_out") == [1] and report.get("days_counted") == 0
         and report["days"][0]["gap_ms"] == 12 * HOUR // 1000, report.get("days"))
    step("in parts it is the same", all(in_parts[1].get(k) == report.get(k) for k in
                                        ("compared", "apart", "days", "disagreed")), in_parts[1].get("compared"))
    step("two missing hours are two hours of gap", with_gap[1].get("disagreed") == 0
         and with_gap[1]["days"][0]["gap_ms"] == 14 * HOUR // 1000, with_gap[1].get("days"))
    details = wrong[1].get("details", [])
    step("a refusal without a holder in the plane is found", wrong[0] == 1 and wrong[1].get("disagreed", 0) > 0
         and all(d["class"] == "not_explained" and d["line"] in foreign for d in details), details[:2])
    broke = theirs[1].get("apart", {}).get("service_broke_its_rule", 0)
    step("a grant over a holder is the mistake of the service", theirs[1].get("disagreed") == 0 and broke > doubled // 3
         and all(d["class"] == "theirs" for d in theirs[1]["details"]), {"doubled": doubled, "found": broke})
    step("without a recording it did not run", (nothing[0], nothing[1].get("verdict")) == (2, "did_not_run"), nothing[0])
    step("a recording that was cut short is refused", cut[0] == 2 and not cut[1], cut[2][:200])
    text = recording.read_text(encoding="utf-8") + "".join(run[2] for run in found)
    words = [*AGENTS, "secret", "/srv", "src/", "docs", "Cargo", ".rs"]
    step("no name and no path leaves the sources", not [w for w in words if w in text],
         [w for w in words if w in text])
    left = [str(p) for profile in profiles for p in profile.glob("shadow-planes-*")]
    step("the planes of the comparison are gone", not left, left)


def shadow_daily(binary, root, seed, steps):
    """One job for each day, over the last three days that are over for ten minutes."""
    def days_over():
        return (time.time_ns() // 1000 - HOUR // 6) // DAY

    while True:
        over, found = days_over(), []
        (root / str(over)).mkdir()
        three_days(binary, root / str(over), (over - 3) * DAY, seed, found)
        # The job reads the real clock. If one more day ended meanwhile, these were not three days.
        if days_over() == over:
            steps += found
            return


def three_days(binary, root, start, seed, steps):
    """The service works around each midnight. Exactly three days are due."""
    names = [f"leases-{(start + day * DAY) // 1000:015}.jsonl" for day in range(3)]
    sources, service = root / "sources", OldService(seed, start)
    sources.mkdir()

    def one_more(until):
        """A lease that a plane can have too, and that ends later than that, whatever the dice say."""
        while True:
            service.now += 5_000_000
            service.reserve("/srv/night-secret", "RedLake")
            lease = service.records[len(service.records)]
            if lease["exclusive"] and "*" not in lease["path_pattern"] and lease["end"] > until:
                return

    for midnight in (start + DAY, start + 2 * DAY):
        service.now = midnight - 2 * HOUR
        while service.now < midnight - HOUR // 6:
            service.step()
        one_more(midnight)
        while service.now < midnight + HOUR:
            service.step()
    service.now = start + 2 * DAY + 12 * HOUR
    one_more(service.now)
    service.leave(sources)
    before = tree(sources)

    def daily(profile, first=start, free=0, limits=("--limits", "off")):
        return (binary, "shadow-daily", "--profile", profile, "--archive", sources / "mail",
                "--transcripts", sources / "sessions", "--start", first // 1000,
                "--max-load", 1_000_000, "--min-free-gib", free, *limits)

    def step(name, passed, seen):
        steps.append((name, passed, seen))

    def recorded(report):
        return [row["recording"] for row in report.get("recorded", [])]

    def told(report):
        """What does not depend on the key of the profile."""
        return {k: report.get(k) for k in ("days", "compared", "apart", "operations", "disagreed", "days_counted",
                                           "finds_a_wrong_answer")}

    def there(profile):
        return [name for name in names if (profile / name).is_file()]

    def killed_once(number):
        """Killed after its first day was there. Then the next job."""
        profile = root / f"killed{number}"
        with (root / f"killed{number}.out").open("w+", encoding="utf-8") as out:
            job = subprocess.Popen([*map(str, daily(profile))], stdout=out, stderr=out)
            until = time.monotonic() + 60
            while job.poll() is None and not there(profile) and time.monotonic() < until:
                time.sleep(0.002)
            job.kill()
            code = job.wait()
            out.seek(0)
            return profile, code, out.read(), there(profile)

    def killed():
        # A fast host can finish before the signal comes.
        for number in range(20):
            profile, code, said, days = killed_once(number)
            if code == -9:
                break
        return code, said, days, run_plane(daily(profile))

    never = root / "never"
    code, _, said = run_plane(daily(never, limits=()))
    step("without its limits it does not start", code == 2 and "nothing holds this process" in said
         and not never.exists(), said[:200])
    code, report, said = run_plane(daily(never, free=10**9))
    step("a host without room stops it before it begins", (code, report.get("verdict"), report.get("stopped"),
         report.get("recorded")) == (2, "did_not_run", "free_disk", []) and not never.exists(), said[:300])
    code, _, said = run_plane(daily(root / "noon", first=start + 12 * HOUR))
    step("a day starts at midnight", code == 2 and "a midnight UTC" in said, said[:200])

    # Two processors, 4 GiB and the lowest priority. Only Linux says what a process is held to.
    # `nice` adds to the priority that this process has, and stops at 19.
    held = ()
    if host_os() == "linux":
        cpus = ",".join(map(str, sorted(os.sched_getaffinity(0))[:2]))
        held = ("nice", "-n", "39", "ionice", "-c", "3", "taskset", "-c", cpus, "sh", "-c",
                'ulimit -v 4194304 && exec "$0" "$@"')
    whole = root / "whole"
    with ThreadPoolExecutor(3) as pool:
        jobs = [pool.submit(run_plane, daily(whole)), pool.submit(killed)]
        if held:
            jobs.append(pool.submit(run_plane, (*held, *daily(root / "held", limits=()))))
        (code, report, said), (signal, last_words, days, (_, after, _)), *in_limits = [job.result() for job in jobs]
    step("it records each day that is over, and the plane agrees", (code, report.get("verdict"), recorded(report),
         report.get("disagreed"), report.get("days_counted")) == (2, "not_yet", names, 0, 3),
         {k: report.get(k) for k in ("verdict", "disagreed", "days", "details")} or said[:300])
    over = {k: v for k, v in report.get("compared", {}).items() if k != "end"}
    step("no event is left out without a reason", sum(over.values()) + sum(report.get("apart", {}).values())
         == sum(row["rows"] for row in report["recorded"]) - held_over(whole, names), over)
    finds = report.get("finds_a_wrong_answer")
    step("it still finds a wrong answer", finds is True, finds)
    host = report.get("host", {})
    step("it says what it saw of the host, and that nothing held it", report.get("stopped", 1) is None
         and report.get("process", 1) is None and host.get("worst", {}).get("free_bytes", 0) > 0
         and set(host["worst"]) == set(host["bound"]), host)
    step("a job was killed at its work", signal == -9 and not last_words and 1 <= len(days) <= 3, (signal, days))
    step("the next job goes on and finds the same", sorted(days + recorded(after)) == names
         and told(after) == told(report), told(after))
    if held:
        code, report_held, said = in_limits[0]
        process = report_held.get("process") or {}
        priority = process.get("priority") or {}
        has_priority = all(
            type((priority.get(when) or {}).get(field)) is int
            for when in ("start", "end")
            for field in ("nice", "policy")
        )
        step("in its limits it starts and finds the same", told(report_held) == told(report) and code == 2
             and process.get("memory_bytes") == 4 << 30
             and process.get("processors") in (1, 2)
             and has_priority, process or said[:300])

    wrong = root / "wrong"
    shutil.copytree(whole, wrong)
    # On the second day, a refusal because of a lease that is not in the way.
    head, *rows = [json.loads(line) for line in (wrong / names[1]).read_text(encoding="utf-8").splitlines()]
    agents = {}
    for row in rows:
        agents.setdefault(row["project"], set()).add(row.get("claim", {}).get("agent"))
    at = max(n for n, row in enumerate(rows) if row["event"] == "grant" and row["exclusive"]
             and len(agents[row["project"]]) == 1 and not set("*?[{") & set(row["claim"]["pattern"]))
    lease = rows[at]
    rows.insert(at + 1, {"at_ms": lease["at_ms"], "project": lease["project"], "event": "refusal", "exclusive": True,
                         "claim": {"agent": "somebody", "pattern": "nobody/holds/this"}, "ttl_ms": 60_000,
                         "holders": [lease["claim"]]})
    lines = ({**head, "rows": len(rows)}, *rows)
    (wrong / names[1]).write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    with ThreadPoolExecutor(2) as pool:
        again, bad = pool.map(run_plane, (daily(whole), daily(wrong)))
    step("no day is recorded twice", (recorded(again[1]), told(again[1])) == ([], told(report)), told(again[1]))
    details = bad[1].get("details", [])
    # The head is line 1.
    step("a disagreement on one of the days is found", bad[0] == 1
         and [day["disagreed"] for day in bad[1]["days"]] == [0, 1, 0]
         and [(row["class"], row["line"]) for row in details] == [("not_explained", at + 3)], details or bad[2][:300])
    _, later, _ = run_plane(daily(whole, first=start + DAY))
    step("a new start leaves the days before it alone", (recorded(later), later.get("days_counted"),
         later.get("disagreed")) == ([], 2, 0), later.get("days"))
    step("no source was changed", tree(sources) == before, len(before))
    left = [str(path) for path in root.glob("*/shadow-planes-*")]
    step("the planes of every job are gone", not left, left)
    text = "".join(path.read_text(encoding="utf-8") for path in root.glob("*/leases-*.jsonl"))
    text += "".join(run[2] for run in (again, bad)) + said + json.dumps([report, after])
    words = [word for word in (*AGENTS, "secret-reason", "/srv", "src/", "docs", "Cargo", ".rs") if word in text]
    step("no name and no path leaves the sources", not words, words)


def held_over(profile, names):
    """Rows that only prepare the planes: what was held already when a recording starts."""
    count = 0
    for name in names:
        head, *rows = [json.loads(line) for line in (profile / name).read_text(encoding="utf-8").splitlines()]
        count += sum(row["at_ms"] < head["from_ms"] for row in rows)
    return count


def import_transcripts_e2e(binary, root, steps):
    """Read-only transcript import (Claude Code + Codex), second run, growth, and refused wrong results."""
    folder_marker = "secret-transcript-dir-4410"
    sources = root / "sources"
    claude_dir = sources / "claude" / folder_marker
    codex_dir = sources / "codex" / "2026" / "12" / "22"
    claude_dir.mkdir(parents=True)
    codex_dir.mkdir(parents=True)

    prompt_marker = f"{PROTECTED_SECRET}_PROMPT"
    answer_marker = f"{PROTECTED_SECRET}_ANSWER"
    tool_marker = f"{PROTECTED_SECRET}_TOOL"

    claude_line1 = json.dumps({
        "type": "user",
        "sessionId": "e2e-claude-1",
        "timestamp": "2026-12-22T04:16:18.268327Z",
        "cwd": f"/srv/{folder_marker}",
        "message": {"role": "user", "content": [{"type": "text", "text": prompt_marker}]},
    }) + "\n"
    claude_line2 = json.dumps({
        "type": "assistant",
        "sessionId": "e2e-claude-1",
        "timestamp": "2026-12-22T04:17:00.000000Z",
        "cost": 0.12,
        "message": {"role": "assistant", "content": [{"type": "text", "text": answer_marker}]},
    }) + "\n"
    (claude_dir / "e2e-claude-1.jsonl").write_text(claude_line1 + claude_line2, encoding="utf-8")

    codex_text = (
        json.dumps({
            "timestamp": "2026-12-22T05:00:00.100Z",
            "type": "session_meta",
            "payload": {
                "id": "e2e-codex-1",
                "timestamp": "2026-12-22T05:00:00.100Z",
                "cwd": f"/srv/{folder_marker}",
                "originator": "codex_cli_rs",
                "instructions": prompt_marker,
            },
        })
        + "\n"
        + json.dumps({
            "timestamp": "2026-12-22T05:01:00.200Z",
            "type": "event_msg",
            "payload": {"type": "item_completed", "item": {"arguments": tool_marker}},
        })
        + "\n"
    )
    (codex_dir / "rollout-e2e-codex-1.jsonl").write_text(codex_text, encoding="utf-8")

    for path in sorted(sources.rglob("*"), reverse=True):
        path.chmod(0o555 if path.is_dir() else 0o444)
    before = tree(sources)

    def step(name, passed, seen):
        steps.append((name, passed, seen))

    def run_imp(profile, srcs, *extra):
        argv = [binary, "import-transcripts", "--profile", profile]
        for s in srcs:
            argv += ["--transcripts", s]
        argv += list(extra)
        return run_plane(argv)

    prof = root / "plane"
    src_list = (sources / "claude", sources / "codex")
    code_dry, dry_rep, dry_said = run_imp(prof, src_list, "--dry-run")
    step(
        "transcript dry-run writes nothing",
        code_dry == 0 and not prof.exists() and dry_rep.get("new") == 2,
        dry_rep or dry_said[:200],
    )

    code1, rep1, said1 = run_imp(prof, src_list)
    step(
        "first transcript import succeeds and matches dry-run",
        code1 == 0 and rep1 == dry_rep and rep1.get("transcripts") == 2 and rep1.get("new") == 2,
        rep1 or said1[:200],
    )
    step("transcript sources untouched", tree(sources) == before, len(before))

    log_path = prof / "witness.log"
    view_path = prof / "atlas.view"
    log_bytes_1 = log_path.read_bytes()
    combined = log_bytes_1.decode("utf-8") + view_path.read_text(encoding="utf-8") + said1
    markers = (PROTECTED_SECRET, prompt_marker, answer_marker, tool_marker, folder_marker)
    leaked = [m for m in markers if m in combined]
    step("no prompt, answer, tool, or folder text in witness.log or report", not leaked, leaked)
    # Negative control for the leak detector itself.
    seeded_leak = combined + f" {prompt_marker}"
    step("seeded prompt leak would be detected", any(m in seeded_leak for m in markers), "detected")

    code2, rep2, said2 = run_imp(prof, src_list)
    log_bytes_2 = log_path.read_bytes()
    step(
        "second transcript run writes nothing",
        code2 == 0
        and rep2.get("new") == 0
        and rep2.get("grown") == 0
        and rep2.get("already_there") == 2
        and log_bytes_1 == log_bytes_2,
        rep2 or said2[:200],
    )

    # Mutable copy: live growth chains onto previous record; changed beginning is refused.
    mut_src = root / "mut-claude"
    mut_src.mkdir()
    mut_file = mut_src / "e2e-claude-1.jsonl"
    mut_file.write_text(claude_line1 + claude_line2, encoding="utf-8")
    claude_line3 = json.dumps({
        "type": "user",
        "sessionId": "e2e-claude-1",
        "timestamp": "2026-12-22T04:18:00.000000Z",
        "message": {"role": "user", "content": [{"type": "text", "text": f"{PROTECTED_SECRET}_GROW"}]},
    }) + "\n"
    mut_file.write_text(claude_line1 + claude_line2 + claude_line3, encoding="utf-8")
    code_grow, rep_grow, said_grow = run_imp(prof, (mut_src,))
    step(
        "grown transcript with same beginning writes a chained record",
        code_grow == 0 and rep_grow.get("new") == 1 and rep_grow.get("grown") == 1,
        rep_grow or said_grow[:200],
    )

    # Wrong result 1: changed beginning of an already-imported transcript MUST be refused.
    log_before_bad = log_path.read_bytes()
    tampered_line1 = claude_line1.replace(prompt_marker, "TAMPERED_PREFIX")
    mut_file.write_text(tampered_line1 + claude_line2 + claude_line3, encoding="utf-8")
    code_bad, _, said_bad = run_imp(prof, (mut_src,))
    step(
        "changed transcript beginning is refused without writing",
        code_bad != 0 and "OP_ID_CONFLICT" in said_bad and log_path.read_bytes() == log_before_bad,
        (code_bad, said_bad[:200]),
    )

    # Wrong result 2: tampered principal on a transcript.import record MUST be refused on replay.
    forged_prof = root / "forged-plane"
    shutil.copytree(prof, forged_prof)
    forged_log = forged_prof / "witness.log"
    lines = [json.loads(line) for line in forged_log.read_text(encoding="utf-8").splitlines()]
    lines[0]["principal"] = "Alice"
    forged_log.write_text(
        "".join(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n" for r in lines),
        encoding="utf-8",
    )
    code_forged, _, said_forged = run_imp(forged_prof, src_list, "--dry-run")
    step(
        "tampered transcript record in witness.log is refused",
        code_forged != 0,
        (code_forged, said_forged[:200]),
    )

    # Wrong result 3: corrupt JSONL file in transcript source is refused without --skip-unreadable.
    bad_src = root / "bad-src"
    bad_src.mkdir()
    (bad_src / "broken.jsonl").write_text('{"type":"user" BROKEN\n', encoding="utf-8")
    bad_prof = root / "bad-plane"
    code_corrupt, _, said_corrupt = run_imp(bad_prof, (bad_src,))
    step(
        "corrupt transcript file is refused without --skip-unreadable",
        code_corrupt != 0 and not bad_prof.exists(),
        (code_corrupt, said_corrupt[:200]),
    )


def main():
    parser = argparse.ArgumentParser(description="HST.04 G1 Hosted Migration & Shadow Comparison E2E")
    parser.add_argument("--bin", required=True, help="Path to compiled hosted-plane binary")
    parser.add_argument("--seed", type=int, default=time.time_ns() % 1_000_000, help="Seed of the old service")
    args = parser.parse_args()

    binary = Path(args.bin).resolve()
    if not binary.is_file():
        print(json.dumps({"result": "did_not_run", "reason": f"missing binary: {binary}"}))
        return 2

    run_id = str(uuid.uuid4())
    os_name = host_os()
    replay_cmd = f"python3 -B scripts/test_hst04_e2e.py --bin {binary} --seed {args.seed}"
    root = Path(tempfile.mkdtemp(prefix="fos-h4e-", dir="/tmp")).resolve()
    events_path = root / "events.jsonl"

    digests = []
    all_ok = True
    first_divergence = None
    failed_steps = []
    expected_total = 0
    passed_total = 0
    failed_total = 0
    unrun_total = 0

    try:
        with events_path.open("w", encoding="utf-8") as stream:
            for attempt in (1, 2):
                prof = root / f"a{attempt}"
                t0 = time.monotonic()
                proc = subprocess.run(
                    [str(binary), "hst04", "--profile", str(prof), "--run", run_id, "--attempt", str(attempt)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=60,
                    check=False,
                )
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                out, err = proc.stdout.strip(), proc.stderr.strip()
                if PROTECTED_SECRET in out or PROTECTED_SECRET in err:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:redaction_breach"
                    continue
                if proc.returncode != 0 or not out:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:rc={proc.returncode}"
                    continue
                try:
                    report = json.loads(out)
                except ValueError:
                    report = None
                if not isinstance(report, dict):
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:invalid_json"
                    continue
                if report.get("embedding") != "Hosted" or report.get("kernel_fencing") is not False:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:dishonest_posture"

                seen = set()
                steps = report.get("steps")
                if not isinstance(steps, list):
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:invalid_steps"
                    steps = []
                for st in steps:
                    if not isinstance(st, dict):
                        all_ok = False
                        failed_total += 1
                        first_divergence = first_divergence or f"a{attempt}:invalid_step_row"
                        continue
                    cid = st.get("case")
                    if cid not in FROZEN_CASES:
                        all_ok = False
                        failed_total += 1
                        first_divergence = first_divergence or f"foreign_case:{cid}"
                        continue
                    seen.add(cid)
                    expected_total += 1
                    if st.get("passed") is True and st.get("kernel_fencing") is False:
                        passed_total += 1
                    else:
                        failed_total += 1
                        all_ok = False
                        first_divergence = first_divergence or f"a{attempt}:{cid}/{st.get('step_name')}"
                    stream.write(
                        json.dumps(dict(st, elapsed_ms=elapsed_ms, fixture_digest=report.get("fixture_digest"), replay_cmd=replay_cmd))
                        + "\n"
                    )
                missing = [c for c in FROZEN_CASES if c not in seen]
                if missing:
                    all_ok = False
                    unrun_total += len(missing)
                    first_divergence = first_divergence or f"a{attempt}:missing={missing}"
                fix_dig = report.get("fixture_digest")
                if isinstance(fix_dig, str) and fix_dig:
                    digests.append(fix_dig)
                else:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"a{attempt}:missing_digest"

            steps = []
            for bead, part in (
                ("fos-u8ad", lambda b, r, _s, st: import_transcripts_e2e(b, r, st)),
                ("fos-lfrzt.1", shadow_leases),
                ("fos-lfrzt.2", shadow_daily),
            ):
                found = []
                (root / "shadow" / bead).mkdir(parents=True)
                try:
                    part(binary, root / "shadow" / bead, args.seed, found)
                except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as e:
                    found.append((f"{bead} stopped", False, repr(e)))
                steps += [(bead, *step) for step in found]
            for bead, name, passed, seen in steps:
                expected_total += 1
                passed_total += passed
                if not passed:
                    all_ok = False
                    failed_total += 1
                    first_divergence = first_divergence or f"{bead}:{name}: {seen}"[:900]
                    failed_steps.append(name)
                stream.write(json.dumps({"case": bead, "step_name": name, "passed": passed,
                                         "observed": seen, "replay_cmd": replay_cmd}) + "\n")

            if len(digests) != 2 or digests[0] != digests[1]:
                all_ok = False
                failed_total += 1
                first_divergence = first_divergence or "attempt_digest_mismatch"

            verdict = "passed" if (all_ok and expected_total > 0 and failed_total == 0 and unrun_total == 0) else (
                "failed" if failed_total > 0 else "did_not_run"
            )
            summary = {
                "run": run_id,
                "target": "hosted-plane/hst04",
                "source_tree": os.getenv("FOS_SOURCE_TREE", "unbound"),
                "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                "seed": args.seed,
                "os": os_name,
                "embedding": "Hosted",
                "adapter": "readonly-migration-importer",
                "posture": "COOPERATIVE_GATE",
                "kernel_fencing": False,
                "exclusions": ["live_swarm_cutover_requires_operator_approval",
                               *(["root_ignores_the_mode_of_a_source"] if os.geteuid() == 0 else []),
                               *(["only_linux_says_what_a_process_is_held_to"] if os_name != "linux" else [])],
                "fixture_digest": digests[0] if digests else None,
                "expected": expected_total,
                "passed": passed_total,
                "failed": failed_total,
                "unrun": unrun_total,
                "first_divergence": first_divergence,
                "failed_steps": failed_steps,
                "result": verdict,
                "replay_cmd": replay_cmd,
            }
            stream.write(json.dumps(summary) + "\n")
            print(json.dumps(summary), flush=True)
            return 0 if verdict == "passed" else 1
    finally:
        # The sources of the comparison were made read-only.
        for path in (root / "shadow").rglob("*"):
            if path.is_dir():
                path.chmod(0o700)
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
