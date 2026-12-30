#!/usr/bin/env python3
"""Mail and leases of the hosted plane, end to end (AGT.06 G1, `fos-808v`). The evidence is Hosted, never Native.

Ann, Bob and Carol use `fos` commands, the socket and MCP tools, on a server of their own. `EXPECTED` says what each step
gives, one table for each unit. A run does the scenario twice from nothing. Then it does it once for each entry of
`FAULTS`: a relay between the clients and the server changes a reply, and the unit that watches for it has to fail, and no
other one.

  python3 -IB scripts/test_agt06_hosted_e2e.py --fos-sh FILE --hosted-plane FILE

It prints a JSON line for each step and one for the run. Exit 0: each step ran and gave what it should, and each fault was
seen. Exit 1: not so. Exit 2: a program is missing, and nothing ran. The digests say which programs ran. What sources they
were built from is for the caller to know.
"""

import argparse
import hashlib
import json
import os
import platform
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import test_fos_plane_e2e as clients  # noqa: E402

hst02 = clients.hst02
REASON = "reason-that-only-ann-knows"
FORGED = {"sender": "bob", "from": "bob", "principal": "bob", "sender_name": "bob", "_meta": {"sender": "bob"}}
EXPECTED = {
    # A lease holds for the file and not only for the name that it was taken by.
    "fos-fz7l": {
        "ann leases a file": "ok",
        "bob leases its other hard link": "LEASE_CONFLICT",
        "bob leases it with lease.acquire": "LEASE_CONFLICT",
        "bob asks lease.check about it": "held",
        "bob edits it": "LEASE_CONFLICT",
        "bob promotes a fork that changes it": "LEASE_CONFLICT",
        "bob leases the file through a symbolic link": "WORKSPACE_ESCAPE_REFUSED",
        "bob edits the file through a symbolic link": "WORKSPACE_ESCAPE_REFUSED",
        "another spelling is the same file only where the disk says so": True,
        "bob edits a free file": "ok",
        "bob takes that back, when ann has a lease on its other link": "LEASE_CONFLICT",
        "the files": ["first", "first", "by bob"],
        "ann edits the other link without a lease on that name": "LEASE_REQUIRED",
        "ann edits it with one": "ok",
        "then the two names have nothing in common": ["first", "by ann"],
        "bob takes that back once ann releases the other link": "ok",
        "the undone file and its link": ["first", "by bob"],
        "bob promotes a fork that changes a free file": "ok",
        "the promoted free file": ["by fork", "by bob"],
    },
    # The sender is the principal of the session, and each letter comes once.
    "fos-s37n": {
        "ann names another sender on the socket": ["INVALID_ARGUMENT"] * len(FORGED),
        "the same call on the socket without the forged field": "ok",
        "ann names another sender in a tool": ["INVALID_ARGUMENT"] * len(FORGED),
        "the same call in a tool without the forged field": "ok",
        "ann gives another sender to the old tool send_message": "INVALID_ARGUMENT",
        "ann gives her own name to it": "ok",
        "somebody uses the session of ann as bob": "SESSION_MISMATCH",
        "the letters of carol": [[1, "ann", "socket"], [2, "ann", "tool"], [3, "ann", "old tool"]],
        "ann sends a letter": ["ok", False],
        "the same call again": ["ok", True],
        "the reply to the next letter is lost": 11,
        "that call again": ["ok", True],
        "the letters of bob": [[1, "ann", "one"], [2, "ann", "two"]],
        "ann and carol write to erin at the same time": [["ok", False]] * 8,
        "erin gets every letter once in one order, keeping each sender's order": {
            "seqs": list(range(1, 9)),
            "ann": ["a1", "a2", "a3", "a4"],
            "carol": ["c1", "c2", "c3", "c4"],
            "others": [],
            "same_as_inbox": True,
        },
    },
    # Whoever comes back goes on at the cursor, also when the server was killed.
    "fos-iucp": {
        "bob after the server was killed": ["one", "two"],
        "bob after the first letter": ["two"],
        "bob acknowledges the first": 1,
        "bob after the server was killed again": ["two"],
        "bob acknowledges the first again": 1,
        "carol acknowledges the second": "MESSAGE_NOT_FOUND",
        "bob acknowledges the second": 2,
        "the inbox of bob": [],
        "all that ever came": ["one", "two"],
        # Here a lease outlives the server. Fresh authority after a reboot is for the native system.
        "the lease that ann took before all that": "held",
    },
    # Nobody but its holder learns why somebody holds a lease. The list says that it keeps the reason back.
    "fos-rf41": {
        "ann leases a file and says why": "ok",
        "bob wants it": "LEASE_CONFLICT",
        "what bob is told": ["advisory_only", "expires_at_ms", "fence_token", "holder", "lease_id", "leased_path", "path"],
        "the log has the reason": True,
        "the list of leases gives it to ann": ["Known", "ann", True],
        "what the list says to bob": "Withheld",
        "a refusal, a check, the list or the situation tells it to bob or carol": False,
    },
    # What the plane says about itself, and what an independent reader finds in its log.
    "fos-808v": {
        "the level of an agent whose tools take part": ["COOPERATIVE_GATE", "COOPERATIVE_GATE", False, "Hosted"],
        "the level of one who only watches": ["OBSERVE_ONLY", "OBSERVE_ONLY", False, "Hosted"],
        "somebody claims KERNEL_ENFORCED": "UNSUPPORTED_POSTURE_CLAIM",
        "breaks in the chain of the log": [],
        "letters in the log": [["ann", "bob"]] * 2 + [["ann", "carol"]] * 3 + [["ann", "erin"]] * 4 + [["carol", "erin"]] * 4,
        "bob, carol and erin see just their own in log order": [True, True, True],
        "dave, who got none, sees": 0,
        "leases that bob was refused, in the log": ["alt/link", "alt/link", "src/why", "src"],
    },
}
# The focused tests of each unit. They are in the lists of the landing gate, or this run fails.
TESTS = {
    "fos-fz7l": ["fos_fz7l_a_second_name_of_a_file_is_no_way_past_its_lease", "fos_fz7l_a_place_covers_itself_and_what_is_below",
                 "fos_fz7l_of_two_leases_that_come_to_meet_the_older_one_holds",
                 "fos_fz7l_another_spelling_meets_a_lease_only_where_the_disk_says_so",
                 "fos_fz7l_a_leased_name_that_becomes_a_link_stops_nobody_elsewhere",
                 "fos_fz7l_a_leased_path_that_nobody_can_look_at_stops_new_leases_only",
                 "fos_fz7l_a_swarm_run_stops_at_a_lease_on_another_name_of_its_file"],
    "fos-s37n": ["fos_lvb12_1_live_lost_reply_retry_delivers_one_letter", "fos_lvb12_1_compat_alias_refuses_unhonourable_arguments_by_name"],
    "fos-iucp": ["fos_iucp_mail_restart_before_ack_resumes_at_cursor_without_dup_or_loss"],
    "fos-rf41": ["fos_rf41_conflict_and_lease_check_never_leak_holder_reason_bytes"],
    "fos-808v": ["fos_808v_mail_and_leases_end_to_end"],
}


def changed(method, change):
    """A fault: this change to the data of each good reply to the method."""
    def of(request, reply):
        if request["method"] == method and reply["ok"]:
            change(reply["data"])
    return of


def lose_the_letters(data):
    data.update(messages=[], count=type(data["count"])(0))


def tells_the_reason(request, reply):
    if request["method"] == "workspace.lease.acquire" and not reply["ok"]:
        reply["error"]["evidence"]["reason"] = REASON


FAULTS = {
    "a lease that holds for one name only": ("fos-fz7l", changed("lease.check", lambda data: data["entries"][0].update(status="free"))),
    "a letter from somebody else": ("fos-s37n", changed("mail.events", lambda data: data["events"][0].update(sender="bob"))),
    "a letter that comes twice": ("fos-s37n", changed("mail.events", lambda data: data["events"].append(data["events"][-1]))),
    "a letter that is lost": ("fos-iucp", changed("mail.inbox", lose_the_letters)),
    "a refusal that tells the reason": ("fos-rf41", tells_the_reason),
    "a level that the plane does not have": ("fos-808v", changed("plane.confinement", lambda data: data.update(achieved_level="KERNEL_ENFORCED"))),
}


class Relay(socketserver.ThreadingUnixStreamServer):
    """Stands before the server. It can change a reply, or lose the next one."""

    daemon_threads = True

    def __init__(self, sock, server):
        super().__init__(str(sock), Exchange)
        self.behind, self.fault, self.lose = server, None, False
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Exchange(socketserver.StreamRequestHandler):
    def handle(self):
        with socket.socket(socket.AF_UNIX) as server:
            server.connect(str(self.server.behind))
            with server.makefile("rb") as replies:
                for line in self.rfile:
                    server.sendall(line)
                    text = replies.readline()
                    if self.server.lose or not text:
                        self.server.lose = False
                        return
                    if self.server.fault:
                        reply = json.loads(text)
                        self.server.fault(json.loads(line), reply)
                        text = json.dumps(reply).encode() + b"\n"
                    self.wfile.write(text)


class Scene(hst02.Plane):
    """A server with its clients. It keeps all that an agent was told."""

    def __init__(self, shell, binary, root):
        super().__init__(binary, root / "p", root / "w")
        self.shell, self.sock, self.told, self.asked, self.letters = shell, root / "s", {}, 0, {}
        self.lock = threading.Lock()
        for place, content in {"src/file": "first", "src/why": "first", "alt/free": "first"}.items():
            (self.workspace / place).parent.mkdir(parents=True, exist_ok=True)
            (self.workspace / place).write_text(content)
        os.link(self.workspace / "src/file", self.workspace / "alt/link")
        os.symlink(self.workspace / "src", self.workspace / "through")
        self.command("workspace-init", [], "--budget", "1000")
        try:
            if not self.serve().get("ok"):
                raise ValueError("the server does not start")
            self.relay = Relay(self.sock, self.profile / "nerve.sock")
        except BaseException:
            super().close()
            raise

    def secret(self, who, channel="agent"):
        """The shell and the requests of this script are one session, by the file in which the shell keeps its secret."""
        with self.lock:
            file = clients.session_file(self.sock, who)
            if not file.is_file():
                clients.keep_secret(file, super().secret(who, channel))
            return file.read_text().strip()

    def send(self, frame, sock="nerve.sock", timeout=60):
        reply = super().send(frame, self.sock if sock == "nerve.sock" else sock, timeout)
        with self.lock:
            self.told.setdefault(frame["principal"], []).append(reply.decode())
        return reply

    def ask(self, who, method, **fields):
        with self.lock:
            self.asked += 1
            op = f"asked-{self.asked}"
        return self.request(who, op, method, **fields)

    def fos(self, who, command):
        """A command of the shell. Its exit code has to be that of its reply (plan D.2)."""
        run = clients.run_fos(self.shell, self.sock, f"fos {command} --json")
        with self.lock:
            self.told.setdefault(who, []).append(run.stdout + run.stderr)
        reply = hst02.read(run.stdout)
        if run.returncode != (0 if reply["ok"] else hst02.EXIT_CODES[reply["error"]["class"]]):
            raise ValueError(f"`fos {command}` ends with {run.returncode}: {run.stdout}")
        return reply

    def names(self, letters):
        return [self.letters.get(letter["message_id"], letter["message_id"]) for letter in letters]

    def came(self, who, after=0):
        return self.ask(who, "mail.events", after_cursor=after)["data"]["events"]

    def again(self):
        """The server is killed, and another one starts on what it left."""
        self.kill()
        if not self.serve().get("ok"):
            raise ValueError("the next server does not start")

    def close(self):
        self.relay.shutdown()
        self.relay.server_close()
        super().close()


code = hst02.code


def second_names(at, saw):
    def files(*names):
        return [(at.workspace / name).read_text() for name in names]

    saw("ann leases a file", code(at.fos("ann", "lease acquire ann src/file")))
    saw("bob leases its other hard link", code(at.fos("bob", "lease acquire bob alt/link")))
    saw("bob leases it with lease.acquire", code(at.ask("bob", "lease.acquire", path="alt/link", idempotency_key="link")))
    saw("bob asks lease.check about it", at.ask("bob", "lease.check", paths=["alt/link"])["data"]["entries"][0]["status"])
    saw("bob edits it", code(at.fos("bob", "edit bob alt/link 'by bob'")))
    for command in ("fork b --actor bob", "fork-edit b bob alt/link 'by bob'"):
        if not at.fos("bob", command)["ok"]:
            raise ValueError(command)
    saw("bob promotes a fork that changes it", code(at.fos("bob", "promote b --actor bob")))
    saw("bob leases the file through a symbolic link", code(at.fos("bob", "lease acquire bob through/file")))
    saw("bob edits the file through a symbolic link", code(at.fos("bob", "edit bob through/file 'by bob'")))
    same = (at.workspace / "SRC/FILE").exists()
    other = code(at.fos("bob", "lease acquire bob SRC/FILE"))
    saw("another spelling is the same file only where the disk says so", other == ("LEASE_CONFLICT" if same else "ok"))

    at.fos("bob", "lease acquire bob alt/free")
    saw("bob edits a free file", code(at.fos("bob", "edit bob alt/free 'by bob'")))
    at.fos("bob", "lease release bob alt/free")
    os.link(at.workspace / "alt/free", at.workspace / "src/again")
    at.fos("ann", "lease acquire ann src/again")
    saw("bob takes that back, when ann has a lease on its other link", code(at.fos("bob", "undo --actor bob --agent bob")))
    saw("the files", files("src/file", "alt/link", "alt/free"))
    saw("ann edits the other link without a lease on that name", code(at.fos("ann", "edit ann alt/link 'by ann'")))
    at.fos("ann", "lease acquire ann alt/link")
    saw("ann edits it with one", code(at.fos("ann", "edit ann alt/link 'by ann'")))
    saw("then the two names have nothing in common", files("src/file", "alt/link"))
    if not at.fos("ann", "lease release ann src/again")["ok"]:
        raise ValueError("lease release ann src/again")
    saw("bob takes that back once ann releases the other link", code(at.fos("bob", "undo --actor bob --agent bob")))
    saw("the undone file and its link", files("alt/free", "src/again"))
    for command in ("fork b-free --actor bob", "fork-edit b-free bob alt/free 'by fork'"):
        if not at.fos("bob", command)["ok"]:
            raise ValueError(command)
    saw("bob promotes a fork that changes a free file", code(at.fos("bob", "promote b-free --actor bob")))
    saw("the promoted free file", files("alt/free", "src/again"))


def one_sender(at, saw):
    def known(events):
        return [[event["event_seq"], event["sender"], name] for event, name in zip(events, at.names(events))]

    def named_ok(reply, name):
        if reply.get("ok"):
            with at.lock:
                at.letters[reply["data"]["message_id"]] = name
        return code(reply)

    def sent(reply, name):
        if reply.get("ok"):
            with at.lock:
                at.letters[reply["data"]["message_id"]] = name
            return [code(reply), reply["data"]["replayed"]]
        return [code(reply), None]

    letter = {"recipient": "carol", "subject": "s", "body": "b"}
    saw("ann names another sender on the socket", [
        code(at.ask("ann", "mail.send", **letter, idempotency_key=f"forged-{name}", **{name: value})) for name, value in FORGED.items()])
    saw("the same call on the socket without the forged field",
        named_ok(at.ask("ann", "mail.send", **letter, idempotency_key="clean-socket"), "socket"))
    tools = clients.Gateway(at.binary, at.profile, "ann", at.secret("ann"))
    try:
        saw("ann names another sender in a tool", [
            code(tools.tool(f"tool-{name}", "fos_mail_send", {**letter, "idempotency_key": f"tool-{name}", name: value}))
            for name, value in FORGED.items()])
        saw("the same call in a tool without the forged field",
            named_ok(tools.tool("tool-clean", "fos_mail_send", {**letter, "idempotency_key": "tool-clean"}), "tool"))
        old = {"to": ["carol"], "subject": "s", "body_md": "b"}
        saw("ann gives another sender to the old tool send_message", code(tools.tool("old-1", "send_message", {**old, "sender_name": "bob"})))
        saw("ann gives her own name to it", named_ok(tools.tool("old-2", "send_message", {**old, "sender_name": "ann"}), "old tool"))
    finally:
        tools.close()
    at.introduce("bob")
    as_bob = {**at.frame("bob", "as-bob", "mail.send", {**letter, "idempotency_key": "as-bob"}), "session": at.secret("ann")}
    saw("somebody uses the session of ann as bob", code(json.loads(at.send(as_bob))))
    saw("the letters of carol", known(at.came("carol")))

    def send(name):
        return f"mail send bob {name} --body hello --idem {name} --actor ann"

    saw("ann sends a letter", sent(at.fos("ann", send("one")), "one"))
    saw("the same call again", sent(at.fos("ann", send("one")), "one"))
    at.relay.lose = True
    saw("the reply to the next letter is lost", clients.run_fos(at.shell, at.sock, f"fos {send('two')} --json").returncode)
    saw("that call again", sent(at.fos("ann", send("two")), "two"))
    saw("the letters of bob", known(at.came("bob")))

    # Two senders (`ann` and `carol`, both already registered) write to `erin` concurrently.
    barrier = threading.Barrier(2)

    def burst(sender, prefix):
        barrier.wait(timeout=10)
        out = []
        for n in range(1, 5):
            tag = f"{prefix}{n}"
            reply = at.request(
                sender, f"concurrent-{tag}", "mail.send",
                recipient="erin", idempotency_key=f"concurrent-{tag}", subject=tag, body=f"from {sender} {n}",
            )
            out.append(sent(reply, tag))
        return out

    with ThreadPoolExecutor(2) as senders:
        ann_sent = senders.submit(burst, "ann", "a")
        carol_sent = senders.submit(burst, "carol", "c")
        both_ok = ann_sent.result() + carol_sent.result()
    saw("ann and carol write to erin at the same time", both_ok)
    erin_events = at.came("erin")
    erin_inbox = at.fos("erin", "mail inbox --actor erin")["data"]["messages"]
    saw("erin gets every letter once in one order, keeping each sender's order", {
        "seqs": [event["event_seq"] for event in erin_events],
        "ann": [at.letters.get(event["message_id"], event["message_id"]) for event in erin_events if event["sender"] == "ann"],
        "carol": [at.letters.get(event["message_id"], event["message_id"]) for event in erin_events if event["sender"] == "carol"],
        "others": [event["sender"] for event in erin_events if event["sender"] not in ("ann", "carol")],
        "same_as_inbox": [
            [event["event_seq"], event["sender"], event["message_id"]] for event in erin_events
        ] == [
            [msg["event_seq"], msg["sender"], msg["message_id"]] for msg in erin_inbox
        ],
    })


def the_cursor(at, saw):
    ids = {name: letter for letter, name in at.letters.items()}

    def inbox():
        return at.names(at.fos("bob", "mail inbox --actor bob")["data"]["messages"])

    def acknowledged(name):
        return at.fos("bob", f"mail ack {ids[name]} --actor bob")["data"]["acked_cursor"]

    at.again()
    saw("bob after the server was killed", inbox())
    saw("bob after the first letter", at.names(at.came("bob", after=1)))
    saw("bob acknowledges the first", acknowledged("one"))
    at.again()
    saw("bob after the server was killed again", inbox())
    saw("bob acknowledges the first again", acknowledged("one"))
    saw("carol acknowledges the second", code(at.fos("carol", f"mail ack {ids['two']} --actor carol")))
    saw("bob acknowledges the second", acknowledged("two"))
    saw("the inbox of bob", inbox())
    saw("all that ever came", at.names(at.came("bob")))
    saw("the lease that ann took before all that",
        at.ask("bob", "lease.check", paths=["src/file"])["data"]["entries"][0]["status"])


def the_reason(at, saw):
    saw("ann leases a file and says why", code(at.fos("ann", f"lease acquire ann src/why --reason {REASON}")))
    refused = at.fos("bob", "lease acquire bob src/why")
    saw("bob wants it", code(refused))
    saw("what bob is told", sorted(refused["error"]["evidence"]))
    at.ask("bob", "lease.acquire", path="src", idempotency_key="why")
    for who in ("bob", "carol"):
        at.ask(who, "lease.check", paths=["src/why"])
        at.ask(who, "workspace.situation")
    saw("the log has the reason", REASON in json.dumps(at.chain()[0]))

    def listed(who):
        leases = at.ask(who, "workspace.lease.list")["data"]["leases"]
        [reason] = [lease["reason"] for lease in leases if hst02.chosen(lease["path"]) == "src/why"]
        return reason

    own = listed("ann")
    saw("the list of leases gives it to ann", [own["state"], own["value"]["origin"], hst02.chosen(own) == REASON])
    saw("what the list says to bob", listed("bob")["state"])
    saw("a refusal, a check, the list or the situation tells it to bob or carol",
        any(REASON in text for who in ("bob", "carol") for text in at.told[who]))


def the_plane(at, saw):
    def level(takes_part):
        frame = {**at.frame("ann", f"level-{takes_part}", "plane.confinement", {}), "tool_participating": takes_part}
        reply = json.loads(at.send(frame))
        return [reply["data"]["achieved_level"], reply["meta"]["posture"], reply["data"]["kernel_fencing"], reply["meta"]["embedding"]]

    saw("the level of an agent whose tools take part", level(True))
    saw("the level of one who only watches", level(False))
    saw("somebody claims KERNEL_ENFORCED", code(at.ask("ann", "workspace.situation", claim_posture="KERNEL_ENFORCED")))
    records, breaks = at.chain()
    saw("breaks in the chain of the log", breaks)
    letters = [(r["principal"], r["payload"]["recipient"], r["payload"]["message_id"]) for r in records if r["kind"] == "MailDeliver"]
    saw("letters in the log", sorted(list(letter[:2]) for letter in letters))
    saw("bob, carol and erin see just their own in log order", [
        [(event["sender"], who, event["message_id"]) for event in at.came(who)] == [letter for letter in letters if letter[1] == who]
        for who in ("bob", "carol", "erin")])
    saw("dave, who got none, sees", len(at.came("dave")))
    refused = [r["payload"]["path"] for r in records if r["kind"] == "LeaseConflict" and r["principal"] == "bob"]
    saw("leases that bob was refused, in the log", [path for path in refused if path != "SRC/FILE"])


PLAYS = {"fos-fz7l": second_names, "fos-s37n": one_sender, "fos-iucp": the_cursor, "fos-rf41": the_reason, "fos-808v": the_plane}


def attempt(shell, binary, root, fault=None):
    """The scenario once, from nothing: a row for each step of `EXPECTED`, in their order."""
    unit_of_fault, change = FAULTS.get(fault, (None, None))
    root.mkdir()
    at, rows = Scene(shell, binary, root), []
    try:
        for unit, play in PLAYS.items():
            left, since = dict(EXPECTED[unit]), time.monotonic()

            def saw(step, observed, unit=unit, left=left):
                nonlocal since
                expected, now = left.pop(step), time.monotonic()  # a step that nobody expects, or that comes twice, ends the unit
                rows.append({"unit": unit, "step": step, "status": "passed" if observed == expected else "failed",
                             "expected": expected, "observed": observed, "elapsed_ms": round((now - since) * 1000)})
                since = now

            at.relay.fault = change if unit == unit_of_fault else None
            stopped = None
            try:
                play(at, saw)
            except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as why:
                stopped = repr(why)
            rest = [(step, "did-not-run", expected) for step, expected in left.items()]
            if stopped and not rest:
                rest = [("after the last step", "failed", None)]
            rows += [{"unit": unit, "step": step, "status": status, "expected": expected,
                      "observed": stopped or "the unit ended before this step", "elapsed_ms": 0} for step, status, expected in rest]
    finally:
        at.close()
    return rows


def redacted(text, top):
    """Without the reason and without the secrets of the sessions, which are in the files of the shells."""
    kept = [file.read_text().strip() for file in (top / "sessions").rglob("*") if file.is_file()]
    secrets = [secret for secret in kept if secret.startswith("fos-session-")]
    if any(kept) and not secrets:
        return "the sessions have files but no secret that this script knows, so nothing is shown"
    for secret in (REASON, *secrets):
        text = text.replace(secret, "[redacted]")
    return text


def main():
    parser = argparse.ArgumentParser(description="Mail and leases of the hosted plane, end to end")
    parser.add_argument("--fos-sh", type=Path, required=True)
    parser.add_argument("--hosted-plane", type=Path, required=True)
    args = parser.parse_args()
    programs = {"fos-sh": args.fos_sh.resolve(), "hosted-plane": args.hosted_plane.resolve()}
    missing = [name for name, file in programs.items() if not file.is_file()]
    if missing:
        print(json.dumps({"status": "did-not-run", "missing": missing}))
        return 2
    # The path of a socket has to be short (103 bytes on macOS).
    with tempfile.TemporaryDirectory(prefix="fos-agt06-", dir="/tmp") as top:
        top = Path(top).resolve()
        os.environ["FOS_SESSION_DIR"] = str(top / "sessions")
        # What this script and the programs write to stderr waits in a file, because it goes out redacted as well.
        own = os.dup(2)
        with (top / "stderr").open("w+") as errors:
            os.dup2(errors.fileno(), 2)
            good, lines = False, []
            try:
                good = whole_run(programs, top, lines)
            except Exception:  # noqa: BLE001 - its text goes out redacted
                traceback.print_exc()
            finally:
                sys.stderr.flush()
                os.dup2(own, 2)
            print(redacted("\n".join(lines), top))
            print(redacted((top / "stderr").read_text(errors="replace"), top), end="", file=sys.stderr)
    return 0 if good else 1


def whole_run(programs, top, lines):
    run, shell, binary = str(uuid.uuid4()), programs["fos-sh"], programs["hosted-plane"]
    gate = (ROOT / "scripts/landing_gate.py").read_text()
    unnamed = [name for names in TESTS.values() for name in names if f'{name}"' not in gate]
    plays = [None, None, *FAULTS]
    with ThreadPoolExecutor(4) as pool:
        done = list(pool.map(lambda n: attempt(shell, binary, top / str(n), plays[n]), range(len(plays))))
    counts, first = {"passed": 0, "failed": 0, "did-not-run": 0}, None
    for number, rows in enumerate(done[:2], 1):
        for order, row in enumerate(rows, 1):
            row = {"run": run, "attempt": number, "order": order, **row}
            counts[row["status"]] += 1
            first = first or (row if row["status"] != "passed" else None)
            lines.append(json.dumps(row))
    faults = {}
    for fault, rows in zip(FAULTS, done[2:]):
        hit = [row for row in rows if row["status"] != "passed"]
        seen = {row["unit"] for row in hit} == {FAULTS[fault][0]} and hit[0]["status"] == "failed"
        faults[fault] = hit[0]["step"] if seen else "not seen as it should be"
        if not seen:
            first = first or {"fault": fault, "hit": hit[:3]}
    expected = 2 * sum(map(len, EXPECTED.values()))
    good = counts["passed"] == expected and first is None and not unnamed
    lines.append(json.dumps({
        "run": run, "status": "passed" if good else "failed", "embedding": "Hosted", "target": f"{platform.machine()}/{hst02.host_os()}",
        "disk_ignores_case": (top / "0/w/SRC").exists(),
        "programs": {name: clients.file_sha256(file) for name, file in programs.items()},
        "fixture": hashlib.sha256(json.dumps(EXPECTED).encode()).hexdigest(),
        "expected": expected, **counts, "faults_seen": faults, "tests": TESTS, "tests_not_in_the_gate": unnamed,
        "first_divergence": first,
        "replay": "python3 -IB scripts/test_agt06_hosted_e2e.py --fos-sh FILE --hosted-plane FILE"}))
    return good


if __name__ == "__main__":
    sys.exit(main())
