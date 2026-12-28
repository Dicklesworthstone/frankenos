"""Boot the RUN.01 guest terminal or check a live session with --tour or --storage-tour."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import secrets
import select
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import test_frm02_e2e as frame
import test_rel01_e2e as rel

PROMPT = b"fos> "
BANNER = b"   F R A N K E N O S"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def color(text, code):
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb":
        return f"\033[{code}m{text}\033[0m"
    return text


def display(text):
    """Keep raw ASCII on disk and in pipes. Style only the user's terminal."""
    if not sys.stdout.isatty():
        print(text, end="")
        return
    columns = shutil.get_terminal_size().columns
    pending = ""
    for line in text.splitlines():
        if line.startswith("     ") and "=" in line:
            key, _, value = line.strip().partition("=")
            cell = color(f"   {key:<22} ", "2") + value
            if pending:
                print(pending + cell)
                pending = ""
            elif columns >= 88 and len(key) <= 22 and len(value) <= 16:
                pending = cell + " " * (18 - len(value))
            else:
                print(cell)
            continue
        if pending:
            print(pending)
            pending = ""
        if line.startswith("   F R A"):
            print("\n" + color(line[:len(BANNER)], "1;36") + color(line[len(BANNER):], "2"))
        elif line.startswith("   ---"):
            print(color(line, "2;36"))
        elif line.lstrip().startswith(("WORK ", "SERVICE ", "JOBS ", "HISTORY ", "FILES ")):
            category, _, commands = line.strip().partition(" ")
            print(color(f"   {category:<10}", "1;36") + commands.strip())
        elif line.startswith(("   SHELL", "   SESSION", "   MCP", "   WARDEN")):
            print(color(line, "1;36"))
        elif line.startswith("   seq="):
            fields = line.split()
            print(color(f"   #{fields[0][4:]:<4}", "36") + " ".join(fields[1:-1]) +
                  color(" " + fields[-1], "2"))
        elif line.startswith("   error"):
            print(color(line, "1;31"))
        elif line.startswith(("   reaped", "   cancel", "   stop", "   closed")):
            print(color(line, "1;33"))
        elif "ready=true" in line or "exit=0" in line:
            print(color(line, "1;32"))
        else:
            print(line)
    if pending:
        print(pending)


def argv_for(guest, event, serial, variables):
    image = guest.image
    require(not any(ch in str(image) for ch in ",\r\n"), "unsupported scratch path")
    return [
        guest.qemu, "-machine", guest.machine, "-cpu", guest.cpu, "-m", "128M",
        "-display", "none", "-serial", f"file:{serial}", "-monitor", "none", "-no-reboot",
        *frame.vector_args(), *frame.nic_args(event["attempt"]),
        "-device", "virtio-serial-pci,id=vs0",
        "-chardev", "stdio,id=vcon0,signal=off", "-device", frame.CONSOLE_DEVICE,
        "-drive", f"if=pflash,format=raw,readonly=on,file={guest.firmware}",
        *variables,
        "-drive", f"if=virtio,format=raw,file={image}",
    ]


def receive(proc, transcript, limit, *, initial=False, final=False):
    """Exactly one command in flight. A quiet guest is never a completed command."""
    until = time.monotonic() + (limit if initial else limit / 2)
    buf = bytearray()
    while final or not buf.endswith(b"\n" + PROMPT):
        wait = until - time.monotonic()
        if wait <= 0 or not select.select([proc.stdout], [], [], wait)[0]:
            raise TimeoutError("guest did not exit in time" if final else "no guest prompt before deadline")
        block = os.read(proc.stdout.fileno(), 4096)
        if not block:
            require(final, "guest stopped before prompt")
            break
        transcript.write(block)
        transcript.flush()
        buf.extend(block)
        require(len(buf) <= 65536, "oversized console response")
        require(not final or (not buf.startswith(PROMPT) and b"\n" + PROMPT not in buf),
                "guest returned to prompt instead of shutting down")
    if initial:
        require(buf.count(BANNER) == 1, "missing guest banner")
        banner_at = buf.index(BANNER)
        require(PROMPT not in buf[:banner_at], "prompt before guest banner")
        buf = buf[banner_at:]
    if not final:
        buf = buf[:-len(PROMPT)]
    require(not buf.startswith(PROMPT) and b"\n" + PROMPT not in buf, "extra guest prompt")
    require(all(b in (9, 10) or 32 <= b <= 126 for b in buf), "non-text guest response")
    text = buf.decode("ascii")
    display(text)
    return text


def tour(challenge):
    return ["inspect", f"run primes {challenge}", "run file", "start", f"ping {challenge}",
            "restart", "ping 42", "tree", "inspect", "cancel", "ping 7", "stop", "inspect",
            "witness", "atlas", "atlas 2", "witness atlas_query", "quit"]


def interact(proc, transcript, commands, trace, limit):
    receive(proc, transcript, limit, initial=True)
    steps = iter(commands) if commands is not None else None
    if steps is None and sys.stdin.isatty():
        try:
            import readline
            readline.set_auto_history(True)
        except ImportError:
            pass
        print(color("\n   Try start, ping 42, restart, tree, inspect, cancel, witness.", "2"))
    while True:
        prompt = color("fos", "1;36") + color("> ", "36")
        if steps is None:
            try:
                command = input(prompt)
            except (EOFError, KeyboardInterrupt):
                print()
                command = "quit"
            if len(command) > 96 or not command.isascii() or not command.isprintable():
                print("Use at most 96 printable ASCII characters.")
                continue
            command = command.strip()
            if not command:
                continue
        else:
            command = next(steps, None)
            require(command is not None, "command list ended before shutdown")
            require(len(command) <= 96 and command.isascii() and command.isprintable(),
                    "invalid scripted command")
            command = command.strip()
            require(bool(command), "empty scripted command")
            print(prompt + color(command, "1"), flush=True)
        proc.stdin.write(command.encode("ascii") + b"\n")
        proc.stdin.flush()
        final = command in ("quit", "reboot")
        text = receive(proc, transcript, limit, final=final)
        if steps is not None:
            trace.append((command, text))
        if final:
            action = "reboot" if command == "reboot" else "closed"
            require(text.endswith(f"   {action} jobs=0\n") and text.splitlines()[-1:] == [f"   {action} jobs=0"],
                    "shutdown not observed")
            return command == "reboot"


def check_exit(serial, event, guest):
    arch, attempt = event["arch"], event["attempt"]
    stream = frame.lab06.serial_text(serial.read_bytes())
    verdict = frame.lab06.parse_and_judge_markers(stream, arch, attempt, frame_profile=True)
    require(verdict.get("verdict") == "passed", "boot markers incomplete or failed")
    rows = [line.strip() for line in stream.splitlines()]
    slots = [r for r in rows if r.startswith("FOS_SLOT:")]
    require(slots == [
        (f"FOS_SLOT:verified arch={arch} attempt={attempt} slot=1 generation=1 bootfs=1 file=1 "
         "authority=execute init=pinned ok"),
        f"FOS_SLOT:program arch={arch} attempt={attempt} path=bin/desk sha256={event['program_sha256']} ok",
    ], "unmatched guest slot or application")
    procs = [r for r in rows if r.startswith("FOS_PROC:")]
    problem = frame.loaded_divergence(procs, arch, attempt, "program", rel.program_facts(guest.linux))
    require(not problem, problem)
    event["exit"] = procs[0]
    ready = [r for r in rows if r.startswith("FOS_BOOT:ready ")]
    require(len(ready) == 1, "missing or duplicate ready marker")
    event["ready"] = ready[0]
    guest.verify_after()


def check_inspection(text, jobs, effects):
    prefix = ("   SHELL JOBS   reservations count worker buffers\n" +
              "".join(jobs) + f"   jobs={len(jobs)}\n")
    require(text.startswith(prefix) and text.endswith("\n"), "wrong job census or live reservations")
    expected = {
        "session": {"session_id": "1", "principal_id": "100", "exec_zone_id": "1000",
                    "budget_total": "10", "invariants": "ok"},
        "mcp": {"session_id": "1", "principal_id": "100", "core_tools": "101,102", "invariants": "ok"},
        "warden": {"mediation": "enforce", "policy_epoch": "1", "intent_log": "audit-volatile",
                   "net_uses_remaining": "32", "fs_uses_remaining": "unlimited", "denied": "0",
                   "undurable_denies": "0", "audit_degraded": "0", "audit_degraded_denies": "0"},
    }
    for key in ("decisions", "permits", "intents", "receipts", "observed"):
        expected["warden"][key] = str(effects)
    sections = {}
    fields = None
    for line in text[len(prefix):].splitlines():
        heading = re.fullmatch(r"   ([A-Z]+)   /proc/self/([a-z]+)", line)
        if heading:
            name = heading[2]
            require(heading[1] == name.upper() and name not in sections, "invalid inspection heading")
            sections[name] = fields = {}
            continue
        item = re.fullmatch(r"     ([a-z0-9_]+)=(\S+)", line)
        require(item and fields is not None and item[1] not in fields, "invalid or repeated live field")
        fields[item[1]] = item[2]
    require(list(sections) == list(expected), "missing or reordered inspection")
    for name, values in expected.items():
        for key, value in values.items():
            require(sections[name].get(key) == value, f"inconsistent live field {name}/{key}")


def check_atlas(answer, seq, snapshot=None):
    view, sep, query = answer.partition("   OK atlas ")
    projection = re.fullmatch(
        rf"   applied_seq={seq}\n   first_seq=1\n   history=complete\n"
        rf"   chain_hash=[0-9a-f]{{16}}\n   canonical_digest=([0-9a-f]{{16}})\n"
        rf"   replay_match=1\n   zone1_pub={seq}\n   zone1_all={seq}\n   zone2_sec=0\n"
        r"   mutation_refused=1\n   invariants=ok\n", view)
    require(projection and (snapshot is None or view == snapshot), "Atlas replay mismatch")
    require(sep and query == f"seq={seq} from=1 cut=2 history=complete scope=z1:l0 visible=2 scanned=2 "
            f"digest={projection[1]} replay=1\n", "wrong Atlas cut")


def live(label, generation, ids):
    n = len(ids)
    return (f"   {label} id={generation} ready=true pids={ids}\n"
            f"   stages={n}/2 links={n-1} reserved={4096*n}/8192 bytes\n")


def check_tour(trace, challenge, linux, sector):
    require([q for q, _ in trace] == tour(challenge), "missing or reordered command")
    rows = [answer for _, answer in trace]
    count = sum(all(n % d for d in range(2, math.isqrt(n) + 1)) for n in range(2, challenge + 1))
    app_pids = []
    for index, answer in [(1, f"primes through={challenge} count={count}"),
                          (2, f"file path=/data/bin/desk bytes={len(linux)} sum={sum(linux)}")]:
        match = re.fullmatch(r"   exec pid=([1-9]\d*) exit=0 " + re.escape(answer) + "\n", rows[index])
        require(match, "application result differs from independent calculation")
        app_pids.append(int(match[1]))
    def member(index, label, generation):
        stages = 1 if label == "service" else 2
        match = re.search(rf"   {label} id={generation} ready=true pids=\[(\d+(?:, \d+)*)\]\n"
                          rf"   stages={stages}/2 links={stages-1} reserved={4096*stages}/8192 bytes\n",
                          rows[index])
        require(match, "missing ready child")
        return [int(pid) for pid in match[1].split(", ")]

    old, new, pair = member(3, "service", 1), member(5, "service", 2), member(7, "tree", 3)
    pids = app_pids + old + new + pair
    require(len(old) == len(new) == 1 and len(pair) == 2 and len(set(pids)) == 6 and min(pids) > 0,
            "unexpected process identities")
    replacement = live("service", 2, new)
    require(rows[3] == live("service", 1, old) and rows[7] == live("tree", 3, pair),
            "contradictory launch")
    check_inspection(rows[0], [], 0)
    check_inspection(rows[8], [replacement, rows[7]], 4)
    check_inspection(rows[12], [], 6)
    for index, ids, label, generation in ((5, old, "stop", 1), (9, pair, "cancel", 3), (11, new, "stop", 2)):
        # The downstream reader can observe EOF before the cancellation reaches it.
        receipt = "".join(rf"   reaped pid={pid} " + (r"signal=9 code=-1" if i == 0 else
                          r"(?:signal=9 code=-1|signal=0 code=0)") + "\n" for i, pid in enumerate(ids))
        receipt += f"   {label} id={generation} refunded={4096*len(ids)} live=0 links=0 reserved=0\n"
        if index == 5:
            receipt += re.escape(replacement)
        require(re.fullmatch(receipt, rows[index]),
                "wrong wait status, identity, order or refund")
    for index, generation, n in ((4, 1, challenge), (6, 2, 42), (10, 2, 7)):
        require(rows[index] == f"   reply id/value={generation} {(n * 32) ^ generation} input={n}\n",
                "stale service reply")
    require(rows[17] == "   closed jobs=0\n", "missing clean exit")
    check_atlas(rows[15], 6, rows[14])
    # Compare the on-disk chain to the actual guest events, independent of procfs.
    expected = [(2, name) for name in ("service-1", "stop-1", "service-2", "tree-3", "cancel-3", "stop-2")]
    expected.append((14, "atlas:z1:l0"))
    history = disk_history(sector, expected)
    for index, lines in ((13, history[:6]), (16, history[6:])):
        require(rows[index] == witness_text(lines), "history differs from disk")


def witness_text(lines):
    return "".join(lines) + f"   witness matched={len(lines)} scope=retained\n"


def disk_history(sector, expected):
    require(len(sector) == 512 and 0 < len(expected) <= 7, "invalid Witness sector")
    require(sector[:64] == b"FOSWITS1" + (1).to_bytes(4, "little") + bytes(52), "wrong Witness header")
    history = []
    link = bytes(32)
    for seq, (kind, target) in enumerate(expected, 1):
        body = b"FOSWIT01" + seq.to_bytes(4, "little") + bytes([kind, 0, 1, 0]) + target.encode().ljust(16, b"\0")
        link = hashlib.sha256(link + body).digest()
        require(sector[64*seq:64*(seq+1)] == body + link, f"disk record {seq} differs")
        name = {1: "ext4_fsync", 2: "ext4_mkdir", 14: "atlas_query"}[kind]
        history.append(f"   seq={seq} kind={name} dec=ALLOW out=0 target={target} hash={link.hex()[:16]}\n")
    require(not any(sector[64*(len(expected)+1):]), "unexpected later Witness record")
    return history


def verify_tour(trace, challenge, linux, sector):
    """Exercise the judge against corruptions of this run, entirely in memory."""
    check_tour(trace, challenge, linux, sector)
    controls = []

    def reject(name, changed, block=sector):
        try:
            check_tour(changed, challenge, linux, block)
        except ValueError:
            controls.append(name)
            return
        raise ValueError(f"tour accepted {name}")

    reject("incomplete", trace[:-1])
    reject("out of order", trace[:1] + trace[1:3][::-1] + trace[3:])
    reject("damaged disk", trace, sector[:-1] + bytes([sector[-1] ^ 1]))
    for index, extra in ((3, "   reaped pid=7 signal=9 code=-1\n"),
                         (5, "   reaped pid=8 signal=9 code=-1\n"),
                         (7, "   reaped pid=9 signal=9 code=-1\n"),
                         (9, "   service id=9 ready=true pids=[99]\n"),
                         (11, "   service id=9 ready=true pids=[99]\n"),
                         (12, "   tree id=4 ready=true\n"),
                         (12, live("tree", 4, [88, 89])),
                         (17, "   service id=9 ready=true pids=[99]\n")):
        changed = trace.copy()
        q, answer = trace[index]
        changed[index] = q, answer + extra
        reject(f"contradictory {q} ({index})", changed)
        if index in (3, 7, 9, 12, 17):
            prefixed = trace.copy()
            prefixed[index] = q, extra + answer
            reject(f"prefixed contradictory {q} ({index})", prefixed)
    # Duplicate PID across service 1 and service 2 must fail even when text formats match.
    svc1 = re.search(r"pids=\[(\d+)\]", trace[3][1])
    svc2 = re.search(r"pids=\[(\d+)\]", trace[5][1])
    if svc1 and svc2 and svc1[1] != svc2[1]:
        dup_pid = trace.copy()
        for idx in (5, 8, 11):
            q, answer = dup_pid[idx]
            dup_pid[idx] = q, answer.replace(svc2[1], svc1[1])
        reject("reused service pid", dup_pid)
    for name, index, old, new in (
            ("wrong calculation", 1, "count=", "count=9"),
            ("wrong file", 2, "bytes=", "bytes=9"),
            ("unobserved stop", 5, "reaped", "missing"),
            ("stale reply", 6, "id/value=2", "id/value=1"),
            ("wrong grant", 8, "fs_uses_remaining=unlimited", "fs_uses_remaining=60"),
            ("missing receipt", 8, "receipts=4", "receipts=3"),
            ("missing refund", 9, "8192", "4096"),
            ("wrong effect", 13, "ext4_mkdir", "ext4_unlink"),
            ("conflicting replay", 14, "replay_match=1", "replay_match=1\n   replay_match=0"),
            ("wrong cut", 15, "visible=2", "visible=3"),
            ("absent query", 16, "atlas_query", "unknown")):
        changed = trace.copy()
        q, answer = trace[index]
        changed[index] = q, answer.replace(old, new, 1)
        reject(name, changed)
    return controls


def boot(guest, variables, event, commands):
    root = guest.image.parent
    boots = event["boots"]
    number = len(boots) + 1
    suffix = "" if number == 1 else f"-{number}"
    serial = root / f"serial{suffix}.log"
    argv = argv_for(guest, event, serial, variables)
    before = hashlib.sha256(guest.image.read_bytes()).hexdigest()
    require(before == (boots[-1]["after"] if boots else event["before_sha256"]),
            "disk changed between preparation and boot")
    record = {"before": before, "serial": serial.name, "console": f"console{suffix}.log"}
    boots.append(record)
    trace = []
    if commands is not None:
        record["steps"] = trace
    print(color(f"   Booting FrankenOS   /   {event['arch']}   /   QEMU   /   boot {number}", "1;36"),
          flush=True)
    with (root / record["console"]).open("xb") as output, (root / f"qemu{suffix}.log").open("xb") as errors:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
        try:
            reboot = interact(proc, output, commands, trace, event["timeout"])
            require(proc.wait(timeout=15) == 0, "QEMU failed")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            proc.stdin.close()
            proc.stdout.close()
    check_exit(serial, event, guest)
    record.update(after=hashlib.sha256(guest.image.read_bytes()).hexdigest(),
                  ready=event["ready"], exit=event["exit"], reboot=reboot)
    return reboot


def note_offset(volume, name, data):
    """Read only the one-group, inline extent layout built by rel.ext4_volume."""
    size = 4096
    require(len(volume) >= 13 * size and volume[1080:1082] == b"\x53\xef" and
            struct.unpack_from("<I", volume, size + 8) == (4,), "unexpected DATA layout")

    def extent(number, kind, length):
        require(1 <= number <= 128, "invalid DATA inode")
        inode = 4 * size + (number - 1) * 256
        mode, actual = struct.unpack_from("<H2xI", volume, inode)
        require(mode >> 12 == kind and actual == length and not any(volume[inode+108:inode+112]),
                "wrong DATA inode type or size")
        *header, block = struct.unpack_from("<HHHHIIHHI", volume, inode + 40)
        require(header == [0xF30A, 1, 4, 0, 0, 0, 1, 0] and 12 <= block < len(volume) // size,
                "invalid DATA extent")
        return block * size

    pos = extent(2, 4, size)
    end = pos + size
    entries = []
    while pos < end:
        require(end - pos >= 8, "truncated DATA entry")
        ino, span, count, kind = struct.unpack_from("<IHBB", volume, pos)
        require(span >= 8 + count and span % 4 == 0 and pos + span <= end, "invalid DATA directory")
        if ino != 0 and volume[pos+8:pos+8+count] == name.encode("ascii"):
            require(kind == 1, "expected a regular note")
            entries.append(ino)
        pos += span
    require(len(entries) == 1, "missing or duplicate note")
    start = extent(entries[0], 8, len(data))
    require(volume[start:start+len(data)] == data, "wrong note bytes on disk")
    return start


def storage_commands(name, text):
    return ([f"save {name} {text}", f"cat {name}", "start", "reboot"],
            ["ls", f"save {name} replaced", f"cat {name}", f"wc {name}", "witness", "atlas 2",
             "start", "ping 42", "stop", "witness", "quit"])


def check_storage(trace, generation, name, text, volume, sector):
    require([q for q, _ in trace] == storage_commands(name, text)[generation-1], "wrong storage steps")
    rows = [answer for _, answer in trace]
    data = (text + "\n").encode("ascii")
    target = "note-" + name
    start = note_offset(volume, target, data)
    expected = [(1, target), (2, "service-1"), (2, "stop-1")]
    if generation == 2:
        expected.extend([(14, "atlas:z1:l0"), (2, "service-2"), (2, "stop-2")])
    history = disk_history(sector, expected)
    launch, stop = (2, 3) if generation == 1 else (6, 8)
    child = re.search(r"pids=\[([1-9]\d*)\]", rows[launch])
    require(child and rows[launch] == live("service", generation, [int(child[1])]), "wrong service generation")
    drained = (f"   reaped pid={child[1]} signal=9 code=-1\n"
               f"   stop id={generation} refunded=4096 live=0 links=0 reserved=0\n")
    require(rows[stop] == drained + ("   reboot jobs=0\n" if generation == 1 else ""), "incomplete drain")
    if generation == 1:
        require(rows[0] == f"   saved name={name} bytes={len(data)} synced=1 readback=1\n" and
                rows[1] == f"   {text}\n", "save or initial read failed")
    else:
        require(rows[0] == f"   {name}\n   notes=1\n", "wrong recovered inventory")
        require(rows[1] == "   error: File exists (os error 17)\n", "duplicate save not refused")
        require(rows[2] == f"   {text}\n", "note changed on restart")
        count = f"wc name={name} lines=1 words={len(data.split())} bytes={len(data)}"
        worker = re.fullmatch(r"   exec pid=([1-9]\d*) exit=0 " + re.escape(count) + "\n", rows[3])
        require(worker and worker[1] != child[1], "wrong wc process or result")
        require(rows[4] == witness_text(history[:3]) and rows[9] == witness_text(history),
                "recovered history differs from disk")
        check_atlas(rows[5], 3)
        require(rows[7] == "   reply id/value=2 1346 input=42\n", "stale service reply")
        require(rows[10] == "   closed jobs=0\n", "missing clean exit")
    return start


def storage_tour(guest, variables, event):
    name = "n" + secrets.token_hex(4)
    text = "FrankenOS  wrote " + secrets.token_hex(8)
    first, length, _ = frame.data_volume(guest.before)
    journal = rel.partition_start(guest.before, "WITNESS") + 512
    controls = event["rejected_controls"] = []
    for generation, commands in enumerate(storage_commands(name, text), 1):
        require(boot(guest, variables, event, commands) == (generation == 1), "wrong restart boundary")
        record = event["boots"][-1]
        disk = guest.image.read_bytes()
        require(hashlib.sha256(disk).hexdigest() == record["after"], "disk changed after shutdown")
        volume = disk[(first+8)*512:(first+length)*512]
        sector = disk[journal:journal+512]
        trace = record["steps"]
        start = check_storage(trace, generation, name, text, volume, sector)
        # Change copies in memory. Neither boot is allowed to repair the other's disk.
        bad = bytearray(volume)
        bad[start] ^= 1
        cases = [("changed DATA", trace, bad, sector), ("lost Witness", trace, volume, sector[:192] + bytes(320))]
        edits = ([(0, "synced=1", "synced=0"), (3, "reaped", "missing")] if generation == 1 else
                 [(1, "error", "saved"), (2, text, "replaced"), (3, "words=3", "words=4"),
                  (4, "ext4_fsync", "lost"), (5, "seq=3", "seq=1"), (6, "id=2", "id=1")])
        for index, old, new in edits:
            changed = trace.copy()
            command, answer = changed[index]
            changed[index] = command, answer.replace(old, new, 1)
            cases.append((command.split()[0], changed, volume, sector))
        for label, steps, files, log in cases:
            try:
                check_storage(steps, generation, name, text, files, log)
            except ValueError:
                controls.append(f"boot {generation} {label}")
            else:
                raise ValueError(f"storage tour accepted {label}")
    print(color(f"   Verified two boots, one note, 6 Witness records and {len(controls)} negative controls.",
                "1;32"))


LOG_BLOCKS = 63
LOG_TEXT = 3072
KINDS = {1: "ext4_fsync", 2: "ext4_mkdir", 7: "policy_deny", 10: "label_raise", 14: "atlas_query"}


def read_log(log):
    """The records that a log holds, by number, read from its blocks alone. The blocks are a ring. The
    head of each has the number of its first record and the hash of what came before."""
    require(len(log) == LOG_BLOCKS * 512, "wrong Witness size")
    found, before = {}, {}
    for index in range(LOG_BLOCKS):
        block = log[index*512:(index+1)*512]
        if not any(block):
            continue
        first, link = int.from_bytes(block[8:12], "little"), block[32:64]
        require(block[:8] == b"FOSWITS1" and not any(block[12:32]) and first % 7 == 1 and
                first // 7 % LOG_BLOCKS == index, f"wrong head in Witness block {index}")
        require(first not in before, f"duplicate Witness block {index}")
        before[first] = link
        for place in range(1, 8):
            record = block[place*64:(place+1)*64]
            if not any(record):
                require(not any(block[place*64:]), f"a gap in Witness block {index}")
                break
            magic, number, kind, decision, outcome, target = struct.unpack("<8sIHBB16s", record[:32])
            link = hashlib.sha256(link + record[:32]).digest()
            require(magic == b"FOSWIT01" and number == first + place - 1 and record[32:] == link,
                    f"Witness record {first + place - 1} is damaged")
            found[number] = (kind, decision, outcome, target.rstrip(b"\0")), link
        require(first in found, f"empty Witness block {index}")
    require(found, "empty Witness log")
    require(sorted(found) == list(range(min(found), max(found) + 1)), "the Witness lacks a record")
    for first, link in before.items():
        require(first != 1 or link == bytes(32), "non-zero genesis Witness hash")
        require(first == min(found) or link == found[first-1][1], "the Witness blocks do not join")
    return found


class Past:
    """What the guest must say of its past, worked out from every record there ever was. The guest
    keeps the records that the ring has, and shows the newest of them that fit its text."""

    def __init__(self, records):
        self.lines, self.scopes, self.records, self.link = [], [], [], bytes(32)
        for record in records:
            self.add(*record)

    def add(self, kind, decision, outcome, target):
        number = len(self.lines) + 1
        body = struct.pack("<8sIHBB16s", b"FOSWIT01", number, kind, decision, outcome, target)
        self.link = hashlib.sha256(self.link + body).digest()
        self.lines.append(f"seq={number} kind={KINDS[kind]} dec={('ALLOW', 'DENY')[decision-1]} out={outcome} "
                          f"target={target.decode('ascii')} hash={self.link.hex()[:16]}\n")
        self.records.append(((kind, decision, outcome, target), self.link))
        secret = decision == 2 or kind == 7 or target.startswith(b"conf=secret")
        self.scopes.append((2, 2) if secret else (1, int(kind == 10)))

    def limits(self):
        """The oldest record in the ring, and the oldest that the text would show of a whole log."""
        ring = max(0, (len(self.lines) - 1) // 7 + 1 - LOG_BLOCKS) * 7 + 1
        text, room = len(self.lines) + 1, LOG_TEXT
        while text > 1 and len(self.lines[text-2]) <= room:
            text -= 1
            room -= len(self.lines[text-1])
        return ring, text

    def seen(self, zone, label, cut):
        return sum(z == zone and own <= label for z, own in self.scopes[max(self.limits())-1:cut])

    def answer(self, cut):
        """The shell's answer to `atlas CUT`, with a # for each digit of a hash."""
        newest, first, digest = len(self.lines), max(self.limits()), "#" * 16
        history = "partial" if first > 1 else "complete"
        view = (f"   applied_seq={newest}\n   first_seq={first}\n   history={history}\n   chain_hash={digest}\n"
                f"   canonical_digest={digest}\n   replay_match=1\n   zone1_pub={self.seen(1, 0, newest)}\n"
                f"   zone1_all={self.seen(1, 2, newest)}\n   zone2_sec={self.seen(2, 2, newest)}\n"
                "   mutation_refused=1\n   invariants=ok\n")
        if cut > newest:
            return view + f"   error: record {newest} is the newest; ask for {first} to {newest}\n"
        if first > 1 and cut < first:
            return view + (f"   error: the log no longer holds the records before {first}, so Atlas cannot tell; "
                           f"ask for {first} to {newest}\n")
        seen = self.seen(1, 0, cut)
        self.add(14, 1, 0, b"atlas:z1:l0")
        return view + (f"   OK atlas seq={newest} from={first} cut={cut} history={history} scope=z1:l0 "
                       f"visible={seen} scanned={seen} digest={digest} replay=1\n")

    def witness(self):
        shown = [f"   {line}" for line in self.lines[max(self.limits())-1:]]
        return "".join(shown) + f"   witness matched={len(shown)} scope=retained\n"


def history_steps(past, note, text):
    """The commands of one boot, with the answers that `past` gives. It goes on with each."""
    steps = []

    def ask(cut):
        steps.append((f"atlas {cut}", past.answer(cut)))

    if note:
        steps.append((f"save {note} {text}",
                      f"   saved name={note} bytes={len(text) + 1} synced=1 readback=1\n"))
        past.add(1, 1, 0, b"note-" + note.encode("ascii"))
    ask(0)
    for step in (-2, -1, 0, 1):
        ask(max(0, max(past.limits()) + step))
    ask(len(past.lines))
    ask(len(past.lines) + 1)
    steps.append(("witness", past.witness()))
    steps.append(("reboot", "   reboot jobs=0\n") if note else ("quit", "   closed jobs=0\n"))
    return steps


def check_history(trace, steps, log, past):
    """Say the first thing in which the guest differs from what must be answered."""
    require([q for q, _ in trace] == [q for q, _ in steps], "missing or reordered command")
    views_by_state = {}
    for (query, got), (_, want) in zip(trace, steps):
        digests = re.findall(r"digest=([0-9a-f]{16})\b", got)
        masked = re.sub(r"(digest|chain_hash)=[0-9a-f]{16}\b", r"\1=" + "#" * 16, got)
        require(masked == want, f"wrong answer to {query}: {got!r}, not {want!r}")
        require(len(set(digests)) <= 1, f"{query} is not about the view it shows")
        seq_m = re.search(r"   applied_seq=(\d+)\n   first_seq=(\d+)\n", got)
        ch_m = re.search(r"   chain_hash=([0-9a-f]{16})\n   canonical_digest=([0-9a-f]{16})\n", got)
        if seq_m and ch_m:
            state = (int(seq_m[1]), int(seq_m[2]))
            pair = (ch_m[1], ch_m[2])
            prev = views_by_state.setdefault(state, pair)
            require(prev == pair, f"{query} contradicted earlier Atlas hashes for state {state}")
    held = read_log(log)
    first = past.limits()[0]
    want = dict(enumerate(past.records[first-1:], first))
    require(held == want, f"the disk holds {min(held)} to {max(held)}, not {first} to {len(past.records)}, "
                          "or another record")


def history_tour(guest, variables, event, count):
    """Ask about each side of the oldest record that is known, before and after a restart, on a log that
    had `count` records. Then damage one record that is left, and ask again."""
    records = []
    for number in range(1, count + 1):
        records.append([(7, 2, 0, b"port-%d" % number), (10, 1, 0, b"raise-%d" % number),
                        (2, 1, 0, b"conf=secret-%d" % number),
                        (2, 1, 0, b"d" * (1 + number % 16))][min(number % 5, 3)])
    disk = rel.audited(guest.before, tuple((k, d, o, t.ljust(16, b"\0")) for k, d, o, t in records))
    guest.image.write_bytes(disk)
    event.update(before_sha256=hashlib.sha256(disk).hexdigest(), records_before=count, scope="z1:l0")
    past, start = Past(records), rel.partition_start(disk, "WITNESS") + 512
    controls = event["rejected_controls"] = []
    kept = []
    for generation, note in enumerate(("n" + secrets.token_hex(4), None), 1):
        steps = history_steps(past, note, "FrankenOS " + secrets.token_hex(8))
        restarts = boot(guest, variables, event, [query for query, _ in steps])
        require(restarts == (generation == 1), "wrong restart boundary")
        event["boots"][-1].update(ring_first=past.limits()[0], text_first=past.limits()[1], newest=len(past.lines))
        disk = guest.image.read_bytes()
        log, trace = disk[start:start+LOG_BLOCKS*512], event["boots"][-1]["steps"]
        check_history(trace, steps, log, past)
        kept.append(past.limits())
        # Each change of a copy must be noticed. The first is what the guest said before `fos-z2sjt`.
        lost = next((i for i, (_, answer) in enumerate(steps) if "no longer holds" in answer), None)
        known = next(i for i, (_, answer) in enumerate(steps) if "OK atlas" in answer)
        edits = [("another count", known, "visible=", "visible=1"), ("another start", known, "from=", "from=1"),
                 ("another coverage", known, " history=", " history=in"), ("a lost line", -2, "   seq=", "   ")]
        if lost is not None:
            edits.append(("an empty past", lost, trace[lost][1][trace[lost][1].index("   error:"):],
                          "   OK atlas visible=0 scanned=0 replay=1\n"))
        cases = [("a damaged record", trace, log[:100] + bytes([log[100] ^ 1]) + log[101:]),
                 ("a lost block", trace, log[:-512*8] + bytes(512*8) if count > 440 else bytes(512) + log[512:])]
        for name, index, old, new in edits:
            changed = trace.copy()
            query, answer = changed[index]
            require(old in answer, f"nothing to change for {name}")
            changed[index] = query, answer.replace(old, new, 1)
            cases.append((name, changed, log))
        for name, changed, blocks in cases:
            try:
                check_history(changed, steps, blocks, past)
            except ValueError:
                controls.append(f"boot {generation}: {name}")
            else:
                raise ValueError(f"history tour accepted {name}")
    # The newest record is in every view. With one bit of it changed there is none.
    at = start + (len(past.lines) - 1) // 7 % LOG_BLOCKS * 512 + ((len(past.lines) - 1) % 7 + 1) * 64 + 16
    disk = disk[:at] + bytes([disk[at] ^ 1]) + disk[at+1:]
    guest.image.write_bytes(disk)
    event["boots"][-1].update(undamaged=event["boots"][-1]["after"], after=hashlib.sha256(disk).hexdigest())
    queries = [f"atlas {len(past.lines)}", "atlas 0", "witness"]
    require(not boot(guest, variables, event, [*queries, "quit"]), "unexpected reboot")
    for query, answer in event["boots"][-1]["steps"][:-1]:
        require(re.fullmatch(r"   error: [^\n]*\(os error 5\)\n", answer), f"{query} is told of a damaged log: {answer!r}")
    require(guest.image.read_bytes()[start:start+LOG_BLOCKS*512] == disk[start:start+LOG_BLOCKS*512],
            "the guest changed a damaged log")
    print(color(f"   Verified {count} records before, {len(past.lines)} after, known from {max(kept[-1])} "
                f"(ring {kept[-1][0]}, text {kept[-1][1]}), and {len(controls)} negative controls.", "1;32"))


def launch(args, event):
    for path in (args.bin, args.efi, args.program):
        if not path.is_file():
            raise FileNotFoundError(f"missing {path}")
    with args.program.open("rb") as executable:
        require(executable.read(4) == b"\x7fELF", "expected a Linux executable")
    event.update(case="dev-linux", attempt="desk-" + secrets.token_hex(6), boots=[],
                 builder_sha256=hashlib.sha256(args.bin.read_bytes()).hexdigest())
    guest = rel.prepare_guest(args.bin.resolve(), args.efi.read_bytes(), event, secrets.token_hex(16),
                              args.program.resolve(), launch=("bin/desk", ("console",)))
    # A snapshot-backed variable store is unchanged by each QEMU process.
    variables = frame.firmware_vars(args.arch, guest.firmware, guest.image, guest.selector)
    if args.tour:
        challenge = 1000 + secrets.randbelow(9000)
        require(not boot(guest, variables, event, tour(challenge)), "unexpected reboot")
        trace = event["steps"] = event["boots"][0]["steps"]
        start = rel.partition_start(guest.before, "WITNESS") + 512
        with guest.image.open("rb") as disk:
            disk.seek(start)
            sector = disk.read(512)
        event["rejected_controls"] = verify_tour(trace, challenge, guest.linux, sector)
        print(color(f"   Verified {len(trace)} commands, 7 Witness records and "
                    f"{len(event['rejected_controls'])} negative controls.", "1;32"))
    elif args.storage_tour:
        storage_tour(guest, variables, event)
    elif args.history_tour is not None:
        history_tour(guest, variables, event, args.history_tour)
    else:
        while boot(guest, variables, event, None):
            print(color("   Jobs drained. Starting a fresh VM on the same disk.", "1;32"))


def _build_witness_sector(expected):
    buf = bytearray(512)
    buf[:64] = b"FOSWITS1" + (1).to_bytes(4, "little") + bytes(52)
    link = bytes(32)
    for seq, (kind, target) in enumerate(expected, 1):
        body = (b"FOSWIT01" + seq.to_bytes(4, "little") + bytes([kind, 0, 1, 0]) +
                target.encode("ascii").ljust(16, b"\0"))
        link = hashlib.sha256(link + body).digest()
        buf[64 * seq:64 * (seq + 1)] = body + link
    return bytes(buf)


def _build_witness_ring(records):
    buf = bytearray(LOG_BLOCKS * 512)
    link = bytes(32)
    for idx, (kind, decision, outcome, target) in enumerate(records, 1):
        block_idx = ((idx - 1) // 7) % LOG_BLOCKS
        slot = (idx - 1) % 7
        base = block_idx * 512
        if slot == 0:
            buf[base:base + 512] = bytes(512)
            buf[base:base + 8] = b"FOSWITS1"
            buf[base + 8:base + 12] = idx.to_bytes(4, "little")
            buf[base + 32:base + 64] = link
        body = struct.pack("<8sIHBB16s", b"FOSWIT01", idx, kind, decision, outcome, target)
        link = hashlib.sha256(link + body).digest()
        off = base + (slot + 1) * 64
        buf[off:off + 64] = body + link
    return bytes(buf)


def _build_data_volume(name, data, *, tombstone_first=False):
    size = 4096
    vol = bytearray(16 * size)
    vol[1080:1082] = b"\x53\xef"
    struct.pack_into("<I", vol, size + 8, 4)

    def write_inode(ino, kind, length, block):
        off = 4 * size + (ino - 1) * 256
        struct.pack_into("<H2xI", vol, off, (kind << 12) | 0o644, length)
        struct.pack_into("<HHHHIIHHI", vol, off + 40, 0xF30A, 1, 4, 0, 0, 0, 1, 0, block)

    write_inode(2, 4, size, 12)
    write_inode(12, 8, len(data), 13)
    raw_name = name.encode("ascii")
    dir_pos = 12 * size
    if tombstone_first:
        rec_len = ((8 + len(raw_name) + 3) // 4) * 4
        struct.pack_into("<IHBB", vol, dir_pos, 0, rec_len, len(raw_name), 1)
        vol[dir_pos + 8:dir_pos + 8 + len(raw_name)] = raw_name
        dir_pos += rec_len
    rem = (12 * size + size) - dir_pos
    struct.pack_into("<IHBB", vol, dir_pos, 12, rem, len(raw_name), 1)
    vol[dir_pos + 8:dir_pos + 8 + len(raw_name)] = raw_name
    vol[13 * size:13 * size + len(data)] = data
    return bytes(vol)


def _sample_inspect(jobs, effects):
    return (
        "   SHELL JOBS   reservations count worker buffers\n"
        + "".join(jobs)
        + f"   jobs={len(jobs)}\n"
        + "   SESSION   /proc/self/session\n"
        + "     session_id=1\n     principal_id=100\n     exec_zone_id=1000\n"
        + "     budget_total=10\n     invariants=ok\n"
        + "   MCP   /proc/self/mcp\n"
        + "     session_id=1\n     principal_id=100\n     core_tools=101,102\n     invariants=ok\n"
        + "   WARDEN   /proc/self/warden\n"
        + "     mediation=enforce\n     policy_epoch=1\n     intent_log=audit-volatile\n"
        + f"     decisions={effects}\n     permits={effects}\n     intents={effects}\n"
        + f"     receipts={effects}\n     observed={effects}\n     denied=0\n"
        + "     undurable_denies=0\n     net_uses_remaining=32\n     fs_uses_remaining=unlimited\n"
        + "     audit_degraded=0\n     audit_degraded_denies=0\n"
    )


def _sample_atlas(seq, chain="1122334455667788", digest="aabbccddeeff0011", with_cut=False):
    view = (
        f"   applied_seq={seq}\n   first_seq=1\n   history=complete\n"
        f"   chain_hash={chain}\n   canonical_digest={digest}\n"
        f"   replay_match=1\n   zone1_pub={seq}\n   zone1_all={seq}\n   zone2_sec=0\n"
        "   mutation_refused=1\n   invariants=ok\n"
    )
    if not with_cut:
        return view
    return view + (f"   OK atlas seq={seq} from=1 cut=2 history=complete scope=z1:l0 "
                   f"visible=2 scanned=2 digest={digest} replay=1\n")


def _expect_reject(fn, label):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(f"self-test failed: accepted {label}")


def run_self_test():
    """Deterministic offline unit + negative-control checks for all guest_console judges."""
    import io
    import threading

    # 1. check_tour & verify_tour (including all 3 WhiteRiver replay contradictions).
    challenge = 1234
    linux = b"\x7fELF" + bytes(range(256)) * 4
    expected = [(2, name) for name in ("service-1", "stop-1", "service-2", "tree-3", "cancel-3", "stop-2")]
    expected.append((14, "atlas:z1:l0"))
    sector = _build_witness_sector(expected)
    history = disk_history(sector, expected)
    count = sum(all(n % d for d in range(2, math.isqrt(n) + 1)) for n in range(2, challenge + 1))
    svc1 = live("service", 1, [13])
    svc2 = live("service", 2, [14])
    tree3 = live("tree", 3, [15, 16])
    trace = [
        ("inspect", _sample_inspect([], 0)),
        (f"run primes {challenge}", f"   exec pid=11 exit=0 primes through={challenge} count={count}\n"),
        ("run file", f"   exec pid=12 exit=0 file path=/data/bin/desk bytes={len(linux)} sum={sum(linux)}\n"),
        ("start", svc1),
        (f"ping {challenge}", f"   reply id/value=1 {(challenge * 32) ^ 1} input={challenge}\n"),
        ("restart", f"   reaped pid=13 signal=9 code=-1\n   stop id=1 refunded=4096 live=0 links=0 reserved=0\n{svc2}"),
        ("ping 42", f"   reply id/value=2 {(42 * 32) ^ 2} input=42\n"),
        ("tree", tree3),
        ("inspect", _sample_inspect([svc2, tree3], 4)),
        (
            "cancel",
            (
                "   reaped pid=15 signal=9 code=-1\n   reaped pid=16 signal=0 code=0\n"
                "   cancel id=3 refunded=8192 live=0 links=0 reserved=0\n"
            ),
        ),
        ("ping 7", f"   reply id/value=2 {(7 * 32) ^ 2} input=7\n"),
        ("stop", "   reaped pid=14 signal=9 code=-1\n   stop id=2 refunded=4096 live=0 links=0 reserved=0\n"),
        ("inspect", _sample_inspect([], 6)),
        ("witness", witness_text(history[:6])),
        ("atlas", _sample_atlas(6)),
        ("atlas 2", _sample_atlas(6, with_cut=True)),
        ("witness atlas_query", witness_text(history[6:])),
        ("quit", "   closed jobs=0\n"),
    ]
    tour_controls = verify_tour(trace, challenge, linux, sector)
    require(len(tour_controls) >= 28, f"expected >=28 tour controls, got {len(tour_controls)}")
    # Explicitly check inspect with contradictory tree inserted before jobs=0 and bad audit_degraded_denies.
    bad_inspect_pre = trace.copy()
    bad_inspect_pre[12] = ("inspect", trace[12][1].replace("   jobs=0\n", f"{tree3}   jobs=0\n", 1))
    _expect_reject(lambda: check_tour(bad_inspect_pre, challenge, linux, sector), "tree before jobs=0")
    bad_degraded = trace.copy()
    bad_degraded[12] = ("inspect", trace[12][1].replace("audit_degraded_denies=0", "audit_degraded_denies=1", 1))
    _expect_reject(lambda: check_tour(bad_degraded, challenge, linux, sector), "audit_degraded_denies=1")

    # 2. check_storage & note_offset across two boots (fos-uqeza.9).
    note_name = "n1234abcd"
    note_text = "FrankenOS  wrote 0123456789abcdef"
    note_bytes = (note_text + "\n").encode("ascii")
    vol_clean = _build_data_volume("note-" + note_name, note_bytes)
    vol_tomb = _build_data_volume("note-" + note_name, note_bytes, tombstone_first=True)
    sec1 = _build_witness_sector([(1, "note-" + note_name), (2, "service-1"), (2, "stop-1")])
    sec2 = _build_witness_sector([
        (1, "note-" + note_name), (2, "service-1"), (2, "stop-1"),
        (14, "atlas:z1:l0"), (2, "service-2"), (2, "stop-2"),
    ])
    hist2 = disk_history(sec2, [
        (1, "note-" + note_name), (2, "service-1"), (2, "stop-1"),
        (14, "atlas:z1:l0"), (2, "service-2"), (2, "stop-2"),
    ])
    boot1_trace = [
        (f"save {note_name} {note_text}", f"   saved name={note_name} bytes={len(note_bytes)} synced=1 readback=1\n"),
        (f"cat {note_name}", f"   {note_text}\n"),
        ("start", live("service", 1, [21])),
        (
            "reboot",
            (
                "   reaped pid=21 signal=9 code=-1\n"
                "   stop id=1 refunded=4096 live=0 links=0 reserved=0\n   reboot jobs=0\n"
            ),
        ),
    ]
    boot2_trace = [
        ("ls", f"   {note_name}\n   notes=1\n"),
        (f"save {note_name} replaced", "   error: File exists (os error 17)\n"),
        (f"cat {note_name}", f"   {note_text}\n"),
        (f"wc {note_name}", f"   exec pid=31 exit=0 wc name={note_name} lines=1 words=3 bytes={len(note_bytes)}\n"),
        ("witness", witness_text(hist2[:3])),
        ("atlas 2", _sample_atlas(3, with_cut=True)),
        ("start", live("service", 2, [32])),
        ("ping 42", "   reply id/value=2 1346 input=42\n"),
        ("stop", "   reaped pid=32 signal=9 code=-1\n   stop id=2 refunded=4096 live=0 links=0 reserved=0\n"),
        ("witness", witness_text(hist2)),
        ("quit", "   closed jobs=0\n"),
    ]
    start1 = check_storage(boot1_trace, 1, note_name, note_text, vol_clean, sec1)
    require(note_offset(vol_tomb, "note-" + note_name, note_bytes) == start1, "tombstone dir entry broke note_offset")
    check_storage(boot2_trace, 2, note_name, note_text, vol_clean, sec2)
    tampered_vol = bytearray(vol_clean)
    tampered_vol[start1] ^= 1
    _expect_reject(lambda: check_storage(boot1_trace, 1, note_name, note_text, bytes(tampered_vol), sec1),
                   "tampered DATA byte")
    bad_dup_save = boot2_trace.copy()
    bad_dup_save[1] = (bad_dup_save[1][0], f"   saved name={note_name} bytes=9 synced=1 readback=1\n")
    _expect_reject(lambda: check_storage(bad_dup_save, 2, note_name, note_text, vol_clean, sec2),
                   "accepted duplicate save")
    bad_extra_boot1 = boot1_trace.copy()
    bad_extra_boot1[2] = ("start", boot1_trace[2][1] + "   reaped pid=21 signal=9 code=-1\n")
    _expect_reject(lambda: check_storage(bad_extra_boot1, 1, note_name, note_text, vol_clean, sec1),
                   "extra exit on storage boot 1 start")

    # 3. read_log & check_history (counts 0, 45, 441 + planted Witness & hash consistency defects).
    for count_before in (0, 45, 441):
        records = []
        for number in range(1, count_before + 1):
            records.append([(7, 2, 0, b"port-%d" % number), (10, 1, 0, b"raise-%d" % number),
                            (2, 1, 0, b"conf=secret-%d" % number),
                            (2, 1, 0, b"d" * (1 + number % 16))][min(number % 5, 3)])
        past = Past(records)
        steps = history_steps(past, "n00000001", "FrankenOS 12345678")
        # Materialize deterministic 16-hex hashes bound to applied_seq so valid traces pass.
        htrace = []
        for q, want in steps:
            seq_m = re.search(r"   applied_seq=(\d+)\n", want)
            seq_tag = f"{int(seq_m[1]):016x}" if seq_m else "0" * 16
            ch_tag = f"{(int(seq_m[1]) ^ 0x5a5a):016x}" if seq_m else "0" * 16
            rendered = want.replace("chain_hash=" + "#" * 16, "chain_hash=" + ch_tag)
            rendered = rendered.replace("digest=" + "#" * 16, "digest=" + seq_tag)
            htrace.append((q, rendered))
        ring = _build_witness_ring([r[0] for r in past.records])
        check_history(htrace, steps, ring, past)
        if count_before == 0:
            # Planted defect: empty Witness block header with valid prev-link must be rejected!
            empty_hdr = bytearray(ring)
            last_link = past.records[-1][1]
            nxt_idx = ((len(past.records) - 1) // 7 + 1) % LOG_BLOCKS
            nxt_first = ((len(past.records) - 1) // 7 + 1) * 7 + 1
            base = nxt_idx * 512
            empty_hdr[base:base + 8] = b"FOSWITS1"
            empty_hdr[base + 8:base + 12] = nxt_first.to_bytes(4, "little")
            empty_hdr[base + 32:base + 64] = last_link
            _expect_reject(lambda b=bytes(empty_hdr): read_log(b), "empty Witness header block")
            # Planted defect: all-zero log rejected cleanly.
            _expect_reject(lambda: read_log(bytes(LOG_BLOCKS * 512)), "all-zero Witness log")
            # Planted defect: non-zero genesis hash in block 0 (with hashes recomputed) rejected!
            bad_gen = bytearray(LOG_BLOCKS * 512)
            gen_link = b"\x01" + bytes(31)
            bad_gen[0:8] = b"FOSWITS1"
            bad_gen[8:12] = (1).to_bytes(4, "little")
            bad_gen[32:64] = gen_link
            body = struct.pack("<8sIHBB16s", b"FOSWIT01", 1, 1, 1, 0, b"note-a")
            bad_gen[64:128] = body + hashlib.sha256(gen_link + body).digest()
            _expect_reject(lambda b=bytes(bad_gen): read_log(b), "non-zero genesis Witness hash")
        # Planted defect: two atlas responses for the SAME applied_seq reporting conflicting digests!
        seen_seq = {}
        for idx, (q, ans) in enumerate(htrace):
            m = re.search(r"   applied_seq=(\d+)\n   first_seq=(\d+)\n", ans)
            if not m:
                continue
            key = (int(m[1]), int(m[2]))
            if key in seen_seq:
                bad_hist = htrace.copy()
                bad_hist[idx] = (q, re.sub(r"chain_hash=[0-9a-f]{16}", "chain_hash=deadbeefcafebabe", ans, count=1))
                _expect_reject(lambda h=bad_hist, s=steps, r=ring, p=past: check_history(h, s, r, p),
                               f"conflicting chain_hash at same seq (count={count_before})")
                break
            seen_seq[key] = idx

    # 4. receive & interact over real OS pipes (split prompt, leading prompt, missing NL, EOF, error recovery).
    class _PipeProc:
        def __init__(self, r_fd, w_buf):
            self.stdout = os.fdopen(r_fd, "rb", buffering=0)
            self.stdin = w_buf

    def run_receive(chunks, **kwargs):
        r_fd, w_fd = os.pipe()
        def writer():
            try:
                for chunk in chunks:
                    os.write(w_fd, chunk)
            finally:
                os.close(w_fd)
        t = threading.Thread(target=writer)
        t.start()
        proc = _PipeProc(r_fd, io.BytesIO())
        try:
            return receive(proc, io.BytesIO(), 2.0, **kwargs)
        finally:
            proc.stdout.close()
            t.join(timeout=2.0)

    # Valid split-chunk initial banner + prompt.
    got_init = run_receive([b"boot noise\n", BANNER, b" / x86_64\n", b"fos", b"> "], initial=True)
    require(got_init == BANNER.decode("ascii") + " / x86_64\n", "split initial banner failed")
    # Prompt before banner must fail.
    _expect_reject(lambda: run_receive([b"fos> \n", BANNER, b"\nfos> "], initial=True), "prompt before banner")
    # Leading extra prompt on normal response must fail.
    _expect_reject(lambda: run_receive([b"fos> \nfos> "]), "leading extra prompt")
    # Leading prompt on final response must fail.
    _expect_reject(lambda: run_receive([b"fos> "], final=True), "leading prompt on final")
    # Non-ASCII byte rejected.
    _expect_reject(lambda: run_receive([b"   bad\x1b\nfos> "]), "escape byte in console response")
    # Premature EOF before prompt rejected.
    _expect_reject(lambda: run_receive([b"   partial\n"]), "premature EOF before prompt")

    # Full interact() check: duplicate/error command recovery + clean shutdown + missing-newline rejection.
    def run_interact(commands, replies):
        c2p_r, c2p_w = os.pipe()
        p2c_r, p2c_w = os.pipe()
        sent = []
        def fake_guest():
            try:
                os.write(c2p_w, BANNER + b"\nfos> ")
                with os.fdopen(p2c_r, "rb", buffering=0) as r:
                    for reply in replies:
                        line = b""
                        while not line.endswith(b"\n"):
                            ch = r.read(1)
                            if not ch:
                                return
                            line += ch
                        sent.append(line.decode("ascii"))
                        os.write(c2p_w, reply)
            finally:
                os.close(c2p_w)
        t = threading.Thread(target=fake_guest)
        t.start()
        proc = _PipeProc(c2p_r, os.fdopen(p2c_w, "wb", buffering=0))
        trace_out = []
        try:
            rebooted = interact(proc, io.BytesIO(), commands, trace_out, 2.0)
            return rebooted, trace_out, sent
        finally:
            proc.stdin.close()
            proc.stdout.close()
            t.join(timeout=2.0)

    rebooted, itrace, sent = run_interact(
        ["start", "start", "bogus", "quit"],
        [
            b"   service id=1 ready=true pids=[5]\n   stages=1/2 links=0 reserved=4096/8192 bytes\nfos> ",
            b"   error: File exists (os error 17)\nfos> ",
            b"   error: invalid command (try help)\nfos> ",
            b"   reaped pid=5 signal=9 code=-1\n   stop id=1 refunded=4096 live=0 links=0 reserved=0\n   closed jobs=0\n",
        ],
    )
    require(not rebooted and len(itrace) == 4 and sent == ["start\n", "start\n", "bogus\n", "quit\n"],
            "interact recovery sequence failed")
    _expect_reject(lambda: run_interact(["quit"], [b"   closed jobs=0"]), "shutdown without trailing newline")
    _expect_reject(lambda: run_interact(["bad\x1bcmd", "quit"], [b"   closed jobs=0\n"]),
                   "invalid scripted command")
    # Interactive clean EOF (fos-uqeza.8): EOFError sends quit and requires verified shutdown.
    import builtins
    orig_input = builtins.input
    def _eof_input(_prompt=""):
        raise EOFError
    builtins.input = _eof_input
    try:
        eof_reboot, _, eof_sent = run_interact(None, [b"   closed jobs=0\n"])
    finally:
        builtins.input = orig_input
    require(not eof_reboot and eof_sent == ["quit\n"], "interactive clean EOF did not drain with quit")
    print(json.dumps({"status": "passed", "mode": "self-test", "tour_controls": len(tour_controls)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=rel.GUEST_ARCHES, default="x86_64")
    parser.add_argument("--artifacts", type=Path, help="trusted build directory (see README)")
    parser.add_argument("--bin", type=Path, help="host fos-image")
    parser.add_argument("--efi", type=Path, help="matching fos-boot.efi")
    parser.add_argument("--program", type=Path, help="trusted fos-sh guest example")
    parser.add_argument("--timeout", type=float, default=90, metavar="SECONDS",
                        help="longest wait for a boot; an answer may take half of it (default: 90)")
    tours = parser.add_mutually_exclusive_group()
    tours.add_argument("--tour", action="store_true", help="drive and verify all six actions")
    tours.add_argument("--storage-tour", action="store_true", help="verify saved data over two boots")
    tours.add_argument("--history-tour", type=int, choices=(0, 45, 441), metavar="RECORDS",
                       help="ask Atlas about the past of a log that had 0 records, 45 (more than its text has "
                       "room for) or 441 (as many as it holds)")
    tours.add_argument("--self-test", action="store_true",
                       help="run deterministic offline unit and negative-control checks for the console judges")
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a positive finite number")
    if args.self_test:
        run_self_test()
        return 0
    if args.artifacts:
        if args.bin or args.efi or args.program:
            parser.error("use --artifacts alone or supply all three explicit paths")
        host = platform.machine().replace("arm64", "aarch64")
        host += "-apple-darwin" if sys.platform == "darwin" else "-unknown-linux-gnu"
        args.bin = args.artifacts / "target-rel01" / host / "debug/fos-image"
        args.efi = args.artifacts / frame.frame_evidence.product(args.arch)
        args.program = (args.artifacts / f"target-guest-{args.arch}" /
                        f"{args.arch}-unknown-linux-musl/release/examples/guest")
    if not (args.bin and args.efi and args.program):
        parser.error("supply --artifacts or --bin, --efi and --program")
    mode = "tour" if args.tour else "storage" if args.storage_tour else "interactive"
    if args.history_tour is not None:
        mode = f"history-{args.history_tour}"
    event = {"embedding": "Native", "arch": args.arch, "mode": mode, "timeout": args.timeout}
    try:
        launch(args, event)
        code = 0
    except FileNotFoundError as exc:
        code, event["reason"] = (1 if event.get("boots") else 2), str(exc)
    except (TimeoutError, subprocess.TimeoutExpired) as exc:
        # The guest may only have been slow, so this says nothing about it.
        code, event["reason"] = 2, str(exc)
    except KeyboardInterrupt:
        code, event["reason"] = 1, "interrupted before verified guest shutdown"
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        code, event["reason"] = 1, str(exc)
    event["status"] = ("passed", "failed", "did_not_run")[code]
    if "root" in event:
        with (Path(event["root"]) / "report.json").open("x", encoding="utf-8") as f:
            json.dump(event, f, indent=2)
    print(json.dumps({k: v for k, v in event.items() if k in ("arch", "root", "status", "mode", "reason")}))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
