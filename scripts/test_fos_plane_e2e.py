#!/usr/bin/env python3
"""Cross-process E2E verifier connecting `fos-sh` CLI <-> `hosted-plane workspace-serve` (`nerve.sock`).

Verifies Reality Check §4E and §8 end-to-end across TWO real independent OS processes
communicating over a live Unix domain socket (`nerve.sock`):
  1. `hosted-plane workspace-init` initializes an isolated profile + conserved BudgetLedger
     bound to a real workspace directory.
  2. `hosted-plane workspace-serve` listens on live `nerve.sock` and `mcp.sock`.
  3. `fos-sh --nerve-sock <nerve.sock>` drives the ENTIRE agent workflow interactively / via `-c`:
     - `fos situation` and `fos situation --json` (live Witness + Atlas + budgets)
     - `fos budget carve alice 60` + `fos budget carve bob 40`
     - `fos lease acquire alice src/app.rs --reason "live-e2e"` + `fos lease list`
     - Negative control: `fos lease acquire bob src/app.rs` -> `LEASE_CONFLICT` (exit 1)
     - `fos edit alice src/app.rs "pub fn answer() -> u32 { 1 }\n"` (verified on real disk!)
     - `fos fork exp-fast` + `fos fork-edit exp-fast alice src/app.rs "pub fn answer() -> u32 { 42 }\n"`
     - `fos compare exp-fast --json` + `fos promote exp-fast` (verified primary disk updated to 42!)
     - `fos swarm start --agents 12 --per-agent 10 --run-id demo12 --json` (12 isolated agents + real lease conflict handoff + 13 real files written!)
     - `fos atlas query --agent alice --json`, and `fos atlas rebuild` with an empty file (from the real Witness)
     - `fos undo --agent alice` (verified real disk reverted!)
     - `fos fork exp-drop` + `fos discard exp-drop`
  4. Independent negative controls:
     - `fos atlas query` with NO `--nerve-sock` -> exit 7 (`PLANE_UNAVAILABLE`)
     - `fos zone create dev` + `fos zone exec dev -- fos situation` with `FOS_NERVE_SOCK` set ->
       exit 5 (`PERMISSION_DENIED`, Doctrine C12 zone confinement!)
     - Hostile mock `nerve.sock` returning mismatched `request_id` -> exit 7 (`MISMATCHED_REQUEST_ID`!)
  5. The MCP stdio adapter lists and calls the bound workspace observer and refuses a hidden write.
     With nervec, compare the live catalogue with the generated workspace descriptor.
     With --fastmcp, also require legacy and modern discovery and invocation by that CLI.

Strict Doctrine C5 three-state exit codes:
  0 = passed (`Hosted` live two-process E2E)
  1 = failed
  2 = did-not-run (missing `fos-sh` or `hosted-plane` host binary)
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import re
import select
import shlex
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import test_hst02_e2e as hst02  # noqa: E402


def file_sha256(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def file_name(text: str) -> str:
    """The name that the clients give a file (crates/tools/nervec/src/plane_session.rs)."""
    plain = b"abcdefghijklmnopqrstuvwxyz0123456789-_"
    return "".join(chr(b) if b in plain or (b == 46 and at) else f"%{b:02x}" for at, b in enumerate(text.encode()))


def session_file(sock_path: Path, principal: str) -> Path:
    place = str(sock_path.parent.resolve() / sock_path.name)
    return Path(os.environ["FOS_SESSION_DIR"]) / file_name(place) / file_name(principal)


def keep_secret(file: Path, secret: str) -> None:
    """The clients refuse a file or a folder with a secret that others may write, whatever the umask here is."""
    for folder in (file.parent.parent, file.parent):
        folder.mkdir(mode=0o700, exist_ok=True)
    with open(file, "w", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
        out.write(secret + "\n")


def session_secret(sock_path: Path, principal: str) -> str:
    """The secret that the clients use for this name here, or a new one that they will use."""
    file = session_file(sock_path, principal)
    if file.is_file():
        return file.read_text().strip()
    secret = "fos-session-" + os.urandom(32).hex()
    reply = send_nerve_rpc(sock_path, {
        "request_id": "introduction", "surface": "fos", "principal": principal, "tool_participating": True,
        "op_id": f"op-introduction-{principal}", "method": "session.register", "session": secret, "args": {},
    })
    if reply.get("ok") is not True:
        raise ValueError(f"no session for {principal}: {reply}")
    keep_secret(file, secret)
    return secret


def share_sessions(server: Path, proxy: Path) -> None:
    """A relay stands for the server, so the clients need the same secrets there."""
    for file in session_file(server, "x").parent.glob("[!.]*"):
        keep_secret(session_file(proxy, "x").parent / file.name, file.read_text().strip())


# A shell in a terminal of its own, which nobody in this test started: the first process ends at once.
OTHER_TERMINAL = r"""
import json, os, pty, select, signal, sys, time
first = os.getpid()
if os.fork():
    os._exit(0)
while os.getppid() == first:
    time.sleep(0.01)
os.setsid()
answer, command = sys.argv[1], sys.argv[2:]
child, tty = pty.fork()
if not child:
    os.execv(command[0], command)
seen, answered, end = b"", False, time.monotonic() + 40
while time.monotonic() < end:
    if not select.select([tty], [], [], 0.5)[0]:
        continue
    try:
        piece = os.read(tty, 4096)
    except OSError:
        break
    if not piece:
        break
    seen += piece
    if not answered and (b"leaves it open: " in seen or b"to end it: " in seen):
        os.write(tty, answer.encode() + b"\n")
        answered = True
else:
    os.kill(child, signal.SIGKILL)
code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
print(json.dumps({"code": code, "answered": answered, "seen": seen.decode("utf-8", "replace")}))
"""


def at_another_terminal(answer: str, *command: str) -> dict[str, object]:
    run = subprocess.run([sys.executable, "-I", "-c", OTHER_TERMINAL, answer, *command],
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    if not run.stdout:
        raise ValueError(f"no terminal: {run.stderr[-300:]}")
    return json.loads(run.stdout)


def send_nerve_rpc(sock_path: Path, req: dict[str, object]) -> dict[str, object]:
    if "session" not in req:
        req = {**req, "session": session_secret(sock_path, str(req["principal"]))}
    req = {**req, "args": hst02.as_sent(str(req["method"]), req["args"])}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(8)
        conn.connect(str(sock_path))
        conn.sendall((json.dumps(req) + "\n").encode("utf-8"))
        with conn.makefile("rb") as stream:
            raw = stream.readline(1048577)
    if not raw:
        raise ValueError("nerve.sock closed without reply")
    return hst02.read(raw)


def run_plane(plane_bin: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(plane_bin), *args],
        capture_output=True,
        text=True,
        timeout=20,
    )


def classify_missing_shell_exit(
    *,
    socket_ok: bool,
    mcp_ok: bool,
    nervec_ok: bool,
    without_shell: bool,
) -> int:
    if not (socket_ok and mcp_ok and nervec_ok):
        return 1
    return 0 if without_shell else 2


def find_bin(explicit: Path | None, candidates: tuple[Path, ...]) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def run_fos(fos_bin: Path, nerve_sock: Path | None, script: str, *, env_extra: dict[str, str] | None = None,
            given: str = "") -> subprocess.CompletedProcess[str]:
    """`given` is the standard input. A secret goes there."""
    cmd = [str(fos_bin)]
    if nerve_sock is not None:
        cmd.extend(["--nerve-sock", str(nerve_sock)])
    cmd.extend(["-c", script])
    env = os.environ.copy()
    env.pop("FOS_NERVE_SOCK", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(cmd, input=given, capture_output=True, text=True, timeout=20, env=env)


PEOPLE: dict[Path, hst02.Person] = {}


def approve(sock: Path, name: str) -> None:
    """A person at another terminal gives this approval."""
    if sock.parent not in PEOPLE:
        PEOPLE[sock.parent] = hst02.Person(sock.parent)
    given = PEOPLE[sock.parent].approve(name)
    if not given["ok"]:
        raise ValueError(f"nobody approved {name}: {given}")


def run_approved(fos_bin: Path, nerve_sock: Path, script: str, given: str = "") -> subprocess.CompletedProcess[str]:
    """Commands joined by `&&`. Where one needs an approval, its caller runs the command that the refusal names, a
    person approves, and it runs again."""
    out, err = "", ""
    for command in script.split(" && "):
        run = run_fos(fos_bin, nerve_sock, command, given=given)
        if run.returncode == 91:
            # With --json the refusal is one envelope and names no command.
            said = run_fos(fos_bin, nerve_sock, command.replace(" --json", ""), given=given) if "--json" in command else run
            ask = re.search(r"^1\. ask: (.+)$", said.stderr, re.M)
            asked = run_fos(fos_bin, nerve_sock, ask[1]) if ask else said
            if asked.returncode:
                raise ValueError(f"no approval of `{command}`: {said.stderr[-400:]} {asked.stderr[-400:]}")
            name = ask[1].split()[3]
            approve(nerve_sock, name)
            run = run_fos(fos_bin, nerve_sock, f"{command} --require-approval {name}", given=given)
        out, err = out + run.stdout, err + run.stderr
        if run.returncode:
            break
    return subprocess.CompletedProcess(script, run.returncode, out, err)


def approved_rpc(sock: Path, req: dict[str, object]) -> dict[str, object]:
    """A request, sent again with the approval that it needs."""
    refused = send_nerve_rpc(sock, req)["error"]
    if refused["code"] != "APPROVAL_REQUIRED":
        raise ValueError(f"{req['method']} needs no approval: {refused}")
    name, effect = f"ask-{req['op_id']}", {key: refused["evidence"][key] for key in ("effect_method", "effect_args")}
    asked = send_nerve_rpc(sock, {**req, "request_id": name, "op_id": name, "method": "approval.challenge", "args": {
        "operation_id": name, **effect, "compensation_summary": "undo it", "presence_nonce": name}})
    if not asked["ok"]:
        raise ValueError(f"no request for an approval: {asked}")
    approve(sock, name)
    return send_nerve_rpc(sock, {**req, "args": {**req["args"], "approval_op_id": name}})


def check_worker_crash(fos: Path, server: Path, profile: Path, worker: dict) -> dict:
    """Track the faulted, restarted worker from OS observation through harvest."""
    def call(command: str, key: str = "") -> dict:
        reply = run_approved(fos, server, f"fos crash {command} --json", key)
        if reply.returncode != 0 or "CANARY_E2E_CORE" in reply.stdout + reply.stderr:
            raise ValueError(f"crash {command.split()[0]} failed or disclosed client data")
        return hst02.read(reply.stdout)["data"]

    summary = call("list")
    crashes = summary["crashes"]
    if summary["count"] != len(crashes) or len(crashes) != 2 or summary["external_egress_bytes"] != 0:
        raise ValueError("expected exactly the two service faults and no egress")
    record = crashes[0]
    crash_id = record["crash_id"]
    original = call(f"show {crash_id} --clearance operator")
    if original["region_id"] != worker["new_region"] or original["record_digest"] != record["record_digest"]:
        raise ValueError("wrong worker incarnation")
    for view in (record, original):
        if (view["kind"] != "component_fault" or view["component"] != "service.example"
                or view["signal"] != 9 or view["backtrace_state"] != "unavailable"
                or {"boot_slot", "symbolized_frames", "exit_code", "private_payload"} & view.keys()):
            raise ValueError("worker status or clearance mismatch")

    # Bypass CLI parsing to prove the plane itself rejects supplied evidence.
    partition = profile / "crash_partition.sealed"
    for field in ("component", "trap", "frames", "boot_slot", "region_id", "private_payload", "nested_fault"):
        request = {
            "surface": "fos", "principal": "operator", "tool_participating": True,
            "request_id": f"invalid-{field}", "op_id": f"op-{field}", "method": "crash.seal-core",
            "args": {"crash_id": crash_id, "vault_key": "k1", field: "CANARY_E2E_CORE"},
            "session": session_secret(server, "operator"),
        }
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(5)
            conn.connect(str(server))
            conn.sendall((json.dumps(request) + "\n").encode())
            with conn.makefile("rb") as stream:
                raw = stream.readline(1048577)
        refused = json.loads(raw)
        if (refused["ok"] or refused["error"]["code"] != "INVALID_ARGUMENT"
                or refused["meta"]["request_id"] != request["request_id"]
                or b"CANARY_E2E_CORE" in raw or partition.exists()):
            raise ValueError(f"client field {field} reached crash capture")
    missing = run_fos(fos, server, "fos crash seal-core absent", given="k1")
    if missing.returncode != 3 or "CRASH_NOT_FOUND" not in missing.stderr or partition.exists():
        raise ValueError("unknown crash accepted")
    sealed = call(f"seal-core {crash_id}", "k1")
    opaque = partition.read_bytes()
    if (not opaque or b"worker_pid=" in opaque or b"CANARY_E2E_CORE" in opaque
            or sealed["record_digest"] != record["record_digest"] or "boot_slot" in sealed):
        raise ValueError("sealed evidence mismatch")
    second = run_fos(fos, server, f"fos crash seal-core {crashes[1]['crash_id']}", given="k1")
    if second.returncode != 4 or "CRASH_CONFLICT" not in second.stderr or partition.read_bytes() != opaque:
        raise ValueError("unharvested evidence overwritten")
    if call("harvest --slot slot-a")["crash_id"] != crash_id:
        raise ValueError("harvested a different record")
    call("unlock-vault", "k1")
    if call(f"open-harvest {crash_id} --clearance operator --key", "k1") != original:
        raise ValueError("worker observation changed during harvest")
    private = call(f"open-harvest {crash_id} --clearance private_secret --key", "k1")
    if private["private_payload"] != f"worker_pid={worker['new_pid']} generation={worker['generation']}":
        raise ValueError("wrong process in private diagnostic")
    return {"count": len(crashes), "signal": original["signal"], "rejected_fields": 7}


def intercept_reply(fos: Path, server: Path, proxy: Path, command: str, *, corrupt: dict | None = None):
    """Wait for the actual service decision, then drop or misbind that one reply."""
    observed = []
    share_sessions(server, proxy)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.settimeout(5)
        listener.bind(str(proxy))
        listener.listen(1)

        def relay() -> None:
            try:
                client, _ = listener.accept()
                with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
                    client.settimeout(5)
                    upstream.settimeout(5)
                    upstream.connect(str(server))
                    with client.makefile("rb") as request, upstream.makefile("rb") as response:
                        upstream.sendall(request.readline(65537))
                        reply = json.loads(response.readline(1048577))
                        if corrupt:
                            bad = {**reply, "data": {**reply["data"], **corrupt}}
                            client.sendall((json.dumps(bad) + "\n").encode())
                        observed.append(hst02.read(json.dumps(reply)))
            except (OSError, ValueError):
                return  # No complete receipt. The caller requires one below.

        worker = threading.Thread(target=relay)
        worker.start()
        try:
            lost = run_fos(fos, proxy, command)
        finally:
            worker.join(timeout=12)
    if worker.is_alive() or len(observed) != 1 or not observed[0].get("ok"):
        raise ValueError("relay did not observe one successful service decision")
    return lost, observed[0]["data"]


def check_edit_retry(
    fos: Path,
    plane: Path,
    server: Path,
    profile: Path,
    workspace: Path,
    *,
    nervec: Path | None = None,
    redactions: list[str] | None = None,
) -> dict[str, object]:
    """Forward one real request and discard the acknowledged reply before the shell sees it."""
    journal = profile / "witness.log"
    other = "src/peer.rs"
    key = os.urandom(16).hex()
    if redactions is not None:
        redactions.append(key)
    op_ref = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    before_bytes = (workspace / "src/app.rs").read_bytes()
    before_digest = hashlib.sha256(before_bytes).hexdigest()
    edit_payload = "pub fn answer() -> u32 { 1 }"
    after_digest = hashlib.sha256(edit_payload.encode("utf-8")).hexdigest()
    edit = f"fos edit alice src/app.rs '{edit_payload}'"
    opts = f" --cost 2 --idem {key}"
    proxy = profile.parent / "drop.sock"

    def require(ok: bool, step: str) -> None:
        if not ok:
            raise ValueError(f"workspace edit recovery diverged at {step}")

    require(run_fos(fos, server, f"fos lease acquire alice {other}").returncode == 0, "second lease")
    lost, original = intercept_reply(fos, server, proxy, edit + opts + " --json")
    require(original["charged"] == 2 and original["replayed"] is False, "first charge")
    require(lost.returncode == 11 and key not in lost.stdout + lost.stderr, "lost reply")
    error = json.loads(lost.stdout)["error"]
    require(error["code"] == "OUTCOME_UNKNOWN" and error["wrote"] == "unknown"
            and error["retryable"] is False, "unknown disposition")
    cut = journal.read_bytes()
    require(key.encode() not in cut, "key disclosure")
    status = run_fos(fos, server, f"fos edit-status alice --idem {key} --json")
    require(status.returncode == 0, "status by key")
    saved = hst02.read(status.stdout)["data"]
    require(saved["op_id"] == original["op_id"] and saved["witness_seq"] == original["witness_seq"]
            and saved["replayed"] is True and saved["charged"] == 0, "receipt identity")

    # Cross-surface agreement on the EXACT SAME stored operation (fos-zckc7.2):
    # live nerve.sock (workspace.edit.status + op.reconcile) and nervec fos.
    sock_st = send_nerve_rpc(
        server,
        {
            "request_id": f"zckc72-sock-status-{op_ref}",
            "surface": "fos",
            "principal": "alice",
            "tool_participating": True,
            "op_id": f"op-zckc72-sock-status-{op_ref}",
            "method": "workspace.edit.status",
            "args": {"idempotency_key": key},
        },
    )
    require(sock_st.get("ok") is True and sock_st["data"] == saved, "live_socket status agreement")
    sock_rec = send_nerve_rpc(
        server,
        {
            "request_id": f"zckc72-sock-reconcile-{op_ref}",
            "surface": "fos",
            "principal": "alice",
            "tool_participating": True,
            "op_id": f"op-zckc72-sock-reconcile-{op_ref}",
            "method": "op.reconcile",
            "args": {"op_id": saved["op_id"]},
        },
    )
    require(
        sock_rec.get("ok") is True
        and sock_rec["data"]["op_id"] == saved["op_id"]
        and sock_rec["data"]["status"] == "Committed"
        and sock_rec["data"]["commit_seq"] == saved["witness_seq"]
        and sock_rec["data"]["execution_count"] == 1
        and sock_rec["data"]["effect_repeated"] is False,
        "live_socket op.reconcile agreement",
    )
    nervec_surface: dict[str, object]
    if nervec is not None:
        nv = subprocess.run(
            [
                str(nervec),
                "fos",
                "--nerve", str(ROOT / "nerve/workspace.nerve"),
                "workspace", "edit-status",
                "--principal", "alice",
                "--idempotency-key", key,
                "--plane-socket", str(server),
                "--format", "json",
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        require(nv.returncode == 0 and key not in nv.stdout + nv.stderr, "nervec_fos status")
        nv_data = hst02.read(nv.stdout)["data"]
        require(
            nv_data["op_id"] == saved["op_id"]
            and nv_data["witness_seq"] == saved["witness_seq"]
            and nv_data["post_digest"] == saved["post_digest"]
            and nv_data["charged"] == 0
            and nv_data["replayed"] is True,
            "nervec_fos cross-surface receipt agreement",
        )
        nervec_surface = {"status": "passed", "op_id": nv_data["op_id"], "witness_seq": nv_data["witness_seq"]}
    else:
        nervec_surface = {"status": "did-not-run", "reason": "nervec binary not supplied"}
    require(journal.read_bytes() == cut, "cross-surface read-only status")

    # Start a separate server with only the verified journal. No in-memory
    # state, Atlas file or Depot objects can supply the original receipt.
    recovered = profile.parent / "cold"
    recovered.mkdir(mode=0o700)
    with (recovered / "witness.log").open("xb") as log:
        log.write(cut)
    cold = subprocess.Popen(
        [str(plane), "workspace-serve", "--profile", str(recovered), "--workspace", str(workspace),
         "--max-requests", "1", "--timeout-secs", "10"],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        if cold.stdout is None or not select.select([cold.stdout], [], [], 8)[0]:
            raise ValueError("workspace edit recovery diverged at cold startup")
        ready = json.loads(cold.stdout.readline())
        require(ready.get("event") == "workspace.serve.ready", "cold startup")
        # The log says who alice is, so her secret opens the copy as well.
        share_sessions(server, Path(ready["nerve_sock"]))
        lookup = run_fos(fos, Path(ready["nerve_sock"]), f"fos edit-status alice --idem {key} --json")
        require(lookup.returncode == 0 and hst02.read(lookup.stdout)["data"] == saved, "cold receipt")
        require(cold.wait(timeout=12) == 0, "cold exit")
        done = json.loads(cold.stdout.readline())
        require(done.get("clean_teardown") and done["handled_requests"] == 1
                and (recovered / "witness.log").read_bytes() == cut, "cold read-only teardown")
    finally:
        if cold.poll() is None:
            cold.kill()
            cold.wait(timeout=5)
        if cold.stdout is not None:
            cold.stdout.close()
    exact = run_fos(fos, server, edit + opts)
    require(exact.returncode == 0 and "edit replayed " in exact.stdout and "charged=0 " in exact.stdout
            and f'op_id={saved["op_id"]} ' in exact.stdout, "human replay")
    for step, command in (
        ("target", edit.replace("src/app.rs", other) + opts),
        ("cost", edit + f" --cost 3 --idem {key}"),
        ("content", "fos edit alice src/app.rs changed" + opts),
    ):
        refusal = run_fos(fos, server, command + " --json")
        require(refusal.returncode == 4 and json.loads(refusal.stdout)["error"]["code"] == "IDEMPOTENCY_CONFLICT", step)
        require(journal.read_bytes() == cut and (workspace / other).read_bytes() == b"P"
                and (workspace / "src/app.rs").read_bytes() == b"pub fn answer() -> u32 { 1 }", step + " effect")
    rows = [json.loads(line) for line in cut.splitlines()]
    commits = [r for r in rows if r["kind"] == "OpCommit" and r["payload"].get("method") == "workspace.edit"]

    def seen_by(who: str) -> list[int]:
        """The records that an agent sees and counts: no vote, and of an approval only what it asked for itself."""
        def hidden(row: dict) -> bool:
            event = row["payload"].get("event", "request.done")
            what = str(row["payload"].get("method") if event == "request.done" else event)
            return what == "approval.vote" or what.startswith("approval.") and row["principal"] != who
        return [r["seq"] for r in rows if not hidden(r)]

    require(len(seen_by("alice")) < len(seen_by("operator")) < len(rows), "hidden approvals")
    require(len(commits) == 1 and commits[0]["op_id"] == saved["op_id"]
            and seen_by("alice").index(commits[0]["seq"]) + 1 == saved["witness_seq"]
            and commits[0]["payload"]["receipt"]["cost"] == 2, "Witness")
    situation = run_fos(fos, server, "fos situation --json")
    require(situation.returncode == 0, "situation")
    view = hst02.read(situation.stdout)["data"]
    budget = [r["budget"] for r in view["child_budgets"] if r["agent"] == "alice"]
    require(len(budget) == 1 and budget[0]["spent"] == 2 and budget[0]["available"] == 88
            and view["committed_edits_total"] == 1 and view["atlas_applied_seq"] == len(seen_by("operator"))
            and sorted((r["path"]["value"]["untrusted"], r["holder"]) for r in view["active_leases"])
            == [("src/app.rs", "alice"), (other, "alice")], "balance and leases")
    fresh = f"fos edit alice {other} next --cost 2 --idem {os.urandom(16).hex()}"
    start = threading.Barrier(2, timeout=5)

    def submit() -> subprocess.CompletedProcess[str]:
        start.wait()
        return run_fos(fos, server, fresh)

    with ThreadPoolExecutor(max_workers=2) as pool:
        clients = [pool.submit(submit) for _ in range(2)]
        replies = [client.result(timeout=26) for client in clients]
    require(all(r.returncode == 0 for r in replies)
            and sum("edit committed " in r.stdout and "charged=2 " in r.stdout for r in replies) == 1
            and sum("edit replayed " in r.stdout and "charged=0 " in r.stdout for r in replies) == 1
            and (workspace / other).read_bytes() == b"next", "two clients sharing a fresh key")
    tail = journal.read_bytes()
    require(tail.startswith(cut), "prefix preservation")
    new_commits = [r for r in map(json.loads, tail[len(cut):].splitlines()) if r["kind"] == "OpCommit"]
    require(len(new_commits) == 1 and new_commits[0]["payload"]["receipt"]["cost"] == 2
            and all(f'op_id={new_commits[0]["op_id"]} ' in r.stdout for r in replies), "single fresh charge")
    require(run_fos(fos, server, f"fos lease release alice {other}").returncode == 0, "release")
    # Ambiguous --json/option parsing for edit and edit-status must fail locally (exit 2),
    # and disconnected or unleased edit calls must follow Appendix D.2 exit codes.
    absent = profile.parent / "absent-edit.sock"
    for cmd in (
        f"fos edit-status alice --idem --json {key}",
        f"fos edit-status alice --idem {key} --json --json",
        f"fos edit alice src/app.rs hi --idem --json {key}",
        "fos edit alice src/app.rs hi --cost --json 2",
        "fos edit alice src/app.rs hi --cost +2 --json",
        "fos edit alice src/app.rs hi --json --json",
    ):
        bad = run_fos(fos, absent, cmd)
        require(bad.returncode == 2 and json.loads(bad.stdout)["error"]["code"] == "INVALID_ARGUMENT",
                f"malformed edit command {cmd}")
    for cmd in (
        f"fos edit alice src/app.rs hi --idem {key} --json",
        f"fos edit-status alice --idem {key} --json",
        f"fos edit-status --json alice --idem {key}",
    ):
        disc = run_fos(fos, absent, cmd)
        derr = json.loads(disc.stdout)["error"]
        require(disc.returncode == 7 and derr["code"] == "TRANSPORT_INTERRUPTED"
                and derr["wrote"] == "none" and derr["retryable"] is True,
                f"disconnected {cmd}")
    unleased = run_fos(fos, server, f"fos edit bob {other} nope --json")
    require(unleased.returncode == 5 and json.loads(unleased.stdout)["error"]["code"] == "LEASE_REQUIRED",
            "unleased edit D.2 exit 5")
    contended = run_fos(fos, server, "fos edit bob src/app.rs nope --json")
    require(contended.returncode == 4 and json.loads(contended.stdout)["error"]["code"] == "LEASE_CONFLICT",
            "contended edit D.2 exit 4")
    # A corrupted receipt (wrong agent or cost) leaves the outcome of a change unknown. Where nothing changes, it is a
    # reply that breaks the contract.
    for tag, cmd, corruption, expect_rc, expect_code in (
        ("bad-agent", edit + opts + " --json", {"agent": "mallory"}, 11, "OUTCOME_UNKNOWN"),
        ("bad-cost", edit + opts + " --json", {"cost": "99", "charged": "0"}, 11, "OUTCOME_UNKNOWN"),
        ("bad-status-agent", f"fos edit-status alice --idem {key} --json", {"agent": "mallory"}, 14, "MALFORMED_REPLY"),
    ):
        bad_rep, _ = intercept_reply(fos, server, profile.parent / f"edit-{tag}.sock", cmd, corrupt=corruption)
        require(bad_rep.returncode == expect_rc and json.loads(bad_rep.stdout)["error"]["code"] == expect_code,
                f"corrupted edit receipt {tag}")
    return {
        "redacted_op_ref": op_ref,
        "op_id": saved["op_id"],
        "witness_seq": saved["witness_seq"],
        "charges": len(commits),
        "spend": 2,
        "available": budget[0]["available"],
        "before_digest": before_digest,
        "after_digest": after_digest,
        "cold_status_reads": done["handled_requests"],
        "concurrent_commits": len(new_commits),
        "witness_sha256": hashlib.sha256(cut).hexdigest(),
        "conflicts": ["target", "cost", "content"],
        "cross_surface_agreed": {
            "cli": {"status": "passed", "op_id": saved["op_id"], "witness_seq": saved["witness_seq"]},
            "live_socket": {"status": "passed", "op_id": sock_st["data"]["op_id"], "witness_seq": sock_st["data"]["witness_seq"]},
            "nervec_fos": nervec_surface,
        },
        "teardown": "clean",
    }


class KeptWalk(hst02.Plane):
    """The walk over every method of the plane, with each reply kept. A call gets a key where its method takes one,
    and the operations of each walk have names of their own."""

    KEY_NAMES_THE_OPERATION = True  # for `fos`, and the walks that are compared make the same calls

    def __init__(self, turn: str, *of: object) -> None:
        super().__init__(*of)
        self.turn, self.served, self.replies, self.lines = turn, hst02.definitions(), [], []

    def raw(self, who, op, method, **fields):
        op += self.turn
        # `fos` refuses some first requests by itself, and those introduce nobody.
        if who and ("agent", who) not in self.secrets:
            self.introduce(who)
        if self.served[method]["key"]:
            fields = {"idempotency_key": op, **fields}

        def send(given):
            text = self.call(who, op, method, given)
            self.replies.append((method, self.comparable(method, json.loads(text))))
            self.lines.append((who, (text if isinstance(text, str) else text.decode()).strip()))
            return text

        return self.with_approval(who, op, fields, send)

    def comparable(self, method, reply):
        """`session.replay` shows only the digest of a record. If the record holds something that is chance, so is its
        digest, and two walks can agree on it by accident."""
        if method == "session.replay" and reply["ok"]:
            chance = {(r["op_id"], r["kind"]) for r in self.chain()[0] if in_order(r["payload"]) != r["payload"]}
            for event in reply["data"]["events"]:
                if (event["op_id"], event["kind"]) in chance:
                    event["protected_payload"]["digest"] = "of a record with chance in it"
        return reply

    def faults(self, text, op):
        return super().faults(text, op + self.turn)


class CommandWalk(KeptWalk):
    """The same calls, each as a command of `fos`."""

    NO_DRY_RUN = {"DRY_RUN_UNSUPPORTED", "INVALID_OPTION"}  # a method that only reads has no such option

    def __init__(self, nervec: Path, *of: object) -> None:
        super().__init__("-fos", *of)
        self.nervec, self.exit_code = str(nervec), 0

    def secret(self, who, channel="agent"):
        if channel != "agent":
            return super().secret(who, channel)
        file = session_file(self.profile / "nerve.sock", who)
        if not file.is_file():
            keep_secret(file, super().secret(who, channel))
        self.secrets[channel, who] = file.read_text().strip()
        return self.secrets[channel, who]

    def call(self, who, op, method, fields):
        # No command lets its caller name the operation, and a person votes at the prompt of `fos-sh`.
        if op.startswith(hst02.ORDERS) or method == "approval.vote":
            self.exit_code = None
            return super().call(who, op, method, fields)
        defined = self.served[method]
        file = "workspace" if defined["interface"].startswith("fos.workspace@") else "plane"
        given = ""
        words = [self.nervec, "fos", "--nerve", str(ROOT / f"nerve/{file}.nerve"),
                 *(name.lower().replace("_", "-") for name in defined["command"]), "--principal", who,
                 "--plane-socket", str(self.profile / "nerve.sock"), "--format", "json"]
        for name, value in fields.items():
            if name == "dry_run":
                words.append("--dry-run")
                continue
            if name in hst02.secrets_of(defined):
                words, given = [*words, "--" + name.replace("_", "-")], value if isinstance(value, str) else json.dumps(value)
                continue
            if defined["params"].get(name, ("",))[0].strip("Option<>") in ("[Name]", "[RelPath]"):
                value = ",".join(value)
            words += ["--" + name.replace("_", "-"), value if isinstance(value, str) else json.dumps(value)]
        run = subprocess.run(words, input=given, capture_output=True, text=True, timeout=60)
        self.exit_code = run.returncode
        return run.stdout

    def faults(self, text, op):
        reply = json.loads(text)
        error = reply.get("error") or {}
        error.pop("where", None)  # only `fos` has it
        faults = hst02.form_faults(json.dumps(reply), reply["meta"]["request_id"])
        if self.exit_code not in (None, hst02.EXIT_CODES[error["class"]] if error else 0):
            faults.append(("exit", self.exit_code))
        return faults


def a_moment(name: str, value: object) -> bool:
    """Whether this is a time in milliseconds since 1970 and not a length of time."""
    return name.endswith("_ms") and str(value).isdecimal() and int(str(value)) > 10**12


def in_order(value: object) -> object:
    """Atlas sorts operations by their ids, and those differ. Sort them by their places in the log. A request and the
    operation that it consists of begin with the same record. Which terminal a person has and at which millisecond
    something happens is chance, so two walks can agree by accident. So is the size of a sealed crash: the number of
    the process is in it, and that number has more or fewer digits. The digest of an approval covers the millisecond at
    which it ends. Only the type of such a value counts. Atlas sorts letters and published roots by their names, and
    the plane puts a random part into those that it makes. So they are sorted by all that is not random."""
    chance = ("_at_ms", "expires_ms", "terminal", "ciphertext_bytes", "canonical_digest")
    if isinstance(value, dict):
        kept = {name: type(item).__name__ if name.endswith(chance) or a_moment(name, item) else in_order(item)
                for name, item in value.items()}
        for name in {"mail", "depot_roots"} & kept.keys():
            if isinstance(kept[name], list):
                kept[name].sort(key=lambda of: re.sub("(h|msg_)[0-9a-f]{32}", "", json.dumps(
                    [{**of, "digest": ""}, of.get("digest")], sort_keys=True)))
        return kept
    if isinstance(value, list):
        kept = [in_order(item) for item in value]
        of_log = all(isinstance(item, dict) and "intent_seq" in item for item in kept)
        places = ("intent_seq", "commit_seq")
        return sorted(kept, key=lambda item: [int(item[place] or 0) for place in places]) if of_log else kept
    return value


def differences(value: object, first: object, second: object, at: str = "") -> list[str]:
    """Where a value is not that of two walks over the socket. What differs between those two, such as a time, has
    to be of the same type."""
    if type(value) is not type(first):
        return [f"{at}: {type(value).__name__} for {type(first).__name__}"]
    if isinstance(first, dict) and isinstance(second, dict):
        if set(first) == set(second) != set(value):
            return [f"{at}: {sorted(set(first) ^ set(value))}"]
        return [place for name in first.keys() & second.keys() & value.keys()
                for place in differences(value[name], first[name], second[name], f"{at}.{name}")]
    if isinstance(first, list) and isinstance(second, list):
        if len(first) == len(second) != len(value):
            return [f"{at}: {len(value)} for {len(first)}"]
        return [place for n, of in enumerate(zip(value, first, second)) for place in differences(*of, f"{at}[{n}]")]
    return [f"{at}: {str(value)[:80]!r} for {str(first)[:80]!r}"] if first == second != value else []


class Gateway:
    """The gateway that a harness starts for its agent. It has no time limit, as that of a silent harness has none."""

    def __init__(self, plane: str, profile: Path, who: str = "", secret: str = "") -> None:
        env = {**os.environ, "FOS_MCP_PRINCIPAL": who, "FOS_MCP_SESSION": secret}
        self.process = subprocess.Popen([plane, "mcp-stdio", "--profile", str(profile)], env=env, text=True,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.opened = self.ask("open", "initialize", protocolVersion="2024-11-05", capabilities={},
                               clientInfo={"name": "e2e", "version": "1"})
        self.say({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def say(self, message: dict[str, object]) -> None:
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def ask(self, number: str, method: str, /, **params: object) -> dict[str, object]:
        self.say({"jsonrpc": "2.0", "id": number, "method": method, "params": params})
        reply = json.loads(self.process.stdout.readline())
        if reply["id"] != number:
            raise ValueError(f"the reply to {number} names {reply['id']}")
        return reply

    def tool(self, op: str, name: str, arguments: dict[str, object]) -> dict[str, object]:
        """The envelope that a call of this tool gives, which a model that only reads text sees as well."""
        reply = self.ask(op, "tools/call", name=name, arguments=arguments, _meta={"fos/op_id": op})
        if "result" not in reply:
            raise ValueError(f"no result for the tool {name}: {reply}")
        result = reply["result"]
        envelope = result["structuredContent"]
        if [json.loads(part["text"]) for part in result["content"]] != [envelope] or result["isError"] == envelope["ok"]:
            raise ValueError(f"the result of {name} says two things: {reply}")
        return envelope

    def close(self) -> None:
        self.process.stdin.close()
        self.process.stdout.close()
        self.process.wait(timeout=60)


class ToolWalk(KeptWalk):
    """The same calls, each as a tool of the gateway of its agent."""

    def __init__(self, _nervec: Path, *of: object) -> None:
        super().__init__("-mcp", *of)
        self.gateways: dict[str, Gateway] = {}

    def call(self, who, op, method, fields):
        # A vote is no tool, and a gateway has the name of its agent.
        if method == "approval.vote" or not who:
            return super().call(who, op, method, fields)
        if who not in self.gateways:
            self.gateways[who] = Gateway(self.binary, self.profile, who, self.secret(who))
        name, fields = "fos_" + re.sub("[.-]", "_", method), hst02.as_sent(method, fields)
        if self.served[method]["core"]:
            return json.dumps(self.gateways[who].tool(op, name, fields))
        return json.dumps(self.gateways[who].tool(op, "fos_catalogue_invoke", {"name": name, "arguments": fields}))

    def close(self):
        for gateway in self.gateways.values():
            gateway.close()
        super().close()


WIDE = "^(0|[1-9][0-9]{0,19})$"  # Appendix D: the decimal text of a 64-bit integer


def check_gateway(plane: Path, nervec: Path, root: Path) -> dict[str, object]:
    """What a harness finds and what it does not: the tools of its agent, and with no session those of an observer."""
    (root / "gw").mkdir()
    server = hst02.Plane(plane, root / "gp", root / "gw")
    if not (server.command("workspace-init", [], "--budget", "1000")["ok"] and server.serve()["ok"]):
        raise ValueError("no server for the gateway")
    gateways = []

    def gateway(*of: str) -> Gateway:
        gateways.append(Gateway(server.binary, server.profile, *of))
        return gateways[-1]

    def refused(where: str, reply: dict[str, object], *codes: str) -> None:
        found = (reply.get("error") or {}).get("code")
        if found not in codes:
            raise ValueError(f"{where}: {found} for {codes}")

    try:
        defined = {name: of for name, of in hst02.definitions().items() if of["authority"] not in ("vote", "never")}
        tool_of = {name: "fos_" + re.sub("[.-]", "_", name) for name in defined}
        server.introduce("ann")
        ann = gateway("ann", server.secret("ann"))
        listed = {tool["name"] for tool in ann.ask("list", "tools/list")["result"]["tools"]}
        core = {tool_of[name] for name, of in defined.items() if of["core"]}
        if listed != core | {"fos_catalogue_search", "fos_catalogue_invoke"}:
            raise ValueError(f"other tools are listed: {sorted(listed ^ core)}")
        found, offset = [], 0
        while offset is not None:
            page = ann.tool(f"page-{offset}", "fos_catalogue_search", {"offset": offset})["data"]
            found, offset = found + page["tools"], page["next_offset"]
        if sorted(tool["_meta"]["fos/method"] for tool in found) != sorted(defined) or page["total"] != len(defined):
            raise ValueError(f"the catalogue has {len(found)} of {len(defined)} methods")
        for tool in found:
            of = defined[tool["_meta"]["fos/method"]]
            takes = set(of["params"]) | ({"idempotency_key"} if of["key"] else set()) | ({"dry_run"} if of["dry_run"] else set())
            if set(tool["inputSchema"]["properties"]) != takes or tool["name"] != tool_of[tool["_meta"]["fos/method"]]:
                raise ValueError(f"the tool {tool['name']} takes {sorted(tool['inputSchema']['properties'])}")
            wide = [name for name, (kind, _) in of["params"].items() if "u64" in kind]
            texts = [name for name, schema in tool["inputSchema"]["properties"].items() if schema.get("pattern") == WIDE
                     and schema["type"] == "string"]
            if sorted(wide) != sorted(texts):
                raise ValueError(f"the tool {tool['name']} takes {texts} as wide integers, not {wide}")
            hidden = [name for name, schema in tool["inputSchema"]["properties"].items() if schema.get("writeOnly")]
            if hidden != hst02.secrets_of(of) or bool(hidden) != ("may keep the arguments" in tool["description"]):
                raise ValueError(f"the tool {tool['name']} hides {hidden}: {tool['description']}")
        search = ann.tool("find", "fos_catalogue_search", {"query": "Rotate secret"})["data"]
        if "fos_secret_rotate" not in [tool["name"] for tool in search["tools"]]:
            raise ValueError(f"a search does not find its method: {search}")

        # A query of the view once took an argument that emptied the file (fos-j446s).
        view = (server.profile / "atlas.view").stat()
        refused("socket", server.request("ann", "o1", "workspace.atlas", reset_view=True), "INVALID_ARGUMENT")
        refused("mcp", ann.tool("o2", "fos_catalogue_invoke",
                                {"name": "fos_workspace_atlas", "arguments": {"reset_view": True}}), "INVALID_ARGUMENT")
        typed = subprocess.run([str(nervec), "fos", "--nerve", str(ROOT / "nerve/workspace.nerve"), "workspace", "atlas",
                                "--reset-view", "true", "--principal", "ann", "--plane-socket",
                                str(server.profile / "nerve.sock"), "--format", "json"],
                               capture_output=True, text=True, timeout=60)
        if typed.returncode != 2 or json.loads(typed.stdout)["ok"]:
            raise ValueError(f"fos took the old argument: {typed.returncode} {typed.stdout[:300]}")
        now = (server.profile / "atlas.view").stat()
        if (now.st_ino, now.st_ctime_ns) != (view.st_ino, view.st_ctime_ns):
            raise ValueError("a refused query touched the saved view")

        # Everyone can read a credential reference, and it works for one session only (fos-zckc7.19). It has one use
        # here, so ann could not sign if the refusal had counted.
        server.introduce("bob")
        bob = gateway("bob", server.secret("bob"))
        for op, method, fields in (("v1", "secret.unlock", {"passphrase": hst02.PASSPHRASE}),
                                   ("v2", "secret.add", {"secret_id": "s", "value": f"value-{uuid.uuid4().hex}"}),
                                   ("v3", "secret.issue-ref", {"ref_id": "r", "client_id": "ann", "secret_id": "s",
                                    "allowed_destination": "https://api.example", "remaining_uses": 1})):
            reply = server.request("op", op, method, **fields)
            if not reply["ok"]:
                raise ValueError(f"no reference to sign with: {method} {reply['error']['code']}")
        sign = {"name": "fos_secret_sign", "arguments": {"ref_id": "r", "destination": "https://api.example",
                                                         "payload_digest": "blake3:" + "0" * 64}}
        refused("mcp, the reference of ann", bob.tool("v4", "fos_catalogue_invoke", sign), "UNKNOWN_CREDENTIAL_REF")
        signed = ann.tool("v5", "fos_catalogue_invoke", sign)
        if not signed["ok"]:
            raise ValueError(f"ann cannot use her reference: {signed['error']['code']}")
        refused("mcp, a used reference", ann.tool("v6", "fos_catalogue_invoke", sign), "CREDENTIAL_REF_EXHAUSTED")
        # The next session of a name has none of the references of the one before, and no reference outlives the server.
        server.introduce("eve")
        first = gateway("eve", server.secret("eve"))
        issue = {"ref_id": "r", "client_id": "eve", "secret_id": "s", "allowed_destination": "https://api.example",
                 "remaining_uses": 9}
        if not server.request("op", "v7", "secret.issue-ref", **issue)["ok"] or not server.request("eve", "v8", "session.end")["ok"]:
            raise ValueError("no reference of a session that has ended")
        # The server closes the channel of an ended session, so the gateway answers and no tool does.
        late = first.ask("v9", "tools/call", name="fos_catalogue_invoke", arguments=sign)
        if not late.get("error", {}).get("message", "").startswith("SESSION_ENDED"):
            raise ValueError(f"mcp, an ended session: {late}")
        del server.secrets["agent", "eve"]
        server.introduce("eve")
        eve = gateway("eve", server.secret("eve"))
        refused("mcp, the next session", eve.tool("v10", "fos_catalogue_invoke", sign), "SESSION_BINDING_MISMATCH")
        if not server.request("op", "v11", "secret.issue-ref", **issue)["ok"]:
            raise ValueError("no reference for the next session")
        if not eve.tool("v12", "fos_catalogue_invoke", sign)["ok"]:
            raise ValueError("the next session cannot use its own reference")

        # A name that nobody defined, in the three forms. None leaves a record.
        kept = len(server.chain()[0])
        refused("socket", server.request("ann", "u1", "workspace.nobody"), "UNKNOWN_METHOD")
        refused("mcp", ann.tool("u2", "fos_catalogue_invoke", {"name": "fos_workspace_nobody"}), "UNKNOWN_METHOD")
        unknown_tool = ann.ask("u3", "tools/call", name="fos_workspace_nobody", arguments={}, _meta={"fos/op_id": "u3"})
        if unknown_tool.get("error", {}).get("code") != -32602:
            raise ValueError(f"mcp, not in the catalogue: expected -32602, got {unknown_tool}")
        typed = subprocess.run([str(nervec), "fos", "--nerve", str(ROOT / "nerve/workspace.nerve"), "workspace", "nobody",
                                "--principal", "ann", "--plane-socket", str(server.profile / "nerve.sock"),
                                "--format", "json"], capture_output=True, text=True, timeout=60)
        if typed.returncode != 2 or json.loads(typed.stdout)["ok"]:
            raise ValueError(f"fos took a command that nobody defined: {typed.returncode} {typed.stdout[:300]}")
        # A person votes, and no tool does. What nobody may do has no tool either.
        vote = {"operation_id": "none", "presence_nonce": "n", "signed_challenge_digest": "blake3:" + "a" * 64,
                "presented_compensation_summary": "c"}
        refused("a vote", ann.tool("u4", "fos_approval_vote", vote), "WRONG_CHANNEL")
        if len(server.chain()[0]) != kept:
            raise ValueError("a refused call left a record")

        # More harnesses than the server has channels for, all open at once, and a server that starts again.
        many = [f"many-{n}" for n in range(24)]
        for who in many:
            server.introduce(who)
        with ThreadPoolExecutor(len(many)) as pool:
            swarm = list(pool.map(lambda who: gateway(who, server.secret(who)), many))
            server.kill()
            server.serve()
            replies = list(pool.map(lambda one: one.tool("s", "fos_workspace_situation", {"workspace": "bound"}), swarm))
        if not all(reply["ok"] for reply in replies):
            raise ValueError(f"a harness of the swarm got no answer: {replies}")
        if not server.request("op", "v13", "secret.unlock", passphrase=hst02.PASSPHRASE)["ok"]:
            raise ValueError("the vault does not open after the restart")
        refused("mcp, after a restart", eve.tool("v14", "fos_catalogue_invoke", sign), "UNKNOWN_CREDENTIAL_REF")

        observer = gateway().ask("list", "tools/list")["result"]["tools"]
        if [tool["name"] for tool in observer] != ["fos_workspace_situation"]:
            raise ValueError(f"a harness with no session has {observer}")
        stranger = gateway("ann", "fos-session-" + "0" * 64).opened
        ended = server.request("many-0", "end", "session.end")
        later = swarm[0].ask("later", "tools/list")
        for reply, code in ((stranger, "SESSION_UNKNOWN"), (later, "SESSION_ENDED")):
            if not ended["ok"] or not reply.get("error", {}).get("message", "").startswith(code):
                raise ValueError(f"a session that is none: {reply} for {code}")
        return {"status": "passed", "core": len(core), "catalogue": len(found), "harnesses": len(gateways)}
    finally:
        for one in gateways:
            one.close()
        server.close()


# A command at a terminal of its own. Each time it shows what the next step waits for, somebody types the keys of that step.
# A number is a signal that somebody sends to the command.
TYPED = hst02.DETACHED.replace("os.openpty()[1]", "own", 1).replace("os.setsid()", "os.setsid()\nthere, own = os.openpty()") + """
import json, select, sys
steps, command = json.loads(sys.argv[1]), sys.argv[2:]
def settings():
    # A Mac sets PENDIN by itself when a program goes back to whole lines. It is no setting of anybody.
    now = termios.tcgetattr(own)
    now[3] &= ~getattr(termios, "PENDIN", 0)
    return now
before = settings()
child = os.fork()
if not child:
    for fd in range(3):
        os.dup2(own, fd)
    os.execv(command[0], command)
seen, read, code, end, killed = "", 0, None, time.monotonic() + 60, False
while time.monotonic() < end:
    if select.select([there], [], [], 0.1)[0]:
        seen += os.read(there, 4096).decode("utf-8", "replace")
    elif code is not None:
        break
    if steps and steps[0][0] in seen[read:]:
        read, keys = len(seen), steps.pop(0)[1]
        if isinstance(keys, int):
            killed = not os.kill(child, keys)
        else:
            os.write(there, keys.encode())
    if code is None:
        ended, status = os.waitpid(child, os.WNOHANG)
        code = os.waitstatus_to_exitcode(status) if ended else None
if code is None:
    os.kill(child, 9)
# Nobody waits for the one that puts the terminal back after a kill.
while killed and settings() != before and time.monotonic() < end:
    time.sleep(0.01)
print(json.dumps({"code": code, "seen": seen, "not typed": steps, "as before": settings() == before}))
"""


def typed_at_terminal(steps: list[tuple[str, str | int]], *command: str) -> dict[str, object]:
    run = subprocess.run([sys.executable, "-I", "-c", TYPED, json.dumps(steps), *command], stdin=subprocess.DEVNULL,
                         capture_output=True, text=True, timeout=90)
    if not run.stdout:
        raise ValueError(f"no terminal: {run.stderr[-300:]}")
    return json.loads(run.stdout)


def commands_with_secrets(fos: Path | None, nervec: Path | None, sock: Path) -> list[tuple[list[str], list[str]]]:
    """Every command that takes a secret, and the same with a word in place of the secret (`{}`). They wait long enough
    for a busy computer to list its processes."""
    commands = []
    if fos:
        for given, word in (("secret unlock", " {}"), ("secret add held", " {}"), ("crash seal-core held", " {}"),
                            ("secret rotate held --expected-version 1", " {}"), ("crash unlock-vault", " {}"),
                            ("crash open-harvest held --key", " {}"), ("service check-auth held", " {}")):
            shell = [str(fos), "--nerve-sock", str(sock), "-c"]
            commands.append(([*shell, f"fos {given} --deadline 1h"], [*shell, f"fos {given}{word} --deadline 1h"]))
    for method in hst02.definitions().values() if nervec else ():
        for secret in hst02.secrets_of(method):
            file = "workspace" if method["interface"].startswith("fos.workspace@") else "plane"
            words = [str(nervec), "fos", "--nerve", str(ROOT / f"nerve/{file}.nerve"),
                     *(name.lower().replace("_", "-") for name in method["command"]), "--principal", "operator",
                     "--plane-socket", str(sock), "--format", "json", "--deadline", "1h"]
            for name, (kind, default) in method["params"].items():
                if name != secret and not default and not kind.startswith("Option<") and kind != "DirHandle":
                    words += ["--" + name.replace("_", "-"), "1" if kind == "u64" else "held"]
            words.append("--" + secret.replace("_", "-"))
            commands.append((words, [*words, "{}"]))
    return commands


def check_secret_input(plane: Path, root: Path, *, fos: Path | None = None, nervec: Path | None = None) -> dict[str, object]:
    """A secret comes on standard input or from a terminal that does not show it. No command line has it, and a
    command that does is refused before it sends anything (fos-zckc7.21)."""
    place = root / f"secrets-{'fos' if fos else 'nervec'}"
    place.mkdir()
    server = hst02.Plane(plane, place / "p", place / "w")
    (place / "w").mkdir()
    canary = "CANARY-INPUT-" + uuid.uuid4().hex

    def need(good: object, what: str, detail: object = "") -> None:
        if not good:
            raise ValueError(f"{what}: {str(detail).replace(canary, '<the secret>')[-600:]}")

    def run(command: list[str], given: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, input=given, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)

    try:
        need(server.command("workspace-init", [], "--budget", "1000")["ok"] and server.serve()["ok"], "no server")
        sock = server.profile / "nerve.sock"
        session_secret(sock, "operator")
        commands = commands_with_secrets(fos, nervec, sock)

        # A server that is stopped does not answer, so all commands run at the same time and have read their secret.
        server.servers[-1].send_signal(signal.SIGSTOP)
        try:
            held = [subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True) for command, _ in commands]
            for process in held:
                process.stdin.write(canary + "\n")
                process.stdin.close()
                process.stdin = None
            time.sleep(1)
            listed = subprocess.run(["ps", "-axww", "-o", "pid=,args="], capture_output=True, text=True, check=True).stdout
            ended = [process.args for process in held if process.poll() is not None]
        finally:
            server.servers[-1].send_signal(signal.SIGCONT)
        said = [process.communicate(timeout=60)[0] for process in held]
        lines = {int(line.split()[0]): line for line in listed.splitlines()}
        for process, (command, _), text in zip(held, commands, said):
            need(process.args not in ended, "a command did not wait for its server", (command, text))
            # The list shows whole command lines: the last word of each command is there.
            need(command[-1] in lines.get(process.pid, ""), "a running command is not in the list", command)
            need(process.returncode not in (0, 2) and canary not in text, "not the answer of the plane", (command, text))
        need(canary not in listed, "a process shows the secret", [line for line in listed.splitlines() if canary in line])

        # No server is there. A command that sends anything would say so with another code.
        nobody = commands_with_secrets(fos, nervec, place / "nobody.sock")
        refused = [([word.replace("{}", canary) for word in as_word], "") for _, as_word in nobody]
        # This one takes no secret at all, whoever asks.
        refused += [([*nobody[0][0][:-1], f"fos identity password-login root {canary}"], "")] if fos else []
        refused += [(command, given) for command, _ in nobody
                    for given in ("", "\n", f"{canary}\nmore", f"{canary}\x1b[A", f"{canary}\n\n", canary * 2000)]
        with ThreadPoolExecutor(8) as pool:
            for (command, given), reply in zip(refused, pool.map(lambda of: run(*of), refused)):
                need(reply.returncode == 2 and canary not in reply.stdout, "a bad secret is not refused at once",
                     (command, given[:80], reply.returncode, reply.stdout))
        sent = run(nobody[0][0], canary)
        need(sent.returncode == 7 and canary not in sent.stdout, "without a server, a good secret", sent)

        quiet = "import termios as t; now = t.tcgetattr(0); now[3] &= ~t.ECHO; t.tcsetattr(0, t.TCSANOW, now)"
        left = typed_at_terminal([], sys.executable, "-I", "-c", quiet)
        need(left["code"] == 0 and not left["as before"], "a terminal that a command left quiet is not noticed", left)
        terminals = 0
        if fos:
            shown = "(not shown): "
            shell = [str(fos), "--nerve-sock", str(sock)]
            # Mistakes that somebody corrects with Ctrl-U and Backspace.
            keys = f"wrong\x15{hst02.PASSPHRASE}é\x7f\r"

            def at_terminal(code: int, steps: list[tuple[str, str | int]], *command: str) -> str:
                nonlocal terminals
                terminals += 1
                done = typed_at_terminal(steps, *command)
                hidden = canary not in done["seen"] and hst02.PASSPHRASE not in done["seen"] and "wrong" not in done["seen"]
                need(done["code"] == code and hidden and done["as before"] and not done["not typed"], "at a terminal", done)
                return done["seen"]

            ask = re.search(r"^1\. ask: (.+?)\r?$", at_terminal(91, [(shown, keys)], *shell, "-c", "fos secret unlock"), re.M)
            asked = run_fos(fos, sock, ask[1])
            need(asked.returncode == 0, "no request for an approval", asked)
            approve(sock, ask[1].split()[3])
            unlock = f"fos secret unlock --require-approval {ask[1].split()[3]}"
            # In a shell that reads its commands from the same terminal.
            seen = at_terminal(0, [("$ ", unlock + "\n"), (shown, keys), ("$ ", "exit\n")], *shell)
            need("vault unlocked" in seen, "the secret that somebody typed did not arrive", seen)
            for stop in "\x03\x04\x1c":
                at_terminal(130, [(shown, canary + stop)], *shell, "-c", "fos secret add held")
            at_terminal(2, [(shown, "\r")], *shell, "-c", "fos secret add held")
            for sent in (signal.SIGTERM, signal.SIGHUP, signal.SIGKILL):
                at_terminal(-sent, [(shown, int(sent))], *shell, "-c", "fos secret add held")
            # The commands of a script are no secrets, and a command must not take the next one for its own.
            script = run([*shell], f"fos secret add held\necho {canary}-next\n")
            need(f"{canary}-next" in script.stdout and "commands come on standard input" in script.stdout, "a script", script)
        else:
            done = typed_at_terminal([], *commands[0][0])
            need(done["code"] == 2 and done["as before"], "nervec at a terminal", done)
        logs = [file.name for file in server.profile.rglob("*") if file.is_file() and canary.encode() in file.read_bytes()]
        need(not logs, "a file of the plane has the secret", logs)
        return {"status": "passed", "held": len(held), "refused": len(refused), "terminals": terminals}
    finally:
        server.close()


def check_lost_receipt(plane: Path, root: Path, *, fos: Path | None = None, nervec: Path | None = None) -> dict[str, object]:
    """A change is done, and the log refuses its receipt. Every client says so (fos-zckc7.25). The log can grow no
    further than into the middle of that record. On Linux a limit of the server's file size does that. macOS does not
    count what is appended, so the profile is on a full volume there, and the log ends with its last block."""
    place, block = root / f"receipts-{'fos' if fos else 'nervec'}", 4096
    (place / "w").mkdir(parents=True)
    (place / "v").mkdir()
    full_disk = hst02.host_os() == "macos"
    mount, unmount = hst02.small_image(place / "v.dmg", place / "v")
    of = (plane, place / "v" / "p", place / "w")
    server, log = KeptWalk("-socket", *of), place / "v" / "p" / "witness.log"

    def told(text: str | bytes) -> tuple[bool, list[str]]:
        reply = json.loads(text)
        return reply["ok"], [warning["code"] if isinstance(warning, dict) else warning for warning in reply["warnings"]]

    def carve(op: str) -> tuple[bool, list[str]]:
        return told(server.raw(op, op, "workspace.budget.carve", agent=op, amount=5))

    def reserve(form: KeptWalk, op: str) -> tuple[bool, list[str]]:
        return told(form.raw("ann", op, "exposure.reserve", res_id=op, max_exposure=0))

    def shell(op: str) -> tuple[bool, list[str]]:
        run = run_fos(fos, place / "v" / "p" / "nerve.sock", f"fos exposure reserve {op} 0")
        return run.returncode == 0, re.findall("^warning: ([A-Z_]+): ", run.stderr, re.MULTILINE)

    def tool(op: str) -> tuple[bool, list[str]]:
        gateway = ToolWalk(nervec, *of)
        gateway.secrets = server.secrets
        try:
            return reserve(gateway, op)
        finally:
            gateway.gateways["ann"].close()

    # The server makes the names of the records of a carve. A reservation has one, with the name of the request.
    clients = {"carve": carve, "socket": lambda op: reserve(server, op), "mcp": tool}
    if nervec:
        command = CommandWalk(nervec, *of)
        command.secrets = server.secrets
        clients["nervec fos"] = lambda op: command.secret("ann") and reserve(command, op)
    if fos:
        clients["fos-sh"] = shell
    wrong = []
    try:
        for step in mount if full_disk else []:
            subprocess.run(step, check=True, capture_output=True, text=True, timeout=60)
        if not server.command("workspace-init", [], "--budget", "1000")["ok"] or not server.serve()["ok"]:
            raise ValueError("no server for the lost receipts")
        for number, (name, send) in enumerate(clients.items()):
            for turn in (1, 2, 3) if name == "carve" else ():
                server.introduce(f"r{number}-{turn}")  # an agent carves for itself once, and needs nobody's vote
            # The first request may also introduce its sender. The second one shows how long the records are.
            clean = [send(f"r{number}-1")]
            before = log.stat().st_size
            clean.append(send(f"r{number}-2"))
            whole, receipt = log.stat().st_size - before, len(log.read_bytes().splitlines(keepends=True)[-1])
            if full_disk:
                # Records that are shorter than a receipt move the end of the block into the next receipt.
                for pad in range(100):
                    size = log.stat().st_size
                    if size + whole - receipt <= -(-size // block) * block < size + whole:
                        break
                    server.raw("ann", f"pad{number}-{pad}", "exposure.reserve", res_id=f"p{number}-{pad}", max_exposure=0)
                hst02.fill(place / "v")
            else:
                server.kill()
                server.serve(largest_file=log.stat().st_size + whole - receipt // 2)
            recorded = len(log.read_bytes().splitlines())
            lost = send(f"r{number}-3")
            if full_disk:
                os.truncate(place / "v" / "fill", 0)
            else:
                server.kill()
            records, broken = server.chain()
            new = [record["kind"] for record in records[recorded:]]
            if clean != [(True, [])] * 2 or lost != (True, ["RECEIPT_NOT_RECORDED"]) or broken \
                    or new != (["OpIntent", "OpCommit"] if name == "carve" else ["OpCommit"]):
                wrong.append((name, clean, lost, new, broken))
            if not full_disk:
                server.serve()
            if fos and name == "carve":
                # The command that a refusal names for it finds what began and has no end (fos-zckc7.20).
                begun = next(record["payload"]["of_request"] for record in reversed(records) if record["kind"] == "OpIntent")
                sock = place / "v" / "p" / "nerve.sock"
                keep_secret(session_file(sock, begun["principal"]), server.secret(begun["principal"]))
                found = run_fos(fos, sock, f"fos op status {begun['principal']} {begun['op_id']}")
                if found.returncode or "status=UnresolvedAfterDurableIntent" not in found.stdout:
                    wrong.append((name, "fos op status", found.returncode, found.stdout, found.stderr))
        if wrong:
            raise ValueError(f"a lost receipt: {wrong}")
        return {"status": "passed", "clients": list(clients)}
    finally:
        server.close()
        if full_disk:
            subprocess.run(unmount, check=False, capture_output=True, timeout=60)


def check_ends_without_a_receipt(plane: Path, fos: Path, root: Path) -> dict[str, object]:
    """A server dies after the log says that it ends a service, and before the receipt. The command says that nobody knows
    the outcome, and what it tells its user to ask finds what began (fos-zckc7.20)."""
    place, tries = root / "ends", {}
    (place / "w").mkdir(parents=True)
    server, log = hst02.Plane(plane, place / "p", place / "w"), place / "p" / "witness.log"
    sock = server.profile / "nerve.sock"
    try:
        if not server.command("workspace-init", [], "--budget", "1000")["ok"]:
            raise ValueError("no profile for the ends")
        for action in ("stop", "fault", "restart"):
            status = "Committed"
            for tries[action] in range(1, hst02.MOST_KILLED_ENDS + 1):
                if not server.serve()["ok"] or run_fos(fos, sock, "fos service start web").returncode:
                    raise ValueError(f"no service to {action}")
                size = log.stat().st_size

                def began() -> bool:
                    with log.open("rb") as records:
                        records.seek(size)
                        return b'"OpIntent"' in records.read()

                command = subprocess.Popen([str(fos), "--nerve-sock", str(sock), "-c", f"fos service {action} web"],
                                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                hst02.run_until(server.servers[-1], began, lambda: command.poll() is None)
                server.kill()
                said = command.communicate(timeout=60)[0]
                if command.returncode == 0:
                    continue  # The receipt was faster.
                ask = re.search(r"fos op status \S+ \S+", said)
                if command.returncode != 11 or "OUTCOME_UNKNOWN" not in said or not ask or not server.serve()["ok"]:
                    raise ValueError(f"a {action} whose server died: {command.returncode} {said}")
                found = run_fos(fos, sock, ask[0])
                server.kill()
                status, method = re.fullmatch(r"op=\S+ status=(\w+) method=(\S+)\n", found.stdout).groups()
                if status == "UnresolvedAfterDurableIntent" and method == f"service.{action}":
                    break
                if status != "Committed":
                    raise ValueError(f"{ask[0]}: {found.stdout} {found.stderr}")
            else:
                raise ValueError(f"no kill between the record of a {action} and its receipt")
        return {"status": "passed", "tries": tries}
    finally:
        server.close()


def check_deadlines(plane: Path, root: Path, *, fos: Path | None = None, nervec: Path | None = None) -> dict[str, object]:
    """A command waits as long as its deadline says, and hears from the plane when that is over (fos-zckc7.4). The worker
    that all of them ask is stopped. It goes on when the short deadlines have ended their commands."""
    place = root / f"deadlines-{'fos' if fos else 'nervec'}"
    (place / "w").mkdir(parents=True)
    server, worker, commands = hst02.Plane(plane, place / "p", place / "w"), None, {}
    try:
        if not server.command("workspace-init", [], "--budget", "1000")["ok"] or not server.serve()["ok"]:
            raise ValueError("no server for the deadlines")
        sock = server.profile / "nerve.sock"
        session_secret(sock, "operator")
        asked = server.request("ann", "start", "service.start", name="web")["data"]["pid"]
        os.kill(asked, signal.SIGSTOP)
        worker = asked
        for given in ([], ["--deadline", "1s"], ["--deadline", "1h"]):
            words = [str(fos), "--nerve-sock", str(sock), "-c", " ".join(["fos service ping web", *given])]
            if nervec:
                words = [str(nervec), "fos", "--nerve", str(ROOT / "nerve/plane.nerve"), "service", "ping", "--name", "web",
                         "--principal", "operator", "--plane-socket", str(sock), "--format", "json", *given]
            commands[" ".join(given)] = subprocess.Popen(words, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        said = {given: commands[given].communicate(timeout=300)[0] for given in ("--deadline 1s", "")}
        patient = commands["--deadline 1h"].poll() is None
        os.kill(worker, signal.SIGCONT)
        worker = None
        said["--deadline 1h"] = commands["--deadline 1h"].communicate(timeout=300)[0]
        codes = {given: commands[given].returncode for given in said}
        over = all("DEADLINE_EXCEEDED" in said[given] for given in ("--deadline 1s", ""))
        if codes != {"--deadline 1s": 8, "": 8, "--deadline 1h": 0} or not over or not patient:
            raise ValueError(f"deadlines: {codes}, the last one waited: {patient}, {said}")
        return {"status": "passed", "exit_codes": codes}
    finally:
        if worker:
            os.kill(worker, signal.SIGCONT)
        for command in commands.values():
            command.kill()
            command.communicate()
        server.close()


class Bare(int):
    """A wide integer that a test sends as a JSON number, which nobody may take."""


def check_wide_integers(plane: Path, nervec: Path, root: Path) -> dict[str, object]:
    """A wide integer arrives as it was sent, in the three forms and both ways, also for a client that reads each number
    as binary64. For such a client 2^53 and 2^53 + 1 are the same number (plan, Appendix D; fos-zckc7.22)."""
    (root / "ww").mkdir()
    place, budget, most = (plane, root / "wp", root / "ww"), 1 << 62, (1 << 64) - 1
    server, command, tool = KeptWalk("-socket", *place), CommandWalk(nervec, *place), ToolWalk(nervec, *place)
    forms, calls = {"socket": server, "fos": command, "mcp": tool}, 0

    def ask(form: str, key: str, method: str, **fields: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        reply = json.loads(forms[form].raw("ann", key, method, **fields), parse_int=float)
        code = hst02.EXIT_CODES[reply["error"]["class"]] if not reply["ok"] else 0
        if form == "fos" and command.exit_code != code:
            raise ValueError(f"wide integers: fos ends with {command.exit_code} and not {code} for {reply}")
        return reply

    def edit(form: str, key: str, cost: object) -> dict[str, object]:
        return ask(form, key, "workspace.edit", path="a", content=key, cost=cost, idempotency_key=key)

    def same(step: str, found: object, wanted: object) -> None:
        if found != wanted:
            raise ValueError(f"wide integers: {step}: {str(found)[:600]} for {str(wanted)[:300]}")

    try:
        if not (server.command("workspace-init", [], "--budget", str(budget))["ok"] and server.serve()["ok"]):
            raise ValueError("no server for the wide integers")
        server.introduce("ann")
        command.secrets = tool.secrets = server.secrets  # one agent
        command.secret("ann")
        same("lease", ask("socket", "lease", "workspace.lease.acquire", path="a")["ok"], True)

        first = int(edit("socket", "first", 0)["data"]["budget_available_after"])
        made, spent = [], 0
        for cost in (0, 1 << 53, (1 << 53) + 1):
            for form in forms:
                spent, key = spent + cost, f"{form}-{cost}"
                data = edit(form, key, cost)["data"]
                told = {name: data[name] for name in ("cost", "charged", "budget_available_after")}
                same(key, told, {"cost": str(cost), "charged": str(cost), "budget_available_after": str(first - spent)})
                made.append((key, cost, data))
        kept = len(server.chain()[0])

        # The same edit in another form is a repetition. So the digest of its arguments does not depend on the form.
        for key, cost, data in made:
            for form in forms:
                again = edit(form, key, cost)["data"]
                receipt = again.get("receipt", again)  # under another name of the operation it is the whole answer
                same(f"{key} again as {form}", (again["replayed"], receipt["op_id"], receipt["cost"], receipt["charged"]),
                     (True, data["op_id"], str(cost), "0"))
            known = ask("mcp", f"known-{key}", "op.reconcile", op_id=data["op_id"])["data"]
            same(f"{key} reconciled", known["receipt"]["cost"], str(cost))

        # The log cannot hold more than 2^63 - 1. The refusal says which number arrived.
        for form in forms:
            error = edit(form, f"most-{form}", most)["error"]
            same(f"2^64 - 1 as {form}", (error["code"], error["wrote"], error["evidence"]),
                 ("INVALID_INPUT", "none", {"cost": str(most), "most": str((1 << 63) - 1)}))
        for wrong in (most + 1, "01", "+1", "-1", "1e3", "1.0", " 1", ""):
            for form in forms:
                error = edit(form, f"wrong-{form}", wrong)["error"]
                same(f"{wrong!r} as {form}", (error["class"], error["wrote"]), ("usage", "none"))
                if form == "fos":
                    same(f"who refuses {wrong!r}", error["where"].split(".")[0], "cli")
        for form in ("socket", "mcp"):
            same(f"a number as {form}", edit(form, f"bare-{form}", Bare(5))["error"]["code"], "INVALID_ARGUMENT")
        same("records of refusals and repetitions", len(server.chain()[0]), kept)

        # The log keeps each number exactly.
        server.kill()
        same("serve again", server.serve()["ok"], True)
        same("after a new start", edit("socket", "last", 1)["data"]["budget_available_after"], str(first - spent - 1))

        # The judge of the walks sees one number among the texts.
        data, of = made[-1][2], server.served["workspace.edit"]
        same("judge, reply as sent", hst02.misfits(data, of["reply"], of["records"]), [])
        planted = {**data, "charged": int(data["charged"])}
        same("judge, planted number", hst02.misfits(planted, of["reply"], of["records"]), ["data.charged is not u64"])
        return {"status": "passed", "forms": len(forms), "calls": calls, "edits": len(made)}
    finally:
        tool.close()
        server.close()


def check_nervec_methods(plane: Path, nervec: Path, root: Path, seed: int = 7) -> dict[str, object]:
    """Every method gives the same result as a request on the socket, as a `fos` command and as a tool (fos-zckc7.6)."""
    def walk(name: str, form: type[KeptWalk], extra: object) -> KeptWalk:
        place, steps, made = root / f"nm-{name}", [], []
        place.mkdir()
        hst02.every_method(plane, place, seed, steps, lambda *of: made.append(form(extra, *of)) or made[0])
        failed = [(step, detail) for step, passed, detail in steps if not passed]
        if failed or not steps:
            raise ValueError(f"the walk over every method, {name}: {str(failed[:1])[:900]}")
        return made[0]

    with ThreadPoolExecutor(9) as pool:
        gateway = pool.submit(check_gateway, plane, nervec, root)
        deadlines = pool.submit(check_deadlines, plane, root, nervec=nervec)
        wide = pool.submit(check_wide_integers, plane, nervec, root)
        receipts = pool.submit(check_lost_receipt, plane, root, nervec=nervec)
        secrets = pool.submit(check_secret_input, plane, root, nervec=nervec)
        of = ("first", "second", "fos", "mcp"), (KeptWalk, KeptWalk, CommandWalk, ToolWalk), ("", "-2", nervec, nervec)
        walks = list(pool.map(walk, *of))
        return {"seed": seed, **compare_walks(*(made.replies for made in walks)),
                "judged_by_the_kit": judged_by_the_kit(nervec, [line for made in walks for line in made.lines]),
                "gateway": gateway.result(), "secrets": secrets.result(), "wide_integers": wide.result(),
                "lost_receipt": receipts.result(), "deadlines": deadlines.result()}


def judged_by_the_kit(nervec: Path, replies: list[tuple[str, str]]) -> dict[str, int]:
    """The contract kit accepts each reply as it was sent, and none with a planted defect (fos-zckc7.24)."""
    def judge(lines: list[str], *options: str) -> list[tuple[int, str]]:
        run = subprocess.run([str(nervec), "judge-replies", *options], input="".join(line + "\n" for line in lines),
                             capture_output=True, text=True, timeout=60)
        report = json.loads(run.stdout)
        refused = [(of["line"], of["code"]) for of in report["refused"]]
        if report["judged"] != len(lines) or run.returncode != bool(refused):
            raise ValueError(f"the kit judged {report['judged']} of {len(lines)} replies, exit {run.returncode}")
        return refused

    # Only who did not write a text has to see whose it is.
    foreign = ("--foreign", hst02.ORDERS.strip())
    shown = [line for who, line in replies if who in hst02.READERS]
    for lines, options in (([line for _, line in replies], ()), (shown, foreign)):
        refused = judge(lines, *options)
        if refused or not lines:
            raise ValueError(f"the kit refuses {len(refused)} of {len(lines)} replies: "
                             f"{[(why, lines[n - 1][:600]) for n, why in refused[:5]]}")

    known = [json.loads(line) for line in shown]
    marked = next(reply for reply in known if reply["ok"] and hst02.ORDERS in json.dumps(reply["data"]))
    denied = next(reply for reply in known if (reply.get("error") or {}).get("class") == "denied")

    def but(**changed: object) -> dict[str, object]:
        return {**denied, "error": {**denied["error"], **changed}}

    lost = {"class": "unknown_outcome", "wrote": "unknown", "retryable": False}
    again = {"command": "fos workspace edit", "rationale": "Send it again", "effect": "R1", "destructive": False}
    planted = [
        ("UNKNOWN_ENVELOPE_FIELD", {**marked, "exit_code": 0}),
        ("ERROR_MISSING_ON_FAIL", {name: value for name, value in denied.items() if name != "error"}),
        ("UNKNOWN_ERROR_CLASS", but(**{"class": "refused"})),
        ("CONFLATED_RETRY_AND_ESCALATE", but(retryable=True)),
        ("RESEND_ADVICE_FORBIDDEN", but(**lost, fix=[again])),
        ("FOS_INV_38_UNWRAPPED_DATA", json.loads(json.dumps(marked).replace('"untrusted"', '"text"'))),
    ]
    good = [marked, denied, but(**lost)]
    refused = judge([json.dumps(reply) for reply in [*good, *(reply for _, reply in planted)]], *foreign)
    if refused != [(len(good) + n, why) for n, (why, _) in enumerate(planted, 1)]:
        raise ValueError(f"the kit judges planted defects wrongly: {refused}")
    return {"replies": len(replies), "for_foreign_text": len(shown), "planted": len(planted)}


def compare_walks(first: list, second: list, fos: list, mcp: list) -> dict[str, object]:
    walks = (first, second, fos, mcp)
    if any([m for m, _ in of] != [m for m, _ in first] for of in walks):
        raise ValueError(f"the walks asked for other methods: {[len(of) for of in walks]}")
    differ, by_itself = {}, 0  # each place, with the first call that shows it
    for n, ((method, a), (_, b), (_, c), (_, d)) in enumerate(zip(*walks)):
        for form, reply in (("fos", c), ("mcp", d)):
            refused = reply.get("error") or {}
            if str(refused.get("where", "")).startswith("cli."):
                # `fos` does not send what cannot be right. The plane has to refuse it as well, for the same reason.
                by_itself += 1
                places = [] if (a.get("error") or {}).get("class") in ("usage", "unsupported") else ["refused by fos alone"]
            else:
                of = [{"ok": r["ok"], "data": r["data"], "schema": r["meta"]["schema"] if r["ok"] else None,
                       "error": {k: (r.get("error") or {}).get(k) for k in ("code", "class", "wrote", "retryable", "evidence")}}
                      for r in (reply, a, b)]
                places = differences(*map(in_order, of))
            for place in places:
                differ.setdefault(f"{form} {method}{place}", n)
    if differ:
        raise ValueError(f"the forms of a call differ in {len(differ)} places: {list(differ.items())[:40]}")
    votes = sum(method == "approval.vote" for method, _ in fos)
    return {"status": "passed", "forms": 3, "methods": len({m for m, _ in fos}) - 1, "calls": len(fos) - votes,
            "refused_by_fos_itself": by_itself, "votes_not_compared": votes}


def check_nervec_operations(plane: Path, nervec: Path, root: Path) -> dict[str, object]:
    """Each command is a process of its own, and so is each of its operations (fos-zckc7.18)."""
    def require(ok: bool, step: str, detail: object = None) -> None:
        if not ok:
            raise ValueError(f"nervec operations diverged at {step}: {str(detail)[:600]}")

    profile, workspace = root / "nv-prof", root / "nv-ws"
    workspace.mkdir()
    bound = ["--profile", str(profile), "--workspace", str(workspace)]
    require(run_plane(plane, ["workspace-init", *bound, "--budget", "1000"]).returncode == 0, "init")

    @contextmanager
    def serving():
        with subprocess.Popen([str(plane), "workspace-serve", *bound, "--timeout-secs", "60"],
                              stdout=subprocess.PIPE, text=True) as proc:
            try:
                yield Path(json.loads(proc.stdout.readline())["nerve_sock"])
            finally:
                proc.kill()

    def start(sock: Path, who: str, name: str, key: str) -> tuple[int, dict[str, object]]:
        run = subprocess.run(
            [str(nervec), "fos", "--nerve", str(ROOT / "nerve/workspace.nerve"), "workspace", "service-start",
             "--name", name, "--principal", who, "--idempotency-key", key, "--plane-socket", str(sock), "--format", "json"],
            capture_output=True, text=True, timeout=30)
        return run.returncode, json.loads(run.stdout)

    def operations() -> list[dict[str, object]]:
        rows = [json.loads(line) for line in (profile / "witness.log").read_bytes().splitlines()]
        return [r for r in rows if r["kind"] == "OpCommit" and r["payload"].get("method") == "service.start"]

    with serving() as sock:
        for who, name, key in (("ann", "one", "k5"), ("ann", "two", "k6"), ("bob", "three", "k5")):
            exit_code, reply = start(sock, who, name, key)
            # Only the answer to a repetition has the field.
            require(exit_code == 0 and reply["data"]["name"] == name and "replayed" not in reply["data"], f"start {name}", reply)
        # The server dies after the change. Its reply is lost with it.
        relay = root / "nv-drop.sock"
        session_secret(sock, "ann")
        share_sessions(sock, relay)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.settimeout(20)
            listener.bind(str(relay))
            listener.listen(1)

            def drop_once() -> None:
                client, _ = listener.accept()
                with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
                    upstream.connect(str(sock))
                    with client.makefile("rb") as asked, upstream.makefile("rb") as answered:
                        upstream.sendall(asked.readline(65537))
                        answered.readline(1048577)

            relaying = threading.Thread(target=drop_once)
            relaying.start()
            exit_code, reply = start(relay, "ann", "four", "k7")
            relaying.join(timeout=20)
        require(exit_code == 11 and reply["error"]["code"] == "OUTCOME_UNKNOWN", "lost reply", reply)
    before = operations()
    require([r["payload"]["receipt"]["name"] for r in before] == ["one", "two", "three", "four"], "one operation each", before)
    with serving() as sock:
        exit_code, reply = start(sock, "ann", "four", "k7")
        require(exit_code == 0 and reply["data"]["replayed"] and reply["data"]["request_compared"]
                and reply["data"]["receipt"]["name"] == "four", "retry", reply)
        exit_code, reply = start(sock, "ann", "five", "k7")
        require(exit_code == 4 and reply["error"]["code"] == "IDEMPOTENCY_CONFLICT", "another request under the key", reply)
        # A name that no interface defines (fos-zckc7.6).
        reply = send_nerve_rpc(sock, {"request_id": "guess", "surface": "fos", "principal": "ann", "op_id": "guess",
                                      "tool_participating": True, "method": "workspace.guess", "args": {}})
        require((reply["error"]["code"], reply["error"]["wrote"]) == ("UNKNOWN_METHOD", "none"), "undefined method", reply)
        guess = subprocess.run([str(nervec), "fos", "--nerve", str(ROOT / "nerve/workspace.nerve"), "workspace", "guess",
                                "--principal", "ann", "--plane-socket", str(sock), "--format", "json"],
                               capture_output=True, text=True, timeout=20)
        reply = json.loads(guess.stdout)
        require((guess.returncode, reply["error"]["class"], reply["error"]["wrote"]) == (2, "usage", "none"),
                "undefined command", reply)
    require(operations() == before, "nothing ran twice")
    return {"started": len(before), "retry": "receipt", "another request": "IDEMPOTENCY_CONFLICT"}


def check_live_socket_edit_retry(
    plane: Path,
    root: Path,
    nervec: Path | None,
    *,
    fastmcp: Path | None = None,
    redactions: list[str],
) -> tuple[dict[str, object], dict[str, object]]:
    """Live nerve.sock + cold-restart + optional nervec_fos regression without requiring fos-sh."""
    def require(ok: bool, step: str) -> None:
        if not ok:
            raise ValueError(f"live_socket edit regression diverged at {step}")

    profile = root / "sock-prof"
    workspace = root / "sock-ws"
    (workspace / "src").mkdir(parents=True)
    (workspace / "src/app.rs").write_bytes(b"A")
    (workspace / "src/peer.rs").write_bytes(b"P")
    (workspace / "src/bob.rs").write_bytes(b"B0")
    key = os.urandom(16).hex()
    fresh_key = os.urandom(16).hex()
    private_b = f"B-sock-{os.urandom(8).hex()}"
    redactions.extend([key, fresh_key, private_b])
    op_ref = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]

    require(
        run_plane(plane, ["workspace-init", "--profile", str(profile), "--workspace", str(workspace),
                          "--budget", "1000", "--cleanup-reserve", "50", "--final-turn-reserve", "50"]).returncode == 0,
        "init",
    )
    srv = subprocess.Popen(
        [str(plane), "workspace-serve", "--profile", str(profile), "--workspace", str(workspace), "--timeout-secs", "900"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    nervec_res: dict[str, object] = {"status": "did-not-run", "reason": "nervec binary not supplied"}
    try:
        require(srv.stdout is not None and bool(select.select([srv.stdout], [], [], 8)[0]), "serve ready")
        ready = json.loads(srv.stdout.readline())
        require(ready.get("event") == "workspace.serve.ready", "ready event")
        nerve_sock = Path(ready["nerve_sock"])
        asked = 0

        def ask(who: str, method: str, **args: object) -> dict[str, object]:
            nonlocal asked
            asked += 1
            reply = send_nerve_rpc(nerve_sock, {
                "request_id": f"sock-ask-{asked}-{op_ref}", "surface": "fos", "principal": who, "tool_participating": True,
                "op_id": f"op-sock-ask-{asked}-{op_ref}", "method": method, "args": args})
            require(reply.get("ok") is True, f"{method} of {who}")
            return reply["data"]

        for who, amount, places in (("alice", 100, ("src/app.rs", "src/peer.rs")), ("bob", 50, ("src/bob.rs",))):
            ask(who, "workspace.budget.carve", agent=who, amount=amount, cleanup_reserve=5, final_turn_reserve=5)
            for place in places:
                ask(who, "workspace.lease.acquire", path=place, reason="fos-zckc7.2-socket")
        # Its session is a record that everybody sees, so it must be older than the saved receipt.
        ask("operator", "workspace.situation")

        # Drop first reply through a real relay AFTER upstream Witness commit
        proxy = root / "sock-drop.sock"
        observed: list[dict[str, object]] = []
        session_secret(nerve_sock, "alice")
        share_sessions(nerve_sock, proxy)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.settimeout(5)
            listener.bind(str(proxy))
            listener.listen(1)

            def drop_once() -> None:
                try:
                    client, _ = listener.accept()
                    with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
                        client.settimeout(5)
                        upstream.settimeout(5)
                        upstream.connect(str(nerve_sock))
                        with client.makefile("rb") as req_s, upstream.makefile("rb") as rep_s:
                            upstream.sendall(req_s.readline(65537))
                            observed.append(hst02.read(rep_s.readline(1048577)))
                except (OSError, ValueError):
                    return

            t = threading.Thread(target=drop_once)
            t.start()
            client_saw_drop = False
            try:
                send_nerve_rpc(
                    proxy,
                    {
                        "request_id": f"sock-edit-{op_ref}",
                        "surface": "fos",
                        "principal": "alice",
                        "tool_participating": True,
                        "op_id": f"op-sock-edit-{op_ref}",
                        "method": "workspace.edit",
                        "args": {"path": "src/app.rs", "content": private_b, "cost": 2, "idempotency_key": key},
                    },
                )
            except (OSError, ValueError):
                client_saw_drop = True
            finally:
                t.join(timeout=10)
        require(client_saw_drop and len(observed) == 1 and observed[0].get("ok") is True, "lost reply drop")
        orig = observed[0]["data"]
        assert isinstance(orig, dict)
        require(orig["charged"] == 2 and orig["replayed"] is False and orig["budget_available_after"] == 88, "first charge")

        journal = profile / "witness.log"
        cut = journal.read_bytes()
        require(key.encode("utf-8") not in cut and private_b.encode("utf-8") not in cut, "journal non-disclosure")

        st = send_nerve_rpc(
            nerve_sock,
            {
                "request_id": f"sock-st-{op_ref}",
                "surface": "fos",
                "principal": "alice",
                "tool_participating": True,
                "op_id": f"op-sock-st-{op_ref}",
                "method": "workspace.edit.status",
                "args": {"idempotency_key": key},
            },
        )
        require(st.get("ok") is True, "status recovery")
        saved = st["data"]
        assert isinstance(saved, dict)
        require(
            saved["op_id"] == orig["op_id"]
            and saved["witness_seq"] == orig["witness_seq"]
            and saved["charged"] == 0
            and saved["replayed"] is True,
            "status receipt match",
        )

        # Reconcile via live op.reconcile on the same socket
        sock_rec = send_nerve_rpc(
            nerve_sock,
            {
                "request_id": f"sock-rec-{op_ref}",
                "surface": "fos",
                "principal": "alice",
                "tool_participating": True,
                "op_id": f"op-sock-rec-{op_ref}",
                "method": "op.reconcile",
                "args": {"op_id": saved["op_id"]},
            },
        )
        require(
            sock_rec.get("ok") is True
            and sock_rec["data"]["op_id"] == saved["op_id"]
            and sock_rec["data"]["status"] == "Committed"
            and sock_rec["data"]["commit_seq"] == saved["witness_seq"]
            and sock_rec["data"]["execution_count"] == 1
            and sock_rec["data"]["effect_repeated"] is False,
            "socket op.reconcile agreement",
        )

        # The balance in the view is that of the log, which holds one edit.
        rows = [json.loads(line) for line in cut.splitlines()]
        commits = [r for r in rows if r["kind"] == "OpCommit" and r["payload"].get("method") == "workspace.edit"]
        require([(r["op_id"], r["seq"]) for r in commits] == [(saved["op_id"], saved["witness_seq"])], "one commit")
        balance = [b["budget"] for b in ask("operator", "workspace.situation")["child_budgets"] if b["agent"] == "alice"]
        require([(b["spent"], b["available"]) for b in balance] == [(2, 88)], "balance")
        require(journal.read_bytes() == cut, "reads leave the log as it was")

        # Optional nervec fos surface agrees on the exact same stored operation
        if nervec is not None:
            nv = subprocess.run(
                [
                    str(nervec), "fos", "--nerve", str(ROOT / "nerve/workspace.nerve"),
                    "workspace", "edit-status", "--principal", "alice", "--idempotency-key", key,
                    "--plane-socket", str(nerve_sock), "--format", "json",
                ],
                capture_output=True, text=True, timeout=20,
            )
            require(nv.returncode == 0 and key not in nv.stdout + nv.stderr, "nervec_fos status")
            nv_d = hst02.read(nv.stdout)["data"]
            require(
                nv_d["op_id"] == saved["op_id"]
                and nv_d["witness_seq"] == saved["witness_seq"]
                and nv_d["charged"] == 0
                and nv_d["replayed"] is True,
                "nervec_fos receipt agreement",
            )
            nervec_res = {"status": "passed", "op_id": nv_d["op_id"], "witness_seq": nv_d["witness_seq"]}

        # Cold restart from witness.log alone (empty Atlas / no Depot)
        cold_prof = root / "sock-cold"
        cold_prof.mkdir(mode=0o700)
        (cold_prof / "witness.log").write_bytes(cut)
        cold = subprocess.Popen(
            [str(plane), "workspace-serve", "--profile", str(cold_prof), "--workspace", str(workspace),
             "--max-requests", "1", "--timeout-secs", "10"],
            stdout=subprocess.PIPE, text=True,
        )
        try:
            require(cold.stdout is not None and bool(select.select([cold.stdout], [], [], 8)[0]), "cold ready")
            cold_ready = json.loads(cold.stdout.readline())
            share_sessions(nerve_sock, Path(cold_ready["nerve_sock"]))
            cold_st = send_nerve_rpc(
                Path(cold_ready["nerve_sock"]),
                {
                    "request_id": f"cold-st-{op_ref}",
                    "surface": "fos",
                    "principal": "alice",
                    "tool_participating": True,
                    "op_id": f"op-cold-st-{op_ref}",
                    "method": "workspace.edit.status",
                    "args": {"idempotency_key": key},
                },
            )
            require(cold_st.get("ok") is True and cold_st["data"] == saved, "cold status agreement")
            require(cold.wait(timeout=12) == 0 and (cold_prof / "witness.log").read_bytes() == cut, "cold teardown")
        finally:
            if cold.poll() is None:
                cold.kill()
                cold.wait(timeout=5)
            if cold.stdout is not None:
                cold.stdout.close()

        # Exact replay + target/cost/content conflicts + fresh key on second file
        exact = send_nerve_rpc(
            nerve_sock,
            {
                "request_id": f"sock-exact-{op_ref}",
                "surface": "fos",
                "principal": "alice",
                "tool_participating": True,
                "op_id": f"op-sock-exact-{op_ref}",
                "method": "workspace.edit",
                "args": {"path": "src/app.rs", "content": private_b, "cost": 2, "idempotency_key": key},
            },
        )
        # Only the answer to a question has the digest of the view. A receipt for an agent has none, first or repeated.
        receipt = {name: value for name, value in saved.items() if name != "atlas_cut_digest"}
        require("atlas_cut_digest" in saved and "atlas_cut_digest" not in orig, "digest of the view")
        require(exact.get("ok") is True and exact["data"] == receipt and journal.read_bytes() == cut, "exact socket replay")

        for label, rel, body, cost in (
            ("target", "src/peer.rs", private_b, 2),
            ("cost", "src/app.rs", private_b, 3),
            ("content", "src/app.rs", "changed-sock", 2),
        ):
            conf = send_nerve_rpc(
                nerve_sock,
                {
                    "request_id": f"sock-conf-{label}-{op_ref}",
                    "surface": "fos",
                    "principal": "alice",
                    "tool_participating": True,
                    "op_id": f"op-sock-conf-{label}-{op_ref}",
                    "method": "workspace.edit",
                    "args": {"path": rel, "content": body, "cost": cost, "idempotency_key": key},
                },
            )
            require(
                conf.get("ok") is False
                and conf["error"]["code"] == "IDEMPOTENCY_CONFLICT"
                and journal.read_bytes() == cut
                and (workspace / "src/app.rs").read_text(encoding="utf-8") == private_b
                and (workspace / "src/peer.rs").read_bytes() == b"P",
                f"socket conflict {label}",
            )

        fresh = send_nerve_rpc(
            nerve_sock,
            {
                "request_id": f"sock-fresh-{op_ref}",
                "surface": "fos",
                "principal": "alice",
                "tool_participating": True,
                "op_id": f"op-sock-fresh-{op_ref}",
                "method": "workspace.edit",
                "args": {"path": "src/peer.rs", "content": "Q", "cost": 2, "idempotency_key": fresh_key},
            },
        )
        require(
            fresh.get("ok") is True
            and fresh["data"]["charged"] == 2
            and fresh["data"]["replayed"] is False
            and fresh["data"]["budget_available_after"] == 86
            and (workspace / "src/peer.rs").read_bytes() == b"Q",
            "socket fresh key",
        )
        # The same key from another agent names another operation.
        others = ask("bob", "workspace.edit", path="src/bob.rs", content="B1", cost=2, idempotency_key=key)
        require(
            others["op_id"] != saved["op_id"]
            and others["charged"] == 2
            and others["replayed"] is False
            and others["budget_available_after"] == 38
            and (workspace / "src/bob.rs").read_bytes() == b"B1"
            and (workspace / "src/app.rs").read_text(encoding="utf-8") == private_b,
            "socket scoped key",
        )

        # Authenticated epoch, dry-run zero-mutation, session isolation & compaction over live socket (`fos-zckc7.1`).
        adv_ep = approved_rpc(
            nerve_sock,
            {
                "request_id": f"sock-ep1-{op_ref}",
                "surface": "fos",
                "principal": "operator",
                "tool_participating": True,
                "op_id": f"op-sock-ep1-{op_ref}",
                "method": "workspace.epoch.advance",
                "args": {"epoch": 1},
            },
        )
        require(adv_ep.get("ok") is True and adv_ep["data"]["idempotency_epoch"] == 1, "socket epoch advance")
        cut_ep1 = journal.read_bytes()
        stale_ep = send_nerve_rpc(
            nerve_sock,
            {
                "request_id": f"sock-stale-{op_ref}",
                "surface": "fos",
                "principal": "alice",
                "tool_participating": True,
                "op_id": f"op-sock-stale-{op_ref}",
                "method": "workspace.edit",
                "args": {
                    "path": "src/peer.rs",
                    "content": "STALE_SHOULD_NOT_WRITE",
                    "cost": 1,
                    "idempotency_key": f"k-stale-{op_ref}",
                    "key_session": "sess-e2e-a",
                    "key_epoch": 0,
                },
            },
        )
        require(
            stale_ep.get("ok") is False
            and stale_ep["error"]["code"] == "STALE_EPOCH"
            and journal.read_bytes() == cut_ep1
            and (workspace / "src/peer.rs").read_bytes() == b"Q",
            "socket stale epoch refusal",
        )
        dry_ep = send_nerve_rpc(
            nerve_sock,
            {
                "request_id": f"sock-dry-{op_ref}",
                "surface": "fos",
                "principal": "alice",
                "tool_participating": True,
                "op_id": f"op-sock-dry-{op_ref}",
                "method": "workspace.edit",
                "args": {
                    "path": "src/peer.rs",
                    "content": "DRY_PREVIEW_ONLY",
                    "cost": 2,
                    "idempotency_key": f"k-ep1-{op_ref}",
                    "key_session": "sess-e2e-a",
                    "key_epoch": 1,
                    "dry_run": True,
                },
            },
        )
        require(
            dry_ep.get("ok") is True
            and dry_ep["data"]["dry_run"] is True
            and dry_ep["data"]["effect"]["details"]["charged"] == "0"
            and journal.read_bytes() == cut_ep1
            and (workspace / "src/peer.rs").read_bytes() == b"Q",
            "socket dry-run zero mutation",
        )
        live_ep1 = send_nerve_rpc(
            nerve_sock,
            {
                "request_id": f"sock-live-ep1-{op_ref}",
                "surface": "fos",
                "principal": "alice",
                "tool_participating": True,
                "op_id": f"op-sock-live-ep1-{op_ref}",
                "method": "workspace.edit",
                "args": {
                    "path": "src/peer.rs",
                    "content": "R_EPOCH_1",
                    "cost": 2,
                    "idempotency_key": f"k-ep1-{op_ref}",
                    "key_session": "sess-e2e-a",
                    "key_epoch": 1,
                },
            },
        )
        require(
            live_ep1.get("ok") is True
            and live_ep1["data"]["charged"] == 2
            and live_ep1["data"]["idempotency_epoch"] == 1
            and (workspace / "src/peer.rs").read_bytes() == b"R_EPOCH_1",
            "socket epoch-1 scoped live edit after dry-run",
        )
        cross_sess = send_nerve_rpc(
            nerve_sock,
            {
                "request_id": f"sock-xsess-{op_ref}",
                "surface": "fos",
                "principal": "alice",
                "tool_participating": True,
                "op_id": f"op-sock-xsess-{op_ref}",
                "method": "workspace.edit.status",
                "args": {
                    "idempotency_key": f"k-ep1-{op_ref}",
                    "key_session": "sess-e2e-b",
                    "key_epoch": 1,
                },
            },
        )
        require(
            cross_sess.get("ok") is False and cross_sess["error"]["code"] == "OUTCOME_UNKNOWN",
            "socket cross-session status isolation",
        )
        # A position belongs to its reader. Alice was told her own, which can be another record for this caller.
        own_head = ask("operator", "workspace.situation")["witness_head_seq"]
        compact_ep1 = approved_rpc(
            nerve_sock,
            {
                "request_id": f"sock-compact-{op_ref}",
                "surface": "fos",
                "principal": "operator",
                "tool_participating": True,
                "op_id": f"op-sock-compact-{op_ref}",
                "method": "workspace.idem.compact",
                "args": {"compact_through_seq": own_head},
            },
        )
        require(
            compact_ep1.get("ok") is True and compact_ep1["data"]["compacted_keys"] == 4,
            "socket durable compaction",
        )
        cut_post_compact = journal.read_bytes()
        post_compact_retry = send_nerve_rpc(
            nerve_sock,
            {
                "request_id": f"sock-post-compact-{op_ref}",
                "surface": "fos",
                "principal": "alice",
                "tool_participating": True,
                "op_id": f"op-sock-post-compact-{op_ref}",
                "method": "workspace.edit",
                "args": {
                    "path": "src/peer.rs",
                    "content": "R_EPOCH_1",
                    "cost": 2,
                    "idempotency_key": f"k-ep1-{op_ref}",
                    "key_session": "sess-e2e-a",
                    "key_epoch": 1,
                },
            },
        )
        require(
            post_compact_retry.get("ok") is False
            and post_compact_retry["error"]["code"] == "OUTCOME_UNKNOWN"
            and journal.read_bytes() == cut_post_compact,
            "socket compacted key refuses silent re-execution",
        )

        # Also exercise MCP on this running workspace-serve profile
        mcp_res = {"status": "passed", **check_mcp(plane, profile, fastmcp, nervec)}
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait(timeout=5)
        if srv.stdout is not None:
            srv.stdout.close()
        if srv.stderr is not None:
            srv.stderr.close()

    # Both have servers of their own, and they take longer than the rest.
    if nervec is not None:
        nervec_res["operations"] = check_nervec_operations(plane, nervec, root)
        nervec_res["methods"] = check_nervec_methods(plane, nervec, root)
    return (
        {
            "status": "passed",
            "redacted_op_ref": op_ref,
            "op_id": saved["op_id"],
            "commit_seq": saved["witness_seq"],
            "spend": 2,
            "available_after_first": 88,
            "available_after_second": 86,
            "conflicts": ["target", "cost", "content"],
            "cold_restart_verified": True,
            "mcp": mcp_res,
            "first_divergence": None,
            "teardown": "clean",
        },
        nervec_res,
    )


class _ReferenceEditAdapter:
    """In-memory model of fos-zckc7.1/fos-zckc7.2 workspace.edit retry contract with injectable mutants."""

    def __init__(self, *, mutant: str | None = None) -> None:
        self.mutant = mutant
        self.files: dict[str, bytes] = {"src/app.rs": b"A", "src/peer.rs": b"P"}
        self.budgets: dict[str, int] = {"alice": 90, "bob": 40}
        self.seq = 10
        self.records: dict[tuple[str, ...], dict[str, object]] = {}
        self.witness: list[str] = []

    def submit(self, agent: str, path: str, content: str, cost: int, key: str) -> dict[str, object]:
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        lookup = (agent, path, key) if self.mutant == "old_agent_path_key_lookup" else (agent, key)
        existing = self.records.get(lookup)
        if existing is not None:
            same_target = existing["path"] == path
            same_content = existing["post_digest"] == digest
            same_cost = True if self.mutant == "content_only_comparison" else (existing["cost"] == cost)
            if not (same_target and same_content and same_cost):
                return {"ok": False, "error": {"code": "IDEMPOTENCY_CONFLICT"}}
            charged = cost if self.mutant == "double_charge_on_replay" else 0
            if charged:
                self.budgets[agent] -= charged
            return {
                "ok": True,
                "data": {
                    "op_id": existing["op_id"],
                    "witness_seq": existing["witness_seq"],
                    "post_digest": existing["post_digest"],
                    "cost": existing["cost"],
                    "charged": charged,
                    "replayed": True,
                    "budget_available_after": self.budgets[agent],
                },
            }
        self.seq += 1
        op_id = f"op-edit-{self.seq}"
        self.budgets[agent] -= cost
        self.files[path] = content.encode("utf-8")
        rec = {
            "op_id": op_id,
            "path": path,
            "post_digest": digest,
            "cost": cost,
            "witness_seq": self.seq,
        }
        self.records[lookup] = rec
        log_key = key if self.mutant == "raw_key_disclosure" else hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
        self.witness.append(f"{op_id}:{log_key}")
        return {
            "ok": True,
            "data": {
                "op_id": op_id,
                "witness_seq": self.seq,
                "post_digest": digest,
                "cost": cost,
                "charged": cost,
                "replayed": False,
                "budget_available_after": self.budgets[agent],
            },
        }

    def status(self, agent: str, key: str, *, surface: str = "cli") -> dict[str, object]:
        matches = [rec for k, rec in self.records.items() if k[0] == agent and k[-1] == key]
        if not matches:
            return {"ok": False, "error": {"code": "NOT_FOUND"}}
        rec = matches[0]
        op_id = f"{rec['op_id']}-wrong" if (self.mutant == "cross_surface_op_mismatch" and surface != "cli") else rec["op_id"]
        return {
            "ok": True,
            "data": {
                "op_id": op_id,
                "witness_seq": rec["witness_seq"],
                "post_digest": rec["post_digest"],
                "cost": rec["cost"],
                "charged": 0,
                "replayed": True,
            },
        }


def verify_edit_retry_protocol(adapter: _ReferenceEditAdapter) -> tuple[bool, str | None]:
    """Independent protocol verifier for fos-zckc7.2; returns (passed, first_divergence)."""
    key = "k-unit-secret-9f8e7d6c"
    first = adapter.submit("alice", "src/app.rs", "B", 2, key)
    if not first.get("ok"):
        return False, "first_edit"
    orig = first["data"]
    assert isinstance(orig, dict)
    if orig["charged"] != 2 or orig["replayed"] is not False or adapter.budgets["alice"] != 88:
        return False, "first_charge"
    if any(key in line for line in adapter.witness):
        return False, "key_disclosure"
    cli_st = adapter.status("alice", key, surface="cli")
    sock_st = adapter.status("alice", key, surface="live_socket")
    if not (cli_st.get("ok") and sock_st.get("ok") and cli_st["data"] == sock_st["data"]):
        return False, "cross_surface_agreement"
    exact = adapter.submit("alice", "src/app.rs", "B", 2, key)
    if (
        not exact.get("ok")
        or exact["data"]["charged"] != 0
        or exact["data"]["replayed"] is not True
        or exact["data"]["op_id"] != orig["op_id"]
        or adapter.budgets["alice"] != 88
    ):
        return False, "exact_replay"
    target_conf = adapter.submit("alice", "src/peer.rs", "B", 2, key)
    if (
        target_conf.get("ok") is not False
        or target_conf["error"]["code"] != "IDEMPOTENCY_CONFLICT"
        or adapter.files["src/peer.rs"] != b"P"
        or adapter.budgets["alice"] != 88
    ):
        return False, "target_conflict"
    cost_conf = adapter.submit("alice", "src/app.rs", "B", 3, key)
    if (
        cost_conf.get("ok") is not False
        or cost_conf["error"]["code"] != "IDEMPOTENCY_CONFLICT"
        or adapter.budgets["alice"] != 88
    ):
        return False, "cost_conflict"
    content_conf = adapter.submit("alice", "src/app.rs", "C", 2, key)
    if (
        content_conf.get("ok") is not False
        or content_conf["error"]["code"] != "IDEMPOTENCY_CONFLICT"
        or adapter.files["src/app.rs"] != b"B"
        or adapter.budgets["alice"] != 88
    ):
        return False, "content_conflict"
    # Scoped uniqueness: distinct principal `bob` may use the same key independently.
    bob_edit = adapter.submit("bob", "src/peer.rs", "P2", 2, key)
    if not bob_edit.get("ok") or bob_edit["data"]["charged"] != 2 or adapter.budgets["bob"] != 38:
        return False, "scoped_uniqueness"
    # Fresh key for alice on second file still succeeds.
    fresh = adapter.submit("alice", "src/peer.rs", "Q", 2, "k-unit-fresh-2")
    if not fresh.get("ok") or fresh["data"]["charged"] != 2 or adapter.files["src/peer.rs"] != b"Q":
        return False, "fresh_key"
    return True, None


def run_edit_retry_unit_controls() -> int:
    """Standalone fos-zckc7.2 seeded-mutant + contract unit suite (no binaries required)."""
    checks: list[dict[str, object]] = []

    def record(name: str, ok: bool, expected: str, observed: str) -> None:
        checks.append({
            "case": name,
            "status": "passed" if ok else "failed",
            "expected": expected,
            "observed": observed,
        })

    ok, div = verify_edit_retry_protocol(_ReferenceEditAdapter())
    record("valid_reference_protocol", ok and div is None, "passed/None", f"{ok}/{div}")

    for mutant, expected_div in (
        ("old_agent_path_key_lookup", "target_conflict"),
        ("content_only_comparison", "cost_conflict"),
        ("double_charge_on_replay", "exact_replay"),
        ("raw_key_disclosure", "key_disclosure"),
        ("cross_surface_op_mismatch", "cross_surface_agreement"),
    ):
        m_ok, m_div = verify_edit_retry_protocol(_ReferenceEditAdapter(mutant=mutant))
        record(
            f"seeded_{mutant}",
            (not m_ok) and m_div == expected_div,
            f"failed/{expected_div}",
            f"{'passed' if m_ok else 'failed'}/{m_div}",
        )

    # Missing-shell three-state exit disposition controls (Doctrine C5)
    rc_missing_ok = classify_missing_shell_exit(socket_ok=True, mcp_ok=True, nervec_ok=True, without_shell=False)
    rc_without_shell = classify_missing_shell_exit(socket_ok=True, mcp_ok=True, nervec_ok=True, without_shell=True)
    rc_socket_fail = classify_missing_shell_exit(socket_ok=False, mcp_ok=True, nervec_ok=True, without_shell=False)
    record(
        "missing_shell_three_state_exit",
        (rc_missing_ok, rc_without_shell, rc_socket_fail) == (2, 0, 1),
        "(2, 0, 1)",
        str((rc_missing_ok, rc_without_shell, rc_socket_fail)),
    )

    failed = [c for c in checks if c["status"] != "passed"]
    print(json.dumps({
        "evidence_class": "Simulated",
        "mode": "unit",
        "status": "passed" if not failed else "failed",
        "passed": len(checks) - len(failed),
        "failed": len(failed),
        "checks": checks,
    }, indent=2, sort_keys=True))
    return 0 if not failed else 1


def check_swarm_retry(fos: Path, plane: Path, root: Path) -> dict:
    """Keep the full 12-agent positive run separate from the fault injection."""
    def require(ok: bool, step: str) -> None:
        if not ok:
            raise ValueError(f"swarm recovery diverged at {step}")

    ws, profile = root / "sw-ws", root / "sw-prof"
    shared = ws / "swarm/ack/shared.txt"
    shared.parent.mkdir(parents=True)
    shared.write_bytes(b"before")
    init = subprocess.run([str(plane), "workspace-init", "--profile", str(profile), "--workspace", str(ws),
                           "--budget", "200", "--cleanup-reserve", "10", "--final-turn-reserve", "10"],
                          capture_output=True, timeout=20)
    require(init.returncode == 0, "initialization")
    journal = profile / "witness.log"
    start = "fos swarm start --run-id ack --actor lead --agents 2 --per-agent 8 --undo --json"
    status = "fos swarm status --run-id ack --actor lead --json"

    @contextmanager
    def serve(directory: Path, count: int):
        with subprocess.Popen(
            [str(plane), "workspace-serve", "--profile", str(directory), "--workspace", str(ws),
             "--max-requests", str(count), "--timeout-secs", "20"],
            stdout=subprocess.PIPE, text=True,
        ) as proc:
            try:
                require(proc.stdout is not None and bool(select.select([proc.stdout], [], [], 8)[0]), "startup")
                ready = json.loads(proc.stdout.readline())
                require(ready.get("event") == "workspace.serve.ready", "socket")
                yield Path(ready["nerve_sock"])
                require(proc.wait(timeout=12) == 0, "exit")
                done = json.loads(proc.stdout.readline())
                require(done["handled_requests"] == count and done["clean_teardown"], "teardown")
            finally:
                if proc.poll() is None:
                    proc.terminate()

    def check_transport(reply, unknown: bool) -> None:
        error = json.loads(reply.stdout)["error"]
        require(reply.returncode == (11 if unknown else 7)
                and error["code"] == ("OUTCOME_UNKNOWN" if unknown else "TRANSPORT_INTERRUPTED")
                and error["wrote"] == ("unknown" if unknown else "none")
                and error["retryable"] is not unknown, "transport outcome")

    # The callers introduce themselves first, so that the log holds nothing but operations afterwards.
    with serve(profile, 2) as own_socket:
        for who in ("lead", "operator"):
            session_secret(own_socket, who)
    before = journal.read_bytes()
    check_transport(run_fos(fos, root / "absent.sock", start), False)
    require(journal.read_bytes() == before, "pre-dispatch")
    with serve(profile, 1) as server:
        lost, original = intercept_reply(fos, server, root / "lost.sock", start)
        check_transport(lost, True)
    cut = journal.read_bytes()
    rows = list(map(json.loads, cut[len(before):].splitlines()))
    commits = [r for r in rows if r["kind"] == "OpCommit"]
    methods = [r["payload"].get("method") for r in commits]
    require(cut.startswith(before) and rows[0]["op_id"] == original["op_id"] == rows[-1]["op_id"]
            and rows[0]["kind"] == "OpIntent" and rows[-1]["kind"] == "OpCommit"
            and rows[-1]["payload"]["receipt"] == original and original["replayed"] is False
            and methods.count("budget.carve") == 2 and methods.count("workspace.edit") == 4
            and methods.count("workspace.undo") == 4 and methods.count("workspace.swarm.run") == 1
            and sum(r["kind"] == "LeaseAcquire" for r in rows) == 4
            and shared.read_bytes() == b"before" and list(ws.rglob("*.txt")) == [shared], "durable cut")
    shared.write_bytes(b"later")
    cold = root / "sw-cold"
    cold.mkdir(mode=0o700)
    (cold / "witness.log").write_bytes(cut)
    expected = {**original, "replayed": True}
    relays = [
        (status, "query.sock", None),
        (start, "wrong.sock", {"actor": "other"}),
        (start, "op.sock", {"op_id": original["op_id"] + "-other"}),
        (start, "seq.sock", {"witness_head_seq": str(original["before_witness_seq"] + 1)}),
        (start, "seq-short.sock", {"witness_head_seq": str(original["before_witness_seq"] + 3)}),
    ]
    # Six commands of one request each, and `fos situation`, which asks three sources.
    direct = 6 + 3
    blocked_file = ws / "swarm/blocked-e2e"
    blocked_file.write_bytes(b"blocks-run-dir")
    with serve(cold, direct + len(relays)) as server:
        share_sessions(own_socket, server)
        for command in (status, start):
            reply = run_fos(fos, server, command)
            require(reply.returncode == 0 and hst02.read(reply.stdout)["data"] == expected, "cold receipt")
        for command in (start.replace("agents 2", "agents 3"), start.replace("agent 8", "agent 9"),
                        start.replace("--undo", "")):
            refusal = run_fos(fos, server, command)
            require(refusal.returncode == 4 and json.loads(refusal.stdout)["error"]["code"]
                    == "IDEMPOTENCY_CONFLICT", "changed arguments")
        blocked = run_fos(fos, server, start.replace("ack", "blocked-e2e"))
        require(blocked.returncode == 4 and json.loads(blocked.stdout)["error"]["code"] == "LEASE_CONFLICT"
                and blocked_file.read_bytes() == b"blocks-run-dir", "blocked ancestor on recovery flow")
        for command, path, corruption in relays:
            reply, observed = intercept_reply(fos, server, root / path, command, corrupt=corruption)
            check_transport(reply, command == start)
            require(observed == expected, "relay receipt")
        view = hst02.read(run_fos(fos, server, "fos situation --json").stdout)["data"]
        require(not view["active_leases"] and sorted((b["agent"], b["budget"]["spent"])
                for b in view["child_budgets"]) == [("ack-agent-1", 2), ("ack-agent-2", 2)], "charges")
    blocked_file.unlink()
    require((cold / "witness.log").read_bytes() == cut and shared.read_bytes() == b"later"
            and list(ws.rglob("*.txt")) == [shared], "replay effects")
    # A new run under contention must elect one dispatch across both clients.
    with serve(profile, 2) as server:
        barrier = threading.Barrier(2, timeout=5)

        def race():
            barrier.wait()
            return run_fos(fos, server, start.replace("ack", "race"))

        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(race) for _ in range(2)]
            replies = [job.result(timeout=26) for job in jobs]
        data = [json.loads(reply.stdout)["data"] for reply in replies]
        require(all(reply.returncode == 0 for reply in replies)
                and sorted(d["replayed"] for d in data) == [False, True]
                and data[0]["op_id"] == data[1]["op_id"], "concurrent callers")
    tail = journal.read_bytes()
    extra = list(map(json.loads, tail[len(cut):].splitlines()))
    require(tail.startswith(cut) and sum(r["kind"] == "OpCommit" and
            r["payload"]["method"] == "workspace.swarm.run" for r in extra) == 1, "one dispatch")
    # An absent socket would return 7 if the command actually reached transport.
    for cmd in (
        "fos swarm start --run-id --undo --json",
        "fos swarm start --run-id valid --actor --undo --json",
        "fos swarm start --agents 2 --json",
        "fos swarm start --run-id valid --agents 2 --agents 3 --json",
        "fos swarm start --run-id valid --actor a --actor b --json",
        "fos swarm start --run-id valid --per-agent 7 --per-agent 8 --json",
        "fos swarm start --run-id valid --undo --undo --json",
        "fos swarm start --run-id --json ack",
        "fos swarm start --run-id valid --actor --json lead",
        "fos swarm start --run-id valid --agents --json 2",
        "fos swarm start --run-id valid --per-agent --json 8",
        "fos swarm start --run-id valid --agents +2 --json",
        "fos swarm start --run-id -bad --json",
        "fos swarm start --run-id foo/bar --json",
        "fos swarm start --run-id valid --json --json",
        "fos swarm --json start --run-id valid",
    ):
        invalid = run_fos(fos, root / "absent.sock", cmd)
        require(invalid.returncode == 2 and json.loads(invalid.stdout)["error"]["code"] == "INVALID_ARGUMENT",
                f"ambiguous arguments {cmd}")
    return {"recovered_seq": original["witness_head_seq"], "edits": methods.count("workspace.edit"),
            "undo": methods.count("workspace.undo"), "concurrent_replays": sum(d["replayed"] for d in data)}


def _build_ustar_layer(items: list[tuple[str, str, int, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, kind, mode, data in items:
            ti = tarfile.TarInfo(name=name)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.mtime = 0
            ti.uname = ""
            ti.gname = ""
            if kind in ("dir", "link"):
                ti.type = tarfile.DIRTYPE if kind == "dir" else tarfile.SYMTYPE
                ti.linkname = os.fsdecode(data)
                ti.size = 0
                tf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def elf_that_makes(path: Path, machine: int) -> bytes:
    """The smallest Linux program for x86-64 (62) or aarch64 (183) that makes this empty file: openat, exit_group."""
    if machine == 183:
        code = struct.pack("<9I", 0x92800C60, 0x10000101, 0xD2800822, 0xD2803003, 0xD2800708, 0xD4000001,
                           0xD2800000, 0xD2800BC8, 0xD4000001)
    else:
        code = bytes.fromhex("b801010000 bf9cffffff 488d3516000000 ba41000000 41ba80010000 0f05 b8e7000000 31ff 0f05")
    base, entry = 0x400000, 64 + 56
    data = code + os.fsencode(path) + b"\0"
    head = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, machine, 1, base + entry, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    size = entry + len(data)
    return head + struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000) + data


def check_zone_programs(plane: Path, fos: Path, root: Path) -> dict[str, object]:
    """A zone has the files of its image, and no program of it starts without confinement (fos-jump3). Each program of
    this image makes a file outside the zone, so a start is seen here, whatever the shell says."""
    place = root / "zone-programs"
    work, made, layers = place / "w", place / "made", place / "w/layers"
    for each in (work, made, layers):
        each.mkdir(parents=True)
    linux = platform.system() == "Linux"
    own = {"x86_64": 62, "amd64": 62, "aarch64": 183, "arm64": 183}[platform.machine().lower()]
    programs = {
        "bin/probe": elf_that_makes(made / "probe", own),
        "bin/other": elf_that_makes(made / "other", 245 - own),
        "bin/broken": elf_that_makes(made / "broken", own)[:63],
        "bin/ls": f"#!/bin/sh\n: > '{made}/ls'\n".encode(),
        "etc/os-release": b"NAME=programs\n",
    }
    swapped = elf_that_makes(made / "swapped", own)
    env = {name: value for name, value in os.environ.items() if name != "FOS_NERVE_SOCK"}
    server = hst02.Plane(plane, place / "p", work)

    def need(good: object, what: str, detail: object = "") -> None:
        if not good:
            raise ValueError(f"zone programs: {what}: {detail!r}")

    def shell(script: str, *options: object) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(fos), *map(str, options), "-c", script], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=300, env=env)

    def files(top: Path) -> dict[str, bytes]:
        return {str(path.relative_to(top)): path.read_bytes() for path in top.rglob("*") if path.is_file()}

    def image(name: str, *items: tuple[str, str, int, bytes]) -> str:
        data = _build_ustar_layer([("bin", "dir", 0o755, b""), ("etc", "dir", 0o755, b""), *items])
        (layers / f"{name}.tar").write_bytes(data)
        return f"fos image import {name}:1 layers/{name}.tar@{hashlib.sha256(data).hexdigest()}"

    # Each of them works here, and its file shows it. A Mac runs only the script.
    seen = []
    for name in ["bin/ls", *(["bin/probe"] if linux else [])]:
        program = place / Path(name).name
        program.write_bytes(programs[name])
        program.chmod(0o755)
        subprocess.run([str(program)], check=True, timeout=60)
        need((made / program.name).exists(), "a started program is seen", name)
        (made / program.name).unlink()
        seen.append(program.name)
    (place / "swapped").write_bytes(swapped)

    here = "CONFINEMENT_UNAVAILABLE" if linux else "UNSUPPORTED_HOST_ELF_EXEC"
    asks = [
        ("/bin/probe", 15, here, "bin/probe"),
        ("probe a b", 15, here, "bin/probe"),
        ("/bin/other", 15, "UNSUPPORTED_HOST_ELF_EXEC", "bin/other"),
        ("/bin/broken", 15, "NOT_A_PROGRAM", "bin/broken"),
        # The shell has commands with these names. This image has another `ls`, and none of the others.
        ("ls /etc", 15, "CONFINEMENT_UNAVAILABLE", "bin/ls"),
        ("cat /etc/os-release", 3, "COMMAND_NOT_FOUND", None),
        ("/bin/busybox cat /etc/os-release", 3, "COMMAND_NOT_FOUND", None),
    ]
    try:
        need(server.command("workspace-init", [], "--budget", "1000")["ok"] and server.serve()["ok"], "a server")
        sock = server.profile / "nerve.sock"
        items = [(name, "file", 0o755, data) for name, data in programs.items()]
        for script in (image("programs", *items), image("linked", *items, ("bin/sh", "link", 0o777, b"ls"))):
            done = shell(script, "--nerve-sock", sock)
            need(done.returncode == 0, "import", (done.stdout, done.stderr))

        digests, volume = set(), place / "root.ext4"
        for zone, options in (("host", []), ("volume", ["--root-image", volume, "--init-root"])):
            others = {name: data for name, data in files(work).items() if not name.startswith(f"zones/{zone}/")}
            script = [f"fos zone create {zone} --image programs:1 || exit 99"]
            script += [f"fos zone exec {zone} -- {cmd}; echo code=$?" for cmd, *_ in asks]
            script += [f"fos zone install-elf {zone} /bin/probe {place}/swapped",
                       f"fos zone exec {zone} -- /bin/probe; echo code=$?", f"fos zone status {zone}",
                       f"fos zone exec {zone} --builtin -- cat /etc/os-release; echo code=$?", f"fos zone status {zone}"]
            done = shell("\n".join(script), "--nerve-sock", sock, *options)
            need(not list(made.iterdir()), f"{zone}: a program of a zone was started",
                 (sorted(path.name for path in made.iterdir()), done.stdout, done.stderr))
            codes, told = [int(code) for code in re.findall(r"(?m)^code=(\d+)$", done.stdout)], done.stderr.splitlines()
            need(done.returncode == 0 and codes == [*(code for _, code, *_ in asks), 15, 0], f"{zone}: exit codes",
                 (codes, done.stdout, done.stderr))
            said = [(why, programs[name] if name else None) for _, _, why, name in asks] + [(here, swapped)]
            need(len(told) == len(said), f"{zone}: one line for each refusal", told)
            for line, (why, data) in zip(told, said):
                need(line.startswith(f"{why}: ") and (data is None or hashlib.sha256(data).hexdigest() in line),
                     f"{zone}: the refusal says why and names the file", line)
            before, after = re.findall(r"(?m)^zone=.*$", done.stdout)
            need(" execs=0 last_exec_mode=none " in before and " execs=1 last_exec_mode=confined_builtin " in after,
                 f"{zone}: only the command of fos counts", (before, after))
            need("\nNAME=programs\n" in done.stdout, f"{zone}: a command of fos reads the file", done.stdout)
            digests |= set(re.findall(r" image_digest=(blake3:[0-9a-f]{64}) ", before))
            # On the volume the zone has its own copy, so there the swapped file is not in the plane's.
            kept = {**programs, "bin/probe": swapped} if zone == "host" else programs
            need(files(work) == {**others, **{f"zones/{zone}/{name}": data for name, data in kept.items()}},
                 f"{zone}: no other file changed", sorted(files(work)))
        need(len(digests) == 1, "one image has one digest", digests)

        # An image that the volume cannot hold makes no zone there. The one from before stays.
        done = shell("fos zone create links --image linked:1; echo code=$?; ls /zones; fos zone list", "--nerve-sock", sock,
                     "--root-image", volume)
        need("is a link" in done.stderr and re.fullmatch(r"code=16\nvolume\nvolume state=open .*\n", done.stdout),
             "an image with a link", (done.stdout, done.stderr))

        # Without a plane there is no image, and nothing is written.
        bare = place / "bare.ext4"
        need(shell("true", "--root-image", bare, "--init-root").returncode == 0, "a volume")
        before = bare.read_bytes()
        for options in ([], ["--root-image", bare]):
            done = shell("fos zone create named --image programs:1; echo code=$?; fos zone list", *options)
            need(done.stdout == "code=7\n" and done.stderr.startswith("PLANE_UNAVAILABLE: "), "an image without a plane",
                 (done.stdout, done.stderr))
        need(bare.read_bytes() == before, "a refused zone leaves the volume as it was")
        done = shell("fos zone create small && fos zone exec small -- cat /etc/os-release", "--root-image", bare)
        need(done.returncode == 0 and 'IMAGE="frankenos:minimal"' in done.stdout, "the fixture needs no plane",
             (done.stdout, done.stderr))
        need(not list(made.iterdir()), "a program was started in the end")
        return {"status": "passed", "started_by_the_harness": seen, "started_in_a_zone": 0, "refused": 2 * (len(asks) + 1)}
    finally:
        server.close()


def run_mismatch_socket_control(fos_bin: Path, scratch: Path) -> tuple[bool, str]:
    sock_path = scratch / "bad-nerve.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(1)
    srv.settimeout(5.0)
    seen: list[str] = []

    def serve_once() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(4096).decode("utf-8", errors="replace")
                seen.append(data)
                reply = json.dumps({
                    "ok": True,
                    "meta": {"request_id": "WRONG-REQ-ID", "posture": "COOPERATIVE_GATE"},
                    "data": {},
                }) + "\n"
                conn.sendall(reply.encode("utf-8"))
        finally:
            srv.close()

    t = threading.Thread(target=serve_once, daemon=True)
    t.start()
    res = run_fos(fos_bin, sock_path, "fos atlas query")
    t.join(timeout=5.0)
    ok = res.returncode == 14 and "MISMATCHED_REQUEST_ID" in res.stderr and len(seen) == 1
    return ok, f"rc={res.returncode} stderr={res.stderr.strip()!r}"


def check_mcp(
    plane: Path,
    profile: Path,
    client: Path | None,
    nervec: Path | None,
    fos_sh: Path | None = None,
) -> dict:
    """Exercise a fresh stdio channel, malformed-frame recovery, fos mcp serve, and stock FastMCP."""
    adapter = [str(plane.resolve()), "mcp-stdio", "--profile", str(profile)]
    tool = "fos_workspace_situation"
    params = {"name": tool, "arguments": {"workspace": "bound", "fields": "budget_total"}}
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": meta}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": meta}},
        {"jsonrpc": "2.0", "id": "2", "method": "tools/call", "params": {"_meta": meta, **params}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"_meta": meta, "name": "workspace.edit", "arguments": {}}},
    ]
    wire = "".join(json.dumps(m) + "\n" for m in messages)
    probe = subprocess.run(adapter, input=wire, text=True, capture_output=True, timeout=10)
    replies = [json.loads(line) for line in probe.stdout.splitlines()]
    if probe.returncode or [r["id"] for r in replies] != [1, 2, "2", 3]:
        raise ValueError("MCP frame count or correlation mismatch")
    discovery, listed, called, denied = (r["result"] for r in replies)
    if discovery["supportedVersions"] != ["2026-07-28"] or "tools" not in discovery["capabilities"]:
        raise ValueError("MCP version or capability mismatch")
    if [t["name"] for t in listed["tools"]] != [tool]:
        raise ValueError("MCP observer catalogue differs from its grant")
    schema = listed["tools"][0]["inputSchema"]
    if schema["required"] or [one.get("enum") for one in schema["properties"]["workspace"]["anyOf"]] != [["bound"], None]:
        raise ValueError("MCP workspace input schema mismatch")
    if called["isError"] or called["structuredContent"]["data"] != {"budget_total": "1000"}:
        raise ValueError("MCP field projection or wide integer encoding mismatch")
    if not denied["isError"] or denied["structuredContent"]["error"]["code"] != "PERMISSION_DENIED":
        raise ValueError("MCP hidden mutator was not refused")

    # Verify stdio adapter recovers cleanly from invalid JSON (-32700),
    # malformed notifications (-32600 without stream desync), and invalid IDs (-32600).
    recovery_wire = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "e2e-stdio", "version": "1"},
        }}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        "{not-json",
        json.dumps({"jsonrpc": "1.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": True, "method": "ping"}),
        json.dumps({"jsonrpc": "2.0", "id": 11, "method": "ping"}),
    ]) + "\n"
    rec_probe = subprocess.run(adapter, input=recovery_wire, text=True, capture_output=True, timeout=10)
    rec_replies = [json.loads(line) for line in rec_probe.stdout.splitlines()]
    if (
        rec_probe.returncode != 0
        or len(rec_replies) != 5
        or rec_replies[0].get("id") != 10
        or rec_replies[1].get("id") is not None or rec_replies[1].get("error", {}).get("code") != -32700
        or rec_replies[2].get("id") is not None or rec_replies[2].get("error", {}).get("code") != -32600
        or rec_replies[3].get("id") is not None or rec_replies[3].get("error", {}).get("code") != -32600
        or rec_replies[4].get("id") != 11 or "result" not in rec_replies[4]
    ):
        raise ValueError(
            f"MCP stdio malformed-frame recovery mismatch (rc={rec_probe.returncode}): {rec_replies!r}"
        )

    observed = {
        "stdio_frames": len(replies),
        "stdio_recovery_frames": len(rec_replies),
        "fos_mcp_serve": "did-not-run",
        "fastmcp": "did-not-run",
        "schema": "did-not-run",
    }
    if fos_sh is not None:
        fos_adapter = [
            str(fos_sh.resolve()), "mcp", "serve",
            "--profile", str(profile),
            "--hosted-plane", str(plane.resolve()),
        ]
        fos_probe = subprocess.run(fos_adapter, input=wire, text=True, capture_output=True, timeout=10)
        fos_replies = [json.loads(line) for line in fos_probe.stdout.splitlines()]
        if fos_probe.returncode != 0 or fos_replies != replies:
            raise ValueError(
                f"fos mcp serve modern probe diverged from hosted-plane mcp-stdio (rc={fos_probe.returncode})"
            )
        fos_rec = subprocess.run(fos_adapter, input=recovery_wire, text=True, capture_output=True, timeout=10)
        fos_rec_replies = [json.loads(line) for line in fos_rec.stdout.splitlines()]
        if (
            fos_rec.returncode != 0
            or len(fos_rec_replies) != 5
            or fos_rec_replies[1].get("error", {}).get("code") != -32700
            or fos_rec_replies[2].get("error", {}).get("code") != -32600
            or fos_rec_replies[4].get("id") != 11
        ):
            raise ValueError(f"fos mcp serve malformed-frame recovery failed (rc={fos_rec.returncode})")
        bad_env = {k: v for k, v in os.environ.items() if k not in ("FOS_PLANE_PROFILE", "FOS_NERVE_SOCK")}
        missing_prof = subprocess.run(
            [str(fos_sh.resolve()), "mcp", "serve", "--hosted-plane", str(plane.resolve())],
            input="", text=True, capture_output=True, timeout=10, env=bad_env,
        )
        if missing_prof.returncode != 2:
            raise ValueError(
                f"fos mcp serve without --profile must fail closed with exit 2, got {missing_prof.returncode}"
            )
        conflict_flags = subprocess.run(
            [
                str(fos_sh.resolve()), "mcp", "serve",
                "--profile", str(profile),
                "--nerve-sock", str(profile / "nerve.sock"),
                "--hosted-plane", str(plane.resolve()),
            ],
            input="", text=True, capture_output=True, timeout=10, env=bad_env,
        )
        if conflict_flags.returncode != 2:
            raise ValueError(
                f"fos mcp serve with conflicting --profile and --nerve-sock must fail closed with exit 2, got {conflict_flags.returncode}"
            )
        # Explicit --nerve-sock must beat ambient FOS_PLANE_PROFILE env var.
        override_env = dict(bad_env)
        override_env["FOS_PLANE_PROFILE"] = str(profile / "does-not-exist")
        cli_wins = subprocess.run(
            [
                str(fos_sh.resolve()),
                "--nerve-sock", str(profile / "nerve.sock"),
                "mcp", "serve",
                "--hosted-plane", str(plane.resolve()),
            ],
            input=wire, text=True, capture_output=True, timeout=10, env=override_env,
        )
        cli_wins_replies = [json.loads(line) for line in cli_wins.stdout.splitlines()]
        if cli_wins.returncode != 0 or cli_wins_replies != replies:
            raise ValueError(
                f"fos mcp serve explicit --nerve-sock did not beat ambient FOS_PLANE_PROFILE (rc={cli_wins.returncode})"
            )
        observed["fos_mcp_serve"] = "passed"
    if nervec is not None:
        bundle = profile.parent / "generated"
        generated = subprocess.run(
            [str(nervec.resolve()), "generate", str(ROOT / "nerve/workspace.nerve"), "--out", str(bundle)],
            text=True, capture_output=True, timeout=20,
        )
        if generated.returncode:
            raise ValueError(f"nervec generate failed (exit {generated.returncode})")
        catalogue = json.loads((bundle / "mcp_tools.json").read_text(encoding="utf-8"))
        descriptor, = [entry for entry in catalogue["tools"] if entry["name"] == tool]
        binding = descriptor["schema"]
        if (binding["schema_id"] != "fos.workspace.situation.v3" or binding["tier"] != "core"
                or binding["effect"] != "R0" or binding["requires"] or binding["returns"] != "SituationReport"):
            raise ValueError("generated workspace observer binding changed")
        if called["structuredContent"]["meta"]["schema"] != binding["schema_id"]:
            raise ValueError("the live reply names another form than its definition")
        expected = descriptor["inputSchema"]
        expected["properties"]["workspace"]["anyOf"][0]["enum"] = ["bound"]
        if schema != expected:
            raise ValueError("MCP schema differs from the scoped Nerve descriptor")
        observed["schema"] = binding["schema_id"]
    if client is None:
        return observed
    client = client.resolve()

    # Keep the upstream client out of the service's dependency closure.
    cases = []
    for policy in ("legacy-only", "modern-only"):
        inspect = subprocess.run(
            [str(client), "inspect", "--format", "json", "--protocol-policy", policy, *adapter],
            text=True, capture_output=True, timeout=15,
        )
        if inspect.returncode or [t["name"] for t in json.loads(inspect.stdout)["tools"]] != [tool]:
            raise ValueError(f"FastMCP {policy} discovery failed (exit {inspect.returncode})")
        cases.append(f"{policy}/inspect")
        def invoke(name: str, arguments: dict) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [str(client), "call", name, "--protocol-policy", policy, "--json",
                 "--arguments", json.dumps(arguments), "--server", adapter[0],
                 *(f"--server-arg={arg}" for arg in adapter[1:])],
                text=True, capture_output=True, timeout=15,
            )

        call = invoke(tool, params["arguments"])
        if call.returncode:
            raise ValueError(f"FastMCP {policy} invocation failed (exit {call.returncode})")
        result = json.loads(call.stdout)
        envelope = json.loads(result["content"][0]["text"])
        if (result.get("isError") or result["structuredContent"] != envelope or envelope["ok"] is not True or
                envelope["data"] != {"budget_total": "1000"} or
                envelope["meta"]["posture"] != "OBSERVE_ONLY"):
            raise ValueError(f"FastMCP {policy} receipt mismatch")
        cases.append(f"{policy}/call")
        # Bypass discovery and name a hidden method directly. A CLI parse
        # failure or a transport error must never count as a policy refusal.
        blocked = invoke("fos_workspace_edit", {})
        if blocked.returncode != 1:
            raise ValueError(f"FastMCP {policy} hidden edit returned exit {blocked.returncode}")
        failure = json.loads(blocked.stdout)
        refusal = failure["structuredContent"]
        if (failure["isError"] is not True or refusal["ok"] is not False
                or refusal["error"]["code"] != "PERMISSION_DENIED"
                or json.loads(failure["content"][0]["text"]) != refusal):
            raise ValueError(f"FastMCP {policy} hidden edit did not yield a scoped refusal")
        cases.append(f"{policy}/denied")
    observed["fastmcp"] = {"passed": cases, "sha256": hashlib.sha256(client.read_bytes()).hexdigest()}
    return observed


def main() -> int:
    parser = argparse.ArgumentParser(description="Live two-process fos-sh <-> hosted-plane nerve.sock E2E.")
    parser.add_argument("--fos-sh", type=Path, default=None)
    parser.add_argument("--hosted-plane", type=Path, default=None)
    parser.add_argument("--nervec", type=Path, default=None)
    parser.add_argument("--fastmcp", type=Path, help="Also require a stock FastMCP CLI to inspect and invoke both protocols")
    parser.add_argument("--tree", default=os.getenv("FOS_SOURCE_TREE", "unbound"), help="Exported source tree identity")
    parser.add_argument("--without-shell", action="store_true", help="Run the live nerve.sock, nervec and MCP checks, which need no fos-sh")
    parser.add_argument("--unit", action="store_true", help="Run standalone fos-zckc7.2 seeded-mutant and protocol unit controls")
    args = parser.parse_args()

    if args.unit:
        return run_edit_retry_unit_controls()

    # The secrets of the clients go there, and not into the home directory of whoever runs this.
    sessions = tempfile.TemporaryDirectory(prefix="fos-sessions-")
    os.environ["FOS_SESSION_DIR"] = sessions.name

    run_id = f"fos-plane-{uuid.uuid4().hex[:10]}"
    host_info = {
        "node": platform.node(),
        "system": platform.system(),
        "machine": platform.machine(),
    }

    fos_bin = find_bin(args.fos_sh, (
        ROOT / "crates/tools/fos-sh/target/debug/fos-sh",
        ROOT / "crates/tools/fos-sh/target/release/fos-sh",
        ROOT / "target/debug/fos-sh",
        ROOT / "target/release/fos-sh",
    ))
    plane_bin = find_bin(args.hosted_plane, (
        ROOT / "crates/services/hosted-plane/target/debug/hosted-plane",
        ROOT / "crates/services/hosted-plane/target/release/hosted-plane",
        ROOT / "target/debug/hosted-plane",
        ROOT / "target/release/hosted-plane",
    ))
    nervec_bin = find_bin(args.nervec, (
        ROOT / "crates/tools/nervec/target/debug/nervec",
        ROOT / "crates/tools/nervec/target/release/nervec",
        ROOT / "target/debug/nervec",
        ROOT / "target/release/nervec",
    ))

    binary_digests = {
        "fos_sh_sha256": file_sha256(fos_bin),
        "hosted_plane_sha256": file_sha256(plane_bin),
        "nervec_sha256": file_sha256(nervec_bin),
    }

    missing = []
    if fos_bin is None and not args.without_shell:
        missing.append("fos-sh binary")
    if plane_bin is None:
        missing.append("hosted-plane binary")
    if args.fastmcp is not None and not args.fastmcp.is_file():
        missing.append("FastMCP CLI")
    if args.nervec is not None and nervec_bin is None:
        missing.append("nervec binary")
    if plane_bin is None or (args.fastmcp is not None and not args.fastmcp.is_file()) or (args.nervec is not None and nervec_bin is None):
        print(json.dumps({
            "run": run_id,
            "tree": args.tree,
            "host": host_info,
            "binary_digests": binary_digests,
            "status": "did-not-run",
            "evidence_class": "Hosted",
            "missing_prerequisites": missing,
        }, indent=2, sort_keys=True))
        return 2

    errors: list[str] = []
    results: dict[str, object] = {}
    redactions: list[str] = []

    # fos-zckc7.2: even when the shell binary is absent (or --without-shell is passed),
    # run the live nerve.sock, optional nervec_fos, and MCP regressions
    # and report each surface separately.
    if fos_bin is None or args.without_shell:
        surfaces: dict[str, object] = {
            "cli": {
                "status": "did-not-run",
                "reason": "run without the shell" if args.without_shell else "missing fos-sh binary",
            }
        }
        with tempfile.TemporaryDirectory(prefix="fos-plane-bare-", dir="/tmp") as tmp:
            tmp_path = Path(tmp)
            socket_ok = False
            mcp_ok = False
            nervec_ok = True
            try:
                sock_res, nv_res = check_live_socket_edit_retry(
                    plane_bin,
                    tmp_path,
                    nervec_bin,
                    fastmcp=args.fastmcp,
                    redactions=redactions,
                )
                surfaces["live_socket"] = sock_res
                surfaces["mcp"] = sock_res.get("mcp", {"status": "passed"})
                surfaces["nervec_fos"] = nv_res
                socket_ok = True
                mcp_ok = True
                nervec_ok = nv_res.get("status") in ("passed", "did-not-run")
            except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.TimeoutExpired) as exc:
                surfaces["live_socket"] = {"status": "failed", "first_divergence": str(exc)}
                surfaces.setdefault("mcp", {"status": "did-not-run"})
                surfaces.setdefault("nervec_fos", {"status": "did-not-run"})
                errors.append(f"live_socket edit regression failed: {exc}")
        rc = classify_missing_shell_exit(
            socket_ok=socket_ok,
            mcp_ok=mcp_ok,
            nervec_ok=nervec_ok,
            without_shell=args.without_shell,
        )
        report = {
            "run": run_id,
            "tree": args.tree,
            "host": host_info,
            "evidence_class": "Hosted",
            "status": "passed" if rc == 0 else ("failed" if rc == 1 else "did-not-run"),
            "missing_prerequisites": missing,
            "fos_sh": str(fos_bin) if fos_bin is not None else None,
            "hosted_plane": str(plane_bin),
            "binary_digests": binary_digests,
            "surfaces": surfaces,
            "results": results,
            "errors": errors,
            "teardown": "clean",
            "replay_cmd": f"python3 -IB scripts/test_fos_plane_e2e.py --hosted-plane {plane_bin} --without-shell"
            + (f" --nervec {nervec_bin}" if nervec_bin is not None else ""),
        }
        rendered = json.dumps(report, indent=2, sort_keys=True)
        if any(secret and secret in rendered for secret in redactions):
            sanitized = {
                "run": run_id,
                "tree": args.tree,
                "evidence_class": "Hosted",
                "status": "failed",
                "errors": ["redaction violation: raw key or private edit content appeared in report"],
            }
            print(json.dumps(sanitized, indent=2, sort_keys=True))
            return 1
        print(rendered)
        return rc

    # Optional nervec validation of nerve/workspace.nerve if binary present.
    if nervec_bin is not None:
        chk = subprocess.run(
            [str(nervec_bin), "parse", str(ROOT / "nerve/workspace.nerve")],
            capture_output=True, text=True, timeout=20,
        )
        results["nervec_workspace_parse_rc"] = chk.returncode
        if chk.returncode != 0:
            errors.append(f"nervec parse nerve/workspace.nerve failed: {chk.stdout} {chk.stderr}")

    # Worker TMPDIR can exceed the AF_UNIX path limit before the socket name.
    with tempfile.TemporaryDirectory(prefix="fos-plane-e2e-", dir="/tmp") as tmp:
        tmp_path = Path(tmp)
        profile = tmp_path / "profile"
        workspace = tmp_path / "workspace"
        profile.mkdir()
        workspace.mkdir()
        (workspace / "src").mkdir()
        (workspace / "src/app.rs").write_text("pub fn answer() -> u32 { 0 }\n", encoding="utf-8")
        (workspace / "src/peer.rs").write_bytes(b"P")

        # 1. Initialize hosted profile + conserved budget (room for alice, bob, and 12-agent swarm).
        init = subprocess.run(
            [
                str(plane_bin), "workspace-init",
                "--profile", str(profile),
                "--workspace", str(workspace),
                "--budget", "1000",
                "--cleanup-reserve", "50",
                "--final-turn-reserve", "50",
            ],
            capture_output=True, text=True, timeout=20,
        )
        if init.returncode != 0:
            errors.append(f"workspace-init failed rc={init.returncode}: {init.stdout} {init.stderr}")
            print(json.dumps({"status": "failed", "errors": errors}, indent=2))
            return 1

        # 2. Spawn live hosted-plane workspace-serve daemon!
        srv_proc = subprocess.Popen(
            [
                str(plane_bin), "workspace-serve",
                "--profile", str(profile),
                "--workspace", str(workspace),
                "--timeout-secs", "900", *hst02.VAULT,
            ],
            stdin=hst02.passphrase(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert srv_proc.stdout is not None
            ready_line = srv_proc.stdout.readline().strip()
            ready_obj = json.loads(ready_line)
            if not ready_obj.get("ok") or ready_obj.get("event") != "workspace.serve.ready":
                raise RuntimeError(f"unexpected ready line: {ready_line!r}")
            nerve_sock = Path(ready_obj["nerve_sock"])
            results["nerve_sock"] = str(nerve_sock)
            try:
                results["mcp"] = check_mcp(plane_bin, profile, args.fastmcp, nervec_bin, fos_sh=fos_bin)
            except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.TimeoutExpired) as exc:
                errors.append(f"Hosted MCP channel failed: {exc}")

            # 3. Live fos situation (human + --json)
            r_sit = run_fos(fos_bin, nerve_sock, "fos situation")
            if r_sit.returncode != 0 or "plane=connected" not in r_sit.stdout or "posture=COOPERATIVE_GATE" not in r_sit.stdout:
                errors.append(f"fos situation failed: rc={r_sit.returncode} out={r_sit.stdout!r} err={r_sit.stderr!r}")
            r_sit_j = run_fos(fos_bin, nerve_sock, "fos situation --json")
            sit_json = json.loads(r_sit_j.stdout) if r_sit_j.returncode == 0 else {}
            if not sit_json.get("ok"):
                errors.append(f"fos situation --json failed: {r_sit_j.stdout!r}")

            # 4. Budget carve + Lease acquire + Lease list + Conflict negative control
            r_ca = run_approved(fos_bin, nerve_sock, "fos budget carve alice 100 --cleanup 5 --final 5")
            r_cb = run_approved(fos_bin, nerve_sock, "fos budget carve bob 40")
            r_la = run_fos(fos_bin, nerve_sock, "fos lease acquire alice src/app.rs --reason live-e2e")
            r_ll = run_fos(fos_bin, nerve_sock, "fos lease list")
            r_conflict = run_fos(fos_bin, nerve_sock, "fos lease acquire bob src/app.rs --reason contend")
            if r_ca.returncode != 0 or r_cb.returncode != 0 or r_la.returncode != 0:
                errors.append(f"budget/lease setup failed: {r_ca.stderr} {r_cb.stderr} {r_la.stderr}")
            if r_ll.returncode != 0 or "active_leases=1" not in r_ll.stdout or "holder=alice" not in r_ll.stdout:
                errors.append(f"fos lease list unexpected: {r_ll.stdout!r} {r_ll.stderr!r}")
            if r_conflict.returncode != 4 or "LEASE_CONFLICT" not in r_conflict.stderr:
                errors.append(f"expected LEASE_CONFLICT for bob, got rc={r_conflict.returncode} err={r_conflict.stderr!r}")

            # 5. Live guarded edit + disk verification + cross-surface agreement
            try:
                results["edit_retry"] = check_edit_retry(
                    fos_bin, plane_bin, nerve_sock, profile, workspace,
                    nervec=nervec_bin, redactions=redactions,
                )
            except (OSError, TypeError, KeyError, IndexError, subprocess.TimeoutExpired, threading.BrokenBarrierError) as exc:
                errors.append(f"edit retry incomplete ({type(exc).__name__})")
            except ValueError as exc:
                errors.append(str(exc) if str(exc).startswith("workspace edit recovery") else "invalid edit reply")
            r_ed = run_fos(fos_bin, nerve_sock, "fos edit alice src/app.rs 'pub fn answer() -> u32 { 1 }'")
            disk_v1 = (workspace / "src/app.rs").read_text(encoding="utf-8")
            if r_ed.returncode != 0 or disk_v1 != "pub fn answer() -> u32 { 1 }":
                errors.append(f"fos edit failed: rc={r_ed.returncode} err={r_ed.stderr!r} disk={disk_v1!r}")

            # 6. Fork + fork-edit + compare + promote + discard!
            r_fk = run_fos(fos_bin, nerve_sock, "fos fork exp-fast --actor alice")
            r_fe = run_fos(fos_bin, nerve_sock, "fos fork-edit exp-fast alice src/app.rs 'pub fn answer() -> u32 { 42 }'")
            r_cmp = run_fos(fos_bin, nerve_sock, "fos compare exp-fast --json")
            # Release alice's lease before promote, or test promote directly (promote checks base tree).
            r_lr = run_fos(fos_bin, nerve_sock, "fos lease release alice src/app.rs")
            r_pr = run_fos(fos_bin, nerve_sock, "fos promote exp-fast --actor alice")
            disk_v2 = (workspace / "src/app.rs").read_text(encoding="utf-8")
            if r_fk.returncode != 0 or r_fe.returncode != 0 or r_cmp.returncode != 0 or r_lr.returncode != 0 or r_pr.returncode != 0:
                errors.append(f"fork/compare/promote failed: fk={r_fk.stderr!r} fe={r_fe.stderr!r} cmp={r_cmp.stderr!r} lr={r_lr.stderr!r} pr={r_pr.stderr!r}")
            if disk_v2 != "pub fn answer() -> u32 { 42 }":
                errors.append(f"promoted disk content mismatch: {disk_v2!r}")

            r_fk2 = run_fos(fos_bin, nerve_sock, "fos fork exp-drop --actor alice")
            r_ds2 = run_fos(fos_bin, nerve_sock, "fos discard exp-drop --actor alice")
            if r_fk2.returncode != 0 or r_ds2.returncode != 0:
                errors.append(f"fork/discard failed: {r_fk2.stderr!r} {r_ds2.stderr!r}")

            # 7. Live 12-agent isolated swarm over nerve.sock!
            r_sw = run_fos(fos_bin, nerve_sock, "fos swarm start --agents 12 --per-agent 10 --run-id demo12 --json")
            if r_sw.returncode != 0:
                errors.append(f"fos swarm start --agents 12 failed: rc={r_sw.returncode} out={r_sw.stdout!r} err={r_sw.stderr!r}")
            else:
                sw_env = hst02.read(r_sw.stdout)
                sw_data = sw_env.get("data", {})
                results["swarm_12"] = {
                    "agent_count": sw_data.get("agent_count"),
                    "files_written": len(sw_data.get("files_written", [])),
                    "lease_conflict_verified": sw_data.get("lease_conflict_verified"),
                    "fence_tokens": [sw_data.get("fence_token_1"), sw_data.get("fence_token_2")],
                }
                if sw_data.get("agent_count") != 12 or not sw_data.get("lease_conflict_verified"):
                    errors.append(f"swarm_12 invariants failed: {sw_data!r}")
                if not (workspace / "swarm/demo12/agent-12.txt").is_file():
                    errors.append("swarm/demo12/agent-12.txt missing on workspace disk")

            # 8. A query writes nothing. A rebuild makes the file again from the log (fos-j446s).
            view = profile / "atlas.view"
            was = view.stat()
            r_old = run_fos(fos_bin, nerve_sock, "fos atlas query --agent alice --reset-view --json")
            now = view.stat()
            same = (now.st_ino, now.st_ctime_ns) == (was.st_ino, was.st_ctime_ns)
            view.write_bytes(b"")
            r_dry = run_fos(fos_bin, nerve_sock, "fos atlas rebuild --dry-run")
            kept = view.read_bytes()
            r_new = run_fos(fos_bin, nerve_sock, "fos atlas rebuild --json")
            made = hst02.read(r_new.stdout).get("data", {}) if r_new.returncode == 0 else {}
            again = view.read_bytes()
            # A session learns the digest of what it may see. The file has the one of the whole log, which only a
            # person on the operator's socket is told.
            view.write_bytes(b"")
            person = hst02.Plane(plane_bin, profile, workspace).person
            whole = hst02.read(person("op-view", f"op-rebuild-{os.urandom(6).hex()}", "atlas.rebuild")).get("data") or {}
            told = json.loads(view.read_text() or "{}")
            if (r_old.returncode != 2 or not same or r_dry.returncode != 0 or "would be rebuilt" not in r_dry.stdout or kept
                    or not made.get("matched_live_cut") or not again or not whole.get("matched_live_cut")
                    or not told.get("cut_digest") or told["cut_digest"] != whole.get("cut_digest")):
                errors.append(f"atlas rebuild unexpected: {r_old!r} {same} {r_dry!r} {kept[:80]!r} {r_new!r} {whole!r}")
            r_at = run_fos(fos_bin, nerve_sock, "fos atlas query --agent alice --json")
            if r_at.returncode != 0:
                errors.append(f"fos atlas query failed: {r_at.stderr!r}")
            else:
                at_env = hst02.read(r_at.stdout)
                at_data = at_env.get("data", {})
                results["atlas_alice_matches"] = at_data.get("matched_records")
                if (at_data.get("matched_records") or 0) < 3:
                    errors.append(f"atlas query unexpected: {at_data!r}")

            # 9. Live Undo restoring src/app.rs!
            r_un = run_approved(fos_bin, nerve_sock, "fos undo --agent alice --force")
            disk_after_undo = (workspace / "src/app.rs").read_text(encoding="utf-8")
            results["disk_after_undo"] = disk_after_undo
            if (r_un.returncode != 0 or disk_after_undo != "pub fn answer() -> u32 { 0 }\n"
                    or (workspace / "src/peer.rs").read_bytes() != b"P"):
                errors.append(f"fos undo failed: rc={r_un.returncode} out={r_un.stdout!r} err={r_un.stderr!r} disk={disk_after_undo!r}")

            # 10. Negative control: unconnected shell fails closed!
            r_unconn = run_fos(fos_bin, None, "fos atlas query")
            if r_unconn.returncode != 7 or "PLANE_UNAVAILABLE" not in r_unconn.stderr:
                errors.append(f"unconnected control failed: rc={r_unconn.returncode} err={r_unconn.stderr!r}")

            # 11. Negative control: confined zone cannot reach host nerve.sock (Doctrine C12)!
            r_zone = run_fos(
                fos_bin,
                nerve_sock,
                "fos zone create confined-min && fos zone exec confined-min -- fos situation",
                env_extra={"FOS_NERVE_SOCK": str(nerve_sock)},
            )
            if r_zone.returncode != 5 or "PERMISSION_DENIED" not in r_zone.stderr:
                errors.append(f"zone confinement control failed: rc={r_zone.returncode} out={r_zone.stdout!r} err={r_zone.stderr!r}")

            # 12. Negative control: hostile nerve.sock mismatched request_id fails closed!
            mm_ok, mm_detail = run_mismatch_socket_control(fos_bin, tmp_path)
            results["mismatched_request_id_control"] = mm_detail
            if not mm_ok:
                errors.append(f"mismatched request_id control failed: {mm_detail}")

            # 13-16. Real 2-layer OCI USTAR import -> depotd -> whiteout -> zone create -> its files, and no program!
            layers_dir = workspace / "layers"
            layers_dir.mkdir(exist_ok=True)
            base_tar = _build_ustar_layer([
                ("etc", "dir", 0o755, b""),
                ("etc/os-release", "file", 0o644, b'NAME="Debian GNU/Linux"\nVERSION_ID="12"\n'),
                ("etc/stale.conf", "file", 0o644, b"obsolete=1\n"),
                ("bin", "dir", 0o755, b""),
            ])
            overlay_tar = _build_ustar_layer([
                ("etc/.wh.stale.conf", "file", 0o644, b""),
                ("bin/tool", "file", 0o755, b"no program\n"),
            ])
            (layers_dir / "base.tar").write_bytes(base_tar)
            (layers_dir / "overlay.tar").write_bytes(overlay_tar)
            base_sha = hashlib.sha256(base_tar).hexdigest()
            overlay_sha = hashlib.sha256(overlay_tar).hexdigest()
            bad_sha = ("1" if overlay_sha[0] == "0" else "0") + overlay_sha[1:]

            r_bad_oci = run_fos(fos_bin, nerve_sock, f"fos image import debian:stable layers/base.tar@{base_sha} layers/overlay.tar@{bad_sha}")
            if r_bad_oci.returncode != 2 or "INVALID_LAYER" not in r_bad_oci.stderr:
                errors.append(f"OCI tamper negative failed: rc={r_bad_oci.returncode} err={r_bad_oci.stderr!r}")

            r_imp = run_fos(fos_bin, nerve_sock, f"fos image import debian:stable layers/base.tar@{base_sha} layers/overlay.tar@{overlay_sha}")
            if r_imp.returncode != 0 or "image imported name=debian:stable layers=2" not in r_imp.stdout:
                errors.append(f"OCI import failed: rc={r_imp.returncode} out={r_imp.stdout!r} err={r_imp.stderr!r}")

            r_miss = run_fos(fos_bin, nerve_sock, "fos zone create ghost --image nonexistent:latest")
            if r_miss.returncode != 3 or "OCI_IMAGE_NOT_FOUND" not in r_miss.stderr:
                errors.append(f"missing OCI zone negative failed: rc={r_miss.returncode} err={r_miss.stderr!r}")

            r_zc = run_fos(fos_bin, nerve_sock, "fos zone create dev --image debian:stable && fos zone exec dev --builtin -- cat /etc/os-release")
            if r_zc.returncode != 0 or "Debian GNU/Linux" not in r_zc.stdout:
                errors.append(f"OCI zone create/read failed: rc={r_zc.returncode} out={r_zc.stdout!r} err={r_zc.stderr!r}")
            if (workspace / "zones/dev/etc/stale.conf").exists():
                errors.append("OCI whiteout failed: zones/dev/etc/stale.conf still exists")

            results["zone_programs"] = check_zone_programs(plane_bin, fos_bin, tmp_path)

            # 17-20. Live supervised OS child service processes (start -> ping -> restart -> fault)!
            s2 = {}
            r_svc1 = run_fos(fos_bin, nerve_sock, "fos service start example --json")
            if r_svc1.returncode != 0:
                errors.append(f"service start failed: rc={r_svc1.returncode} err={r_svc1.stderr!r}")
            else:
                s1 = hst02.read(r_svc1.stdout).get("data", {})
                pid1 = s1.get("pid")
                tok1 = s1.get("active_token", "")
                r_ping1 = run_fos(fos_bin, nerve_sock, "fos service ping example")
                if r_ping1.returncode != 0 or f"pong=example pid={pid1}" not in r_ping1.stdout:
                    errors.append(f"service ping1 failed: out={r_ping1.stdout!r} err={r_ping1.stderr!r}")
                r_rs = run_fos(fos_bin, nerve_sock, "fos service restart example --json")
                if r_rs.returncode != 0:
                    errors.append(f"service restart failed: rc={r_rs.returncode} err={r_rs.stderr!r}")
                else:
                    s2 = hst02.read(r_rs.stdout).get("data", {})
                    pid2 = s2.get("new_pid")
                    results["service_pids"] = [pid1, pid2]
                    if pid2 == pid1 or s2.get("old_pid") != pid1:
                        errors.append(f"service restart did not replace OS PID: {s2!r}")
                    r_old_auth = run_fos(fos_bin, nerve_sock, "fos service check-auth example", given=tok1)
                    if r_old_auth.returncode != 5 or "REVOKED_AUTHORITY" not in r_old_auth.stderr:
                        errors.append(f"old service authority not revoked: rc={r_old_auth.returncode} err={r_old_auth.stderr!r}")
                r_flt = run_fos(fos_bin, nerve_sock, "fos service fault example")
                if r_flt.returncode != 0 or "reaped=true" not in r_flt.stdout:
                    errors.append(f"service fault failed: rc={r_flt.returncode} out={r_flt.stdout!r} err={r_flt.stderr!r}")

            # 21-23. Live Warden R2/R3 approval gate on service fault (SEC.06 / fos-w7zqs)
            r_svc4 = run_fos(fos_bin, nerve_sock, "fos service start example --json")
            r_unapp = run_fos(fos_bin, nerve_sock, "fos service fault example --require-approval op-e2e-1")
            if r_svc4.returncode != 0 or r_unapp.returncode != 91 or "APPROVAL_REQUIRED" not in r_unapp.stderr:
                errors.append(f"unapproved service fault gate failed: start={r_svc4.stderr!r} unapp={r_unapp.stderr!r}")
            r_ch = run_fos(
                fos_bin,
                nerve_sock,
                "fos approval challenge op-e2e-1 service.fault '{\"name\":\"example\"}' rollback-restart nonce-e2e-1 --actor operator --ttl 3600000 --json",
            )
            if r_ch.returncode != 0:
                errors.append(f"approval challenge failed: {r_ch.stderr!r}")
            else:
                def fos_at(terminal_answer: str, *scripts: str) -> dict[str, object]:
                    """Commands of one shell in another terminal."""
                    lines = [shlex.join([str(fos_bin.resolve()), "--nerve-sock", str(nerve_sock), "-c", s]) for s in scripts]
                    return at_another_terminal(terminal_answer, "/bin/sh", "-c", " && ".join(lines))

                vote = "fos approval vote op-e2e-1 --reviewer op-bob"
                # Without a terminal there is nobody to ask, whatever the name.
                r_self = subprocess.run([str(fos_bin), "--nerve-sock", str(nerve_sock), "-c", vote], capture_output=True, text=True,
                                        timeout=20, stdin=subprocess.DEVNULL, start_new_session=True)
                # An agent that asks and then answers its own question at its own terminal.
                asks = "fos approval challenge op-e2e-2 service.fault '{\"name\":\"example\"}' undo nonce-e2e-2 --actor carol --ttl 3600000 --json"
                own = fos_at("approve", asks, "fos approval vote op-e2e-2 --reviewer op-carol")
                unsure = fos_at("maybe", vote)
                early = run_fos(fos_bin, nerve_sock, "fos approval status op-e2e-1")
                listed = run_fos(fos_bin, nerve_sock, "fos approval list --json")
                # A person sees what an agent does not: the request of carol, and all of it. Both only at a terminal.
                views = "fos approval list --full", "fos approval status op-e2e-2 --full"
                alone = [subprocess.run([str(fos_bin), "--nerve-sock", str(nerve_sock), "-c", view], capture_output=True, text=True,
                                        timeout=20, stdin=subprocess.DEVNULL, start_new_session=True) for view in views]
                whole = [fos_at("", view) for view in views]
                short = [run_fos(fos_bin, nerve_sock, view.removesuffix(" --full")) for view in views]
                # What others wrote cannot move the cursor of the person or reorder the line.
                hostile = send_nerve_rpc(nerve_sock, {
                    "request_id": "hostile", "surface": "fos", "principal": "alice", "tool_participating": True,
                    "op_id": "op-hostile", "method": "approval.challenge",
                    "args": {"operation_id": "op-e2e-3", "effect_method": "service.fault", "effect_args": '{"name":"example"}',
                             "compensation_summary": "undo\x1b[2K\u202e", "presence_nonce": "nonce-e2e-3", "ttl_ms": hst02.AN_HOUR},
                })
                denied = fos_at("deny", "fos approval vote op-e2e-3 --reviewer op-bob")
                r_okv = fos_at("approve", vote)
                r_other = run_fos(fos_bin, nerve_sock, "fos service stop example --require-approval op-e2e-1")
                r_app = run_fos(fos_bin, nerve_sock, "fos service fault example --require-approval op-e2e-1")
                r_again = run_fos(fos_bin, nerve_sock, "fos service fault example --require-approval op-e2e-1")
                ended = fos_at("end", "fos session end carol")
                back = run_fos(fos_bin, nerve_sock, "fos approval status op-e2e-2")
                if r_other.returncode != 91 or "APPROVAL_EFFECT_MISMATCH" not in r_other.stderr:
                    errors.append(f"approval of a fault stopped the service: {r_other.stdout!r} {r_other.stderr!r}")
                if r_self.returncode != 5 or "TERMINAL_REQUIRED" not in r_self.stderr:
                    errors.append(f"a vote without a terminal: {r_self.stdout!r} {r_self.stderr!r}")
                if any(run.returncode != 5 or "TERMINAL_REQUIRED" not in run.stderr or run.stdout for run in alone):
                    errors.append(f"the whole of an approval without a terminal: {[(r.stdout, r.stderr) for r in alone]!r}")
                for view, run, less, told in zip(views, whole, short, (
                    ("request op_id=op-e2e-1 asked_by=operator ", "request op_id=op-e2e-2 asked_by=carol "),
                    ("method=service.fault target=example", "asked_by=carol", "effect={", "to_undo_it=undo"),
                ), strict=True):
                    if run["code"] != 0 or any(text not in str(run["seen"]) for text in told):
                        errors.append(f"{view} at a terminal: {run!r}")
                    if less.returncode != 0 or "carol" in less.stdout + less.stderr:
                        errors.append(f"an agent got the request of another: {less.stdout!r} {less.stderr!r}")
                if own["code"] != 5 or not own["answered"] or "DEPENDENT_REVIEWER_REFUSED" not in own["seen"]:
                    errors.append(f"an agent approved its own request: {own!r}")
                if unsure["code"] != 5 or "NOT_DECIDED" not in unsure["seen"] or "consumed=false ready=false" not in early.stdout:
                    errors.append(f"no decision counted as one: {unsure!r} {early.stdout!r}")
                listed_doc = json.loads(listed.stdout) if listed.returncode == 0 and listed.stdout.strip() else {}
                if listed.returncode != 0 or listed_doc.get("ok") is not True or not any(
                    e.get("operation_id") == "op-e2e-1" for e in (listed_doc.get("data") or {}).get("entries") or []
                ):
                    errors.append(f"fos approval list did not show op-e2e-1: {listed.stdout!r} {listed.stderr!r}")
                if hostile.get("ok") is not True or denied["code"] != 0 or "approved=false" not in denied["seen"]:
                    errors.append(f"denial failed: {hostile!r} {denied!r}")
                if "\x1b" in denied["seen"] or "\u202e" in denied["seen"] or "\\u{202e}" not in denied["seen"]:
                    errors.append(f"the terminal obeyed a foreign text: {denied!r}")
                if r_okv["code"] != 0 or "admitted=1 ready=true" not in r_okv["seen"] or "service.fault" not in r_okv["seen"]:
                    errors.append(f"independent approval failed: {r_okv!r}")
                if r_app.returncode != 0 or "reaped=true" not in r_app.stdout:
                    errors.append(f"approved gated fault failed: {r_app.stdout!r} {r_app.stderr!r}")
                if r_again.returncode != 4 or "APPROVAL_ALREADY_CONSUMED" not in r_again.stderr:
                    errors.append(f"one approval worked twice: {r_again.stdout!r} {r_again.stderr!r}")
                if ended["code"] != 0 or "ended session of=carol" not in ended["seen"] or back.returncode != 0:
                    errors.append(f"ending a session failed: {ended!r} {back.stderr!r}")
                results["approvals"] = {"own request": "refused", "without a terminal": "refused", "a person": "approved"}

            with ThreadPoolExecutor(1) as pool:
                deadlines = pool.submit(check_deadlines, plane_bin, tmp_path, fos=fos_bin)
                results["secret_input"] = check_secret_input(plane_bin, tmp_path, fos=fos_bin)
                results["lost_receipt"] = check_lost_receipt(plane_bin, tmp_path, fos=fos_bin)
                results["ends_without_a_receipt"] = check_ends_without_a_receipt(plane_bin, fos_bin, tmp_path)
                results["deadlines"] = deadlines.result()

            # 24-27. Live SecretsVault custody broker + zero canary leakage (SEC.05 / fos-phl4l)
            canary1 = "CANARY_E2E_V1_DO_NOT_LEAK"
            canary2 = "CANARY_E2E_V2_ROTATED"
            r_ul = run_approved(fos_bin, nerve_sock, "fos secret unlock", hst02.PASSPHRASE)
            r_sa = run_approved(fos_bin, nerve_sock, "fos secret add api-key", canary1)
            r_raw = run_fos(fos_bin, nerve_sock, "fos secret export-raw api-key")
            # A reference works for the session that its client has when it is issued, and for no other (fos-zckc7.19).
            sign = "fos secret sign ref-1 agent-a https://api.example dig1"
            issue = "fos secret issue-ref ref-1 agent-a api-key https://api.example --uses 5"
            r_ie = run_fos(fos_bin, nerve_sock, issue)
            r_s0 = run_fos(fos_bin, nerve_sock, sign)
            r_ir = run_approved(fos_bin, nerve_sock, issue)
            r_so = run_fos(fos_bin, nerve_sock, sign.replace("agent-a", "agent-b"))
            r_s1 = run_fos(fos_bin, nerve_sock, f"{sign} --json")
            for what, run, status, said in (
                ("a reference for a client without a session", r_ie, 3, "SESSION_NOT_FOUND"),
                ("a reference that nobody issued", r_s0, 3, "UNKNOWN_CREDENTIAL_REF"),
                ("the reference of another agent", r_so, 3, "UNKNOWN_CREDENTIAL_REF"),
            ):
                if run.returncode != status or said not in run.stderr:
                    errors.append(f"{what}: expected {status} {said}, got {run.returncode} {run.stderr!r}")
            r_rot = run_approved(fos_bin, nerve_sock, "fos secret rotate api-key", canary2)
            r_s2 = run_fos(fos_bin, nerve_sock, f"{sign} --json")
            r_rev = run_approved(fos_bin, nerve_sock, "fos secret revoke api-key")
            r_s3 = run_fos(fos_bin, nerve_sock, sign)
            if r_ul.returncode != 0 or r_sa.returncode != 0 or r_ir.returncode != 0 or r_rot.returncode != 0 or r_rev.returncode != 0:
                errors.append(f"secret lifecycle failed: ul={r_ul.stderr!r} sa={r_sa.stderr!r} ir={r_ir.stderr!r} rot={r_rot.stderr!r} rev={r_rev.stderr!r}")
            if r_raw.returncode != 5 or "RAW_BYTES_FORBIDDEN_OUTSIDE_CUSTODY" not in r_raw.stderr:
                errors.append(f"secret raw export refusal failed: {r_raw.stderr!r}")
            if r_s1.returncode == 0 and r_s2.returncode == 0:
                sig1 = json.loads(r_s1.stdout).get("data", {}).get("signature_hex", "")
                sig2 = json.loads(r_s2.stdout).get("data", {}).get("signature_hex", "")
                if not sig1 or not sig2 or sig1 == sig2:
                    errors.append("secret rotation did not change broker signature")
            else:
                errors.append(f"secret sign failed: s1={r_s1.stderr!r} s2={r_s2.stderr!r}")
            if r_s3.returncode != 5 or "SECRET_REVOKED" not in r_s3.stderr:
                errors.append(f"revoked secret refusal failed: {r_s3.stderr!r}")
            wlog = (profile / "witness.log").read_text(encoding="utf-8", errors="replace")
            slog = (profile / "secrets-witness.log").read_text(encoding="utf-8", errors="replace") if (profile / "secrets-witness.log").exists() else ""
            if canary1 in wlog or canary1 in slog or canary2 in wlog or canary2 in slog:
                errors.append("FOS-INV-13 canary leaked into Witness logs")

            # 28. Demonstrably read-only `fos doctor` on active profile (REL.05 / fos-v8ia7)
            # The approved fault above has shut the service down, and the doctor says so until it runs again.
            down = run_fos(fos_bin, nerve_sock, "fos doctor --json")
            found = (hst02.read(down.stdout) if down.stdout else {}).get("data") or {}
            failed = [f["check_id"] for f in found.get("findings", []) if f.get("status") == "failed"]
            if down.returncode != 13 or found.get("overall_status") != "failed" or failed != ["service_process_liveness"]:
                errors.append(f"fos doctor beside a service that is down: rc={down.returncode} {found!r} {down.stderr!r}")
            r_up = run_fos(fos_bin, nerve_sock, "fos service start example")
            if r_up.returncode != 0:
                errors.append(f"service start before the doctor failed: {r_up.stderr!r}")
            r_doc = run_fos(fos_bin, nerve_sock, "fos doctor --json")
            if r_doc.returncode != 0:
                errors.append(f"fos doctor failed: {r_doc.stderr!r}")
            else:
                doc_d = hst02.read(r_doc.stdout).get("data", {})
                # The whole report is for a person, so it takes a terminal.
                whole = [str(fos_bin.resolve()), "--nerve-sock", str(nerve_sock), "-c", "fos doctor --full"]
                alone = subprocess.run(whole, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
                                       start_new_session=True)
                shown = at_another_terminal("", *whole)
                results["doctor"] = {
                    "overall_status": doc_d.get("overall_status"),
                    "observed_writes": doc_d.get("observed_writes"),
                    "tree_unchanged": doc_d.get("tree_unchanged"),
                    "whole_report": shown["seen"],
                }
                if "observed_reads" in doc_d or any("missing_prerequisites" in f for f in doc_d.get("findings", [])
                                                    if f.get("check_id") != "service_process_liveness"):
                    errors.append(f"an agent got the numbers of everybody: {doc_d!r}")
                if alone.returncode != 5 or "TERMINAL_REQUIRED" not in alone.stderr or alone.stdout:
                    errors.append(f"fos doctor --full without a terminal: {alone.stdout!r} {alone.stderr!r}")
                if shown["code"] != 0 or not re.search(r"doctor status=passed .* reads=[1-9]", str(shown["seen"])):
                    errors.append(f"fos doctor --full at a terminal: {shown!r}")
                if doc_d.get("overall_status") != "passed" or doc_d.get("observed_writes") != 0 or not doc_d.get("tree_unchanged"):
                    errors.append(f"fos doctor invariants failed: {doc_d!r}")

            # 29-36. Live STA.07 transactional config + zone view projection + HST.03 confinement + RUN.02 coreutils
            r_c0 = run_fos(fos_bin, nerve_sock, "fos config get --json")
            if r_c0.returncode != 0:
                errors.append(f"fos config get failed: {r_c0.stderr!r}")
            else:
                head0 = json.loads(r_c0.stdout).get("data", {}).get("authority_head", "")
                r_own = run_approved(fos_bin, nerve_sock, f"fos config set net.dns.nameserver 1.1.1.1 --expected-head {head0} --actor alice")
                if r_own.returncode != 5 or "OWNER_PERMISSION_DENIED" not in r_own.stderr:
                    errors.append(f"config wrong-owner negative failed: {r_own.stderr!r}")
                r_c1 = run_approved(fos_bin, nerve_sock, f"fos config set net.dns.nameserver=1.1.1.1 zone.hostname=franken-dev --expected-head {head0} --actor admin:net --json")
                if r_c1.returncode != 0:
                    errors.append(f"config commit 1 failed: {r_c1.stderr!r}")
                else:
                    head1 = json.loads(r_c1.stdout).get("data", {}).get("new_head", "")
                    r_cas = run_approved(fos_bin, nerve_sock, f"fos config set net.dns.nameserver 8.8.8.8 --expected-head {head0} --actor admin:net")
                    if r_cas.returncode != 4 or "AUTHORITY_HEAD_MISMATCH" not in r_cas.stderr:
                        errors.append(f"config stale CAS negative failed: {r_cas.stderr!r}")
                    r_zcfg = run_fos(fos_bin, nerve_sock, "fos zone create cfgzone --image debian:stable && fos config views --zone cfgzone && fos zone exec cfgzone --builtin -- cat /etc/resolv.conf")
                    if r_zcfg.returncode != 0 or "nameserver 1.1.1.1" not in r_zcfg.stdout:
                        errors.append(f"config zone view sync failed: {r_zcfg.stdout!r} {r_zcfg.stderr!r}")
                    r_rev_imp = run_fos(fos_bin, nerve_sock, "fos config import-view resolv.conf 'nameserver 8.8.8.8'")
                    if r_rev_imp.returncode != 5 or "GENERATED_VIEW_READ_ONLY" not in r_rev_imp.stderr:
                        errors.append(f"config reverse import negative failed: {r_rev_imp.stderr!r}")
                    r_tr = run_approved(fos_bin, nerve_sock, f"fos config trial-start t1 net.dns.nameserver 9.9.9.9 --expected-head {head1} --window-ms 60000 --actor admin:net && fos config trial-eval --withhold --actor admin:net")
                    if r_tr.returncode != 0 or "outcome=reverted revision=3" not in r_tr.stdout:
                        errors.append(f"config trial revert failed: {r_tr.stdout!r} {r_tr.stderr!r}")
                    r_rb = run_approved(fos_bin, nerve_sock, "fos config rollback 0 --actor admin:sys")
                    if r_rb.returncode != 0 or "revision=4 restored_from=0" not in r_rb.stdout:
                        errors.append(f"config rollback 0 failed: {r_rb.stdout!r} {r_rb.stderr!r}")

            r_cf = run_fos(fos_bin, nerve_sock, "fos confinement --json")
            if r_cf.returncode != 0:
                errors.append(f"fos confinement failed: {r_cf.stderr!r}")
            else:
                cf_d = json.loads(r_cf.stdout).get("data", {})
                results["confinement"] = cf_d.get("achieved_level")
                if cf_d.get("kernel_fencing") is not False or cf_d.get("achieved_level") == "KERNEL_ENFORCED":
                    errors.append(f"fos confinement untruthful: {cf_d!r}")

            # 36-44. Live SEC.11 Audit certs, REL.06 Crash store + sealed harvest, STA.09 SystemGraph non-interference
            r_au = run_fos(
                fos_bin,
                nerve_sock,
                "fos audit record a1 read_subtree h1 /ws && fos audit record a1 send_network h2 /ws --sink https://ok.test && fos audit use-cert a1 --allow-sink https://ok.test --json",
            )
            if r_au.returncode != 15 or '"verdict":"Withheld"' not in r_au.stdout or '"reason":"work_of_others_can_be_hidden"' not in r_au.stdout:
                errors.append(f"audit use-cert failed: {r_au.stdout!r} {r_au.stderr!r}")
            # Visible touches by a1 still refute; non-refuted queries about another principal withhold with the constant reason.
            for place, verdict, why, code in (
                ("/workspace/none-of-a1", "Withheld", "work_of_others_can_be_hidden", 15),
                ("/ws/x", "Refuted", "subtree_touched:", 13),
                ("/vault/secrets", "Withheld", "work_of_others_can_be_hidden", 15),
            ):
                r_nu = run_fos(fos_bin, nerve_sock, f"fos audit non-use-cert a1 {place} --json")
                if r_nu.returncode != code or f'"verdict":"{verdict}"' not in r_nu.stdout or why not in r_nu.stdout:
                    errors.append(f"audit non-use-cert {place} is not {verdict} ({why}): {r_nu.stdout!r} {r_nu.stderr!r}")
            r_nu_txt = run_fos(fos_bin, nerve_sock, "fos audit non-use-cert a1 /workspace/none-of-a1")
            if r_nu_txt.returncode != 15 or "--full" not in r_nu_txt.stdout:
                errors.append(f"audit non-use-cert text did not name --full: {r_nu_txt.stdout!r} {r_nu_txt.stderr!r}")
            r_nu_own = run_fos(fos_bin, nerve_sock, "fos audit non-use-cert operator /workspace/none-of-operator --json")
            if r_nu_own.returncode != 0 or '"verdict":"Verified"' not in r_nu_own.stdout:
                errors.append(f"audit non-use-cert self is not Verified: {r_nu_own.stdout!r} {r_nu_own.stderr!r}")
            # Whoever asks about itself, or a person with `--full`, gets the real reason.
            r_au_own = run_fos(fos_bin, nerve_sock, "fos audit use-cert operator --allow-sink https://ok.test --json")
            if r_au_own.returncode != 15 or '"verdict":"Withheld"' not in r_au_own.stdout or "network_sends_are_not_recorded" not in r_au_own.stdout:
                errors.append(f"audit use-cert self did not report network_sends_are_not_recorded: {r_au_own.stdout!r} {r_au_own.stderr!r}")
            r_nu_own_place = run_fos(fos_bin, nerve_sock, "fos audit non-use-cert operator /vault/secrets --json")
            if r_nu_own_place.returncode != 15 or '"verdict":"Withheld"' not in r_nu_own_place.stdout or "place_not_recorded" not in r_nu_own_place.stdout:
                errors.append(f"audit non-use-cert self /vault/secrets did not report place_not_recorded: {r_nu_own_place.stdout!r} {r_nu_own_place.stderr!r}")
            whole_nu = [str(fos_bin.resolve()), "--nerve-sock", str(nerve_sock), "-c",
                        "fos audit non-use-cert a1 /workspace/none-of-a1 --full"]
            alone_nu = subprocess.run(whole_nu, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
                                      start_new_session=True)
            if alone_nu.returncode != 5 or "TERMINAL_REQUIRED" not in alone_nu.stderr or alone_nu.stdout:
                errors.append(f"fos audit non-use-cert --full without a terminal: {alone_nu.stdout!r} {alone_nu.stderr!r}")
            shown_nu = at_another_terminal("", *whole_nu)
            if shown_nu["code"] != 0 or "verdict=Verified" not in str(shown_nu["seen"]):
                errors.append(f"fos audit non-use-cert --full at a terminal: {shown_nu!r}")
            shown_use = at_another_terminal(
                "", str(fos_bin.resolve()), "--nerve-sock", str(nerve_sock), "-c",
                "fos audit use-cert a1 --allow-sink https://ok.test --full --json",
            )
            if shown_use["code"] != 15 or "network_sends_are_not_recorded" not in str(shown_use["seen"]):
                errors.append(f"fos audit use-cert --full did not report network_sends_are_not_recorded: {shown_use!r}")
            shown_place = at_another_terminal(
                "", str(fos_bin.resolve()), "--nerve-sock", str(nerve_sock), "-c",
                "fos audit non-use-cert a1 /vault/secrets --full",
            )
            if (shown_place["code"] != 15 or "verdict=Withheld" not in str(shown_place["seen"])
                    or "reason=place_not_recorded" not in str(shown_place["seen"])
                    or "--full" in str(shown_place["seen"])):
                errors.append(f"fos audit non-use-cert /vault/secrets --full failed: {shown_place!r}")
            shown_ckpt = at_another_terminal(
                "", str(fos_bin.resolve()), "--nerve-sock", str(nerve_sock), "-c",
                "fos audit checkpoint --full --json",
            )
            if shown_ckpt["code"] != 0 or '"a1"' not in str(shown_ckpt["seen"]):
                errors.append(f"fos audit checkpoint --full did not include a1: {shown_ckpt!r}")

            try:
                worker_crash = check_worker_crash(fos_bin, nerve_sock, profile, s2)
                results["crashes_captured"] = worker_crash["count"]
                results["worker_crash"] = worker_crash
            except (KeyError, ValueError, OSError) as exc:
                errors.append(f"worker crash recovery failed: {exc}")

            r_g1 = run_fos(fos_bin, nerve_sock, "fos graph query init.supervisor --scope public --json")
            if r_g1.returncode != 0:
                errors.append(f"graph query 1 failed: {r_g1.stderr!r}")
            else:
                g1_d = json.loads(r_g1.stdout).get("data", {})
                r_gmut = run_fos(
                    fos_bin,
                    nerve_sock,
                    "fos graph add-node sec-mid secret-e2e broker && fos graph add-edge init.supervisor sec-mid delegates secret-e2e",
                )
                if r_gmut.returncode != 0:
                    errors.append(f"graph secret mutation failed: rc={r_gmut.returncode} err={r_gmut.stderr!r}")
                else:
                    r_g2 = run_fos(fos_bin, nerve_sock, "fos graph query init.supervisor --scope public --json")
                    if r_g2.returncode != 0:
                        errors.append(f"graph query 2 failed: {r_g2.stderr!r}")
                    else:
                        g2_d = json.loads(r_g2.stdout).get("data", {})
                        results["graph_non_interference"] = (
                            g1_d.get("digest") == g2_d.get("digest")
                            and g1_d.get("fuel_units") == g2_d.get("fuel_units")
                            and g2_d.get("reference_equivalent") is True
                        )
                        if not results["graph_non_interference"]:
                            errors.append(f"graph non-interference failed: g1={g1_d!r} g2={g2_d!r}")

            # 44-52. Live SEC.08 IdentityAuthority, STA.10/11 Anchors/Export+Restore, AGT.08/09 Exposure & Situation Capsules
            r_id = run_approved(
                fos_bin,
                nerve_sock,
                "fos identity enroll e1 kl:f1 ka:f2 kr:f3 && fos identity delegate kl kag1 agent/c1 f4 && fos identity bind-agent kag1 m1 claude-opus-4-6 --json",
            )
            if r_id.returncode != 0 or '"epistemic_tag":"declared"' not in r_id.stdout or '"verified_fact":false' not in r_id.stdout:
                errors.append(f"identity enroll/delegate/bind failed: {r_id.stdout!r} {r_id.stderr!r}")
            r_pw = run_fos(fos_bin, nerve_sock, "fos identity password-login admin")
            if r_pw.returncode != 5 or "REMOTE_PASSWORD_AUTH_FORBIDDEN" not in r_pw.stderr:
                errors.append(f"remote password refusal failed: {r_pw.stderr!r}")

            r_an = run_fos(fos_bin, nerve_sock, "fos anchor capture a1 1 && fos anchor verify a1 --json && fos anchor export-verify --json")
            if r_an.returncode != 0 or '"verified":true' not in r_an.stdout or '"fresh_restore_matches":true' not in r_an.stdout:
                errors.append(f"anchor verify / export-restore failed: {r_an.stdout!r} {r_an.stderr!r}")

            r_ex = run_fos(
                fos_bin,
                nerve_sock,
                "fos exposure reserve r1 200 && fos exposure cancel r1 && fos exposure reconcile r1 --json && fos capsule --clearance public --json",
            )
            if (
                r_ex.returncode != 0
                or '"actual_spent":"200"' not in r_ex.stdout
                or '"state":"Withheld"' not in r_ex.stdout
                or "CAPSULE_SECRET_CANARY_777" in r_ex.stdout
            ):
                errors.append(f"exposure/capsule check failed: {r_ex.stdout!r} {r_ex.stderr!r}")

        finally:
            srv_proc.terminate()
            try:
                srv_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv_proc.kill()
                srv_proc.wait(timeout=5)

        try:
            results["swarm_retry"] = check_swarm_retry(fos_bin, plane_bin, tmp_path)
        except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.TimeoutExpired,
                threading.BrokenBarrierError) as exc:
            errors.append(str(exc) if str(exc).startswith("swarm recovery") else f"swarm recovery incomplete ({type(exc).__name__})")
        results["hosted_plane_100pct_wired"] = len(errors) == 0

    edit_retry_res = results.get("edit_retry")
    cross = edit_retry_res.get("cross_surface_agreed", {}) if isinstance(edit_retry_res, dict) else {}
    mcp_raw = results.get("mcp")
    mcp_summary = {"status": "passed", **mcp_raw} if isinstance(mcp_raw, dict) else {"status": "failed"}
    surfaces_summary = {
        "live_socket": cross.get("live_socket", {"status": "failed"}),
        "cli": cross.get("cli", {"status": "failed"}),
        "nervec_fos": cross.get("nervec_fos", {"status": "did-not-run"}),
        "mcp": mcp_summary,
    }
    report = {
        "run": run_id,
        "tree": args.tree,
        "host": host_info,
        "evidence_class": "Hosted",
        "status": "passed" if not errors else "failed",
        "fos_sh": str(fos_bin),
        "hosted_plane": str(plane_bin),
        "binary_digests": binary_digests,
        "surfaces": surfaces_summary,
        "results": results,
        "errors": errors,
        "teardown": "clean",
        "replay_cmd": f"python3 -IB scripts/test_fos_plane_e2e.py --fos-sh {fos_bin} --hosted-plane {plane_bin}"
        + (f" --nervec {nervec_bin}" if nervec_bin is not None else ""),
    }
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if any(secret and secret in rendered for secret in redactions):
        sanitized = {
            "run": run_id,
            "tree": args.tree,
            "evidence_class": "Hosted",
            "status": "failed",
            "errors": ["redaction violation: raw key or private edit content appeared in report"],
        }
        print(json.dumps(sanitized, indent=2, sort_keys=True))
        return 1
    print(rendered)
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
