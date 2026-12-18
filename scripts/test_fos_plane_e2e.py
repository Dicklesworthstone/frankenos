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
     - `fos atlas query --agent alice --reset-view --json` (empty-view rebuild from real Witness!)
     - `fos undo --agent alice` (verified real disk reverted!)
     - `fos fork exp-drop` + `fos discard exp-drop`
  4. Independent negative controls:
     - `fos atlas query` with NO `--nerve-sock` -> exit 1 (`PLANE_UNAVAILABLE`)
     - `fos zone create dev` + `fos zone exec dev -- fos situation` with `FOS_NERVE_SOCK` set ->
       exit 1 (`PERMISSION_DENIED`, Doctrine C12 zone confinement!)
     - Hostile mock `nerve.sock` returning mismatched `request_id` -> exit 1 (`MISMATCHED_REQUEST_ID`!)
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
import select
import socket
import struct
import subprocess
import tarfile
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def find_bin(explicit: Path | None, candidates: tuple[Path, ...]) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def run_fos(fos_bin: Path, nerve_sock: Path | None, script: str, *, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    cmd = [str(fos_bin)]
    if nerve_sock is not None:
        cmd.extend(["--nerve-sock", str(nerve_sock)])
    cmd.extend(["-c", script])
    env = os.environ.copy()
    env.pop("FOS_NERVE_SOCK", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=20, env=env)


def check_worker_crash(fos: Path, server: Path, profile: Path, worker: dict) -> dict:
    """Track the faulted, restarted worker from OS observation through harvest."""
    def call(command: str) -> dict:
        reply = run_fos(fos, server, f"fos crash {command} --json")
        if reply.returncode != 0 or "CANARY_E2E_CORE" in reply.stdout + reply.stderr:
            raise ValueError(f"crash {command.split()[0]} failed or disclosed client data")
        return json.loads(reply.stdout)["data"]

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
    missing = run_fos(fos, server, "fos crash seal-core absent k1")
    if missing.returncode != 1 or "CRASH_NOT_FOUND" not in missing.stderr or partition.exists():
        raise ValueError("unknown crash accepted")
    sealed = call(f"seal-core {crash_id} k1")
    opaque = partition.read_bytes()
    if (not opaque or b"worker_pid=" in opaque or b"CANARY_E2E_CORE" in opaque
            or sealed["record_digest"] != record["record_digest"] or "boot_slot" in sealed):
        raise ValueError("sealed evidence mismatch")
    second = run_fos(fos, server, f"fos crash seal-core {crashes[1]['crash_id']} k1")
    if second.returncode != 1 or "CRASH_CONFLICT" not in second.stderr or partition.read_bytes() != opaque:
        raise ValueError("unharvested evidence overwritten")
    if call("harvest --slot slot-a")["crash_id"] != crash_id:
        raise ValueError("harvested a different record")
    call("unlock-vault k1")
    if call(f"open-harvest {crash_id} --clearance operator --key k1") != original:
        raise ValueError("worker observation changed during harvest")
    private = call(f"open-harvest {crash_id} --clearance private_secret --key k1")
    if private["private_payload"] != f"worker_pid={worker['new_pid']} generation={worker['generation']}":
        raise ValueError("wrong process in private diagnostic")
    return {"count": len(crashes), "signal": original["signal"], "rejected_fields": 7}


def intercept_reply(fos: Path, server: Path, proxy: Path, command: str, *, corrupt: dict | None = None):
    """Wait for the actual service decision, then drop or misbind that one reply."""
    observed = []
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
                        observed.append(reply)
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


def check_edit_retry(fos: Path, plane: Path, server: Path, profile: Path, workspace: Path) -> dict[str, object]:
    """Forward one real request and discard the acknowledged reply before the shell sees it."""
    journal = profile / "witness.log"
    other = "src/peer.rs"
    key = os.urandom(16).hex()
    edit = "fos edit alice src/app.rs 'pub fn answer() -> u32 { 1 }'"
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
    require(error["code"] == "OUTCOME_UNKNOWN" and error["details"]["wrote"] == "unknown"
            and error["details"]["retryable"] is False, "unknown disposition")
    cut = journal.read_bytes()
    require(key.encode() not in cut, "key disclosure")
    status = run_fos(fos, server, f"fos edit-status alice --idem {key} --json")
    require(status.returncode == 0, "status by key")
    saved = json.loads(status.stdout)["data"]
    require(saved["op_id"] == original["op_id"] and saved["witness_seq"] == original["witness_seq"]
            and saved["replayed"] is True and saved["charged"] == 0, "receipt identity")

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
        lookup = run_fos(fos, Path(ready["nerve_sock"]), f"fos edit-status alice --idem {key} --json")
        require(lookup.returncode == 0 and json.loads(lookup.stdout)["data"] == saved, "cold receipt")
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
    require(len(commits) == 1 and commits[0]["op_id"] == saved["op_id"]
            and commits[0]["seq"] == saved["witness_seq"] and commits[0]["payload"]["receipt"]["cost"] == 2, "Witness")
    situation = run_fos(fos, server, "fos situation --json")
    require(situation.returncode == 0, "situation")
    view = json.loads(situation.stdout)["data"]
    budget = [r["budget"] for r in view["child_budgets"] if r["agent"] == "alice"]
    require(len(budget) == 1 and budget[0]["spent"] == 2 and budget[0]["available"] == 88
            and view["committed_edits_total"] == 1 and view["atlas_applied_seq"] == len(rows)
            and sorted((r["path"], r["holder"]) for r in view["active_leases"])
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
        f"fos edit-status --json alice --idem {key}",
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
    ):
        disc = run_fos(fos, absent, cmd)
        derr = json.loads(disc.stdout)["error"]
        require(disc.returncode == 7 and derr["code"] == "TRANSPORT_INTERRUPTED"
                and derr["details"]["wrote"] == "none" and derr["details"]["retryable"] is True,
                f"disconnected {cmd}")
    unleased = run_fos(fos, server, f"fos edit bob {other} nope --json")
    require(unleased.returncode == 4 and json.loads(unleased.stdout)["error"]["code"] == "LEASE_REQUIRED",
            "unleased edit D.2 exit 4")
    contended = run_fos(fos, server, "fos edit bob src/app.rs nope --json")
    require(contended.returncode == 4 and json.loads(contended.stdout)["error"]["code"] == "LEASE_CONFLICT",
            "contended edit D.2 exit 4")
    # Corrupted edit receipts (wrong agent or cost) must fail closed as OUTCOME_UNKNOWN / TRANSPORT_INTERRUPTED.
    for tag, cmd, corruption, expect_rc, expect_code in (
        ("bad-agent", edit + opts + " --json", {"agent": "mallory"}, 11, "OUTCOME_UNKNOWN"),
        ("bad-cost", edit + opts + " --json", {"cost": 99, "charged": 0}, 11, "OUTCOME_UNKNOWN"),
        ("bad-status-agent", f"fos edit-status alice --idem {key} --json", {"agent": "mallory"}, 7, "TRANSPORT_INTERRUPTED"),
    ):
        bad_rep, _ = intercept_reply(fos, server, profile.parent / f"edit-{tag}.sock", cmd, corrupt=corruption)
        require(bad_rep.returncode == expect_rc and json.loads(bad_rep.stdout)["error"]["code"] == expect_code,
                f"corrupted edit receipt {tag}")
    return {"witness_seq": saved["witness_seq"], "charges": len(commits), "available": budget[0]["available"],
            "cold_status_reads": done["handled_requests"], "concurrent_commits": len(new_commits),
            "witness_sha256": hashlib.sha256(cut).hexdigest(), "conflicts": ["target", "cost", "content"]}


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
                and error["details"]["wrote"] == ("unknown" if unknown else "none")
                and error["details"]["retryable"] is not unknown, "transport outcome")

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
        (start, "seq.sock", {"witness_head_seq": original["before_witness_seq"] + 1}),
        (start, "seq-short.sock", {"witness_head_seq": original["before_witness_seq"] + 3}),
    ]
    blocked_file = ws / "swarm/blocked-e2e"
    blocked_file.write_bytes(b"blocks-run-dir")
    with serve(cold, 7 + len(relays)) as server:
        for command in (status, start):
            reply = run_fos(fos, server, command)
            require(reply.returncode == 0 and json.loads(reply.stdout)["data"] == expected, "cold receipt")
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
        view = json.loads(run_fos(fos, server, "fos situation --json").stdout)["data"]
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
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                ti.size = 0
                tf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _build_static_linux_probe_elf(arch: str) -> bytes:
    vaddr = 0x400000
    msg = b"FRANKENOS-OCI-ELF-OK\n"
    if arch in ("aarch64", "arm64"):
        e_machine = 183
        code = b"".join(
            struct.pack("<I", insn)
            for insn in (
                0xD2800020, 0x100000E1, 0xD28002A2, 0xD2800808,
                0xD4000001, 0xD2800000, 0xD2800BC8, 0xD4000001,
            )
        )
    else:
        e_machine = 62
        code = bytes([
            0xB8, 0x01, 0x00, 0x00, 0x00,
            0xBF, 0x01, 0x00, 0x00, 0x00,
            0x48, 0x8D, 0x35, 0x10, 0x00, 0x00, 0x00,
            0xBA, 0x15, 0x00, 0x00, 0x00,
            0x0F, 0x05,
            0xB8, 0xE7, 0x00, 0x00, 0x00,
            0x31, 0xFF,
            0x0F, 0x05,
        ])
    entry_off = 64 + 56
    total = entry_off + len(code) + len(msg)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4:7] = bytes([2, 1, 1])
    struct.pack_into("<HHIQQQ", ehdr, 16, 2, e_machine, 1, vaddr + entry_off, 64, 0)
    struct.pack_into("<HHH", ehdr, 52, 64, 56, 1)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, vaddr, vaddr, total, total, 0x1000)
    return bytes(ehdr) + phdr + code + msg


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
    ok = res.returncode == 1 and "MISMATCHED_REQUEST_ID" in res.stderr and len(seen) == 1
    return ok, f"rc={res.returncode} stderr={res.stderr.strip()!r}"


def check_mcp(plane: Path, profile: Path, client: Path | None, nervec: Path | None) -> dict:
    """Exercise a fresh stdio channel, then the supplied stock FastMCP client."""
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
    if schema["required"] != ["workspace"] or schema["properties"]["workspace"]["enum"] != ["bound"]:
        raise ValueError("MCP workspace input schema mismatch")
    if called["isError"] or called["structuredContent"]["data"] != {"budget_total": "1000"}:
        raise ValueError("MCP field projection or wide integer encoding mismatch")
    if not denied["isError"] or denied["structuredContent"]["error"]["code"] != "PERMISSION_DENIED":
        raise ValueError("MCP hidden mutator was not refused")
    observed = {"stdio_frames": len(replies), "fastmcp": "did-not-run", "schema": "did-not-run"}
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
        if (binding["schema_id"] != "fos.workspace.situation.v2" or binding["tier"] != "core"
                or binding["effect"] != "R0" or binding["requires"] or binding["returns"] != "SituationReport"):
            raise ValueError("generated workspace observer binding changed")
        expected = descriptor["inputSchema"]
        expected["properties"]["workspace"]["enum"] = ["bound"]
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
    args = parser.parse_args()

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

    missing = []
    if fos_bin is None:
        missing.append("fos-sh binary")
    if plane_bin is None:
        missing.append("hosted-plane binary")
    if args.fastmcp is not None and not args.fastmcp.is_file():
        missing.append("FastMCP CLI")
    if args.nervec is not None and nervec_bin is None:
        missing.append("nervec binary")
    if missing:
        print(json.dumps({
            "status": "did-not-run",
            "evidence_class": "Hosted",
            "missing_prerequisites": missing,
        }, indent=2, sort_keys=True))
        return 2

    errors: list[str] = []
    results: dict[str, object] = {}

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
                "--timeout-secs", "45",
            ],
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
                results["mcp"] = check_mcp(plane_bin, profile, args.fastmcp, nervec_bin)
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
            r_ca = run_fos(fos_bin, nerve_sock, "fos budget carve alice 100 --cleanup 5 --final 5")
            r_cb = run_fos(fos_bin, nerve_sock, "fos budget carve bob 40")
            r_la = run_fos(fos_bin, nerve_sock, "fos lease acquire alice src/app.rs --reason live-e2e")
            r_ll = run_fos(fos_bin, nerve_sock, "fos lease list")
            r_conflict = run_fos(fos_bin, nerve_sock, "fos lease acquire bob src/app.rs --reason contend")
            if r_ca.returncode != 0 or r_cb.returncode != 0 or r_la.returncode != 0:
                errors.append(f"budget/lease setup failed: {r_ca.stderr} {r_cb.stderr} {r_la.stderr}")
            if r_ll.returncode != 0 or "active_leases=1" not in r_ll.stdout or "holder=alice" not in r_ll.stdout:
                errors.append(f"fos lease list unexpected: {r_ll.stdout!r} {r_ll.stderr!r}")
            if r_conflict.returncode != 1 or "LEASE_CONFLICT" not in r_conflict.stderr:
                errors.append(f"expected LEASE_CONFLICT for bob, got rc={r_conflict.returncode} err={r_conflict.stderr!r}")

            # 5. Live guarded edit + disk verification
            try:
                results["edit_retry"] = check_edit_retry(fos_bin, plane_bin, nerve_sock, profile, workspace)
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
                sw_env = json.loads(r_sw.stdout)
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

            # 8. Live Atlas query with --reset-view (proves full rebuild from Witness!)
            r_at = run_fos(fos_bin, nerve_sock, "fos atlas query --agent alice --reset-view --json")
            if r_at.returncode != 0:
                errors.append(f"fos atlas query failed: {r_at.stderr!r}")
            else:
                at_env = json.loads(r_at.stdout)
                at_data = at_env.get("data", {})
                results["atlas_alice_matches"] = at_data.get("matched_records")
                if not at_data.get("rebuilt_from_empty_view") or (at_data.get("matched_records") or 0) < 3:
                    errors.append(f"atlas query unexpected: {at_data!r}")

            # 9. Live Undo restoring src/app.rs!
            r_un = run_fos(fos_bin, nerve_sock, "fos undo --agent alice --force")
            disk_after_undo = (workspace / "src/app.rs").read_text(encoding="utf-8")
            results["disk_after_undo"] = disk_after_undo
            if (r_un.returncode != 0 or disk_after_undo != "pub fn answer() -> u32 { 0 }\n"
                    or (workspace / "src/peer.rs").read_bytes() != b"P"):
                errors.append(f"fos undo failed: rc={r_un.returncode} out={r_un.stdout!r} err={r_un.stderr!r} disk={disk_after_undo!r}")

            # 10. Negative control: unconnected shell fails closed!
            r_unconn = run_fos(fos_bin, None, "fos atlas query")
            if r_unconn.returncode != 1 or "PLANE_UNAVAILABLE" not in r_unconn.stderr:
                errors.append(f"unconnected control failed: rc={r_unconn.returncode} err={r_unconn.stderr!r}")

            # 11. Negative control: confined zone cannot reach host nerve.sock (Doctrine C12)!
            r_zone = run_fos(
                fos_bin,
                nerve_sock,
                "fos zone create confined-min && fos zone exec confined-min -- fos situation",
                env_extra={"FOS_NERVE_SOCK": str(nerve_sock)},
            )
            if r_zone.returncode != 1 or "PERMISSION_DENIED" not in r_zone.stderr:
                errors.append(f"zone confinement control failed: rc={r_zone.returncode} out={r_zone.stdout!r} err={r_zone.stderr!r}")

            # 12. Negative control: hostile nerve.sock mismatched request_id fails closed!
            mm_ok, mm_detail = run_mismatch_socket_control(fos_bin, tmp_path)
            results["mismatched_request_id_control"] = mm_detail
            if not mm_ok:
                errors.append(f"mismatched request_id control failed: {mm_detail}")

            # 13-16. Real 2-layer OCI USTAR import -> depotd -> whiteout -> zone create -> real ELF exec!
            layers_dir = workspace / "layers"
            layers_dir.mkdir(exist_ok=True)
            base_tar = _build_ustar_layer([
                ("etc", "dir", 0o755, b""),
                ("etc/os-release", "file", 0o644, b'NAME="Debian GNU/Linux"\nVERSION_ID="12"\n'),
                ("etc/stale.conf", "file", 0o644, b"obsolete=1\n"),
                ("bin", "dir", 0o755, b""),
            ])
            probe_elf = _build_static_linux_probe_elf(platform.machine().lower())
            overlay_tar = _build_ustar_layer([
                ("etc/.wh.stale.conf", "file", 0o644, b""),
                ("bin/probe", "file", 0o755, probe_elf),
            ])
            (layers_dir / "base.tar").write_bytes(base_tar)
            (layers_dir / "overlay.tar").write_bytes(overlay_tar)
            base_sha = hashlib.sha256(base_tar).hexdigest()
            overlay_sha = hashlib.sha256(overlay_tar).hexdigest()
            bad_sha = ("1" if overlay_sha[0] == "0" else "0") + overlay_sha[1:]

            r_bad_oci = run_fos(fos_bin, nerve_sock, f"fos image import debian:stable layers/base.tar@{base_sha} layers/overlay.tar@{bad_sha}")
            if r_bad_oci.returncode != 1 or "INVALID_LAYER" not in r_bad_oci.stderr:
                errors.append(f"OCI tamper negative failed: rc={r_bad_oci.returncode} err={r_bad_oci.stderr!r}")

            r_imp = run_fos(fos_bin, nerve_sock, f"fos image import debian:stable layers/base.tar@{base_sha} layers/overlay.tar@{overlay_sha}")
            if r_imp.returncode != 0 or "image imported name=debian:stable layers=2" not in r_imp.stdout:
                errors.append(f"OCI import failed: rc={r_imp.returncode} out={r_imp.stdout!r} err={r_imp.stderr!r}")

            r_miss = run_fos(fos_bin, nerve_sock, "fos zone create ghost --image nonexistent:latest")
            if r_miss.returncode != 1 or "OCI_IMAGE_NOT_FOUND" not in r_miss.stderr:
                errors.append(f"missing OCI zone negative failed: rc={r_miss.returncode} err={r_miss.stderr!r}")

            r_zc = run_fos(fos_bin, nerve_sock, "fos zone create dev --image debian:stable && fos zone exec dev -- cat /etc/os-release")
            if r_zc.returncode != 0 or "Debian GNU/Linux" not in r_zc.stdout:
                errors.append(f"OCI zone create/read failed: rc={r_zc.returncode} out={r_zc.stdout!r} err={r_zc.stderr!r}")
            if (workspace / "zones/dev/etc/stale.conf").exists():
                errors.append("OCI whiteout failed: zones/dev/etc/stale.conf still exists")

            r_elf = run_fos(fos_bin, nerve_sock, "fos zone create dev2 --image debian:stable && fos zone exec dev2 -- /bin/probe")
            if platform.system() == "Linux":
                if r_elf.returncode != 0 or "FRANKENOS-OCI-ELF-OK\n" not in r_elf.stdout:
                    errors.append(f"OCI real ELF exec failed: rc={r_elf.returncode} out={r_elf.stdout!r} err={r_elf.stderr!r}")
                results["oci_elf_executed"] = True
            else:
                if r_elf.returncode != 126 or "UNSUPPORTED_HOST_ELF_EXEC" not in r_elf.stderr:
                    errors.append(f"OCI non-Linux ELF refusal failed: rc={r_elf.returncode} err={r_elf.stderr!r}")
                results["oci_elf_executed"] = False

            # 17-20. Live supervised OS child service processes (start -> ping -> restart -> fault)!
            s2 = {}
            r_svc1 = run_fos(fos_bin, nerve_sock, "fos service start example --json")
            if r_svc1.returncode != 0:
                errors.append(f"service start failed: rc={r_svc1.returncode} err={r_svc1.stderr!r}")
            else:
                s1 = json.loads(r_svc1.stdout).get("data", {})
                pid1 = s1.get("pid")
                tok1 = s1.get("active_token", "")
                r_ping1 = run_fos(fos_bin, nerve_sock, "fos service ping example")
                if r_ping1.returncode != 0 or f"pong=example pid={pid1}" not in r_ping1.stdout:
                    errors.append(f"service ping1 failed: out={r_ping1.stdout!r} err={r_ping1.stderr!r}")
                r_rs = run_fos(fos_bin, nerve_sock, "fos service restart example --json")
                if r_rs.returncode != 0:
                    errors.append(f"service restart failed: rc={r_rs.returncode} err={r_rs.stderr!r}")
                else:
                    s2 = json.loads(r_rs.stdout).get("data", {})
                    pid2 = s2.get("new_pid")
                    results["service_pids"] = [pid1, pid2]
                    if pid2 == pid1 or s2.get("old_pid") != pid1:
                        errors.append(f"service restart did not replace OS PID: {s2!r}")
                    r_old_auth = run_fos(fos_bin, nerve_sock, f"fos service check-auth example {tok1}")
                    if r_old_auth.returncode != 1 or "REVOKED_AUTHORITY" not in r_old_auth.stderr:
                        errors.append(f"old service authority not revoked: rc={r_old_auth.returncode} err={r_old_auth.stderr!r}")
                r_flt = run_fos(fos_bin, nerve_sock, "fos service fault example")
                if r_flt.returncode != 0 or "reaped=true" not in r_flt.stdout:
                    errors.append(f"service fault failed: rc={r_flt.returncode} out={r_flt.stdout!r} err={r_flt.stderr!r}")

            # 21-23. Live Warden R2/R3 approval gate on service fault (SEC.06 / fos-w7zqs)
            r_svc4 = run_fos(fos_bin, nerve_sock, "fos service start example --json")
            r_unapp = run_fos(fos_bin, nerve_sock, "fos service fault example --require-approval op-e2e-1")
            if r_svc4.returncode != 0 or r_unapp.returncode != 1 or "APPROVAL_REQUIRED" not in r_unapp.stderr:
                errors.append(f"unapproved service fault gate failed: start={r_svc4.stderr!r} unapp={r_unapp.stderr!r}")
            r_ch = run_fos(
                fos_bin,
                nerve_sock,
                "fos approval challenge op-e2e-1 eff-fault svc:example rollback-restart nonce-e2e-1 --actor alice --json",
            )
            if r_ch.returncode != 0:
                errors.append(f"approval challenge failed: {r_ch.stderr!r}")
            else:
                dig = json.loads(r_ch.stdout).get("data", {}).get("canonical_digest", "")
                r_self = run_fos(
                    fos_bin,
                    nerve_sock,
                    f"fos approval vote op-e2e-1 {dig} rollback-restart nonce-e2e-1 --reviewer alice",
                )
                r_okv = run_fos(
                    fos_bin,
                    nerve_sock,
                    f"fos approval vote op-e2e-1 {dig} rollback-restart nonce-e2e-1 --reviewer op-bob --spawner init.supervisor",
                )
                r_app = run_fos(fos_bin, nerve_sock, "fos service fault example --require-approval op-e2e-1")
                if r_self.returncode != 1 or "DEPENDENT_REVIEWER_REFUSED" not in r_self.stderr:
                    errors.append(f"self-approval negative failed: {r_self.stderr!r}")
                if r_okv.returncode != 0 or "admitted=1 ready=true" not in r_okv.stdout:
                    errors.append(f"independent approval failed: {r_okv.stdout!r} {r_okv.stderr!r}")
                if r_app.returncode != 0 or "reaped=true" not in r_app.stdout:
                    errors.append(f"approved gated fault failed: {r_app.stdout!r} {r_app.stderr!r}")

            # 24-27. Live SecretsVault custody broker + zero canary leakage (SEC.05 / fos-phl4l)
            canary1 = "CANARY_E2E_V1_DO_NOT_LEAK"
            canary2 = "CANARY_E2E_V2_ROTATED"
            r_ul = run_fos(fos_bin, nerve_sock, "fos secret unlock frankenos-operator-unlock")
            r_sa = run_fos(fos_bin, nerve_sock, f"fos secret add api-key {canary1}")
            r_raw = run_fos(fos_bin, nerve_sock, "fos secret export-raw api-key")
            r_ir = run_fos(fos_bin, nerve_sock, "fos secret issue-ref ref-1 agent-a api-key https://api.example sess-1 --uses 5")
            r_s1 = run_fos(fos_bin, nerve_sock, "fos secret sign ref-1 agent-a https://api.example sess-1 dig1 --json")
            r_rot = run_fos(fos_bin, nerve_sock, f"fos secret rotate api-key {canary2}")
            r_s2 = run_fos(fos_bin, nerve_sock, "fos secret sign ref-1 agent-a https://api.example sess-1 dig1 --json")
            r_rev = run_fos(fos_bin, nerve_sock, "fos secret revoke api-key")
            r_s3 = run_fos(fos_bin, nerve_sock, "fos secret sign ref-1 agent-a https://api.example sess-1 dig1")
            if r_ul.returncode != 0 or r_sa.returncode != 0 or r_ir.returncode != 0 or r_rot.returncode != 0 or r_rev.returncode != 0:
                errors.append(f"secret lifecycle failed: ul={r_ul.stderr!r} sa={r_sa.stderr!r} ir={r_ir.stderr!r} rot={r_rot.stderr!r} rev={r_rev.stderr!r}")
            if r_raw.returncode != 1 or "RAW_BYTES_FORBIDDEN_OUTSIDE_CUSTODY" not in r_raw.stderr:
                errors.append(f"secret raw export refusal failed: {r_raw.stderr!r}")
            if r_s1.returncode == 0 and r_s2.returncode == 0:
                sig1 = json.loads(r_s1.stdout).get("data", {}).get("signature_hex", "")
                sig2 = json.loads(r_s2.stdout).get("data", {}).get("signature_hex", "")
                if not sig1 or not sig2 or sig1 == sig2:
                    errors.append("secret rotation did not change broker signature")
            else:
                errors.append(f"secret sign failed: s1={r_s1.stderr!r} s2={r_s2.stderr!r}")
            if r_s3.returncode != 1 or "SECRET_REVOKED" not in r_s3.stderr:
                errors.append(f"revoked secret refusal failed: {r_s3.stderr!r}")
            wlog = (profile / "witness.log").read_text(encoding="utf-8", errors="replace")
            slog = (profile / "secrets-witness.log").read_text(encoding="utf-8", errors="replace") if (profile / "secrets-witness.log").exists() else ""
            if canary1 in wlog or canary1 in slog or canary2 in wlog or canary2 in slog:
                errors.append("FOS-INV-13 canary leaked into Witness logs")

            # 28. Demonstrably read-only `fos doctor` on active profile (REL.05 / fos-v8ia7)
            r_doc = run_fos(fos_bin, nerve_sock, "fos doctor --json")
            if r_doc.returncode != 0:
                errors.append(f"fos doctor failed: {r_doc.stderr!r}")
            else:
                doc_d = json.loads(r_doc.stdout).get("data", {})
                results["doctor"] = {
                    "overall_status": doc_d.get("overall_status"),
                    "observed_reads": doc_d.get("observed_reads"),
                    "observed_writes": doc_d.get("observed_writes"),
                    "tree_unchanged": doc_d.get("tree_unchanged"),
                }
                if doc_d.get("overall_status") != "passed" or doc_d.get("observed_writes") != 0 or not doc_d.get("tree_unchanged"):
                    errors.append(f"fos doctor invariants failed: {doc_d!r}")

            # 29-36. Live STA.07 transactional config + zone view projection + HST.03 confinement + RUN.02 coreutils
            r_c0 = run_fos(fos_bin, nerve_sock, "fos config get --json")
            if r_c0.returncode != 0:
                errors.append(f"fos config get failed: {r_c0.stderr!r}")
            else:
                head0 = json.loads(r_c0.stdout).get("data", {}).get("authority_head", "")
                r_own = run_fos(fos_bin, nerve_sock, f"fos config set net.dns.nameserver 1.1.1.1 --expected-head {head0} --actor alice")
                if r_own.returncode != 1 or "OWNER_PERMISSION_DENIED" not in r_own.stderr:
                    errors.append(f"config wrong-owner negative failed: {r_own.stderr!r}")
                r_c1 = run_fos(fos_bin, nerve_sock, f"fos config set net.dns.nameserver=1.1.1.1 zone.hostname=franken-dev --expected-head {head0} --actor admin:net --json")
                if r_c1.returncode != 0:
                    errors.append(f"config commit 1 failed: {r_c1.stderr!r}")
                else:
                    head1 = json.loads(r_c1.stdout).get("data", {}).get("new_head", "")
                    r_cas = run_fos(fos_bin, nerve_sock, f"fos config set net.dns.nameserver 8.8.8.8 --expected-head {head0} --actor admin:net")
                    if r_cas.returncode != 1 or "AUTHORITY_HEAD_MISMATCH" not in r_cas.stderr:
                        errors.append(f"config stale CAS negative failed: {r_cas.stderr!r}")
                    r_zcfg = run_fos(fos_bin, nerve_sock, "fos zone create cfgzone --image debian:stable && fos config views --zone cfgzone && fos zone exec cfgzone -- cat /etc/resolv.conf")
                    if r_zcfg.returncode != 0 or "nameserver 1.1.1.1" not in r_zcfg.stdout:
                        errors.append(f"config zone view sync failed: {r_zcfg.stdout!r} {r_zcfg.stderr!r}")
                    r_rev_imp = run_fos(fos_bin, nerve_sock, "fos config import-view resolv.conf 'nameserver 8.8.8.8'")
                    if r_rev_imp.returncode != 1 or "GENERATED_VIEW_READ_ONLY" not in r_rev_imp.stderr:
                        errors.append(f"config reverse import negative failed: {r_rev_imp.stderr!r}")
                    r_tr = run_fos(fos_bin, nerve_sock, f"fos config trial-start t1 net.dns.nameserver 9.9.9.9 --expected-head {head1} --deadline 100 --actor admin:net && fos config trial-eval 101 --withhold --actor admin:net")
                    if r_tr.returncode != 0 or "outcome=reverted revision=3" not in r_tr.stdout:
                        errors.append(f"config trial revert failed: {r_tr.stdout!r} {r_tr.stderr!r}")
                    r_rb = run_fos(fos_bin, nerve_sock, "fos config rollback 0 --actor admin:sys")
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
            if r_au.returncode != 0 or '"verdict":"Verified"' not in r_au.stdout:
                errors.append(f"audit use-cert failed: {r_au.stdout!r} {r_au.stderr!r}")
            r_nu = run_fos(fos_bin, nerve_sock, "fos audit non-use-cert a1 /vault/secrets --json")
            if r_nu.returncode != 0 or '"verdict":"Verified"' not in r_nu.stdout:
                errors.append(f"audit non-use-cert failed: {r_nu.stdout!r} {r_nu.stderr!r}")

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
                run_fos(
                    fos_bin,
                    nerve_sock,
                    "fos graph add-node sec-mid secret-e2e broker && fos graph add-edge init.supervisor sec-mid delegates secret-e2e",
                )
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
            r_id = run_fos(
                fos_bin,
                nerve_sock,
                "fos identity enroll e1 kl:f1 ka:f2 kr:f3 && fos identity delegate kl kag1 agent/c1 f4 && fos identity bind-agent kag1 m1 claude-opus-4-6 --json",
            )
            if r_id.returncode != 0 or '"epistemic_tag":"declared"' not in r_id.stdout or '"verified_fact":false' not in r_id.stdout:
                errors.append(f"identity enroll/delegate/bind failed: {r_id.stdout!r} {r_id.stderr!r}")
            r_pw = run_fos(fos_bin, nerve_sock, "fos identity password-login admin")
            if r_pw.returncode != 1 or "REMOTE_PASSWORD_AUTH_FORBIDDEN" not in r_pw.stderr:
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
                or '"actual_spent":200' not in r_ex.stdout
                or '"epistemic":"Withheld"' not in r_ex.stdout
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

    report = {
        "evidence_class": "Hosted",
        "status": "passed" if not errors else "failed",
        "fos_sh": str(fos_bin),
        "hosted_plane": str(plane_bin),
        "results": results,
        "errors": errors,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
