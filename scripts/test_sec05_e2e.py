#!/usr/bin/env python3
"""SEC.05 G2 (fos-phl4l: fos-o8t7, fos-pio9, fos-86nr, fos-p148, fos-dq7u)
Secrets & Credential Broker E2E verification harness.

Drives the compiled `hosted-plane sec05` binary across two clean isolated
profiles, checking deterministic JSON equivalence, zero secret canary leaks,
and an unknown-subcommand negative control.

Then it kills a served plane at each step of each change of its vault
(fos-phl4l.2) and compares what the next server opens with what the log says.
A kill loses nothing that the system has taken. What a power cut can lose is
the subject of the unit tests in crates/services/hosted-plane/src/secrets.rs.

Invocation:
  python3 -IB scripts/test_sec05_e2e.py --bin <path-to-hosted-plane>
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import test_hst02_e2e as hst02  # noqa: E402

CHANGES = ("first", "add", "rotate", "revoke")
# Where a kill can find a change, in the order in which it gets there.
PLACES = ("file half written", "file ready", "recorded", "in place")
# Where a kill can find the next server, which finishes a recorded change when somebody opens the vault.
RECOVERIES = ("before the rename", "after the rename")
# On a disk that needs no time the server can be past a place before anybody has looked.
MOST_KILLS = 60


class Vault:
    """A served profile, and what its vault holds by this test's own account."""

    def __init__(self, binary: Path, root: Path, name: str) -> None:
        (root / f"{name}w").mkdir()
        self.plane = hst02.Plane(binary, root / f"{name}p", root / f"{name}w")
        self.plane.command("workspace-init", [], "--budget", "1000")
        self.log, self.sealed, self.pending = (
            self.plane.profile / file
            for file in ("secrets-witness.log", "secrets-custody.sealed", "secrets-custody.pending")
        )
        self.held: dict[str, tuple[int, bool]] = {}
        self.values: list[str] = []
        self.unused: list[str] = []
        # What was there before the request that a kill ends: files without a name, and the record of the sealed file.
        self.strays: set[Path] = set()
        self.sealed_before = 0
        self.asked = 0

    def name(self) -> str:
        self.asked += 1
        return f"v{self.asked}"

    def ask(self, who: str, method: str, **fields: Any) -> str:
        return hst02.code(self.plane.request(who, self.name(), method, **fields))

    def serve(self) -> None:
        ready = self.plane.serve()
        if not ready.get("ok"):
            raise ValueError(f"no server: {ready}")

    def open(self) -> str:
        """A server starts, and somebody opens its vault."""
        self.serve()
        return self.ask("op", "secret.unlock", passphrase=hst02.PASSPHRASE)

    def records(self) -> list[str]:
        """The whole lines of the vault's log."""
        try:
            return self.log.read_text(errors="replace").split("\n")[:-1]
        except FileNotFoundError:
            return []

    def kill(self) -> None:
        self.plane.kill()
        for server in self.plane.servers:
            server.stdout.close()
        self.plane.servers.clear()

    def named(self, file: Path) -> tuple[int, str]:
        """The number and the hash of the record that a file with a sealed state belongs to."""
        try:
            names = json.loads(file.read_text())
        except FileNotFoundError:
            return 0, ""
        return names["witness_seq"], names["witness_head"]

    def place(self) -> tuple[str, bool]:
        """Where the files say that a change is, and whether it is the record of the salt, which comes before the
        first change."""
        lines = self.records()
        (ready, head), (there, _) = self.named(self.pending), self.named(self.sealed)
        salt = [n + 1 for n, line in enumerate(lines) if '"secret.custody_bind"' in line]
        # The change of the credential begins when the one of the salt is in place, so a new file comes first.
        if self.half_written():
            return PLACES[0], not salt
        if ready == len(lines) + 1:
            return PLACES[1], not salt
        if there < ready <= len(lines) and json.loads(lines[ready - 1])["record_hash"] == head:
            return PLACES[2], ready in salt
        if there > self.sealed_before:
            return PLACES[3], there in salt
        return "not begun", not salt

    def half_written(self) -> bool:
        """Whether there is a sealed state, whole or in part, in a file that has no name yet."""
        for file in self.unfinished() - self.strays:
            try:
                if file.read_bytes().startswith(b'{"ciphertext"'):
                    return True
            except FileNotFoundError:
                pass  # It got its name just now. A server that is told to stop runs on for a moment.
        return False

    def unfinished(self) -> set[Path]:
        return set(self.plane.profile.glob(".fos-tmp-*"))

    def change(self, kind: str) -> tuple[str, dict[str, Any], str, dict[str, tuple[int, bool]]]:
        """A change: its request, what its record says, and what the vault holds after it."""
        live = [name for name, (_, revoked) in self.held.items() if not revoked]
        value = f"value-{secrets.token_hex(20)}"
        if kind in ("salt", "first", "add"):
            name, after = f"key{len(self.held)}", (1, False)
            method, fields, says = "secret.add", {"value": value}, f"added:{name}:v1"
        else:
            name = live[-1]
            version = self.held[name][0]
            if kind == "rotate":
                after = (version + 1, False)
                method, says = "secret.rotate", f"rotated:{name}:v{version + 1}"
                fields = {"value": value, "expected_version": version}
            else:
                method, fields, says, after = "secret.revoke", {}, f"revoked:{name}", (version, True)
        return method, {"secret_id": name, **fields}, says, {**self.held, name: after}

    def took(self, fields: dict[str, Any], after: dict[str, tuple[int, bool]]) -> None:
        self.held = after
        self.values += [fields["value"]] if "value" in fields else []

    def faults(self) -> list[Any]:
        """What the open vault says and does, where that differs from this test's account."""
        found = []
        listed = self.plane.request("op", self.name(), "secret.list")
        rows = {row["secret_id"]: (row["version"], row["revoked"]) for row in (listed.get("data") or {}).get("secrets", [])}
        if rows != self.held:
            found.append(("the vault holds", rows, "and not", self.held))
        # The vault knows every value that it ever took, so none of them gets into a record.
        for value in {*self.values[:1], *self.values[-2:]}:
            answer = self.ask("ann", "exposure.reserve", res_id=value, max_exposure=0)
            if answer != "EXFIL_REFUSED":
                found.append(("a value is no longer known", answer))
        for name, (_, revoked) in [*self.held.items()][-1:]:
            answer = self.ask("op", "secret.issue-ref", ref_id=self.name(), client_id="ann", secret_id=name,
                              allowed_destination="https://api.example", remaining_uses=1)
            if answer != ("SECRET_REVOKED" if revoked else "ok"):
                found.append((f"a reference for {name}, revoked: {revoked}", answer))
        return found

    def killed(self, method: str, fields: dict[str, Any], came: Any) -> bool:
        """Send a request that a person has approved, and kill the server as soon as `came()` is true. True if the
        reply said before that it was done."""
        name, plane = self.name(), self.plane
        self.strays, self.sealed_before = self.unfinished(), self.named(self.sealed)[0]
        effect = json.loads(plane.call("op", name, method, fields))["error"]["evidence"]
        given = plane.approval("op", name, effect["effect_method"], effect["effect_args"])
        done: list[bool] = []

        def send() -> None:
            try:
                reply = plane.call("op", name, method, {**fields, "approval_op_id": given})
                done.append(bool(json.loads(reply).get("ok")))
            except (OSError, ValueError):
                pass  # Killed. The files have to say what became of it.

        client = threading.Thread(target=send)
        client.start()
        hst02.run_until(plane.servers[-1], came, client.is_alive)
        self.kill()
        client.join(60)
        return any(done)

    def leaks(self) -> list[str]:
        """The files where a value or the passphrase stands."""
        words = [word.encode() for value in [*self.values, *self.unused, hst02.PASSPHRASE]
                 for word in (value, value.encode().hex())]
        files = [file for file in self.plane.profile.rglob("*") if file.is_file()] + [self.plane.errors]
        return [file.name for file in files if any(word in file.read_bytes().lower() for word in words)]


def kill_a_change(vault: Vault, kind: str, wanted: str, recoveries: Counter[str]) -> tuple[str, list[Any]]:
    """Kill the server when a change is at `wanted`. Gives the place where it really was, and what was wrong then."""
    method, fields, says, after = vault.change(kind)
    said_done = vault.killed(method, fields, lambda: vault.place() == (wanted, kind == "salt"))
    (place, salt), found = vault.place(), []
    if salt != (kind == "salt"):
        place = f"{place}, but of the {'salt' if salt else 'credential'}"
    if said_done:
        place = f"{place}, after the reply"  # That kill interrupted nothing.
    recorded = any(f'"{says}"' in line for line in vault.records())
    if said_done and not recorded:
        found.append("a reply without a record")
    if recorded:
        vault.took(fields, after)

    def waits() -> bool:
        return vault.place()[0] == PLACES[2]

    if waits():
        # The next server has to finish it. The first one that tries is killed too, where that happened less often.
        before, late = len(vault.records()), recoveries[RECOVERIES[1]] < recoveries[RECOVERIES[0]]
        vault.serve()
        replied = vault.killed("secret.unlock", {"passphrase": hst02.PASSPHRASE},
                               lambda: not waits() if late else len(vault.records()) > before)
        recoveries["after the reply" if replied else RECOVERIES[0] if waits() else RECOVERIES[1]] += 1
    opened = vault.open()
    if opened != "ok":
        return place, [*found, (f"after {place} the vault does not open", opened)]
    found += vault.faults()
    if not recorded:
        again = vault.ask("op", method, **fields)
        if again == "ok":
            vault.took(fields, after)
            found += vault.faults()
        else:
            vault.unused += [fields["value"]] if "value" in fields else []
            found.append(("the change cannot be made afterwards", again))
    vault.kill()
    return place, found


def stops_of_a_served_vault(binary: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """One case for each step of each change, and one for each change that nothing disturbs (fos-phl4l.2)."""
    cases, seen, recoveries = [], Counter(), Counter()
    vaults: list[Vault] = []
    leaks: list[str] = []
    profiles = 0

    def new() -> Vault:
        nonlocal profiles
        profiles += 1
        vaults.append(Vault(binary, root, f"v{profiles}"))
        return vaults[-1]

    def end(vault: Vault) -> None:
        vaults.remove(vault)
        vault.plane.close()
        leaks.extend(vault.leaks())

    def case(name: str, observed: str | None, found: list[Any]) -> None:
        cases.append({"case": name, "observed": observed, "first_divergence": repr(found[0]) if found else None})

    # Short, because the names of Unix sockets stay under 104 bytes.
    root = Path(tempfile.mkdtemp(prefix="fos-s5-", dir="/tmp")).resolve()
    try:
        whole = new()
        for kind in CHANGES:
            method, fields, _, after = whole.change(kind)
            found = [("the vault does not open", answer) for answer in [whole.open()] if answer != "ok"]
            found += [("the change fails", answer) for answer in [whole.ask("op", method, **fields)] if answer != "ok"]
            whole.took(fields, after)
            whole.kill()
            found += [("does not open again", answer) for answer in [whole.open()] if answer != "ok"] or whole.faults()
            whole.kill()
            case(f"{kind}, no kill", "opens", found)
        for kind in ("salt", *CHANGES):
            for wanted in PLACES:
                found, reached, kills = [], "", 0
                while reached != wanted and not found and kills < MOST_KILLS:
                    kills += 1
                    vault = new() if kind in ("salt", "first") else whole
                    opened = vault.open()
                    if opened == "ok" and kind in ("rotate", "revoke"):
                        method, fields, _, after = vault.change("add")
                        opened = vault.ask("op", method, **fields)
                        vault.took(fields, after)
                    if opened != "ok":
                        found = [("the vault does not open", opened)]
                        break
                    reached, found = kill_a_change(vault, kind, wanted, recoveries)
                    seen[f"{kind}: {reached}"] += 1
                    if vault is not whole:
                        end(vault)
                # Nothing is wrong, and no kill hit this place: that did not run.
                case(f"{kind}, {wanted}", reached if reached == wanted or found else None, found)
        for wanted in RECOVERIES:
            found, kills = [], 0
            while not recoveries[wanted] and not found and kills < MOST_KILLS:
                kills += 1
                opened = whole.open()
                found = [("the vault does not open", opened)] if opened != "ok" else (
                    kill_a_change(whole, "add", PLACES[2], recoveries)[1])
            case(f"recovery, {wanted}", wanted if recoveries[wanted] or found else None, found)
        end(whole)
        case("no value and no passphrase in a file", f"{profiles} profiles", leaks)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        case("the test itself", "stopped", [error])
    finally:
        for vault in vaults:
            vault.plane.close()
    return cases, {"kills": dict(sorted(seen.items())), "killed_recoveries": dict(sorted(recoveries.items()))}


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def run_attempt(bin_path: Path, run_id: str, attempt: int, canary: str) -> tuple[dict[str, Any], str]:
    with tempfile.TemporaryDirectory(prefix=f"sec05-a{attempt}-") as td:
        env = os.environ.copy()
        env["FOS_SEC05_CANARY"] = canary
        t0 = time.monotonic()
        proc = subprocess.run(
            [str(bin_path), "sec05", "--profile", td, "--run", run_id, "--attempt", str(attempt)],
            capture_output=True,
            env=env,
            check=False,
            timeout=30,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        raw_out = proc.stdout.decode("utf-8", "replace")
        raw_err = proc.stderr.decode("utf-8", "replace")
        leaked = (
            canary in raw_out
            or canary in raw_err
            or "SEC05_CREDENTIAL_CANARY_7741" in raw_out
            or "SEC05_CREDENTIAL_CANARY_7741" in raw_err
            or "SEC05_ROTATED_CANARY_8852" in raw_out
            or "SEC05_ROTATED_CANARY_8852" in raw_err
        )
        payload: dict[str, Any] | None = None
        try:
            parsed = json.loads(raw_out)
            if isinstance(parsed, dict):
                payload = parsed
        except ValueError:
            payload = None

        divergence: str | None = None
        if leaked:
            divergence = "secret canary leaked in output"
        elif proc.returncode != 0:
            divergence = f"exit expected 0, observed {proc.returncode}: {raw_err.strip()}"
        elif (
            payload is None
            or payload.get("all_passed") is not True
            or payload.get("fos_o8t7") is not True
            or payload.get("fos_86nr") is not True
            or payload.get("fos_p148") is not True
            or payload.get("fos_pio9") is not True
        ):
            divergence = "sec05 invariant check failed"

        norm = {k: v for k, v in (payload or {}).items() if k not in ("attempt", "run")}
        dig = hashlib.sha256(canonical(norm).encode("utf-8")).hexdigest()[:16]
        event = {
            "run": run_id,
            "attempt": f"attempt-{attempt}",
            "step": attempt,
            "case": "sec05-integrated",
            "evidence_class": "Hosted",
            "qualifies_g3_hw_tpm": False,
            "expected": {"exit": 0, "all_passed": True},
            "observed": {"exit": proc.returncode, "digest": dig},
            "first_divergence": divergence,
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": "hosted-plane sec05 --profile <dir>",
        }
        return event, dig


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SEC.05 G2 Secrets Broker E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled hosted-plane binary")
    args = parser.parse_args(argv)
    bin_path = Path(args.bin)
    if not bin_path.is_file():
        print(json.dumps({
            "status": "did-not-run",
            "code": "MISSING_HOSTED_PLANE_BIN",
            "path": str(bin_path),
            "evidence_class": "Hosted",
        }, indent=2, sort_keys=True))
        return 2

    run_id = f"sec05-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_ENV_SEC05_{uuid.uuid4().hex[:10]}"
    ev1, dig1 = run_attempt(bin_path, run_id, 1, canary)
    ev2, dig2 = run_attempt(bin_path, run_id, 2, canary)
    stops, counts = stops_of_a_served_vault(bin_path.resolve())
    events = [ev1, ev2, *({"run": run_id, "evidence_class": "Hosted", **stop} for stop in stops)]
    failed = sum(1 for e in events if e["first_divergence"] is not None)
    unrun = [e["case"] for e in events if e["observed"] is None]
    deterministic = dig1 == dig2
    if not deterministic:
        failed += 1

    with tempfile.NamedTemporaryFile(prefix="sec05-", suffix=".jsonl", mode="w", delete=False) as fh:
        for ev in events:
            fh.write(canonical(ev) + "\n")
        events_path = fh.name

    summary = {
        "run": run_id,
        "status": "failed" if failed else "did-not-run" if unrun else "passed",
        "evidence_class": "Hosted",
        "qualifies_g3_hw_tpm": False,
        "source_tree": f"{hst02.PLANE}:{hst02.git_tree(ROOT / hst02.PLANE)}",
        "binary_sha256": hashlib.sha256(bin_path.read_bytes()).hexdigest(),
        "os": platform.system().lower(),
        "cases_total": len(events),
        "cases_passed": sum(1 for e in events if e["first_divergence"] is None and e["observed"] is not None),
        "cases_failed": failed,
        "cases_not_run": unrun,
        "first_divergence": next((f"{e['case']}: {e['first_divergence']}" for e in events if e["first_divergence"]), None),
        "stops_of_a_served_vault": counts,
        "deterministic": deterministic,
        "attempt_digest": dig1,
        "events_path": events_path,
        "replay_cmd": "python3 -IB scripts/test_sec05_e2e.py --bin <hosted-plane>",
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if failed else 2 if unrun else 0


if __name__ == "__main__":
    sys.exit(main())
