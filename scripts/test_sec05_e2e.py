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

Last, it starts servers with no passphrase for the vault, with wrong ones and
with the one that older versions had built in, and gives a vault that such a
version sealed another one (fos-phl4l.1).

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
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import test_hst02_e2e as hst02  # noqa: E402

CHANGES = ("first", "add", "rotate", "revoke")
# Where a kill can find a change, in the order in which it gets there.
PLACES = ("file half written", "file ready", "recorded", "in place")
# Where a kill can find the next server, which finishes a recorded change when somebody opens the vault.
RECOVERIES = ("before the rename", "after the rename")
# On a disk that needs no time the server can be past a place before anybody has looked. The next try takes finer steps,
# because the server derives a key before some changes, and by then the steps are longer than the change.
MOST_KILLS, FINEST = 60, 5
# The passphrase that older versions had built in. In parts, because no source may have it whole (fos-phl4l.1).
PUBLIC = "-".join(("frankenos", "operator", "unlock"))
# What the program has instead.
PUBLIC_DIGEST = b"f626da522f143bceba4793d91def2f7d487eb819e7e493b8ef46d13055ab6d7f"
# The files of a vault that version 7d34ec3f sealed with it on macOS, on 26 December 2026. The credential is `key` in version 2.
OLD_VAULT = {
    "secrets-witness.log": (
        '{"kind":"OpCommit","op_id":"sec05-1","payload":{"actor":"operator","method":"secret.unlock","summary'
        '":"vault_unlocked_composite_seal_ok"},"prev_hash":"blake3:000000000000000000000000000000000000000000'
        '0000000000000000000000","principal":"operator","record_hash":"blake3:c5c87d0f0354d9bf5d016f668b1f56f'
        '944503e82a53aaecb77a48324ce83143d","seq":1}\n'
        '{"kind":"OpCommit","op_id":"sec05-2","payload":{"actor":"operator","method":"secret.custody_bind","s'
        'ummary":"salt:blake3:e7edbbd2c70425aaa2aa742b4545c8cdd52dea467b6ea02eae71acbcc602bb50"},"prev_hash":'
        '"blake3:c5c87d0f0354d9bf5d016f668b1f56f944503e82a53aaecb77a48324ce83143d","principal":"operator","re'
        'cord_hash":"blake3:8ba7399599b13118a7396aaa65f7eb4aa15b3694fcb49936c4bc756556322b0f","seq":2}\n'
        '{"kind":"OpCommit","op_id":"sec05-3","payload":{"actor":"operator","method":"secret.add","summary":"'
        'added:key:v1"},"prev_hash":"blake3:8ba7399599b13118a7396aaa65f7eb4aa15b3694fcb49936c4bc756556322b0f"'
        ',"principal":"operator","record_hash":"blake3:046f623665164af63ed981e8b0528b82e2ef8b5b90f980e5d90cf0'
        'aa60bf4520","seq":3}\n'
        '{"kind":"OpCommit","op_id":"sec05-4","payload":{"actor":"operator","method":"secret.rotate","summary'
        '":"rotated:key:v2"},"prev_hash":"blake3:046f623665164af63ed981e8b0528b82e2ef8b5b90f980e5d90cf0aa60bf'
        '4520","principal":"operator","record_hash":"blake3:f59a0ac4cf638da9c5f9fe46107d77bf74ab982aa1a3e787d'
        '65194fe04a6efe2","seq":4}\n'
    ),
    "secrets-custody.sealed": (
        '{"ciphertext":"ecc95664c3b5f60f449415b1501b8ed19d21b5323f0635d73c30da02eb0ef0652296d3712dd0a20ede8d1'
        'd10610b237d02e743e3e0165bed4d1329d5f9d41ccf52e2795bce7674db756ba3638df5e84c5551ec44238c8f9c69dce04dd'
        'a8f44a02f9dabae3669e2692213f2c52fb132a111df7dbf1bd2bdb6d6bc1a08f932b5cd69cd7f8773d5c361329fbb5b7cce5'
        '23ec456d2701be356c0b4418bc66f8bc4cd3c6c014d4f21c34e41cb3ad038a58e7eda995b3886e2cd3c296c02b88a2cfa33d'
        '7d8882964b0bd41c7d5d4756b40671bab87ee87","nonce":"6a6780d5508402cde6d42499","salt":"b03b654af530eb99'
        'f67d0e9a0cc2a0b05b095222c0deef2366e86b05545beec9","schema":1,"tag":"8a1573bee0e056f7216c9927ea4e4636'
        '","witness_head":"blake3:f59a0ac4cf638da9c5f9fe46107d77bf74ab982aa1a3e787d65194fe04a6efe2","witness_'
        'seq":4}'
    ),
}
OLD_VALUES = ("sealed-by-an-older-version-1", "sealed-by-an-older-version-2")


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
        self.finer = 0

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
        hst02.run_until(plane.servers[-1], came, client.is_alive, self.finer)
        self.kill()
        client.join(60)
        return any(done)

    def leaks(self, *more: str) -> list[str]:
        """The files where a value, the passphrase or one of these texts stands."""
        texts = [*self.values, *self.unused, hst02.PASSPHRASE, *more]
        files = [file for file in (*self.plane.profile.rglob("*"), self.plane.errors) if file.is_file()]
        return [file.name for file in files if holds(file.read_bytes(), texts)]


def holds(text: bytes, secret_texts: list[str]) -> bool:
    """Whether one of them stands there, as it is or in hex."""
    text = text.lower()
    return any(word in text for secret in secret_texts for word in (secret.encode(), secret.encode().hex().encode()))


def outcome(name: str, expected: str, observed: str | None, found: list[Any]) -> dict[str, Any]:
    return {"case": name, "expected": expected, "observed": observed, "first_divergence": repr(found[0]) if found else None}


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
        expected = "the vault opens afterwards, and has what its log and this test's account say"
        cases.append(outcome(name, expected, observed, found))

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
                    vault.finer = min(kills - 1, FINEST)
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
                whole.finer = min(kills - 1, FINEST)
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


class Passphrases:
    """What a vault does with no passphrase, a wrong one and the one that older versions had built in (fos-phl4l.1)."""

    def __init__(self, binary: Path, root: Path) -> None:
        self.binary, self.root = binary, root
        self.cases: list[dict[str, Any]] = []
        self.vaults: list[Vault] = []
        # Everything that a server or a command said.
        self.said: list[bytes] = []
        self.other = f"other-{secrets.token_hex(20)}"
        self.credential = f"held-{secrets.token_hex(8)}"

    def words(self) -> list[str]:
        """What nobody may say."""
        return [hst02.PASSPHRASE, self.other, PUBLIC, *OLD_VALUES, *(value for vault in self.vaults for value in vault.values)]

    def case(self, name: str, expected: Any, observed: Any) -> None:
        found = [] if observed == expected else [("not", expected, "but", observed)]
        self.cases.append(outcome(name, repr(expected), repr(observed), found))

    def new(self) -> Vault:
        vault = Vault(self.binary, self.root, f"p{len(self.vaults)}")
        # Each reply that this process gets. The person who gives the approvals is another one.
        vault.plane.send = self.heard(vault.plane.send)
        self.vaults.append(vault)
        return vault

    def heard(self, ask: Callable[..., bytes]) -> Callable[..., bytes]:
        def asked(*words: Any, **named: Any) -> bytes:
            self.said.append(ask(*words, **named))
            return self.said[-1]
        return asked

    def ask(self, vault: Vault, who: str, method: str, **fields: Any) -> dict[str, Any]:
        return json.loads(vault.plane.raw(who, vault.name(), method, **fields))

    def codes(self, vault: Vault, *requests: tuple[str, str, dict[str, Any]]) -> list[str]:
        return [hst02.code(self.ask(vault, who, method, **fields)) for who, method, fields in requests]

    def command(self, *words: str, **more: Any) -> tuple[int, bytes, bytes]:
        done = subprocess.run([str(self.binary), *words], capture_output=True, timeout=60, check=False,
                              **{"stdin": subprocess.DEVNULL, **more})
        self.said += [done.stdout, done.stderr]
        return done.returncode, done.stdout, done.stderr

    def file(self, text: str) -> str:
        """A file of the person who gives a passphrase. It lies outside of the profile."""
        handle, name = tempfile.mkstemp(dir=self.root)
        with os.fdopen(handle, "w") as out:
            out.write(text)
        return name

    def reseal(self, profile: Path, old: str, new: str) -> str:
        """What `vault-reseal` says. The old passphrase comes through a socket, as some programs give their children
        a standard input, and Linux does not open one by its name."""
        ours, theirs = socket.socketpair()
        with ours, theirs:
            ours.sendall(f"{old}\n".encode())
            ours.shutdown(socket.SHUT_WR)
            code, out, err = self.command("vault-reseal", "--profile", str(profile), "--old-passphrase-file", "/dev/stdin",
                                          "--new-passphrase-file", self.file(new), stdin=theirs)
        if not out:
            return f"exit code {code}: {err.decode()}"
        reply = json.loads(out)
        said = hst02.code(reply)
        if said == "WITNESS_ERROR" and "custody_unavailable:mismatched" in reply["error"]["message"]:
            said = "mismatched"
        return said if (code == 0) == (said == "ok") else f"{said} with exit code {code}"

    def locked(self) -> None:
        """A vault with a credential, and servers that cannot open it."""
        vault, value = self.new(), f"value-{secrets.token_hex(20)}"
        edit = ("ann", "workspace.edit", {"path": "file", "content": "new", "cost": 1, "idempotency_key": "one"})
        vault.plane.serve(vault=None)
        # Nothing waits for a vault that never held anything.
        self.case("a new profile without a passphrase", ["ok", "ok", "PASSPHRASE_NOT_SET"], self.codes(
            vault, ("ann", "workspace.lease.acquire", {"path": "file"}), edit,
            ("op", "secret.unlock", {"passphrase": hst02.PASSPHRASE})))
        vault.kill()
        opened = vault.open()
        self.case("a credential", ["ok", "ok"], [opened, vault.ask("op", "secret.add", secret_id=self.credential, value=value)])
        vault.values.append(value)
        # Open, it names the credential. So a reply that does not has none, and the search below can find one.
        listed = json.dumps(self.ask(vault, "op", "secret.list"))
        self.case("an open vault names the credential", True, self.credential in listed)
        vault.kill()
        sealed, wrong = vault.sealed.read_bytes(), "INVALID_OPERATOR_PASSPHRASE"
        for name, given, tried, refusal, says in (
            ("no passphrase", None, hst02.PASSPHRASE, "PASSPHRASE_NOT_SET", "--vault-passphrase-file"),
            ("an empty passphrase", "", hst02.PASSPHRASE, "PASSPHRASE_NOT_SET", "--vault-passphrase-file"),
            ("an empty passphrase, also in the request", "", "", "INVALID_ARGUMENT", "not empty"),
            ("another passphrase than the vault's", self.other, self.other, "WITNESS_ERROR", "vault-reseal"),
            ("the built-in passphrase of older versions", PUBLIC, PUBLIC, "PASSPHRASE_IS_PUBLIC", "vault-reseal"),
            ("the built-in passphrase, and the vault's own in the request", PUBLIC, hst02.PASSPHRASE, "PASSPHRASE_IS_PUBLIC",
             "vault-reseal"),
            ("a wrong passphrase in the request", hst02.PASSPHRASE, self.other, wrong, "when it was started"),
            ("an empty passphrase in the request", hst02.PASSPHRASE, "", "INVALID_ARGUMENT", "not empty"),
        ):
            vault.plane.serve(vault=given)
            before = len(self.said)
            unlock = self.ask(vault, "op", "secret.unlock", passphrase=tried)
            listed = self.ask(vault, "op", "secret.list")
            # The name has its session from this request on, and a reference needs one.
            sent = self.ask(vault, "ann", "mail.send", recipient="ann", subject="s", body="b", idempotency_key=vault.name())
            used = self.ask(vault, "op", "secret.issue-ref", ref_id=vault.name(), client_id="ann", secret_id="unknown",
                            allowed_destination="https://api.example", remaining_uses=1)
            for method, fields in hst02.READS:
                # The log of the workspace has the approval of the person who let the credential in, and that names it.
                # `approval.status` would show it too, but READS asks for other approvals.
                if method != "workspace.atlas":
                    self.ask(vault, "op", method, **fields)
            observed = {
                "unlock": hst02.code(unlock), "list": hst02.code(listed), "a use": hst02.code(used),
                "what the list says": listed.get("data"), "something else": hst02.code(sent),
                "a reply names the credential": any(self.credential.encode() in said for said in self.said[before:]),
                "the refusal says what to do": says in unlock["error"]["message"]
                and "fos secret unlock" in listed["error"]["message"],
                "the file is as it was": vault.sealed.read_bytes() == sealed,
            }
            self.case(f"locked: {name}", {
                "unlock": refusal, "list": "VAULT_LOCKED", "a use": "VAULT_LOCKED", "what the list says": None,
                "something else": "ok", "a reply names the credential": False, "the refusal says what to do": True,
                "the file is as it was": True,
            }, observed)
            vault.kill()
        self.case("the vault's own passphrase still opens it", "ok", vault.open())
        self.children(vault)
        vault.kill()

    def children(self, vault: Vault) -> None:
        """What the processes that a server starts got from it."""
        started = self.ask(vault, "op", "service.start", name="web")
        pid = str((started.get("data") or {}).get("pid"))
        if platform.system() == "Linux":
            parts = [Path("/proc", pid, part).read_bytes() for part in ("environ", "cmdline")]
        else:
            parts = [subprocess.run(["ps", "-E", "-ww", "-o", "command=", "-p", pid], capture_output=True, timeout=60,
                                    check=False).stdout]
        text = b"\0".join(parts)
        # Its own token stands there, so this is the environment and not an empty answer.
        self.case("the environment and the words of a child process", (True, False),
                  (b"FOS_SERVICE_TOKEN=" in text, holds(text, self.words())))
        if platform.system() == "Linux":
            # The server still has the file with the passphrase as its standard input. No child process has it.
            def opened(process: int | str) -> bool:
                files = [file for file in Path("/proc", str(process), "fd").iterdir() if file.is_file()]
                return any(holds(file.read_bytes(), [hst02.PASSPHRASE]) for file in files)
            self.case("the open files of the server and of a child process", (True, False),
                      (opened(vault.plane.servers[-1].pid), opened(pid)))

    def starts(self) -> None:
        """Ways to give a passphrase that do not work."""
        vault = self.new()
        serve = ["workspace-serve", *vault.plane.bound, "--timeout-secs", "1"]
        code, out, err = self.command(*serve, env={**os.environ, "FOS_VAULT_PASSPHRASE": self.other})
        self.case("a passphrase in the environment", (2, b"", True), (code, out, b"--vault-passphrase-file" in err))
        for name, file in (("two lines", self.file(f"{self.other}\n{self.other}\n")), ("no such file", str(self.root / "none")),
                           ("a control character", self.file(f"{self.other}\x1b")), ("no name", "")):
            code, out, err = self.command(*serve, "--vault-passphrase-file", file)
            self.case(f"a passphrase file: {name}", (2, b"", True), (code, out, b"--vault-passphrase-file" in err))
        # Every process that the server starts would get this descriptor too.
        for folder in ("/dev/fd", "/dev/./fd"):
            with open(self.file(self.other), "rb") as file:
                code, out, err = self.command(*serve, "--vault-passphrase-file", f"{folder}/{file.fileno()}",
                                              pass_fds=[file.fileno()])
            self.case(f"a passphrase file: an open descriptor in {folder}", (2, b"", True), (code, out, b"could read" in err))
        person, terminal = os.openpty()
        code, out, err = self.command(*serve, "--vault-passphrase-file", "/dev/stdin", stdin=terminal)
        self.case("a passphrase file: a terminal", (2, b"", True), (code, out, b"is a terminal" in err))
        os.close(person)
        os.close(terminal)
        self.case("no such start made a socket", [], [file.name for file in vault.plane.profile.glob("*.sock")])

    def migration(self) -> None:
        """A vault that an older version sealed with its built-in passphrase gets another one, once."""
        vault = self.new()
        for name, text in OLD_VAULT.items():
            (vault.plane.profile / name).write_text(text)
            (vault.plane.profile / name).chmod(0o600)
        sealed = vault.sealed.read_bytes()
        vault.held, vault.values = {"key": (2, False)}, list(OLD_VALUES)
        for given, refusal in ((PUBLIC, "PASSPHRASE_IS_PUBLIC"), (hst02.PASSPHRASE, "WITNESS_ERROR")):
            vault.plane.serve(vault=given)
            unlock = self.ask(vault, "op", "secret.unlock", passphrase=given)
            self.case(f"a vault of an older version, {refusal}", (refusal, True, "VAULT_LOCKED"), (
                hst02.code(unlock), "vault-reseal" in unlock["error"]["message"], *self.codes(vault, ("op", "secret.list", {}))))
            self.case(f"another passphrase while a server runs, {refusal}", "SERVER_RUNNING",
                      self.reseal(vault.plane.profile, PUBLIC, hst02.PASSPHRASE))
            vault.kill()
        for name, old, new, refusal in (
            ("a wrong old one", self.other, hst02.PASSPHRASE, "mismatched"),
            # The environment of older versions took any text.
            ("an old one of two lines", f"{self.other}\n\t{self.other}", hst02.PASSPHRASE, "mismatched"),
            ("the same again", PUBLIC, PUBLIC, "PASSPHRASE_NOT_NEW"),
            ("an empty one", PUBLIC, "", "PASSPHRASE_NOT_NEW"),
        ):
            self.case(f"another passphrase: {name}", (refusal, True),
                      (self.reseal(vault.plane.profile, old, new), vault.sealed.read_bytes() == sealed))
        self.case("another passphrase", "ok", self.reseal(vault.plane.profile, PUBLIC, hst02.PASSPHRASE))
        self.case("the old one works once", "mismatched", self.reseal(vault.plane.profile, PUBLIC, self.other))
        self.case("the built-in one never comes back", "PASSPHRASE_IS_PUBLIC",
                  self.reseal(vault.plane.profile, hst02.PASSPHRASE, PUBLIC))
        opened = vault.open()
        self.case("the credentials after it", ("ok", []), (opened, vault.faults() if opened == "ok" else None))
        method, fields, _, after = vault.change("rotate")
        self.case("a change after it", "ok", vault.ask("op", method, **fields))
        vault.took(fields, after)
        vault.kill()
        self.case("the credentials after a restart", ("ok", []), (vault.open(), vault.faults()))
        vault.kill()

        # A server makes the log, and this vault never holds anything.
        empty = self.new()
        empty.plane.serve()
        empty.kill()
        nowhere, alone = self.root / "nowhere", self.root / "alone"
        for folder in (nowhere, alone):
            folder.mkdir(mode=0o700)
        (alone / vault.sealed.name).write_bytes(sealed)
        (alone / vault.sealed.name).chmod(0o600)

        def files(profile: Path) -> dict[str, bytes]:
            # A real profile has files that every start of its stores touches. Here only the vault counts.
            every = profile != empty.plane.profile
            return {file.name: file.read_bytes() for file in profile.iterdir() if every or file.name.startswith("secrets-")}
        for name, profile, names, refusal in (
            ("a vault without a credential", empty.plane.profile, ["secrets-witness.log"], "NOTHING_SEALED"),
            ("a directory that is no profile", nowhere, [], "NOTHING_SEALED"),
            ("a sealed file without its log", alone, [vault.sealed.name], "WITNESS_ERROR"),
        ):
            before = files(profile)
            said = self.reseal(profile, PUBLIC, self.other)
            self.case(f"another passphrase for {name}", (names, refusal, True),
                      (sorted(before), said, files(profile) == before))

    def nowhere(self) -> None:
        """No passphrase in what was said or written, and the built-in one neither in the program nor in the sources."""
        self.case("no passphrase and no value in a reply or an error", (True, 0),
                  (len(self.said) > 100, sum(holds(said, self.words()) for said in self.said)))
        for vault in self.vaults:
            vault.plane.close()
        self.case("no passphrase and no value in a file", [],
                  [name for vault in self.vaults for name in vault.leaks(*self.words())])
        program = self.binary.read_bytes()
        self.case("the program", (True, False), (PUBLIC_DIGEST in program, PUBLIC.encode() in program))
        with_digest, whole, read = [], [], set()
        for top in ("crates", "docs", "scripts"):
            for folder, folders, files in os.walk(ROOT / top):
                folders[:] = [name for name in folders if not name.startswith(("target", ".", "__pycache__"))]
                for name in files:
                    text = Path(folder, name).read_bytes() if Path(folder, name).is_file() else b""
                    with_digest += [name] if PUBLIC_DIGEST in text else []
                    whole += [name] if PUBLIC.encode() in text else []
                    read |= {top} if b"vault-reseal" in text else set()
        self.case("the sources", (["secrets.rs", "test_sec05_e2e.py"], ["crates", "docs", "scripts"], []),
                  (sorted(with_digest), sorted(read), whole))


def passphrases_of_a_vault(binary: Path) -> list[dict[str, Any]]:
    # Short, because the names of Unix sockets stay under 104 bytes.
    test = Passphrases(binary, Path(tempfile.mkdtemp(prefix="fos-s5-", dir="/tmp")).resolve())
    try:
        for part in (test.locked, test.starts, test.migration, test.nowhere):
            part()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        test.cases.append(outcome("the test of the passphrases itself", "runs to its end", "stopped", [error]))
    finally:
        for vault in test.vaults:
            vault.plane.close()
    return test.cases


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
    passphrases = passphrases_of_a_vault(bin_path.resolve())
    events = [ev1, ev2, *({"run": run_id, "evidence_class": "Hosted", **one} for one in (*stops, *passphrases))]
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
        "target": f"{platform.machine()}-{platform.system().lower()}",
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
