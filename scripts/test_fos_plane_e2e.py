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
  5. If `nervec` binary is supplied/found, also validates `nerve/workspace.nerve` parses cleanly!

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
import socket
import struct
import subprocess
import tarfile
import tempfile
import threading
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


def main() -> int:
    parser = argparse.ArgumentParser(description="Live two-process fos-sh <-> hosted-plane nerve.sock E2E.")
    parser.add_argument("--fos-sh", type=Path, default=None)
    parser.add_argument("--hosted-plane", type=Path, default=None)
    parser.add_argument("--nervec", type=Path, default=None)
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

    with tempfile.TemporaryDirectory(prefix="fos-plane-e2e-") as tmp:
        tmp_path = Path(tmp)
        profile = tmp_path / "profile"
        workspace = tmp_path / "workspace"
        profile.mkdir()
        workspace.mkdir()
        (workspace / "src").mkdir()
        (workspace / "src/app.rs").write_text("pub fn answer() -> u32 { 0 }\n", encoding="utf-8")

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

            # 3. Live fos situation (human + --json)
            r_sit = run_fos(fos_bin, nerve_sock, "fos situation")
            if r_sit.returncode != 0 or "plane=connected" not in r_sit.stdout or "posture=COOPERATIVE_GATE" not in r_sit.stdout:
                errors.append(f"fos situation failed: rc={r_sit.returncode} out={r_sit.stdout!r} err={r_sit.stderr!r}")
            r_sit_j = run_fos(fos_bin, nerve_sock, "fos situation --json")
            sit_json = json.loads(r_sit_j.stdout) if r_sit_j.returncode == 0 else {}
            if not sit_json.get("ok"):
                errors.append(f"fos situation --json failed: {r_sit_j.stdout!r}")

            # 4. Budget carve + Lease acquire + Lease list + Conflict negative control
            r_ca = run_fos(fos_bin, nerve_sock, "fos budget carve alice 60")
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
            if r_un.returncode != 0 or disk_after_undo != "pub fn answer() -> u32 { 0 }\n":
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

        finally:
            srv_proc.terminate()
            try:
                srv_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv_proc.kill()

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
