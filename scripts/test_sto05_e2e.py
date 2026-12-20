#!/usr/bin/env python3
"""STO.05 G1 end-to-end harness (`fos-3gdx`, `fos-7tr81`) for `ffsd` ext4 root server.

Exercises BOTH:
  1. Deterministic `ffsd sto05` journal / crash-cut / recovery harness across two clean attempts.
  2. Live multi-process Unix-socket `ffsd serve` + `ffsd client` standard 4 KiB extent-based ext4
     root server lifecycle:
     - real ext4 image formatting (`ext4-format`),
     - live POSIX file/dir operations (`mkdir -p`, `write`, `append`, multi-block binary `write`,
       `cat`, `ls`, `stat`, `fsync`, `check`),
     - `FOS-INV-50` idempotency-key replay & conflict refusal, stale `mount_gen` fencing, and
       per-client activation cancellation isolation,
     - full daemon shutdown + reboot restart (`mount_gen=1 -> 2`) proving byte-for-byte survival
       of files across restarts and stale-generation refusal,
     - real Linux `e2fsck -fn` interoperability verification when `e2fsck` is available on the host
       (honestly reporting `did_not_run` if `e2fsck` is absent), and
     - seeded superblock-magic and block-bitmap corruption fail-closed controls (`ext4-check` and
       `ffsd serve` refuse to mount corrupt images without binding a socket).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sto_recovery_judge as judge  # noqa: E402

REQUIRED_KEYS = (
    "fos_by1f",
    "fos_cn1w",
    "fos_ea7s",
    "fos_g6br",
    "fos_gknz",
    "fos_h3x2",
    "fos_mhng",
    "fos_x7yw",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(
    binary: Path,
    argv: list[str],
    *,
    stdin_bytes: bytes | None = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(binary), *argv],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def find_e2fsck() -> str | None:
    for candidate in ("/sbin/e2fsck", "/usr/sbin/e2fsck"):
        if Path(candidate).is_file():
            return candidate
    return shutil.which("e2fsck")


def start_server(
    binary: Path, image: Path, sock: Path, mount_gen: int
) -> tuple[subprocess.Popen[str], dict]:
    proc = subprocess.Popen(
        [
            str(binary),
            "serve",
            "--image",
            str(image),
            "--sock",
            str(sock),
            "--mount-gen",
            str(mount_gen),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline().strip()
    if not ready_line:
        rc = proc.wait(timeout=10)
        err = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"ffsd serve exited early (rc={rc}): {err}")
    try:
        ready = json.loads(ready_line)
        if not isinstance(ready, dict) or ready.get("status") != "ready" or ready.get("mount_gen") != mount_gen:
            raise RuntimeError(f"unexpected ready line: {ready}")
    except Exception:
        proc.kill()
        proc.wait(timeout=5)
        raise
    return proc, ready


def client_json(
    binary: Path,
    sock: Path,
    argv: list[str],
    *,
    client: str = "client-a",
    mount_gen: int | None = None,
    op_id: str | None = None,
    stdin_bytes: bytes | None = None,
) -> tuple[int, dict]:
    cmd = ["client", "--sock", str(sock), "--client", client]
    if mount_gen is not None:
        cmd.extend(["--mount-gen", str(mount_gen)])
    if op_id is not None:
        cmd.extend(["--op-id", op_id])
    cmd.extend(argv)
    res = run_cmd(binary, cmd, stdin_bytes=stdin_bytes)
    text = res.stdout.decode("utf-8", errors="replace").strip()
    if text:
        try:
            parsed = json.loads(text)
            payload = parsed if isinstance(parsed, dict) else {"ok": False, "stdout": text}
        except json.JSONDecodeError:
            payload = {"ok": False, "stdout": text, "stderr": res.stderr.decode("utf-8", errors="replace")}
    else:
        payload = {"ok": False, "stderr": res.stderr.decode("utf-8", errors="replace")}
    return res.returncode, payload


def run_live_ext4_suite(binary: Path, root: Path) -> dict:
    img = root / "fos-root.ext4.img"
    sock1 = root / "ffsd-gen1.sock"
    sock2 = root / "ffsd-gen2.sock"

    # 1. Format real 4 KiB extent-based ext4 image
    fmt = run_cmd(binary, ["ext4-format", "--image", str(img), "--blocks", "256", "--label", "FOSROOT"])
    if fmt.returncode != 0:
        raise RuntimeError(f"ext4-format failed: {fmt.stderr.decode('utf-8', errors='replace')}")
    baseline = json.loads(fmt.stdout.decode("utf-8"))
    if not baseline.get("ok"):
        raise RuntimeError(f"ext4-format not ok: {baseline}")

    # 2. Boot live `ffsd serve` generation 1 and run real multi-process POSIX + FOS-INV-50 checks
    srv1, ready1 = start_server(binary, img, sock1, mount_gen=1)
    try:
        rc, ping = client_json(binary, sock1, ["ping"], client="client-a", mount_gen=1)
        assert rc == 0 and ping["ok"] is True and ping["mount_gen"] == 1, ping

        rc, r = client_json(binary, sock1, ["mkdir", "-p", "/etc"], client="client-a", mount_gen=1)
        assert rc == 0 and r["ok"] is True, r
        rc, r = client_json(binary, sock1, ["mkdir", "-p", "/home/agent"], client="client-a", mount_gen=1)
        assert rc == 0 and r["ok"] is True, r

        os_release = b'NAME="FrankenOS"\nVERSION="0.1-g1"\n'
        rc, r = client_json(
            binary,
            sock1,
            ["write", "/etc/os-release", "--stdin"],
            client="client-a",
            mount_gen=1,
            op_id="op-os-release",
            stdin_bytes=os_release,
        )
        assert rc == 0 and r["ok"] is True and r["replayed"] is False, r

        # Idempotent retry of same op_id with identical payload -> replayed=true, same durable_seq!
        rc, r_rep = client_json(
            binary,
            sock1,
            ["write", "/etc/os-release", "--stdin"],
            client="client-a",
            mount_gen=1,
            op_id="op-os-release",
            stdin_bytes=os_release,
        )
        assert rc == 0 and r_rep["ok"] is True and r_rep["replayed"] is True and r_rep["durable_seq"] == r["durable_seq"], r_rep

        # Conflicting payload with same op_id -> fails closed with IDEMPOTENCY_CONFLICT!
        rc, r_conf = client_json(
            binary,
            sock1,
            ["write", "/etc/os-release", "--data", "TAMPERED\n"],
            client="client-a",
            mount_gen=1,
            op_id="op-os-release",
        )
        assert rc == 1 and r_conf["ok"] is False and r_conf["code"] == "IDEMPOTENCY_CONFLICT", r_conf

        # Stale mount_gen -> fails closed with STALE_MOUNT_GEN!
        rc, r_stale = client_json(
            binary,
            sock1,
            ["write", "/home/agent/stale.txt", "--data", "no"],
            client="client-a",
            mount_gen=99,
        )
        assert rc == 1 and r_stale["ok"] is False and r_stale["code"] == "STALE_MOUNT_GEN", r_stale

        # Write + append from client-a, read & write from client-b, then cancel client-b (`FOS-INV-50`)!
        rc, r = client_json(
            binary, sock1, ["write", "/home/agent/test.txt", "--data", "hello\n"], client="client-a", mount_gen=1
        )
        assert rc == 0 and r["ok"] is True, r
        rc, r = client_json(
            binary, sock1, ["append", "/home/agent/test.txt", "--data", "world\n"], client="client-b", mount_gen=1
        )
        assert rc == 0 and r["ok"] is True, r

        # Multi-block 10 KiB binary file spanning 3 extents (4 KiB blocks)
        big_payload = bytes(((i * 31 + 7) & 0xFF) for i in range(10_240))
        rc, r = client_json(
            binary,
            sock1,
            ["write", "/home/agent/big.bin", "--stdin"],
            client="client-a",
            mount_gen=1,
            stdin_bytes=big_payload,
        )
        assert rc == 0 and r["ok"] is True and r["bytes"] == len(big_payload), r

        # Cancel client-b and verify isolation: client-b refused, client-a unaffected!
        rc, r = client_json(
            binary, sock1, ["cancel-client", "client-b"], client="admin", mount_gen=1
        )
        assert rc == 0 and r["ok"] is True and r["cancelled_client"] == "client-b", r
        rc, r = client_json(
            binary, sock1, ["write", "/home/agent/after_cancel.txt", "--data", "bad"], client="client-b", mount_gen=1
        )
        assert rc == 1 and r["ok"] is False and r["code"] == "ACTIVATION_CANCELLED", r

        rc, acts = client_json(binary, sock1, ["activations"], client="admin", mount_gen=1)
        assert rc == 0 and acts["ok"] is True, acts
        act_map = {a["client_id"]: a for a in acts["activations"]}
        assert act_map["client-b"]["cancelled"] is True and act_map["client-a"]["cancelled"] is False, act_map
        assert act_map["client-a"]["bytes_written"] == len(os_release) + len(b"hello\n") + len(big_payload), act_map
        assert act_map["client-b"]["bytes_written"] == len(b"world\n"), act_map

        rc, fsync_r = client_json(binary, sock1, ["fsync"], client="client-a", mount_gen=1)
        assert rc == 0 and fsync_r["ok"] is True and fsync_r["valid"] is True, fsync_r

        # Clean shutdown of generation 1 server (simulates clean unmount/reboot)
        rc, shut1 = client_json(binary, sock1, ["shutdown"], client="admin", mount_gen=1)
        assert rc == 0 and shut1["ok"] is True, shut1
        assert srv1.wait(timeout=10) == 0
    finally:
        if srv1.poll() is None:
            srv1.kill()
            srv1.wait(timeout=5)

    # 3. Real Linux `e2fsck -fn` interoperability verification on the populated ext4 image!
    e2fsck_bin = find_e2fsck()
    if e2fsck_bin is not None:
        e2 = subprocess.run(
            [e2fsck_bin, "-f", "-n", str(img)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            check=False,
        )
        if e2.returncode != 0:
            raise RuntimeError(
                f"{e2fsck_bin} -fn failed (rc={e2.returncode}):\n{e2.stdout}\n{e2.stderr}"
            )
        e2fsck_result = {"status": "passed", "binary": e2fsck_bin, "exit_code": 0}
    else:
        e2fsck_result = {"status": "did_not_run", "binary": None, "reason": "e2fsck_not_installed"}

    # 4. Seeded corruption negative controls on copies of the live ext4 image!
    corrupt_sb = root / "corrupt-superblock.ext4.img"
    shutil.copy2(img, corrupt_sb)
    with corrupt_sb.open("r+b") as fh:
        fh.seek(1024 + 0x38)  # EXT4_MAGIC (0xEF53)
        fh.write(b"\x00\x00")
    chk_sb = run_cmd(binary, ["ext4-check", "--image", str(corrupt_sb)])
    assert chk_sb.returncode != 0, "corrupt superblock accepted by ext4-check!"
    bad_sock_sb = root / "bad-sb.sock"
    srv_sb = run_cmd(binary, ["serve", "--image", str(corrupt_sb), "--sock", str(bad_sock_sb)])
    assert srv_sb.returncode != 0 and not bad_sock_sb.exists(), "ffsd serve mounted corrupt superblock!"

    corrupt_bm = root / "corrupt-bitmap.ext4.img"
    shutil.copy2(img, corrupt_bm)
    with corrupt_bm.open("r+b") as fh:
        fh.seek(2 * 4096 + 15)  # flip an unallocated block bit in BLOCK_BITMAP_BLOCK
        cur = fh.read(1)[0]
        fh.seek(2 * 4096 + 15)
        fh.write(bytes([cur ^ 0xFF]))
    chk_bm = run_cmd(binary, ["ext4-check", "--image", str(corrupt_bm)])
    assert chk_bm.returncode != 0, "corrupt block bitmap accepted by ext4-check!"
    bad_sock_bm = root / "bad-bm.sock"
    srv_bm = run_cmd(binary, ["serve", "--image", str(corrupt_bm), "--sock", str(bad_sock_bm)])
    assert srv_bm.returncode != 0 and not bad_sock_bm.exists(), "ffsd serve mounted corrupt bitmap!"

    # 5. Reboot / restart fresh `ffsd serve` generation 2 on the EXACT SAME image and verify persistence!
    srv2, ready2 = start_server(binary, img, sock2, mount_gen=2)
    try:
        # Stale generation 1 client MUST be refused after reboot!
        rc, stale_after_reboot = client_json(
            binary, sock2, ["ping"], client="client-a", mount_gen=1
        )
        assert rc == 1 and stale_after_reboot["code"] == "STALE_MOUNT_GEN", stale_after_reboot

        # Verify every byte survived across server restart!
        cat_os = run_cmd(binary, ["client", "--sock", str(sock2), "--mount-gen", "2", "cat", "/etc/os-release"])
        assert cat_os.returncode == 0 and cat_os.stdout == os_release, cat_os.stderr
        cat_txt = run_cmd(binary, ["client", "--sock", str(sock2), "--mount-gen", "2", "cat", "/home/agent/test.txt"])
        assert cat_txt.returncode == 0 and cat_txt.stdout == b"hello\nworld\n", cat_txt.stderr
        cat_big = run_cmd(binary, ["client", "--sock", str(sock2), "--mount-gen", "2", "cat", "/home/agent/big.bin"])
        assert cat_big.returncode == 0 and cat_big.stdout == big_payload, "big.bin mismatch after reboot"

        rc, st = client_json(binary, sock2, ["stat", "/home/agent/big.bin"], mount_gen=2)
        assert rc == 0 and st["kind"] == "file" and st["size"] == len(big_payload), st

        # Exercise cross-directory rename, unlink, rmdir, and exact block/inode reclamation!
        rc, r = client_json(binary, sock2, ["mv", "/home/agent/test.txt", "/etc/moved.txt"], mount_gen=2)
        assert rc == 0 and r["ok"] is True, r
        rc, ls_etc = client_json(binary, sock2, ["ls", "/etc"], mount_gen=2)
        assert rc == 0 and sorted(e["name"] for e in ls_etc["entries"]) == ["moved.txt", "os-release"], ls_etc

        for fpath in ("/etc/moved.txt", "/etc/os-release", "/home/agent/big.bin"):
            rc, r = client_json(binary, sock2, ["rm", fpath], mount_gen=2)
            assert rc == 0 and r["ok"] is True, (fpath, r)
        for dpath in ("/etc", "/home/agent", "/home"):
            rc, r = client_json(binary, sock2, ["rmdir", dpath], mount_gen=2)
            assert rc == 0 and r["ok"] is True, (dpath, r)

        rc, reclaimed = client_json(binary, sock2, ["check"], mount_gen=2)
        assert (
            rc == 0
            and reclaimed["valid"] is True
            and reclaimed["free_blocks"] == baseline["free_blocks"]
            and reclaimed["free_inodes"] == baseline["free_inodes"]
            and reclaimed["files"] == 0
            and reclaimed["dirs"] == 1
        ), (reclaimed, baseline)

        rc, shut2 = client_json(binary, sock2, ["shutdown"], client="admin", mount_gen=2)
        assert rc == 0 and shut2["ok"] is True, shut2
        assert srv2.wait(timeout=10) == 0
    finally:
        if srv2.poll() is None:
            srv2.kill()
            srv2.wait(timeout=5)

    return {
        "status": "passed",
        "ready_gen1": ready1["mount_gen"],
        "ready_gen2": ready2["mount_gen"],
        "reboot_persistence_verified": True,
        "idempotency_replay_and_conflict_verified": True,
        "stale_mount_gen_fenced": True,
        "client_cancellation_isolated": True,
        "reclamation_exact": True,
        "corrupt_superblock_refused": True,
        "corrupt_bitmap_refused": True,
        "e2fsck": e2fsck_result,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    args = parser.parse_args()
    binary = Path(args.bin).resolve()
    if not binary.is_file():
        print(json.dumps({"result": "did_not_run", "reason": "missing binary"}))
        return 2

    run_id = str(uuid.uuid4())
    repo_root = Path(__file__).resolve().parent.parent
    source_rev, source_tree = judge.git_source_identity(repo_root)
    root = Path(tempfile.mkdtemp(prefix="fos-s05-", dir="/tmp")).resolve()
    digests = []
    model_reports = []
    try:
        for attempt in (1, 2):
            img = root / f"ext4-{attempt}.img"
            proc = subprocess.run(
                [str(binary), "sto05", "--image", str(img)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                print(
                    json.dumps(
                        {
                            "run": run_id,
                            "source_revision": source_rev,
                            "source_tree": source_tree,
                            "attempt": attempt,
                            "result": "failed",
                            "stderr": proc.stderr.strip(),
                        }
                    )
                )
                return 1
            rep = json.loads(proc.stdout.strip())
            if (
                not isinstance(rep, dict)
                or rep.get("all_passed") is not True
                or not all(rep.get(k) is True for k in REQUIRED_KEYS)
                or rep.get("subject") != "model-frnkext4"
                or rep.get("verdict_scope") != "model_only"
                or rep.get("real_root_credit_granted") is not False
                or rep.get("independent_recovery_credit_granted") is not False
                or rep.get("served_campaign_credit_granted") is not False
                or rep.get("g1_root_qualified") is not False
            ):
                print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "report": rep}))
                return 1
            # Discriminant control: `ffsd ext4-check` MUST refuse the FRNKEXT4 model geometry!
            chk_model = run_cmd(binary, ["ext4-check", "--image", str(img)])
            if chk_model.returncode == 0:
                print(
                    json.dumps(
                        {
                            "run": run_id,
                            "attempt": attempt,
                            "result": "failed",
                            "reason": "ext4_check_accepted_model_frnkext4",
                        }
                    )
                )
                return 1
            digest = rep.get("fixture_digest")
            if not isinstance(digest, str) or not digest:
                print(json.dumps({"run": run_id, "attempt": attempt, "result": "failed", "reason": "missing_fixture_digest"}))
                return 1
            digests.append(digest)
            model_reports.append(rep)

        if len(digests) != 2 or digests[0] != digests[1]:
            print(
                json.dumps(
                    {"run": run_id, "result": "failed", "reason": "non_deterministic_fixture_digest"}
                )
            )
            return 1

        live_ext4 = run_live_ext4_suite(binary, root)
        binding_dir = root / "binding-judge"
        binding_dir.mkdir(parents=True, exist_ok=True)
        binding_regression = judge.run_swap_and_binding_regression(binary, binding_dir, source_rev)
        shutil.rmtree(root, ignore_errors=True)
        cleaned = not root.exists()
        print(
            json.dumps(
                {
                    "run": run_id,
                    "source_revision": source_rev,
                    "source_tree": source_tree,
                    "target": "ffsd/sto05",
                    "embedding": "Simulated+Hosted",
                    "binary_sha256": sha256_file(binary),
                    "fixture_digest": digests[0],
                    "attempts": 2,
                    "model_verdict": {
                        "subject": "model-frnkext4",
                        "verdict_scope": "model_only",
                        "all_passed": True,
                        "real_root_credit_granted": False,
                        "independent_recovery_credit_granted": False,
                        "served_campaign_credit_granted": False,
                        "g1_root_qualified": False,
                        "ext4_check_refused_model_geometry": True,
                    },
                    "live_ext4_server": live_ext4,
                    "served_recovery_binding": binding_regression,
                    "g1_root_qualified": False,
                    "first_mismatch": None,
                    "cleanup": "ok" if cleaned else "partial",
                    "replay_command": "python3 -IB scripts/test_sto05_e2e.py --bin <ffsd>",
                    "result": "passed",
                },
                sort_keys=True,
            )
        )
        return 0
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps(
                {
                    "run": run_id,
                    "source_revision": source_rev,
                    "source_tree": source_tree,
                    "result": "failed",
                    "error": str(exc),
                }
            )
        )
        return 1
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
