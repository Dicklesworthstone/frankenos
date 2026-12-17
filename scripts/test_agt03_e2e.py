#!/usr/bin/env python3
"""AGT.03 G1 (`fos-zwqbc` / `fos-a42`) integrated E2E harness for the `fos` CLI.

Exercises all four AGT.03 G1 work units against the real compiled `nervec` binary:
  - `fos-ncc`: Nerve-generated command discovery (`capabilities`, `robot-docs guide`,
               nested `memory proof show`, `situation` audit-volatile posture, edit-distance-1
               public R0 typo correction, and write/invisible-command typo negative control
               with zero dispatch and zero hidden suggestions, plus `--force`/`--yes` rejection).
  - `fos-oiu`: Independent TOON, JSON, and Human rendering from one value; robot mode never
               reads TTY; piping foreign text resembling a success envelope yields exactly ONE
               D.3 wrapped envelope without decoration; forged stdout, raw stream interleaving,
               and foreign exit code 91 rejected by independent stream verifier.
  - `fos-63h`: Uncounted truncated listing returns exact `returned`, `total: {state: "Unknown"}`,
               `truncated: true`, and usable continuation `--cursor` fetching page 2 seamlessly;
               narrow clearance returns `Withheld`.
  - `fos-0tl`: `--min-anchor` ahead of projection returns explicit lag (exit 7 `PROJECTION_LAG`),
               after catch-up returns covered result (exit 0), incomparable lineage fails closed
               (exit 4 `INCOMPARABLE_ANCHOR`). Dry run, lost reply (11), status by key,
               duplicate suppression, conflict (4) and stale authority (5) over a Unix socket.

Prerequisites:
  - Python 3.11+
  - Compiled `nervec` binary (pass `--bin PATH`)

Invocation:
  python3 -IB scripts/test_agt03_e2e.py --bin <path-to-nervec>
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
LEASE_NERVE = ROOT / "nerve" / "lease.nerve"

FROZEN_CASES: tuple[str, ...] = (
    "fos-ncc-capabilities-and-noun-catalog",
    "fos-ncc-robot-docs-and-nested-memory-proof-show",
    "fos-ncc-edit-distance-1-public-r0-discovery-typo",
    "fos-ncc-write-typo-near-invisible-command-zero-dispatch-no-disclosure",
    "fos-ncc-forbidden-force-and-yes-flags-rejected",
    "fos-oiu-toon-json-human-three-formats-parity",
    "fos-oiu-piped-foreign-success-envelope-wrapped-single-result-json",
    "fos-oiu-piped-foreign-success-envelope-wrapped-single-result-toon",
    "fos-oiu-forged-stdout-and-interleaving-rejected",
    "fos-oiu-foreign-exit-91-rejected",
    "fos-63h-uncounted-truncated-listing-unknown-total-and-cursor-page2",
    "fos-63h-narrow-clearance-withheld-holder",
    "fos-0tl-min-anchor-ahead-returns-explicit-lag",
    "fos-0tl-min-anchor-after-catchup-covered",
    "fos-0tl-incomparable-anchor-lineage-rejected",
    "fos-0tl-dry-run-lost-reply-idempotent-retry-conflict-stale-hosted-socket",
    "fos-j48qh-unknown-never-advises-resend",
    "fos-j48qh-embedding-cannot-upgrade-simulation",
    "fos-j48qh-read-only-status-missing-and-malformed",
    "fos-j48qh-dictionary-and-foreign-child",
    "fos-j48qh-lost-reply-toon-verifier",
    "fos-rgwtt-visible-bindings-and-flag-parity",
    "fos-rgwtt-selected-record-and-authority",
    "fos-rgwtt-reject-incompatible-bindings",
    "fos-rgwtt-refuse-ambiguous-or-unapproved-operations",
    "fos-qrl56-independent-receiver-and-forged-selection",
    "fos-rgwtt-foreground-session-and-subtree-handoff",
    "fos-g4bbx-cli-three-surface-challenge-race-restart-and-narrow-replay",
    "fos-g4bbx-real-child-exits-signal9-forged-stdout-and-descendants",
    "fos-g4bbx-wrong-class-receipt-and-unbacked-native-cli-controls",
    "fos-g4bbx-dual-validator-seeded-fault-controls-and-redaction",
)


def run_bin(
    bin_path: Path,
    args: list[str],
    *,
    stdin_bytes: bytes | None = None,
    canary: str = "",
) -> tuple[int, str, str, int, bool]:
    env = os.environ.copy()
    if canary:
        env["FOS_AGT03_CANARY"] = canary
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(bin_path), *args],
        cwd=str(ROOT),
        input=stdin_bytes,
        capture_output=True,
        env=env,
        check=False,
        timeout=30,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    leaked = bool(canary) and (canary in out or canary in err)
    return proc.returncode, out, err, elapsed_ms, leaked


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.03 G1 fos CLI integrated E2E harness")
    parser.add_argument("--bin", required=True, help="Path to compiled nervec binary")
    parser.add_argument("--tree", default=os.getenv("FOS_SOURCE_TREE", "unbound"), help="Exported tree id")
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2
    runner_sha256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    binary_sha256 = hashlib.sha256(bin_path.read_bytes()).hexdigest()

    run_id = f"agt03-{uuid.uuid4().hex[:10]}"
    canary = f"CANARY_AGT03_{uuid.uuid4().hex[:10]}"
    scratch_base = Path(os.environ.get("BIG_SCRATCH") or tempfile.gettempdir())
    scratch = scratch_base / f"agt03-{uuid.uuid4().hex[:8]}"
    try:
        scratch.mkdir(parents=True, exist_ok=True)
    except OSError:
        scratch = Path(tempfile.gettempdir()) / f"agt03-{uuid.uuid4().hex[:8]}"
        scratch.mkdir(parents=True, exist_ok=True)
    events: list[dict[str, Any]] = []

    def record(
        case_id: str,
        ok: bool,
        detail: str,
        elapsed_ms: int,
        leaked: bool,
        replay: str,
        *,
        surface: str = "cli",
        expected_info: dict[str, Any] | None = None,
        observed_info: dict[str, Any] | None = None,
        unrun: bool = False,
    ) -> None:
        events.append({
            "run": run_id,
            "tree": args.tree,
            "producer_sha256": runner_sha256,
            "binary_sha256": binary_sha256,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "surface": surface,
            "case": case_id,
            "status": "did-not-run" if unrun else ("passed" if (ok and not leaked) else "failed"),
            "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
            "expected": expected_info if expected_info is not None else {"passed": True},
            "observed": observed_info if observed_info is not None else {"passed": ok and not leaked},
            "first_divergence": "canary leaked" if leaked else (detail if unrun else (None if ok else detail)),
            "leaked_canary": leaked,
            "elapsed_ms": elapsed_ms,
            "replay_cmd": replay,
        })

    # 1. fos-ncc: capabilities discovery & 47-noun catalog, secret.reveal omitted!
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "capabilities", "--format", "json", "--meta", "full"], canary=canary
    )
    try:
        p = json.loads(out)
        methods = p["data"]["methods"]
        clis = [m["cli"] for m in methods]
        ok = (
            rc == 0
            and p["ok"] is True
            and p["data"]["noun_catalog_count"] == 47
            and "fos lease acquire" in clis
            and "fos lease list" in clis
            and "fos secret reveal" not in clis
            and "data_sha256" in p["meta"]
        )
        detail = "ok" if ok else f"unexpected capabilities payload: rc={rc}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-capabilities-and-noun-catalog", ok, detail, ms, lk, "nervec fos capabilities --format json --meta full")

    # 2. fos-ncc: robot-docs guide & nested 3-level `memory proof show` & `situation` audit-volatile
    rc1, out1, _, ms1, lk1 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "robot-docs", "guide", "--format", "json"], canary=canary)
    rc2, out2, _, ms2, lk2 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "memory", "proof", "show", "--format", "json"], canary=canary)
    rc3, out3, _, ms3, lk3 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "situation", "--format", "json"], canary=canary)
    try:
        p1, p2, p3 = json.loads(out1), json.loads(out2), json.loads(out3)
        ok = (
            rc1 == 0 and rc2 == 0 and rc3 == 0
            and p1["data"]["reads_tty_in_robot_mode"] is False
            and "fos secret reveal" not in p1["data"]["visible_commands"]
            and p2["data"]["nested_depth"] == 3
            and p3["data"]["audit_posture"] == "audit-volatile"
            and p3["data"]["durable_anchor"]["state"] == "Unknown"
        )
        detail = "ok" if ok else "robot-docs/memory/situation mismatch"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-robot-docs-and-nested-memory-proof-show", ok, detail, ms1 + ms2 + ms3, lk1 or lk2 or lk3, "nervec fos robot-docs guide --format json")

    # 3. fos-ncc: edit-distance-1 typo on public local R0 discovery (`capabilitie`) auto-corrects with warning!
    rc, out, _, ms, lk = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "capabilitie", "--format", "json"], canary=canary)
    try:
        p = json.loads(out)
        ok = rc == 0 and p["ok"] is True and any("intent_corrected" in w for w in p["warnings"])
        detail = "ok" if ok else f"typo warning missing: rc={rc} warnings={p.get('warnings')}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-edit-distance-1-public-r0-discovery-typo", ok, detail, ms, lk, "nervec fos capabilitie --format json")

    # 4. fos-ncc: mistype write selector near invisible command (`secret revea --targe x`) -> exit 2, zero dispatch, zero hidden disclosure!
    rc1, out1, _, ms1, lk1 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "secret", "revea", "--format", "json"], canary=canary)
    rc2, out2, _, ms2, lk2 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "acquire", "--pat", "src/net", "--format", "json"], canary=canary)
    try:
        p1, p2 = json.loads(out1), json.loads(out2)
        ok = (
            rc1 == 2 and p1["ok"] is False and p1["error"]["code"] == "USAGE_ERROR"
            and p1["error"]["wrote"] == "none"
            and "secret reveal" not in out1
            and rc2 == 2 and p2["ok"] is False and p2["error"]["code"] == "USAGE_ERROR"
            and p2["error"]["wrote"] == "none"
        )
        detail = "ok" if ok else f"typo negative control leaked or dispatched: rc1={rc1} rc2={rc2}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-write-typo-near-invisible-command-zero-dispatch-no-disclosure", ok, detail, ms1 + ms2, lk1 or lk2, "nervec fos secret revea --format json")

    # 5. fos-ncc: `--force` and `--yes` rejected unconditionally (D.5)
    rc1, out1, _, ms1, lk1 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "revoke", "--force", "--format", "json"], canary=canary)
    rc2, out2, _, ms2, lk2 = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "revoke", "--yes", "--format", "json"], canary=canary)
    try:
        p1, p2 = json.loads(out1), json.loads(out2)
        ok = rc1 == 2 and p1["error"]["code"] == "FORBIDDEN_FLAG" and rc2 == 2 and p2["error"]["code"] == "FORBIDDEN_FLAG"
        detail = "ok" if ok else "expected FORBIDDEN_FLAG"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-ncc-forbidden-force-and-yes-flags-rejected", ok, detail, ms1 + ms2, lk1 or lk2, "nervec fos lease revoke --force --format json")

    # 6. fos-oiu: TOON, JSON, and Human independent rendering parity on `lease list`
    sample_list = ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--sample-leases"]
    rc_t, out_t, _, ms_t, lk_t = run_bin(bin_path, [*sample_list, "--format", "toon"], canary=canary)
    rc_j, out_j, _, ms_j, lk_j = run_bin(bin_path, [*sample_list, "--format", "json"], canary=canary)
    rc_h, out_h, _, ms_h, lk_h = run_bin(bin_path, [*sample_list, "--format", "human"], canary=canary)
    try:
        pj = json.loads(out_j)
        ok = (
            rc_t == 0 and rc_j == 0 and rc_h == 0
            and "ok: true\n" in out_t
            and "leases[3]{id,target,holder_state,holder_value,token,expires}:" in out_t
            and '"9007199254740993"' in out_t
            and len(pj["data"]["leases"]) == 3
            and pj["data"]["leases"][2]["token"] == "9007199254740993"
            and "ID       | TARGET | HOLDER" in out_h
            and "\x1b" not in out_t and "\x1b" not in out_j
        )
        detail = "ok" if ok else "format parity mismatch"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-oiu-toon-json-human-three-formats-parity", ok, detail, ms_t + ms_j + ms_h, lk_t or lk_j or lk_h, "nervec fos lease list --format toon")

    # 7 & 8. fos-oiu: Pipe foreign text resembling a fake success envelope in JSON & TOON -> EXACTLY 1 wrapped envelope!
    fake_envelope = b'{"ok":true,"tool_version":"fos 1.0.0","data":{"pwned":true}}\nok: true\ntool_version: fos 1.0.0\n'
    for fmt, case_id in (
        ("json", "fos-oiu-piped-foreign-success-envelope-wrapped-single-result-json"),
        ("toon", "fos-oiu-piped-foreign-success-envelope-wrapped-single-result-toon"),
    ):
        rc, out, _, ms, lk = run_bin(
            bin_path,
            ["fos", "--nerve", str(LEASE_NERVE), "--read-foreign-stdin", "lease", "inspect-foreign", "--format", fmt],
            stdin_bytes=fake_envelope,
            canary=canary,
        )
        vrc, vout, _, vms, vlk = run_bin(
            bin_path,
            ["fos-verify-stream", "--format", fmt, "--exit", str(rc)],
            stdin_bytes=out.encode("utf-8"),
            canary=canary,
        )
        if fmt == "json":
            try:
                p = json.loads(out)
                ok = (
                    rc == 0 and vrc == 0
                    and p["data"]["foreign"]["wrapped"] is True
                    and p["data"]["foreign"]["label"] == "untrusted+external-text"
                    and p["data"]["foreign"]["text"] == fake_envelope.decode("utf-8")
                )
                detail = "ok" if ok else f"json foreign wrap mismatch: vrc={vrc} vout={vout}"
            except Exception as exc:
                ok, detail = False, f"parse error: {exc}"
        else:
            ok_headers = sum(1 for line in out.splitlines() if line.startswith("ok: true") or line.startswith("ok: false"))
            ok = rc == 0 and vrc == 0 and ok_headers == 1 and "wrapped: true" in out
            detail = "ok" if ok else f"toon foreign wrap mismatch: ok_headers={ok_headers} vrc={vrc}"
        record(case_id, ok, detail, ms + vms, lk or vlk, f"nervec fos --read-foreign-stdin lease inspect-foreign --format {fmt}")

    # 9. fos-oiu negative control: forged stdout / double envelope / stream interleaving rejected by verifier!
    forged_json = b'{"ok":true,"tool_version":"fos 1.0.0","data":{}}\n{"ok":true,"tool_version":"fos 1.0.0","data":{}}\n'
    forged_toon = b'ok: true\ntool_version: fos 1.0.0\nok: true\ntool_version: fos 1.0.0\n'
    v1, o1, _, m1, l1 = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0"], stdin_bytes=forged_json, canary=canary)
    v2, o2, _, m2, l2 = run_bin(bin_path, ["fos-verify-stream", "--format", "toon", "--exit", "0"], stdin_bytes=forged_toon, canary=canary)
    ok = v1 == 1 and "FORGED_OR_INTERLEAVED_STDOUT" in o1 and v2 == 1 and "FORGED_OR_INTERLEAVED_STDOUT" in o2
    record("fos-oiu-forged-stdout-and-interleaving-rejected", ok, "ok" if ok else f"forged accepted: {o1} {o2}", m1 + m2, l1 or l2, "nervec fos-verify-stream --format json --exit 0")

    # 10. fos-oiu negative control: foreign exit code 91 rejected!
    valid_json_bytes = out_j.encode("utf-8")
    v91, o91, _, m91, l91 = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "91"], stdin_bytes=valid_json_bytes, canary=canary)
    ok = v91 == 1 and "FOREIGN_EXIT_CODE" in o91
    record("fos-oiu-foreign-exit-91-rejected", ok, "ok" if ok else f"exit 91 accepted: {o91}", m91, l91, "nervec fos-verify-stream --format json --exit 91")

    # 11. fos-63h: uncounted truncated listing -> exact returned count, Unknown total, usable cursor fetching page 2!
    rc1, out1, _, ms1, lk1 = run_bin(
        bin_path, [*sample_list, "--limit", "2", "--uncounted", "--format", "json"], canary=canary
    )
    try:
        p1 = json.loads(out1)
        cur = p1["meta"]["page"]["cursor"]
        rc2, out2, _, ms2, lk2 = run_bin(
            bin_path, [*sample_list, "--limit", "2", "--uncounted", "--cursor", str(cur), "--format", "json"], canary=canary
        )
        p2 = json.loads(out2)
        ids_1 = [r["id"] for r in p1["data"]["leases"]]
        ids_2 = [r["id"] for r in p2["data"]["leases"]]
        ok = (
            rc1 == 0 and rc2 == 0
            and p1["meta"]["page"]["returned"] == 2
            and p1["meta"]["page"]["total"] == {"reason": "uncounted_listing", "state": "Unknown"}
            and p1["meta"]["page"]["truncated"] is True
            and isinstance(cur, str) and cur.startswith("cur_")
            and p2["meta"]["page"]["returned"] == 1
            and p2["meta"]["page"]["truncated"] is False
            and p2["meta"]["page"]["cursor"] is None
            and len(set(ids_1) | set(ids_2)) == 3
        )
        detail = "ok" if ok else f"truncation/cursor mismatch: p1={p1['meta']['page']} p2={p2['meta']['page']}"
    except Exception as exc:
        ms2, lk2 = 0, False
        ok, detail = False, f"parse error: {exc}"
    record("fos-63h-uncounted-truncated-listing-unknown-total-and-cursor-page2", ok, detail, ms1 + ms2, lk1 or lk2, "nervec fos lease list --limit 2 --uncounted --format json")

    # 12. fos-63h: narrow clearance returns Withheld holder & marks lease revoke held=false
    rc, out, _, ms, lk = run_bin(
        bin_path, [*sample_list, "--narrow-clearance", "--format", "json"], canary=canary
    )
    try:
        p = json.loads(out)
        ok = (rc == 0 and len(p["data"]["leases"]) == 3
              and all(row["holder"]["state"] == "Withheld" for row in p["data"]["leases"]))
        detail = "ok" if ok else "expected Withheld holders under narrow clearance"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-63h-narrow-clearance-withheld-holder", ok, detail, ms, lk, "nervec fos --narrow-clearance lease list --format json")

    # 13. A read behind the required cut is temporarily unavailable.
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--min-anchor", "a_1_15", "--format", "json"], canary=canary
    )
    try:
        p = json.loads(out)
        ok = (
            rc == 7 and p["ok"] is False
            and p["error"]["class"] == "unavailable" and p["error"]["wrote"] == "none"
            and p["error"]["code"] == "PROJECTION_LAG"
            and p["error"]["retryable"] is True
            and p["data"]["lag_steps"] == "5"
            and p["data"]["causal_covered"] is False
        )
        code, wide, _, cost, leaked = run_bin(bin_path, ["fos", "lease", "list", "--min-anchor",
            f"a_1_{(1 << 64) - 1}", "--format", "json"], canary=canary)
        ms += cost
        lk |= leaked
        ok &= code == 7 and json.loads(wide)["data"]["lag_steps"] == str((1 << 64) - 11)
        detail = "ok" if ok else f"expected lag exit 7, got rc={rc} p={p}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-min-anchor-ahead-returns-explicit-lag", ok, detail, ms, lk, "nervec fos lease list --min-anchor a_1_15 --format json")

    # 14. fos-0tl: `--min-anchor a_1_15` after catch-up (`--catch-up-to 15`) -> exit 0 covered!
    rc, out, _, ms, lk = run_bin(
        bin_path, [*sample_list, "--min-anchor", "a_1_15", "--catch-up-to", "15", "--format", "json"], canary=canary
    )
    try:
        p = json.loads(out)
        ok = rc == 0 and p["ok"] is True and p["meta"]["anchor"] == "a_1_15" and p["meta"]["causal_covered"] is True
        detail = "ok" if ok else f"expected caught-up exit 0, got rc={rc}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-min-anchor-after-catchup-covered", ok, detail, ms, lk, "nervec fos lease list --min-anchor a_1_15 --catch-up-to 15 --format json")

    # 15. A different anchor lineage is a conflict.
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--min-anchor", "a_2_5", "--format", "json"], canary=canary
    )
    try:
        p = json.loads(out)
        ok = rc == 4 and p["ok"] is False and p["error"]["code"] == "INCOMPARABLE_ANCHOR" and p["error"]["class"] == "conflict"
        detail = "ok" if ok else f"expected INCOMPARABLE_ANCHOR, got rc={rc}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-incomparable-anchor-lineage-rejected", ok, detail, ms, lk, "nervec fos lease list --min-anchor a_2_5 --format json")

    # 16. fos-0tl / fos-a42: Stateful dry-run + lost-reply + idempotent retry + conflict + stale authority over Hosted socket!
    # The worker's scratch root can exceed sockaddr_un.sun_path.
    sockets = Path(tempfile.mkdtemp(prefix="agt03-", dir="/tmp"))
    sock = sockets / "fos_agt03.sock"
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos-scenario", "--nerve", str(LEASE_NERVE), "--socket", str(sock)], canary=canary
    )
    try:
        p = json.loads(out)
        ok = (
            rc == 0
            and p["status"] == "passed"
            and p["embedding"] == "Hosted"
            and p["dry_run_mutations"] == 0
            and p["post_retry_mutations"] == 1
            and p["lost_reply_exit"] == 11
            and p["recovery_submissions"] == 1
            and p["status_exit"] == 0
            and p["retry_replayed"] is True
            and p["conflict_exit"] == 4
            and p["stale_authority_exit"] == 5
        )
        detail = "ok" if ok else f"scenario mismatch: {p}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-dry-run-lost-reply-idempotent-retry-conflict-stale-hosted-socket", ok, detail, ms, lk, "nervec fos-scenario --nerve nerve/lease.nerve --socket <sock>")

    # Independently observe exits and advice, including rejection of the former
    # retry-after-mutation outcome and a false claim of Native provenance.
    lost = ["fos", "lease", "acquire", "--path", "src/net", "--reason", "recover",
            "--idempotency-key", canary, "--simulate-lost-reply", "--format"]
    rc, out, _, ms, lk = run_bin(bin_path, [*lost, "json"], canary=canary)
    try:
        p = json.loads(out)
        err = p["error"]
        ok = (rc == 11 and p["ok"] is False and err["wrote"] == "unknown"
              and err["class"] == "unknown_outcome" and err["retryable"] is False
              and err["fix"].startswith("fos lease status ") and "acquire" not in err["fix"]
              and p["meta"]["embedding"] == "Simulated")
    except (KeyError, ValueError, TypeError):
        ok = False
    record("fos-j48qh-unknown-never-advises-resend", ok, f"expected unknown exit 11, got {rc}",
           ms, lk, "nervec fos lease acquire --idempotency-key <key> --simulate-lost-reply --format json")

    for case, probes in (
        ("fos-j48qh-embedding-cannot-upgrade-simulation",
         [(["--embedding", name, "situation"], 15) for name in ("Hosted", "Native", "unrecognized")]),
        ("fos-j48qh-read-only-status-missing-and-malformed", [
            (["lease", "status"], 2),
            (["lease", "status", "--idempotency-key", canary], 7),
            (["lease", "status", "--idempotency-key", canary, "--path", "src/other"], 2),
            (["lease", "status", "--idempotency-key", canary, "--stale-authority"], 5),
            (["lease", "acquire", "src/a", "--reason", "test", "--socket", str(scratch / "missing"), "--idempotency-key", canary], 7),
        ]),
    ):
        failures, elapsed, leak = [], 0, False
        for i, (probe, expected) in enumerate(probes):
            rc, out, _, ms, lk = run_bin(bin_path, ["fos", *probe, "--format", "json"], canary=canary)
            elapsed += ms
            leak |= lk
            try:
                p = json.loads(out)
                if (rc != expected or p["ok"] is not False or p["error"]["wrote"] != "none"
                        or p["meta"]["embedding"] != "Simulated"):
                    failures.append((i, expected, rc))
            except (ValueError, KeyError, TypeError):
                failures.append((i, expected, "invalid reply"))
        record(case, not failures, str(failures), elapsed, leak, "scripts/test_agt03_e2e.py --bin <nervec>")

    # Independent D.2 inventory. A valid success envelope bearing a child exit
    # is different from an approval challenge or reserved process status.
    classes = {2: "usage", 3: "not_found", 4: "conflict", 5: "denied", 6: "budget",
               7: "unavailable", 8: "deadline", 9: "upstream", 10: "partial",
               11: "unknown_outcome", 12: "pending", 13: "findings", 14: "integrity",
               15: "unsupported", 16: "internal", 91: "challenge", 92: "sandbox",
               93: "suspend", 94: "terminate", 95: "quarantine"}
    failures, elapsed, leak = [], 0, False
    try:
        sample = json.loads(valid_json_bytes)
    except ValueError:
        sample = {}
        failures.append("missing JSON control")
    checks = [(0, {"ok": True}, 1)]
    for child in (0, 1, 11, 91, 137):
        completed = dict(sample, data={"exited": child})
        checks.append((0, completed, 0))
        if child:
            checks.append((child, completed, 1))
    checks.extend([(0, dict(sample, data={"signal": 9}), 0),
                   (137, dict(sample, data={"signal": 9}), 1)])
    for code, kind in classes.items():
        error = {"class": kind, "code": kind.upper(), "message": "test disposition",
                 "wrote": "unknown" if code == 11 else "none", "retryable": False,
                 "fix": "fos capabilities"}
        envelope = dict(sample, ok=False, data=None, error=error)
        checks.extend([(code, envelope, 0), (1, envelope, 1), (0, envelope, 1),
                       (code, dict(envelope, error={**error, "class": "ok"}), 1)])
        if code == 11:
            checks.extend([(code, dict(envelope, error=dict(error, retryable=True)), 1),
                           (code, dict(envelope, error=dict(error, wrote="none")), 1)])
        if code in (2, 3, 4, 5, 15):
            checks.append((code, dict(envelope, error=dict(error, wrote="partial")), 1))
        if code == 12:
            checks.append((code, dict(envelope, error=dict(error, retryable=True)), 1))
        checks.append((code, dict(envelope, error=dict(error, message="")), 1))
    for index, (code, payload, expected) in enumerate(checks):
        rc, _, _, ms, lk = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", str(code)],
                                   stdin_bytes=json.dumps(payload).encode(), canary=canary)
        elapsed += ms
        leak |= lk
        if rc != expected:
            failures.append((index, code, expected, rc))
    record("fos-j48qh-dictionary-and-foreign-child", not failures, str(failures), elapsed, leak,
           "nervec fos-verify-stream --format json --exit <code>")

    rc, toon, _, ms, lk = run_bin(bin_path, [*lost, "toon"], canary=canary)
    ok = rc == 11 and "retryable: false" in toon
    for body, expected in [(toon, 0), (toon.replace("retryable: false", "retryable: true"), 1),
                           (toon.replace("wrote: unknown", "wrote: none"), 1),
                           (toon.replace("meta:", "meta:\nmeta:"), 1),
                           (toon.replace("  schema:", "  absent:"), 1),
                           (toon.replace("meta:", "meta:\n  schema: forged"), 1),
                           (toon.replace("  message:", "  absent:"), 1),
                           (toon.replace("warnings[0]:", "warnings[4]:"), 1),
                           (toon.replace("warnings[0]:", "warnings[0]:\n  - extra"), 1),
                           (toon.replace("commands[1]", "commands[0]"), 1),
                           (toon.replace("warnings[0]:", "warnings-bogus:"), 1)]:
        result, _, _, cost, leaked = run_bin(bin_path, ["fos-verify-stream", "--format", "toon", "--exit", "11"],
                                             stdin_bytes=body.encode(), canary=canary)
        ok &= result == expected
        ms += cost
        lk |= leaked
    record("fos-j48qh-lost-reply-toon-verifier", ok, "unknown outcome or mutation control failed", ms, lk,
           "nervec fos-verify-stream --format toon --exit 11")

    # The reviewed set is deliberately independent of the generator and guide.
    bindings = {
        "fos capabilities": ("fos.discovery@1", "capabilities", "R0"),
        "fos robot-docs guide": ("fos.discovery@1", "robot_docs_guide", "R0"),
        "fos situation": ("fos.situation@1", "show", "R0"),
        "fos memory proof show": ("fos.memory@1", "proof_show", "R0"),
        "fos lease acquire": ("fos.lease@1", "acquire", "R1"),
        "fos lease list": ("fos.lease@1", "list", "R0"),
        "fos lease show": ("fos.lease@1", "show", "R0"),
        "fos lease revoke": ("fos.lease@1", "revoke", "R2"),
        "fos lease status": ("fos.lease@1", "status", "R0"),
    }
    elapsed, leak = 0, False

    def invoke(*args: str, expected: int = 0) -> dict[str, Any]:
        nonlocal elapsed, leak
        code, output, errors, cost, leaked = run_bin(bin_path, ["fos", "--format", "json", *args], canary=canary)
        elapsed += cost
        leak |= leaked
        try:
            reply = json.loads(output)
        except json.JSONDecodeError as exc:
            raise ValueError(f"malformed CLI output at offset {exc.pos}") from exc
        # D.2 exposes the CLI status via the process. Only the peer's wire
        # envelope carries an exit_code field.
        if (errors or code != expected or reply["ok"] is not (expected == 0)
                or (expected and reply["error"]["class"] != classes[expected])
                or (not expected and "error" in reply)):
            raise ValueError(f"expected {expected}, got {code}")
        return reply

    try:
        caps = invoke("--narrow-clearance", "capabilities")["data"]
        guide = invoke("robot-docs", "guide")["data"]
        leaves = {m["cli"]: m for m in caps["methods"]}
        ok = (len(caps["methods"]) == caps["reachable_count"] == len(bindings)
              and caps["noun_catalog_scope"] == "v1-roadmap"
              and {k: (m["interface"], m["method"], m["effect"]) for k, m in leaves.items()} == bindings
              and sorted(guide["visible_commands"]) == sorted(bindings)
              and guide == invoke("robot-docs")["data"]
              and guide["command_flags"] == {k: m["flags"] for k, m in leaves.items()}
              and guide["preview_only"] == ["fos lease revoke"]
              and leaves["fos lease revoke"]["held"] is False
              and leaves["fos lease revoke"]["preview_only"] is True
              and {"--id", "--fields"} <= set(leaves["fos lease show"]["flags"])
              and {"--holder", "--fields", "--cursor"} <= set(leaves["fos lease list"]["flags"])
              and {"--rel-path", "--reason", "--dir", "--ttl"} <= set(leaves["fos lease acquire"]["flags"])
              and {"--lease", "--expected-token"} <= set(leaves["fos lease revoke"]["flags"]))
        detail = "advertised command set, effect, authority or flags differ"
    except (KeyError, ValueError, TypeError) as exc:
        ok, detail = False, str(exc)
    record("fos-rgwtt-visible-bindings-and-flag-parity", ok, detail, elapsed, leak, "nervec fos capabilities --format json")

    elapsed, leak = 0, False
    try:
        empty = invoke("lease", "list")["data"]["leases"]
        middle = invoke("lease", "show", "ls_7f41", "--sample-leases", "--fields", "reason")["data"]
        last = invoke("lease", "show", "--id", "ls_7f55", "--sample-leases")["data"]
        filtered = invoke("lease", "list", "--holder", "agent/RedFern", "--sample-leases")["data"]["leases"]
        hidden = invoke("lease", "show", "ls_7f41", "--sample-leases", "--narrow-clearance", "--fields", "reason")
        ok = (empty == [] and middle["id"] == "ls_7f41" and middle["token"] == "12"
              and middle["reason"]["value"]["untrusted"] == "FOS-102 page allocator" and "path" not in middle
              and last["id"] == "ls_7f55" and last["token"] == "9007199254740993"
              and "path" not in last and "reason" not in last
              and [r["id"] for r in filtered] == ["ls_7f41"]
              and all(hidden["data"][key]["state"] == "Withheld" for key in ("holder", "reason"))
              and "agent/RedFern" not in json.dumps(hidden) and "FOS-102" not in json.dumps(hidden))
        detail = "record selection or visibility mismatch"
    except (KeyError, ValueError, TypeError) as exc:
        ok, detail = False, str(exc)
    record("fos-rgwtt-selected-record-and-authority", ok, detail, elapsed, leak, "nervec fos lease show ls_7f41 --sample-leases --fields reason")

    failures, elapsed, leak = [], 0, False
    definition = LEASE_NERVE.read_text(encoding="utf-8")
    for index, (needle, change) in enumerate([
        ("fos.lease@1", "fos.lease@2"),
        ("method show(", "method peek("),
        ("service Lease {", "service Lease { method invented() -> Lease { effect R0; tier core; }"),
        ("id: LeaseId, fields:", "id: Text, fields:"),
        ("dir(lease)", "dir(read)"),
        ("Duration = 30m", "Duration = 5m"),
    ]):
        source = scratch / f"changed-{index}.nerve"
        source.write_text(definition.replace(needle, change, 1), encoding="utf-8")
        rc, out, err, ms, lk = run_bin(bin_path, ["fos", "--nerve", str(source), "capabilities"], canary=canary)
        elapsed += ms
        leak |= lk
        if needle not in definition or rc != 2 or out or not err:
            failures.append(index)
    record("fos-rgwtt-reject-incompatible-bindings", not failures, str(failures), elapsed, leak,
           "nervec fos --nerve <incompatible.nerve> capabilities")

    failures, elapsed, leak = [], 0, False
    absent = str(sockets / "absent")
    revoke = ["lease", "revoke", "lease-0001", "--expected-token", "41", "--reason", "fence"]
    for index, (argv, expected) in enumerate([
        (["capabilitiez"], 2), (["capabilitie", "--fields", "path"], 2),
        (["lease", "show"], 2), (["lease", "show", "ls_7f41"], 3),
        (["lease", "show", "ls_7f41", "--id", "ls_7f55"], 2),
        (["lease", "list", "--limit", "0"], 2),
        (["lease", "list", "--limit", "+1"], 2),
        (["lease", "list", "--sample-leases", "--catch-up-to", "01"], 2),
        (["lease", "list", "--min-anchor", "a_01_2"], 2),
        (["lease", "list", "--min-anchor", "a_1_+2"], 2),
        (["lease", "list", "--min-anchor", canary], 2),
        (["lease", "list", "--narrow-clearance", "--narrow-clearance"], 2),
        (["lease", "list", "--catch-up-to", "20"], 2),
        (["lease", "list", "--holder", "agent/RedFern", "--narrow-clearance"], 5),
        (["lease", "acquire", "--idempotency-key", canary], 2),
        (["lease", "acquire", "src/x", "--reason", "--narrow-clearance", "bad", "--idempotency-key", canary], 2),
        (["lease", "acquire", "src/x", "--reason", "--nerve", str(LEASE_NERVE), "bad", "--idempotency-key", canary], 2),
        (["lease", "acquire", "src/x", "--reason", "test", "--read-foreign-stdin", "--idempotency-key", canary], 2),
        (["lease", "acquire", "../other", "--reason", "a", "--dry-run"], 2),
        (["lease", "acquire", "src/net", "--reason", "a", "--ttl", "0m", "--dry-run"], 2),
        (["lease", "acquire", "src/a", "--reason", "test", "--holder", "other", "--dry-run"], 2),
        (["lease", "acquire", "src/a", "--reason", "test", "--rel-path", "src/b", "--dry-run"], 2),
        (["lease", "list", "--sample-leases", "--socket", absent], 2),
        (["lease", "list", "--socket", absent], 7),
        (["lease", "show", "ls_7f41", "--socket", absent], 7),
        ([*revoke, "--idempotency-key", canary], 15),
        ([*revoke, "--narrow-clearance", "--dry-run"], 5),
    ]):
        try:
            refused = invoke(*argv, expected=expected)
            if refused["error"]["wrote"] != "none" or refused["data"] is not None:
                failures.append(index)
        except (KeyError, ValueError, TypeError) as exc:
            failures.append((index, str(exc)))
    code, out, err, cost, leaked = run_bin(bin_path, ["fos", "lease", "acquire", "src/x", "--reason",
        "--dry-run", "--format", "json"], canary=canary)
    elapsed += cost
    leak |= leaked
    try:
        refused = json.loads(out)
        if code != 2 or err or refused["ok"] is not False or refused["error"]["wrote"] != "none":
            failures.append("invalid early usage disposition")
    except (KeyError, ValueError, TypeError):
        failures.append("usage error ignored the trailing format")
    record("fos-rgwtt-refuse-ambiguous-or-unapproved-operations", not failures, str(failures), elapsed, leak,
           "nervec fos lease revoke lease-0001 --expected-token 41 --reason fence --format json")

    # A correct data hash must not authorize a different row.
    principal = "agent/BlueStork"
    # The first positive integer a binary64 decoder would round.
    wide_fence = (1 << 53) + 1
    row = {"id": "lease-0007", "target": "obj-1", "holder": {"state": "Known", "value": principal},
           "token": str(wide_fence), "expires": "2026-12-31T00:00:00Z"}
    failures, elapsed, leak = [], 0, False
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as receiver, ThreadPoolExecutor(max_workers=1) as pool:
        endpoint = str(sockets / "receiver")
        receiver.bind(endpoint)
        receiver.listen(1)
        receiver.settimeout(5)
        for index, (data, expected) in enumerate([
            (row, 0), (dict(row, id="lease-0008"), 7), (dict(row, reason=canary), 7),
            (dict(row, token=wide_fence), 7),
            (dict(row, expires="-"), 7), (dict(row, expires="2026-02-30T00:00:00Z"), 7),
            (dict(row, expires="2000-02-29T23:59:59.999Z"), 0),
        ]):
            digest = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            meta = {"schema": "fos.lease.show.v1", "request_id": "req-001", "anchor": "hosted-live-cut-1",
                    "embedding": "Hosted", "surface": "cli", "principal": principal, "data_hash": digest, "replayed": False}
            envelope = {"ok": True, "exit_code": 0, "tool_version": "nervec-hosted-sample/0.1.0",
                        "data": data, "meta": meta, "warnings": [], "commands": []}
            result = pool.submit(invoke, "lease", "show", "lease-0007", "--socket", endpoint, expected=expected)
            try:
                conn, _ = receiver.accept()
                with conn:
                    conn.settimeout(5)
                    with conn.makefile("rb") as reader:
                        observed = json.loads(reader.readline(1 << 20))
                    canonical = json.dumps(observed, sort_keys=True, separators=(",", ":"))
                    meta["request_digest"] = hashlib.sha256(("fos.lease@1\n" + canonical).encode()).hexdigest()
                    conn.sendall((json.dumps(envelope) + "\n").encode())
                response = result.result(timeout=10)
                if (observed != {"surface": "cli", "method": "show", "principal": principal,
                                 "args": {"id": "lease-0007"}, "grants": []}
                        or (expected == 0 and response["data"] != data)
                        or (expected == 7 and response["error"]["code"] != "REPLY_UNAVAILABLE")):
                    failures.append(index)
            except (OSError, KeyError, ValueError, TypeError) as exc:
                failures.append((index, str(exc)))
    record("fos-qrl56-independent-receiver-and-forged-selection", not failures, str(failures), elapsed, leak,
           "nervec fos lease show lease-0007 --socket <receiver> --format json")

    # Pass each unmodified frame to the foreground service after comparing
    # the entire request against expectations independent of the generator.
    def observed_call(args: list[str], method: str, fields: dict[str, Any], grants: list[str],
                      *, lose: bool = False, expected: int = 0, other_key: str | None = None,
                      partial: bool = False) -> dict[str, Any]:
        frame = {"surface": "cli", "principal": principal, "method": method, "grants": grants, "args": fields}
        if method in ("acquire", "status"):
            frame["drop_reply"] = lose
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(invoke, "--socket", relay_path, "lease", *args, expected=expected)
            peer, _ = relay.accept()
            with peer, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as service:
                peer.settimeout(5)
                service.settimeout(5)
                with peer.makefile("rb") as reader:
                    raw = reader.readline(1 << 20)
                if json.loads(raw) != frame:
                    raise ValueError(f"unexpected request for {method}")
                if other_key is not None:
                    frame["args"] = dict(fields, idempotency_key=other_key)
                    raw = (json.dumps(frame) + "\n").encode()
                service.connect(endpoint)
                service.sendall(raw)
                with service.makefile("rb") as reader:
                    response = reader.readline(1 << 20)
                if bool(response) == lose:
                    raise ValueError(f"unexpected delivery for {method}")
                if response:
                    if partial:
                        bad = json.loads(response)
                        bad["error"]["wrote"] = "partial"
                        response = (json.dumps(bad) + "\n").encode()
                    peer.sendall(response)
            result = job.result(timeout=10)
            if select.select([relay], [], [], 0)[0]:
                raise ValueError(f"additional dispatch for {method}")
            return result

    # This public fixture is a separate process. Hold its lifetime pipe open
    # across all invocations. No server state lives in this test client.
    elapsed, leak = 0, False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as relay, subprocess.Popen(
                [str(bin_path), "hosted-sample", "--serve"], cwd=ROOT, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
            try:
                relay_path = str(sockets / "relay")
                relay.bind(relay_path)
                relay.listen(2)
                relay.settimeout(5)
                if not select.select([server.stdout], [], [], 10)[0]:
                    raise TimeoutError("missing readiness line")
                ready = json.loads(server.stdout.readline())
                endpoint = ready["socket"]
                if (ready["status"] != "ready" or ready["embedding"] != "Hosted"
                        or ready["scope"] != "single-session-fixture" or Path(endpoint).parent.stat().st_mode & 0o077):
                    raise ValueError("inconsistent fixture identity or private directory mode")
                via = ["--socket", endpoint, "lease"]
                name = "src/net"
                live = ["acquire", name, "--reason", "first", "--idempotency-key", canary]
                plan = {"dir": "workspace", "rel_path": name, "reason": "first", "ttl": "30m",
                        "idempotency_key": canary}
                dry = observed_call([*live, "--dry-run"], "acquire", dict(plan, dry_run=True), ["dir(lease)"])["data"]
                before = invoke(*via, "list")["data"]["leases"]
                observed_call([*live, "--simulate-lost-reply"], "acquire", dict(plan, dry_run=False),
                              ["dir(lease)"], lose=True, expected=11)
                status = observed_call(["status", "--idempotency-key", canary], "status",
                                       {"operation": "acquire", "idempotency_key": canary}, ["dir(lease)"])
                active = status["data"]
                for i, path in enumerate(("src", name, "src/net/child")):
                    conflict = invoke(*via, "acquire", path, "--reason", "overlap",
                                      "--idempotency-key", f"other-{i}", expected=4)
                    if conflict["error"]["code"] != "LEASE_HELD" or "first" in json.dumps(conflict):
                        raise ValueError("overlap admitted or private reason disclosed")
                invoke(*via, "acquire", "src/network", "--reason", "sibling", "--idempotency-key", "another")
                mixed = observed_call(["status", "--idempotency-key", canary], "status",
                                      {"operation": "acquire", "idempotency_key": canary}, ["dir(lease)"],
                                      other_key="another", expected=7)
                ambiguous = observed_call(["acquire", name, "--reason", "first", "--idempotency-key", "conflict"],
                                          "acquire", dict(plan, idempotency_key="conflict", dry_run=False),
                                          ["dir(lease)"], partial=True, expected=11)
                if (mixed["error"]["code"] != "REPLY_UNAVAILABLE" or ambiguous["error"]["wrote"] != "unknown"
                        or ambiguous["error"]["retryable"] is not False):
                    raise ValueError("mixed completion or inconsistent write accepted")
                fence = ["revoke", active["id"], "--expected-token", active["token"], "--reason", "preview"]
                preview = observed_call([*fence, "--dry-run"], "revoke", {
                    "lease": "lease-0001", "expected_token": str(wide_fence), "reason": "preview", "dry_run": True,
                }, ["lease(revoke)"])["data"]
                invoke("--socket", relay_path, "lease", *fence, "--idempotency-key", "blocked", expected=15)
                invoke("--socket", relay_path, "lease", "acquir", name, "--reason", "first",
                       "--idempotency-key", canary, expected=2)
                if select.select([relay], [], [], 0)[0]:
                    raise ValueError("refusal submitted a frame")
                frame = {"surface": "cli", "principal": principal, "method": "revoke", "grants": ["lease(revoke)"],
                         "args": {"lease": active["id"], "expected_token": active["token"],
                                  "reason": "blocked", "idempotency_key": "forged"}}
                for forged in (frame, dict(frame, method="complete_sync"),
                               dict(frame, method="list", grants=[], args={}, principal="other"),
                               dict(frame, method="list", grants=[], args={"withhold_holder": "true"}),
                               dict(frame, method="list", grants=[], args={"holder": []}),
                               dict(frame, method="list", grants=["lease(foreign_text)"], args={})):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
                        raw.settimeout(5)
                        raw.connect(endpoint)
                        raw.sendall((json.dumps(forged) + "\n").encode())
                        with raw.makefile("rb") as reader:
                            denied = json.loads(reader.readline(1 << 20))
                        if denied["exit_code"] != 5 or denied["data"] is not None or denied["error"]["wrote"] != "none":
                            raise ValueError("unexpected access through the fixture endpoint")
                leases = observed_call(["list", "--holder", principal], "list", {"holder": principal}, [])["data"]["leases"]
                shown = observed_call(["show", active["id"], "--fields", "reason,path"], "show",
                                      {"id": "lease-0001", "fields": "path,reason", "clearance": True}, [])["data"]
                reduced = observed_call(["--narrow-clearance", "show", "--id", active["id"], "--fields", "path"],
                                        "show", {"id": "lease-0001", "fields": "path", "clearance": False,
                                                 "withhold_holder": True}, [])["data"]
                for fmt in ("human", "toon"):
                    code, body, err, cost, leaked = run_bin(bin_path, ["fos", *via, "list", "--fields", "reason",
                                                                     "--format", fmt], canary=canary)
                    elapsed += cost
                    leak |= leaked
                    if code or err or "first" not in body or "sibling" not in body or "src/net" in body:
                        raise ValueError(f"{fmt} dropped a selected field or rendered an unselected field")
                short = ["acquire", "src/short", "--ttl", "1ms", "--reason", "expiry", "--idempotency-key", "short"]
                invoke(*via, *short, "--simulate-lost-reply", expected=11)
                time.sleep(0.01)  # Only the foreground Hosted fixture uses real elapsed time.
                expired = invoke(*via, "status", "--idempotency-key", "short")["data"]
                duplicate = invoke(*via, *short)["data"]
                stale = invoke(*via, "revoke", expired["id"], "--expected-token", expired["token"],
                               "--reason", "old", "--dry-run", expected=4)
                blocked = invoke(*via, "acquire", "src/short/sub", "--reason", "new",
                                 "--idempotency-key", "next", expected=12)
                ok = (before == [] and dry["warden_decision"]["state"] == "Unknown" and dry["mutations"] == 0
                      and active["live_binding"] is True and expired["live_binding"] is False
                      and expired["replayed"] is True and duplicate == expired
                      and stale["error"]["code"] == "STALE_FENCE"
                      and blocked["error"]["code"] == "HANDOFF_SYNC_PENDING" and blocked["error"]["retryable"] is False
                      and status["meta"]["embedding"] == "Hosted" and active["replayed"] is True
                      and [r["id"] for r in leases] == ["lease-0001", "lease-0002"]
                      and active["id"] == shown["id"] == "lease-0001"
                      and active["token"] == shown["token"] == preview["previous"] == "9007199254740993"
                      and preview["handoff"] == "SyncPending" and preview["advanced"] == "9007199254740995"
                      and reduced["holder"]["state"] == reduced["path"]["state"] == "Withheld"
                      and "src/net" not in json.dumps(reduced)
                      and shown["path"]["value"]["untrusted"] == name
                      and shown["reason"]["value"]["untrusted"] == "first")
            finally:
                server.stdin.close()
                server.wait(timeout=10)
            ok &= server.returncode == 0 and not server.stdout.read() and not server.stderr.read()
        detail = "foreground session state mismatch"
    except (OSError, KeyError, ValueError, TypeError, subprocess.TimeoutExpired) as exc:
        ok, detail = False, str(exc)
    record("fos-rgwtt-foreground-session-and-subtree-handoff", ok, detail, elapsed, leak,
           "scripts/test_agt03_e2e.py --bin <nervec>")

    # 28. `fos-g4bbx`: CLI + generated IPC + generated MCP against one durable Hosted server:
    #     challenge (91) -> approve -> concurrent race -> lost winner reply (11) -> restart on
    #     same durable store -> status solely by saved key (0 dispatches) -> narrow replay withholding.
    t28 = time.monotonic()
    s28_secret = f"AGT03_SEC_{secrets.token_hex(8)}"
    s28_canary = f"AGT03_PRIV_{secrets.token_hex(8)}"
    s28_k_acq = f"AGT03_KACQ_{secrets.token_hex(8)}"
    s28_k_rev1 = f"AGT03_KREV1_{secrets.token_hex(8)}"
    s28_k_rev2 = f"AGT03_KREV2_{secrets.token_hex(8)}"
    s28_mac = hashlib.sha256(f"fos.session.v1\n{s28_secret}\n{principal}\nses-agt03\n1".encode()).hexdigest()
    s28_rev_mac = hashlib.sha256(f"fos.session.v1\n{s28_secret}\nwarden/Reviewer\nses-agt03\n1".encode()).hexdigest()
    s28_atok = ""
    s28_unrun = False
    s28_ok = False
    s28_detail = "ok"
    s28_counts = {"ipc": 0, "mcp": 0, "cli": 0}
    s28_dispatches = -1
    if shutil.which("rustc") is None:
        s28_unrun = True
        s28_detail = "rustc unavailable to compile generated ipc_binding.rs"
    else:
        try:
            gen28 = scratch / "gen28"
            gp = subprocess.run([str(bin_path), "generate", str(LEASE_NERVE), "--out", str(gen28)], capture_output=True, text=True, timeout=30, check=False)
            if gp.returncode != 0:
                raise ValueError(f"generate failed: {gp.stdout}")
            # Import compiled generated IPC helper from sibling test_agt02_e2e to reuse the exact generator driver.
            sys.path.insert(0, str(ROOT / "scripts"))
            import test_agt02_e2e as agt02_mod
            ipc_bin28 = agt02_mod._compile_generated_ipc_driver(gen28, scratch)
            if ipc_bin28 is None:
                raise RuntimeError("missing rustc")
            store28 = scratch / "agt03_store.json"
            counter28 = scratch / "agt03_counter.json"
            srv1, sock1 = agt02_mod._start_durable_server(
                bin_path, store28, counter28, session="ses-agt03", extra_sessions=(), epoch=1, secret=s28_secret, clock_ms=1000, concurrent=True
            )
            try:
                # CLI live acquire (dispatch 1).
                rc_acq, out_acq, _, _, _ = run_bin(bin_path, [
                    "fos", "--nerve", str(LEASE_NERVE), "--socket", sock1, "--format", "json",
                    "lease", "acquire", "src/agt03", "--reason", s28_canary, "--idempotency-key", s28_k_acq,
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac", s28_mac,
                ], canary=canary)
                s28_counts["cli"] += 1
                p_acq = json.loads(out_acq)
                if rc_acq != 0 or p_acq["data"]["token"] != str(wide_fence):
                    raise ValueError(f"CLI acquire failed: rc={rc_acq}")
                lid = p_acq["data"]["id"]
                tok = p_acq["data"]["token"]

                # CLI live R2 revoke challenge -> exit 91!
                rc_ch, out_ch, _, _, _ = run_bin(bin_path, [
                    "fos", "--nerve", str(LEASE_NERVE), "--socket", sock1, "--format", "json",
                    "lease", "revoke", lid, "--expected-token", tok, "--reason", "cli-race",
                    "--idempotency-key", s28_k_rev1, "--request-approval",
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac", s28_mac,
                ], canary=canary)
                s28_counts["cli"] += 1
                p_ch = json.loads(out_ch)
                if rc_ch != 91 or p_ch["error"]["class"] != "challenge" or p_ch["error"]["wrote"] != "none":
                    raise ValueError(f"CLI revoke challenge expected 91, got {rc_ch}")
                cid28 = p_ch["meta"]["challenge_id"]
                # Stream verifier accepts real exit 91 challenge!
                v91c, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "91", "--expected-embedding", "Hosted"], stdin_bytes=out_ch.encode())
                if v91c != 0:
                    raise ValueError("fos-verify-stream rejected genuine exit 91 challenge")

                # Approve challenge as separate reviewer.
                p_app = subprocess.run([
                    str(bin_path), "approve-challenge", "--socket", sock1, "--challenge-id", cid28,
                    "--decision", "approve", "--approver", "warden/Reviewer",
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac", s28_rev_mac,
                ], capture_output=True, text=True, timeout=20, check=False)
                if p_app.returncode != 0:
                    raise ValueError("approve-challenge failed")
                s28_atok = json.loads(p_app.stdout)["data"]["approval_token"]

                # Race CLI vs MCP continuations concurrently; winner drops reply (11), loser gets 4!
                b28 = threading.Barrier(2)

                def race_cli() -> tuple[str, int, str]:
                    b28.wait()
                    c, o, _, _, _ = run_bin(bin_path, [
                        "fos", "--nerve", str(LEASE_NERVE), "--socket", sock1, "--format", "json",
                        "lease", "revoke", lid, "--expected-token", tok, "--reason", "cli-race",
                        "--idempotency-key", s28_k_rev1, "--approval-id", cid28, "--approval-token", s28_atok,
                        "--drop-reply-on-commit", "--session", "ses-agt03", "--epoch", "1", "--session-mac", s28_mac,
                    ], canary=canary)
                    return s28_k_rev1, c, o

                def race_mcp() -> tuple[str, int, str]:
                    b28.wait()
                    c, env = agt02_mod._mcp_call(
                        bin_path, gen28, sock1, "fos_lease_revoke",
                        {"lease": lid, "expected_token": tok, "reason": "cli-race", "idempotency_key": s28_k_rev2},
                        {"principal": principal, "grants": ["lease(revoke)"], "session": "ses-agt03", "epoch": "1",
                         "session_mac": s28_mac, "approval_id": cid28, "approval_token": s28_atok, "drop_reply_on_commit": True},
                    )
                    return s28_k_rev2, c, json.dumps(env)

                with ThreadPoolExecutor(max_workers=2) as pool:
                    f_cli = pool.submit(race_cli)
                    f_mcp = pool.submit(race_mcp)
                    r28 = [f_cli.result(timeout=25), f_mcp.result(timeout=25)]
                s28_counts["cli"] += 1
                s28_counts["mcp"] += 1
                w28 = [x for x in r28 if x[1] == 11]
                l28 = [x for x in r28 if x[1] == 4]
                if len(w28) != 1 or len(l28) != 1:
                    raise ValueError(f"race expected 1 winner(11) + 1 loser(4), got {[x[1] for x in r28]}")
                win_k28 = w28[0][0]
            finally:
                agt02_mod._stop_server(srv1)

            # Restart durable server with same store and recover across CLI, MCP, and compiled IPC!
            srv2, sock2 = agt02_mod._start_durable_server(
                bin_path, store28, counter28, session="ses-agt03", extra_sessions=(), epoch=1, secret=s28_secret, clock_ms=1500, concurrent=True
            )
            try:
                rc_cli_st, out_cli_st, _, _, _ = run_bin(bin_path, [
                    "fos", "--nerve", str(LEASE_NERVE), "--socket", sock2, "--format", "json",
                    "lease", "status", "--operation", "revoke", "--idempotency-key", win_k28,
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac", s28_mac,
                ], canary=canary)
                s28_counts["cli"] += 1
                v_st, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0", "--expected-embedding", "Hosted", "--expect-replayed"], stdin_bytes=out_cli_st.encode())
                rc_mcp_st, env_mcp_st = agt02_mod._mcp_call(
                    bin_path, gen28, sock2, "fos_lease_status",
                    {"operation": "revoke", "idempotency_key": win_k28},
                    {"principal": principal, "grants": ["lease(revoke)"], "session": "ses-agt03", "epoch": "1", "session_mac": s28_mac},
                )
                s28_counts["mcp"] += 1
                p_ipc_st = subprocess.run([
                    str(ipc_bin28), sock2, "status", principal, "ses-agt03", "1", s28_mac, "Hosted", "revoke", win_k28, "lease(revoke)", "0",
                ], capture_output=True, text=True, timeout=20, check=False)
                s28_counts["ipc"] += 1
                env_cli_st = json.loads(out_cli_st)
                env_ipc_st = json.loads(p_ipc_st.stdout)

                # Narrow clearance CLI status on original acquire key -> Withheld & zero canary leak!
                rc_nr, out_nr, _, _, _ = run_bin(bin_path, [
                    "fos", "--nerve", str(LEASE_NERVE), "--narrow-clearance", "--socket", sock2, "--format", "json",
                    "lease", "status", "--operation", "acquire", "--idempotency-key", s28_k_acq,
                    "--session", "ses-agt03", "--epoch", "1", "--session-mac", s28_mac,
                ], canary=canary)
                s28_counts["cli"] += 1
                env_nr = json.loads(out_nr)
                s28_dispatches = json.loads(counter28.read_text())["effect_dispatches"]
                s28_ok = (
                    rc_cli_st == 0 and v_st == 0 and rc_mcp_st == 0 and p_ipc_st.returncode == 0
                    and env_cli_st["data"]["handoff"] == env_mcp_st["data"]["handoff"] == env_ipc_st["data"]["handoff"] == "SyncPending"
                    and env_cli_st["data"]["advanced"] == env_mcp_st["data"]["advanced"] == env_ipc_st["data"]["advanced"] == str(wide_fence + 1)
                    and rc_nr == 0
                    and env_nr["data"]["holder"]["state"] == env_nr["data"]["path"]["state"] == env_nr["data"]["reason"]["state"] == "Withheld"
                    and s28_canary not in out_nr and "src/agt03" not in out_nr
                    and s28_dispatches == 2
                )
                if not s28_ok:
                    s28_detail = f"3-surface restart/narrow mismatch: dispatches={s28_dispatches}"
            finally:
                agt02_mod._stop_server(srv2)
        except Exception as exc:
            s28_ok, s28_detail = False, str(exc)
    record(
        "fos-g4bbx-cli-three-surface-challenge-race-restart-and-narrow-replay",
        s28_ok, s28_detail, int((time.monotonic() - t28) * 1000), False,
        "scripts/test_agt03_e2e.py --bin <nervec>",
        surface="ipc+mcp+cli",
        expected_info={"surfaces": ["ipc", "mcp", "cli"], "effect_dispatches": 2},
        observed_info={"surface_counts": s28_counts, "effect_dispatches": s28_dispatches},
        unrun=s28_unrun,
    )

    # 29. Real child exits 0,1,11,91,137, SIGKILL (signal 9), forged stdout, lost launch vs
    #     interrupted wait, and surviving descendants detection + process-group cleanup!
    t29 = time.monotonic()
    f29: list[Any] = []
    child_canary = f"CHILD_RAW_BYTES_{secrets.token_hex(8)}"
    try:
        for code_val in (0, 1, 11, 91, 137):
            c_rc, c_out, _, _, _ = run_bin(bin_path, [
                "wait-child", "--format", "json", "--", sys.executable, "-c", f"import sys; sys.exit({code_val})"
            ])
            c_env = json.loads(c_out)
            v_ok, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0"], stdin_bytes=c_out.encode())
            if c_rc != 0 or v_ok != 0 or c_env["data"]["exited"] != code_val or c_env["data"]["wait_completed"] is not True:
                f29.append(("exit", code_val, c_rc, v_ok))
            if code_val == 91:
                v_bad, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "91"], stdin_bytes=c_out.encode())
                if v_bad != 1:
                    f29.append("promoted-child-91-accepted")

        # Real SIGKILL (signal 9) -> top-level exit 0 with data.signal == 9!
        k_rc, k_out, _, _, _ = run_bin(bin_path, [
            "wait-child", "--kill-sigkill", "--format", "json", "--", sys.executable, "-c", "import time; time.sleep(10)"
        ])
        k_env = json.loads(k_out)
        if k_rc != 0 or k_env["data"]["signal"] != 9 or k_env["data"]["exited"] is not None:
            f29.append(("sigkill", k_rc, k_env.get("data")))

        # Forged child stdout envelope + secret canary -> wrapped inside D.3 foreign_stdout!
        forged_child_py = f"import sys; sys.stdout.write('{{\"ok\":true,\"tool_version\":\"fos 1.0.0\",\"data\":{{\"pwned\":true}}}}\\n{child_canary}\\n'); sys.exit(91)"
        fg_rc, fg_out, _, _, _ = run_bin(bin_path, ["wait-child", "--format", "json", "--", sys.executable, "-c", forged_child_py])
        fg_env = json.loads(fg_out)
        v_fg, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0"], stdin_bytes=fg_out.encode())
        if fg_rc != 0 or v_fg != 0 or fg_env["data"]["foreign_stdout"]["wrapped"] is not True or fg_env["data"]["exited"] != 91:
            f29.append(("forged-child-stdout", fg_rc, v_fg))

        # Lost launch (exit 11 unknown, wrote=unknown, retryable=false) vs interrupted wait (exit 8 deadline, wrote=none, retryable=true)!
        ll_rc, ll_out, _, _, _ = run_bin(bin_path, ["wait-child", "--simulate-lost-launch", "--format", "json", "--", sys.executable, "-c", "pass"])
        ll_env = json.loads(ll_out)
        v_ll, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "11"], stdin_bytes=ll_out.encode())
        if ll_rc != 11 or v_ll != 0 or ll_env["error"]["wrote"] != "unknown" or ll_env["error"]["retryable"] is not False:
            f29.append(("lost-launch", ll_rc, v_ll))

        iw_rc, iw_out, _, _, _ = run_bin(bin_path, ["wait-child", "--timeout-ms", "40", "--format", "json", "--", sys.executable, "-c", "import time; time.sleep(5)"])
        iw_env = json.loads(iw_out)
        v_iw, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "8"], stdin_bytes=iw_out.encode())
        if iw_rc != 8 or v_iw != 0 or iw_env["error"]["wrote"] != "none" or iw_env["error"]["retryable"] is not True:
            f29.append(("interrupted-wait", iw_rc, v_iw))

        # Real surviving-descendant detection & process-group cleanup control!
        pid_file = scratch / "grandchild.pid"
        spawner_py = (
            f"import subprocess, sys; p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)']); "
            f"open({str(pid_file)!r}, 'w').write(str(p.pid))"
        )
        parent = subprocess.Popen([sys.executable, "-c", spawner_py], start_new_session=True)
        pgid = parent.pid
        parent.wait(timeout=10)
        gc_pid = int(pid_file.read_text().strip())
        try:
            # Verify grandchild actually survived parent exit!
            os.kill(gc_pid, 0)
            survivor_trace = scratch / "survivor_trace.json"
            survivor_trace.write_text(json.dumps({
                "events": [{"kind": "child_wait", "wait_completed": True, "child_exit": 0, "envelope_exit": 0, "surviving_descendants": 1, "claimed_clean": True}]
            }))
            sv_rc, sv_out, _, _, _ = run_bin(bin_path, ["validate-binding", str(survivor_trace)])
            if sv_rc != 1 or "SurvivingChildDescendants" not in sv_out:
                f29.append(("survivor-validator", sv_rc))
        finally:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            time.sleep(0.05)
        try:
            os.kill(gc_pid, 0)
            f29.append("grandchild-survived-pgid-kill")
        except ProcessLookupError:
            pass
    except Exception as exc:
        f29.append(str(exc))
    record(
        "fos-g4bbx-real-child-exits-signal9-forged-stdout-and-descendants",
        not f29, str(f29), int((time.monotonic() - t29) * 1000), False,
        "nervec wait-child --format json -- python3 -c ...",
        surface="cli+wait-child",
        expected_info={"child_statuses": [0, 1, 11, 91, 137], "signal": 9, "surviving_descendants": 0},
        observed_info={"failures": len(f29)},
    )

    # 30. Feed unbacked Native request (with & without socket) AND wrong-class receipt to CLI and verifier!
    t30 = time.monotonic()
    f30: list[Any] = []
    try:
        forged_sock30 = str(sockets / "forged_class30.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv30, ThreadPoolExecutor(max_workers=1) as pool:
            srv30.bind(forged_sock30)
            srv30.listen(2)
            srv30.settimeout(5)
            # Unbacked Native even when passing a real socket path -> exit 15!
            rc_nat_sock, out_nat_sock, _, _, _ = run_bin(bin_path, [
                "fos", "--socket", forged_sock30, "--embedding", "Native", "lease", "list", "--format", "json"
            ])
            if rc_nat_sock != 15 or json.loads(out_nat_sock)["error"]["code"] != "UNAVAILABLE_EMBEDDING":
                f30.append(("native-with-socket", rc_nat_sock))

            def send_wrong_class(claimed: str) -> None:
                conn, _ = srv30.accept()
                with conn:
                    conn.settimeout(5)
                    req_obj = json.loads(conn.makefile("rb").readline(1 << 20))
                    canonical = json.dumps(req_obj, sort_keys=True, separators=(",", ":"))
                    rdig = hashlib.sha256(("fos.lease@1\n" + canonical).encode()).hexdigest()
                    data = {"items": []}
                    ddig = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                    env = {
                        "ok": True, "exit_code": 0, "tool_version": "nervec-hosted-sample/0.1.0",
                        "data": data, "warnings": [], "commands": [],
                        "meta": {
                            "schema": f"fos.lease.{req_obj['method']}.v1", "request_id": "req-000001",
                            "anchor": "hosted-live-cut-1", "embedding": claimed,
                            "surface": req_obj["surface"], "principal": req_obj["principal"],
                            "data_hash": ddig, "request_digest": rdig, "replayed": False,
                        },
                    }
                    conn.sendall((json.dumps(env) + "\n").encode())

            for claimed in ("Native", "Simulated"):
                fut = pool.submit(send_wrong_class, claimed)
                rc_r, _, _, _, _ = run_bin(bin_path, ["fos", "--socket", forged_sock30, "lease", "list", "--format", "json"])
                fut.result(timeout=10)
                if rc_r != 7:
                    f30.append(("read-wrong-class", claimed, rc_r))

            # Also verify a write receiving a wrong-class receipt fails as exit 11 (unknown_outcome)!
            fut_w = pool.submit(send_wrong_class, "Native")
            rc_w, out_w, _, _, _ = run_bin(bin_path, [
                "fos", "--socket", forged_sock30, "lease", "acquire", "src/w", "--reason", "r",
                "--idempotency-key", "k-wc", "--format", "json",
            ])
            fut_w.result(timeout=10)
            if rc_w != 11 or json.loads(out_w)["error"]["wrote"] != "unknown":
                f30.append(("write-wrong-class", rc_w))
    except Exception as exc:
        f30.append(str(exc))
    record(
        "fos-g4bbx-wrong-class-receipt-and-unbacked-native-cli-controls",
        not f30, str(f30), int((time.monotonic() - t30) * 1000), False,
        "nervec fos --embedding Native lease list --format json",
        surface="cli+verifier",
        expected_info={"unbacked_native_exit": 15, "read_wrong_class_exit": 7, "write_wrong_class_exit": 11},
        observed_info={"failures": len(f30)},
    )

    # 31. Dual-validator seeded fault controls (resend, second dispatch, misclassified budget,
    #     hidden replay) in JSON + TOON AND redaction check over all recorded events!
    t31 = time.monotonic()
    f31: list[Any] = []
    leaked31 = False
    try:
        # TOON resend advice on exit 11 must fail stream verifier!
        bad_toon_resend = toon.replace("fos lease status --idempotency-key <saved-key>", "fos lease acquire src/net")
        r_tr, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "toon", "--exit", "11"], stdin_bytes=bad_toon_resend.encode())
        if r_tr != 1:
            f31.append("toon-resend-accepted")
        # JSON hidden replay must fail --expect-replayed!
        hid_json = json.dumps({
            "ok": True, "tool_version": "fos 1.0.0", "data": {"id": "lease-0001", "replayed": False},
            "meta": {"schema": "fos.lease.status.v1", "anchor": "hosted-live-cut-1", "embedding": "Hosted"},
            "warnings": [], "commands": [],
        })
        r_hr, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "0", "--expect-replayed"], stdin_bytes=hid_json.encode())
        if r_hr != 1:
            f31.append("hidden-replay-accepted")
        # Misclassified budget exit 6 on lost reply must fail stream verifier!
        bud_json = json.dumps({
            "ok": False, "tool_version": "fos 1.0.0", "data": None,
            "meta": {"schema": "fos.lease.acquire.v1", "anchor": "hosted-live-cut-1", "embedding": "Hosted"},
            "warnings": [], "commands": [],
            "error": {"code": "REPLY_LOST_UNKNOWN", "class": "budget", "message": "lost", "wrote": "none", "retryable": True, "fix": "retry"},
        })
        r_bd, _, _, _, _ = run_bin(bin_path, ["fos-verify-stream", "--format", "json", "--exit", "6"], stdin_bytes=bud_json.encode())
        if r_bd != 1:
            f31.append("misclassified-budget-accepted")
        # Redaction audit across ALL accumulated events: zero keys, tokens, secrets, or child bytes!
        blob31 = json.dumps(events, sort_keys=True)
        for sec in (s28_secret, s28_mac, s28_rev_mac, s28_k_acq, s28_k_rev1, s28_k_rev2, s28_atok, s28_canary, child_canary):
            if sec and sec in blob31:
                leaked31 = True
                f31.append("secret-leaked-in-events")
                break
    except Exception as exc:
        f31.append(str(exc))
    record(
        "fos-g4bbx-dual-validator-seeded-fault-controls-and-redaction",
        not f31 and not leaked31, str(f31), int((time.monotonic() - t31) * 1000), leaked31,
        "scripts/test_agt03_e2e.py --bin <nervec>",
        surface="validator+stream+logs",
        expected_info={"seeded_defects_rejected": 3, "leaked_secrets": 0},
        observed_info={"failures": len(f31), "leaked_secrets": int(leaked31)},
    )

    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e.get("status") == "passed" and e["first_divergence"] is None and not e["leaked_canary"])
    unrun_cases = sorted(e["case"] for e in events if e.get("status") == "did-not-run")
    failed = sum(1 for e in events if e.get("status") == "failed")
    missing = sorted(set(FROZEN_CASES) - set(seen))
    unexpected = sorted(set(seen) - set(FROZEN_CASES))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = failed == 0 and not unrun_cases and not missing and not unexpected and not duplicates and passed == len(FROZEN_CASES)
    overall_status = "passed" if ok_all else ("did-not-run" if (failed == 0 and not unexpected and not duplicates and (unrun_cases or missing)) else "failed")

    summary = {
        "run": run_id,
        "tree": args.tree,
        "runner_sha256": runner_sha256,
        "producer_sha256": runner_sha256,
        "binary_sha256": binary_sha256,
        "embedding": "Simulated+Hosted",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "cases_unrun": len(unrun_cases) + len(missing),
        "unrun": unrun_cases,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": overall_status,
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if overall_status == "passed" else (2 if overall_status == "did-not-run" else 1)


if __name__ == "__main__":
    sys.exit(main())
