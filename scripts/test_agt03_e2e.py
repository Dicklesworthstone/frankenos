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
  - `fos-0tl`: `--min-anchor` ahead of projection returns explicit lag (exit 6 `PROJECTION_LAG`),
               after catch-up returns covered result (exit 0), incomparable lineage fails closed
               (exit 5 `INCOMPARABLE_ANCHOR`); stateful `--dry-run` (0 mutations) -> lost reply
               (exit 6) -> idempotent retry (replayed, 1 mutation) -> conflict (exit 5) ->
               stale authority (exit 4) over real Hosted Unix-domain socket.

Prerequisites:
  - Python 3.11+
  - Compiled `nervec` binary (pass `--bin PATH`)

Invocation:
  python3 -IB scripts/test_agt03_e2e.py --bin <path-to-nervec>
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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
    args = parser.parse_args()
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        print(json.dumps({"status": "did-not-run", "reason": f"missing binary {bin_path}"}))
        return 2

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

    def record(case_id: str, ok: bool, detail: str, elapsed_ms: int, leaked: bool, replay: str) -> None:
        events.append({
            "run": run_id,
            "attempt": "attempt-1",
            "step": len(events) + 1,
            "case": case_id,
            "fixture": hashlib.sha256(f"{case_id}:{replay}".encode()).hexdigest()[:16],
            "first_divergence": "canary leaked" if leaked else (None if ok else detail),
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
    rc_t, out_t, _, ms_t, lk_t = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--format", "toon"], canary=canary)
    rc_j, out_j, _, ms_j, lk_j = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--format", "json"], canary=canary)
    rc_h, out_h, _, ms_h, lk_h = run_bin(bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--format", "human"], canary=canary)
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
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--limit", "2", "--uncounted", "--format", "json"], canary=canary
    )
    try:
        p1 = json.loads(out1)
        cur = p1["meta"]["page"]["cursor"]
        rc2, out2, _, ms2, lk2 = run_bin(
            bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--limit", "2", "--uncounted", "--cursor", str(cur), "--format", "json"], canary=canary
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
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "--narrow-clearance", "lease", "list", "--format", "json"], canary=canary
    )
    try:
        p = json.loads(out)
        ok = rc == 0 and all(row["holder"]["state"] == "Withheld" for row in p["data"]["leases"])
        detail = "ok" if ok else "expected Withheld holders under narrow clearance"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-63h-narrow-clearance-withheld-holder", ok, detail, ms, lk, "nervec fos --narrow-clearance lease list --format json")

    # 13. fos-0tl: `--min-anchor` ahead of projection (`a_1_15` > `a_1_10`) -> exit 6 explicit PROJECTION_LAG!
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--min-anchor", "a_1_15", "--format", "json"], canary=canary
    )
    try:
        p = json.loads(out)
        ok = (
            rc == 6 and p["ok"] is False
            and p["error"]["code"] == "PROJECTION_LAG"
            and p["error"]["retryable"] is True
            and p["data"]["lag_steps"] == 5
            and p["data"]["causal_covered"] is False
        )
        detail = "ok" if ok else f"expected lag exit 6, got rc={rc} p={p}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-min-anchor-ahead-returns-explicit-lag", ok, detail, ms, lk, "nervec fos lease list --min-anchor a_1_15 --format json")

    # 14. fos-0tl: `--min-anchor a_1_15` after catch-up (`--catch-up-to 15`) -> exit 0 covered!
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--min-anchor", "a_1_15", "--catch-up-to", "15", "--format", "json"], canary=canary
    )
    try:
        p = json.loads(out)
        ok = rc == 0 and p["ok"] is True and p["meta"]["anchor"] == "a_1_15" and p["meta"]["causal_covered"] is True
        detail = "ok" if ok else f"expected caught-up exit 0, got rc={rc}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-min-anchor-after-catchup-covered", ok, detail, ms, lk, "nervec fos lease list --min-anchor a_1_15 --catch-up-to 15 --format json")

    # 15. fos-0tl: incomparable anchor lineage (`a_2_5` vs gen 1) -> exit 5 INCOMPARABLE_ANCHOR!
    rc, out, _, ms, lk = run_bin(
        bin_path, ["fos", "--nerve", str(LEASE_NERVE), "lease", "list", "--min-anchor", "a_2_5", "--format", "json"], canary=canary
    )
    try:
        p = json.loads(out)
        ok = rc == 5 and p["ok"] is False and p["error"]["code"] == "INCOMPARABLE_ANCHOR"
        detail = "ok" if ok else f"expected INCOMPARABLE_ANCHOR, got rc={rc}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-incomparable-anchor-lineage-rejected", ok, detail, ms, lk, "nervec fos lease list --min-anchor a_2_5 --format json")

    # 16. fos-0tl / fos-a42: Stateful dry-run + lost-reply + idempotent retry + conflict + stale authority over Hosted socket!
    sock = scratch / "fos_agt03.sock"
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
            and p["lost_reply_exit"] == 6
            and p["retry_replayed"] is True
            and p["conflict_exit"] == 5
            and p["stale_authority_exit"] == 4
        )
        detail = "ok" if ok else f"scenario mismatch: {p}"
    except Exception as exc:
        ok, detail = False, f"parse error: {exc}"
    record("fos-0tl-dry-run-lost-reply-idempotent-retry-conflict-stale-hosted-socket", ok, detail, ms, lk, "nervec fos-scenario --nerve nerve/lease.nerve --socket <sock>")

    seen = Counter(e["case"] for e in events)
    passed = sum(1 for e in events if e["first_divergence"] is None and not e["leaked_canary"])
    failed = len(events) - passed
    missing = sorted(set(FROZEN_CASES) - set(seen))
    unexpected = sorted(set(seen) - set(FROZEN_CASES))
    duplicates = sorted(c for c, n in seen.items() if n > 1)
    ok_all = failed == 0 and not missing and not unexpected and not duplicates and passed == len(FROZEN_CASES)

    summary = {
        "run": run_id,
        "embedding": "Simulated+Hosted",
        "cases_total": len(FROZEN_CASES),
        "cases_passed": passed,
        "cases_failed": failed,
        "missing": missing,
        "unexpected": unexpected,
        "duplicates": duplicates,
        "status": "passed" if ok_all else "failed",
        "events": events,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
