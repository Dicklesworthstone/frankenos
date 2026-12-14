"""AGT.01 G1 integrated end-to-end verifier (`fos-ofk`, joining `fos-5pe` and `fos-hao`).

Prerequisites:
  - Python 3.11+, Git
  - Compiled `nervec` binary (pass `--bin PATH`, built via RCH:
    `RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --manifest-path crates/tools/nervec/Cargo.toml --locked --offline --bin nervec`)

Invocation:
  python3 -IB scripts/test_agt01_g1_e2e.py --bin target/debug/nervec

Clean setup & teardown:
  Writes isolated per-case directories under `$BIG_SCRATCH` (or system temp) and binds
  short Unix-domain socket paths under `/tmp` (so `sockaddr_un.sun_path` stays < 104 bytes).
  Never mutates repository files. Emits machine-readable `events.jsonl` plus a reconciled
  summary row. Exit 0 iff all 12 frozen G1 cases executed and matched; exit 1 on any failure
  or undetected fault; exit 2 if any required case did not run or binary is missing.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
LEASE_NERVE = ROOT / "nerve/lease.nerve"

REQUIRED_EIGHT_ARTIFACTS = (
    "ipc_binding.rs",
    "mcp_tools.json",
    "cli_surface.json",
    "contract_tests.json",
    "fuzz_grammar.json",
    "confused_deputy.json",
    "reference.md",
    "manifest.json",
)

# Frozen G1 case inventory (`fos-ofk` joining `fos-5pe` and `fos-hao`).
FROZEN_G1_CASES = (
    "clean-eight-artifact-bundle",
    "fos-5pe-drop-ipc-binding",
    "fos-5pe-drop-mcp-tools",
    "fos-5pe-drop-cli-surface",
    "fos-5pe-drop-contract-tests",
    "fos-5pe-drop-fuzz-grammar",
    "fos-5pe-drop-confused-deputy",
    "fos-5pe-drop-reference-md",
    "fos-5pe-drop-manifest-json",
    "fos-5pe-tampered-artifact-digest",
    "fos-hao-lab-hosted-vector-parity-and-opaque-refusal",
    "repeat-clean-bundle-and-parity",
)

DROP_CASE_MAP = {
    "fos-5pe-drop-ipc-binding": "ipc_binding.rs",
    "fos-5pe-drop-mcp-tools": "mcp_tools.json",
    "fos-5pe-drop-cli-surface": "cli_surface.json",
    "fos-5pe-drop-contract-tests": "contract_tests.json",
    "fos-5pe-drop-fuzz-grammar": "fuzz_grammar.json",
    "fos-5pe-drop-confused-deputy": "confused_deputy.json",
    "fos-5pe-drop-reference-md": "reference.md",
    "fos-5pe-drop-manifest-json": "manifest.json",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree_identity() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def copy_bundle_subset(src_dir: Path, dst_dir: Path, *, omit: str | None = None) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in REQUIRED_EIGHT_ARTIFACTS:
        if name == omit:
            continue
        data = (src_dir / name).read_bytes()
        (dst_dir / name).write_bytes(data)


def run_nervec(binary: Path, args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        [str(binary), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode, proc.stdout, proc.stderr


def main() -> int:
    parser = argparse.ArgumentParser(description="AGT.01 G1 integrated E2E verifier (fos-ofk)")
    parser.add_argument("--bin", dest="binary", type=Path, required=True, help="Path to nervec binary")
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.is_file() or not LEASE_NERVE.is_file():
        print(
            json.dumps({"status": "unavailable", "error": "nervec binary or lease.nerve missing"}),
            file=sys.stderr,
        )
        return 2

    run_id = str(uuid.uuid4())
    tree = tree_identity()
    fixture_digest = sha256_bytes(LEASE_NERVE.read_bytes())
    scratch_base = os.getenv("BIG_SCRATCH") or None
    work_dir = Path(tempfile.mkdtemp(prefix="fos-agt01-g1-", dir=scratch_base))
    sock_root = Path(tempfile.mkdtemp(prefix="fos-agt01-g1-sock-", dir="/tmp"))
    events_path = work_dir / "events.jsonl"
    replay_cmd = "python3 -IB scripts/test_agt01_g1_e2e.py --bin target/debug/nervec"
    attempt = work_dir.name

    # Generate canonical clean 8-artifact bundle once into `base_bundle`.
    base_bundle = work_dir / "_base_bundle"
    gen_rc, gen_out, gen_err = run_nervec(
        binary, ["generate", str(LEASE_NERVE), "--out", str(base_bundle)]
    )
    if gen_rc != 0:
        print(
            json.dumps({"status": "failed", "error": f"generate failed: {gen_out} {gen_err}"}),
            file=sys.stderr,
        )
        return 1

    print(
        f"run={run_id} tree={tree} embedding=Simulated+Hosted events={events_path.name}",
        flush=True,
    )

    failed: list[str] = []
    seen: list[str] = []
    with events_path.open("x", encoding="utf-8") as events:
        for step, case in enumerate(FROZEN_G1_CASES, 1):
            started = time.monotonic()
            expected_rc = 0
            reason = ""
            matched = False
            observed_rc = 2
            leaked_canary = False
            embedding = "Static"

            if case == "clean-eight-artifact-bundle":
                expected_rc = 0
                observed_rc, out, err = run_nervec(
                    binary, ["verify-bundle", "--dir", str(base_bundle)]
                )
                try:
                    payload = json.loads(out.strip())
                except json.JSONDecodeError:
                    payload = {}
                matched = (
                    observed_rc == 0
                    and payload.get("status") == "passed"
                    and payload.get("expected") == 8
                    and len(payload.get("present", [])) == 8
                    and payload.get("missing") == []
                    and payload.get("digest_mismatches") == []
                )
                reason = "status=passed,expected=8,missing=[]"
            elif case in DROP_CASE_MAP:
                dropped = DROP_CASE_MAP[case]
                expected_rc = 1
                case_dir = work_dir / case
                copy_bundle_subset(base_bundle, case_dir, omit=dropped)
                observed_rc, out, err = run_nervec(
                    binary, ["verify-bundle", "--dir", str(case_dir)]
                )
                try:
                    payload = json.loads(out.strip())
                except json.JSONDecodeError:
                    payload = {}
                matched = (
                    observed_rc == 1
                    and payload.get("status") == "failed"
                    and payload.get("missing") == [dropped]
                    and payload.get("first_mismatch") == f"MissingArtifact:{dropped}"
                )
                reason = f"MissingArtifact:{dropped}"
            elif case == "fos-5pe-tampered-artifact-digest":
                expected_rc = 1
                case_dir = work_dir / case
                copy_bundle_subset(base_bundle, case_dir)
                (case_dir / "mcp_tools.json").write_text('{"tampered":true}', encoding="utf-8")
                observed_rc, out, err = run_nervec(
                    binary, ["verify-bundle", "--dir", str(case_dir)]
                )
                try:
                    payload = json.loads(out.strip())
                except json.JSONDecodeError:
                    payload = {}
                matched = (
                    observed_rc == 1
                    and payload.get("status") == "failed"
                    and payload.get("digest_mismatches") == ["mcp_tools.json"]
                    and payload.get("first_mismatch") == "DigestMismatch:mcp_tools.json"
                )
                reason = "DigestMismatch:mcp_tools.json"
            elif case in (
                "fos-hao-lab-hosted-vector-parity-and-opaque-refusal",
                "repeat-clean-bundle-and-parity",
            ):
                embedding = "Simulated+Hosted"
                expected_rc = 0
                sock = sock_root / f"s{step}.sock"
                observed_rc, out, err = run_nervec(
                    binary, ["verify-parity", "--socket", str(sock)]
                )
                leaked_canary = "OPAQUE_CHANNEL_SECRET_BYTES_9911" in (out + err)
                try:
                    payload = json.loads(out.strip())
                except json.JSONDecodeError:
                    payload = {}
                parity_ok = (
                    observed_rc == 0
                    and not leaked_canary
                    and payload.get("status") == "passed"
                    and payload.get("vectors_compared") == 6
                    and payload.get("lab_embedding") == "Simulated"
                    and payload.get("hosted_embedding") == "Hosted"
                    and payload.get("opaque_refusal_code") == "OPAQUE_CHANNEL_FORBIDDEN"
                    and payload.get("lab_opaque_delivered_bytes") == "0"
                    and payload.get("hosted_opaque_delivered_bytes") == "0"
                    and payload.get("lab_faults_verified") == 4
                )
                if case == "repeat-clean-bundle-and-parity":
                    rep_dir = work_dir / "repeat_bundle"
                    r_rc, _, _ = run_nervec(
                        binary, ["generate", str(LEASE_NERVE), "--out", str(rep_dir)]
                    )
                    v_rc, v_out, _ = run_nervec(
                        binary, ["verify-bundle", "--dir", str(rep_dir)]
                    )
                    matched = parity_ok and r_rc == 0 and v_rc == 0 and '"status":"passed"' in v_out
                    reason = "repeat-clean-bundle+parity"
                else:
                    matched = parity_ok
                    reason = "OPAQUE_CHANNEL_FORBIDDEN,opaque_delivered_bytes=0"

            seen.append(case)
            if not matched:
                failed.append(case)
            row = {
                "run": run_id,
                "attempt": attempt,
                "tree": tree,
                "case": case,
                "step": step,
                "target": "nervec",
                "embedding": embedding,
                "fixture": fixture_digest,
                "expected": expected_rc,
                "observed": observed_rc,
                "matched": matched,
                "leaked_canary": leaked_canary,
                "reason": reason,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "first_divergence": failed[0] if failed else None,
                "replay_cmd": replay_cmd,
            }
            events.write(json.dumps(row, sort_keys=True) + "\n")
            print(f"row=agt01-g1 {json.dumps(row, sort_keys=True)}", flush=True)

    unrun = sorted(set(FROZEN_G1_CASES) - set(seen))
    duplicates = sorted(c for c in set(seen) if seen.count(c) > 1)
    foreign = sorted(set(seen) - set(FROZEN_G1_CASES))
    summary = {
        "run": run_id,
        "attempt": attempt,
        "tree": tree,
        "embedding": "Simulated+Hosted",
        "events": events_path.name,
        "expected": len(FROZEN_G1_CASES),
        "passed": len(FROZEN_G1_CASES) - len(failed) - len(unrun),
        "failed": failed,
        "unrun": unrun,
        "duplicates": duplicates,
        "foreign": foreign,
        "replay_cmd": replay_cmd,
    }
    print(f"row=agt01-g1-summary {json.dumps(summary, sort_keys=True)}", flush=True)
    if failed or duplicates or foreign:
        return 1
    if unrun:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
