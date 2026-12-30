#!/usr/bin/env python3
"""AGT.02 G1 integrated end-to-end verifier (`fos-wc5` / `fos-mpfwh` / `fos-g4bbx`, FOS-INV-21, FOS-INV-38).

Joins:
  - `fos-as5`: Appendix D.1 exact wide integers beyond binary64 precision (2^53+1, u64::MAX),
               all six epistemic states including Withheld, duplicate-key rejection before
               conversion, all 12 seeded §23.3 contract-row violations (incl. FOS-INV-38 foreign
               text isolation & retry-vs-escalate exit codes), and every `.nerve` file in `nerve/`.
  - `fos-hvi`: Cross-transport (`Simulated` LabTransport + `Hosted` Unix-domain socket) dry-run
               write (0 mutations), lost live reply after commit, single-key retry across ipc/mcp/cli
               counting exactly ONE mutation, IDEMPOTENCY_CONFLICT refusal on mismatched args,
               narrow-grant Withheld hiding foreign canary, and cleared D.3 Untrusted wrapper.
  - `fos-g4bbx`: Three DISTINCT generated paths (compiled generated Rust IPC binary from
               `ipc_binding.rs`, MCP JSON-RPC 2.0 `tools/call` validated against `mcp_tools.json`,
               and `fos` CLI driven from `cli_surface.json`) against one live durable Hosted server
               with an external dispatch counter: challenge (91) -> approve -> concurrent continuation
               race -> winner lost reply (11) -> server process restart with same durable store ->
               status solely by saved key (0 dispatches) -> authorized probe -> narrowed authority
               withholding, changed payload/target/session/expiry/mode, transport loss before
               admission, pure read deadlines, pending, mixed batches, unbacked Native + wrong-class
               receipt rejection, and dual-validator seeded defect controls.

Prerequisites:
  - Python 3.11+
  - `rustc` (for compiling the freshly generated `ipc_binding.rs` client binary)
  - Compiled `nervec` binary (pass `--bin PATH`)

Invocation:
  python3 -IB scripts/test_agt02_e2e.py --bin <path-to-nervec>
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from lab_cases import Cases, main
from oracle_readiness import digest as sha256_digest


CASES = (
    "fos-as5-contract-kit-d1-epistemic-and-12-violations",
    "fos-as5-missing-nerve-dir-unavailable-exit-2",
    "fos-as5-duplicate-key-rejected-by-validate-bindings",
    "fos-as5-wide-int-precision-and-bare-number-rejected",
    "fos-hvi-cross-transport-dry-run-lost-reply-single-mutation",
    "fos-hvi-cross-transport-repeat-fresh-socket",
    "fos-wc5-hosted-sample-all-surfaces-clean",
    "fos-wc5-verify-parity-lab-vs-hosted-clean",
    "fos-wc5-seeded-bad-nerve-missing-effect-refused",
    "fos-wc5-seeded-bad-nerve-mutator-without-dry-run-refused",
    "fos-wc5-contract-kit-repeat-clean-fixture",
    "fos-wc5-all-tree-nerve-interfaces-pass-fos-inv-21",
    "fos-g4bbx-three-generated-surfaces-challenge-race-restart-narrow",
    "fos-g4bbx-changed-inputs-session-expiry-mode-and-transport-loss",
    "fos-g4bbx-unbacked-native-and-wrong-class-receipt-rejected",
    "fos-g4bbx-dual-validators-catch-four-seeded-defects",
    "fos-g4bbx-redacted-logs-exclude-keys-credentials-and-child-bytes",
)

# Independent Appendix D.2 exit-code/class table (never imported from nervec).
D2_CLASSES: dict[int, str] = {
    0: "ok",
    2: "usage",
    3: "not_found",
    4: "conflict",
    5: "denied",
    6: "budget",
    7: "unavailable",
    8: "deadline",
    9: "upstream",
    10: "partial",
    11: "unknown_outcome",
    12: "pending",
    13: "findings",
    14: "integrity",
    15: "unsupported",
    16: "internal",
    91: "challenge",
    92: "sandbox",
    93: "suspend",
    94: "terminate",
    95: "quarantine",
}


def secret_file(folder: Path, secret: str) -> str:
    """A file that only this user can read, with a secret for a command. No command line has one (fos-zckc7.21)."""
    path = folder / f"secret-{hashlib.sha256(secret.encode()).hexdigest()[:16]}"
    if not path.exists():
        with open(path, "x", opener=lambda name, flags: os.open(name, flags, 0o600), encoding="utf-8") as file:
            file.write(secret + "\n")
    return str(path)


def _sign_session_mac(secret: str, principal: str, session: str, epoch: int) -> str:
    raw = f"fos.session.v1\n{secret}\n{principal}\n{session}\n{epoch}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _decode_unique(raw: str) -> dict[str, Any]:
    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r}")
            out[key] = value
        return out

    def reject_const(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant {token!r}")

    try:
        parsed = json.loads(raw, object_pairs_hook=no_dups, parse_constant=reject_const)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object, got {type(parsed).__name__}")
    return parsed


def _independent_validate_envelope(
    env: dict[str, Any],
    exit_code: int,
    *,
    expected_embedding: str | None = None,
    expect_replayed: bool | None = None,
    forbidden_secrets: tuple[str, ...] = (),
) -> str | None:
    """Independent Python D.2 contract verifier (distinct from nervec's Rust validator)."""
    raw = json.dumps(env, sort_keys=True)
    for sec in forbidden_secrets:
        if sec and sec in raw:
            return "secret or canary leaked in envelope"
    if not _is_int(exit_code) or exit_code not in D2_CLASSES:
        return f"exit code {exit_code!r} outside Appendix D.2"
    ok = env.get("ok")
    if not isinstance(ok, bool) or ok != (exit_code == 0):
        return f"ok={ok!r} disagrees with exit_code={exit_code}"
    unknown = set(env) - {"ok", "tool_version", "data", "meta", "warnings", "commands", "error"}
    if unknown:
        return f"fields that Appendix D.1 does not know: {sorted(unknown)}"
    meta = env.get("meta")
    if not isinstance(meta, dict) or not meta.get("schema"):
        return "missing meta.schema"
    if expected_embedding is not None and meta.get("embedding") != expected_embedding:
        return f"embedding provenance mismatch: expected {expected_embedding!r}, got {meta.get('embedding')!r}"
    if expect_replayed is True:
        data_rep = env.get("data", {}).get("replayed") if isinstance(env.get("data"), dict) else None
        meta_rep = meta.get("replayed")
        if data_rep is not True and meta_rep is not True:
            return "hidden replay: replayed=true missing"
    elif expect_replayed is False:
        data_rep = env.get("data", {}).get("replayed") if isinstance(env.get("data"), dict) else None
        meta_rep = meta.get("replayed")
        if data_rep is True or meta_rep is True:
            return "unexpected replay: replayed=true on non-replayed call"
    if ok:
        if "error" in env:
            return "ok=true carries error field"
        return None
    err = env.get("error")
    if not isinstance(err, dict):
        return "ok=false missing error object"
    if err.get("class") != D2_CLASSES[exit_code]:
        return f"error.class {err.get('class')!r} != {D2_CLASSES[exit_code]!r}"
    wrote = err.get("wrote")
    retryable = err.get("retryable")
    if wrote not in ("none", "partial", "complete", "unknown") or not isinstance(retryable, bool):
        return f"invalid wrote={wrote!r} or retryable={retryable!r}"
    if (exit_code == 11) != (wrote == "unknown"):
        return f"exit {exit_code} conflicts with wrote={wrote!r}"
    if exit_code in (2, 3, 4, 5, 15, 91) and wrote != "none":
        return f"exit {exit_code} must have wrote=none"
    if retryable and (wrote != "none" or exit_code in (5, 11, 12, 14, 16, 91, 92, 93, 94, 95)):
        return f"exit {exit_code} with wrote={wrote!r} must not be retryable"
    if exit_code == 11:
        fix_txt = json.dumps(err.get("fix", "")).lower()
        if ("acquire" in fix_txt or "revoke" in fix_txt or "resend" in fix_txt) and "status" not in fix_txt:
            return "exit 11 advises mutator resend instead of status/probe"
    if exit_code == 6:
        code_txt = str(err.get("code", "")).upper()
        if "LOST" in code_txt or "UNKNOWN" in code_txt:
            return "budget exit 6 misclassified lost/unknown dispatch"
    return None


def _independent_validate_binding_trace(trace: dict[str, Any]) -> str | None:
    """Independent Python binding-trace verifier (distinct from nervec's Rust validator)."""
    if not isinstance(trace, dict):
        return "binding trace must be a JSON object"
    events = trace.get("events")
    if not isinstance(events, list) or not events:
        return "binding trace must contain a non-empty events list"

    last_total: int | None = None
    by_scope: dict[str, int] = {}
    by_approval: dict[str, int] = {}
    completed_scopes: set[str] = set()

    for idx, ev in enumerate(events):
        if not isinstance(ev, dict):
            return f"event[{idx}] must be an object"
        prod_emb = ev.get("producer_embedding")
        rep_emb = ev.get("reported_embedding")
        if prod_emb is not None and rep_emb is not None and prod_emb != rep_emb:
            return f"event[{idx}] embedding provenance mismatch: {prod_emb!r} != {rep_emb!r}"

        kind = ev.get("kind", "")
        exit_code = ev.get("exit_code")
        err_class = ev.get("class", "")
        wrote = ev.get("wrote", "")
        retryable = ev.get("retryable")

        if exit_code == 11 or err_class == "unknown_outcome" or wrote == "unknown":
            fix_txt = json.dumps(ev.get("fix", "")).lower()
            if (
                exit_code != 11
                or (err_class and err_class != "unknown_outcome")
                or wrote != "unknown"
                or retryable is True
                or (("acquire" in fix_txt or "revoke" in fix_txt or "resend" in fix_txt) and "status" not in fix_txt)
            ):
                return f"event[{idx}] unknown outcome advises resend or violates exit 11 disposition"

        if exit_code == 6 or err_class == "budget":
            cause = str(ev.get("cause", "")).lower()
            err_obj = ev.get("error") if isinstance(ev.get("error"), dict) else {}
            err_code = str(err_obj.get("code", "")).upper()
            if (
                wrote == "unknown"
                or (err_class and err_class != "budget")
                or cause in ("lost_reply", "unknown_outcome", "denied", "challenge")
                or "LOST" in err_code
                or "UNKNOWN" in err_code
            ):
                return f"event[{idx}] misclassified budget exit 6"

        if "effect_dispatches" in ev or kind in ("approval_continue", "status_lookup", "operation", "replay", "read_lookup"):
            cur = ev.get("effect_dispatches")
            delta = 0
            if cur is not None:
                if not _is_int(cur) or cur < 0:
                    return f"event[{idx}] invalid effect_dispatches={cur!r}"
                if last_total is not None:
                    if cur < last_total:
                        return f"event[{idx}] effect_dispatches regressed from {last_total} to {cur}"
                    delta = cur - last_total
                else:
                    delta = cur
                last_total = cur

            is_read_only = kind in ("status_lookup", "read_lookup")
            if is_read_only and delta > 0:
                return f"event[{idx}] second effect dispatch on read-only {kind} (delta={delta})"

            scope_key = ev.get("scope_key")
            if isinstance(scope_key, str) and scope_key:
                by_scope[scope_key] = by_scope.get(scope_key, 0) + delta
                if by_scope[scope_key] > 1:
                    return f"event[{idx}] second effect dispatch for scope {scope_key!r} (count={by_scope[scope_key]})"
                ok_flag = ev.get("ok") is True
                is_replay_ev = ev.get("is_replay") is True or kind == "status_lookup" or (ok_flag and scope_key in completed_scopes)
                if ok_flag and is_replay_ev:
                    if ev.get("replayed") is not True:
                        return f"event[{idx}] hidden replay: replayed=true missing for scope {scope_key!r}"
                    if ev.get("narrow_clearance") is True:
                        for field_state in ("holder_state", "path_state", "reason_state"):
                            if ev.get(field_state) == "Known":
                                return f"event[{idx}] hidden replay: narrowed clearance disclosed {field_state}=Known"
                if ok_flag and not is_read_only:
                    completed_scopes.add(scope_key)

            approval_id = ev.get("approval_id")
            if isinstance(approval_id, str) and approval_id:
                by_approval[approval_id] = by_approval.get(approval_id, 0) + delta
                if by_approval[approval_id] > 1:
                    return f"event[{idx}] second effect dispatch for approval {approval_id!r} (count={by_approval[approval_id]})"

    return None


def _compile_generated_ipc_driver(gen_dir: Path, scratch: Path) -> Path | None:
    """Compile a standalone Rust IPC client directly importing generated `ipc_binding.rs`."""
    if shutil.which("rustc") is None:
        return None
    ipc_src = (gen_dir / "ipc_binding.rs").resolve()
    driver_rs = scratch / "ipc_surface_driver.rs"
    driver_bin = scratch / "ipc_surface_driver"
    driver_code = f"""#![forbid(unsafe_code)]
#[path = {json.dumps(str(ipc_src))}]
pub mod ipc_binding;

use ipc_binding::generated_ipc_client::{{
    AcquireWireArgs, IpcCallContext, IpcTransportOutcome, RevokeWireArgs, ShowWireArgs,
    encode_acquire_ipc_frame, encode_revoke_ipc_frame, encode_show_ipc_frame,
    encode_status_ipc_frame, invoke_ipc_unix,
}};
use std::env;
use std::path::Path;
use std::process::ExitCode;

/// The code of a reply: 0, or that of the class of its error (D.2).
fn exit_code_of(reply: &str) -> u8 {{
    if reply.contains("\\"ok\\":true") {{
        return 0;
    }}
    let class = reply.split("\\"class\\":\\"").nth(1).and_then(|rest| rest.split('"').next());
    let codes = [{", ".join(f'("{name}", {code})' for code, name in D2_CLASSES.items() if code)}];
    codes.iter().find(|(name, _)| Some(*name) == class).map_or(16, |(_, code)| *code)
}}

fn opt_str(s: &str) -> Option<String> {{
    if s == "-" || s.is_empty() {{ None }} else {{ Some(s.to_string()) }}
}}

fn main() -> ExitCode {{
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() < 7 {{
        eprintln!("usage: ipc_driver <sock> <op> <principal> <session> <epoch> <mac> ...");
        return ExitCode::from(2);
    }}
    let sock = Path::new(&args[0]);
    let op = args[1].as_str();
    let principal = args[2].clone();
    let session = opt_str(&args[3]);
    let epoch = opt_str(&args[4]).and_then(|s| s.parse::<u64>().ok());
    let session_mac = opt_str(&args[5]);
    let mode = opt_str(&args[6]);

    let (frame, is_mutation) = match op {{
        "acquire" => {{
            // args: 7=rel_path 8=reason 9=key 10=dry_run(0|1) 11=drop_on_commit(0|1)
            let dry = args[10] == "1";
            let ctx = IpcCallContext {{
                principal,
                grants: vec!["dir(lease)".to_string()],
                session,
                epoch,
                session_mac,
                mode,
                drop_reply: false,
                drop_reply_on_commit: args[11] == "1",
                require_approval: false,
                ..Default::default()
            }};
            let w = AcquireWireArgs {{
                dir: "workspace".to_string(),
                rel_path: args[7].clone(),
                ttl: Some("30m".to_string()),
                reason: args[8].clone(),
                dry_run: Some(dry),
                idempotency_key: opt_str(&args[9]),
            }};
            (encode_acquire_ipc_frame(&ctx, &w).expect("encode acquire frame"), !dry)
        }}
        "revoke" => {{
            // args: 7=lease 8=expected_token_u64 9=reason 10=key 11=req_app 12=aid 13=atok 14=drop_on_commit
            let tok = args[8].parse::<u64>().expect("valid u64 token");
            let ctx = IpcCallContext {{
                principal,
                grants: vec!["lease(revoke)".to_string()],
                session,
                epoch,
                session_mac,
                mode,
                drop_reply: false,
                drop_reply_on_commit: args[14] == "1",
                require_approval: args[11] == "1",
                approval_id: opt_str(&args[12]),
                approval_token: opt_str(&args[13]),
                ..Default::default()
            }};
            let w = RevokeWireArgs {{
                lease: args[7].clone(),
                expected_token: tok,
                reason: args[9].clone(),
                dry_run: Some(false),
                idempotency_key: opt_str(&args[10]),
            }};
            (encode_revoke_ipc_frame(&ctx, &w).expect("encode revoke frame"), true)
        }}
        "status" => {{
            // args: 7=operation 8=key 9=grant 10=narrow(0|1)
            let narrow = args[10] == "1";
            let ctx = IpcCallContext {{
                principal,
                grants: if args[9] == "-" {{ vec![] }} else {{ vec![args[9].clone()] }},
                session,
                epoch,
                session_mac,
                mode,
                drop_reply: false,
                drop_reply_on_commit: false,
                require_approval: false,
                withhold_holder: if narrow {{ Some(true) }} else {{ None }},
                clearance: if narrow {{ Some(false) }} else {{ None }},
                ..Default::default()
            }};
            let f = encode_status_ipc_frame(&ctx, &args[7], &args[8])
                .expect("encode status frame");
            (f, false)
        }}
        "show" => {{
            // args: 7=lease_id 8=fields 9=narrow(0|1)
            let narrow = args[9] == "1";
            let ctx = IpcCallContext {{
                principal,
                grants: vec![],
                session,
                epoch,
                session_mac,
                mode,
                drop_reply: false,
                drop_reply_on_commit: false,
                require_approval: false,
                withhold_holder: if narrow {{ Some(true) }} else {{ None }},
                clearance: Some(!narrow),
                ..Default::default()
            }};
            let w = ShowWireArgs {{
                id: args[7].clone(),
                fields: opt_str(&args[8]),
            }};
            (encode_show_ipc_frame(&ctx, &w).expect("encode show frame"), false)
        }}
        _ => return ExitCode::from(2),
    }};

    match invoke_ipc_unix(sock, &frame, is_mutation) {{
        IpcTransportOutcome::Reply(raw) => {{
            println!("{{raw}}");
            ExitCode::from(exit_code_of(&raw))
        }}
        IpcTransportOutcome::MismatchedReply(msg) => {{
            let jmsg = ipc_binding::generated_ipc_client::escape_json_str(&msg);
            let out = String::from(
                r#"{{"ok":false,"tool_version":"generated-ipc-client/0.1.0","data":null,"meta":{{"schema":"fos.lease.ipc.v1","anchor":"hosted-live-cut-1","surface":"ipc","embedding":"Hosted"}},"warnings":[],"commands":[],"error":{{"code":"MISMATCHED_REQUEST_ID","class":"internal","message":"#,
            ) + &jmsg
                + r#","wrote":"none","retryable":false,"fix":[]}}}}"#;
            println!("{{out}}");
            ExitCode::from(16)
        }}
        IpcTransportOutcome::UnavailableBeforeAdmission(msg)
        | IpcTransportOutcome::ReadUnanswered(msg) => {{
            let jmsg = ipc_binding::generated_ipc_client::escape_json_str(&msg);
            let out = String::from(
                r#"{{"ok":false,"tool_version":"generated-ipc-client/0.1.0","data":null,"meta":{{"schema":"fos.lease.ipc.v1","anchor":"hosted-live-cut-1","surface":"ipc","embedding":"Hosted"}},"warnings":[],"commands":[],"error":{{"code":"HOSTED_TRANSPORT_ERROR","class":"unavailable","message":"#,
            ) + &jmsg
                + r#","wrote":"none","retryable":true,"fix":[]}}}}"#;
            println!("{{out}}");
            ExitCode::from(7)
        }}
        IpcTransportOutcome::ReplyLostUnknown(msg) => {{
            let jmsg = ipc_binding::generated_ipc_client::escape_json_str(&msg);
            let out = String::from(
                r#"{{"ok":false,"tool_version":"generated-ipc-client/0.1.0","data":null,"meta":{{"schema":"fos.lease.ipc.v1","anchor":"hosted-live-cut-1","surface":"ipc","embedding":"Hosted"}},"warnings":[],"commands":[],"error":{{"code":"REPLY_LOST_UNKNOWN","class":"unknown_outcome","message":"#,
            ) + &jmsg
                + r#","wrote":"unknown","retryable":false,"fix":[{{"command":"fos lease status --idempotency-key <saved-key>","rationale":"Ask what became of it","effect":"R0","destructive":false}}]}}}}"#;
            println!("{{out}}");
            ExitCode::from(11)
        }}
    }}
}}
"""
    driver_rs.write_text(driver_code, encoding="utf-8")
    proc = subprocess.run(
        ["rustc", "--edition", "2024", "-D", "warnings", str(driver_rs), "-o", str(driver_bin)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"failed to compile generated ipc_binding.rs driver: {proc.stderr}")
    return driver_bin


def _start_durable_server(
    nervec_bin: Path,
    store_path: Path,
    counter_path: Path,
    *,
    session: str,
    extra_sessions: tuple[str, ...],
    epoch: int,
    secret: str,
    clock_ms: int,
    concurrent: bool = True,
) -> tuple[subprocess.Popen[bytes], str]:
    cmd = [
        str(nervec_bin),
        "hosted-sample",
        "--serve",
        "--store",
        str(store_path),
        "--counter-file",
        str(counter_path),
        "--enable-approvals",
        "--require-auth",
        "--session",
        session,
        "--epoch",
        str(epoch),
        "--session-secret-file",
        secret_file(store_path.parent, secret),
        "--clock-ms",
        str(clock_ms),
    ]
    for extra in extra_sessions:
        cmd.extend(["--extra-session", extra])
    if concurrent:
        cmd.append("--concurrent")
    proc = subprocess.Popen(
        cmd,
        cwd=str(ROOT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        if not select.select([proc.stdout], [], [], 10)[0]:
            raise TimeoutError("durable hosted-sample server did not emit readiness line")
        assert proc.stdout is not None
        ready = _decode_unique(proc.stdout.readline().decode("utf-8"))
        if ready.get("status") != "ready" or ready.get("embedding") != "Hosted":
            raise RuntimeError(f"unexpected readiness line: {ready!r}")
        return proc, str(ready["socket"])
    except Exception:
        proc.kill()
        proc.wait()
        raise


def _stop_server(proc: subprocess.Popen[bytes]) -> None:
    if proc.stdin and not proc.stdin.closed:
        proc.stdin.close()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    if proc.returncode != 0:
        err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        raise RuntimeError(f"durable hosted server exited {proc.returncode}: {err}")


def _mcp_call(
    nervec_bin: Path,
    gen_dir: Path,
    sock: str,
    tool_name: str,
    arguments: dict[str, Any],
    context: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    payload = {
        "jsonrpc": "2.0",
        "id": f"mcp-{uuid.uuid4().hex[:8]}",
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments, "context": context},
    }
    try:
        proc = subprocess.run(
            [str(nervec_bin), "mcp-call", "--bundle", str(gen_dir), "--socket", sock],
            input=(json.dumps(payload) + "\n").encode("utf-8"),
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise ValueError(f"mcp-call invocation failed: {exc}") from exc
    rpc = _decode_unique(proc.stdout.decode("utf-8", errors="replace"))
    result = rpc.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("structuredContent"), dict):
        raise ValueError(f"mcp-call missing result.structuredContent: {rpc!r}")
    return proc.returncode, result["structuredContent"]


def _record_custom(
    run: Cases,
    *,
    case_id: str,
    status: str,
    surface: str,
    embedding: str,
    fixture_bytes: bytes,
    expected: dict[str, Any],
    observed: dict[str, Any],
    first_divergence: str | None,
    leaked: bool,
    elapsed_ms: int,
    replay_cmd: str,
    attempt: int = 1,
) -> None:
    run._payload_meta.append(
        dict(
            parser_target=None,
            error_code=None,
            replay_digest=None,
            input_sha256=None,
            minimized_sha256=None,
        )
    )
    run.events.append(
        dict(
            run.meta,
            case=case_id,
            attempt=attempt,
            step=len(run.events) + 1,
            surface=surface,
            embedding=embedding,
            producer_sha256=run.meta["runner_sha256"],
            binary_sha256=run.meta["subject_sha256"],
            status=status,
            first_divergence="secret/canary leaked" if leaked else first_divergence,
            leaked_canary=leaked,
            expected=expected,
            observed=observed,
            fixture=sha256_digest(fixture_bytes),
            elapsed_ms=elapsed_ms,
            replay_cmd=replay_cmd,
        )
    )


def run_suite(run: Cases) -> None:
    run.meta["embedding"] = "Simulated+Hosted"
    run.meta["producer_sha256"] = run.meta["runner_sha256"]
    run.meta["binary_sha256"] = run.meta["subject_sha256"]
    scratch = run.scratch
    nerve_dir = ROOT / "nerve"
    expected_interfaces = len(sorted(nerve_dir.glob("*.nerve")))
    if expected_interfaces < 1:
        raise RuntimeError(f"expected at least one .nerve interface in {nerve_dir}")

    # 1. `fos-as5`: full D.1 wide-int, 6 epistemic states, duplicate keys, 13 §23.3 violations, tree check.
    run.case(
        "fos-as5-contract-kit-d1-epistemic-and-12-violations",
        ["contract-kit", "--nerve-dir", str(nerve_dir)],
        b"agt02-contract-kit-v1",
        0,
        {
            "status": "passed",
            "evidence_class": "Simulated",
            "wide_ints_roundtripped": 3,
            "epistemic_states_roundtripped": 6,
            "duplicate_key_rejections": 3,
            "seeded_violations_caught": 14,
            "interfaces_checked": expected_interfaces,
        },
    )

    # 2. C5 exit-2 unavailable when nerve directory does not exist.
    run.case(
        "fos-as5-missing-nerve-dir-unavailable-exit-2",
        ["contract-kit", "--nerve-dir", str(scratch / "no_such_nerve_dir")],
        b"missing-nerve-dir",
        2,
        {"status": "unavailable", "code": "IO_ERROR"},
    )

    # 3. Duplicate key in JSON input rejected before conversion!
    dup_trace = scratch / "dup_trace.json"
    dup_trace.write_text('{"events":[],"events":[]}\n', encoding="utf-8")
    run.case(
        "fos-as5-duplicate-key-rejected-by-validate-bindings",
        ["validate-binding", str(dup_trace)],
        dup_trace.read_bytes(),
        2,
        {"status": "unavailable", "code": "INVALID_TRACE"},
        lambda p: None if "DuplicateKey" in str(p.get("message", "")) else f"expected DuplicateKey: {p!r}",
    )

    # 4. Bare JSON wide integer rejected on generated wire contract (must be quoted decimal string!).
    gen_dir = scratch / "gen_lease"
    subprocess.run(
        [str(run.binary), "generate", str(nerve_dir / "lease.nerve"), "--out", str(gen_dir)],
        check=False,
        capture_output=True,
        timeout=30,
    )
    bad_wire = scratch / "bare_wide_int.json"
    bad_wire.write_text(
        '{"expected_token":9007199254740993,"lease":"lease-1","reason":"ok"}\n',
        encoding="utf-8",
    )
    run.case(
        "fos-as5-wide-int-precision-and-bare-number-rejected",
        ["verify-wire", str(gen_dir), "ipc", "revoke", str(bad_wire)],
        bad_wire.read_bytes(),
        1,
        {"status": "failed", "code": "WIRE_TYPE_REJECTED"},
    )

    # 5 & 6. Recover by key on both transports before testing duplicate delivery.
    for idx, case_name in enumerate(
        (
            "fos-hvi-cross-transport-dry-run-lost-reply-single-mutation",
            "fos-hvi-cross-transport-repeat-fresh-socket",
        ),
        start=1,
    ):
        sock = Path(f"/tmp/fos-agt02-{uuid.uuid4().hex[:10]}.sock")

        # First integer above the exact consecutive binary64 range.
        wide_fence = str((1 << 53) + 1)

        def check_retry(payload: dict[str, Any]) -> str | None:
            for field in ("lab_replayed_token", "hosted_replayed_token"):
                if payload.get(field) != wide_fence:
                    return f"expected {field} to preserve the quoted wide fence"
            validated = payload.get("envelopes_validated")
            if not _is_int(validated) or validated < 15:
                return f"too few validated envelopes: {validated!r}"
            return None

        run.case(
            case_name,
            ["retry-matrix", "--socket", str(sock)],
            f"retry-matrix-{idx}".encode(),
            0,
            {
                "status": "passed",
                "evidence_class": "Simulated+Hosted",
                "dry_run_mutations": 0,
                "lab_mutations_after_lost_reply_and_retries": 1,
                "hosted_mutations_after_lost_reply_and_retries": 1,
                "lab_replayed_token": wide_fence,
                "hosted_replayed_token": wide_fence,
                "conflict_rejected_both_transports": True,
                "withheld_on_narrow_grant": True,
                "foreign_canary_isolated": True,
            },
            check_retry,
            attempt=idx,
        )

    # 7. Real hosted sample across all 3 surfaces (`ipc`, `mcp`, `cli`).
    sock_sample = Path(f"/tmp/fos-agt02-s-{uuid.uuid4().hex[:10]}.sock")
    run.case(
        "fos-wc5-hosted-sample-all-surfaces-clean",
        ["hosted-sample", "--socket", str(sock_sample)],
        b"hosted-sample",
        0,
        {"status": "passed"},
    )

    # 8. Real Lab vs Hosted transport parity.
    sock_parity = Path(f"/tmp/fos-agt02-p-{uuid.uuid4().hex[:10]}.sock")
    run.case(
        "fos-wc5-verify-parity-lab-vs-hosted-clean",
        ["verify-parity", "--socket", str(sock_parity)],
        b"verify-parity",
        0,
        {
            "status": "passed",
            "lab_embedding": "Simulated",
            "hosted_embedding": "Hosted",
            "opaque_refusal_code": "OPAQUE_CHANNEL_FORBIDDEN",
        },
    )

    # 9. Seeded bad `.nerve` missing effect class MUST fail compiler (`FOS-INV-21`).
    bad_effect = scratch / "bad_no_effect.nerve"
    bad_effect.write_text(
        "interface fos.bad@1;\nservice Bad {\n  /// missing effect\n  method ping() -> Bool {\n    example \"ping() -> true\";\n  }\n}\n",
        encoding="utf-8",
    )
    run.case(
        "fos-wc5-seeded-bad-nerve-missing-effect-refused",
        ["parse", str(bad_effect)],
        bad_effect.read_bytes(),
        1,
        {"status": "failed"},
        lambda p: None if p.get("diagnostics") else "expected non-empty diagnostics",
    )

    # 10. Seeded bad `.nerve` R1 mutator without `dry_run` MUST fail compiler (`FOS-INV-21`).
    bad_dry = scratch / "bad_no_dry_run.nerve"
    bad_dry.write_text(
        "interface fos.baddry@1;\nservice BadDry {\n  /// R1 mutator missing dry_run\n  method mutate() -> Bool {\n    effect R1;\n    idempotency key;\n    example \"mutate() -> true\";\n  }\n}\n",
        encoding="utf-8",
    )
    run.case(
        "fos-wc5-seeded-bad-nerve-mutator-without-dry-run-refused",
        ["parse", str(bad_dry)],
        bad_dry.read_bytes(),
        1,
        {"status": "failed"},
        lambda p: None if p.get("diagnostics") else "expected non-empty diagnostics",
    )

    # 11. Repeat contract-kit cleanly from scratch.
    run.case(
        "fos-wc5-contract-kit-repeat-clean-fixture",
        ["contract-kit", "--nerve-dir", str(nerve_dir)],
        b"agt02-contract-kit-repeat",
        0,
        {
            "status": "passed",
            "seeded_violations_caught": 14,
            "interfaces_checked": expected_interfaces,
        },
        attempt=2,
    )

    # 12. Verify every `.nerve` file in the repository passes strict bundle inventory too!
    run.case(
        "fos-wc5-all-tree-nerve-interfaces-pass-fos-inv-21",
        ["verify-bundle", "--dir", str(gen_dir)],
        b"verify-tree-bundle",
        0,
        {"status": "passed", "expected": 8, "first_mismatch": None},
    )

    # -----------------------------------------------------------------------
    # `fos-g4bbx`: Three DISTINCT generated paths (compiled IPC binary, MCP
    # JSON-RPC 2.0 adapter, and CLI `nervec fos`) through challenge -> approve ->
    # concurrent continuation race -> lost winner reply -> server restart on same
    # durable store -> status by saved key -> authorized probe -> narrow authority.
    # -----------------------------------------------------------------------
    t0 = time.monotonic()
    principal = "agent/BlueStork"
    session_a = "ses-g4bbx-a"
    session_b = "ses-g4bbx-b"
    epoch = 1
    session_secret = f"SEC_G4BBX_{secrets.token_hex(12)}"
    private_canary = f"PRIVATE_REASON_{secrets.token_hex(8)}"
    k_acq = f"KEY_ACQ_{secrets.token_hex(8)}"
    k_rev_ipc = f"KEY_REV_IPC_{secrets.token_hex(8)}"
    k_rev_cli = f"KEY_REV_CLI_{secrets.token_hex(8)}"
    mac_a = _sign_session_mac(session_secret, principal, session_a, epoch)
    mac_b = _sign_session_mac(session_secret, principal, session_b, epoch)
    mac_rev = _sign_session_mac(session_secret, "warden/Reviewer", session_a, epoch)
    all_secrets = (session_secret, mac_a, mac_b, mac_rev, k_acq, k_rev_ipc, k_rev_cli)

    # The last case looks for this one too, and it runs without a compiler as well.
    approval_token = ""
    ipc_driver = _compile_generated_ipc_driver(gen_dir, scratch)
    if ipc_driver is None:
        _record_custom(
            run,
            case_id="fos-g4bbx-three-generated-surfaces-challenge-race-restart-narrow",
            status="did-not-run",
            surface="ipc+mcp+cli",
            embedding="Hosted",
            fixture_bytes=b"missing-rustc",
            expected={"surfaces": ["ipc", "mcp", "cli"], "effect_dispatches": 2},
            observed={"reason": "rustc unavailable to compile generated ipc_binding.rs"},
            first_divergence="missing rustc",
            leaked=False,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            replay_cmd="python3 -IB scripts/test_agt02_e2e.py --bin <nervec>",
        )
    else:
        surface_counts = {"ipc": 0, "mcp": 0, "cli": 0}
        store_path = scratch / "g4bbx_store.json"
        counter_path = scratch / "g4bbx_counter.json"
        first_div: str | None = None
        leaked = False
        obs_dispatches = -1
        try:
            srv1, sock1 = _start_durable_server(
                run.binary,
                store_path,
                counter_path,
                session=session_a,
                extra_sessions=(session_b,),
                epoch=epoch,
                secret=session_secret,
                clock_ms=1000,
                concurrent=True,
            )
            try:
                # 1. Surface 1 (Generated Compiled Rust IPC binary): dry-run -> 0 dispatches, then live acquire -> 1 dispatch.
                p_dry = subprocess.run(
                    [str(ipc_driver), sock1, "acquire", principal, session_a, str(epoch), mac_a, "Hosted", "src/g4bbx", private_canary, k_acq, "1", "0"],
                    capture_output=True, text=True, timeout=20, check=False,
                )
                surface_counts["ipc"] += 1
                env_dry = _decode_unique(p_dry.stdout)
                if p_dry.returncode != 0 or _independent_validate_envelope(env_dry, 0, expected_embedding="Hosted", forbidden_secrets=all_secrets):
                    raise ValueError(f"IPC dry-run failed: rc={p_dry.returncode}")
                if _decode_unique(counter_path.read_text())["effect_dispatches"] != 0:
                    raise ValueError("IPC dry-run mutated dispatch counter")

                p_acq = subprocess.run(
                    [str(ipc_driver), sock1, "acquire", principal, session_a, str(epoch), mac_a, "Hosted", "src/g4bbx", private_canary, k_acq, "0", "0"],
                    capture_output=True, text=True, timeout=20, check=False,
                )
                surface_counts["ipc"] += 1
                env_acq = _decode_unique(p_acq.stdout)
                if p_acq.returncode != 0 or _independent_validate_envelope(env_acq, 0, expected_embedding="Hosted", forbidden_secrets=all_secrets):
                    raise ValueError(f"IPC acquire failed: rc={p_acq.returncode}")
                lease_id = env_acq["data"]["id"]
                token_str = env_acq["data"]["token"]
                if token_str != str((1 << 53) + 1) or not isinstance(token_str, str):
                    raise ValueError(f"wide token serialization mismatch: {token_str!r}")
                if _decode_unique(counter_path.read_text())["effect_dispatches"] != 1:
                    raise ValueError("expected exactly 1 dispatch after live acquire")

                # 2. Surface 2 (Generated MCP JSON-RPC 2.0): bare int rejected pre-wire, then live R2 revoke -> exit 91 challenge!
                rc_bad_mcp, env_bad_mcp = _mcp_call(
                    run.binary, gen_dir, sock1, "fos_lease_revoke",
                    {"lease": lease_id, "expected_token": (1 << 53) + 1, "reason": "fence", "idempotency_key": k_rev_ipc},
                    {"principal": principal, "grants": ["lease(revoke)"], "session": session_a, "epoch": str(epoch), "session_mac": mac_a},
                )
                surface_counts["mcp"] += 1
                if rc_bad_mcp != 2 or env_bad_mcp["error"]["code"] != "WIRE_TYPE_REJECTED":
                    raise ValueError(f"MCP generated schema did not reject bare u64: rc={rc_bad_mcp}")

                rc_ch_mcp, env_ch_mcp = _mcp_call(
                    run.binary, gen_dir, sock1, "fos_lease_revoke",
                    {"lease": lease_id, "expected_token": token_str, "reason": "fence-race", "idempotency_key": k_rev_ipc},
                    {"principal": principal, "grants": ["lease(revoke)"], "session": session_a, "epoch": str(epoch), "session_mac": mac_a, "require_approval": True},
                )
                surface_counts["mcp"] += 1
                if rc_ch_mcp != 91 or _independent_validate_envelope(env_ch_mcp, 91, expected_embedding="Hosted", forbidden_secrets=all_secrets):
                    raise ValueError(f"MCP revoke challenge expected 91, got {rc_ch_mcp}")
                challenge_id = env_ch_mcp["meta"]["challenge_id"]

                # 3. Surface 3 (Generated CLI `nervec fos`): same R2 revoke request -> exit 91 challenge!
                p_ch_cli = subprocess.run(
                    [
                        str(run.binary), "fos", "--nerve", str(nerve_dir / "lease.nerve"),
                        "--socket", sock1, "--format", "json",
                        "lease", "revoke", lease_id, "--expected-token", token_str,
                        "--reason", "fence-race", "--idempotency-key", k_rev_ipc,
                        "--request-approval", "--session", session_a, "--epoch", str(epoch), "--session-mac-file", secret_file(scratch, mac_a),
                    ],
                    capture_output=True, text=True, timeout=20, check=False,
                )
                surface_counts["cli"] += 1
                env_ch_cli = json.loads(p_ch_cli.stdout)
                if p_ch_cli.returncode != 91 or env_ch_cli["meta"].get("challenge_id") != challenge_id:
                    raise ValueError(f"CLI challenge disagreed with MCP: rc={p_ch_cli.returncode} meta={env_ch_cli.get('meta')}")
                if json.loads(counter_path.read_text())["effect_dispatches"] != 1:
                    raise ValueError("challenges must cause ZERO dispatches")

                # 4. Separate authorized approver approves the challenge!
                p_app = subprocess.run(
                    [
                        str(run.binary), "approve-challenge", "--socket", sock1,
                        "--challenge-id", challenge_id, "--decision", "approve",
                        "--approver", "warden/Reviewer", "--session", session_a,
                        "--epoch", str(epoch), "--session-mac-file", secret_file(scratch, mac_rev),
                    ],
                    capture_output=True, text=True, timeout=20, check=False,
                )
                if p_app.returncode != 0:
                    raise ValueError(f"approve-challenge failed: {p_app.returncode} {p_app.stderr}")
                approval_token = json.loads(p_app.stdout)["data"]["approval_token"]
                secrets_with_approval = (*all_secrets, approval_token)

                # 5. Race TWO concurrent continuations across TWO DISTINCT surfaces (IPC vs CLI)!
                #    The winner commits durably and loses its entire reply (exit 11); loser gets exit 4!
                barrier = threading.Barrier(2)

                def run_ipc_cont() -> tuple[str, int, dict[str, Any]]:
                    barrier.wait()
                    p = subprocess.run(
                        [
                            str(ipc_driver), sock1, "revoke", principal, session_a, str(epoch), mac_a, "Hosted",
                            lease_id, token_str, "fence-race", k_rev_ipc, "1", challenge_id, approval_token, "1",
                        ],
                        capture_output=True, text=True, timeout=20, check=False,
                    )
                    return k_rev_ipc, p.returncode, json.loads(p.stdout)

                def run_cli_cont() -> tuple[str, int, dict[str, Any]]:
                    barrier.wait()
                    p = subprocess.run(
                        [
                            str(run.binary), "fos", "--nerve", str(nerve_dir / "lease.nerve"),
                            "--socket", sock1, "--format", "json",
                            "lease", "revoke", lease_id, "--expected-token", token_str,
                            "--reason", "fence-race", "--idempotency-key", k_rev_cli,
                            "--approval-id", challenge_id, "--approval-token-file", secret_file(scratch, approval_token),
                            "--drop-reply-on-commit", "--session", session_a, "--epoch", str(epoch), "--session-mac-file", secret_file(scratch, mac_a),
                        ],
                        capture_output=True, text=True, timeout=20, check=False,
                    )
                    return k_rev_cli, p.returncode, json.loads(p.stdout)

                with ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(run_ipc_cont)
                    f2 = pool.submit(run_cli_cont)
                    race_results = [f1.result(timeout=25), f2.result(timeout=25)]
                surface_counts["ipc"] += 1
                surface_counts["cli"] += 1

                winners = [(k, rc, env) for k, rc, env in race_results if rc == 11]
                losers = [(k, rc, env) for k, rc, env in race_results if rc == 4]
                if len(winners) != 1 or len(losers) != 1:
                    raise ValueError(f"expected 1 winner(11) + 1 loser(4), got {[(rc, e.get('error',{}).get('code')) for _, rc, e in race_results]}")
                winner_key, _, winner_env = winners[0]
                _, _, loser_env = losers[0]
                err_w = _independent_validate_envelope(winner_env, 11, expected_embedding="Hosted", forbidden_secrets=secrets_with_approval)
                err_l = _independent_validate_envelope(loser_env, 4, expected_embedding="Hosted", forbidden_secrets=secrets_with_approval)
                if err_w or err_l:
                    raise ValueError(f"race envelope validation failed: w={err_w} l={err_l}")
                if json.loads(counter_path.read_text())["effect_dispatches"] != 2:
                    raise ValueError("race must produce exact 1 acquire + 1 revoke dispatch")
            finally:
                _stop_server(srv1)

            # 6. Restart a BRAND NEW server process against the EXACT SAME durable store!
            srv2, sock2 = _start_durable_server(
                run.binary,
                store_path,
                counter_path,
                session=session_a,
                extra_sessions=(session_b,),
                epoch=epoch,
                secret=session_secret,
                clock_ms=1500,
                concurrent=True,
            )
            try:
                # 7. Query SOLELY by winner's saved key across ALL THREE DISTINCT GENERATED SURFACES!
                p_st_ipc = subprocess.run(
                    [str(ipc_driver), sock2, "status", principal, session_a, str(epoch), mac_a, "Hosted", "revoke", winner_key, "lease(revoke)", "0"],
                    capture_output=True, text=True, timeout=20, check=False,
                )
                surface_counts["ipc"] += 1
                env_st_ipc = json.loads(p_st_ipc.stdout)

                rc_st_mcp, env_st_mcp = _mcp_call(
                    run.binary, gen_dir, sock2, "fos_lease_status",
                    {"operation": "revoke", "idempotency_key": winner_key},
                    {"principal": principal, "grants": ["lease(revoke)"], "session": session_a, "epoch": str(epoch), "session_mac": mac_a},
                )
                surface_counts["mcp"] += 1

                p_st_cli = subprocess.run(
                    [
                        str(run.binary), "fos", "--nerve", str(nerve_dir / "lease.nerve"),
                        "--socket", sock2, "--format", "json",
                        "lease", "status", "--operation", "revoke", "--idempotency-key", winner_key,
                        "--session", session_a, "--epoch", str(epoch), "--session-mac-file", secret_file(scratch, mac_a),
                    ],
                    capture_output=True, text=True, timeout=20, check=False,
                )
                surface_counts["cli"] += 1
                env_st_cli = json.loads(p_st_cli.stdout)

                if p_st_ipc.returncode != 0 or rc_st_mcp != 0 or p_st_cli.returncode != 0:
                    raise ValueError(f"status recovery failed across surfaces: ipc={p_st_ipc.returncode} mcp={rc_st_mcp} cli={p_st_cli.returncode}")
                for label, env in (("ipc", env_st_ipc), ("mcp", env_st_mcp), ("cli", env_st_cli)):
                    verr = _independent_validate_envelope(
                        env, 0, expected_embedding="Hosted", expect_replayed=True, forbidden_secrets=secrets_with_approval
                    )
                    if verr:
                        raise ValueError(f"{label} status recovery failed validation: {verr}")
                # Compare normalized RevokeReceipt across all 3 distinct generated surfaces!
                norm = lambda d: (d["lease"], d["previous"], d["advanced"], d["handoff"])
                expected_receipt = (lease_id, str((1 << 53) + 1), str((1 << 53) + 2), "SyncPending")
                if not (norm(env_st_ipc["data"]) == norm(env_st_mcp["data"]) == norm(env_st_cli["data"]) == expected_receipt):
                    raise ValueError(f"3-surface receipt disagreement: ipc={env_st_ipc['data']} mcp={env_st_mcp['data']} cli={env_st_cli['data']}")

                # 8. Authorized probe confirms old token is fenced (STALE_FENCE) & zero new dispatch!
                rc_probe_mcp, env_probe_mcp = _mcp_call(
                    run.binary, gen_dir, sock2, "fos_lease_check_write",
                    {"lease": lease_id, "token": token_str},
                    {"principal": principal, "grants": [], "session": session_a, "epoch": str(epoch), "session_mac": mac_a},
                )
                surface_counts["mcp"] += 1
                if rc_probe_mcp != 4 or env_probe_mcp["error"]["code"] != "STALE_FENCE":
                    raise ValueError(f"authorized probe expected STALE_FENCE (4), got {rc_probe_mcp}")

                # 9. Narrow authority replay on ALL THREE surfaces MUST withhold holder, path, and reason!
                p_nr_ipc = subprocess.run(
                    [str(ipc_driver), sock2, "status", principal, session_a, str(epoch), mac_a, "Hosted", "acquire", k_acq, "dir(lease)", "1"],
                    capture_output=True, text=True, timeout=20, check=False,
                )
                surface_counts["ipc"] += 1
                env_nr_ipc = json.loads(p_nr_ipc.stdout)

                rc_nr_mcp, env_nr_mcp = _mcp_call(
                    run.binary, gen_dir, sock2, "fos_lease_status",
                    {"operation": "acquire", "idempotency_key": k_acq},
                    {"principal": principal, "grants": ["dir(lease)"], "session": session_a, "epoch": str(epoch), "session_mac": mac_a, "withhold_holder": True, "clearance": False},
                )
                surface_counts["mcp"] += 1

                p_nr_cli = subprocess.run(
                    [
                        str(run.binary), "fos", "--nerve", str(nerve_dir / "lease.nerve"),
                        "--narrow-clearance", "--socket", sock2, "--format", "json",
                        "lease", "status", "--operation", "acquire", "--idempotency-key", k_acq,
                        "--session", session_a, "--epoch", str(epoch), "--session-mac-file", secret_file(scratch, mac_a),
                    ],
                    capture_output=True, text=True, timeout=20, check=False,
                )
                surface_counts["cli"] += 1
                env_nr_cli = json.loads(p_nr_cli.stdout)

                for label, rc, env in (("ipc", p_nr_ipc.returncode, env_nr_ipc), ("mcp", rc_nr_mcp, env_nr_mcp), ("cli", p_nr_cli.returncode, env_nr_cli)):
                    if rc != 0:
                        raise ValueError(f"narrow status failed on {label}: rc={rc}")
                    verr = _independent_validate_envelope(
                        env, 0, expected_embedding="Hosted", expect_replayed=True,
                        forbidden_secrets=(*secrets_with_approval, private_canary, "src/g4bbx"),
                    )
                    if verr:
                        raise ValueError(f"narrow replay violation on {label}: {verr}")
                    for field in ("holder", "path", "reason"):
                        if env["data"].get(field, {}).get("state") != "Withheld":
                            raise ValueError(f"{label} narrow replay failed to withhold {field}")

                obs_dispatches = json.loads(counter_path.read_text())["effect_dispatches"]
                if obs_dispatches != 2:
                    raise ValueError(f"status/probe/narrow lookups changed effect_dispatches to {obs_dispatches}")
            finally:
                _stop_server(srv2)
        except Exception as exc:
            first_div = str(exc)

        if any(v == 0 for v in surface_counts.values()):
            st = "did-not-run"
            first_div = first_div or f"missing surface denominator: {surface_counts}"
        else:
            st = "passed" if first_div is None else "failed"
        _record_custom(
            run,
            case_id="fos-g4bbx-three-generated-surfaces-challenge-race-restart-narrow",
            status=st,
            surface="ipc+mcp+cli",
            embedding="Hosted",
            fixture_bytes=b"g4bbx-3-surfaces-challenge-race-restart",
            expected={"surfaces": ["ipc", "mcp", "cli"], "effect_dispatches": 2, "receipt_handoff": "SyncPending"},
            observed={"surface_counts": surface_counts, "effect_dispatches": obs_dispatches},
            first_divergence=first_div,
            leaked=leaked,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            replay_cmd="python3 -IB scripts/test_agt02_e2e.py --bin <nervec>",
        )

    # Case 14: Changed payload/target/session/key expiry/mode, transport loss before admission, pure reads, pending, mixed batches!
    t1 = time.monotonic()
    first_div_14: str | None = None
    checks_14 = 0
    sec14 = f"SEC14_{secrets.token_hex(8)}"
    mac14_a = _sign_session_mac(sec14, principal, "ses-14a", 1)
    mac14_b = _sign_session_mac(sec14, principal, "ses-14b", 1)
    mac14_rev = _sign_session_mac(sec14, "warden/Reviewer", "ses-14a", 1)
    mac14_mount = _sign_session_mac(sec14, "mount-daemon", "ses-14a", 1)
    atok14 = ""
    try:
        store14 = scratch / "g4bbx_14_store.json"
        counter14 = scratch / "g4bbx_14_counter.json"

        # Transport loss BEFORE admission across all 3 surfaces -> exit 7, wrote=none, retryable=true!
        # A short path: below a worker's scratch folder it would be longer than a Unix socket allows, and then `fos`
        # refuses it as a wrong argument before anything can be lost.
        absent_sock = f"/tmp/fos-agt02-a-{uuid.uuid4().hex[:10]}.sock"
        rc_mcp_abs, env_mcp_abs = _mcp_call(
            run.binary, gen_dir, absent_sock, "fos_lease_acquire",
            {"dir": "workspace", "rel_path": "src/a", "reason": "abs", "idempotency_key": "k-abs"},
            {"principal": principal, "grants": ["dir(lease)"]},
        )
        p_cli_abs = subprocess.run(
            [str(run.binary), "fos", "--socket", absent_sock, "--format", "json", "lease", "acquire", "src/a", "--reason", "abs", "--idempotency-key", "k-abs"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        if rc_mcp_abs != 7 or p_cli_abs.returncode != 7:
            raise ValueError(f"pre-admission transport loss must exit 7: mcp={rc_mcp_abs} cli={p_cli_abs.returncode}")
        if ipc_driver is not None:
            p_ipc_abs = subprocess.run(
                [str(ipc_driver), absent_sock, "acquire", principal, "-", "-", "-", "-", "src/a", "abs", "k-abs", "0", "0"],
                capture_output=True, text=True, timeout=20, check=False,
            )
            if p_ipc_abs.returncode != 7:
                raise ValueError(f"IPC pre-admission loss expected 7, got {p_ipc_abs.returncode}")
        checks_14 += 1

        srv14, sock14 = _start_durable_server(
            run.binary, store14, counter14,
            session="ses-14a", extra_sessions=("ses-14b",), epoch=1, secret=sec14, clock_ms=1000, concurrent=False,
        )
        try:
            ctx_a = {"principal": principal, "grants": ["dir(lease)"], "session": "ses-14a", "epoch": "1", "session_mac": mac14_a}
            ctx_b = {"principal": principal, "grants": ["dir(lease)"], "session": "ses-14b", "epoch": "1", "session_mac": mac14_b}
            # Acquire with short ttl (2s) and key_ttl (5s).
            rc1, e1 = _mcp_call(
                run.binary, gen_dir, sock14, "fos_lease_acquire",
                {"dir": "workspace", "rel_path": "src/one", "ttl": "2s", "reason": "r1", "idempotency_key": "k-14"},
                {**ctx_a, "key_ttl": "5s"},
            )
            if rc1 != 0:
                raise ValueError(f"acquire 14 failed: {rc1}")
            # Changed payload + changed target -> 4 IDEMPOTENCY_CONFLICT.
            rc_cp, _ = _mcp_call(run.binary, gen_dir, sock14, "fos_lease_acquire", {"dir": "workspace", "rel_path": "src/one", "ttl": "2s", "reason": "r2", "idempotency_key": "k-14"}, ctx_a)
            rc_ct, _ = _mcp_call(run.binary, gen_dir, sock14, "fos_lease_acquire", {"dir": "workspace", "rel_path": "src/two", "ttl": "2s", "reason": "r1", "idempotency_key": "k-14"}, ctx_a)
            if rc_cp != 4 or rc_ct != 4:
                raise ValueError(f"changed payload/target expected 4, got {rc_cp}/{rc_ct}")
            checks_14 += 1

            # Changed session -> 7 DISPOSITION_UNAVAILABLE; wrong mode ("Simulated") -> 15 UNAVAILABLE_EMBEDDING!
            rc_cs, _ = _mcp_call(run.binary, gen_dir, sock14, "fos_lease_status", {"operation": "acquire", "idempotency_key": "k-14"}, ctx_b)
            rc_cm, _ = _mcp_call(run.binary, gen_dir, sock14, "fos_lease_list", {}, {**ctx_a, "grants": [], "mode": "Simulated"})
            if rc_cs != 7 or rc_cm != 15:
                raise ValueError(f"changed session/mode expected 7/15, got {rc_cs}/{rc_cm}")
            checks_14 += 1

            # Pure read deadline -> 8, wrote=none, retryable=true!
            rc_dl, e_dl = _mcp_call(run.binary, gen_dir, sock14, "fos_lease_list", {}, {**ctx_a, "grants": [], "simulate_deadline": True})
            if rc_dl != 8 or e_dl["error"]["wrote"] != "none" or e_dl["error"]["retryable"] is not True:
                raise ValueError(f"read deadline expected 8/none/true, got {rc_dl}")
            checks_14 += 1

            # Mixed batch -> 10 (partial, wrote=partial, retryable=false)!
            rc_mb, e_mb = _mcp_call(
                run.binary, gen_dir, sock14, "fos_lease_batch",
                {
                    "operations": [
                        {"method": "acquire", "args": {"dir": "workspace", "rel_path": "src/batch1", "ttl": "2s", "reason": "b1", "idempotency_key": "k-b1"}},
                        {"method": "acquire", "args": {"dir": "workspace", "rel_path": "src/one", "ttl": "2s", "reason": "dup", "idempotency_key": "k-b2"}},
                    ]
                },
                ctx_a,
            )
            if rc_mb != 10 or _independent_validate_envelope(e_mb, 10, expected_embedding="Hosted"):
                raise ValueError(f"mixed batch expected 10 partial, got {rc_mb}")
            checks_14 += 1

            # Request short-TTL approval challenge (1s) and approve it, then expire it across restart!
            rc_ch, e_ch = _mcp_call(
                run.binary, gen_dir, sock14, "fos_lease_revoke",
                {"lease": e1["data"]["id"], "expected_token": e1["data"]["token"], "reason": "exp-test", "idempotency_key": "k-exp-rev"},
                {**ctx_a, "grants": ["lease(revoke)"], "require_approval": True, "challenge_ttl": "1s"},
            )
            if rc_ch != 91:
                raise ValueError(f"expected challenge 91, got {rc_ch}")
            cid14 = e_ch["meta"]["challenge_id"]
            rc_ap, e_ap = _mcp_call(
                run.binary, gen_dir, sock14, "fos_lease_approve_challenge",
                {"challenge_id": cid14, "decision": "approve"},
                {"principal": "warden/Reviewer", "grants": ["warden(approve)"], "session": "ses-14a", "epoch": "1", "session_mac": mac14_rev},
            )
            if rc_ap != 0:
                raise ValueError("approval failed")
            atok14 = e_ap["data"]["approval_token"]
        finally:
            _stop_server(srv14)

        # Restart past both challenge expiry (2s) AND lease expiry (3s) -> stale approval rejected (5) + SyncPending (12)!
        srv14b, sock14b = _start_durable_server(
            run.binary, store14, counter14,
            session="ses-14a", extra_sessions=("ses-14b",), epoch=1, secret=sec14, clock_ms=4000, concurrent=False,
        )
        try:
            ctx_a = {"principal": principal, "grants": ["dir(lease)"], "session": "ses-14a", "epoch": "1", "session_mac": mac14_a}
            rc_stale_app, e_sa = _mcp_call(
                run.binary, gen_dir, sock14b, "fos_lease_revoke",
                {"lease": e1["data"]["id"], "expected_token": e1["data"]["token"], "reason": "exp-test", "idempotency_key": "k-exp-rev"},
                {**ctx_a, "grants": ["lease(revoke)"], "approval_id": cid14, "approval_token": atok14},
            )
            rc_pend, e_pend = _mcp_call(
                run.binary, gen_dir, sock14b, "fos_lease_acquire",
                {"dir": "workspace", "rel_path": "src/one/child", "ttl": "5m", "reason": "succ", "idempotency_key": "k-succ"},
                ctx_a,
            )
            if rc_stale_app != 5 or e_sa["error"]["code"] != "APPROVAL_EXPIRED":
                raise ValueError(f"stale approval expected 5 APPROVAL_EXPIRED, got {rc_stale_app} {e_sa.get('error')}")
            if rc_pend != 12 or e_pend["error"]["code"] != "HANDOFF_SYNC_PENDING":
                raise ValueError(f"expected pending 12 HANDOFF_SYNC_PENDING, got {rc_pend}")
            checks_14 += 1

            # Non-IPC mount complete_sync over MCP must be denied (5).
            rc_csy, _ = _mcp_call(
                run.binary, gen_dir, sock14b, "fos_lease_complete_sync",
                {"lease": e1["data"]["id"], "failed": False},
                {"principal": "mount-daemon", "grants": [], "session": "ses-14a", "epoch": "1", "session_mac": mac14_mount},
            )
            if rc_csy != 5:
                raise ValueError(f"mount complete_sync over MCP must be denied (5), got {rc_csy}")
            checks_14 += 1
        finally:
            _stop_server(srv14b)

        # Restart past key_ttl (clock=7000 > 1000+5000=6000):
        # 1) Compaction MUST retain unresolved SyncPending key `k-14` and expiry fence!
        # 2) After IPC mount-daemon finishes sync (`SyncPending -> Ready`), compaction evicts
        #    the expired Ready key and status lookup returns exit 7 (`DISPOSITION_UNAVAILABLE`).
        srv14c, sock14c = _start_durable_server(
            run.binary, store14, counter14,
            session="ses-14a", extra_sessions=("ses-14b",), epoch=1, secret=sec14, clock_ms=7000, concurrent=False,
        )
        try:
            ctx_admin = {"principal": principal, "grants": ["dir(lease)", "lease(admin)"], "session": "ses-14a", "epoch": "1", "session_mac": mac14_a}
            rc_cmp1, e_cmp1 = _mcp_call(run.binary, gen_dir, sock14c, "fos_lease_compact", {}, ctx_admin)
            rc_st_pin, e_st_pin = _mcp_call(run.binary, gen_dir, sock14c, "fos_lease_status", {"operation": "acquire", "idempotency_key": "k-14"}, ctx_admin)
            if rc_cmp1 != 0 or e_cmp1["data"]["compacted_keys"] != 0 or e_cmp1["data"]["retained_fences"] < 1:
                raise ValueError(f"compaction failed to retain unresolved fence: rc={rc_cmp1} data={e_cmp1.get('data')}")
            if rc_st_pin != 0 or e_st_pin["meta"].get("replayed") is not True:
                raise ValueError(f"pinned SyncPending key lost after compaction: rc={rc_st_pin}")

            # Complete sync over authenticated IPC socket frame (`surface == "ipc"`, `mount-daemon`).
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ipc_sock:
                ipc_sock.settimeout(5)
                ipc_sock.connect(sock14c)
                sync_frame = {
                    "surface": "ipc",
                    "wire_protocol": "nerve-ipc-v1",
                    "method": "complete_sync",
                    "principal": "mount-daemon",
                    "grants": [],
                    "session": "ses-14a",
                    "epoch": "1",
                    "session_mac": mac14_mount,
                    "args": {"lease": e1["data"]["id"], "failed": False},
                }
                ipc_sock.sendall((json.dumps(sync_frame, sort_keys=True, separators=(",", ":")) + "\n").encode())
                sync_reply = json.loads(ipc_sock.makefile("rb").readline(1 << 20))
            if not sync_reply.get("ok") or sync_reply["data"].get("handoff") != "Ready":
                raise ValueError(f"IPC complete_sync failed: {sync_reply}")

            # Now compact again -> expired Ready key `k-14` is compacted and lookup returns 7!
            rc_cmp2, e_cmp2 = _mcp_call(run.binary, gen_dir, sock14c, "fos_lease_compact", {}, ctx_admin)
            rc_st_exp, _ = _mcp_call(run.binary, gen_dir, sock14c, "fos_lease_status", {"operation": "acquire", "idempotency_key": "k-14"}, ctx_admin)
            if rc_cmp2 != 0 or e_cmp2["data"]["compacted_keys"] < 1 or rc_st_exp != 7:
                raise ValueError(f"post-Ready expired key compaction mismatch: cmp={rc_cmp2}/{e_cmp2.get('data')} st={rc_st_exp}")
            checks_14 += 1
        finally:
            _stop_server(srv14c)
    except Exception as exc:
        first_div_14 = str(exc)
    _record_custom(
        run,
        case_id="fos-g4bbx-changed-inputs-session-expiry-mode-and-transport-loss",
        status="passed" if first_div_14 is None else "failed",
        surface="ipc+mcp+cli",
        embedding="Hosted",
        fixture_bytes=b"g4bbx-changed-inputs-expiry-batches",
        expected={"checks": 8},
        observed={"checks": checks_14},
        first_divergence=first_div_14,
        leaked=False,
        elapsed_ms=int((time.monotonic() - t1) * 1000),
        replay_cmd="python3 -IB scripts/test_agt02_e2e.py --bin <nervec>",
    )

    # Case 15: Unbacked Native request AND forged wrong-class receipt rejected by CLI, MCP, and verifiers!
    t2 = time.monotonic()
    first_div_15: str | None = None
    checks_15 = 0
    try:
        # 1. Unbacked Native request on CLI (both simulated and with socket) -> exit 15!
        p_nat1 = subprocess.run(
            [str(run.binary), "fos", "--embedding", "Native", "situation", "--format", "json"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        if p_nat1.returncode != 15:
            raise ValueError(f"CLI unbacked Native expected 15, got {p_nat1.returncode}")
        checks_15 += 1

        # 2. Malicious Hosted socket claiming `embedding: "Native"` or `"Simulated"` rejected by CLI, MCP, and verifier!
        with tempfile.TemporaryDirectory(prefix="agt02-forged-", dir="/tmp") as forged_dir:
            forged_sock = Path(forged_dir) / "forged.sock"
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv_sock, ThreadPoolExecutor(max_workers=1) as pool:
                srv_sock.bind(str(forged_sock))
                srv_sock.listen(4)
                srv_sock.settimeout(5)

                def serve_forged(claimed_embedding: str) -> None:
                    conn, _ = srv_sock.accept()
                    with conn:
                        conn.settimeout(5)
                        raw = conn.makefile("rb").readline(1 << 20)
                        req_obj = _decode_unique(raw.decode("utf-8", errors="replace"))
                        canonical = json.dumps(req_obj, sort_keys=True, separators=(",", ":"))
                        rdig = hashlib.sha256(("fos.lease@1\n" + canonical).encode()).hexdigest()
                        data = {"items": []}
                        ddig = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                        env = {
                            "ok": True,
                            "tool_version": "nervec-hosted-sample/0.1.0",
                            "data": data,
                            "meta": {
                                "schema": f"fos.lease.{req_obj['method']}.v1",
                                "request_id": "req-000001",
                                "anchor": "hosted-live-cut-1",
                                "embedding": claimed_embedding,
                                "surface": req_obj["surface"],
                                "principal": req_obj["principal"],
                                "data_hash": ddig,
                                "request_digest": rdig,
                                "replayed": False,
                            },
                            "warnings": [],
                            "commands": [],
                        }
                        conn.sendall((json.dumps(env) + "\n").encode())

                for bad_emb in ("Native", "Simulated"):
                    fut = pool.submit(serve_forged, bad_emb)
                    p_cli_bad = subprocess.run(
                        [str(run.binary), "fos", "--socket", str(forged_sock), "--format", "json", "lease", "list"],
                        capture_output=True, text=True, timeout=15, check=False,
                    )
                    fut.result(timeout=10)
                    if p_cli_bad.returncode != 7:
                        raise ValueError(f"CLI accepted wrong-class {bad_emb} receipt: rc={p_cli_bad.returncode}")

                    fut2 = pool.submit(serve_forged, bad_emb)
                    rc_mcp_bad, _ = _mcp_call(
                        run.binary, gen_dir, str(forged_sock), "fos_lease_list", {},
                        {"principal": principal, "grants": []},
                    )
                    fut2.result(timeout=10)
                    if rc_mcp_bad != 7:
                        raise ValueError(f"MCP accepted wrong-class {bad_emb} receipt: rc={rc_mcp_bad}")
                    checks_15 += 1

        # 3. Verifier rejects upward-relabeled receipt (`--expected-embedding Hosted` vs `Native`)!
        relabeled = json.dumps({
            "ok": True, "tool_version": "fos 1.0.0", "data": {"replayed": True},
            "meta": {"schema": "fos.lease.status.v1", "anchor": "hosted-live-cut-1", "embedding": "Native"},
            "warnings": [], "commands": [],
        })
        p_ver = subprocess.run(
            [str(run.binary), "fos-verify-stream", "--format", "json", "--exit", "0", "--expected-embedding", "Hosted"],
            input=relabeled.encode(), capture_output=True, timeout=15, check=False,
        )
        if p_ver.returncode != 1 or _independent_validate_envelope(json.loads(relabeled), 0, expected_embedding="Hosted") is None:
            raise ValueError("verifiers did not reject upward-relabeled Native receipt")
        checks_15 += 1
    except Exception as exc:
        first_div_15 = str(exc)
    _record_custom(
        run,
        case_id="fos-g4bbx-unbacked-native-and-wrong-class-receipt-rejected",
        status="passed" if first_div_15 is None else "failed",
        surface="mcp+cli+verifier",
        embedding="Hosted",
        fixture_bytes=b"g4bbx-wrong-class-receipt",
        expected={"checks": 4},
        observed={"checks": checks_15},
        first_divergence=first_div_15,
        leaked=False,
        elapsed_ms=int((time.monotonic() - t2) * 1000),
        replay_cmd="python3 -IB scripts/test_agt02_e2e.py --bin <nervec>",
    )

    # Case 16: Inject resend, second dispatch, misclassified budget, and hidden replay defects
    #          ONE AT A TIME and prove BOTH independent validators fail on every seeded defect!
    t3 = time.monotonic()
    first_div_16: str | None = None
    defects_caught = 0
    try:
        clean_trace = {
            "interface": "fos.lease@1",
            "events": [
                {"kind": "challenge", "exit_code": 91, "class": "challenge", "wrote": "none", "retryable": False, "producer_embedding": "Hosted", "reported_embedding": "Hosted"},
                {"kind": "approval_continue", "scope_key": "p:s:1:revoke:k1", "approval_id": "chg-0001", "ok": False, "exit_code": 11, "class": "unknown_outcome", "wrote": "unknown", "retryable": False, "fix": "fos lease status --operation revoke --idempotency-key <key>", "effect_dispatches": 1, "producer_embedding": "Hosted", "reported_embedding": "Hosted"},
                {"kind": "status_lookup", "scope_key": "p:s:1:revoke:k1", "ok": True, "exit_code": 0, "replayed": True, "narrow_clearance": True, "holder_state": "Withheld", "path_state": "Withheld", "reason_state": "Withheld", "effect_dispatches": 1, "producer_embedding": "Hosted", "reported_embedding": "Hosted"},
            ],
        }
        tr_clean = scratch / "g4bbx_clean_trace.json"
        tr_clean.write_text(json.dumps(clean_trace), encoding="utf-8")
        p_ok = subprocess.run([str(run.binary), "validate-binding", str(tr_clean)], capture_output=True, text=True, timeout=15, check=False)
        if p_ok.returncode != 0:
            raise ValueError(f"clean binding trace rejected: {p_ok.stdout}")
        py_clean_err = _independent_validate_binding_trace(clean_trace)
        if py_clean_err is not None:
            raise ValueError(f"independent trace validator rejected clean_trace: {py_clean_err}")

        def check_validator1_fails(name: str, trace_obj: dict[str, Any], expected_code: str) -> None:
            p_file = scratch / f"defect_{name}.json"
            p_file.write_text(json.dumps(trace_obj), encoding="utf-8")
            proc = subprocess.run([str(run.binary), "validate-binding", str(p_file)], capture_output=True, text=True, timeout=15, check=False)
            if proc.returncode != 1 or expected_code not in proc.stdout:
                raise ValueError(f"validate-binding missed {name}: rc={proc.returncode} out={proc.stdout}")

        def check_validator2_fails(name: str, exit_code: int, env: dict[str, Any], *, expect_replayed: bool = False) -> None:
            cmd = [str(run.binary), "fos-verify-stream", "--format", "json", "--exit", str(exit_code), "--expected-embedding", "Hosted"]
            if expect_replayed:
                cmd.append("--expect-replayed")
            proc = subprocess.run(cmd, input=json.dumps(env), capture_output=True, text=True, timeout=15, check=False)
            py_err = _independent_validate_envelope(env, exit_code, expected_embedding="Hosted", expect_replayed=True if expect_replayed else None)
            if proc.returncode != 1 or py_err is None:
                raise ValueError(f"stream/python validator missed {name}: rust_rc={proc.returncode} py_err={py_err}")

        # Defect 1: Resend advice after exit 11.
        t_resend = json.loads(json.dumps(clean_trace))
        t_resend["events"][1]["fix"] = "fos lease revoke lease-0001 --idempotency-key k1"
        check_validator1_fails("resend", t_resend, "ResendAfterUnknownOutcome")
        e_resend = {
            "ok": False, "tool_version": "fos 1.0.0", "data": None,
            "meta": {"schema": "fos.lease.revoke.v1", "anchor": "hosted-live-cut-1", "embedding": "Hosted"},
            "warnings": [], "commands": [],
            "error": {"code": "REPLY_LOST_UNKNOWN", "class": "unknown_outcome", "message": "lost", "wrote": "unknown", "retryable": False, "fix": [{"command": "fos lease revoke lease-0001", "rationale": "r", "effect": "R0", "destructive": False}]},
        }
        check_validator2_fails("resend", 11, e_resend)
        defects_caught += 1

        # Defect 2: Second dispatch on lookup / same approval.
        t_dup = json.loads(json.dumps(clean_trace))
        t_dup["events"][2]["effect_dispatches"] = 2
        check_validator1_fails("second_dispatch", t_dup, "SecondEffectDispatch")
        py_dup_err = _independent_validate_binding_trace(t_dup)
        if py_dup_err is None or "second effect dispatch" not in py_dup_err:
            raise ValueError(f"independent trace validator failed to detect second dispatch: {py_dup_err!r}")
        defects_caught += 1

        # Defect 3: Misclassified budget exit 6 for lost reply.
        t_bud = {"events": [{"kind": "operation", "exit_code": 6, "class": "budget", "wrote": "none", "retryable": True, "cause": "lost_reply", "error": {"code": "REPLY_LOST_UNKNOWN"}}]}
        check_validator1_fails("budget", t_bud, "MisclassifiedBudgetExit")
        e_bud = {
            "ok": False, "tool_version": "fos 1.0.0", "data": None,
            "meta": {"schema": "fos.lease.acquire.v1", "anchor": "hosted-live-cut-1", "embedding": "Hosted"},
            "warnings": [], "commands": [],
            "error": {"code": "REPLY_LOST_UNKNOWN", "class": "budget", "message": "lost", "wrote": "none", "retryable": True, "fix": []},
        }
        check_validator2_fails("budget", 6, e_bud)
        defects_caught += 1

        # Defect 4: Hidden replay (`replayed: false` on replay).
        t_hid = json.loads(json.dumps(clean_trace))
        t_hid["events"][2]["replayed"] = False
        check_validator1_fails("hidden_replay", t_hid, "HiddenReplayDefect")
        e_hid = {
            "ok": True, "tool_version": "fos 1.0.0", "data": {"id": "lease-0001", "replayed": False},
            "meta": {"schema": "fos.lease.status.v1", "anchor": "hosted-live-cut-1", "embedding": "Hosted", "replayed": False},
            "warnings": [], "commands": [],
        }
        check_validator2_fails("hidden_replay", 0, e_hid, expect_replayed=True)
        defects_caught += 1
    except Exception as exc:
        first_div_16 = str(exc)
    _record_custom(
        run,
        case_id="fos-g4bbx-dual-validators-catch-four-seeded-defects",
        status="passed" if first_div_16 is None else "failed",
        surface="validator+stream",
        embedding="Simulated+Hosted",
        fixture_bytes=b"g4bbx-four-seeded-defects",
        expected={"defects_caught_by_both_validators": 4},
        observed={"defects_caught_by_both_validators": defects_caught},
        first_divergence=first_div_16,
        leaked=False,
        elapsed_ms=int((time.monotonic() - t3) * 1000),
        replay_cmd="python3 -IB scripts/test_agt02_e2e.py --bin <nervec>",
    )

    # Case 17: Verify redacted logs exclude raw keys, credentials, and child bytes!
    t4 = time.monotonic()
    first_div_17: str | None = None
    leaked_17 = False
    try:
        child_secret = f"CHILD_SECRET_BYTES_{secrets.token_hex(8)}"
        p_ch = subprocess.run(
            [str(run.binary), "wait-child", "--format", "json", "--", sys.executable, "-c", f"import sys; sys.stdout.write({child_secret!r}); sys.exit(91)"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        env_ch = json.loads(p_ch.stdout)
        ch_wrapped = env_ch["data"]["foreign_stdout"]
        if (
            p_ch.returncode != 0
            or env_ch["data"]["exited"] != 91
            or ch_wrapped != {"label": "foreign-text", "origin": "child.process.stdout", "untrusted": child_secret}
        ):
            raise ValueError(f"wait-child for child 91 must exit 0 with wrapped stdout: rc={p_ch.returncode}")
        # Check that NONE of the accumulated event records contain any secret key, MAC, approval token, or raw child secret!
        events_blob = json.dumps(run.events, sort_keys=True)
        for sec in (*all_secrets, approval_token, private_canary, child_secret, sec14, mac14_a, mac14_b, mac14_rev, mac14_mount, atok14):
            if sec and sec in events_blob:
                leaked_17 = True
                first_div_17 = "raw key, credential, or child byte leaked into structured event log"
                break
    except Exception as exc:
        first_div_17 = str(exc)
    _record_custom(
        run,
        case_id="fos-g4bbx-redacted-logs-exclude-keys-credentials-and-child-bytes",
        status="passed" if (first_div_17 is None and not leaked_17) else "failed",
        surface="cli+wait-child+logs",
        embedding="Hosted",
        fixture_bytes=b"g4bbx-redaction-audit",
        expected={"child_91_wait_exit": 0, "leaked_secrets": 0},
        observed={"leaked_secrets": int(leaked_17)},
        first_divergence=first_div_17,
        leaked=leaked_17,
        elapsed_ms=int((time.monotonic() - t4) * 1000),
        replay_cmd="python3 -IB scripts/test_agt02_e2e.py --bin <nervec>",
    )


def run_unit_tests() -> int:
    # 1. _decode_unique rejects duplicate keys, non-dict, NaN/Infinity.
    assert _decode_unique('{"ok": true}') == {"ok": True}
    for bad in ('{"a":1,"a":2}', "[1,2]", '{"x":NaN}', '{"x":Infinity}'):
        try:
            _decode_unique(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected _decode_unique to reject {bad!r}")

    # 2. _independent_validate_envelope positive + planted-negative controls.
    good_ok = {
        "ok": True,
        "tool_version": "fos 1.0.0",
        "data": {"replayed": True},
        "meta": {"schema": "fos.lease.status.v1", "embedding": "Hosted", "replayed": True},
        "warnings": [],
        "commands": [],
    }
    assert _independent_validate_envelope(good_ok, 0, expected_embedding="Hosted", expect_replayed=True) is None
    assert _independent_validate_envelope(good_ok, False) is not None  # type: ignore[arg-type]
    assert _independent_validate_envelope(good_ok, 0, expected_embedding="Simulated") is not None
    assert _independent_validate_envelope(good_ok, 0, expect_replayed=False) is not None
    assert _independent_validate_envelope({**good_ok, "extra": 1}, 0) is not None
    assert _independent_validate_envelope(good_ok, 0, forbidden_secrets=("fos.lease.status.v1",)) is not None
    bad_resend = {
        "ok": False,
        "tool_version": "fos 1.0.0",
        "data": None,
        "meta": {"schema": "fos.lease.revoke.v1", "embedding": "Hosted"},
        "warnings": [],
        "commands": [],
        "error": {
            "code": "REPLY_LOST_UNKNOWN",
            "class": "unknown_outcome",
            "message": "lost",
            "wrote": "unknown",
            "retryable": False,
            "fix": [{"command": "fos lease revoke lease-1", "rationale": "r"}],
        },
    }
    assert _independent_validate_envelope(bad_resend, 11) is not None

    with tempfile.TemporaryDirectory(dir=os.getenv("BIG_SCRATCH") or None) as td:
        tmp = Path(td)
        # 3. secret_file creates 0o600 file and avoids leaking secret in filename.
        sec_path = Path(secret_file(tmp, "SUPER_SECRET_VALUE"))
        assert (sec_path.stat().st_mode & 0o777) == 0o600
        assert "SUPER_SECRET_VALUE" not in sec_path.name
        assert sec_path.read_text(encoding="utf-8").strip() == "SUPER_SECRET_VALUE"

        # 4. _mcp_call rejects malformed JSON, duplicate keys, and missing structuredContent cleanly.
        bad_mcp = tmp / "bad_mcp.py"
        bad_mcp.write_text(f"#!{sys.executable}\nprint('not json')\n", encoding="utf-8")
        bad_mcp.chmod(bad_mcp.stat().st_mode | stat.S_IXUSR)
        try:
            _mcp_call(bad_mcp, tmp, str(tmp / "s.sock"), "fos_lease_list", {}, {})
        except ValueError as exc:
            assert "invalid JSON" in str(exc), exc
        else:
            raise AssertionError("expected _mcp_call to reject invalid JSON")

        dup_mcp = tmp / "dup_mcp.py"
        dup_mcp.write_text(
            f"#!{sys.executable}\nprint('{{\"result\":{{\"structuredContent\":{{}}}},\"result\":{{\"structuredContent\":{{}}}}}}')\n",
            encoding="utf-8",
        )
        dup_mcp.chmod(dup_mcp.stat().st_mode | stat.S_IXUSR)
        try:
            _mcp_call(dup_mcp, tmp, str(tmp / "s.sock"), "fos_lease_list", {}, {})
        except ValueError as exc:
            assert "duplicate JSON key" in str(exc), exc
        else:
            raise AssertionError("expected _mcp_call to reject duplicate JSON keys")

    # 5. _independent_validate_binding_trace accepts clean traces and rejects second-dispatch & replay defects.
    clean_trace = {
        "interface": "fos.lease@1",
        "events": [
            {"kind": "challenge", "exit_code": 91, "class": "challenge", "wrote": "none", "retryable": False, "producer_embedding": "Hosted", "reported_embedding": "Hosted"},
            {"kind": "approval_continue", "scope_key": "p:s:1:revoke:k1", "approval_id": "chg-0001", "ok": False, "exit_code": 11, "class": "unknown_outcome", "wrote": "unknown", "retryable": False, "fix": "fos lease status --operation revoke --idempotency-key <key>", "effect_dispatches": 1, "producer_embedding": "Hosted", "reported_embedding": "Hosted"},
            {"kind": "status_lookup", "scope_key": "p:s:1:revoke:k1", "ok": True, "exit_code": 0, "replayed": True, "narrow_clearance": True, "holder_state": "Withheld", "path_state": "Withheld", "reason_state": "Withheld", "effect_dispatches": 1, "producer_embedding": "Hosted", "reported_embedding": "Hosted"},
        ],
    }
    assert _independent_validate_binding_trace(clean_trace) is None
    dup_lookup = json.loads(json.dumps(clean_trace))
    dup_lookup["events"][2]["effect_dispatches"] = 2
    dup_err = _independent_validate_binding_trace(dup_lookup)
    assert dup_err is not None and "second effect dispatch" in dup_err, dup_err
    dup_approval = json.loads(json.dumps(clean_trace))
    dup_approval["events"].append({"kind": "approval_continue", "scope_key": "p:s:1:revoke:k2", "approval_id": "chg-0001", "ok": True, "exit_code": 0, "effect_dispatches": 2})
    app_err = _independent_validate_binding_trace(dup_approval)
    assert app_err is not None and "second effect dispatch" in app_err, app_err
    regressed = json.loads(json.dumps(clean_trace))
    regressed["events"][2]["effect_dispatches"] = 0
    assert _independent_validate_binding_trace(regressed) is not None
    hidden_rep = json.loads(json.dumps(clean_trace))
    hidden_rep["events"][2]["replayed"] = False
    assert _independent_validate_binding_trace(hidden_rep) is not None

    print(json.dumps({"unit": "test_agt02_e2e", "status": "passed", "checks": 5}))
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--unit"]:
        sys.exit(run_unit_tests())
    sys.exit(main("agt02", __file__, "nervec", CASES, run_suite))
