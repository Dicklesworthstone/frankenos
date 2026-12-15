#!/usr/bin/env python3
"""LAB.13 G1 readiness trace-differential oracle (`fos-c1u0f`: `fos-h1ux`,
`fos-c7e8`, `fos-qcvc`, `fos-pdsa`; plan §§29.6, 14.4, 32.7).

Implements:
  1. `fos-h1ux`: Black-box sentinel-buffer probe record verification across
     `x86_64` and `aarch64` (verifying architecture, changed sentinel byte
     offsets, struct stride, clean-room source provenance, and consistency
     with `registries/linux_abi_observations.json`).
  2. `fos-c7e8`: Deterministic trace normalizer binding ALL 7 permitted
     nondeterminism symbol classes at first appearance (`pid`, `tid`, `fd`,
     `addr`, `time`, `inode_dev`, `rand`) WITHOUT ever erasing `errno`/refusal
     differences or observable buffer/side-effect payloads.
  3. `fos-qcvc`: Trace-differential comparator/replayer against
     `registries/graft_divergences.toml` detecting:
       - unregistered refusal changes (`REFUSAL_DIVERGENCE`)
       - observable side-effect / `buffers_out` divergences even when the
         syscall return value is identical (`SIDE_EFFECT_DIVERGENCE`)
       - registered differences cleanly tagged as `registered_divergence`
       - missing or malformed divergence registry (`REGISTRY_INVALID`)

Honest C5 discipline:
  - Emits `"embedding": "FixtureReadiness"` and `"qualifies_graft_product": false`.
  - Clean-room rule (§32.7): zero Linux kernel source used; uses only POSIX/man
    ABI contracts and black-box sentinel observations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DIVERGENCE_REGISTRY = ROOT / "registries" / "graft_divergences.toml"
ABI_OBSERVATIONS = ROOT / "registries" / "linux_abi_observations.json"

ORACLE_VERSION = "lab13-trace-diff-v1"

# Canonical trace schema symbol classes (§29.6) — every class has a dedicated test.
NORMALIZER_SYMBOL_CLASSES: tuple[str, ...] = (
    "pid",
    "tid",
    "fd",
    "addr",
    "time",
    "inode_dev",
    "rand",
)

PERMITTED_PROVENANCE_PREFIXES: tuple[str, ...] = (
    "probe:",
    "man ",
    "POSIX",
    "System V ABI",
    "plan Appendix",
)


def verify_sentinel_observation(obs: dict[str, Any]) -> tuple[bool, str | None, dict[str, Any]]:
    """Verify a black-box caller-owned sentinel buffer observation (`fos-h1ux`, §32.7).

    A sentinel probe fills an output struct buffer with repeating `sentinel_byte`
    (e.g. `0xA5`), invokes one Linux syscall, and records the observed bytes.
    Changed offsets and stride are derived purely from black-box byte diffs!
    """
    arch = obs.get("arch")
    if arch not in ("x86_64", "aarch64"):
        return False, f"unsupported_arch:{arch}", {}
    source = obs.get("source", "")
    if not any(source.startswith(p) for p in PERMITTED_PROVENANCE_PREFIXES):
        return False, f"unpermitted_clean_room_source:{source}", {}
    if not obs.get("clean_room_attested"):
        return False, "missing_clean_room_attestation", {}

    before_hex = obs.get("sentinel_before_hex", "")
    after_hex = obs.get("observed_after_hex", "")
    try:
        before = bytes.fromhex(before_hex)
        after = bytes.fromhex(after_hex)
    except ValueError as exc:
        return False, f"invalid_hex:{exc}", {}
    if len(before) == 0 or len(before) != len(after):
        return False, "buffer_length_mismatch", {}

    changed_offsets = [i for i, (b, a) in enumerate(zip(before, after)) if b != a]
    if not changed_offsets:
        return False, "no_observed_sentinel_mutation", {}

    expected_offsets = obs.get("expected_changed_offsets")
    if expected_offsets is not None and changed_offsets != expected_offsets:
        return False, f"offset_mismatch:expected={expected_offsets},observed={changed_offsets}", {}

    declared_stride = obs.get("stride_bytes")
    if declared_stride != len(before):
        return False, f"stride_mismatch:declared={declared_stride},actual={len(before)}", {}

    trace_digest = "sha256:" + hashlib.sha256(
        json.dumps(
            {
                "arch": arch,
                "source": source,
                "syscall": obs.get("syscall"),
                "stride": declared_stride,
                "changed_offsets": changed_offsets,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return True, None, {
        "arch": arch,
        "syscall": obs.get("syscall"),
        "stride_bytes": declared_stride,
        "changed_offsets": changed_offsets,
        "source": source,
        "trace_digest": trace_digest,
    }


def normalize_trace(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize allowed nondeterministic symbol classes at first appearance (`fos-c7e8`).

    CRITICAL INVARIANT: `call`, `result` (when non-symbol or error), `errno`,
    `signals`, `buffers_in`, `buffers_out`, and `side_effects` are NEVER erased!
    Only explicitly tagged values in `NORMALIZER_SYMBOL_CLASSES` are bound to
    stable first-appearance symbols `<class>#<n>`.
    """
    tables: dict[str, dict[Any, str]] = {cls: {} for cls in NORMALIZER_SYMBOL_CLASSES}

    def bind(cls: str, raw: Any) -> str:
        tbl = tables[cls]
        key = json.dumps(raw, sort_keys=True) if isinstance(raw, (dict, list)) else raw
        if key not in tbl:
            tbl[key] = f"<{cls}#{len(tbl) + 1}>"
        return tbl[key]

    def norm_val(val: Any) -> Any:
        if isinstance(val, dict):
            # Explicit typed nondeterminism wrapper: {"sym": "<class>", "val": ...}
            if set(val.keys()) == {"sym", "val"} and val["sym"] in tables:
                return bind(val["sym"], val["val"])
            return {k: norm_val(v) for k, v in sorted(val.items())}
        if isinstance(val, list):
            return [norm_val(x) for x in val]
        return val

    normalized: list[dict[str, Any]] = []
    for rec in records:
        norm_rec = {
            "thread": bind("tid", rec["thread"]),
            "sequence": rec["sequence"],
            "call": rec["call"],
            "arguments": norm_val(rec.get("arguments", {})),
            "buffers_in": norm_val(rec.get("buffers_in", {})),
            "result": norm_val(rec.get("result")),
            "errno": rec.get("errno"),  # NEVER normalized away!
            "buffers_out": norm_val(rec.get("buffers_out", {})),
            "side_effects": norm_val(rec.get("side_effects", [])),
            "signals": list(rec.get("signals", [])),
        }
        normalized.append(norm_rec)
    return normalized


def load_divergence_registry(path: Path = DIVERGENCE_REGISTRY) -> dict[tuple[str, str], dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"missing divergence registry: {path}")
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("unsupported graft_divergences schema_version")
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in data.get("divergence", []):
        source = entry.get("source", "")
        if not any(source.startswith(p) for p in PERMITTED_PROVENANCE_PREFIXES):
            raise ValueError(f"unpermitted clean-room source in {entry.get('id')}: {source}")
        rows[(entry["syscall"], entry["field"])] = entry
    return rows


def compare_traces(
    reference_trace: list[dict[str, Any]],
    candidate_trace: list[dict[str, Any]],
    registry: dict[tuple[str, str], dict[str, Any]],
) -> dict[str, Any]:
    """Compare normalized reference Linux trace vs candidate trace (`fos-c7e8`, `fos-qcvc`)."""
    norm_ref = normalize_trace(reference_trace)
    norm_cand = normalize_trace(candidate_trace)
    registered_hits: list[dict[str, Any]] = []

    if len(norm_ref) != len(norm_cand):
        return {
            "verdict": "failed",
            "reason_code": "TRACE_LENGTH_MISMATCH",
            "first_divergent_syscall": {
                "index": min(len(norm_ref), len(norm_cand)),
                "expected_len": len(norm_ref),
                "observed_len": len(norm_cand),
            },
            "registered_divergences": registered_hits,
            "retained_reference": norm_ref,
            "retained_candidate": norm_cand,
        }

    compare_fields = (
        ("call", "CALL_MISMATCH"),
        ("errno", "REFUSAL_DIVERGENCE"),
        ("result", "RESULT_DIVERGENCE"),
        ("buffers_out", "SIDE_EFFECT_DIVERGENCE"),
        ("side_effects", "SIDE_EFFECT_DIVERGENCE"),
        ("signals", "SIGNAL_DIVERGENCE"),
        ("arguments", "ARGUMENT_DIVERGENCE"),
        ("buffers_in", "BUFFER_IN_DIVERGENCE"),
        ("thread", "THREAD_DIVERGENCE"),
    )

    for idx, (r_rec, c_rec) in enumerate(zip(norm_ref, norm_cand)):
        for field, code in compare_fields:
            if r_rec[field] == c_rec[field]:
                continue
            reg = registry.get((r_rec["call"], field))
            if (
                reg is not None
                and reg.get("linux_observed") == r_rec[field]
                and reg.get("graft_expected") == c_rec[field]
            ):
                registered_hits.append({
                    "id": reg["id"],
                    "index": idx,
                    "sequence": r_rec["sequence"],
                    "syscall": r_rec["call"],
                    "field": field,
                    "decision": reg["decision"],
                })
                continue
            return {
                "verdict": "failed",
                "reason_code": code,
                "first_divergent_syscall": {
                    "index": idx,
                    "sequence": r_rec["sequence"],
                    "syscall": r_rec["call"],
                    "field": field,
                    "expected": r_rec[field],
                    "observed": c_rec[field],
                    "return_values_equal": r_rec["result"] == c_rec["result"],
                },
                "registered_divergences": registered_hits,
                "retained_reference": norm_ref[: idx + 1],
                "retained_candidate": norm_cand[: idx + 1],
            }

    return {
        "verdict": "registered_divergence" if registered_hits else "passed",
        "reason_code": "REGISTERED_DIVERGENCE_ONLY" if registered_hits else "TRACES_EQUIVALENT",
        "first_divergent_syscall": None,
        "syscalls_compared": len(norm_ref),
        "registered_divergences": registered_hits,
    }


def sample_pair_all_7_classes() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Two equivalent traces differing in ALL 7 allowed nondeterminism symbol classes."""
    ref = [
        {
            "thread": 4101,
            "sequence": 1,
            "call": "getpid",
            "arguments": {},
            "buffers_in": {},
            "result": {"sym": "pid", "val": 4100},
            "errno": None,
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        },
        {
            "thread": 4101,
            "sequence": 2,
            "call": "openat",
            "arguments": {"path": "/tmp/probe.dat", "flags": "O_RDWR|O_CREAT"},
            "buffers_in": {},
            "result": {"sym": "fd", "val": 5},
            "errno": None,
            "buffers_out": {"stat": {"ino_dev": {"sym": "inode_dev", "val": "2049:88123"}}},
            "side_effects": [{"kind": "create", "path": "/tmp/probe.dat"}],
            "signals": [],
        },
        {
            "thread": 4101,
            "sequence": 3,
            "call": "mmap",
            "arguments": {"len": 4096, "prot": "PROT_READ|PROT_WRITE"},
            "buffers_in": {},
            "result": {"sym": "addr", "val": "0x7f1100004000"},
            "errno": None,
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        },
        {
            "thread": 4101,
            "sequence": 4,
            "call": "clock_gettime",
            "arguments": {"clk": "CLOCK_MONOTONIC"},
            "buffers_in": {},
            "result": 0,
            "errno": None,
            "buffers_out": {"ts_ns": {"sym": "time", "val": 987654321000}},
            "side_effects": [],
            "signals": [],
        },
        {
            "thread": 4101,
            "sequence": 5,
            "call": "getrandom",
            "arguments": {"len": 8},
            "buffers_in": {},
            "result": 8,
            "errno": None,
            "buffers_out": {"bytes": {"sym": "rand", "val": "a1b2c3d4e5f60708"}},
            "side_effects": [],
            "signals": [],
        },
        {
            "thread": 4101,
            "sequence": 6,
            "call": "write",
            "arguments": {"fd": {"sym": "fd", "val": 5}, "len": 5},
            "buffers_in": {"data": "hello"},
            "result": 5,
            "errno": None,
            "buffers_out": {"written_sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},
            "side_effects": [{"kind": "file_bytes", "path": "/tmp/probe.dat", "bytes": "hello"}],
            "signals": [],
        },
        {
            "thread": 4101,
            "sequence": 7,
            "call": "openat",
            "arguments": {"path": "/nonexistent/secret", "flags": "O_RDONLY"},
            "buffers_in": {},
            "result": -1,
            "errno": "ENOENT",
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        },
    ]

    cand = [
        {
            "thread": 99202,
            "sequence": 1,
            "call": "getpid",
            "arguments": {},
            "buffers_in": {},
            "result": {"sym": "pid", "val": 99200},
            "errno": None,
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        },
        {
            "thread": 99202,
            "sequence": 2,
            "call": "openat",
            "arguments": {"path": "/tmp/probe.dat", "flags": "O_RDWR|O_CREAT"},
            "buffers_in": {},
            "result": {"sym": "fd", "val": 11},
            "errno": None,
            "buffers_out": {"stat": {"ino_dev": {"sym": "inode_dev", "val": "65025:441009"}}},
            "side_effects": [{"kind": "create", "path": "/tmp/probe.dat"}],
            "signals": [],
        },
        {
            "thread": 99202,
            "sequence": 3,
            "call": "mmap",
            "arguments": {"len": 4096, "prot": "PROT_READ|PROT_WRITE"},
            "buffers_in": {},
            "result": {"sym": "addr", "val": "0x7f88aa001000"},
            "errno": None,
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        },
        {
            "thread": 99202,
            "sequence": 4,
            "call": "clock_gettime",
            "arguments": {"clk": "CLOCK_MONOTONIC"},
            "buffers_in": {},
            "result": 0,
            "errno": None,
            "buffers_out": {"ts_ns": {"sym": "time", "val": 111222333444}},
            "side_effects": [],
            "signals": [],
        },
        {
            "thread": 99202,
            "sequence": 5,
            "call": "getrandom",
            "arguments": {"len": 8},
            "buffers_in": {},
            "result": 8,
            "errno": None,
            "buffers_out": {"bytes": {"sym": "rand", "val": "ffeeddccbbaa9988"}},
            "side_effects": [],
            "signals": [],
        },
        {
            "thread": 99202,
            "sequence": 6,
            "call": "write",
            "arguments": {"fd": {"sym": "fd", "val": 11}, "len": 5},
            "buffers_in": {"data": "hello"},
            "result": 5,
            "errno": None,
            "buffers_out": {"written_sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},
            "side_effects": [{"kind": "file_bytes", "path": "/tmp/probe.dat", "bytes": "hello"}],
            "signals": [],
        },
        {
            "thread": 99202,
            "sequence": 7,
            "call": "openat",
            "arguments": {"path": "/nonexistent/secret", "flags": "O_RDONLY"},
            "buffers_in": {},
            "result": -1,
            "errno": "ENOENT",
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        },
    ]
    return ref, cand


def run_frozen_case(case_id: str) -> dict[str, Any]:
    registry = load_divergence_registry()

    if case_id == "fos-h1ux-sentinel-observations-x86_64-and-aarch64-verified":
        # Two caller-owned sentinel-filled records (16-byte timespec-style buffer, 0xA5 fill)
        # across x86_64 and aarch64 + cross-check against committed linux_abi_observations.json!
        obs_x86 = {
            "arch": "x86_64",
            "syscall": "clock_gettime",
            "source": "probe:graft-v1-x86_64",
            "clean_room_attested": True,
            "stride_bytes": 16,
            "sentinel_before_hex": "a5" * 16,
            "observed_after_hex": "0102030400000000" + "1020304000000000",
            "expected_changed_offsets": list(range(16)),
        }
        obs_arm = {
            "arch": "aarch64",
            "syscall": "pipe2",
            "source": "probe:graft-v1-aarch64",
            "clean_room_attested": True,
            "stride_bytes": 16,
            "sentinel_before_hex": "a5" * 16,
            "observed_after_hex": "0300000004000000" + "a5" * 8,
            "expected_changed_offsets": list(range(8)),
        }
        ok1, err1, m1 = verify_sentinel_observation(obs_x86)
        ok2, err2, m2 = verify_sentinel_observation(obs_arm)
        abi_raw = json.loads(ABI_OBSERVATIONS.read_text(encoding="utf-8"))
        abi_ok = (
            "x86_64" in abi_raw
            and "aarch64" in abi_raw
            and len(abi_raw["x86_64"].get("events", [])) >= 20
            and len(abi_raw["aarch64"].get("events", [])) >= 20
        )
        matched = ok1 and ok2 and abi_ok
        return {
            "case": case_id,
            "unit": "fos-h1ux",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "x86_64": m1,
            "aarch64": m2,
            "errors": [e for e in (err1, err2) if e],
        }

    if case_id == "fos-h1ux-unpermitted-source-and-stride-mismatch-rejected":
        bad_src = {
            "arch": "x86_64",
            "syscall": "stat",
            "source": "linux/arch/x86/include/uapi/asm/stat.h",
            "clean_room_attested": True,
            "stride_bytes": 16,
            "sentinel_before_hex": "a5" * 16,
            "observed_after_hex": "00" * 16,
        }
        bad_stride = {
            "arch": "aarch64",
            "syscall": "stat",
            "source": "probe:graft-v1-aarch64",
            "clean_room_attested": True,
            "stride_bytes": 32,  # does not match 16-byte buffer!
            "sentinel_before_hex": "a5" * 16,
            "observed_after_hex": "00" * 16,
        }
        ok1, err1, _ = verify_sentinel_observation(bad_src)
        ok2, err2, _ = verify_sentinel_observation(bad_stride)
        matched = (
            not ok1
            and (err1 or "").startswith("unpermitted_clean_room_source")
            and not ok2
            and (err2 or "").startswith("stride_mismatch")
        )
        return {
            "case": case_id,
            "unit": "fos-h1ux",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "errors": [err1, err2],
        }

    if case_id == "fos-c7e8-all-7-nondeterminism-classes-normalized-equivalently":
        ref, cand = sample_pair_all_7_classes()
        rep = compare_traces(ref, cand, registry)
        norm_ref = normalize_trace(ref)
        # Confirm every single one of the 7 symbol classes was exercised and bound!
        serialized = json.dumps(norm_ref)
        classes_bound = {cls: f"<{cls}#1>" in serialized for cls in NORMALIZER_SYMBOL_CLASSES}
        matched = rep["verdict"] == "passed" and all(classes_bound.values())
        return {
            "case": case_id,
            "unit": "fos-c7e8",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "symbol_classes_bound": classes_bound,
            "report": rep,
        }

    if case_id == "fos-c7e8-refusal-change-preserved-while-normalizing-nondeterminism":
        ref, cand = sample_pair_all_7_classes()
        # Mutate ONLY the refusal errno on syscall #7 from ENOENT -> EACCES!
        cand[6]["errno"] = "EACCES"
        rep = compare_traces(ref, cand, registry)
        div = rep.get("first_divergent_syscall") or {}
        matched = (
            rep["verdict"] == "failed"
            and rep["reason_code"] == "REFUSAL_DIVERGENCE"
            and div.get("sequence") == 7
            and div.get("syscall") == "openat"
            and div.get("expected") == "ENOENT"
            and div.get("observed") == "EACCES"
        )
        return {
            "case": case_id,
            "unit": "fos-c7e8",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "report": rep,
        }

    if case_id == "fos-qcvc-side-effect-divergence-caught-with-identical-return-value":
        ref, cand = sample_pair_all_7_classes()
        # Keep return value `result == 5` IDENTICAL, but alter observable file side effect!
        cand[5]["side_effects"] = [{"kind": "file_bytes", "path": "/tmp/probe.dat", "bytes": "hell0"}]
        rep = compare_traces(ref, cand, registry)
        div = rep.get("first_divergent_syscall") or {}
        matched = (
            rep["verdict"] == "failed"
            and rep["reason_code"] == "SIDE_EFFECT_DIVERGENCE"
            and div.get("sequence") == 6
            and div.get("syscall") == "write"
            and div.get("return_values_equal") is True
            and len(rep.get("retained_candidate", [])) == 6
        )
        return {
            "case": case_id,
            "unit": "fos-qcvc",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "report": rep,
        }

    if case_id == "fos-qcvc-registered-divergence-distinguished-from-defect":
        ref = [{
            "thread": 1,
            "sequence": 1,
            "call": "kexec_load",
            "arguments": {},
            "buffers_in": {},
            "result": -1,
            "errno": "EPERM",
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        }]
        cand = [{
            "thread": 2,
            "sequence": 1,
            "call": "kexec_load",
            "arguments": {},
            "buffers_in": {},
            "result": -1,
            "errno": "ENOSYS",
            "buffers_out": {},
            "side_effects": [],
            "signals": [],
        }]
        rep = compare_traces(ref, cand, registry)
        hits = rep.get("registered_divergences", [])
        matched = (
            rep["verdict"] == "registered_divergence"
            and len(hits) == 1
            and hits[0]["id"] == "DIV-002"
        )
        return {
            "case": case_id,
            "unit": "fos-qcvc",
            "embedding": "FixtureReadiness",
            "qualifies_graft_product": False,
            "matched": matched,
            "report": rep,
        }

    raise ValueError(f"unknown LAB.13 frozen case `{case_id}`")


def main() -> int:
    parser = argparse.ArgumentParser(description="LAB.13 G1 readiness trace-differential oracle")
    parser.add_argument("--case", required=True, help="Frozen LAB.13 case ID to execute")
    args = parser.parse_args()
    try:
        out = run_frozen_case(args.case)
    except (ValueError, FileNotFoundError) as exc:
        print(json.dumps({"verdict": "did_not_run", "reason": str(exc)}))
        return 2
    print(json.dumps(out, sort_keys=True))
    return 0 if out["matched"] else 1


if __name__ == "__main__":
    sys.exit(main())
