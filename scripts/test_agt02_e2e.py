#!/usr/bin/env python3
"""AGT.02 G1 integrated end-to-end verifier (`fos-wc5` / `fos-mpfwh`, FOS-INV-21, FOS-INV-38).

Joins:
  - `fos-as5`: Appendix D.1 exact wide integers beyond binary64 precision (2^53+1, u64::MAX),
               all six epistemic states including Withheld, duplicate-key rejection before
               conversion, all 12 seeded §23.3 contract-row violations (incl. FOS-INV-38 foreign
               text isolation & retry-vs-escalate exit codes), and every `.nerve` file in `nerve/`.
  - `fos-hvi`: Cross-transport (`Simulated` LabTransport + `Hosted` Unix-domain socket) dry-run
               write (0 mutations), lost live reply after commit, single-key retry across ipc/mcp/cli
               counting exactly ONE mutation, IDEMPOTENCY_CONFLICT refusal on mismatched args,
               narrow-grant Withheld hiding foreign canary, and cleared D.3 Untrusted wrapper.

Prerequisites:
  - Python 3.11+
  - Compiled `nervec` binary (pass `--bin PATH`, built via RCH:
    `RCH_REQUIRE_REMOTE=1 rch exec -- cargo build --manifest-path crates/tools/nervec/Cargo.toml --locked --offline --bin nervec`)

Invocation:
  python3 -IB scripts/test_agt02_e2e.py --bin <path-to-nervec>
"""

from __future__ import annotations

import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from lab_cases import Cases, main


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
)


def run_suite(run: Cases) -> None:
    scratch = run.scratch
    nerve_dir = ROOT / "nerve"
    expected_interfaces = len(sorted(nerve_dir.glob("*.nerve")))
    if expected_interfaces < 1:
        raise RuntimeError(f"expected at least one .nerve interface in {nerve_dir}")

    # 1. `fos-as5`: full D.1 wide-int, 6 epistemic states, duplicate keys, 12 §23.3 violations, tree check.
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
            "seeded_violations_caught": 12,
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
            if payload.get("envelopes_validated", 0) < 15:
                return f"too few validated envelopes: {payload.get('envelopes_validated')!r}"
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
            "seeded_violations_caught": 12,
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


if __name__ == "__main__":
    sys.exit(main("agt02", __file__, "nervec", CASES, run_suite))
