# Implementation Status

> GENERATED FILE — DO NOT HAND-EDIT (`REL.02` / plan §31.7, C5).
> Evidence snapshot at `7a3e27252ee1f84fab9a87cf101aef8a632351e8`. The current registry lists 8 G0 invariants and 2 model subjects.

## Summary

**G0 work has started.** The workspace contains the typed service seam, a standalone reference model, the deterministic lab and a Unix host backend. No kernel, native service, or bootable OS image exists yet. All performance thresholds are targets.

## Capability Matrix

| ID | Capability | State | Embedding | Rung | Gate Lane | Verdict | Commit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `CLM-01` | Safe G0 workspace seam, standalone reference model, and deterministic lab | `in the lab` | `Simulated` | `V1` | `controls` | `passed` | `7a3e27252ee1` |
| `CLM-02` | Hosted service seam on Linux x86_64 | `hosted` | `Hosted+Simulated` | `V1` | `services` | `passed` | `7a3e27252ee1` |
| `CLM-03` | Hosted service seam on macOS | `designed` | `Hosted` | `V1` | `hosted-macos` | `did not run` | `—` |
| `CLM-04` | G0 scaffold target/invariant/subject and live Cargo edge validator | `in the lab` | `Static` | `V0` | `registry-check` | `passed` | `7a3e27252ee1` |
| `CLM-05` | Full GOV.02 workspace registries and unsafe-boundary landing gate | `designed` | `Static` | `V0` | `GOV.02 registries and unsafe ledger` | `did not run` | `—` |
| `CLM-06` | Nucleus vs fos-reference differential (NUC.01/02) | `designed` | `Simulated` | `V2` | `NUC.01/02 differential` | `did not run` | `—` |
| `CLM-07` | Native QEMU boot images (x86_64 and aarch64) | `designed` | `Native` | `V6` | `FRM.02 QEMU x86_64` | `did not run` | `—` |

## Unrun Lanes (`did not run`)

- `AGT.01 Nerve surfaces` — `did not run`
- `Appendix C G0 checkers` — `did not run`
- `FRM.02 QEMU x86_64` — `did not run`
- `FRM.03 QEMU aarch64` — `did not run`
- `GOV.02 registries and unsafe ledger` — `did not run`
- `GOV.04 G0 specifications` — `did not run`
- `GOV.09 MIR verification` — `did not run`
- `LAB.02 fresh seeds` — `did not run`
- `LAB.04 kernel oracles` — `did not run`
- `LAB.09 fuzz replay` — `did not run`
- `NUC.01/02 differential` — `did not run`
- `hosted-macos` — `did not run`

## Registered Design Targets (`[TARGET]` — Unmeasured)

| ID | Target | Gate | Comparison Cell | Measured |
| --- | --- | --- | --- | --- |
| `TGT-01` | [TARGET] Cold x86_64 PVH Vessel boot p95 < 30 ms | `G3` | PL-boot / Vessel cold x86_64 PVH vs Linux KVM guest | `false` |
| `TGT-02` | [TARGET] Safe warm Vessel clone p95 < 10 ms | `G3` | PL-boot / Vessel warm clone vs cold VM start | `false` |
| `TGT-03` | [TARGET] Speculative multi-branch work reduction >= 2x at 90% overlap | `G4` | PL-swarm / 1, 8, 32, 100 branches vs tuned Linux independent baseline | `false` |
