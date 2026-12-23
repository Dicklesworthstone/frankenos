# Implementation Status

> GENERATED FILE — DO NOT HAND-EDIT (`REL.02` / plan §31.7, C5).
> Evidence snapshot at `7a3e27252ee1f84fab9a87cf101aef8a632351e8`, tree `5fea176f661271469553052a915c3d4834409934`. The current registry lists 8 G0 invariants and 2 model subjects.

## Summary

**Historical fixture from 2026-12-13.** The [capability matrix](IMPLEMENTATION_STATUS.md) for `7a3e27252ee1` lists these passing claims — `CLM-01` (Simulated), `CLM-02` (Hosted+Simulated), `CLM-04` (Static). This fixture gives no current gate credit. All performance thresholds are targets.

The x86_64 and aarch64 QEMU tests exercise a fixed linked program on the boot CPU. The fixture key permits validation only. Running an external OS image needs separate authorization. Hosted and Simulated checks cannot establish Native execution.

The plan lists 266 tasks and 892 direct task dependencies in §33.4. The suite inventory is `g0-inventory-unconverged`. In the hosted services, `atlasd` links `fsqlite` with its parser, syntax tree and types. `ffsd` links four FrankenFS crates and `asupersync`. No suite crate is linked into the trusted workspace.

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

## QEMU results by architecture

- `FRM.02 QEMU x86_64` — `did not run`
- `FRM.03 QEMU aarch64` — `did not run`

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
| `TGT-01` | [TARGET] Cold x86_64 PVH Vessel boot p95 < 30 ms | `G4` | PL-vmexit / Vessel cold x86_64 PVH vs Linux KVM guest | `false` |
| `TGT-02` | [TARGET] Safe warm Vessel clone p95 < 10 ms | `G4` | PL-vmexit / Vessel warm clone vs cold VM start | `false` |
| `TGT-03` | [TARGET] Speculative multi-branch work reduction >= 2x at 90% overlap | `G4` | PL-swarm / 1, 8, 32, 100 branches vs tuned Linux independent baseline | `false` |
