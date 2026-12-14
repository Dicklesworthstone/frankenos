# Negative Evidence and Do-Not-Retry Ledger

> Maintained under `REL.02` (plan §§30.5, 31.7, Doctrine C6/C9).
> Optimization campaign preflights read the `DO-NOT-RETRY` predicates below and
> refuse any candidate that matches an active predicate without a recorded
> decision revision.

## Active Do-Not-Retry Predicates

| ID | Category | Predicate | Reason / Resolution |
| --- | --- | --- | --- |
| `DNR-001` | C9 structural | `global-kernel-lock` | Prohibited interim substitute (plan §2.1 C9, Bet B7). Never reintroduce a global kernel lock. |
| `DNR-002` | C9 structural | `single-address-space-vm-lock` | Prohibited interim substitute (plan §2.1 C9). VM paths must stay shardable per core/range. |
| `DNR-003` | C9 / C5 | `non-durable-benchmark-mode` | Non-durable mode cannot be reported as a benchmark or comparative performance result. |
| `DNR-004` | C1 / GOV.02 | `wildcard-unsafe-allowlist` | Wildcard or directory-inferred unsafe crate admission is forbidden; admit exact `(package, target_kind, target_name)` tuples only. |

<!-- DO-NOT-RETRY: DNR-001 | global-kernel-lock | Prohibited interim substitute (plan §2.1 C9) -->
<!-- DO-NOT-RETRY: DNR-002 | single-address-space-vm-lock | Prohibited interim substitute (plan §2.1 C9) -->
<!-- DO-NOT-RETRY: DNR-003 | non-durable-benchmark-mode | Non-durable mode cannot produce benchmark credit (C5/C9) -->
<!-- DO-NOT-RETRY: DNR-004 | wildcard-unsafe-allowlist | Exact target tuple admission required (C1/FOS-INV-01) -->

## Frame bring-up

- C1 / `fos-aw9zc` remains open. The isolated Frame and EFI targets contain
  unsafe sites while the GOV.02 inventory is empty. QEMU boot evidence cannot
  qualify the unsafe ledger.
- C8 / `fos-typ` fixed an invented timer interrupt on incomplete Arm descriptions.
  Refuse a missing or invalid physical timer PPI before programming the GIC.

## Abandoned Optimizations and Killed Hypotheses

No performance optimization campaigns (`LAB.08` / §30.5) have run yet on G0.
Performance remains unmeasured; all numeric design thresholds in `README.md`
and `registries/claims.toml` remain `[TARGET]` entries with zero measurement
credit.
