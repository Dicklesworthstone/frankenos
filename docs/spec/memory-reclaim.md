# Memory Accounting and Reclaim Controller Specification (`NUC.15`)

## Scope

- Work item: `NUC.15` (`fos-ep73i`: `fos-ijbq`, `fos-wvnr`, `fos-qur2`, `fos-dz8i`, `fos-s5kz`)
- Decision: `DEC-08` (home-region accounting, S3-FIFO adaptive reclaim with Doctrine C7 fixed fallback)
- First gate: `G2` (`plan §8`)

This specification defines region memory accounting, foreign-mapping home charging, sealed-cache
floors, the adaptive S3-FIFO reclaim controller with a single off switch and deterministic fixed
fallback, zero-allocation reserved dirty-page writeback progress, and cross-ISA accessed-bit
sampling (`crates/nucleus/fos-nucleus-region/src/reclaim_ctrl.rs`, `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`).

## Objects and transitions

- `ReclaimController`: manages `RegionMemoryLedger` accounts, `TrackedPage` S3-FIFO Small/Main
  queues, `adaptation_enabled` off switch, pre-reserved `writeback_reserve_slots`, and
  per-decision `ReclaimDecisionRecord` logs.
- `AccessedBitSampler`: models `IsaSamplingMode::X86HardwarePteA` (hardware A-bit) and
  `IsaSamplingMode::Aarch64SoftwareAfFault` (AF=0 trap + rearm).

## Invariants

- Home-region charging & sealed floor (`fos-ijbq`): touching anonymous memory through a foreign
  mapping charges its `home_region_id` once (never the foreign mapper) and reclaim never drops
  `sealed_mapped_pages` below `sealed_floor_pages`.
- Doctrine C7 off-switch & fixed fallback (`fos-wvnr`): setting `adaptation_enabled = false`
  reclaims eligible clean pages in Small then Main queue in bit-for-bit reproducible order.
- Reserved writeback progress (`fos-qur2`): with `free_pages == 0` and `ordinary_alloc_credits
  == 0`, dirty-page writeback completes via pre-reserved slots with zero fresh allocations and
  zero lazy faults.
- Cross-ISA sampling parity (`fos-dz8i`): touching one of two pages between samples observes
  only the touched page on both x86_64 and aarch64 and rearms cleanly.

## Failures

- `ReclaimError::WritebackReserveExhausted`: pre-reserved writeback pool is zero.
- `ReclaimError::UnknownPage` / `UnknownRegion`.

## Nerve interface

`fos mem stats` and `fos reclaim policy --adapt off|on` consume `RegionMemoryLedger` and
`ReclaimDecisionRecord` telemetry.

## Lab scenarios

- `fos-ijbq`: touch anonymous memory twice through a foreign region under sealed-cache pressure,
  verifying single home charge and preserved mapped-sealed floor.
- `fos-wvnr`: disable adaptation and confirm identical fixed clean-first eviction order across
  independent runs.
- `fos-qur2`: exhaust free pages and ordinary credits and verify reserved writeback flushes
  dirty pages with zero fresh allocations and zero lazy faults.
- `fos-dz8i`: touch 1 of 2 pages across both `X86HardwarePteA` and `Aarch64SoftwareAfFault`,
  verifying exact observation and rearming.

## Open questions

- Live hardware PTE A/AF TLB shootdown batching stays staged behind `FRM.05` / `NUC.06`
  (default: verify exact accounting, fixed fallback, reserved writeback, and cross-ISA sampling
  in `fos-nucleus-region` first).
