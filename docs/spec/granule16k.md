# 16 KiB granule and Apple Silicon platform contract

## Scope

This specification fixes the `FRM.15` 16 KiB granule and Apple Silicon platform contract (`fos-ku5ni`: `fos-zshh`, `fos-ypox`, `fos-eaj1`, `fos-iwm4`, `fos-33nn`, `fos-zjfz`, `fos-844r`, `fos-o2nz`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.6, 6.9, 11.10, 12.9, 14, and 30.4 (`DEC-02`, `DEC-21`, `DEC-28`), guarding `FOS-INV-01`, `FOS-INV-11`, and `FOS-INV-24`. First gate: `G5`.

* **Principal:** Kernel Frame (`fos-frame-api::granule16k`) and its `fos-lab` simulator backend. Nucleus, Graft, and driver mediation consume only the safe `#![no_std]` `#![forbid(unsafe_code)]` interface in `fos-frame-api`.
* **Supported increment:**
  * **16 KiB page tables, 32 MiB L2 blocks, and alignment (`fos-zshh`):** Enforces `16 KiB` base granule and `32 MiB` L2 blocks while explicitly forbidding L1 blocks on the baseline 16 KiB format (§6.6). Verifies split mappings spanning two 16 KiB granules, strict 16 KiB alignment checks, independent reference map comparison, and synchronous retirement before frame reuse.
  * **4 KiB ELF permission separation on a 16 KiB granule (`fos-ypox`):** Detects adjacent 4 KiB executable (`RX`) and writable (`RW`) ELF segments landing inside the same 16 KiB host granule and either refuses admission before access (`RejectBeforeAccess`), isolates them onto disjoint 16 KiB granules (`SplitPrivateCopies`), or routes the binary to a 4 KiB Vessel (`Select4KVessel`), guaranteeing no mixed-permission (`W+X`) frame is ever exposed (`FOS-INV-11`).
  * **Firmware handoff map retries and reserved 16 KiB extents (`fos-eaj1`):** Tracks versioned firmware handoff generations across retries, retaining only the accepted generation while preserving every reserved 16 KiB extent without truncation or overlap.
  * **Subpage BAR and TPM locality mediation (`fos-iwm4`):** Denies direct mapping when a device BAR or TPM locality shares a 16 KiB page with adjacent registers or disallowed localities (e.g. locality 2 vs permitted locality 0), rejecting crossing or out-of-range subpage requests without exposing adjacent registers.
  * **Heterogeneous topology and delayed secondary CPU/timer reporting (`fos-33nn`):** Models P-core/E-core heterogeneous clusters (`§30.4`) and delayed secondary CPU/timer joins, ensuring topology and clock records describe strictly actual participating CPUs.
  * **Apple DART / 16 KiB driver isolation harness (`fos-zjfz`):** Enforces 16 KiB device isolation bounds, refusing out-of-bounds device access while keeping neighboring sentinel memory unchanged (`FOS-INV-24`).
  * **Independent workload, application, and recovery cell reconciliation (`fos-844r`):** Evaluates G3 workload cells, native application cells, and recovery cells independently across repeated runs so any omitted G3 workload cell is detected and reported distinctly from passing application and recovery results.
* **Exclusions:** Bare-metal Apple Silicon hardware execution (AIC, Apple DART MMIO register programming, Apple NVMe/ANS, and M-series boot via m1n1/UEFI) and live G5 `§30.4` bare-metal performance campaigns (explicitly marked `did_not_run` in `scripts/test_frm15_e2e.py`; Simulated/Static verification never claims bare-metal Apple Silicon execution).

## Objects and transitions

1. **16 KiB page-table & block manager (`Granule16KTable`, `Granule16KRetirementToken`).**
   * *Owner:* Frame 16 KiB MMU contract (`fos-frame-api::granule16k`).
   * *Precondition:* Base mappings align to `16 KiB`; block mappings use `32 MiB` L2 blocks only (L1 blocks rejected). No overlapping virtual ranges or mixed-permission aliases.
   * *Linearization point:* `map_16k` / `map_l2_32m` validates alignment, block level, and permissions before publishing; `begin_unmap` removes active visibility and issues `Granule16KRetirementToken`; `retire` releases the frame only after TLB invalidation completes.
   * *Terminal state:* Retired frame released once; independent reference map matches active state on every step.
   * *Recovery path:* Unaligned addresses, L1 block requests, or premature retirement fail closed with zero table mutation.

2. **4 KiB-on-16 KiB ELF admission checker (`admit_4k_elf_on_16k`, `Elf16KDecision`).**
   * *Owner:* Frame/Graft loader handoff boundary (`fos-frame-api::granule16k`).
   * *Precondition:* Caller supplies 4 KiB-aligned ELF `PT_LOAD` segments with typed `ElfSegPerm` (`Read`, `ReadWrite`, `ReadExec`).
   * *Linearization point:* Detects any 16 KiB granule containing both executable and writable segments and deterministically outputs `AdmittedDirect`, `IsolatedSplitCopies`, `RouteTo4KVessel`, or `Err(MixedPermission16KGranule)` without installing a mixed-permission frame.
   * *Terminal state:* Every admitted 16 KiB host granule holds strictly homogeneous W^X permissions (`FOS-INV-11`).
   * *Recovery path:* Rejection leaves address space untouched; no mixed-permission alias is ever created.

3. **Versioned firmware handoff map (`Handoff16KMap`).**
   * *Owner:* Boot handoff validator (`fos-frame-api::granule16k`).
   * *Precondition:* Every reserved extent aligns to `16 KiB` and is non-overlapping.
   * *Linearization point:* `stage_generation` validates a candidate handoff map; `commit_generation` atomically promotes the accepted generation; `abort_generation` discards failed retry maps without disturbing the last accepted generation or reserved 16 KiB extents.
   * *Terminal state:* Single accepted generation with intact reserved 16 KiB extents.
   * *Recovery path:* Rejected or stale retry maps leave the accepted generation unchanged.

4. **Subpage BAR & locality mediator (`SubpageBarMediator`).**
   * *Owner:* Frame register mediation (`fos-frame-api::granule16k`).
   * *Precondition:* Permitted subpage window `[offset, offset + len)` and allowed TPM locality (`0`) lie inside a 16 KiB granule containing adjacent device registers or forbidden localities.
   * *Linearization point:* `mediated_read` / `mediated_write` checks locality, alignment, width (`1`/`2`/`4`/`8` B), and exact range containment `[addr, addr + width) <= [offset, offset + len)` before touching the backing window.
   * *Terminal state:* Permitted access completes; adjacent register bytes outside the BAR remain unreadable and unwritable.
   * *Recovery path:* Crossing or forbidden-locality requests fail closed (`SubpageAccessCrossesBarRange` / `ForbiddenLocality`) with zero adjacent register exposure.

5. **Heterogeneous topology, DART harness, and G5 cell matrix (`HeterogeneousTopology16K`, `AppleDartHarness`, `G5WorkloadMatrix`).**
   * *Owner:* Frame platform discovery, isolation, and G5 verification contracts.
   * *Precondition:* Configured CPU clusters (P/E cores), DART admitted 16 KiB ranges + adjacent sentinel, and frozen required G3/app/recovery cell lists.
   * *Linearization point:* Only joined CPUs with live timer observations appear in participating topology/clock records; DART bounds checks trap out-of-range accesses before mutating the neighboring sentinel; `G5WorkloadMatrix::evaluate` reconciles each cell category independently.
   * *Terminal state:* Accurate participating CPU/clock snapshot, intact sentinel, and separated per-category verdicts.
   * *Recovery path:* Delayed CPUs remain excluded until joined; out-of-bounds DMA faults without modifying sentinel; omitted G3 workload cells fail the matrix explicitly.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `crates/frame/fos-frame-api/src/granule16k.rs` is `#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(clippy::let_underscore_must_use)]`, zero external dependencies. | `registry-check` (`GOV.02`) and MIR unsafe gate (`GOV.09`). |
| `FOS-INV-11` | `admit_4k_elf_on_16k` and `Granule16KTable` forbid mixed writable+executable 16 KiB granules and L1 blocks. | Focused unit & seeded-defect controls in `crates/frame/fos-frame-api/tests/frm15_granule16k.rs` (gated in `scripts/landing_gate.py`). |
| `FOS-INV-24` | `SubpageBarMediator` and `AppleDartHarness` forbid subpage BAR crossings, forbidden TPM localities, and out-of-bounds device writes into neighboring sentinels. | Unit & seeded-defect controls in `tests/frm15_granule16k.rs` and `scripts/test_frm15_e2e.py`. |

## Failures

* **L1 block or unaligned 16 KiB mapping (`fos-zshh`):** Rejected with `L1BlockForbiddenOn16K` / `Unaligned16KAddress`; premature frame reuse refused with `PendingTlbInvalidation`.
* **4 KiB RX+RW ELF collision in one 16 KiB granule (`fos-ypox`):** Refused (`MixedPermission16KGranule`), split onto disjoint 16 KiB granules, or routed to a 4 KiB Vessel — never mapped W+X.
* **Invalid retry handoff map (`fos-eaj1`):** Rejected without altering the previously accepted generation or dropping reserved 16 KiB extents.
* **Subpage BAR crossing or locality-2 access (`fos-iwm4`):** Refused (`SubpageAccessCrossesBarRange` / `ForbiddenLocality`) without reading or modifying adjacent registers.
* **Delayed secondary CPU/timer (`fos-33nn`), out-of-bounds DART access (`fos-zjfz`), omitted G3 workload cell (`fos-844r`):** Excluded from participating topology/clock records until joined; refused with intact sentinel; reported distinctly in `missing_g3_workloads`.

## Nerve interface

`FRM.15` is a kernel Frame interface with no external Nerve RPC endpoint.

* **Caller:** Kernel Nucleus, Graft 16 KiB ELF loader check, Frame bring-up, and lab/gate harnesses (`scripts/test_frm15_e2e.py`).
* **Rights & effects:** Kernel-internal only (`R0` inspection/reconciliation; `R1` bounded in-memory table, handoff, mediation, and topology transitions).
* **Evidence & fields exposed:** Machine-readable JSONL events carry `run_id`, `attempt`, `case_id`, `step`, `embedding` (`Simulated` vs `Native`), `granule=16384`, `expected`, `observed`, `first_divergence`, and redacted replay commands. No raw secrets or register payloads appear in diagnostics.

## Lab scenarios

1. **`fos-zshh` (16 KiB tables, 32 MiB L2 blocks, split boundary):** Reject L1 blocks and unaligned 16 KiB mappings, exercise a range spanning two 16 KiB granules, verify against an independent reference map, and require invalidation before frame retirement.
2. **`fos-ypox` (4 KiB ELF permissions in one 16 KiB granule):** Place adjacent 4 KiB `RX` and `RW` segments in one 16 KiB granule; verify rejection, disjoint 16 KiB split isolation, and 4 KiB Vessel routing with zero mixed-permission frames; verify seeded defect fails invariants.
3. **`fos-eaj1` (Firmware handoff retries):** Vary handoff maps across retries, abort invalid attempts, retain only the accepted generation, and preserve reserved 16 KiB extents.
4. **`fos-iwm4` (Subpage BAR & TPM locality mediation):** Permit in-range locality-0 accesses while rejecting subpage crossings and locality-2 accesses without exposing adjacent registers.
5. **`fos-33nn` (Heterogeneous topology & delayed secondary CPU/timer):** Delay one secondary CPU and its timer interrupt; prove topology and clock records report only actual participating CPUs until join completes.
6. **`fos-zjfz` (Apple DART 16 KiB isolation harness):** Attempt out-of-bounds device access adjacent to an admitted 16 KiB mapping; prove refusal and unchanged neighboring sentinel.
7. **`fos-844r` (G5 workload/application/recovery matrix):** Omit one G3 workload cell while application and recovery cells pass; prove the missing G3 cell is detected distinctly from application and recovery verdicts.
8. **`fos-o2nz` (Integrated contract runner):** `scripts/test_frm15_e2e.py` executes all seven compiled Rust unit/negative-control rows across two clean attempts plus missing-binary exit-2 control, reporting bare-metal Apple Silicon hardware execution explicitly as `did_not_run`.

## Open questions

* **`OQ-FRM15-01` (default, owner: kernel):** Default admission policy for non-relocatable 4 KiB-aligned Linux ELF binaries whose `RX` and `RW` segments share a 16 KiB granule (`RouteTo4KVessel` when Vessel is available, otherwise fail-closed `RejectBeforeAccess`; never map mixed-permission `W+X`).
