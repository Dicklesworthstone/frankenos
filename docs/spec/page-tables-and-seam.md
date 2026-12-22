# Page tables, TLB shootdown, and Frame seam conformance

## Scope

This specification fixes the `FRM.05` page-table interface and TLB shootdown contract (`fos-zyju8`: `fos-b8s5`, `fos-5oti`, `fos-lpmw`, `fos-0pmt`, `fos-okdo`, `fos-hmyw`, `fos-s73e`) and the `FRM.17` Frame seam conformance suite (`fos-bufr8`: `fos-2b2f`, `fos-bezq`, `fos-8jsq`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.1, 6.2, 6.3, 6.11, 6.13, 9.5, 9.6 and `DEC-02`. First gate: `G1`.

* **Principal:** Kernel Frame (`fos-frame-api`, `fos-frame-x86_64`, `fos-frame-aarch64`) and the `fos-lab` simulator backend. Nucleus consumes only the safe interface in `fos-frame-api`.
* **Supported increment:**
  * Compile-time W^X `Perm` enum (`None`, `Read`, `ReadWrite`, `ReadExec` only; writable-and-executable is inexpressible), `Granule` (`Page4K`, `Page16K`), private-field `TableEntry`, typed `PageTable` transitions forbidding kernel/page-table frame mapping into user roots, and generation-bound `RetirementToken` (`fos-b8s5`).
  * `x86_64` per-CPU PCID ownership (`1..=4095`, reserving `PCID 0` for the safe kernel-only root), LRU eviction with mandatory flush before numeric reuse, and non-global (`PTE.G == 0`) user leaf enforcement (`fos-5oti`).
  * `aarch64` ASID isolation (`TTBR0` ASID with `TCR_EL1.A1 = 0`, reserving `ASID 0` for the empty idle root), active-CPU pinning across rollover with global inner-shareable flush before numeric reuse, and strict Break-Before-Make (`fos-lpmw`).
  * Active/idle/offline CPU membership tracking with safe replacement root on park/idle, store-load ordering on departure, and entry generation recheck plus stale-tag flush on wake (`fos-0pmt`).
  * Separate instruction publication (`sync_icache_for_exec`) consuming `WriterRetirementEvidence` and tracking `mapping_gen` and `exec_gen` independently per CPU (`fos-okdo`).
  * Huge-page splitting (`2 MiB` at `4 KiB` granule, `32 MiB` at `16 KiB` granule) under Break-Before-Make with `SPLITTING(g)` companion state, parked concurrent readers, remote acknowledgement barriers, and lock-held wait refusal (`fos-hmyw`).
  * A probe that runs on every CPU of a booted guest, and unchanged on a model (`ProbeGate`, `fos-zyju8`): the boot CPU changes where one address leads, then the code there. After every CPU has acknowledged, none may read the old frame or run the old code.
  * Unified Frame seam conformance harness (`FrameSeamBackend`, `SEAM_VECTORS`, `compare_backends`) executing identical typed vectors across the Simulated, `x86_64`, and `aarch64` backends, classifying deliberately unimplemented vectors distinctly as `SeamOutcome::Unsupported`, and catching any seeded single-backend divergence (`fos-2b2f`, `fos-bezq`, `fos-8jsq`).
* **Exclusions:** Hardware `INVLPGB`/`TLBSYNC` silicon tuning, x86_64 shootdown by interrupt (in the live probe a CPU that polls shared memory is told to run `INVLPG`; the interrupt route waits for `FRM.07` `PerCpu`/`Ipi` on `fos-902ae`), and G4 hardware MTE tag assignment (`FRM.13`, deliberately classified `Unsupported`).

## Objects and transitions

1. **Typed permission & descriptor (`Perm`, `Granule`, `TableEntry`, `RetirementToken`).**
   * *Owner:* Frame page-table seam (`fos-frame-api::mmu`).
   * *Precondition:* Caller supplies a granule-aligned physical address, a `FrameKind` permitted in user roots (`Anon`, `Sealed`, `Dma` — never `PageTable` or kernel-private), and a `Perm` variant (`None`, `Read`, `ReadWrite`, `ReadExec`). Raw integer forging is forbidden by private fields and compile-fail doctests. No address and no frame that the new leaf covers belongs to another leaf of the table, whether that one is valid or being broken, and also if one of the two is huge.
   * *Linearization point:* Typed transition from `Invalid -> Valid(gen)` or `Valid(g1) -> Breaking(g1) -> Invalid -> Valid(g2)` (with `RetirementToken` issued only on break/unmap and bound to `(root, va, paddr, mapping_gen)`).
   * *Terminal state:* Retired frame released to the allocator only after every active/parked CPU invalidation obligation for `mapping_gen` is satisfied and the matching `RetirementToken` is consumed once.
   * *Recovery path:* Any invalid transition (misalignment, forbidden `FrameKind`, unretired token, stale generation, direct overwrite requiring Break-Before-Make) returns a typed `MmuError` with zero mutation of page tables or frame ownership.

2. **PCID & ASID tag allocators (`PcidSpace`, `AsidSpace`).**
   * *Owner:* Per-architecture translation tag state in `fos-frame-api::mmu` (exercised by `fos-frame-x86_64` and `fos-frame-aarch64`).
   * *Precondition:* `PCID 0` / `ASID 0` reserved exclusively for the safe kernel-only / empty idle root. Active CPUs pin their live tag across rollover.
   * *Linearization point:* On tag eviction (`PcidSpace`) or epoch rollover (`AsidSpace`), the old tag's cached translations are flushed before numeric reuse is published to the new `(root, root_gen)`.
   * *Terminal state:* All CPUs parked on safe root `0` with zero stale cross-root translations.
   * *Recovery path:* Exhaustion triggers epoch rollover + flush rather than aliasing a live tag; seeded omitted-flush controls surface `StaleTlbSentinel` / `CrossRootAsidLeak` immediately at access.

3. **Shootdown, instruction publication & huge-split coordinator (`ShootdownDomain`).**
   * *Owner:* Frame shootdown state machine (`fos-frame-api::mmu`).
   * *Precondition:* CPU departure installs the safe replacement root (`RootId(0)`) and executes the store-load barrier before clearing active membership. `sync_icache_for_exec` requires `WriterRetirementEvidence` matching the current `(root, va, code_gen)` and forbids writable aliases. `begin_huge_split` requires preallocated child table backing and zero held table locks while waiting for remote acknowledgements.
   * *Linearization point:* (a) Wake publishes active membership then compares `cached_gen` against `root_gen` and flushes stale tags before returning; (b) `sync_icache_for_exec` advances `icache_synced_gen[cpu]` to `exec_gen`; (c) `finish_huge_split` installs subpage descriptors and wakes parked readers only once `acked_cpus == target_cpus`.
   * *Terminal state:* Every invalidated or split translation is retired across all active and waking CPUs; all parked readers observe coherent subpages without seeing a hole.
   * *Recovery path:* Stale ACKs, premature split completion, stale writer evidence, or lock-held IPI wait attempts fail closed without advancing generation or dropping parked waiters; requester death still allows roll-forward or restore through the same acknowledgement barrier.

4. **Frame seam conformance runner (`FrameSeamBackend`, `SeamOutcome`, `ConformanceReport`).**
   * *Owner:* Cross-backend conformance harness (`fos-frame-api::seam`) implemented by `SimulatedFrameBackend`, `fos-frame-x86_64::seam::X86FrameBackend`, and `fos-frame-aarch64::seam::ArmFrameBackend`.
   * *Precondition:* Frozen vector list `SEAM_VECTORS` executed independently on each backend without sharing mutable state.
   * *Linearization point:* Each vector returns exactly one of `SupportedOk(digest)`, `Refused(SeamRefusal)`, or `Unsupported(UnsupportedVector)`. `compare_backends` compares all supported/refused outcomes pairwise and verifies deliberately unimplemented vectors stay `Unsupported`.
   * *Terminal state:* `ConformanceReport` with zero divergences and exact per-class counts (`identical_supported`, `identical_refused`, `classified_unsupported`).
   * *Recovery path:* Any discrepancy records the exact first differing vector, both backend names, and both outcomes, failing the gate immediately.

5. **Multi-CPU probe (`ProbeGate`).**
   * *Owner:* the boot CPU, once, before Nucleus runs. The address is the first page of the loaded program's window, whose tables must be empty. It is supervisor only until the two tasks of `fos-zpsb` run there ([trap-and-user.md](trap-and-user.md)).
   * *Precondition:* a CPU takes part if it joined before the owner began. A later one does nothing.
   * *Linearization point:* a step begins when every CPU has acknowledged the one before. No CPU uses the address while it leads nowhere, since a fault in the kernel ends the boot.
   * *Terminal state:* the tables are empty again, or no loaded program can be mapped.
   * *Recovery path:* if a CPU stops acknowledging, the address stays mapped, because that CPU may still use it, and the line says `fail`.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `fos-frame-api` is `#![forbid(unsafe_code)]`; `fos-frame-x86_64::seam` and `fos-frame-aarch64::seam` contain zero `unsafe` blocks. | `registry-check` (`GOV.02`) and MIR unsafe gate (`GOV.09`). |
| `FOS-INV-11` | `Perm` excludes `RW+X`; `TableEntry` fields are private; `make_leaf_4k` and `make_el1_page_4k` reject `W+X`, `PTE.G`, and missing `UXN`; `sync_icache_for_exec` forbids writable aliases. | Compile-fail doctests on `Perm` and `TableEntry`; W^X vectors in `SEAM_VECTORS`; live QEMU `wx_ok=1` and `info_write_fault=1` markers. |
| `FOS-INV-27` | `RetirementToken` binds `(root, va, paddr, mapping_gen)`; `PcidSpace`, `AsidSpace`, and `ShootdownDomain` forbid frame reuse, PCID/ASID recycle, wake access, and huge-split publication until required invalidations and acknowledgements complete. | Omitted-flush, stale-token, stale-ACK, parked-CPU wake, and delayed-icache negative controls in `tests/frm05_frm17.rs` and `scripts/test_frm05_e2e.py`. Kani proofs of every step (`fos-frame-api/src/mmu/proofs.rs`). |

## Failures

* **Stale or mismatched retirement token (`fos-b8s5`):** Passing a `RetirementToken` from generation `g1` to retire or complete generation `g2` fails closed with `MmuError::StaleRetirementToken` without releasing any frame or mutating live mappings.
* **PCID/ASID reuse without flush (`fos-5oti`, `fos-lpmw`):** Normal mode enforces flush-before-reuse; seeded omitted-flush negative controls trap immediately on the first access (`StaleTlbSentinel`, `CrossRootAsidLeak`).
* **Parked/idle CPU wake after invalidation (`fos-0pmt`):** Wake rechecks `root_gen` and flushes stale tags before access; seeded omitted-wake-flush traps with `StaleTranslationOnWake`.
* **Delayed or missing instruction sync (`fos-okdo`):** Fetching on core 1 after core 0 writes code without `sync_icache_for_exec(cpu=1, evidence)` fails closed with `StaleInstructionCache`; stale `WriterRetirementEvidence` fails with `StaleWriterEvidence`.
* **Premature split completion, stale ACK, or lock-held IPI wait (`fos-hmyw`):** Refused with `PendingRemoteAcks`, `StaleShootdownAck`, or `LockHeldAcrossShootdown`; concurrent readers on subpage 500 park (`ParkedOnSplitting`) instead of seeing a hole.
* **Single-backend seam divergence or misclassified unsupported vector (`fos-2b2f`, `fos-bezq`, `fos-8jsq`):** `compare_backends` fails immediately and reports the exact vector and disagreeing outcomes; `scripts/test_frm17_e2e.py` exits `1` on divergence and `2` when prerequisite binaries or QEMU firmware are absent.

## Nerve interface

`FRM.05` and `FRM.17` are kernel Frame interfaces and verification suites with no external Nerve RPC endpoint.

* **Caller:** Kernel Nucleus (`fos-nucleus-vm`, `fos-nucleus-region`), Frame bring-up (`fos-boot`, `fos-frame-x86_64`, `fos-frame-aarch64`), and lab/gate harnesses (`scripts/test_frm05_e2e.py`, `scripts/test_frm17_e2e.py`).
* **Rights & effects:** Kernel-internal only (`R0` inspection/conformance evaluation; `R1` bounded in-memory page-table and shootdown transitions).
* **Evidence & fields exposed:** Machine-readable JSONL events carry `run_id`, `attempt`, `case_id`, `step`, `embedding` (`Simulated` vs `Native`), `isa`, `granule`, `expected`, `observed`, `first_divergence`, and redacted replay commands. Keep raw payloads, physical addresses, and secrets out of logs.

## Lab scenarios

1. **`fos-b8s5` (Typed transitions & retirement tokens):** Exercise `4 KiB` and `16 KiB` granules, compile-fail `RW+X` and forged-`TableEntry` doctests, forbidden `PageTable`/`KernelPrivate` user mapping refusal with unchanged ownership, and reuse of a `RetirementToken` on the wrong mapping generation (must refuse).
2. **`fos-5oti` (x86_64 PCID ownership & rollover):** Saturate per-CPU PCID slots to force LRU eviction and rollover while a prior owner holds a cached sentinel; verify clean flush prevents leakage and seeded omitted-flush catches the sentinel leak.
3. **`fos-lpmw` (Arm ASID isolation & Break-Before-Make):** Switch Arm roots with a warm secret translation across ASID exhaustion with pinned active CPUs; verify clean rollover + BBM prevents leakage and seeded omitted-rollover-flush catches `CrossRootAsidLeak`.
4. **`fos-0pmt` (Active/idle CPU retirement):** Park CPU 1 onto safe root `0`, invalidate root `1` while CPU 1 is parked, wake CPU 1, and verify first access flushes stale tags (and seeded omitted-wake-flush catches `StaleTranslationOnWake`).
5. **`fos-okdo` (Separate instruction publication):** Write code on core 0, retire writer, publish `ReadExec`, verify core 1 fetch fails before `sync_icache_for_exec` and succeeds only after core 1 completes cache synchronization; verify stale writer evidence fails.
6. **`fos-hmyw` (Huge-page split under BBM):** Split a `2 MiB` (`4 KiB` granule) and `32 MiB` (`16 KiB` granule) huge page; delay CPU 1's ACK, park a concurrent reader on subpage 500 mid-split, reject lock-held IPI wait, stale ACK, and premature finish, then complete on final ACK and verify coherent subpage 500 read.
7. **`fos-2b2f`, `fos-bezq`, `fos-8jsq` (`FRM.17` seam conformance):** Run all `SEAM_VECTORS` across `SimulatedFrameBackend`, `X86FrameBackend`, and `ArmFrameBackend`; require 100% agreement on supported/refused vectors, separate `Unsupported` classification for `Granule16K` on `x86_64` and `HardwareMteTagCheck` on all three backends, and verify seeded behavioral defects in any single backend are caught immediately. Join with live dual-ISA QEMU guest conformance markers in `scripts/test_frm17_e2e.py` and `scripts/test_frm05_e2e.py`.
8. **`fos-zyju8` (proofs):** Kani takes any state that keeps a rule, makes one step with any arguments and shows that the rule still holds (`fos-frame-api/src/mmu/proofs.rs`). The rules: two mappings share no address and no frame, a frame leaves only by its own token, a PCID or ASID never shows another root, no processor runs on an old translation once no answer is owed or on code it did not synchronise with, and a split waits for every answer. Four controls leave out one check each and must break. The bounds: a table of four slots, three PCIDs or four ASIDs, one cached translation, eight processors (three for the ASIDs), four steps of a split. `scripts/test_frm11_e2e.py --lane kani` runs them with the pinned Kani. They are about the model that the lab and both backends share. They say nothing of the tables a guest runs on, the processors' caches or memory order.

## Open questions

* **`OQ-MMU-01` (default, owner: kernel):** Default `x86_64` PCID cache depth per CPU (`4095` hardware PCIDs, configurable down to `2..=4095` for deterministic rollover testing; `PCID 0` always reserved for safe kernel-only root).
* **`OQ-MMU-02` (default, owner: kernel):** `aarch64` ASID width selection (`8`-bit `1..=255` conservative fallback when `ID_AA64MMFR0_EL1.ASIDBits == 0`, `16`-bit when `== 2`; `ASID 0` always reserved for empty idle root).
