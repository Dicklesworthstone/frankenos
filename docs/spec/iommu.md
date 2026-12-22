# IOMMU management, DMA regions, and interrupt remapping

## Scope

This specification fixes the `FRM.09` IOMMU management, DMA region, and interrupt remapping contract (`fos-cgfg2`: `fos-jkt9`, `fos-glhb`, `fos-k5lp`, `fos-mkj2`, `fos-pwgh`, `fos-ls0x`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.2, 6.12, 6.16, and 11.1 (`DEC-02`, `DEC-13`, `DEC-21`, `DEC-30`), guarding `FOS-INV-24`. First gate: `G3`.

* **Principal:** Kernel Frame (`fos-frame-api::iommu`) and its `fos-lab` simulator backend. Nucleus (`devd` supervision, driver grants, and memory quarantine) consumes only the safe `#![no_std]` `#![forbid(unsafe_code)]` interface in `fos-frame-api`.
* **Supported increment:**
  * **Hardware IOMMU family & capability admission (`fos-jkt9`):** Models all three target hardware families (`IntelVtd`, `AmdVi`, `ArmSmmuV3`), ingesting validated ACPI `Dmar` (`DRHD`, `RMRR`, device scopes) and `Ivrs` (`IVHD`, `IVMD` scopes/flags/exclusion ranges) tables from `fos-frame-api::acpi`, plus Arm SMMUv3 platform-reserved windows. Computes conservative transitive `IsolationGroup`s across DMA requester aliases, PCI multifunction/peer paths lacking ACS, shared interrupt routing, and shared reset boundaries; excludes firmware reserved windows from the frame allocator; binds unity mappings strictly to verified requester scopes; attaches a default-blocking domain before enabling bus mastering; refuses partial ownership of a shared reset group with a reserved window; and fences/quarantines affected domains on topology changes.
  * **Rights- and direction-constrained `DmaRegion` (`fos-glhb`):** Enforces `DmaRights` (`ReadOnly`, `WriteOnly`, `ReadWrite`) and `DmaDirection` (`ToDevice`, `FromDevice`, `Bidirectional`) before programming translations, denying device writes on a read-only grant with zero translation mutation, rejecting overlapping IOVAs, allocator/reserved-window overlaps, and MSI-X/PBA subpage granule aliases. Binds `sync_for_device` and `sync_for_cpu` to ownership transfer (`Cpu` vs `Device`), complete cache-line ranges, non-coherent Arm clean/invalidate + outer-shareable ordering, coherent ordering retention, single-writer cache-line isolation, and bounce-buffer fallback signaling.
  * **Synchronous IOMMU and device/ATC invalidation (`fos-k5lp`):** Separates host IOMMU context/IOTLB invalidation from device ATS/ATC invalidation (issued while ATS can still complete, prior to disabling ATS) and platform posted-DMA drain. Binds `DmaRetirementToken` to `(domain_id, iova, paddr, mapping_gen, epoch)`, forbidding frame reuse while either IOMMU invalidation, delayed device ATC invalidation, or drain remains pending, and rejecting untrusted driver acknowledgements as release authority.
  * **Interrupt remapping across all three families (`fos-mkj2`):** Enforces `Legacy32Bit` low-ID affinity (`apic_id <= 254`, refusing `255` broadcast and sparse IDs `>= 255`), `IntelVtdEim` (requiring DMAR `intr_remap`, `!x2apic_opt_out`, and EIM enable/readback for sparse IDs `>= 255`), `AmdViGa128Xt` (requiring `GASup` and `XTSup` capability probe plus enable/readback for 128-bit GA entries with extended destinations in XT mode), and `ArmSmmuV3Its` stream-scoped routing. Blocks forged vectors not granted to the requesting device and blocks stale vectors after reassignment so delivery reaches neither the new tenant nor the retired handler.
  * **Wedged-hardware retirement & persistent charged quarantine (`fos-pwgh`):** Enforces trusted reset profiles (`Flr100Ms`, `D3HotToD0`, `SecondaryBusReset` with whole-group fencing, `VirtioStatusZeroReadback`), rejects state-retaining power transitions as reset proof, and on final drain timeout transitions the domain and all pinned frames into indefinite `Quarantined` state retaining the full supervisor budget charge across retries without recycling any frame until a trusted kernel retirement proof completes.
* **Exclusions:** Real hardware MMIO register programming for Intel VT-d, AMD-Vi, and Arm SMMUv3 (`fos-frame-x86_64`, `fos-frame-aarch64`), QEMU emulated IOMMU (`intel-iommu` / `amd-iommu` / `smmuv3`) guest marker execution, and bare-metal `LAB.12` reference-hardware qualification after `DRV.05` (those remain explicitly unrun / `did-not-run` until wired in their respective lanes; Simulated/Static contract verification never claims Native/QEMU IOMMU execution).

## Objects and transitions

1. **Topology & isolation-group registry (`IommuController`, `IsolationGroup`, `ReservedWindow`).**
   * *Owner:* Frame IOMMU subsystem (`fos-frame-api::iommu`).
   * *Precondition:* Platform firmware tables (`Dmar` / `Ivrs` / SMMUv3 descriptors) parsed and validated; every device carries its PCI requester ID, ACS status, peer/alias/interrupt/reset dependency edges, and current `topology_gen`. Every device starts in a default-blocking domain with bus mastering disabled.
   * *Linearization point:* Transitive closure over `(dma_alias | peer_path | interrupt_shared | reset_shared)` partitions devices into immutable `IsolationGroup`s for `topology_gen`. Admitting a group to a protection domain requires ownership of the *entire* group and every compatible `ReservedWindow` in its scope, with zero overlap against unowned sibling devices or incompatible firmware trust boundaries.
   * *Terminal state:* Group attached to one active `IommuDomain` bound to `(group_id, topology_gen, epoch)`, with firmware reserved windows excluded from the allocator and scoped unity mappings installed only for verified requesters.
   * *Recovery path:* Partial-group requests, cross-boundary reserved-window claims, or stale `topology_gen` fail closed with typed `IommuError` and zero domain/table mutation. A topology change bumps `topology_gen`, fences all affected groups, and quarantines active domains pending requalification.

2. **Translation domain & `DmaRegion` (`IommuDomain`, `DmaMapping`, `DmaRegion`).**
   * *Owner:* Frame IOMMU domain bound to one `IsolationGroup` and epoch.
   * *Precondition:* Caller supplies a pinned physical frame range outside all `ReservedWindow`s and protected MMIO/MSI-X granules, with explicit `DmaRights` and `DmaDirection` compatible with the grant (`ReadOnly` grants forbid device-writable mappings before translation programming). Cache-line granularity (`64 B`) cannot be shared across independent writers.
   * *Linearization point:* `map_dma` validates rights/direction/bounds/conflicts first and only then publishes the `(iova -> paddr, perms, mapping_gen)` entry. `sync_for_device` transfers ownership `Cpu -> Device` with required cache clean/invalidate and outer-shareable barrier (or ordering barrier on coherent hosts); `sync_for_cpu` transfers `Device -> Cpu` after device completion.
   * *Terminal state:* Unmapped and retired only after `DmaRetirementToken` satisfies IOMMU invalidation, device ATC invalidation (when ATS is active), and posted DMA drain.
   * *Recovery path:* Any rights mismatch, unaligned/overlapping range, cache-line collision, CPU access during device ownership, or DMA fault leaves tables unchanged, records a typed `DmaFaultRecord`, and refuses unsafe reuse.

3. **Synchronous invalidation & retirement proof (`InvalidationState`, `DmaRetirementToken`, `RetirementProof`).**
   * *Owner:* Frame IOMMU controller (`fos-frame-api::iommu`).
   * *Precondition:* Translation entry removed or domain switched to blocking before invalidation begins. If ATS is enabled on the device, ATC invalidation is issued while the protocol remains enabled and awaited before disabling ATS.
   * *Linearization point:* `complete_iommu_invalidation` records host context/IOTLB completion; `complete_device_atc_invalidation` records device ATC completion; `complete_platform_drain` records posted-traffic drain. Only once all required barriers for `mapping_gen` complete does `retire_frame(token)` release the pinned frame.
   * *Terminal state:* Frame returned to allocator (`Retired`) with consumed single-use `DmaRetirementToken`.
   * *Recovery path:* Calling `retire_frame` while device ATC or IOMMU invalidation is still pending, presenting a stale/forged token, or presenting a driver-originated acknowledgement fails closed (`PendingDeviceInvalidation`, `PendingIommuInvalidation`, `StaleRetirementToken`, `UntrustedDriverAck`) without recycling the frame.

4. **Interrupt remapping table (`IrteTable`, `IrteEntry`, `IrteMode`).**
   * *Owner:* Frame IOMMU controller (`fos-frame-api::iommu`).
   * *Precondition:* Mode enabled only after hardware feature probe and enable/readback verification (`IntelVtdEim`, `AmdViGa128Xt` requiring `GASup && XTSup`, `ArmSmmuV3Its`, or conservative `Legacy32Bit` capped at `apic_id <= 254`).
   * *Linearization point:* `program_irte` binds `(irte_idx, requester_id, vector, dest_cpu, domain_id, epoch)`. Reassignment invalidates the prior entry, advances `epoch`, and commits the replacement only after IRTE cache invalidation completes.
   * *Terminal state:* `deliver_interrupt` delivers only when `(requester_id, vector, epoch)` matches an active entry; retired entries never deliver.
   * *Recovery path:* Forged vectors, mismatched requester IDs, sparse destination IDs under `Legacy32Bit`, unverified `GASup`/`XTSup` or EIM readback, and stale vectors after reassignment fail closed and append an `InterruptFaultRecord` without delivering to either the retired handler or the new tenant.

5. **Trusted reset & charged quarantine (`QuarantineObligation`, `ResetProfile`).**
   * *Owner:* Kernel supervisor obligation (`devd` budget payer) enforced by `IommuController`.
   * *Precondition:* Domain teardown fences submissions and freezes the domain so only quarantined buffers remain reachable. `SecondaryBusReset` requires every member of the `IsolationGroup` fenced first; state-retaining power transitions are rejected.
   * *Linearization point:* On `DrainOutcome::TimedOut`, the controller locks the domain into `DomainState::Quarantined`, preserves every pinned frame, and retains `quarantine_charge_bytes` across every subsequent retry.
   * *Terminal state:* Either indefinite charged quarantine (frames never recycled) or clean `Retired` release after a trusted reset + synchronous invalidation + completed drain produces a kernel `RetirementProof`.
   * *Recovery path:* Timeout on retry increments `retry_count` and preserves every pin and charge intact; attempting to reclaim frames or reassign a quarantined device fails closed (`DomainQuarantined`).

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `crates/frame/fos-frame-api/src/iommu.rs` is `#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(clippy::let_underscore_must_use)]`, zero external dependencies. | `registry-check` (`GOV.02`) and MIR unsafe gate (`GOV.09`). |
| `FOS-INV-24` | `IommuController`, `IsolationGroup`, `DmaRegion`, `IrteTable`, and `IommuOracle::verify_invariants()` enforce complete-group ownership, reserved-window exclusion, pre-map rights/direction validation, cache-line ownership, synchronous host+ATC invalidation before frame reuse, interrupt source/vector/epoch authorization, and persistent charged quarantine on drain timeout. | Focused unit & seeded-defect negative controls in `crates/frame/fos-frame-api/tests/frm09_iommu.rs` (wired into `scripts/landing_gate.py`) and integrated runner `scripts/test_frm09_e2e.py`. |

## Failures

* **Partial group ownership or reserved-window boundary violation (`fos-jkt9`):** Attempting to admit a subset of a shared reset/alias/peer group, or a group whose reserved window spans an unowned sibling or overlaps free allocator frames, fails closed with `PartialGroupOwnership` or `ReservedWindowBoundaryViolation` and leaves bus mastering disabled in the default-blocking domain.
* **Device write on a read-only grant (`fos-glhb`):** Rejected before any page-table/domain translation is installed (`WriteOnReadOnlyGrant`); DMA access outside mapped bounds or with wrong direction faults and logs `DmaFaultRecord`; CPU access during device ownership or shared cache-line collision returns `OwnershipViolation` / `SharedCacheLine`.
* **Delayed device ATC invalidation or untrusted driver ack (`fos-k5lp`):** Frame reuse after host IOMMU invalidation while device ATC invalidation is still pending fails closed (`PendingDeviceInvalidation`); driver acknowledgements are refused (`UntrustedDriverAck`); stale tokens are refused (`StaleRetirementToken`).
* **Forged or stale interrupt vector (`fos-mkj2`):** Unverified `GASup`/`XTSup`/EIM readback refuses extended mode (`ExtendedModeNotQualified`); sparse APIC ID `>= 255` under `Legacy32Bit` returns `DestinationRequiresExtendedMode`; forged vectors and stale vectors post-reassignment return `InterruptBlocked` with `InterruptFaultRecord` and zero delivery to either new tenant or retired handler.
* **Final drain timeout and wedged device (`fos-pwgh`):** Transitions domain to `DomainState::Quarantined`, retains every pinned frame and full supervisor byte charge across repeated retries, rejects state-retaining power resets, and refuses frame reuse or device reassignment until a trusted kernel retirement proof completes.

## Nerve interface

`FRM.09` is a kernel Frame interface with no external Nerve RPC endpoint.

* **Caller:** Kernel Nucleus (`fos-nucleus-region` driver/device grants, `devd` supervision), Frame architecture crates (`fos-frame-x86_64`, `fos-frame-aarch64`), and lab/gate harnesses (`scripts/test_frm09_e2e.py`).
* **Rights & effects:** Kernel-internal only (`R0` inspection/oracle verification; `R1` bounded in-memory domain, translation, IRTE, and quarantine state transitions).
* **Evidence & fields exposed:** Machine-readable JSONL events carry `run_id`, `attempt`, `case_id`, `step`, `embedding` (`Simulated` vs `Native`), `family` (`IntelVtd`/`AmdVi`/`ArmSmmuV3`), `expected`, `observed`, `first_divergence`, and redacted replay commands. No raw DMA payload bytes or secrets appear in logs.

## Lab scenarios

1. **`fos-jkt9` (Topology, reserved windows, and reset groups):** Construct transitive isolation groups combining PCI alias, missing-ACS peer path, shared interrupt, and shared reset edges alongside DMAR RMRR and IVRS IVMD windows; prove full-group admission succeeds with allocator exclusion while partial ownership of a shared reset group with a reserved window is refused with zero mutation, and topology change fences/quarantines affected domains. Seeded defect disabling partial-group rejection must fail the control.
2. **`fos-glhb` (DMA rights, direction, and cache sync):** Verify `ReadOnly`, `WriteOnly`, and `ReadWrite` mappings, reject device writes on a `ReadOnly` grant before programming translations, verify non-coherent Arm clean/invalidate + outer-shareable barriers and coherent ordering on `sync_for_device`/`sync_for_cpu`, reject shared cache lines and concurrent CPU access during device ownership, and prove out-of-domain DMA faults are reported. Seeded defect skipping pre-map rights validation must fail the control.
3. **`fos-k5lp` (Synchronous host + device ATC invalidation):** Unmap a pinned DMA buffer on an ATS-capable device, complete host IOMMU IOTLB invalidation while delaying device ATC invalidation, prove frame reuse is forbidden and driver acknowledgements carry zero release authority, then complete ATC invalidation + drain and verify single-use `DmaRetirementToken` succeeds once and rejects replay. Seeded defect skipping ATC wait must fail the control.
4. **`fos-mkj2` (Interrupt remapping across VT-d EIM, AMD-Vi 128-bit GA/XT, and SMMUv3):** Verify `Legacy32Bit` rejects APIC ID `255` and `>= 255`, verify `IntelVtdEim` and `AmdViGa128Xt` accept sparse IDs `>= 255` only after capability (`GASup`/`XTSup`) and enable/readback checks pass, block forged vectors, reassign an IRTE to a new tenant, inject a stale vector from the old epoch, and prove delivery reaches neither the new tenant nor the retired handler. Seeded defect skipping epoch check must fail the control.
5. **`fos-pwgh` (Wedged hardware drain timeout & persistent charged quarantine):** Reject state-retaining power reset, reject secondary bus reset when a sibling is unfenced, inject final drain timeout on teardown, verify domain enters `Quarantined` with all pinned frames and full supervisor charge retained across multiple retries and blocked reassignment/reclaim, then verify completion only after trusted reset + invalidation + drain proof. Seeded defect releasing frames on timeout must fail the control.
6. **`fos-ls0x` (Integrated contract runner):** `scripts/test_frm09_e2e.py` joins all five unit rows by executing the compiled `fos-frame-api` `frm09_iommu` test binary on clean and seeded-defect controls, verifies clean teardown and fresh repeat, checks JSONL event reconciliation and canary redaction, and returns Doctrine C5 exit `2` (`did-not-run`) when prerequisite binaries or QEMU IOMMU native artifacts are absent.

## Open questions

* **`OQ-IOMMU-01` (default, owner: kernel):** Whether ATS is enabled by default on qualified PCIe endpoints at G3 (`false` conservative default: disallow ATS at admission unless the endpoint passes the §11.1 ATC invalidation-before-disable profile).
* **`OQ-IOMMU-02` (default, owner: kernel):** Conservative FLR recovery timeout bound before escalating to D3hot→D0 or group-fenced secondary bus reset (`100 ms` PCIe minimum FLR interval with bounded CRS polling up to `1000 ms`, quarantining indefinitely on expiry).
