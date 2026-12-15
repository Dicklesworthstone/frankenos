# Driver framework, device capabilities, and typestate sessions

## Scope

This specification covers work item `DRV.01`, design decision `DEC-12`, and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§11.1, §11.11).

* **Principal:** Device manager `devd`, Nucleus device-grant and isolation-group arbiter, and safe-Rust driver hosts built on `fos-drv-kit` over `fos-sys-mem`.
* **Supported increment:** Compile-time typestate driver sessions (`Discovered -> Bound -> Configured -> Running -> Quiescing -> Released`, with `Faulted` reachable from any state), transitive isolation and reset-group admission, host-granule (4 KiB / 16 KiB) subpage protection with typed width-checked mediated doorbell access, owner-held DMA slots with non-coherent bidirectional cache synchronization (`sync_for_device`, `sync_for_cpu`), sequenced interrupt arming with poll recheck (`interrupt_arm`), quarantine retirement gated on trusted kernel reset proofs, and `devd` restart-intensity limits.
* **Exclusions:** Hardware IOMMU page-table programming (`FRM.09`, G3), PCI hot-plug, and concrete virtio/NVMe protocol state machines (`DRV.02`, `DRV.05`).

## Objects and transitions

* **`DriverSession<S>` (typestate):** Consumes previous state by value so issuing I/O on an unconfigured device does not compile.
  * `Discovered -> Bound -> Configured -> Running -> Quiescing -> Released`.
  * Any state `-> Faulted` on untrusted device anomaly, region close, or restart exhaustion.
  * Unmatched devices remain `Unclaimed` with `bus_mastering = false` and an empty default-blocking domain.
* **`IsolationGroup` (topology-bound admission):** Transitive closure of PCI/platform functions linked by shared requester ID, ACS/peer routing, interrupt routing, or sibling reset scope at `topology_gen`.
  * Single-function grant inside a multi-function inseparable group is refused (`InseparableIsolationGroup`); either the whole group is assigned to one authorized domain or admission fails closed.
  * Topology change advances `topology_gen`, fences active grants, and requires drain and requalification.
  * *PCI facts (`FRM.10` `isolation`):* Each enumerated function's `requester_id`, `reset_domain`, `peer_group` and `acs_isolated` are derived from configuration reads alone and are what `discover_function` takes.
    * Below a conventional or PCIe-to-PCI bridge, the topmost such bridge's ID is both the requester ID and the reset domain.
    * The functions of a multi-function device share a reset domain unless every one supports function-level reset.
    * The peer group is the device on the root bus, the root port's subtree below a root port that enforces ACS, and one shared group for the subtrees of all other root-bus bridges.
    * A function is ACS-isolated only when every root and downstream port above it enforces source validation, request and completion redirect and upstream forwarding. A function of a multi-function device must also enforce request and completion redirect itself.
    * Unknown or hostile structure groups more and never less. A capability that cannot be found, including one behind a looping list, counts as absent. A bridge that is not a PCI Express port is conventional.
    * The derivation is refused (`Topology`) when a non-root bus has no single bridge on an earlier bus leading to it.
    * Under this model, q35's root-bus virtio-blk, -net and -rng functions are each a group of one.
  * *ECAM windows (`FRM.10` `discover_mcfg`):* where the loader has only the ACPI root pointer (x86_64), it follows the RSDP and XSDT to at most one MCFG and returns that table's windows.
    * The RSDP must be revision 2 or later, exactly 36 bytes, and pass both checksums. The XSDT must be checksummed, at most 1 MiB, with 1 to 256 entries and no partial entry.
    * Every other table is read only as far as its header. The caller checks each range against the EFI memory map before reading. A range that wraps is refused before the reader sees it. A read returned short, and an entry naming address 0, are refused.
    * No MCFG gives no windows. A second MCFG, or one listing no window, is refused.
    * `parse_mcfg` itself refuses windows that share a physical page or a (segment, bus) pair, so neither ISA can publish two owners for one function's configuration space. Discovery yields addresses only.
  * *x86_64 inventory (`FRM.10` on `FRM.02`'s early root):* after the timer stage and before Nucleus runs, Frame lists each function of each MCFG window on a `FOS_PCI:function` line, in window and address order, then closes with `FOS_PCI:inventory` and the window and function counts.
    * Reads go only through the uncached last gigabyte below 4 GiB. Before the first read, every byte of every window must lie in a 2 MiB leaf of the root that CR3 names, mapping it to itself writable, never executable, with write-through and cache-disable. PAT entry 3 must be uncached. Otherwise nothing is read and the closing line gives the reason (`pat`, `window_unmapped`).
    * The reader implements `ConfigRead` and nothing that writes, so discovery cannot change configuration space. Only the identity, class and header dwords are read.
    * A window with more than 64 functions is refused without listing any of them (`inventory_full`). No device is claimed yet, so a refusal ends the list and boot continues.
  * *aarch64 inventory (`FRM.10` on `FRM.03`'s early root):* the same lines, in the same place, from the MCFG windows or the device tree's `pci-host-ecam-generic` nodes.
    * A device-tree window needs one `reg` pair naming the first bus of a two-cell `bus-range`, a length of exactly those buses, and at most a one-cell 16-bit `linux,pci-domain` (absent means 0). Anything else refuses discovery, as do a ninth window and two windows sharing a page or a (segment, bus) pair.
    * Before the TTBR switch, Frame maps each window at its own address as read-only, never-executable Device-nGnRnE 2 MiB blocks in one device directory, which serves a single gigabyte from 2 GiB to 512 GiB. Every entry is checked before any is written, and a window that cannot be mapped stays unmapped. A window in the low gigabyte uses the existing device block.
    * Before the first read, every window must be mapped that way under the root TTBR0_EL1 names, and MAIR attribute 0 must be Device-nGnRnE. Otherwise nothing is read and the closing line gives the reason (`mair`, `window_unmapped`). The reader and the 64-function limit are shared with x86_64.
* **`RegisterGrant` & `MediatedDoorbell`:**
  * Direct MMIO mapping excludes whole host granules (`4096` or `16384` bytes) overlapping MSI-X tables, PBA, or protected registers (`SubpageProtectedAlias`).
  * When a doorbell shares a granule with protected registers, direct mapping is refused and only typed, width-checked, alignment-checked mediated accesses to whitelisted doorbell offsets are permitted.
* **`DmaSlot` & `NonCoherentMem`:**
  * Exclusive `SlotOwner`: `Allocator`, `Driver`, `Device(DmaDir)`, `Quarantined { epoch }`.
  * Models distinct `cpu_cache` and `main_ram` bytes per cache line, refusing independent writers on the same cache line.
  * `sync_for_device`: flushes `cpu_cache -> main_ram` and transfers ownership `Driver -> Device(ToDevice)`.
  * `sync_for_cpu`: invalidates `cpu_cache <- main_ram` and transfers ownership `Device(FromDevice) -> Driver`.
* **`SequencedIrq`:** Per-epoch nonwrapping `irq_seq`, hardware masked on delivery, coalesced into a Port cursor retaining unread edges across overflow. `interrupt_arm(expected_seq)` atomically compares `expected_seq == irq_seq` and unmasks; mismatch returns `IrqArmBusy { current_seq }` while remaining masked for re-drain.
* **`Quarantine` & `RetirementProof`:** Driver loss revokes registers, masks interrupts, and moves active DMA slots to `Quarantined { epoch }`. Buffers stay pinned and routing stays fenced until trusted kernel reset (clear bus mastering, drain pending transactions, complete ATC invalidation, verify reset status, invalidate IOTLB, rebuild interrupt remapping) produces a `RetirementProof` for that epoch.

## Invariants

* **`FOS-INV-24` (G1 with guard/model; G3 with IOMMU):** A driver performs DMA only on granted slots, raises only granted interrupts, and touches only granted registers. Grants and resets cover the qualified isolation and reset group at the current `topology_gen`. Buffer reuse and restored routing require kernel-proven retirement of all writes, translations, and persistent references. Enforced by `DriverFramework` and checked by `verify_invariants`.
* **`FOS-INV-02` / `FOS-INV-09` (G1):** Zero ambient device access; unmatched devices have bus mastering disabled; double-run determinism holds across `Simulated` lab runs.

## Failures

* **Partial group grant (`InseparableIsolationGroup`):** Requesting one function of a group sharing peer routing, requester ID, or reset scope fails closed without expanding authority.
* **Subpage alias or invalid register access (`SubpageProtectedAlias` / `ProtectedRegisterTrapped` / `InvalidAccessWidth`):** Direct mapping across a protected granule or mediated writes to protected/unknown/misaligned offsets trap and fail closed.
* **Non-coherent ownership violation (`SlotOwnershipViolation` / `CacheLineSharedViolation`):** CPU access while device owns a slot, reading device output without `sync_for_cpu`, or sharing one cache line across independent writers fails closed.
* **Stale interrupt arm (`IrqArmBusy`):** Delivering an IRQ between poll/recheck and `interrupt_arm` rejects the stale arm without unmasking or stranding the edge.
* **Premature retirement (`RetirementNotProven` / `UntrustedResetAck`):** Releasing quarantined slots, restoring routing, or launching a replacement driver before a kernel `RetirementProof` fails closed; exceeding restart intensity leaves the device reset and `Faulted`.

## Nerve interface

* **Caller:** `devd` supervisor (holding the device-root capability from `init`) and supervised driver hosts under `Cx`.
* **Rights:** `DEVICE_ROOT` for grant minting and trusted reset; scoped per-device grant capabilities (`MMIO`, `DMA`, `IRQ`, `CLASS_SERVE`).
* **Effects:** R0 (`device list`, topology query), R1 (`bind`, `sync_for_device`, `sync_for_cpu`, `interrupt_arm`), R2/R3 (`reset_and_retire`, `quarantine_fault`).
* **Evidence:** Structured per-case records logging `topology_gen`, `device_epoch`, `group_id`, `granule_bytes`, `slot_id`, `dma_dir`, `irq_seq`, `drain_state`, `retirement_proven`, and restart counts without leaking untrusted payloads.

## Lab scenarios

Executed via `fos-nucleus-region drv01` and orchestrated by `scripts/test_drv01_e2e.py` (`Simulated` embedding):

* **`fos-1xv3`:** Refuse granting one function of a group sharing reset or peer routing; admit an isolated function or full group to one authorized domain; fence on topology change.
* **`fos-xkel`:** Trap a doorbell beside a protected MSI-X register on a 16 KiB granule, refuse direct MMIO mapping, allow typed width-checked mediated doorbell writes, and trap protected/misaligned/crossing accesses.
* **`fos-98e5`:** Verify both cache directions (`ToDevice` and `FromDevice`) with non-coherent data sentinels, prove missing sync observes stale RAM/cache, enforce exclusive ownership, and refuse shared cache-line writers.
* **`fos-rpkd`:** Deliver an IRQ between unmask/poll and recheck; verify `interrupt_arm` rejects the stale sequence without stranding work, and confirm an unconditional-arm negative control strands the edge.
* **`fos-zws7`:** Crash a running driver with active DMA, delay retirement (pending DMA + pending ATC + untrusted driver ack), verify quarantine refuses buffer reuse and routing restoration until trusted kernel reset produces a `RetirementProof`, then restore routing on `epoch + 1` and verify restart-intensity exhaustion faults cleanly.
* **`fos-op9q` (`frm10_isolation_*`, Simulated):** Derive the PCI facts with DRV.01's closure on these topologies:
  * q35 as QEMU builds it: the three virtio functions are apart and ICH9 device 0x1F is one group;
  * root ports with, without and with incomplete ACS, a switch with one downstream port lacking ACS, and stacked conventional bridges;
  * a multi-function device split only with function-level reset and redirect on every function;
  * refused topologies, in which a missing bridge, two bridges claiming one bus or a bridge pointing backwards gives `Topology`;
  * looping, out-of-order and unlisted capability lists, and a CardBus bridge.
  * ECAM discovery from the ACPI root (`frm10_mcfg_*`): q35's table set, one region split at bus 128 in either order, and refusal of every checked RSDP, XSDT and MCFG field. This includes window overlaps of exactly one bus or one MiB, in either order, a table range that would wrap, and a reader that returns short.
* **`fos-op9q` x86_64 inventory (`fos_op9q_ecam_scan_*` Simulated; `test_frm02_e2e` Native):**
  * Over a q35-shaped space the scan lists five functions in address order. It reads only identity, class and header dwords inside the window, and two windows list in table order with their counts added.
  * Each of these refuses before any read: PAT entry 3 not uncached; a window in a RAM gigabyte or past 4 GiB; a damaged leaf (cache, execute, write, user, global or address bits); a directory or top link elsewhere; a misaligned root. Accessed and dirty bits do not refuse.
  * Exactly 64 functions are listed, and 65 are refused unlisted.
  * Every passing q35 boot must print exactly the machine's functions, once each in address order, with a matching count: host bridge, VGA, virtio-blk, and the ICH9 LPC, AHCI and SMBus functions, plus virtio-rng where the case adds it.
* **`fos-op9q` aarch64 inventory (`fos_op9q_arm_ecam_windows_*` Simulated; `test_frm03_e2e` Native):**
  * The device tree yields virt's window, with or without a domain, and two windows in order. Each damaged window is refused: wrong span, misaligned, zero or wrapping base, extra or missing `reg` cells, reversed or oversized buses, a wide or two-cell domain, an alias, a shared bus, a ninth window.
  * The window is unreadable until the device directory maps it; then virt's two functions list from it and from a low-gigabyte window, reading only identity, class and header dwords. A second gigabyte, the RAM and low gigabytes, a straddle, an empty, wrapping or out-of-range span, a misaligned root and a conflicting entry are refused with every table unchanged.
  * Each of these refuses before any read: MAIR attribute 0 not Device-nGnRnE; a writable, user, executable, normal-memory, unaccessed, table, moved or invalid block; a damaged low block; a link elsewhere; a misaligned or different root.
  * Every passing virt boot, under ACPI and under the device tree, must print exactly the host bridge and virtio-blk, plus virtio-rng where the case adds it.
* **`fos-p8wd`:** Integrated E2E reconciliation joining all five unit rows, typestate lifecycle checks, `Unclaimed` bus-master-off verification, double-run determinism check, and clean-fixture replay.

## Open questions

* **Owner (`FRM.09`):** Hardware IOMMU domain binding and real ACPI DMAR RMRR / IVRS IVMD table parsing land at G3 (`FRM.09`); G1 defaults to the conservative isolation-group model and mediated virtqueue guard (`NUC.19`).
