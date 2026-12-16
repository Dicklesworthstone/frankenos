# `fos-frame-aarch64` Contract (`FRM.03` G0 / `fos-whf6d`)

aarch64 early bring-up library splitting pure safe `#![no_std]` ID-register feature decoding, ACPI/DTB platform discovery, EL1 MMU construction, `ESR_EL1` decoding, ECAM, entropy, and marker logic from narrowly scoped `#[allow(unsafe_code)]` hardware sites compiled solely for `aarch64-unknown-uefi` ([boot spec](../../../docs/spec/boot.md), [trap/user spec](../../../docs/spec/trap-and-user.md), [drivers spec](../../../docs/spec/drivers.md)).

## Contract metadata

- **Package:** `fos-frame-aarch64`
- **Purpose:** Validate ARMv8.1+ feature requirements (`PAN`, `LSE`, 4 KiB/16 KiB granule, entropy), reconcile ACPI (`RSDP`/`XSDT`/`SPCR`/`MADT`/`GTDT`/`FADT`/`MCFG`) and FDT/DTB platform discovery, build `W^X`/`WXN` EL1 translation tables with unmapped stack guards and read-only handoff pages, decode `ESR_EL1` syndromes, map ECAM/BAR device windows to quiesce PCI, claim the first virtio-blk disk, the first virtio-net function (`fos_frame_pci::LentNic`, 8 pages, printing `FOS_PCI:nic` and `FOS_PCI:arp`) and the first virtio-console (`fos_frame_pci::LentConsole`, 4 pages, printing `FOS_PCI:console` and `FOS_PCI:printed`), one `LoanPort` across the three loans, print `FOS_PCI:irq ... at=none ok` (no MSI-X is routed: the GICv3 ITS route awaits the owner's approval, so every read polls), and execute ledgered UEFI EL1/EL0 bring-up transitions (`FRM.03`, `FRM.10`).
- **Layer:** frame
- **Principal:** Caller-owned kernel architecture library (`fos-boot` invokes aarch64 bring-up on the boot CPU; host unit tests invoke pure safe modules directly).
- **Provided Interfaces:** `discovery`, `ecam`, `entropy`, `features`, `markers`, `mmu`, `vectors`, and `#[cfg(all(target_arch = "aarch64", target_os = "uefi"))] hw` (`src/lib.rs`, `src/hw.rs`, `src/ecam.rs`).
- **Consumed Interfaces:** `fos-frame-api`, `fos-frame-mm`, `fos-frame-pci`.
- **Grants:** none (caller-supplied — `fos-boot` supplies validated `BootInfo`, physical frames, and ACPI/DTB pointers; `mod hw` accesses only validated EL1 system registers, PL011/GICv2/GICv3 MMIO, and bounded ECAM/BAR device windows).
- **Effects:** R0 (ID-register/ACPI/DTB/MMU/ESR validation and marker formatting), R1 (in-memory translation-table and vector setup), R3 (freestanding `aarch64-unknown-uefi` privileged EL1 system register, `TTBR0_EL1`/`VBAR_EL1`/`SCTLR_EL1`, GIC timer, and PCI ECAM MMIO writes inside ledgered `mod hw`).
- **Payer:** Boot CPU static and bounded `BootFrames` bootstrap physical memory budget (including bounded 8-page lent NIC and 4-page lent console windows and single shared `LoanPort`).
- **Limits:** 4 KiB/16 KiB translation granules (`3`-level boot paging), bounded exception vector tables, device-memory ECAM windows strictly inside discovered ranges, bus mastering cleared before and after lent disk/NIC/console exchanges, single boot CPU bring-up.
- **Invariants:** `FOS-INV-01` (`registries/unsafe_ledger.toml` — `#![deny(unsafe_code)]` root with every `mod hw` site ledgered under `fos-frame-aarch64/lib/fos_frame_aarch64`), `FOS-INV-08` (`src/vectors.rs`, `src/hw.rs` — EL1/EL0 gateway split, `PAN`, exception vector mapping and syndrome validation), `FOS-INV-11` (`src/mmu.rs` — strict `W^X`, `WXN=1`, unmapped lower guard, read-only handoff pages, alias rejection), `FOS-INV-13` (`src/ecam.rs` — device-mapped ECAM scan, bus-master quiesce, bounded BAR decode, and single-function virtio-blk/virtio-net/virtio-console lending).
- **Refusal:** Fails closed on ARMv8.0 lacking `PAN`/`LSE`, unsupported granule, missing entropy source, unmapped vectors, `W^X`/alias drift, or hostile ECAM/BAR ranges, emitting typed `FOS_BOOT:* fail` markers before entering EL0.
- **Cancellation:** Early boot hardware bring-up is synchronous and single-CPU; any validation failure wipes transfer scratch, clears bus mastering, and halts without entering EL0.
- **Recovery:** Cold reboot re-initializes EL1 translation tables, vectors, and GIC state from UEFI handoff; host-side pure modules are stateless.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Pure safe modules are fully deterministic; QEMU `virt` TCG boot (ACPI and DTB, GICv2 and GICv3) reproduces deterministic `FOS_BOOT:` and `FOS_PCI:` marker streams per fixture configuration.
- **Unsafe Boundary:** `admitted(lib:fos_frame_aarch64, privileged)` in `registries/unsafe-crates.toml` (`#![deny(unsafe_code)]` at crate root; all `unsafe` sites confined to `src/hw.rs` under `target_os = "uefi"` and ledgered in `registries/unsafe_ledger.toml`).
- **Exclusions:** Does not bring up SMP secondary cores, does not configure SMMUv3 DMA remapping beyond PCI isolation checks, and QEMU TCG runs do not substitute for bare-metal aarch64 hardware sign-off.
