# `fos-frame-x86_64` Contract (`FRM.02` G0 / `fos-2u1kb`)

x86_64 early bring-up library splitting pure safe `#![no_std]` CPUID, paging, IDT, ECAM, entropy, and marker logic from narrowly scoped `#[allow(unsafe_code)]` hardware sites compiled solely for `x86_64-unknown-uefi` ([boot spec](../../../docs/spec/boot.md), [trap/user spec](../../../docs/spec/trap-and-user.md), [drivers spec](../../../docs/spec/drivers.md)).

## Contract metadata

- **Package:** `fos-frame-x86_64`
- **Purpose:** Validate x86_64 CPUID feature requirements (`NX`, `SMEP`, `SMAP`, `x2APIC`, entropy), build 4-level `W^X` non-global page tables with unmapped stack guards and read-only handoff pages, encode 64-bit GDT/TSS/IDT/SYSCALL descriptors, map uncached ECAM/BAR windows to quiesce PCI, claim the first virtio-blk disk and first virtio-net function (`fos_frame_pci::LentNic`, 8 pages, one `LoanPort` across both loans, printing `FOS_PCI:nic` and `FOS_PCI:arp`), and execute ledgered UEFI hardware bring-up transitions (`FRM.02`, `FRM.10`).
- **Layer:** frame
- **Principal:** Caller-owned kernel architecture library (`fos-boot` invokes x86_64 bring-up on the boot CPU; host unit tests invoke pure safe modules directly).
- **Provided Interfaces:** `cpuid`, `ecam`, `entropy`, `idt`, `markers`, `paging`, `user`, and `#[cfg(all(target_arch = "x86_64", target_os = "uefi"))] hw` (`src/lib.rs`, `src/hw.rs`, `src/ecam.rs`).
- **Consumed Interfaces:** `fos-frame-api`, `fos-frame-mm`, `fos-frame-pci`.
- **Grants:** none (caller-supplied — `fos-boot` supplies validated `BootInfo`, physical frames, and ACPI/MCFG tables; `mod hw` accesses only validated architectural MSRs, CRs, IDT/GDT, and uncached ECAM/BAR mappings).
- **Effects:** R0 (CPUID/ACPI/paging/IDT validation and marker formatting), R1 (in-memory page-table and descriptor construction), R3 (freestanding `x86_64-unknown-uefi` privileged register, CR3, IDT, SYSCALL MSR, x2APIC timer, and PCI ECAM MMIO writes inside ledgered `mod hw`).
- **Payer:** Boot CPU static and bounded `BootFrames` bootstrap physical memory budget (including bounded 8-page lent NIC window and single shared `LoanPort`).
- **Limits:** 4 KiB 4-level canonical paging, bounded IDT/GDT/TSS tables, uncached ECAM windows strictly inside validated MCFG ranges, bus mastering cleared before and after lent disk/NIC exchanges, single boot CPU bring-up.
- **Invariants:** `FOS-INV-01` (`registries/unsafe_ledger.toml` — `#![deny(unsafe_code)]` root with every `mod hw` site ledgered under `fos-frame-x86_64/lib/fos_frame_x86_64`), `FOS-INV-08` (`src/user.rs`, `src/idt.rs`, `src/hw.rs` — Ring 0/Ring 3 gateway split, SMAP/SWAPGS/trap site validation), `FOS-INV-11` (`src/paging.rs` — strict `W^X`, non-global user mappings, unmapped lower guard, read-only handoff pages), `FOS-INV-13` (`src/ecam.rs` — uncached ECAM scan, bus-master quiesce, bounded BAR decode, and single-function virtio-blk/virtio-net lending).
- **Refusal:** Fails closed on missing `NX`/`SMEP`/`SMAP`/`x2APIC`, missing entropy source, non-canonical or `W^X` mappings, off-gateway traps, or out-of-window ECAM/BAR accesses, emitting typed `FOS_BOOT:* fail` markers before transitioning privilege.
- **Cancellation:** Early boot hardware bring-up is synchronous and single-CPU; any validation failure wipes transfer scratch, clears bus mastering, and halts without entering userspace.
- **Recovery:** Cold reboot re-initializes x86_64 tables and hardware registers from UEFI handoff; host-side pure modules are stateless.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Pure safe modules are fully deterministic; QEMU `q35` TCG boot reproduces deterministic `FOS_BOOT:` and `FOS_PCI:` marker streams per fixture CPU/firmware configuration.
- **Unsafe Boundary:** `admitted(lib:fos_frame_x86_64, privileged)` in `registries/unsafe-crates.toml` (`#![deny(unsafe_code)]` at crate root; all `unsafe` sites confined to `src/hw.rs` under `target_os = "uefi"` and ledgered in `registries/unsafe_ledger.toml`).
- **Exclusions:** Does not bring up SMP application processors, does not implement hardware IOMMU DMA remapping tables beyond PCI isolation checks, and QEMU TCG runs do not substitute for bare-metal x86_64 sign-off.
