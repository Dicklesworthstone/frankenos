# `fos-boot` Contract (`FRM.01` G0)

UEFI loader binary (`fos-boot`) and safe `#![no_std]` boot-information wire format library (`fos_boot`) bridging UEFI firmware to Frame and Nucleus bring-up ([boot spec](../../../docs/spec/boot.md)).

## Contract metadata

- **Package:** `fos-boot`
- **Purpose:** Parse `BOOT.CFG`, verify signed release chains, Ed25519 probes, and Cold Update Journal slot selection, validate PE/ELF segments, transition out of UEFI `ExitBootServices`, hand validated `BootInfo` into Frame (`x86_64`/`aarch64`), and drive the early guest bring-up through Nucleus, the fixed boot user program, and then one static ELF linked into the loader that Nucleus stages through its general ELF path (`run_programs`, `fos-jotdz`). The boot archive's `/sbin/init` stays unexecuted: the public fixture key authorizes validation only.
- **Layer:** frame
- **Principal:** Caller-owned boot executable (`UEFI firmware` invokes `efi_main` on the boot CPU before handing control to Nucleus; `fos_boot` library is caller-owned by host tools and lab fuzzers).
- **Provided Interfaces:** `fos_boot::boot_info` wire codec and validation (`src/boot_info.rs`), UEFI `efi_main` entry (`src/main.rs`), `cfg` parser, and early Nucleus bring-up driver (`src/nucleus.rs`).
- **Consumed Interfaces:** `fos-frame-aarch64`, `fos-frame-api`, `fos-frame-mm`, `fos-frame-pci`, `fos-frame-sync`, `fos-frame-x86_64`, `fos-kernel-crypto`, `fos-nucleus-object`, `fos-nucleus-region`, `fos-nucleus-sched`.
- **Grants:** Boot firmware handoff memory map, EFI RNG/system tables, and read/write access to ESP/DATA partitions strictly inside validated GPT extents (reason: early OS image verification, bootfs readback, and signed data-partition probe before user services exist).
- **Effects:** R0 (firmware table discovery, signature/journal verification, GPT/ESP reads), R1 (in-memory page table and early boot heap setup), R3 (UEFI `ExitBootServices`, early hardware PCI decode/bus-mastering disabled before handoff, single validated data-partition probe write).
- **Payer:** Boot firmware static memory and bounded 64-page conventional-RAM early boot heap (`HEAP_PAGES = 64`), reclaimed before `ready`.
- **Limits:** Fixed `BootInfo` wire size (`296` bytes), bounded memory-map descriptors, bounded 64-page boot heap, single boot CPU bring-up, fixed boot user image only.
- **Invariants:** `FOS-INV-01` (`registries/unsafe_ledger.toml` — `bin:fos-boot` ledgered sites only; `lib:fos_boot` is `#![forbid(unsafe_code)]`), `FOS-INV-02`, `FOS-INV-03`, `FOS-INV-04`, `FOS-INV-05`, `FOS-INV-06`, `FOS-INV-07` (`src/nucleus.rs` — boot region funding, user handle isolation, and child retirement), `FOS-INV-11` (`src/main.rs` — W^X PE/ELF rejection and read-only handoff pages).
- **Refusal:** Fails closed on corrupt `BOOT.CFG`, invalid probe/certificate/release signatures, rollback/journal MAC violations, overlapping memory extents, W^X segment requests, or unsupported granules; emits typed `FOS_BOOT:* fail` refusal markers and halts without jumping to Nucleus.
- **Cancellation:** Boot is single-shot and non-preemptible prior to scheduler start; any verification failure wipes transfer scratch and aborts bring-up cleanly.
- **Recovery:** Cold boot restarts from firmware; Cold Update Journal pins active slot and rollback floor across power cuts without mutating ESP during normal reads.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Deterministic verification and wire encoding in `fos_boot` library; QEMU TCG guest boot emits deterministic `FOS_BOOT:` / `FOS_PCI:` marker sequences per fixture configuration, and on x86_64 the `FOS_ACPI:` lines for the MADT, FADT and HPET the loader read before `ExitBootServices`, then the two `FOS_TOPO:` lines placing the processors and NUMA nodes from CPUID, the MADT, the SRAT and the SLIT, and after the timer the one `FOS_SMP:start` line counting the secondaries started from the startup page and stacks the loader reserved; on aarch64 the two `FOS_TOPO:` lines placing the processors and NUMA nodes from the PPTT, SRAT and SLIT, or without ACPI from the device tree, then the same line after the timer, counting the processors the ACPI tables or the device tree list that `CPU_ON` started onto the stacks the loader reserved.
- **Unsafe Boundary:** `admitted(bin:fos-boot, privileged)` in `registries/unsafe-crates.toml` with every site ledgered in `registries/unsafe_ledger.toml`; `lib:fos_boot` (`src/lib.rs`) enforces `#![forbid(unsafe_code)]`.
- **Exclusions:** Does not load arbitrary external user binaries under the public validation fixture key, starts but does not schedule on secondary CPUs, and does not constitute bare-metal hardware sign-off.
