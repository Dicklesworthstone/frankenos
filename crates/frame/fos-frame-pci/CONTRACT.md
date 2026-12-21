# `fos-frame-pci` Contract (`FRM.10` / `fos-op9q`)

Safe, bounded PCI Express ECAM discovery, BAR sizing, command-register mediation, and topology isolation calculation ([drivers spec](../../../docs/spec/drivers.md)).

## Contract metadata

- **Package:** `fos-frame-pci`
- **Purpose:** Parse ACPI `MCFG` and Device Tree `pci-host-ecam-generic` windows, enumerate PCI functions safely, size BARs with register restoration, enforce readback-verified command-bit mediation (`MEM`/`BUS_MASTER`), walk capability lists and place MSI-X tables and pending bits inside their BARs, route one MSI-X entry of a lent function for Frame and mask it again when the loan ends, compute conservative ACS/reset isolation groups, and format `FOS_PCI:` bring-up markers.
- **Layer:** frame
- **Principal:** Caller-owned library (Frame arch crates, `fos-boot`, and lab PCI bus models invoke these routines with caller-supplied `ConfigRead`/`ConfigSpace` implementations).
- **Provided Interfaces:** `ConfigRead`, `ConfigSpace`, `discover_mcfg`, `dt_window`, `inventory`, `quiesce`, `claim`, `claim_nvme` (`NVME_CLASS`, `NvmeClaim`, `LentNvme`), `nvme::probe_readonly`, `nvme::probe_readonly_bounded`, `nvme::write_nvme_probe`, `nvme::write_nvme_gpt`, `nvme::write_nvme_fs`, `nvme::crc32_ieee`, `capabilities`, `CAP_MSI`, `Msi`, `msi_capability`, `msix_placement`, `VectorAllocError`, `allocate_vectors`, `set_command`, `isolation`, `Loan::route_msix` (`MsixRoute`, `RouteError`), `Port::wait_interrupt`, and `FOS_PCI:` / `FOS_NVME:` formatters, `write_irq` included (`src/lib.rs`, `src/nvme.rs`).
- **Consumed Interfaces:** none (zero external dependencies; caller supplies safe MMIO/model accessors via `ConfigRead`/`ConfigSpace`).
- **Grants:** none (caller-supplied — caller must map uncached ECAM windows and prove window bounds before supplying `ConfigRead`/`ConfigSpace`; this crate never touches raw memory directly).
- **Effects:** R0 (ACPI/DT parsing, ECAM enumeration, topology isolation), R2 (BAR probe writes restored unconditionally, single-bit command register updates confirmed via readback, global bus-master quiesce, one MSI-X entry and the MSI-X enable and function-mask bits written by Frame with bus mastering off, each confirmed via readback).
- **Payer:** Caller stack/fixed buffers (zero heap allocation in `#![no_std]` build).
- **Limits:** Bounded bus/device/function scan inside declared MCFG/DT ranges, strict BAR alignment and size caps, bounded output formatting buffers.
- **Invariants:** `FOS-INV-01` (`Cargo.toml` `[lints.rust] unsafe_code = "forbid"` — zero `unsafe` sites), `FOS-INV-13` (`src/lib.rs` — hostile BARs restored and refused, bus mastering cleared before/after lent device access, lent register access kept clear of the MSI-X table and pending bits, a routed entry masked and MSI-X off again before a loan's records are read, unknown topologies refused conservatively rather than split).
- **Refusal:** Fails closed on corrupt ACPI RSDP/XSDT/MCFG tables, hostile or overflowing BAR masks, failed command-bit readback (decoding that will not switch off before sizing included), looping or header-pointing capability lists and misplaced or duplicate MSI-X structures (decoding switched back off), or unverified ACS/reset topology; restores touched BAR registers before returning error. An MSI-X route is refused for an entry past the table, a second route, a poisoned or ended loan, or bus mastering already on; one whose control or entry dwords read back wrong leaves the entry masked and MSI-X off.
- **Cancellation:** Every lent-device claim guarantees bus-mastering is cleared on exit or error path before returning control to caller; a routed MSI-X entry is masked and MSI-X switched off on the same path, each tried whatever the other did (`bus_master_on`, then `msix_on`).
- **Recovery:** Stateless library; callers re-scan ECAM windows and re-quiesce bus mastering from clean hardware state on boot or reset.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Deterministic discovery, isolation grouping, and marker formatting for identical ECAM config responses.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Does not execute volatile MMIO loads/stores or program IOMMU/SMMU page tables; volatile ECAM reads/writes live exclusively in the ledgered arch crates (`fos-frame-x86_64`, `fos-frame-aarch64`).
