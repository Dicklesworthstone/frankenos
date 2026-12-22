# Secondary processor start

## Scope

This specification fixes the first `FRM.07` increment (`fos-w4qs`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.7 and 6.14, `DEC-02` and `DEC-05`. First gate: `G1`.

* **Principal:** Frame on the boot processor (BSP), after the `timer` stage and before Nucleus runs. The loader reserves the memory before `ExitBootServices`.
* **Supported increment (`FRM.07`, G1, x86_64):** the BSP starts every processor the MADT lists as enabled, other than itself, one at a time through INIT and up to two startup IPIs (plan §6.7). Each reaches 64-bit mode on the kernel's own page tables, on a stack of its own. It then switches its local APIC to x2APIC mode, reports its x2APIC ID inside its window and parks with interrupts masked.
* **Supported increment (`FRM.07`, G1, aarch64):** the BSP starts every processor the MADT's GICC entries or the Device Tree's `cpu` nodes list as enabled, other than itself, one at a time through PSCI `CPU_ON` (plan §6.7). Each turns its MMU on with the BSP's tables, on a stack of its own, reports its affinity inside its window and parks with exceptions masked.
* On both, a processor that misses its window never joins, and one `FOS_SMP:start` line reports the count.
* **Supported increment (`FRM.07`, G1, shared safe Frame API):** `fos_frame_api::smp` exports `PerCpu<T, N>`, `PreemptState`, `!Send` `PreemptGuard` (blocking migratable access to per-CPU slots), and typed `IpiKind` / `IpiBus` with `WatchdogProbe` / `WatchdogRoute` verifying non-maskable watchdog delivery (x86_64 x2APIC NMI or Arm GICv3.3 FEAT_NMI / distinct Group-0 SGI; an ordinary maskable Arm SGI alone explicitly fails closed with `WatchdogNotNonMaskable`, plan §§6.2, 7.9).
* **Exclusions:** running Nucleus scheduler threads and hardware IPI dispatch on the booted secondaries are covered by `fos-gmu0o.3.2` (`NUC.03`). Online-capable processors (x86_64 MADT flags bit 1, GICC flags bit 3, without the enabled bit) are not started: they are hot-add slots.

## Objects and transitions

* **Report word (`fos_frame_api::smp::slot`), one per listed processor:**
  * It holds the start's generation (bits 63:48), a state (bits 33:32) and, once reported, the processor's 32-bit ID (bits 31:0): the x2APIC ID, or the packed MPIDR affinity `Aff3:Aff2:Aff1:Aff0`. Zero is idle.
  * `open(G)`: the BSP stores it before waking the processor. `reported(G, ID)`: the secondary swaps it in, from `open(G)` only. `closed(G)`: on timeout, the BSP swaps it in, from `open(G)` only.
  * Both swaps are compare-and-swap on the same word, so exactly one lands, once. If the secondary's lands first, it has joined. If the BSP's does, it never will.
  * Each start takes the next generation, and the secondary is given it with its slot.
* **Count (`fos_frame_api::smp::SmpReport`):** a slot that settles on its listed ID has started. One that settles on another ID is mismatched, and one without a report is missing.

### x86_64

* **`ApPlan` (`smp::ApPlan::new`):**
  * It comes from the `Topology` of [drivers.md](drivers.md): the x2APIC IDs of the enabled processors other than the reader, in MADT order, at most `MAX_APS` (127).
  * It also carries the ACPI PM timer, when the FADT names one in I/O space. A machine with no other processor needs no clock.
* **Reserved memory (`ApPlan::reserve`):**
  * The loader asks the firmware for `EfiLoaderData` pages below a limit. It takes one page wholly below 640 KiB and two pages per listed processor below 3 GiB. The upper one is the processor's stack. The lower one holds its two fault stacks (`fos-zpsb`).
  * Neither is ever in the frame pool, which takes only conventional memory above 1 MiB.
  * Before CR3 is switched, both must be mapped read-write and never-executable by the kernel's tables, like every other handoff span, or the `mmu` stage refuses with `handoff_mapping_invalid`.
* **Startup page (`smp::fill_page`):**

  | Offset | Contents |
  |---|---|
  | 0 | The 16-bit stub, at most 256 bytes |
  | 0x100 | A GDT with flat 32-bit code (0x08) and data (0x10) and 64-bit code (0x18) |
  | 0x120 | The GDT's descriptor |
  | 0x128 | An empty IDT descriptor |
  | 0x130 | A far pointer to the 32-bit entry |
  | 0x138 | The page-table root |
  | 0x140 | A far pointer to the 64-bit entry |
  | 0x148 | The processor count |
  | 0x150 | The stack base |
  | 0x158 | The Rust entry |
  | 0x160 | The start's generation (`u16`) |
  | 0x200 | The x2APIC IDs |

  * Both entries are in `.text`.
  * The startup vector is the page number.
  * The root and both entries must lie below 4 GiB, since 32-bit code reads them.
* **A secondary's path:**
  1. Real mode at the page.
  2. Protected mode on the page's GDT, with the empty IDT, so any exception shuts the machine down.
  3. The 32-bit entry in `.text` sets CR4 (PAE, OSFXSR, OSXMMEXCPT, SMEP, SMAP), the root, EFER (LME, NXE) and CR0 (PE, MP, ET, NE, WP, PG). It keeps executing from `.text`, which the tables map read-only and executable.
  4. The 64-bit entry finds its own x2APIC ID (CPUID leaf 0x0B, EDX) in the page's list. Slot *i* uses stack *i*. A processor whose ID is not listed parks without touching memory. The Rust entry gets the slot and the page's generation.
  5. If word *i* is not `open` for its generation, the Rust entry returns at once. Otherwise it turns x2APIC mode on (disabled, then xAPIC, then x2APIC, as the architecture requires), reads the ID register and swaps `reported` into word *i*. One that did not join returns and parks (`cli; hlt`).
  6. One that joined loads what the BSP has: a GDT and TSS of its own, with its fault stacks, the common IDT, its SYSCALL registers and its local APIC's timer divider. So it can run ring 3 (`fos-zpsb`). It takes its part in Frame's checks, then parks too.
* **Sequence (`smp::start`):**
  * For each listed processor in turn: open its word; INIT; wait 10 ms; a startup IPI; wait 200 µs; a second startup IPI if it has not reported; then wait up to 500 ms for its report. Without a report, close the word; if the close finds a report of this generation, that report counts.
  * Waits read the PM timer (3.579545 MHz, 24 or 32 bits), extended across its wrap.
  * The BSP fences its stores before each INIT.
  * A processor that comes late finds its word closed, or another generation's, and parks. It touches only its own word and its own stack, so it cannot disturb the next one started.

### aarch64

* **Listed processors (`discovery::Cpus`), parsed with the rest of the description:**
  * MADT GICC entries with the enabled bit (flags bit 0), by their MPIDR (offset 68). A GICC shorter than ACPI 5.1's 76 bytes refuses the MADT.
  * Device Tree nodes with `device_type = "cpu"`, by `reg`: one cell (MPIDR bits 23:0) or two (bits 39:32, then bits 23:0). A node whose `status` is present and other than `okay` (or the older `ok`), or whose `enable-method` is present and other than `psci`, is not listed.
  * The ID is the packed affinity, 32 bits. An MPIDR with bits set outside the affinity fields, or a processor listed twice, refuses the description (`UnsupportedStructure`).
  * The first 128 are kept, in description order; the count goes on past them.
  * Beside each kept processor, its name for the topology (`discovery::CpuNames`, `docs/spec/drivers.md`): its GICC's ACPI processor UID (offset 8), or its node's `phandle` and `numa-node-id` when present. A UID or phandle given twice, or either property other than one cell, refuses the description.
* **`ApPlan` (`smp::ApPlan::new`):**
  * The listed processors, the BSP among them. Slot *i* is listed processor *i*; the BSP's slot is never opened.
  * With both descriptions, their lists must be equal (`acpi_dtb_mismatch`). The early bring-up already takes the ACPI resources and requires the two to agree on the rest.
* **Reserved memory (`ApPlan::reserve`):**
  * An 8 KiB stack per listed processor, the BSP's slot included, in one run of `EfiLoaderData` wholly within 1–2 GiB, the RAM that the early tables map. It is never in the frame pool.
  * A machine with only the BSP reserves nothing.
  * Before TTBR0 is switched, the stacks must be mapped read-write and never-executable, or the `mmu` stage refuses with `handoff_mapping_invalid`.
* **Boot record (`smp::Boot`):**
  * MAIR, TCR, TTBR0 and SCTLR as the BSP runs with them, the stack base and the slot count.
  * The BSP writes it and cleans it to the point of coherency before the first `CPU_ON`, since a secondary reads it with its MMU off.
* **A secondary's path:**
  1. `CPU_ON` enters `.text` at EL1 with its MMU off, exceptions masked and x0 holding `generation << 32 | slot`.
  2. A slot at or beyond the count, or a record without a root, parks the processor having read nothing but the record.
  3. It points VBAR at a table whose every vector parks, loads MAIR, TCR and TTBR0 from the record, invalidates its own TLB and sets SCTLR from the record. It keeps executing from `.text`, which the tables map read-only and executable.
  4. Slot *i* uses stack *i*. The Rust entry gets the slot and the generation.
  5. If word *i* is not `open` for its generation, the Rust entry returns at once. Otherwise it reads MPIDR and swaps `reported` with the packed affinity into word *i*. One that did not join returns and parks (`wfi`).
  6. One that joined points VBAR at the kernel's vectors, clears its breakpoints and watchpoints and has its own part of the interrupt controller deliver its timer. So it can run EL0 (`fos-zpsb`). On a GICv3 that part is the redistributor whose `GICR_TYPER` names its affinity. It takes its part in Frame's checks, then parks too.
* **Sequence (`smp::start`):**
  * The BSP reads its own MPIDR. If its affinity is not listed, nothing is started (`reader_unlisted`).
  * For each other listed processor in turn: open its word; `CPU_ON` over HVC with that processor's MPIDR, the entry and the context. If PSCI refuses, the processor is missing at once. Otherwise wait up to 500 ms for its report. Then close the word as on x86_64.
  * Waits read the generic counter (`CNTPCT_EL0`) at `CNTFRQ_EL0`.
  * The BSP waits for its stores to complete (`dsb ish`) before each `CPU_ON`.

### `FOS_SMP:start` line

* A full start ends in `ok`: `FOS_SMP:start arch=A attempt=T listed=N started=K online=K+1 ok`.
* Unanswered or mismatched processors add `missing=M first_missing=ID` and/or `mismatched=M first_mismatched=ID`, and the line ends in `fail`.
* A refusal prints `reason=R fail`, with `listed=N` for `over_limit`.
* q35's and `virt`'s default machines print `listed=1 started=0 online=1 ok`.

## Invariants

* **`FOS-INV-01`:** the startup code, the page and stub access, the PM timer port read, `CPU_ON`, the MPIDR and counter reads, and the boot record's write and clean are ledgered unsafe sites in each architecture's `hw.rs`. The descriptions, the plans, the page layout, the sequences and the line are safe code under host tests.
* **W^X (plan §6.5):** an x86_64 secondary executes in the startup page only before paging, and only `.text` after. To the BSP the page is data. An aarch64 secondary executes only `.text`, before and after its MMU is on.
* **Fail closed:** a refusal or a missing processor leaves the BSP running alone, and the line ends `fail`. Nothing is started on a guess: without a clock, a page, addresses below 4 GiB, stacks or a listed BSP, no processor starts.
* **Membership is decided once:** a processor is online only if its `reported` swap landed in its own window, for the current generation. Nothing later, such as a late report, a report from another start, or a word left over from one, changes that.

## Failures

* **`no_topology`:** the topology refused (`FOS_TOPO:cpus ... fail`), so nothing is started (x86_64).
* **`no_clock`:** other processors are listed, but the FADT names no I/O-space PM timer (x86_64).
* **`over_limit`:** more than 127 other processors are listed; `listed=` gives the count.
* **`no_page`:** the firmware gave no page wholly below 640 KiB, or no stacks below 3 GiB (x86_64), or no stacks within 1–2 GiB (aarch64).
* **`above_4g`:** the root or an entry lies at or above 4 GiB (x86_64).
* **`stub_size`:** the stub does not fit before the GDT (x86_64).
* **`acpi_dtb_mismatch`:** both descriptions are present and list different processors (aarch64).
* **`reader_unlisted`:** the BSP's own affinity is not among the listed processors (aarch64).
* **`missing=M first_missing=ID`:** M listed processors did not report within their window; ID is the first of them. A processor that reports after its window closed, or under another generation, counts here and never joins. On aarch64, so does one that PSCI refused to start.
* **`mismatched=M first_mismatched=ID`:** a processor reported another ID than the one listed for its slot: its x2APIC ID register disagreed with its CPUID ID, or its MPIDR with its description.

## Nerve interface

None at this increment: the result is a boot marker. Online state reaches Nucleus with `PerCpu`.

## Lab scenarios

* **`fos-w4qs` (`fos_w4qs_x86_smp_*` in `frm02`, Simulated):** a modeled machine answers INIT and startup IPIs after set delays, each answer one swap of its word.
  * It covers: all answer; one never answers; one answers only the second startup IPI; one answers after its window has closed; one answers just as its wait ends; a mismatched ID; a PM timer wrapping mid-wait at 24 and 32 bits.
  * The late processor's swap fails, so it is missing and stays out, and the next processor still starts. The one that answers as the wait ends wins the race with the close and counts.
  * Generation 2 runs with one processor still stamped generation 1, answering inside its window. It is refused, while the same answer stamped generation 2 joins. Reports left in the words from either generation count for nothing. A close that finds a report counts it only if the report is of this generation.
  * Also covered: the plan, the reservation, the page layout and every refusal.
* **`fos-w4qs` (`fos_w4qs_aarch64_smp_*` in `frm03`, Simulated):**
  * Descriptions: GICC entries enabled, disabled and online-capable; a short GICC; `cpu` nodes with one- and two-cell `reg`, a disabled `status` and a `spin-table` method; affinity bits out of place; a processor listed twice; more than 128.
  * The plan and `acpi_dtb_mismatch`, the reservation, the boot record and the context word.
  * A modeled machine answers `CPU_ON` after set delays, each answer one swap of its word: all answer; PSCI refuses one; one never answers; one answers after its window has closed; one answers just as its wait ends; a mismatched affinity; a report stamped with another generation; and `reader_unlisted`.
* **Native (`test_frm02_e2e`, `test_frm03_e2e`):**
  * q35's and `virt`'s default machines print `listed=1 started=0 online=1 ok`.
  * The q35 NUMA case (`-smp 12,sockets=2,cores=3,threads=2`) prints `listed=12 started=11 online=12 ok`.
  * `virt` with `-smp 4`, described by ACPI and, with `acpi=off`, by the Device Tree, prints `listed=4 started=3 online=4 ok`.

## Open questions

* **Waits:** 10 ms, 200 µs and 500 ms follow the processor manuals' startup sequence. Reference hardware may need them retuned at G3 (`LAB.12`).
* **Limit:** `MAX_APS` bounds the reserved stacks. Raise it with the reference machine's count (OQ-07).
* **Clock:** a hardware-reduced x86_64 platform without the PM timer needs another trusted wait clock (the HPET), as `time-and-irq.md`'s calibration does.
