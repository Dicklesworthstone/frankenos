# Secondary processor start

## Scope

This specification fixes the first `FRM.07` increment (`fos-w4qs`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.7 and 6.14, `DEC-02` and `DEC-05`. First gate: `G1`.

* **Principal:** Frame on the boot processor (BSP), after the `timer` stage and before Nucleus runs. The loader reserves the memory before `ExitBootServices`.
* **Supported increment (`FRM.07`, G1, x86_64):** the BSP starts every processor the MADT lists as enabled, other than itself, one at a time through INIT and up to two startup IPIs (plan §6.7). Each reaches 64-bit mode on the kernel's own page tables, on a stack of its own. It then switches its local APIC to x2APIC mode, reports its x2APIC ID inside its window and parks with interrupts masked.
* **Supported increment (`FRM.07`, G1, aarch64):** the BSP starts every processor the MADT's GICC entries or the Device Tree's `cpu` nodes list as enabled, other than itself, one at a time through PSCI `CPU_ON` (plan §6.7). Each turns its MMU on with the BSP's tables, on a stack of its own, reports its affinity inside its window and parks with exceptions masked.
* On both, a processor that misses its window never joins, and one `FOS_SMP:start` line reports the count.
* **Supported increment (`FRM.07`, G1, shared safe Frame API):** `fos_frame_api::smp` exports `PerCpu<T, N>`, `PreemptState`, `!Send` `PreemptGuard` (blocking migratable access to per-CPU slots), and typed `IpiKind` / `IpiBus` with `WatchdogProbe` / `WatchdogRoute` verifying non-maskable watchdog delivery (x86_64 x2APIC NMI or Arm GICv3.3 FEAT_NMI / distinct Group-0 SGI; an ordinary maskable Arm SGI alone explicitly fails closed with `WatchdogNotNonMaskable`, plan §§6.2, 7.9).
* **Supported increment (`fos-gmu0o.3.2`, G1, both architectures):** kernel threads with stacks of their own run on every online processor, move between processors, and are preempted there ([Kernel threads](#kernel-threads)).
* **Exclusions:** the kernel threads run in the kernel. Programs still run on the BSP alone. Online-capable processors (x86_64 MADT flags bit 1, GICC flags bit 3, without the enabled bit) are not started: they are hot-add slots.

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
  6. One that joined loads what the BSP has: a GDT and TSS of its own, with its fault stacks, the common IDT, its SYSCALL registers and its local APIC's timer divider. So it can run ring 3 (`fos-zpsb`). It takes its part in Frame's checks and then offers itself for one run of kernel threads after the other.
* **Sequence (`smp::start`):**
  * For each listed processor in turn: open its word; INIT; wait 10 ms; a startup IPI; wait 200 µs; a second startup IPI if it has not reported; then wait for its report, 500 ms at most and beyond that out of the start's reserve. Without a report, close the word; if the close finds a report of this generation, that report counts.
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
  4. Slot *i* uses stack *i*. The Rust entry gets the slot and the generation. The boot processor's number is 0. The others count from 1 in the order of their slots, without a gap, whichever slot the boot processor has (`smp::number`).
  5. If word *i* is not `open` for its generation, the Rust entry returns at once. Otherwise it reads MPIDR and swaps `reported` with the packed affinity into word *i*. One that did not join returns and parks (`wfi`).
  6. One that joined points VBAR at the kernel's vectors, clears its breakpoints and watchpoints and has its own part of the interrupt controller deliver its timer. So it can run EL0 (`fos-zpsb`). On a GICv3 that part is the redistributor whose `GICR_TYPER` names its affinity. It takes its part in Frame's checks and then offers itself for one run of kernel threads after the other. If the controller cannot deliver its timer or its calls, it parks instead.
* **Sequence (`smp::start`):**
  * The BSP reads its own MPIDR. If its affinity is not listed, nothing is started (`reader_unlisted`).
  * For each other listed processor in turn: open its word; `CPU_ON` over HVC with that processor's MPIDR, the entry and the context. If PSCI refuses, the processor is missing at once. Otherwise wait for its report, 500 ms at most and beyond that out of the start's reserve. Then close the word as on x86_64.
  * Waits read the generic counter (`CNTPCT_EL0`) at `CNTFRQ_EL0`.
  * The BSP waits for its stores to complete (`dsb ish`) before each `CPU_ON`.

### Kernel threads

Frame owns stacks, registers and interrupts. Nucleus decides who runs ([sched.md](sched.md)). Frame's part has to stay sound whatever Nucleus decides, so it refuses a wrong decision or stops the processor.

* **Thread `n` (`fos_frame_api::threads`), one of a fixed number:** a stack of four pages above an unmapped guard page, and one word.
  * The word is *empty* (nobody uses the stack), *taken* (a processor is on the stack or is about to be) or the stack pointer under which the thread's registers lie on its own stack.
  * `claim`: empty → taken, by whoever makes a thread. `publish`: taken → stack pointer, a release, only by the processor that saved the registers and only once it has left the stack. `take`: stack pointer → taken, an acquire compare-and-swap, so one processor gets the thread. `give_back`: taken → empty, once a thread that has ended has been left.
  * Every other transition is refused with a type: `Empty`, `Busy`, `NoThread`. With interrupts on, a switch is refused with `Unmasked`, and on a processor that no run has called with `Outside`, before it looks at any word.
* **`spawn(n, entry, arg)`** claims the stack, lays out a first frame and publishes it. Nothing runs yet.
* **`switch_to(next)`**, `next` a thread or the processor's boot stack:
  1. The caller has masked interrupts, and the processor takes part in a run. If not, refuse. Take `next`. A refusal changes nothing.
  2. Push what a call must preserve: on x86_64 `rbx`, `rbp`, `r12`–`r15`; on aarch64 `x19`–`x30` and `d8`–`d15`.
  3. Load `next`'s stack pointer, on aarch64 into the register that this kind of stack uses. Only then publish the old one. Nothing touches the old stack after that, because another processor may be on it at once.
  4. Pop `next`'s registers and return on its stack. Then call Nucleus's `arrived`, on whatever processor this is now.
  5. The caller, which goes on here, restores the interrupt mask that its thread had.
* **Two stack pointers (aarch64):** a thread runs at EL1 on `SP_EL0`. `SP_EL1` stays where the processor left its boot stack. An exception always begins on `SP_EL1`, so a fault is told from the boot stack even if the thread's own is full. An interrupt goes back to the thread's stack first, because the thread may move from within it. A program needs `SP_EL0` for itself. So a thread that enters EL0 leaves what it has to keep, `SP_EL0` too, on the boot stack of its processor, and the exception that ends the program's turn finds it there ([trap-and-user.md](trap-and-user.md)). Interrupts are masked on both sides of the turn and the turn ends on the same processor, so the boot stack is as it was before the thread can move. The boot stack enters EL0 as before. x86_64 has a stack of its own for the double fault on each processor.
* **A new thread** begins in Frame: `arrived`, then interrupts on, then `entry(arg)`. When `entry` has returned, Frame masks interrupts and asks Nucleus's `ended` for the next one. The frames of `entry` and of `ended` are gone by then, so nothing can still point into the stack when its word becomes empty and the next thread gets it. Nothing else ends a thread.
* **`look`:** two interrupts on each processor. Its own one-shot timer and the processor itself raise the first one, other processors the second one (vectors 34 and 35 on x86_64, software-generated interrupts 1 and 2 on aarch64, where the timer has its own). With one for both, an interrupt of the timer that comes late would pass for the call of another processor. The handler finishes the interrupt at the controller first and then calls Nucleus's `look` with the answer to whether another processor has raised it. `look` may switch. The interrupted thread's registers lie on its own stack and move with it. So do the address and the state to go back to, on aarch64 `ELR_EL1` and `SPSR_EL1`: another interrupt may come inside the first one, once Nucleus has turned them on. A processor that has not offered itself is not interrupted. It looks as soon as it takes part.
* **A processor** comes in from its boot stack with `switch_to` and goes back there when its last thread has ended or Nucleus sends it. Each processor idles in a pinned thread of its own, because the boot stacks are too small for Nucleus's work: with interrupts masked it asks for work, and enables them only together with the wait (`sti; hlt`, or `wfi` before unmasking), so an interrupt between the two cannot get lost.
* **Stack:** an interrupt's work runs on the stack of the thread that it stopped, up to the choice of the next thread. So these three together have to fit into the four pages: the deepest call that a thread makes with interrupts on, the frame of the interrupt, and the deepest way of a look. The first and the last belong to different crates, and no guest shows by chance that both meet. So FRM.02 and FRM.03 read them from the image before they boot it, and refuse one that can need more (`thread_stack` in `scripts/frame_evidence.py`, `fos-uamkm`):
  1. They follow the calls from Frame's first function of a thread and from the entry of the interrupt. What a thread needs with interrupts off counts by itself, because no interrupt comes on top. Nucleus's `KernelThreads` refuses every call with interrupts on, so what it needs counts there and in the interrupt.
  2. A call through a pointer counts as the deepest function whose address the code of a thread takes, itself or in a table. The entries of a table may be records, or lead to another table, and 24 bytes without a pointer do not end it. The table of another trait object that the linker put behind it does. Scan `threads::guest::run` and `programs::guest::run` for addresses even when a pointer leads to the launcher. They install the hooks on the boot stack. A reference there can identify the start of a table beside a string that a thread uses. A thread taking the table itself still pays for every method. The hooks that Frame calls and the closure behind `keep` are known by name. A pointer that other code leaves in an object or a static for a thread to call would be missed, and the check would not say so. There is none, and a new one needs a name in the check.
  3. A switch to another stack ends a way. So does `stop`: it masks interrupts first, and a full stack may end in it. Nothing else that is called by its name on these ways may format text. A function that formats and whose address a thread takes is held to be for `stop`, so a thread that called it through a pointer would not be noticed. On x86_64 the fault of a program lands where an interrupt of that program would, and its handler needs less than the look. The planted faults that are to fill the stack do not count.
  4. The two walks over a page table call themselves once for each level below the root, so each counts three times. The linker does not name them, so the check can only count them: a third function that calls itself is refused, and so is any longer circle.
  5. The names come from the PDB that the linker writes beside the image. Without that file, or with the one of another image, the lane did not run. If a function that is known by name is gone or has become part of its caller, the image is refused, and the check has to be brought up to date. On x86_64 only the handler of the interrupts may have no name, because the compiler can put it into one unit with its entry. The check takes it from the call of the entry: a function with another name is refused, and so is one that calls nothing through a pointer.
* **A slice of cleanup** (`fos-gmu0o.3.11`, **Finalizers** in [sched.md](sched.md)) runs in the idle thread of its processor. That is the one stack that nobody needs while another thread runs, so no thread has to keep room for it.
  1. After each dispatch that leaves the processor where it is, Nucleus asks for a slice. After one that switches, the next look is due as soon as a slice of its own lane is, so it asks there. On its way it only calls another processor for what its lane has for others. One that switches to its idle thread asks at once, because other lanes may have waited since before it was idle.
  2. If there is one, the processor goes to its idle thread, or stays in it. The thread that was interrupted remains this processor's. Its registers lie on its own stack, and no other processor may have it.
  3. The idle thread turns interrupts on, cleans until the slice is over or the region is clean, masks interrupts again and reports it. A look in the middle of a slice takes in the threads that were woken for this processor. If anything waits that others may do, it calls the nearest processor without a thread. Then it goes back, because each report is followed by a dispatch. Nothing else of the scheduler may be called there for the thread that waits.
  4. The time counts for nobody. The dispatch after it says where the processor goes: back to its thread, to another one, or on to the next slice.

  A dispatch that got no memory asks for a slice as well, because cleanup is what gives memory back.
* **Where the processors sit:** the loader reads that for its `FOS_TOPO:` lines and tells it to the kernel by the numbers that Frame gives. Processors of one package (x86_64) or cluster (aarch64) in one NUMA node are one cache domain for the scheduler, which looks for work there first and then in the rest of the node. x86_64 does not read which of them share a last-level cache, so a package with several counts as one domain. If the topology is refused or one of the processors is not in it, all of them count as one domain. If only the nodes are unknown, they count as one node.
* **A run** lends its threads to every processor that takes part. A secondary offers itself (`Seat::wait`) and halts. It takes interrupts while it waits, because on aarch64 one that stays pending would end every `wfi` at once. The boot processor writes down what it lends, calls each one that waits, takes part itself and goes on only when each of them has left. Whoever has left offers itself again, and the next run waits for it. Only a processor that is called can switch or use what was lent, and that holds for the boot processor too. If one does not leave, it stops the machine, because that one may still use what was lent. It does the same if a thread has not ended by then (`reason=not_ended`), and if a second run begins before the first one is over (`reason=second_run`). A processor that has not offered itself is not called: the run goes on without it, and the line says so. The numbers follow the listed processors, so one that never started leaves a gap in them. The run gets the count of the listed ones and goes on around the gap.
* **Watching:** a processor is woken at least once a second. An interrupt without a reason, a call or a time that the scheduler has set, does not count as a look, so that it cannot hide a call that the scheduler has lost. One that the hardware loses is answered at the next of these times. That would only be slow, so the line counts the looks that the interrupt of another processor has brought, and those at the end of a slice, and neither may be zero. When no thread has got anything done for 20 such seconds, the machine stops with a line.

### The boot's thread work

Before anything else uses the boot heap, the kernel runs `cpus + min(cpus, 4)` workers on `cpus` processors, 12 at most, one stack for each of both. Its queues, records and letters fill most of the first 64 pages of that heap with 12 processors and eight rounds. If they need more, the heap takes further blocks ([memory.md](memory.md), `fos-7pojb`). Others that have started stay parked until Nucleus gets memory for each processor from the frame allocator. A run that asks for more than there is is refused with `reason=memory`, or stops at the first letter that finds none. The records of one object have to fit into one block, so with 12 processors 256 rounds are refused. All workers begin on the boot processor, so the others have to come for them. Each one computes until another processor has taken it over in the middle of that. Until then an interrupt reaches it nowhere else, because with two processors there may be only one such move, and anywhere else it would not count. Until a call of another processor has reached each one, and a slice has ended, they call all others, and whoever is called answers those that are still missing. While it computes, its registers hold a pattern that it compares at the end: on x86_64 all but `rsp` and `rsi`, which counts the turns, and on aarch64 all of the integer and vector registers but `x1`, which counts them, `x18`, `x29`, `x30` and `sp`. Then it does its rounds. In a round it computes, adds one to a count that all share, sends a letter to the next worker, uses one port and one handle table together with all others, and sleeps until the letter of the worker before it is there. While it sleeps, the registers that a call keeps hold a pattern too, and it compares them when it goes on, perhaps on another processor. A channel holds four letters, and two channels, never those of neighbours, are one object under one lock. A worker that finds it full sleeps until the next one has taken a letter.

* Each call to an object is recorded with a stamp from before and one from after it, in the order in which the object saw them. After the run that order has to respect the stamps, and a plain model of the object has to give the same answers. The object counts its calls itself, so one without a record is noticed.
* Interrupts are on whenever a worker is going to compute and whenever it has slept. Otherwise the machine stops: a thread that keeps them off cannot be moved and hears no call.
* **Regions that close (`fos-gmu0o.3.11`).** Before its rounds the first worker opens three regions in a small tree of the run's own, fills each with objects and second handles to them, and closes it. The tree lies behind one lock like the other objects, and nobody holds that for longer than one step. On many processors the regions have fewer members, because all of it has to fit into the boot heap.
  * Before a region opens, its cleanup gets a place in the lane of a processor. First the worker asks one processor for more of these than it has time for, until it is refused with `FinalizerOvercommitted`, and the tree for a region that it cannot pay for, which is `Exhausted`. Both times the accounts, the handles and the lane are as they were before.
  * A closed region goes through `Cancel`, `Drain` and `Finalize`, and its ticket goes to the lane. Slices then take away its handles and objects, one place of the tables after the other. A place takes at least an eighth of a millisecond, as if there were a page to wipe, so no region is clean after one slice. Before each place the slice compares the time with its end. Cleanup gets no memory: opening has paid for it.
  * The first region counts less than the worker, which goes on computing until that region has closed. So its processor gives the cleanup only the floor, and one that has nothing to do has to come and help. Until one has, the last slice does not say that the region is clean, for 10 s at most. The other two regions close at the same time, one of them above all workers, and the worker goes on with its rounds.
  * The slice that finds a region clean closes it. Before that it counts what is left of it, and there may be nothing. The run is over when all workers have ended and all regions have closed.
* `threads=SEED:ROUNDS` in BOOT.CFG sets the letters and the rounds (24 bits, and 1 to 256). The default is `1:8`. A third word plants a mistake that the run has to notice: `call` loses every interrupt between processors once all workers have been moved, `deaf` loses all of them to the last processor from the start, `count` adds without the lock, `twice` sends the others to a thread that one processor keeps, `letter` loses one letter, `mask` leaves interrupts off after a sleep, `record` leaves the call in the middle of an object's history without a record, `deep` uses more stack than a thread has in many calls, and `wide` in one. Four are about cleanup: `whole` goes on after the end of a slice until the region is clean, `unpaid` tells the scheduler that a slice took no time, `unhanded` closes a region without telling the lane, and `early` closes one after its first slice. `call`, `deaf` and `twice` are about a second processor, so on one alone they change nothing and the run ends in `ok`.

### `FOS_SCHED:threads` line

* `FOS_SCHED:threads arch=A attempt=T listed=N cpus=C online=BITS workers=W rounds=R seed=S done=D/A count=K moved=M timed=J objects=O calls=Q first=none regions=N/N sliced=L late=0 dirty=0 unpaid=0 helped=H reached=a,b,… dispatched=a,b,… worked=a,b,… cleaned=a,b,… domains=a,b,… nodes=a,b,… spare=P ok`. `online` has a bit for each processor that took part. `reached` counts, for each processor, the looks that the interrupt of another one has brought. `timed` counts those without a call, less than half a second after the end that the scheduler had set. `dispatched` is the scheduler's count for each processor, `worked` the workers' own. `regions` counts those that have closed, `sliced` is the smallest number of slices that one of them took, and `cleaned` counts the slices on each processor, `helped` those on another one than the lane's. `late` counts places that were begun after the end of a slice, other than its first, `dirty` regions that closed with something left, and `unpaid` processors on which the scheduler has booked less time for cleanup than the slices took by the clock. `domains` and `nodes` are what the scheduler was told about where each processor sits. Both are named after the first processor in them, and the harness compares them with QEMU's sockets and nodes. `spare` is the smallest number of pages that the boot heap could still have given at any time of the run: the free ones of its blocks and those of the blocks that it may still take. It is 0 after a refusal. The harnesses want at least 4 `[TARGET]`, so that a run which nearly had no memory is not taken for a sound one.
* `ok` requires `done`, `count` and the asked `W × R` to agree, `dispatched` and `worked` above zero on each processor of `online`, `first=none`, all regions closed after two slices or more, `late`, `dirty` and `unpaid` zero, and if there are two of them, `reached` above zero on each, and at least one move in the middle of computing, one of `timed` and one of `helped`.
* `first=OBJECT/PLACE/ASKED/GOT/EXPECTED` is the first call that the model answers in another way, or `late` for one out of order. One without a record is `OBJECT/PLACE/0x0/0x0/late`.
* A machine that has to stop prints `FOS_SCHED:threads arch=A cpu=C … reason=R fail`. A run that cannot begin prints `reason=clock` or `memory`, or `number` if a processor offers itself under a number beyond the listed ones. After any `fail` the guest does not become ready: the boot ends with `reason=kernel_threads`.

### The boot's programs

When the thread work is over and its memory is free again, the kernel makes a second run of threads on all processors (`fos-gmu0o.3.3`). They begin as the workers of the first run do and have no rounds with letters. They run programs in user mode, each in an address space of its own ([vm.md](vm.md), item 12), and change these spaces while the programs run. A program is one of the three parts of the page of code that Frame has (`fos_frame_api::space`): it stores a value, loads one, or counts in a word of memory. What it is given and what it answers lie in registers.

* **Families:** worker `w` belongs to family `w mod F`, and `F` is half the number of the workers, 4 at most. The first of a family leads it. The others are its partners, and all of a family run programs in the same space. Every family has its space, its private pages, its shared pages and its code at the same addresses as the others.
* **A round** has these steps. The members of a family wait for each other between them.
  1. The lead makes a region, a space, an object of private pages, one of shared pages and one of code, and maps them. The shared one is mapped twice: once to be written and once to be read. In every other round of a family its code is loaded, as that of a program from a file is: the lead copies the page of code into memory, seals it and maps what it is then in the place of the first. A write to the object after that has to be refused. Neighbouring families do this in different rounds, so a processor runs both kinds of code in turn.
  2. All members at once store a value of their own in a private page of their own and load it again. This is the first use of the space, so its page tables are made here, by several processors. A load beyond the mappings, a store into the code and a jump into a private page have to end in the fault that belongs to each.
  3. All families count at once, at the same addresses. Each member has to find its own value there and nothing else.
  4. The partners count without an end in their private pages, and the lead forks the space. The new one has the pages as they were at one moment: a partner's word there does not change any more, while the same word in the old space goes on. The upper half of a word says whose it is, however far it was counted, and it has to be that of the lead's own partner. If each family's partners ran in the space of the next family, all other answers would be right. Then the lead writes its own page in one space and in the other, and neither sees that of the other. A second word that it stored in this page before the fork is in both of them afterwards. Without it nobody would notice a page that was not copied, because the first word is written anew.
  5. The lead unmaps the partners' pages. Their programs have to stop because there is no mapping.
  6. The partners count in the shared pages without an end, and the lead makes the mapping read-only. Their programs have to stop because they may not write, and in the other mapping the words do not change any more.
  7. The partners count in the new space without an end, and the lead destroys it. It returns only when none of them runs there any more, and each of them finds that its space has gone.
  8. The lead takes everything apart.
* **At the end** one worker is alone, so all numbers are known. It makes 8 spaces, more than the six programs that there was room for before, with different contents at one address. A ninth is refused. A fork takes no page of memory, and the first store into a page that both have takes one. A region that has used up its limit gets no page, and nothing else changes.
* **Lending:** a processor that runs a program has the interrupts of the kernel masked and those of the program open. Whatever interrupt comes ends the program's turn. The kernel then has its registers, and the interrupt again, for the scheduler. So a thread can go on with its program on another processor.
* **Proof that two ran at once:** each worker has a number that is odd while its program is on its way in, runs, or is on its way out. If the number of another family's worker is odd and the same before and after a program's whole turn, both ran at the same time. With two processors and two families this has to be seen at least once. In step 3 they count until it is, for 5 seconds at most `[TARGET]`.
* **Waiting:** between two steps a worker sleeps until the last of its family, or of all, has come and wakes it. If it asked again and again instead, its processor would never be free to fetch a worker that has yet to move. Only the word of a program has to be asked for. Whoever does that for longer than 30 seconds `[TARGET]`, or 100 slices of virtual time in the lab, stops the machine, and so does whoever has a program that nobody ends in this time: its turns would hide from the scheduler's own watch that nothing else goes on. A program can also find its page away because another processor copies it. It asks again then, for the same time at most. How often it asks says nothing, because the host of a virtual machine can stop the other processor in the middle of the copy. Faults that the kernel has resolved are another matter: more than 256 of them in one turn `[TARGET]` show that the program cannot use what it was given, and stop the machine too.
* `programs=SEED:ROUNDS` in BOOT.CFG sets the values and the rounds (24 bits, and 1 to 16). The default is `1:2`. A third word plants a mistake that the run has to notice: `flush` leaves out every shootdown, `write` lets a program write a page that another space has, too, `clear` leaves entries in the tables that should go, `copy` leaves out the copying of a page, and `root` runs a partner's programs in the space of another family.

### `FOS_VM:programs` line

* `FOS_VM:programs arch=A attempt=T cpus=C workers=W families=F rounds=R seed=S steps=K digest=D together=B turns=N first=none tables=0 memory=0 left=0 refused=0 missing=0 spare=P runs=16 ok`. `steps` counts the answers that were compared, and `digest` is made of all of them, for each worker in its own order. Both follow from the seed, the rounds and the number of workers alone. So a run in the lab with the same numbers has the same digest, and the harness compares it with that. `together` counts the turns during which another family's program ran all the time, and `turns` those that an interrupt has ended. `tables`, `memory` and `left` are the pages that Frame still counts as page tables, as memory, and as named by an entry only. `refused` counts what Frame has refused because no correct caller asks for it. `runs` is how many runs of 64 pages the kernel's heap gave after the programs until it refused ([memory.md](memory.md)), one for each block that it can have. `missing` is the number of pages that the pool has less than before all of this.
* `ok` requires `first=none`, zero for the five last-named numbers, and `together` above zero if there are two processors and two families.
* `first=WORKER/STEP/GOT/EXPECTED` is the first answer that is not the expected one.
* A machine that has to stop prints the line of the threads with its reason, because the programs are work of theirs. After any `fail` the boot ends with `reason=programs`.

### `FOS_SMP:start` line

* A full start ends in `ok`: `FOS_SMP:start arch=A attempt=T listed=N started=K online=K+1 ok`.
* Unanswered or mismatched processors add `missing=M first_missing=ID` and/or `mismatched=M first_mismatched=ID`, and the line ends in `fail`.
* A refusal prints `reason=R fail`, with `listed=N` for `over_limit`.
* q35's and `virt`'s default machines print `listed=1 started=0 online=1 ok`.

## Invariants

* **`FOS-INV-01`:** the startup code, the page and stub access, the PM timer port read, `CPU_ON`, the MPIDR and counter reads, and the boot record's write and clean are ledgered unsafe sites in each architecture's `hw.rs`. The descriptions, the plans, the page layout, the sequences and the line are safe code under host tests.
* **W^X (plan §6.5):** an x86_64 secondary executes in the startup page only before paging, and only `.text` after. To the BSP the page is data. An aarch64 secondary executes only `.text`, before and after its MMU is on.
* **Fail closed:** a refusal or a missing processor leaves the BSP running alone, and the line ends `fail`. Nothing is started on a guess: without a clock, a page, addresses below 4 GiB, stacks or a listed BSP, no processor starts.
* **One processor for each stack:** a processor is on a thread's stack only between its `take` and the matching `publish` or `give_back`. Registers saved on one processor are seen by the next, because the word is stored with release and taken with acquire ordering.
* **`FOS-INV-01`, kernel threads:** the switch, the first frame, the interrupt entry and the timer and controller writes are ledgered sites in each architecture's `threads.rs`. The word is safe code in `fos-frame-api`.
* **The reserve:** a virtual processor can stand still for seconds after its wake-up while its host is busy. One start therefore has 10 s in reserve. A report that takes longer than its 500 ms uses up what it took beyond them, and a processor that never reports uses up all that is left. So `N` silent processors end the start after `N` times 500 ms and 10 s, and not each after a long window.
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

* **`Busy`:** Nucleus sends a processor to a thread that another one is on, or whose registers are not saved yet. `switch_to` refuses and changes nothing. The kernel's thread loop then stops the machine with that reason, because its scheduler is wrong.
* **A clock that is behind:** a run begins with the boot processor's time. If the clock of another one has not got there when it takes its first look, the machine stops with `ClockRegression`. `FOS_CLOCK:cross_cpu` has reported such clocks before the run ([time-and-irq.md](time-and-irq.md)). After its first look a processor compares its clock only with its own.
* **`Unmasked`, `Outside`:** something in the kernel switches with interrupts on, or on a processor that takes no part in the run. `switch_to` refuses, and the kernel's thread loop stops the machine with that reason.
* **Stack overflow:** the guard page faults. On x86_64 that is a double fault, because the stack pointer is in the guard by then and the page fault finds no room for its frame. The processor names the stack and stops the machine: `FOS_SCHED:threads arch=A cpu=C attempt=unhandled reason=overflow stack=N fail`. An interrupt can find the stack pointer in the guard already. Its first store is at the upper end of its frame, so that it hits the guard and not the stack below. No frame steps over the guard, because one that is larger than a page touches each of its pages in order before it is used (`__chkstk`). How deep the calls of a thread can go is not checked before it runs.
* **After a stop:** the processor that stops the machine switches it off. The others can go on until it is off, and nothing of what they do is reported. If its own stack ends while it says why, it says the reason of that too. On x86_64 the switch is QEMU's. Without it this processor halts and the others go on. On aarch64 it is a call to PSCI over HVC, which a machine without EL2 does not have.

## Nerve interface

None at this increment: the result is a boot marker. Online state reaches Nucleus with `PerCpu`.

## Lab scenarios

* **`fos-w4qs` (`fos_w4qs_x86_smp_*` in `frm02`, Simulated):** a modeled machine answers INIT and startup IPIs after set delays, each answer one swap of its word.
  * It covers: all answer; one never answers; one answers only the second startup IPI; one answers after its window has closed; one answers just as its wait ends; a mismatched ID; a PM timer wrapping mid-wait at 24 and 32 bits.
  * `fos_gmu0o_3_2_x86_smp_*`: processors that answer after their 500 ms join as long as the reserve lasts. One that needs more than is left does not, and after it each has only its 500 ms.
  * The late processor's swap fails, so it is missing and stays out, and the next processor still starts. The one that answers as the wait ends wins the race with the close and counts.
  * Generation 2 runs with one processor still stamped generation 1, answering inside its window. It is refused, while the same answer stamped generation 2 joins. Reports left in the words from either generation count for nothing. A close that finds a report counts it only if the report is of this generation.
  * Also covered: the plan, the reservation, the page layout and every refusal.
* **`fos-w4qs` (`fos_w4qs_aarch64_smp_*` in `frm03`, Simulated):**
  * Descriptions: GICC entries enabled, disabled and online-capable; a short GICC; `cpu` nodes with one- and two-cell `reg`, a disabled `status` and a `spin-table` method; affinity bits out of place; a processor listed twice; more than 128.
  * The plan and `acpi_dtb_mismatch`, the reservation, the boot record and the context word.
  * A modeled machine answers `CPU_ON` after set delays, each answer one swap of its word: all answer; PSCI refuses one; one never answers; one answers after its window has closed; one answers just as its wait ends; a mismatched affinity; a report stamped with another generation; and `reader_unlisted`.
  * `fos_gmu0o_3_2_aarch64_smp_*`: late answers and the reserve, as on x86_64.
* **`fos-gmu0o.3.2` (`fos-frame-api`, Simulated and under Miri):** host threads act as processors on real words. The registers have no order of their own, so what one processor saves reaches the next only through the stack's word. Every thread goes on with the registers that it had. That must fail if the store of the word or the take is relaxed. Two planted mistakes, a word that is stored before the registers are saved and a processor that takes nothing, let two processors on one stack, and the checks have to see it. Each refusal keeps the word as it was, `Unmasked` and `Outside` too. An address in a guard page names its stack, and one in any other page none.
* **`fos-gmu0o.3.2` (`fos-fuzz`, Simulated):** the per-processor loop that the kernel runs drives `SchedCore` and these words on virtual processors, which change over at every point that the code names. A call and the timer have an interrupt each, either can come first, and one that the timer raised can still come after another time is set. The lab has two machines. On one, only a call or its own time wakes a processor, so a lost call leaves it standing. On the other, each looks once a second at least, as in a guest: a lost call is only slow there, and `reached` has to tell in every run. Each planted mistake has to be found on schedules that draw every turn and on those that give the processors priorities.
* **`fos-gmu0o.3.11` (`fos-fuzz`, Simulated):** the same runs clean the regions of the first worker in the idle threads, with any processor in the middle of a slice when another one changes the tree, a lane or a queue. A lost close leaves the machine standing, because the run waits for each region.
* **`fos-gmu0o.3.3` (`fos-fuzz`, `programs_lab`, Simulated):** the threads of the lab above run the boot's programs, with the same code as a guest. Memory, the processors' translations and the tables that they remember are simulated. The entries are those that x86_64 and aarch64 encode, and a simulated processor of each reads them by its own rules. The answers and their digest must be the same for every schedule, on both architectures, with one to twelve processors, with one that never starts and with one that stands still while it has a page that others ask for hundreds of times. The default plan's digests are pinned here and in the harness of the guests. Every mistake that `programs=` can plant has to be found, and five of the machine: a flush that does not get to one processor, a refused translation that stays, a space that is closed at once, a sealed page that the kernel can still write to, and translations of the kernel's own that stay after sealing. A mistake counts as found only if the same schedule has no fault without it.
* **Native (`test_frm02_e2e`, `test_frm03_e2e`):**
  * q35's and `virt`'s default machines print `listed=1 started=0 online=1 ok`.
  * The q35 NUMA case (`-smp 12,sockets=2,cores=3,threads=2`) prints `listed=12 started=11 online=12 ok`.
  * `virt` with `-smp 4`, described by ACPI and, with `acpi=off`, by the Device Tree, prints `listed=4 started=3 online=4 ok`.
* **Native (`test_nuc03_smp_e2e`):** the Device Tree of `virt` with `-smp 4` gives the third processor an address that none has. PSCI refuses that one. The line says `listed=4 started=2 online=3 missing=1 first_missing=258 fail`, and the boot's threads do all their work on processors 0, 1 and 3 (`listed=4 cpus=4 online=0xb … ok`).
* **Native (`test_nuc03_smp_e2e`, `fos-gmu0o.3.3`):** every guest of the matrix also runs the programs, each with another seed, and its line must have the counts of the lab and `ok`. One guest per architecture and planted mistake must fail with the answer that the mistake makes wrong. After `flush` and `clear` a program can never use its page, and one of the two limits above ends the run. FRM.02 and FRM.03 compare the default seed's digest with the one of the lab.

## Open questions

* **Waits:** 10 ms, 200 µs and 500 ms follow the processor manuals' startup sequence. The 10 s in reserve come from guests on a crowded host (`fos-gmu0o.3.2`), and they leave a start with twelve processors below the 20 s after which the guests' harness takes a silent guest for stuck. Reference hardware may need them retuned at G3 (`LAB.12`).
* **Limit:** `MAX_APS` bounds the reserved stacks. Raise it with the reference machine's count (OQ-07).
* **Clock:** a hardware-reduced x86_64 platform without the PM timer needs another trusted wait clock (the HPET), as `time-and-irq.md`'s calibration does.
