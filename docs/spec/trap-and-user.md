# Context switch, user entry and trap boundary

## Scope

This specification fixes the `FRM.08` safe Frame contract for `UserContext`, kernel context switching, extended/debug register migration, gateway-site enforcement, and SMAP/SWAPGS/NMI trap-entry windows (`fos-7hnid`, `fos-zpsb`, `fos-10ij`, `fos-n1sn`, `fos-vggb`, `fos-yr6x`, `fos-91zi`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.2, 6.5, 6.6, 6.8, 7.9 and 10.1, `DEC-02`, `DEC-09` and `DEC-54`. First gate: `G1`.

* **Principal:** Kernel Frame (`fos-frame-api` safe state machine and validation contract; `fos-frame-x86_64` and `fos-frame-aarch64` hardware trap/switch trampolines), called by Nucleus scheduler ([sched.md](sched.md)) and native/Graft syscall dispatch.
* **Supported increment:** Architecture-parameterized `UserContext` validation before privilege transition (`fos-10ij`), eager vector/FPU and debug/watchpoint state save/restore with zero cross-thread residue on CPU migration (`fos-zpsb`), x86_64 `SWAPGS` instruction-window classification + `SMAP`/`CLAC` AC-bit sanitization + nested NMI two-frame landing/saved state machine (`fos-n1sn`), interrupted key-transition isolation (`fos-vggb`), architectural `IRETQ`/watchdog abandonment & re-arming without resuming abandoned stacks (`fos-yr6x`), and sealed native gateway address/generation verification (`§10.1`).
* **Exclusions:** Full CET shadow-stack hardware programming (`FRM.13`), AArch64 VHE EL2 hosting (`FRM.12`), and full Linux signal-frame delivery (`GFT.06`).

## Objects and transitions

Each guest first runs one linked, fixed image on the boot CPU, then the
loaded program below, also linked. The fixed image's user pages are the
program and sealed gateway (RX), a zeroed stack (RW, NX), a read-only
control page (NX) and, only with the verified boot archive, one sealed
file page (RO, NX). All are non-global. Arm also marks
them privileged execute-never. The root and mapping generation stay pinned until
shutdown. There is no external program input or user-controlled return PC.

First run a separate unprivileged read of the privileged BootInfo page. Require
a user read permission fault at the exact instruction and address, then
discard that context. On the signed path, enter at program offset 256 with
the file address in RAX or X0, two pages above the stack base. Compare
all 28 bytes of `/etc/os-release` from user mode. Only a match can reach
the attempted store at offset 320. Require a user write permission fault
at that site, the exact alias address, unchanged register and stack top,
and the same root and gateway. No system call is dispatched on either
fault. The file mapping cannot expose metadata, padding from another file,
the staged ELF or BootInfo.

Nucleus dispatches the first native thread in a funded child region before
either user fault. Allocate a separate two-slot table for the process.
Publish the process root and table together with a common, fresh process
identity. On failure leave the parent grant intact. Ordinary subregions
inherit the process identity. The supervisor is a lifetime ancestor but
cannot qualify as a same-process ancestor for entry rehoming. Move
the workers' mailbox into it with READ and DUPLICATE. The two fresh tables
assign identical slot and generation bits to their first entries. Require
the old value to be stale in the supervisor table and live in the user
table. The kernel selects the table with the running thread and its bound
address space. No operand can select a different table. Count entries in
every table when checking region ownership and quiescence. The program reads
its CPU number from the control page, saves the initial mailbox handle and
a check word on its own stack and calls
`thread_yield`. Validate the saved state and exact gateway instruction on a
kernel stack. Arm enters EL0t with `ERET` and accepts `SVC`. x86 enters ring 3
with `IRETQ` and accepts `SYSCALL`. Only after redispatch may Frame return
success at the sealed continuation via `ERET` or `SYSRET` respectively.
The program checks the result and its stack word, then calls `handle_duplicate`
with the mailbox and a READ mask in RDX or X1. Only this mask is admitted.
On success return zero status in RDX or X1 and the new handle in RAX or X0.
While both slots are occupied, pass the returned copy to `handle_replace`
with a zero rights mask. Advance the generation in place without another
charge. If the generation cannot advance and no fresh slot is available,
refuse with `LIMIT_EXCEEDED` and retain the old entry. Return the fresh
handle and zero status as for duplicate. Closing the old value must yield
`BAD_HANDLE` while the replacement is live. Require the same owner, object
and home, and a refused read of the replacement. Close the replacement
from a distinct stack frame and require the original to remain readable.
The program closes the original, checks success and repeats that close.
Only `Err(BAD_HANDLE)` on that second call permits `thread_exit`.
The fixed image takes its single opaque handle in RAX or X0 at entry.
For this v0 subset, the upper 32 bits carry the slot generation and the
lower 32 bits the slot. Refuse an unrepresentable value before launch.
The close stub takes the value in the same register and returns a class
in the high word (0 for Ok, 1 for Err) and the code in the low word.
Bind every trap to its expected grant and the process's live handle table.
Separate gateway admission from completion. A failed site, generation,
personality, argument or deadline check must never invoke the operation.
After admission debit the caller once before dispatching the selected
operation. Return its actual outcome, including the fresh duplicate value
and the stale close error. The linked program's expected sequence checks
those results independently. It cannot supply a result or select a table.
Both successful closes must remove exactly one entry. Each stale close must leave the
object census unchanged. Require an empty process table after retirement
before reporting `table=1`. Never print a handle.
Reject unexpected traps, operands, stack positions or call order. End with
the thread exited and no work runnable. Each accepted call costs one logical
child CPU unit, including both stale closes. Of the eleven units granted, the
entries return two on release and closing the region spends one for teardown.
Roll the nine spent units into the root once. These are logical charges,
independent of elapsed time. The program uses integer registers only.

Use the native ABI v0 gateway slots in `abi/native.toml`. Close is at
byte 16 (call 1), duplicate at byte 32 (call 2), replace at byte 48 (call 3),
yield at byte 160 (call 10)
and exit at byte 144 (call 9).
Frame reports the active translation root, the pinned identity-mapped
gateway page and the faulting or trapping instruction address. Bind the
native address space at the isolation fault. Nucleus checks all eight calls
against that binding through the NUC.17 dispatcher before changing the
thread's state. A changed root, a remapped page or a different slot must
refuse the call. No other slots are executable stubs in this image.

**Loaded program (`fos-jotdz`).** After the fixed image's process retires,
Nucleus runs a second process in a fresh funded child region: one static ELF
through the general loader path. Its bytes are linked into the loader image,
never read from the boot archive. The public fixture key authorizes no
execution, so an archive's `/sbin/init` stays unexecuted until production
trust exists (boot.md). Frame's contract is `LoadedImage` in `fos-frame-api`:

* Frame gives the program one 2 MiB address range of its own
  (`LoadedWindow`, `fos-xm6wm`): a whole leaf table, whose last page is the
  sealed `RX` call gateway and whose other `LOADED_WINDOW` (511) pages are
  the window. Its frames are one aligned 2 MiB run that `carve_user` takes
  out of the frame pool for good before anything else allocates. A boot
  without such a run fails (`reason=user_run_missing`).
* Nucleus validates the ELF with `load_static_elf64` for the boot ISA and
  4 KiB pages, with no interpreter and no executable stack, and the load
  bias at the window's base. The window's top `LOADED_STACK_PAGES` (32) are
  the stack and the page below it is left unmapped as its guard, so a
  program has at most 478 image pages. Nucleus borrows the file and hands
  Frame each segment's bytes, then the System V initial stack
  (`LoadedStep::Stage`). It keeps no copy of the window, so a program's size
  is not limited by Nucleus's heap. It never holds an address that user code
  can map.
* `LoadedImage` names at most `LOADED_SPANS` (8) page-aligned spans, each
  `R`, `RX` or `RW` (never writable and executable), an `RW` stack span, all
  distinct and inside the window, and Frame's call gateway. Refuse an entry
  outside an executable span, or an initial SP outside the stack or not
  16-byte aligned, before any mapping (`LoadedError`).
  `LoadedWindow::accepts` also refuses staged bytes of the wrong length, or
  nonzero bytes in a page the image does not name.
* Under the Linux personality, every page between the program and the
  stack's guard is one more `RW` span: the program's anonymous memory, given
  out by `mmap` and taken back by `munmap`. `brk` reports the pool's base
  and never grows, so a program allocates through `mmap`.
* The initial stack holds `argc` 1, `argv[0]` `"init"`, no environment and
  the auxiliary vector from `build_initial_stack`. `AT_PAGESZ` is 4096 and
  `AT_ENTRY` is the entry. `AT_RANDOM` names 16 zero bytes: Nucleus has no
  entropy for the program yet. `AT_SYSINFO_EHDR` is zero: there is no vDSO.
* Frame checks that the window is zero before the first staged byte. At the
  start it removes its own identity block over the run and links the
  program's table, then flushes the TLB. So no frame is writable through
  Frame's mapping while the program can execute it (`DEC-25`). On Arm, every
  descriptor changes only to or from invalid, and Frame first cleans the
  executable spans from the data cache to the point of unification and
  invalidates the instruction cache. Both ISAs recheck every leaf, the link
  and the missing block before each entry. For a copy to or from the
  program, Frame unlinks the table, restores its block, copies, and swaps
  them back, with a flush each way.
* The call gateway holds stubs at the ABI v0 offsets: `thread_yield` at 160
  is `SYSCALL; RET` or `SVC #0; RET`, and `thread_exit` at 144 is
  `SYSCALL; UD2` or `SVC #0; BRK #3`, never resumed. Enter at the entry
  through checked `IRETQ` or `ERET`, with the gateway's base in RDI or X0 and
  every other integer register zero. A trap is accepted only at an exact stub
  in this page, under the bound root: on x86 a `SYSCALL` with no fault
  address and only arithmetic flags changed, on Arm an `SVC #0` from EL0t
  with only the condition flags and `BTYPE` changed (`BLR` to the stub sets
  `BTYPE` on a processor with BTI; the resume clears it). Only `thread_yield` and
  `thread_exit` are calls. Any other trap, site or fault stops the program
  before dispatch.
* Besides the integer registers, Frame keeps one `ThreadState` per loaded
  program (`fos-lsuqz`). On x86_64 it is the `FXSAVE64` area (x87, XMM and
  their control words) and FS base. On aarch64 it is TPIDR_EL0, FPCR, FPSR
  and Q0 to Q31. Frame loads all of it before every entry and stores it at
  every trap, so a program finds it unchanged after a call and nothing of it
  reaches EL1 code or the next program. Each start loads the same state:
  every register zero, with FCW 0x037F and MXCSR 0x1F80 on x86_64. A program
  has no other extended state: CR4 leaves OSXSAVE, PKE and FSGSBASE off, and
  CPACR_EL1 leaves SVE and SME trapping. Ring 3 cannot write FS base, so
  `arch_prctl(ARCH_SET_FS)` asks Frame, which takes only a canonical
  lower-half address; Graft returns `EPERM` for any other. DS, ES, FS and GS
  hold null selectors at every return on x86_64.
* Every fault that ring 3 can raise on x86_64 has a gate (`fos-yyv4z`): #DE,
  #DB, #UD, #NM, #NP, #SS, #GP, #PF, #MF, #AC and #XM. Each ends the program
  as a refused stop, as a synchronous exception from EL0 does on aarch64.
  #DF, #MC and NMI still have none.
* The call's argument and result are in RAX or X0. Frame saves every
  integer register at the trap. After `thread_yield` it restores them all
  and resumes at the `RET` after the trapping instruction, with the result
  zero. On x86, `SYSCALL` and `SYSRET` own RCX and R11. The resume uses the
  trapped SP, checked like any user context. `SYSRET` and `ERET` still
  resume only at a sealed site; the program's own return address is used
  only by that `RET`, in user mode. `thread_exit` takes the status from RAX
  or X0, and the boot requires zero.
* At retirement Frame empties the program's table, restores its own block,
  flushes the TLB, then scrubs the window and checks it is zero. Nucleus cancels, drains,
  finalizes and closes the region, refunds it, and checks the tombstone: one
  CPU unit for the start and one per call. Frame prints `FOS_PROC:exit
  arch=<isa> attempt=<attempt> pages=<n> yields=<n> status=<code> ok` from
  its own record of the steps, before the ready line. `pages` counts the
  image pages and the stack. Without a complete record (exit with a status,
  then retirement, with no refused stop), the ready line fails with
  `reason=loaded_missing`.
* Under `supervise=restart`, `init`'s supervisor (`InitSupervisor`, RTM.07)
  decides both starts (`fos-u1uu5`). The program is service 3 under a
  manifest bound to its ELF's digest. Each instance gets only the rights
  that manifest names. An instance is ready at its first yield, where the
  first one is faulted and killed. The supervisor hears of a closure only
  after the region's tombstone is checked and no handle the instance held
  still works. It refuses a replacement before that
  (`reason=loaded_supervise`), before the back-off has passed, and after one
  restart. The back-off is one 4 ms slice plus under a quarter of jitter,
  in logical time. One root one-shot and one real timer interrupt end it,
  on the idle CPU; Frame fails the boot (`reason=worker_irq_count`) unless a
  killed boot took exactly that one more.
* Each supervisor record is printed when it is made, as `FOS_SVC:<event>
  arch=<isa> attempt=<attempt> seq=<n> tick=<ns> service=<id>
  region=<n|none> pool=<ordinary|reserve> ok`. It holds metadata only. The
  supervised boot prints start, ready, fault, closed, grant, restart, ready
  and stop, in that order. No Witness drains these records yet, so they do
  not survive a reboot (`audit-volatile`).

1. **Validated user execution context (`UserContext`, `UserReturnPlan`).**
   * *Owner:* Active thread record (entered by Frame `UserContext::enter()`).
   * *Precondition:* Before entering or returning to unprivileged mode:
     * **x86_64 (`§6.5`):** `rip` (and `rcx` for `SYSRET`) MUST be canonical for the active linear address width (`48`-bit or `57`-bit) AND below the user/kernel canonical boundary; `rsp` MUST be canonical user address; `cs`/`ss` MUST be exact ring-3 selectors (`RPL == 3`); `rflags` MUST have `IF=1`, `IOPL=0`, `NT=0`, `VM=0`, `TF`/`AC` sanitized (never returning with supervisor privileges or masked interrupts). Any modified context takes checked `IRETQ` with a fault fixup rather than `SYSRET` (`fos-10ij`).
     * **aarch64 (`§6.6`):** `elr_el1` and `sp_el0` MUST be valid user virtual addresses (upper TTBR0 range, non-kernel); `spsr_el1` MUST target `EL0t` (`M[3:0] == 0b0000`) with `DAIF` unmasked and no privileged mode bits set.
   * *Linearization point:* Validation completes on a trusted kernel stack BEFORE any privilege-lowering instruction (`SYSRET`/`IRETQ`/`ERET`).
   * *Terminal state:* Produces one typed `TrapOutcome` (`Syscall`, `PageFault`, `Exception`, `Interrupted`, `WatchdogAbandoned`) or fails closed BEFORE transition with `TrapError`.

2. **Gateway verification table (`GatewayDescriptor`, `Personality`).**
   * *Owner:* Address space (`Native`, `Hybrid`, `Linux`).
   * *Precondition:* Native and Hybrid address spaces pin one sealed, read-execute (`RX`, never `W`) gateway mapping with exact stub addresses and immutable generation (`§10.1`). Pure `Linux` address spaces carry `gateway = None`.
   * *Linearization point:* On `SYSCALL`/`SVC`, Frame captures the exact trapping instruction address (`trap_ip`) and validates `(personality, trap_ip, mapping_gen)`:
     * `Native` on exact registered stub & matching generation -> `SyscallRoute::Native(stub_id)`.
     * `Native` off-gateway or stale generation -> `SyscallRoute::FaultOffGateway` (never dispatched as a native call!).
     * `Hybrid` on exact registered stub -> `SyscallRoute::Native(stub_id)`; off-gateway -> `SyscallRoute::Graft`.
     * `Linux` -> always `SyscallRoute::Graft` (even if an address numerically matches a gateway offset).

3. **Thread register, vector/FPU, PAC key, and debug state (`SavedThreadState`, `ExtendedState`, `DebugState`).**
   * *Owner:* Single `ThreadId` (moved across CPUs on migration).
   * *Precondition:* `XSAVE`/NEON state is saved and restored **eagerly** on every context switch (§6.5, §6.6); lazy switching is forbidden. `DebugState` permits watchpoints/breakpoints only inside validated user address ranges, forbids kernel watches, and rejects a sticky `NO_DEBUG` target (§6.2).
   * *Linearization point:* Outgoing context save completes before incoming context load; on migration or detach, hardware debug registers are cleared before loading the next thread (`fos-zpsb`). Interrupted PAC/key transition commits atomically only at a safe reset boundary so the resumed thread retains only its own keys (`fos-vggb`).

4. **x86_64 `SWAPGS`, `SMAP`, and nested NMI window machine (`NmiCpuState`, `TrapEntryWindow`).**
   * *Owner:* Per-CPU trap control block (accessed via trusted per-CPU base acquired independently of interrupted `GS`).
   * *Precondition:* `IA32_FMASK` clears `AC`, `TF`, `IF`, `DF` on `SYSCALL`; every IDT/IST entry executes `CLAC` immediately before general code (`fos-n1sn`). Supervisor-origin NMI classifies pre- vs post-`SWAPGS` strictly by verified linked instruction address ranges (`SwapgsWindowTable`) — NEVER by sign bit or user-selectable `GS` base!
   * *Linearization point:* Two disjoint NMI landing/saved frames with a per-CPU `reentry_latch`: live state moves off the landing frame before any nested `IRETQ`, pending NMIs coalesce cleanly, and interrupted `AC` is restored ONLY when returning to a validated `UserCopy` copy window.
   * *Watchdog abandonment (`fos-yr6x`):** Watchdog NMI exits through an architectural `IRETQ` retirement trampoline (never rewriting only saved RIP or abandoning a live stack token), marks the abandoned stack non-resumable, clears the reentry latch cleanly, and permits subsequent watchdogs to fire on a fresh context.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | All validation, state-machine, gateway, and migration logic lives in `#![forbid(unsafe_code)]` `fos-frame-api`; hardware register transfers live strictly in ledgered `fos-frame-x86_64`/`fos-frame-aarch64` `hw.rs`. | `registry-check` (`GOV.02`). |
| `FOS-INV-02` | Native syscalls are admitted only through verified sealed gateway stubs with explicit handle/Cx authorization; off-gateway native traps fault. | Off-gateway trap rejection tests (`fos-10ij`, `fos-91zi`). |
| `FOS-INV-08` | Timer preemption and watchdog abandonment guarantee bounded kernel/component progress and no unkillable context. | Watchdog re-arm and abandonment tests (`fos-yr6x`) plus [sched.md](sched.md) preemption tests. |
| `FOS-INV-11` | Gateway mappings are sealed `RX` (never writable) and debug watchpoints cannot target kernel space. | Gateway W^X and debug-range refusal tests. |
| `FOS-INV-12` | Eager extended-state save/restore and debug-register scrubbing prevent cross-thread register/vector/key leakage across switches and CPU migration. | Two-task migration residue check (`fos-zpsb`) and interrupted key-transition check (`fos-vggb`). |
| `FOS-INV-48` | Watchdog abandonment exits architecturally, releases frame/reentry latches cleanly, and never resumes an abandoned stack or double-releases instance storage. | Repeated watchdog firing oracle (`fos-yr6x`). |

## Failures

* **Noncanonical or privileged `UserContext` (`fos-10ij`):** Noncanonical `rip`/`rcx`/`rsp`, kernel-half address, ring-0 selector (`RPL != 3`), `IOPL != 0`, `IF == 0`, or non-`EL0t` `spsr_el1` fails closed BEFORE privilege transition with `TrapError::NonCanonicalAddress`, `TrapError::InvalidSelector`, `TrapError::InvalidFlags`, or `TrapError::KernelAddressInUserContext`.
* **Off-gateway native trap:** A `Native` address space issuing `SYSCALL`/`SVC` outside the pinned sealed gateway stubs or with a mismatched mapping generation is refused (`SyscallRoute::FaultOffGateway`), never routed to a native handler.
* **Malformed loaded image (`fos-jotdz`):** A writable and executable segment, a foreign machine, an interpreter, an executable stack, more than `LOADED_SPANS` spans, a span of no pages, overlapping, unaligned or out-of-window spans, a segment that reaches the stack's guard, a gateway other than Frame's, an entry outside an executable span, an initial SP outside the stack or misaligned, or staged bytes outside the named pages refuses before mapping (`LoadedError`, `reason=loaded_elf`, `loaded_span` or `loaded_layout`). A loaded program's trap at any other site, a call other than `thread_yield` or `thread_exit`, a fault or a nonzero exit status retires it and fails the boot (`reason=loaded_refused`, `loaded_call` or `loaded_status`). A window that is not zero before the first staged byte or after the scrub, a run Frame does not hold before mapping, or a leaf that is not the image's before entry, also fails it (`reason=loaded_dirty`, `loaded_scrub`, `loaded_map` or `loaded_root`).
* **Hostile user `GS` or pre-/post-`SWAPGS` NMI with `AC=1` (`fos-n1sn`):** A user-controlled negative/kernel-looking `GS` value NEVER tricks the NMI handler into skipping `SWAPGS` (origin is decided by `CS.RPL` and verified instruction ranges only); `AC` is cleared (`CLAC`) unconditionally on handler entry and restored ONLY on validated return to a `UserCopy` window.
* **Interrupted key transition (`fos-vggb`):** An interrupt arriving mid-key-rotation rolls back or isolates pending keys so neither the interrupted thread nor any scheduled successor observes mixed or foreign key material.
* **Second watchdog after abandonment (`fos-yr6x`):** Reentry latch and retirement trampoline ensure the abandoned stack is permanently retired and a second watchdog fires cleanly onto the active replacement context.

## Nerve interface

`FRM.08` is a low-level kernel trap and context-switch mechanism with no direct Nerve RPC surface.

* **Caller:** Nucleus scheduler ([sched.md](sched.md)), Nucleus native syscall dispatcher (`NUC.17`), and Frame hardware trap stubs (`fos-frame-x86_64`, `fos-frame-aarch64`).
* **Rights & effects:** Kernel-internal (`R1` confined to caller thread/region state); user code reaches it only through architectural trap instructions (`SYSCALL`/`SVC`), validated against the address space's sealed gateway and `Cx`.
* **Evidence & fields exposed:** Diagnostic markers (`FOS_BOOT:user ...`, `TrapEvent`) record ISA, granule, trap kind, validated route, and sanitized register classes — never raw user secrets, raw PAC keys, or untrusted raw payload buffers.

## Lab scenarios

1. **Migration register, vector, and watchpoint residue (`fos-zpsb`):** Create two tasks with distinct GPR, vector/SIMD, and user watchpoint patterns, switch and migrate them across CPUs repeatedly; assert zero residue across switches, refusal of kernel watchpoints and `NO_DEBUG` targets, and prove `TrapOracle` catches a seeded leaked vector lane or watchpoint register.
2. **Noncanonical return and privilege-transition rejection (`fos-10ij`):** Attempt `SYSRET` and `IRETQ` (`x86_64`, 48-bit & 57-bit) and `ERET` (`aarch64`) with canonical valid contexts (pass), noncanonical `rip`/`rcx`/`rsp`, ring-0 selectors, `IOPL != 0`, `IF == 0`, modified contexts forced onto checked `IRETQ`, and off-gateway native traps (all fail closed before transition).
3. **SMAP `AC=1`, hostile `GS`, and nested NMI across both sides of `SWAPGS` (`fos-n1sn`):** Inject interrupts and nested NMIs during `UserCopy` (`AC=1`) at user mode, pre-`SWAPGS` entry, post-`SWAPGS` kernel body, and pre-`SWAPGS` exit with hostile kernel-shaped user `GS` values; verify `CLAC` on every entry, exact `GS` restoration, selective `AC` restoration only to the matching `UserCopy` window, coalesced nested NMIs without landing-frame clobber, and oracle detection of a seeded `AC` leak or `GS` swap mismatch.
4. **Interrupted key transition (`fos-vggb`):** Inject an interrupt at every phase of key rotation/context switch; verify the resumed thread retains exclusively its own active keys and zero foreign key bytes survive.
5. **Loaded program on both guests (`fos-jotdz`):** Host tests refuse each malformed `LoadedImage` before mapping, accept only exact call-gateway sites, and install, recheck and retire the exact leaves on both ISAs. Both QEMU suites require one `FOS_PROC:exit arch=<isa> attempt=<attempt> pages=335 yields=2 status=0 ok` line on every passing boot and none on a refused one. The program checks its stack, auxiliary vector and data. It writes each of its 300 zero pages and the stack's lowest page with that page's own address and reads them all back, so a missing page, or one frame behind two pages, makes it exit 7 (`fos-xm6wm`). It then checks every register it must keep across each `thread_yield`, so a register clobber or a wrong resume site makes it exit with a nonzero status. Its vector registers, their control words and, on aarch64, the thread pointer must be clear when it starts (exit 11) and keep a pattern across each yield (exit 12, or 13 for the thread pointer, `fos-lsuqz`). Four native controls per guest (`fos-bx7y4`) set `probe_loaded` in BOOT.CFG, so the loader runs a defective copy of the program, each passing every stage before `ready` and failing there with its own reason. A writable code segment (`wx`) and an entry outside the code (`entry`) give `reason=loaded_elf` and no `FOS_PROC` line. An undefined first instruction (`trap`) gives `reason=loaded_refused` and no line. An inverted first data byte (`status`) gives `reason=loaded_status` after exactly `FOS_PROC:exit arch=<isa> attempt=<attempt> pages=335 yields=0 status=6 ok`. On x86_64 a fifth control, `divide`, divides by zero at the entry and gives the same result as `trap` (`fos-yyv4z`). **Killing and restarting it (`fos-lbmwn`):** Each loaded instance runs in its own process region, which holds one read-only copy of a fresh root handle. Under `supervise=restart` the supervisor kills the first instance when it makes its first `thread_yield`. The instance is never resumed. Frame unmaps and scrubs its pages, Nucleus cancels its region and ends its thread where it trapped, and the region drains, finalizes and closes. The tombstone must say the region was cancelled, charge exactly the call it made plus its teardown, and record no leak. The instance's handle must no longer read or authorize, while the root's own handle to the same object still reads. Nucleus then loads the image again into a fresh region with a fresh grant. Before that instance starts, the killed instance's handle must still be dead, and in a different table. The restart runs to the usual exit. Any failed check fails the boot at `ready`. Frame prints `FOS_PROC:kill arch=<isa> attempt=<attempt> pages=335 yields=1 ok` before the exit line. Frame's record accepts one kill, only of a live program that has yielded, and only then a fresh start. Each QEMU suite runs one supervised boot and requires both lines in that order and the usual ready record. It runs a second one with `personality=linux` (`fos-lsuqz`): the program has no gateway, so it makes its calls as `sched_yield` and `exit`, and on x86_64 it also has FS base set, sees an upper-half address refused with `EPERM` and reads through FS after each yield. The first instance is killed with a pattern in every vector register, which the second must find clear. Both lines then read `pages=510`, because the `mmap` pool is mapped too, and end in `personality=linux ok`. Every other passing boot must report no kill line. A native seed whose grant the kill does not reach fails that boot at `ready` with `reason=loaded_kill`, after the kill line and with no restart.
6. **Second watchdog after abandonment (`fos-yr6x`):** Trigger a watchdog NMI that abandons a hung component/context through the architectural `IRETQ` retirement trampoline, switch to a fresh context, and trigger a second watchdog; verify the abandoned stack is never resumed and the second watchdog fires cleanly.

## Open questions

* **`OQ-TRAP-01` (default, owner: kernel):** Default x86_64 linear address width for `G1` bring-up. Default: 48-bit canonicality (`LA48`, bit 47 sign-extended), parameterized by `AddrWidth::{Bits48, Bits57}` so 5-level paging (`LA57`) validates with the same logic.
* **`OQ-TRAP-02` (default, owner: kernel):** Whether `G1` QEMU guest user-mode bring-up enters ring-3 / EL0 via `IRETQ`/`ERET` for first entry and returns via `SYSCALL`/`SVC`. Default: yes — first entry uses validated `IRETQ` (`x86_64`) / `ERET` (`aarch64`), and syscall entry uses `SYSCALL` (`x86_64`) / `SVC` (`aarch64`) with checked return.
