# Context switch, user entry and trap boundary

## Scope

This specification fixes the `FRM.08` safe Frame contract for `UserContext`, kernel context switching, extended/debug register migration, gateway-site enforcement, and SMAP/SWAPGS/NMI trap-entry windows (`fos-7hnid`, `fos-zpsb`, `fos-10ij`, `fos-n1sn`, `fos-vggb`, `fos-yr6x`, `fos-91zi`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.2, 6.5, 6.6, 6.8, 7.9 and 10.1, `DEC-02`, `DEC-09` and `DEC-54`. First gate: `G1`.

* **Principal:** Kernel Frame (`fos-frame-api` safe state machine and validation contract; `fos-frame-x86_64` and `fos-frame-aarch64` hardware trap/switch trampolines), called by Nucleus scheduler ([sched.md](sched.md)) and native/Graft syscall dispatch.
* **Supported increment:** Architecture-parameterized `UserContext` validation before privilege transition (`fos-10ij`), eager vector/FPU and debug/watchpoint state save/restore with zero cross-thread residue on CPU migration (`fos-zpsb`), x86_64 `SWAPGS` instruction-window classification + `SMAP`/`CLAC` AC-bit sanitization + nested NMI two-frame landing/saved state machine (`fos-n1sn`), interrupted key-transition isolation (`fos-vggb`), architectural `IRETQ`/watchdog abandonment & re-arming without resuming abandoned stacks (`fos-yr6x`), and sealed native gateway address/generation verification (`§10.1`).
* **Exclusions:** Full CET shadow-stack hardware programming (`FRM.13`), AArch64 VHE EL2 hosting (`FRM.12`), and full Linux signal-frame delivery (`GFT.06`).

## Objects and transitions

The first Arm guest uses one linked, fixed image on the boot CPU. Its only
EL0 pages are the program and sealed gateway (RX), a zeroed stack (RW, NX)
and a read-only control page (NX). All four are non-global and privileged
execute-never. The active root and its mapping generation stay pinned until
shutdown. There is no external program input or user-controlled return PC.

First run a separate EL0 read of the privileged BootInfo page. Require a
lower-level read permission fault at the exact instruction and address, then
discard that context. Nucleus dispatches the first native thread. It reads
its CPU number from the control page, saves a word on its own stack and calls
`thread_yield`. Validate the saved EL0t state and exact SVC site on the EL1
stack. Only after redispatch may Frame return success at the sealed continuation.
The program checks the result and its stack word before calling `thread_exit`.
Reject unexpected traps, operands, stack positions or call order. End with
the thread exited and no work runnable. Each accepted call costs one logical
root CPU unit. The program uses integer registers only.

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
5. **Second watchdog after abandonment (`fos-yr6x`):** Trigger a watchdog NMI that abandons a hung component/context through the architectural `IRETQ` retirement trampoline, switch to a fresh context, and trigger a second watchdog; verify the abandoned stack is never resumed and the second watchdog fires cleanly.

## Open questions

* **`OQ-TRAP-01` (default, owner: kernel):** Default x86_64 linear address width for `G1` bring-up. Default: 48-bit canonicality (`LA48`, bit 47 sign-extended), parameterized by `AddrWidth::{Bits48, Bits57}` so 5-level paging (`LA57`) validates with the same logic.
* **`OQ-TRAP-02` (default, owner: kernel):** Whether `G1` QEMU guest user-mode bring-up enters ring-3 / EL0 via `IRETQ`/`ERET` for first entry and returns via `SYSCALL`/`SVC`. Default: yes — first entry uses validated `IRETQ` (`x86_64`) / `ERET` (`aarch64`), and syscall entry uses `SYSCALL` (`x86_64`) / `SVC` (`aarch64`) with checked return.
