------------------------- MODULE M17_vm_codevault -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M17 (LAB.10 G1, fos-f0zn, plan §9.3, §9.5-9.6,   *)
(*                             §29.7; FOS-INV-11, FOS-INV-27).             *)
(* Subject: VM and CodeVault (FRM.05, NUC.05; later SEC.09, NUC.06, VMM).  *)
(* Bounds: Two address-space roots (root 0, root 1), two CPUs (0, 1) with  *)
(*         independently stale RX TLB translations AND independent         *)
(*         instruction-stream synchronization (sync_icache_for_exec +      *)
(*         writer drain), CodeVault codeGen (1 -> 2), pinned alias,        *)
(*         preempted software page-table walker across detach, delayed     *)
(*         retirement, and two frame generations (1..2).                   *)
(* Invariants:                                                             *)
(*   - Per-frame W^X across aliases, CPUs, and flips: no frame is          *)
(*     simultaneously writable and executable (including ANY CPU's stale   *)
(*     un-shot-down RX TLB entry!).                                        *)
(*   - Executable permission on any CPU requires drained writers AND that  *)
(*     CPU's instruction stream synchronized to current codeGen.           *)
(*   - Delayed retirement waits for unmap, BOTH CPUs' TLB shootdown, alias *)
(*     unpin, AND preempted page-table walker grace-period exit.           *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover microarchitectural cache / speculation behavior.     *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

Cpus == {0, 1}
Perms == {"None", "RO", "RW", "RX"}

VARIABLES
    frameGen,         \* 1..2: physical frame generation
    codeGen,          \* 1..2: CodeVault code contents generation
    root0Perm,        \* Perms: mapping permission in address-space root 0
    root1Perm,        \* Perms: mapping permission in address-space root 1
    cpuExecTlb,       \* [Cpus -> BOOLEAN]: independent stale RX TLB per CPU
    cpuIcacheGen,     \* [Cpus -> 0..2]: independent instruction-stream sync gen per CPU
    writerDrained,    \* BOOLEAN: all writable aliases revoked & writers drained
    pinnedAlias,      \* BOOLEAN: DMA/in-flight alias pin held on frame
    walkerActive,     \* BOOLEAN: software page-table walker inside read-side grace period
    tableDetached,    \* BOOLEAN: page-table entry detached while walker may be preempted
    retired           \* BOOLEAN: frame retired to allocator

vars == <<frameGen, codeGen, root0Perm, root1Perm, cpuExecTlb, cpuIcacheGen,
          writerDrained, pinnedAlias, walkerActive, tableDetached, retired>>

Init ==
    /\ frameGen      = 1
    /\ codeGen       = 1
    /\ root0Perm     = "RX"
    /\ root1Perm     = "None"
    /\ cpuExecTlb    = [c \in Cpus |-> TRUE]
    /\ cpuIcacheGen  = [c \in Cpus |-> 1]
    /\ writerDrained = TRUE
    /\ pinnedAlias   = FALSE
    /\ walkerActive  = FALSE
    /\ tableDetached = FALSE
    /\ retired       = FALSE

\* Software page-table walker enters read-side PreemptGuard before table detach.
EnterWalker ==
    /\ ~walkerActive /\ ~tableDetached /\ ~retired
    /\ walkerActive' = TRUE
    /\ UNCHANGED <<frameGen, codeGen, root0Perm, root1Perm, cpuExecTlb, cpuIcacheGen,
                   writerDrained, pinnedAlias, tableDetached, retired>>

\* Preempted software walker completes and exits its read-side grace period.
ExitWalker ==
    /\ walkerActive
    /\ walkerActive' = FALSE
    /\ UNCHANGED <<frameGen, codeGen, root0Perm, root1Perm, cpuExecTlb, cpuIcacheGen,
                   writerDrained, pinnedAlias, tableDetached, retired>>

\* Pin an executable alias in flight (blocks unmap and retirement).
PinAlias ==
    /\ (root0Perm = "RX" \/ root1Perm = "RX") /\ ~pinnedAlias /\ ~retired
    /\ pinnedAlias' = TRUE
    /\ UNCHANGED <<frameGen, codeGen, root0Perm, root1Perm, cpuExecTlb, cpuIcacheGen,
                   writerDrained, walkerActive, tableDetached, retired>>

\* Release alias pin.
UnpinAlias ==
    /\ pinnedAlias
    /\ pinnedAlias' = FALSE
    /\ UNCHANGED <<frameGen, codeGen, root0Perm, root1Perm, cpuExecTlb, cpuIcacheGen,
                   writerDrained, walkerActive, tableDetached, retired>>

\* Unmap root 0 executable mapping (can detach while walkerActive is preempted!).
UnmapExecRoot0 ==
    /\ root0Perm = "RX" /\ ~pinnedAlias
    /\ root0Perm'     = "None"
    /\ tableDetached' = TRUE
    /\ UNCHANGED <<frameGen, codeGen, root1Perm, cpuExecTlb, cpuIcacheGen,
                   writerDrained, pinnedAlias, walkerActive, retired>>

\* Per-CPU TLB shootdown (CPU 0 and CPU 1 acknowledge independently!).
ShootdownExecTlb(c) ==
    /\ c \in Cpus /\ root0Perm # "RX" /\ root1Perm # "RX" /\ cpuExecTlb[c]
    /\ cpuExecTlb' = [cpuExecTlb EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<frameGen, codeGen, root0Perm, root1Perm, cpuIcacheGen,
                   writerDrained, pinnedAlias, walkerActive, tableDetached, retired>>

\* Map writable alias in root 1 ONLY after root 0 RX unmapped AND BOTH CPUs' RX TLB shot down.
\* Bumps codeGen 1 -> 2, invalidating prior writer-drain and per-CPU icache sync evidence!
MapWritableAliasRoot1 ==
    /\ codeGen = 1
    /\ root1Perm = "None" /\ root0Perm # "RX"
    /\ (\A c \in Cpus : ~cpuExecTlb[c])
    /\ ~retired
    /\ root1Perm'     = "RW"
    /\ codeGen'       = 2
    /\ writerDrained' = FALSE
    /\ UNCHANGED <<frameGen, root0Perm, cpuExecTlb, cpuIcacheGen,
                   pinnedAlias, walkerActive, tableDetached, retired>>

\* CodeVault phase 1: downgrade root 1 RW -> RO and drain all concurrent writers.
DowngradeAndDrainWriters ==
    /\ root1Perm = "RW" /\ root0Perm # "RW"
    /\ root1Perm'     = "RO"
    /\ writerDrained' = TRUE
    /\ UNCHANGED <<frameGen, codeGen, root0Perm, cpuExecTlb, cpuIcacheGen,
                   pinnedAlias, walkerActive, tableDetached, retired>>

\* CodeVault phase 2: per-CPU instruction-stream synchronization (sync_icache_for_exec).
SyncIcacheCpu(c) ==
    /\ c \in Cpus /\ root1Perm = "RO" /\ root0Perm # "RW"
    /\ writerDrained /\ cpuIcacheGen[c] < codeGen
    /\ cpuIcacheGen' = [cpuIcacheGen EXCEPT ![c] = codeGen]
    /\ UNCHANGED <<frameGen, codeGen, root0Perm, root1Perm, cpuExecTlb,
                   writerDrained, pinnedAlias, walkerActive, tableDetached, retired>>

\* CodeVault phase 3: flip root 1 RO -> RX ONLY after writers drained AND ALL CPUs synced icache.
FlipRoot1ToReadExec ==
    /\ root1Perm = "RO" /\ root0Perm # "RW"
    /\ writerDrained
    /\ \A c \in Cpus : cpuIcacheGen[c] = codeGen
    /\ root1Perm'     = "RX"
    /\ cpuExecTlb'    = [c \in Cpus |-> TRUE]
    /\ tableDetached' = FALSE
    /\ UNCHANGED <<frameGen, codeGen, root0Perm, cpuIcacheGen,
                   writerDrained, pinnedAlias, walkerActive, retired>>

\* Unmap root 1 executable mapping.
UnmapExecRoot1 ==
    /\ root1Perm = "RX" /\ ~pinnedAlias
    /\ root1Perm'     = "None"
    /\ tableDetached' = TRUE
    /\ UNCHANGED <<frameGen, codeGen, root0Perm, cpuExecTlb, cpuIcacheGen,
                   writerDrained, pinnedAlias, walkerActive, retired>>

\* Delayed retirement: requires unmap on both roots, BOTH CPUs' TLB shootdown, no pin, AND walker exited.
RetireFrame ==
    /\ root0Perm = "None" /\ root1Perm = "None"
    /\ (\A c \in Cpus : ~cpuExecTlb[c])
    /\ ~pinnedAlias /\ ~walkerActive /\ ~retired
    /\ retired'  = TRUE
    /\ frameGen' = 2
    /\ UNCHANGED <<codeGen, root0Perm, root1Perm, cpuExecTlb, cpuIcacheGen,
                   writerDrained, pinnedAlias, walkerActive, tableDetached>>

Protocol ==
    \/ EnterWalker
    \/ ExitWalker
    \/ PinAlias
    \/ UnpinAlias
    \/ UnmapExecRoot0
    \/ \E c \in Cpus : ShootdownExecTlb(c)
    \/ MapWritableAliasRoot1
    \/ DowngradeAndDrainWriters
    \/ \E c \in Cpus : SyncIcacheCpu(c)
    \/ FlipRoot1ToReadExec
    \/ UnmapExecRoot1
    \/ RetireFrame

Terminal ==
    /\ retired
    /\ root0Perm = "None" /\ root1Perm = "None"
    /\ (\A c \in Cpus : ~cpuExecTlb[c])
    /\ ~pinnedAlias /\ ~walkerActive

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

WritableNow == (root0Perm = "RW") \/ (root1Perm = "RW")
ExecutableNow == (root0Perm = "RX") \/ (root1Perm = "RX") \/ (\E c \in Cpus : cpuExecTlb[c])

\* Safety Invariants (FOS-INV-11, FOS-INV-27)
TypeOK ==
    /\ frameGen \in 1..2 /\ codeGen \in 1..2
    /\ root0Perm \in Perms /\ root1Perm \in Perms
    /\ \A c \in Cpus : cpuExecTlb[c] \in BOOLEAN /\ cpuIcacheGen[c] \in 0..2
    /\ writerDrained \in BOOLEAN
    /\ pinnedAlias \in BOOLEAN /\ walkerActive \in BOOLEAN /\ tableDetached \in BOOLEAN
    /\ retired \in BOOLEAN

InvFrameWxorX == ~(WritableNow /\ ExecutableNow)

InvExecRequiresSyncedIcache ==
    (root0Perm = "RX" \/ root1Perm = "RX") =>
        /\ writerDrained
        /\ \A c \in Cpus : cpuIcacheGen[c] = codeGen

InvNoRetireWhileLiveOrStale ==
    retired =>
        /\ root0Perm = "None"
        /\ root1Perm = "None"
        /\ (\A c \in Cpus : ~cpuExecTlb[c])
        /\ ~pinnedAlias
        /\ ~walkerActive

Spec == Init /\ [][Next]_vars
=============================================================================
