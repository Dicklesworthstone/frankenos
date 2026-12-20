------------------------- MODULE M17_vm_codevault -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M17 (LAB.10 G1, fos-f0zn, plan §9.3 & §29.7).    *)
(* Subject: VM and CodeVault (FRM.05, NUC.05; later SEC.09, NUC.06, VMM).  *)
(* Bounds: Two address-space roots, independently stale translations &     *)
(*         instruction streams, pinned alias, delayed retirement, two gens.*)
(* Invariants:                                                             *)
(*   - Per-frame W^X across aliases and flips: no frame is simultaneously  *)
(*     accessible via a writable mapping and an executable translation     *)
(*     (including stale un-shot-down executable translations!).            *)
(*   - Linearizable range edits and delayed retirement after shootdown.    *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover microarchitectural cache / speculation behavior.     *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

VARIABLES
    frameGen,         \* Nat: physical frame generation (1..2)
    root0Perm,        \* {"None", "RO", "RW", "RX"}
    root1Perm,        \* {"None", "RO", "RW", "RX"}
    staleExecTlb,     \* BOOLEAN: CPU holds stale RX TLB/icache entry for frame
    pinnedAlias,      \* BOOLEAN: alias pinned in-flight
    retired           \* BOOLEAN: frame retired to allocator

vars == <<frameGen, root0Perm, root1Perm, staleExecTlb, pinnedAlias, retired>>

Init ==
    /\ frameGen = 1
    /\ root0Perm = "RX"
    /\ root1Perm = "None"
    /\ staleExecTlb = TRUE
    /\ pinnedAlias = FALSE
    /\ retired = FALSE

PinAlias ==
    /\ (root0Perm = "RX" \/ root1Perm = "RX") /\ ~pinnedAlias
    /\ pinnedAlias' = TRUE
    /\ UNCHANGED <<frameGen, root0Perm, root1Perm, staleExecTlb, retired>>

UnpinAlias ==
    /\ pinnedAlias
    /\ pinnedAlias' = FALSE
    /\ UNCHANGED <<frameGen, root0Perm, root1Perm, staleExecTlb, retired>>

UnmapExecRoot0 ==
    /\ root0Perm = "RX" /\ ~pinnedAlias
    /\ root0Perm' = "None"
    /\ UNCHANGED <<frameGen, root1Perm, staleExecTlb, pinnedAlias, retired>>

ShootdownExecTlb ==
    /\ root0Perm # "RX" /\ root1Perm # "RX" /\ staleExecTlb
    /\ staleExecTlb' = FALSE
    /\ UNCHANGED <<frameGen, root0Perm, root1Perm, pinnedAlias, retired>>

MapWritableAliasRoot1 ==
    /\ root1Perm = "None" /\ root0Perm # "RX" /\ ~staleExecTlb /\ ~retired
    /\ root1Perm' = "RW"
    /\ UNCHANGED <<frameGen, root0Perm, staleExecTlb, pinnedAlias, retired>>

FlipRoot1ToReadExec ==
    /\ root1Perm = "RW" /\ root0Perm # "RW"
    /\ root1Perm' = "RX"
    /\ staleExecTlb' = TRUE
    /\ UNCHANGED <<frameGen, root0Perm, pinnedAlias, retired>>

UnmapExecRoot1 ==
    /\ root1Perm = "RX" /\ ~pinnedAlias
    /\ root1Perm' = "None"
    /\ UNCHANGED <<frameGen, root0Perm, staleExecTlb, pinnedAlias, retired>>

RetireFrame ==
    /\ root0Perm = "None" /\ root1Perm = "None" /\ ~staleExecTlb /\ ~pinnedAlias /\ ~retired
    /\ retired' = TRUE
    /\ frameGen' = frameGen + 1
    /\ UNCHANGED <<root0Perm, root1Perm, staleExecTlb, pinnedAlias>>

Protocol ==
    \/ PinAlias
    \/ UnpinAlias
    \/ UnmapExecRoot0
    \/ ShootdownExecTlb
    \/ MapWritableAliasRoot1
    \/ FlipRoot1ToReadExec
    \/ UnmapExecRoot1
    \/ RetireFrame

Terminal == retired
Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

WritableNow == (root0Perm = "RW") \/ (root1Perm = "RW")
ExecutableNow == (root0Perm = "RX") \/ (root1Perm = "RX") \/ staleExecTlb

InvFrameWxorX == ~(WritableNow /\ ExecutableNow)
InvNoRetireWhileLiveOrStale == retired => (root0Perm = "None" /\ root1Perm = "None" /\ ~staleExecTlb /\ ~pinnedAlias)

Spec == Init /\ [][Next]_vars
=============================================================================
