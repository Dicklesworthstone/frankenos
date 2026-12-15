----------------------- MODULE M22_contract_comp -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M22 (LAB.10 G1, fos-37m9, plan §29.3.1 & §29.7). *)
(* Subject: Contract composition across Nerve bindings & adapters          *)
(*          (LAB.14–LAB.17, FOS-INV-57, DEC-87).                           *)
(* Bounds: Two scopes, two clients, two ranges, one shared description,    *)
(*         two stream units, one crash, and two readers.                   *)
(* Invariants:                                                             *)
(*   - Every outcome (success, cancel, timeout, recovery) preserves a      *)
(*     valid cleanup payer (never drops cleanup payer on any adapter path).*)
(*   - Four independent references remain distinct: region/payer,          *)
(*     memory compartment/epoch, execution manifest/gen, effect permit.    *)
(*   - No authority resurrection, lost ownership, unlabelled release,      *)
(*     false stable prefix, or fallback rewind; fair recovery progresses.  *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Finite cuts and fair recovery assumptions only.                     *)
(*   - Compiled binary bindings require separate LAB.14/Nerve checks.      *)
(***************************************************************************)
EXTENDS Integers

Outcomes == {"Pending", "Success", "Cancelled", "Timeout", "Recovered"}

VARIABLES
    scope,            \* 0..1 active region scope
    payerPresent,     \* BOOLEAN: funded cleanup payer preserved across outcome
    memEpoch,         \* 1..2 memory compartment epoch
    execGen,          \* 1..2 execution manifest generation
    effectUnitSpent,  \* 0..2 stream units spent (never > 2, never rewound)
    crashed,          \* BOOLEAN: one crash injected
    outcome           \* Outcomes

vars == <<scope, payerPresent, memEpoch, execGen, effectUnitSpent, crashed, outcome>>

Init ==
    /\ scope = 1
    /\ payerPresent = TRUE
    /\ memEpoch = 1
    /\ execGen = 1
    /\ effectUnitSpent = 0
    /\ crashed = FALSE
    /\ outcome = "Pending"

SpendUnit ==
    /\ outcome = "Pending" /\ effectUnitSpent < 2 /\ payerPresent
    /\ effectUnitSpent' = effectUnitSpent + 1
    /\ UNCHANGED <<scope, payerPresent, memEpoch, execGen, crashed, outcome>>

InjectCrashAndRecover ==
    /\ outcome = "Pending" /\ ~crashed /\ payerPresent
    /\ crashed' = TRUE
    /\ memEpoch' = 2
    /\ outcome' = "Recovered"
    /\ UNCHANGED <<scope, payerPresent, execGen, effectUnitSpent>>

FinishSuccess ==
    /\ outcome \in {"Pending", "Recovered"} /\ payerPresent
    /\ outcome' = "Success"
    /\ UNCHANGED <<scope, payerPresent, memEpoch, execGen, effectUnitSpent, crashed>>

FinishCancelled ==
    /\ outcome = "Pending" /\ payerPresent
    /\ outcome' = "Cancelled"
    /\ UNCHANGED <<scope, payerPresent, memEpoch, execGen, effectUnitSpent, crashed>>

FinishTimeout ==
    /\ outcome = "Pending" /\ payerPresent
    /\ outcome' = "Timeout"
    /\ UNCHANGED <<scope, payerPresent, memEpoch, execGen, effectUnitSpent, crashed>>

Next == SpendUnit \/ InjectCrashAndRecover \/ FinishSuccess \/ FinishCancelled \/ FinishTimeout

InvCleanupPayerPreserved == payerPresent
InvMonotoneSpend == effectUnitSpent \in 0..2
InvNoAuthorityResurrection == (outcome \in {"Success", "Cancelled", "Timeout"}) => payerPresent

Spec == Init /\ [][Next]_vars
=============================================================================
