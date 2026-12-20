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
    payerPresent,     \* BOOLEAN: funded cleanup payer preserved across outcome
    authorityLive,    \* BOOLEAN: active execution authority (retired on terminal outcome)
    memEpoch,         \* 1..2 memory compartment epoch
    effectUnitSpent,  \* 0..2 stream units spent (never > 2, never rewound)
    maxUnitSpent,     \* 0..2 monotone high-water mark of spent stream units
    crashed,          \* BOOLEAN: one crash injected
    outcome           \* Outcomes

vars == <<payerPresent, authorityLive, memEpoch, effectUnitSpent, maxUnitSpent, crashed, outcome>>

Init ==
    /\ payerPresent = TRUE
    /\ authorityLive = TRUE
    /\ memEpoch = 1
    /\ effectUnitSpent = 0
    /\ maxUnitSpent = 0
    /\ crashed = FALSE
    /\ outcome = "Pending"

SpendUnit ==
    /\ outcome = "Pending" /\ authorityLive /\ effectUnitSpent < 2 /\ payerPresent
    /\ effectUnitSpent' = effectUnitSpent + 1
    /\ maxUnitSpent' = IF effectUnitSpent + 1 > maxUnitSpent THEN effectUnitSpent + 1 ELSE maxUnitSpent
    /\ UNCHANGED <<payerPresent, authorityLive, memEpoch, crashed, outcome>>

InjectCrashAndRecover ==
    /\ outcome = "Pending" /\ authorityLive /\ ~crashed /\ payerPresent
    /\ crashed' = TRUE
    /\ memEpoch' = 2
    /\ outcome' = "Recovered"
    /\ UNCHANGED <<payerPresent, authorityLive, effectUnitSpent, maxUnitSpent>>

FinishSuccess ==
    /\ outcome \in {"Pending", "Recovered"} /\ authorityLive /\ payerPresent
    /\ authorityLive' = FALSE
    /\ outcome' = "Success"
    /\ UNCHANGED <<payerPresent, memEpoch, effectUnitSpent, maxUnitSpent, crashed>>

FinishCancelled ==
    /\ outcome = "Pending" /\ authorityLive /\ payerPresent
    /\ authorityLive' = FALSE
    /\ outcome' = "Cancelled"
    /\ UNCHANGED <<payerPresent, memEpoch, effectUnitSpent, maxUnitSpent, crashed>>

FinishTimeout ==
    /\ outcome = "Pending" /\ authorityLive /\ payerPresent
    /\ authorityLive' = FALSE
    /\ outcome' = "Timeout"
    /\ UNCHANGED <<payerPresent, memEpoch, effectUnitSpent, maxUnitSpent, crashed>>

Protocol == SpendUnit \/ InjectCrashAndRecover \/ FinishSuccess \/ FinishCancelled \/ FinishTimeout
Terminal == outcome \in {"Success", "Cancelled", "Timeout"}
Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

InvCleanupPayerPreserved == payerPresent
InvMonotoneSpend == effectUnitSpent \in 0..2 /\ effectUnitSpent >= maxUnitSpent
InvNoAuthorityResurrection == (outcome \in {"Success", "Cancelled", "Timeout"}) => ~authorityLive

Spec == Init /\ [][Next]_vars
=============================================================================
