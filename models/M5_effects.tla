---------------------------- MODULE M5_effects ----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M5 (LAB.10 G1, fos-p8wr, plan §22.5 & §29.7).    *)
(* Subject: Effect state machine, permits, durable intents & receipts      *)
(*          (SEC.03, composed with M1 caller region close).                *)
(* Invariants:                                                             *)
(*   - Durable intent precedes every permit spend and external dispatch.   *)
(*   - One use per permit (current-generation spend only).                 *)
(*   - Lost reply after permit spend transitions to Unknown without        *)
(*     authorizing a second dispatch, including across caller close.       *)
(*   - Stale execution generation is rejected on dispatch/reconciliation.  *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover policy rule content or human judgment quality.       *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

VARIABLES
    intentDurable,    \* BOOLEAN: Witness intent persisted
    execGen,          \* Nat: current execution generation (1..2)
    permitGen,        \* Nat: permit's bound generation
    spentGen,         \* Nat: execGen observed when permit was spent (0 if unspent)
    permitSpent,      \* BOOLEAN: single-use spend recorded
    dispatchCount,    \* Nat: total external dispatches executed
    outcome,          \* {"None", "Dispatched", "Unknown", "Confirmed"}
    callerClosed      \* BOOLEAN: caller region closed while Unknown

vars == <<intentDurable, execGen, permitGen, spentGen, permitSpent, dispatchCount, outcome, callerClosed>>

Init ==
    /\ intentDurable = FALSE
    /\ execGen = 1
    /\ permitGen = 1
    /\ spentGen = 0
    /\ permitSpent = FALSE
    /\ dispatchCount = 0
    /\ outcome = "None"
    /\ callerClosed = FALSE

RecordIntent ==
    /\ ~intentDurable
    /\ intentDurable' = TRUE
    /\ UNCHANGED <<execGen, permitGen, spentGen, permitSpent, dispatchCount, outcome, callerClosed>>

SpendAndDispatch ==
    /\ intentDurable /\ ~permitSpent /\ permitGen = execGen
    /\ spentGen' = execGen
    /\ permitSpent' = TRUE
    /\ dispatchCount' = dispatchCount + 1
    /\ outcome' = "Dispatched"
    /\ UNCHANGED <<intentDurable, execGen, permitGen, callerClosed>>

LoseReply ==
    /\ outcome = "Dispatched"
    /\ outcome' = "Unknown"
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent, dispatchCount, callerClosed>>

CloseCallerWhileUnknown ==
    /\ outcome = "Unknown" /\ ~callerClosed
    /\ callerClosed' = TRUE
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent, dispatchCount, outcome>>

ReconcileReceipt ==
    /\ outcome \in {"Dispatched", "Unknown"}
    /\ outcome' = "Confirmed"
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent, dispatchCount, callerClosed>>

RotateExecGen ==
    /\ execGen = 1 /\ ~permitSpent
    /\ execGen' = 2
    /\ UNCHANGED <<intentDurable, permitGen, spentGen, permitSpent, dispatchCount, outcome, callerClosed>>

Protocol ==
    \/ RecordIntent
    \/ SpendAndDispatch
    \/ LoseReply
    \/ CloseCallerWhileUnknown
    \/ ReconcileReceipt
    \/ RotateExecGen

Terminal ==
    \/ outcome = "Confirmed"
    \/ (execGen = 2 /\ intentDurable /\ ~permitSpent)

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

InvIntentBeforeDispatch == (dispatchCount > 0) => intentDurable
InvOneUsePerPermit == dispatchCount <= 1
InvUnknownBlocksSecondDispatch == (outcome = "Unknown") => (permitSpent /\ dispatchCount = 1)
InvCurrentGenSpend == permitSpent => (spentGen = permitGen)

Spec == Init /\ [][Next]_vars
=============================================================================
