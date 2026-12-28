---------------------------- MODULE M5_effects ----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M5 (LAB.10 G1, fos-p8wr, plan §22.5 & §29.7).    *)
(* Subject: Effect state machine, permits, durable intents & receipts      *)
(*          (SEC.03, FOS-INV-13, FOS-INV-29, composed with M1 caller close)*)
(* Bounds: Two bounded stream units (Units = {1, 2}), durable intent per   *)
(*         unit, single-use permit bound to execGen 1, execGen rotation    *)
(*         1 -> 2 with explicit stale-generation refusal, reply loss       *)
(*         transitioning to Unknown & closing the interrupted stream       *)
(*         (§22.5: recovery closes the old stream), M1 caller lifecycle    *)
(*         (Open -> Draining -> Closed) racing spend and closing while     *)
(*         broker reconciles Unknown independently.                        *)
(* Invariants:                                                             *)
(*   - Durable intent precedes every permit spend and external dispatch.   *)
(*   - One use per permit; current execution generation only.              *)
(*   - Lost reply enters Unknown and blocks second dispatch of that unit   *)
(*     or later stream units, including across caller close and recovery.  *)
(*   - Confirmed stream prefix is monotone and backed by durable intents.  *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover policy rule content or human judgment quality.       *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

Units == {1, 2}
CallerPhases == {"Open", "Draining", "Closed"}
Outcomes == {"None", "Dispatched", "Unknown", "Confirmed", "ConfirmedNotExecuted", "Cancelled"}

VARIABLES
    intentDurable,    \* [Units -> BOOLEAN]: Witness intent persisted per unit
    execGen,          \* 1..2: current execution/manifest generation
    permitGen,        \* 1: permit's bound generation
    spentGen,         \* [Units -> 0..2]: execGen observed when unit permit was spent
    permitSpent,      \* [Units -> BOOLEAN]: single-use spend recorded per unit
    dispatchCount,    \* [Units -> 0..2]: total external dispatches per unit
    activeUnit,       \* 0..2: unit currently dispatched or being resolved
    confirmedPrefix,  \* 0..2: highest contiguous confirmed stream prefix
    uncertainUnit,    \* 0..2: unit stuck in Unknown blocking subsequent dispatch
    streamClosed,     \* BOOLEAN: old stream permanently closed on Unknown recovery (§22.5)
    outcome,          \* Outcomes: broker effect state
    callerPhase,      \* CallerPhases: M1 caller region lifecycle
    staleGenRefused   \* BOOLEAN: stale-generation spend attempt explicitly rejected

vars == <<intentDurable, execGen, permitGen, spentGen, permitSpent, dispatchCount,
          activeUnit, confirmedPrefix, uncertainUnit, streamClosed, outcome,
          callerPhase, staleGenRefused>>

Init ==
    /\ intentDurable   = [u \in Units |-> FALSE]
    /\ execGen         = 1
    /\ permitGen       = 1
    /\ spentGen        = [u \in Units |-> 0]
    /\ permitSpent     = [u \in Units |-> FALSE]
    /\ dispatchCount   = [u \in Units |-> 0]
    /\ activeUnit      = 0
    /\ confirmedPrefix = 0
    /\ uncertainUnit   = 0
    /\ streamClosed    = FALSE
    /\ outcome         = "None"
    /\ callerPhase     = "Open"
    /\ staleGenRefused = FALSE

\* Persist durable Witness intent for next stream unit u (forbidden if stream closed on Unknown).
RecordIntent(u) ==
    /\ u \in Units /\ callerPhase = "Open" /\ ~streamClosed
    /\ ~intentDurable[u]
    /\ outcome \in {"None", "Confirmed"}
    /\ (u = 1 => confirmedPrefix = 0)
    /\ (u = 2 => confirmedPrefix = 1)
    /\ intentDurable' = [intentDurable EXCEPT ![u] = TRUE]
    /\ UNCHANGED <<execGen, permitGen, spentGen, permitSpent, dispatchCount,
                   activeUnit, confirmedPrefix, uncertainUnit, streamClosed,
                   outcome, callerPhase, staleGenRefused>>

\* Atomically spend unit u's one-use permit under current execGen and dispatch once.
SpendAndDispatch(u) ==
    /\ u \in Units /\ callerPhase = "Open" /\ ~streamClosed
    /\ intentDurable[u] /\ ~permitSpent[u] /\ permitGen = execGen
    /\ outcome \in {"None", "Confirmed"}
    /\ (u = 1 => confirmedPrefix = 0)
    /\ (u = 2 => confirmedPrefix = 1)
    /\ spentGen'      = [spentGen EXCEPT ![u] = execGen]
    /\ permitSpent'   = [permitSpent EXCEPT ![u] = TRUE]
    /\ dispatchCount' = [dispatchCount EXCEPT ![u] = @ + 1]
    /\ activeUnit'    = u
    /\ outcome'       = "Dispatched"
    /\ UNCHANGED <<intentDurable, execGen, permitGen, confirmedPrefix,
                   uncertainUnit, streamClosed, callerPhase, staleGenRefused>>

\* Explicit refusal when a stale-generation permit (permitGen < execGen) attempts spend.
RejectStaleGenSpend(u) ==
    /\ u \in Units /\ callerPhase = "Open" /\ ~streamClosed
    /\ intentDurable[u] /\ ~permitSpent[u] /\ permitGen < execGen
    /\ outcome \in {"None", "Confirmed"}
    /\ ~staleGenRefused
    /\ staleGenRefused' = TRUE
    /\ outcome'         = "Cancelled"
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent,
                   dispatchCount, activeUnit, confirmedPrefix, uncertainUnit,
                   streamClosed, callerPhase>>

\* External peer acknowledges dispatched unit u: advances confirmed stream prefix.
ConfirmReceipt ==
    /\ outcome = "Dispatched" /\ activeUnit \in Units
    /\ outcome'         = "Confirmed"
    /\ confirmedPrefix' = activeUnit
    /\ activeUnit'      = 0
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent,
                   dispatchCount, uncertainUnit, streamClosed, callerPhase, staleGenRefused>>

\* Reply lost after spend: transitions to Unknown, permanently closing the old stream (§22.5).
LoseReply ==
    /\ outcome = "Dispatched" /\ activeUnit \in Units
    /\ outcome'       = "Unknown"
    /\ uncertainUnit' = activeUnit
    /\ streamClosed'  = TRUE
    /\ activeUnit'    = 0
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent,
                   dispatchCount, confirmedPrefix, callerPhase, staleGenRefused>>

\* M1 caller begins draining (races before spend -> aborts unspent permit; or while Unknown).
CallerBeginDrain ==
    /\ callerPhase = "Open"
    /\ outcome \in {"None", "Unknown", "Confirmed", "ConfirmedNotExecuted", "Cancelled"}
    /\ callerPhase' = "Draining"
    /\ outcome'     = IF outcome = "None" THEN "Cancelled" ELSE outcome
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent,
                   dispatchCount, activeUnit, confirmedPrefix, uncertainUnit,
                   streamClosed, staleGenRefused>>

\* M1 caller closes to quiescence even while broker still owns Unknown reconciliation!
CallerCloseRegion ==
    /\ callerPhase = "Draining"
    /\ callerPhase' = "Closed"
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent,
                   dispatchCount, activeUnit, confirmedPrefix, uncertainUnit,
                   streamClosed, outcome, staleGenRefused>>

\* Broker probe proves uncertain unit executed on remote destination (old stream remains closed!).
ReconcileUnknownConfirmed ==
    /\ outcome = "Unknown" /\ uncertainUnit \in Units
    /\ outcome'         = "Confirmed"
    /\ confirmedPrefix' = uncertainUnit
    /\ uncertainUnit'   = 0
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent,
                   dispatchCount, activeUnit, streamClosed, callerPhase, staleGenRefused>>

\* Broker probe proves uncertain unit did not execute; duplicate block stays held (permitSpent TRUE).
ReconcileUnknownNotExecuted ==
    /\ outcome = "Unknown" /\ uncertainUnit \in Units
    /\ outcome'       = "ConfirmedNotExecuted"
    /\ uncertainUnit' = 0
    /\ UNCHANGED <<intentDurable, execGen, permitGen, spentGen, permitSpent,
                   dispatchCount, activeUnit, confirmedPrefix, streamClosed,
                   callerPhase, staleGenRefused>>

\* Execution manifest/policy generation rotates 1 -> 2, fencing unspent gen-1 permits.
RotateExecGen ==
    /\ execGen = 1 /\ callerPhase = "Open" /\ ~streamClosed
    /\ outcome \in {"None", "Confirmed"}
    /\ \E u \in Units : ~permitSpent[u]
    /\ execGen' = 2
    /\ UNCHANGED <<intentDurable, permitGen, spentGen, permitSpent, dispatchCount,
                   activeUnit, confirmedPrefix, uncertainUnit, streamClosed,
                   outcome, callerPhase, staleGenRefused>>

Protocol ==
    \/ \E u \in Units :
           RecordIntent(u)
        \/ SpendAndDispatch(u)
        \/ RejectStaleGenSpend(u)
    \/ ConfirmReceipt
    \/ LoseReply
    \/ CallerBeginDrain
    \/ CallerCloseRegion
    \/ ReconcileUnknownConfirmed
    \/ ReconcileUnknownNotExecuted
    \/ RotateExecGen

Terminal ==
    /\ callerPhase = "Closed"
    /\ outcome \in {"Confirmed", "ConfirmedNotExecuted", "Cancelled"}
    /\ activeUnit = 0
    /\ uncertainUnit = 0

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-13, FOS-INV-29)
TypeOK ==
    /\ \A u \in Units :
           intentDurable[u] \in BOOLEAN
        /\ spentGen[u] \in 0..2
        /\ permitSpent[u] \in BOOLEAN
        /\ dispatchCount[u] \in 0..2
    /\ execGen \in 1..2 /\ permitGen = 1
    /\ activeUnit \in 0..2 /\ confirmedPrefix \in 0..2 /\ uncertainUnit \in 0..2
    /\ streamClosed \in BOOLEAN
    /\ outcome \in Outcomes /\ callerPhase \in CallerPhases
    /\ staleGenRefused \in BOOLEAN

InvIntentBeforeDispatch ==
    \A u \in Units : (dispatchCount[u] > 0) => intentDurable[u]

InvOneUsePerPermit ==
    \A u \in Units : dispatchCount[u] <= 1

InvUnknownBlocksSecondDispatch ==
    /\ ((outcome = "Unknown") =>
           /\ streamClosed
           /\ uncertainUnit \in Units
           /\ permitSpent[uncertainUnit]
           /\ dispatchCount[uncertainUnit] = 1
           /\ (uncertainUnit = 1 => dispatchCount[2] = 0))
    /\ ((streamClosed /\ ~permitSpent[2]) => dispatchCount[2] = 0)

InvCurrentGenSpend ==
    \A u \in Units : permitSpent[u] => (spentGen[u] = permitGen)

InvPrefixRecoveryMonotone ==
    /\ confirmedPrefix \in 0..2
    /\ \A u \in 1..confirmedPrefix : dispatchCount[u] = 1 /\ intentDurable[u]

Spec == Init /\ [][Next]_vars
=============================================================================
