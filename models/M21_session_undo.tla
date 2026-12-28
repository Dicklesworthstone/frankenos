-------------------------- MODULE M21_session_undo -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M21 (LAB.10 G2, AGT.05, plan §23.6 & §29.7).     *)
(* Subject: Session undo preflight, durable pre-undo safety snapshot,      *)
(*          two chained R2 compensators (C -> B -> A), ABA version         *)
(*          recurrence (C -> B -> C at new version!), CAS failure, lost    *)
(*          receipt (Unknown), and restart recovery (FOS-INV-13, -29).     *)
(* Bounds: Two chained R2 compensation steps (1: C->B on expected ver 3,   *)
(*         2: B->A on step 1's confirmed receipt ver 4), one local R1 root *)
(*         restoration, one dry-run vs live preflight path, one ABA        *)
(*         intervening writer (val stays "C", ver 3 -> 5!), one lost       *)
(*         receipt (Unknown), and one sessiond restart cut.                *)
(* Invariants (FOS-INV-13, FOS-INV-29):                                    *)
(*   - Dry-run has zero side effects; live preflight pins a durable safety *)
(*     snapshot and persisted undo plan BEFORE any R1/R2 mutation.         *)
(*   - Durable intent precedes every compensation dispatch; recovery never *)
(*     repeats a committed effect (execCount[s] <= 1).                     *)
(*   - Ambiguous (Unknown) or conflicted step 1 holds dependent step 2 and *)
(*     blocks a "Complete" undo claim.                                     *)
(*   - Conditional CAS binds to exact non-reused version (not value!),     *)
(*     refusing ABA version recurrence and passing step 1's confirmed      *)
(*     receipt version to chained step 2.                                  *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover third-party truthfulness or reversibility of R3.     *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

Steps == {1, 2}
Vals == {"A", "B", "C"}
StepStates == {"Pending", "Dispatched", "Unknown", "Confirmed", "CasConflict"}
UndoStatuses == {"Init", "DryRunChecked", "PreflightPinned", "Running", "PausedConflict", "RecoveredSafetySnap", "Complete"}

VARIABLES
    undoStatus,        \* UndoStatuses: session undo workflow state
    safetySnapPinned,  \* BOOLEAN: durable pre-undo safety snapshot pinned
    planDurable,       \* BOOLEAN: keyed undo plan persisted before first switch
    r1Restored,        \* BOOLEAN: local R1 workspace root restored
    remoteVal,         \* Vals: remote destination current value (starts at "C" from A->B->C)
    remoteVer,         \* 3..6: non-reused remote version counter (starts at 3)
    abaIntervened,     \* BOOLEAN: intervening external writer did C -> B -> C (ver 3 -> 5!)
    intentDurable,     \* [Steps -> BOOLEAN]: durable Witness intent per compensator
    stepState,         \* [Steps -> StepStates]: per-step compensation state
    stepRemoteApplied, \* [Steps -> BOOLEAN]: ground-truth remote execution (survives lost reply!)
    execCount,         \* [Steps -> 0..2]: total remote executions per step (MUST stay <= 1!)
    stepAppliedOnVer,  \* [Steps -> 0..6]: remoteVer observed when step executed on remote
    stepReceiptVer,    \* [Steps -> 0..6]: new remoteVer returned in confirmed receipt
    restartedOnce      \* BOOLEAN: bounded sessiond crash/restart cut injected once

vars == <<undoStatus, safetySnapPinned, planDurable, r1Restored, remoteVal,
          remoteVer, abaIntervened, intentDurable, stepState,
          stepRemoteApplied, execCount, stepAppliedOnVer, stepReceiptVer,
          restartedOnce>>

Init ==
    /\ undoStatus        = "Init"
    /\ safetySnapPinned  = FALSE
    /\ planDurable       = FALSE
    /\ r1Restored        = FALSE
    /\ remoteVal         = "C"
    /\ remoteVer         = 3
    /\ abaIntervened     = FALSE
    /\ intentDurable     = [s \in Steps |-> FALSE]
    /\ stepState         = [s \in Steps |-> "Pending"]
    /\ stepRemoteApplied = [s \in Steps |-> FALSE]
    /\ execCount         = [s \in Steps |-> 0]
    /\ stepAppliedOnVer  = [s \in Steps |-> 0]
    /\ stepReceiptVer    = [s \in Steps |-> 0]
    /\ restartedOnce     = FALSE

\* Dry-run preflight resolves frozen inventory with ZERO side effects.
DryRunPreflight ==
    /\ undoStatus = "Init"
    /\ undoStatus' = "DryRunChecked"
    /\ UNCHANGED <<safetySnapPinned, planDurable, r1Restored, remoteVal,
                   remoteVer, abaIntervened, intentDurable, stepState,
                   stepRemoteApplied, execCount, stepAppliedOnVer,
                   stepReceiptVer, restartedOnce>>

\* Live preflight: first pin durable pre-undo safety snapshot AND persist keyed undo plan
\* BEFORE touching R1 local state or dispatching any R2 compensation.
LivePreflightAndPin ==
    /\ undoStatus \in {"Init", "DryRunChecked"}
    /\ undoStatus'       = "PreflightPinned"
    /\ safetySnapPinned' = TRUE
    /\ planDurable'      = TRUE
    /\ UNCHANGED <<r1Restored, remoteVal, remoteVer, abaIntervened,
                   intentDurable, stepState, stepRemoteApplied, execCount,
                   stepAppliedOnVer, stepReceiptVer, restartedOnce>>

\* Intervening external writer performs ABA version recurrence:
\* Either before Step 1 (C@v3 -> B@v4 -> C@v5) OR between Step 1 Confirmed and Step 2 (B@v4 -> C@v5 -> B@v6)!
\* Value still matches expected value, but version advanced so value-only CAS would corrupt writer intent!
InterveningAbaWrite ==
    /\ ~abaIntervened
    /\ \/ (remoteVer = 3 /\ remoteVal = "C" /\ stepState[1] = "Pending"
           /\ abaIntervened' = TRUE /\ remoteVal' = "C" /\ remoteVer' = 5)
       \/ (remoteVer = 4 /\ remoteVal = "B" /\ stepState[1] = "Confirmed" /\ stepState[2] = "Pending"
           /\ abaIntervened' = TRUE /\ remoteVal' = "B" /\ remoteVer' = 6)
    /\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,
                   intentDurable, stepState, stepRemoteApplied, execCount,
                   stepAppliedOnVer, stepReceiptVer, restartedOnce>>

\* Step 1 (R1): Restore local workspace root ONLY after safety snapshot & plan are durable.
RestoreLocalR1 ==
    /\ undoStatus = "PreflightPinned"
    /\ safetySnapPinned /\ planDurable /\ ~r1Restored
    /\ r1Restored' = TRUE
    /\ undoStatus' = "Running"
    /\ UNCHANGED <<safetySnapPinned, planDurable, remoteVal, remoteVer,
                   abaIntervened, intentDurable, stepState, stepRemoteApplied,
                   execCount, stepAppliedOnVer, stepReceiptVer, restartedOnce>>

\* Record durable Witness intent for R2 compensator step s (step 2 requires step 1 Confirmed!).
RecordStepIntent(s) ==
    /\ s \in Steps /\ undoStatus = "Running" /\ safetySnapPinned /\ planDurable
    /\ ~intentDurable[s] /\ stepState[s] = "Pending"
    /\ (s = 2 => (stepState[1] = "Confirmed" /\ stepReceiptVer[1] = 4))
    /\ intentDurable' = [intentDurable EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,
                   remoteVal, remoteVer, abaIntervened, stepState,
                   stepRemoteApplied, execCount, stepAppliedOnVer,
                   stepReceiptVer, restartedOnce>>

\* Dispatch compensator step 1 (C -> B) with exact expected version 3 (NOT value-only!).
DispatchStep1CasOk ==
    /\ undoStatus = "Running" /\ safetySnapPinned /\ planDurable
    /\ intentDurable[1] /\ stepState[1] = "Pending" /\ execCount[1] = 0
    /\ remoteVer = 3 /\ remoteVal = "C"
    /\ remoteVal'         = "B"
    /\ remoteVer'         = 4
    /\ stepState'         = [stepState EXCEPT ![1] = "Dispatched"]
    /\ stepRemoteApplied' = [stepRemoteApplied EXCEPT ![1] = TRUE]
    /\ execCount'         = [execCount EXCEPT ![1] = @ + 1]
    /\ stepAppliedOnVer'  = [stepAppliedOnVer EXCEPT ![1] = 3]
    /\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,
                   abaIntervened, intentDurable, stepReceiptVer, restartedOnce>>

\* Step 1 CAS fails closed when ABA version recurrence bumped remoteVer (5 # 3), pausing undo!
DispatchStep1CasConflict ==
    /\ undoStatus = "Running" /\ safetySnapPinned /\ planDurable
    /\ intentDurable[1] /\ stepState[1] = "Pending" /\ execCount[1] = 0
    /\ remoteVer # 3
    /\ stepState'  = [stepState EXCEPT ![1] = "CasConflict"]
    /\ undoStatus' = "PausedConflict"
    /\ UNCHANGED <<safetySnapPinned, planDurable, r1Restored, remoteVal,
                   remoteVer, abaIntervened, intentDurable, stepRemoteApplied,
                   execCount, stepAppliedOnVer, stepReceiptVer, restartedOnce>>

\* Dispatch chained compensator step 2 (B -> A) ONLY after step 1 Confirmed with receipt ver 4!
DispatchStep2CasOk ==
    /\ undoStatus = "Running" /\ safetySnapPinned /\ planDurable
    /\ intentDurable[2] /\ stepState[2] = "Pending" /\ execCount[2] = 0
    /\ stepState[1] = "Confirmed" /\ stepReceiptVer[1] = 4
    /\ remoteVer = stepReceiptVer[1] /\ remoteVal = "B"
    /\ remoteVal'         = "A"
    /\ remoteVer'         = 5
    /\ stepState'         = [stepState EXCEPT ![2] = "Dispatched"]
    /\ stepRemoteApplied' = [stepRemoteApplied EXCEPT ![2] = TRUE]
    /\ execCount'         = [execCount EXCEPT ![2] = @ + 1]
    /\ stepAppliedOnVer'  = [stepAppliedOnVer EXCEPT ![2] = remoteVer]
    /\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,
                   abaIntervened, intentDurable, stepReceiptVer, restartedOnce>>

\* Step 2 CAS fails closed when ABA version recurrence bumped remoteVer after Step 1 (6 # 4)!
\* Never silently rolls forward already-compensated Step 1; pauses for conditional safety-snap recovery.
DispatchStep2CasConflict ==
    /\ undoStatus = "Running" /\ safetySnapPinned /\ planDurable
    /\ intentDurable[2] /\ stepState[2] = "Pending" /\ execCount[2] = 0
    /\ stepState[1] = "Confirmed" /\ stepReceiptVer[1] = 4
    /\ remoteVer # stepReceiptVer[1]
    /\ stepState'  = [stepState EXCEPT ![2] = "CasConflict"]
    /\ undoStatus' = "PausedConflict"
    /\ UNCHANGED <<safetySnapPinned, planDurable, r1Restored, remoteVal,
                   remoteVer, abaIntervened, intentDurable, stepRemoteApplied,
                   execCount, stepAppliedOnVer, stepReceiptVer, restartedOnce>>

\* Conditional local recovery from durable pre-undo safety snapshot after CAS conflict
\* (restores local R1 root without ever silently rolling forward an already-compensated R2 action!).
RecoverFromSafetySnap ==
    /\ undoStatus = "PausedConflict" /\ safetySnapPinned
    /\ undoStatus' = "RecoveredSafetySnap"
    /\ r1Restored' = FALSE
    /\ UNCHANGED <<safetySnapPinned, planDurable, remoteVal, remoteVer,
                   abaIntervened, intentDurable, stepState, stepRemoteApplied,
                   execCount, stepAppliedOnVer, stepReceiptVer, restartedOnce>>

\* Deliver receipt for dispatched step s (records new remote version for chained step 2!).
ConfirmStepReceipt(s) ==
    /\ s \in Steps /\ stepState[s] = "Dispatched" /\ stepRemoteApplied[s]
    /\ stepState'      = [stepState EXCEPT ![s] = "Confirmed"]
    /\ stepReceiptVer' = [stepReceiptVer EXCEPT ![s] = IF s = 1 THEN 4 ELSE 5]
    /\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,
                   remoteVal, remoteVer, abaIntervened, intentDurable,
                   stepRemoteApplied, execCount, stepAppliedOnVer, restartedOnce>>

\* Fault: lose reply/receipt for dispatched step s -> enters Unknown (holds dependents!).
LoseStepReceipt(s) ==
    /\ s \in Steps /\ stepState[s] = "Dispatched"
    /\ stepState' = [stepState EXCEPT ![s] = "Unknown"]
    /\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,
                   remoteVal, remoteVer, abaIntervened, intentDurable,
                   stepRemoteApplied, execCount, stepAppliedOnVer,
                   stepReceiptVer, restartedOnce>>

\* Probe authoritative destination history to reconcile Unknown WITHOUT repeating committed effect!
ProbeUnknownReceipt(s) ==
    /\ s \in Steps /\ stepState[s] = "Unknown" /\ stepRemoteApplied[s]
    /\ stepState'      = [stepState EXCEPT ![s] = "Confirmed"]
    /\ stepReceiptVer' = [stepReceiptVer EXCEPT ![s] = IF s = 1 THEN 4 ELSE 5]
    /\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,
                   remoteVal, remoteVer, abaIntervened, intentDurable,
                   stepRemoteApplied, execCount, stepAppliedOnVer, restartedOnce>>

\* Fault: sessiond crashes & restarts once; durable plan, safety snap, intents, and receipts survive,
\* while any in-flight Dispatched step becomes Unknown requiring readback probe before continuing.
RestartSessiond ==
    /\ ~restartedOnce /\ undoStatus \in {"PreflightPinned", "Running", "PausedConflict"}
    /\ restartedOnce' = TRUE
    /\ stepState' = [s \in Steps |-> IF stepState[s] = "Dispatched" THEN "Unknown" ELSE stepState[s]]
    /\ UNCHANGED <<undoStatus, safetySnapPinned, planDurable, r1Restored,
                   remoteVal, remoteVer, abaIntervened, intentDurable,
                   stepRemoteApplied, execCount, stepAppliedOnVer, stepReceiptVer>>

\* Mark undo Complete ONLY when R1 restored AND both chained compensators Confirmed!
CompleteUndo ==
    /\ undoStatus = "Running" /\ r1Restored
    /\ stepState[1] = "Confirmed" /\ stepState[2] = "Confirmed"
    /\ undoStatus' = "Complete"
    /\ UNCHANGED <<safetySnapPinned, planDurable, r1Restored, remoteVal,
                   remoteVer, abaIntervened, intentDurable, stepState,
                   stepRemoteApplied, execCount, stepAppliedOnVer,
                   stepReceiptVer, restartedOnce>>

Protocol ==
    \/ DryRunPreflight
    \/ LivePreflightAndPin
    \/ InterveningAbaWrite
    \/ RestoreLocalR1
    \/ \E s \in Steps :
           RecordStepIntent(s)
        \/ ConfirmStepReceipt(s)
        \/ LoseStepReceipt(s)
        \/ ProbeUnknownReceipt(s)
    \/ DispatchStep1CasOk
    \/ DispatchStep1CasConflict
    \/ DispatchStep2CasOk
    \/ DispatchStep2CasConflict
    \/ RecoverFromSafetySnap
    \/ RestartSessiond
    \/ CompleteUndo

Terminal == undoStatus \in {"Complete", "RecoveredSafetySnap"}
Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-13, FOS-INV-29)
TypeOK ==
    /\ undoStatus \in UndoStatuses
    /\ safetySnapPinned \in BOOLEAN /\ planDurable \in BOOLEAN /\ r1Restored \in BOOLEAN
    /\ remoteVal \in Vals /\ remoteVer \in 3..6 /\ abaIntervened \in BOOLEAN
    /\ \A s \in Steps :
           intentDurable[s] \in BOOLEAN
        /\ stepState[s] \in StepStates
        /\ stepRemoteApplied[s] \in BOOLEAN
        /\ execCount[s] \in 0..2
        /\ stepAppliedOnVer[s] \in 0..6
        /\ stepReceiptVer[s] \in 0..6
    /\ restartedOnce \in BOOLEAN

InvPreflightAndSafetySnapBeforeChanges ==
    /\ (r1Restored \/ execCount[1] > 0 \/ execCount[2] > 0) =>
           (safetySnapPinned /\ planDurable)
    /\ (undoStatus \in {"Init", "DryRunChecked"}) =>
           (~r1Restored /\ execCount[1] = 0 /\ execCount[2] = 0)

InvIntentAndSingleExecution ==
    \A s \in Steps :
        /\ (execCount[s] > 0 => intentDurable[s])
        /\ execCount[s] <= 1

InvAmbiguousHoldsDependent ==
    /\ (stepState[1] \in {"Pending", "Dispatched", "Unknown", "CasConflict"} =>
           (execCount[2] = 0 /\ stepState[2] = "Pending"))
    /\ (undoStatus = "Complete" =>
           (r1Restored /\ stepState[1] = "Confirmed" /\ stepState[2] = "Confirmed"))
    /\ (undoStatus = "RecoveredSafetySnap" =>
           (safetySnapPinned /\ ~r1Restored /\ (stepState[1] = "Confirmed" => remoteVal = "B")))

InvVersionCheckedCas ==
    /\ (execCount[1] > 0 => stepAppliedOnVer[1] = 3)
    /\ (execCount[2] > 0 => (stepAppliedOnVer[2] = stepReceiptVer[1] /\ stepReceiptVer[1] = 4))

Spec == Init /\ [][Next]_vars
=============================================================================
