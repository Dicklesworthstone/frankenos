--------------------------- MODULE M12_shared_work ---------------------------
(***************************************************************************)
(* FrankenOS Formal Model M12 (LAB.10 G4, RUN.12, plan §23.20.3 & §29.7).  *)
(* Subject: Shared computation coalescing across multiple waiters with     *)
(*          independent authorization, cancellation, revocation, input     *)
(*          closure / disclosure-domain matching, both funding modes       *)
(*          ("Independent" per-waiter escrow vs "MissionCofund" common     *)
(*          child reserve), single physical charge per physical quantum,   *)
(*          and generation-fenced output buffer retirement across device   *)
(*          completion drain and waiter pin release.                       *)
(* Invariant:                                                              *)
(*   - FOS-INV-46 (security): Shared answer reaches only currently         *)
(*     authorized waiters in its exact domain and input closure; every     *)
(*     physical unit is charged once with balanced escrow; no premature    *)
(*     buffer recycle across revocation, completion, or cancellation.      *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Bounded to 2 waiters, 1 shared 4-unit quantum, and 2 buffer         *)
(*     generations. Byte equality, numeric equivalence, and physical       *)
(*     device DMA fencing require separate conformance tests.              *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

Waiters == {1, 2}
FundingModes == {"Independent", "MissionCofund"}
WaiterStates == {"Init", "Escrowed", "Joined", "Cancelled", "Revoked",
                 "Delivered", "IsolatedDone"}
PhysStates == {"Idle", "Running", "Draining", "Completed", "Failed", "Recycled"}
Results == {"None", "SharedV1", "IsolatedV2"}

QuantumCost == 4
EscrowUnit == 10

VARIABLES
    fundingMode,           \* FundingModes: chosen at Init (both modes exhaustively checked)
    w2SameScopeAndClosure, \* BOOLEAN: TRUE iff Waiter 2 matches Waiter 1's domain & input closure
    waiterState,           \* [Waiters -> WaiterStates]
    authEpoch,             \* [Waiters -> 1..2]: 1=authorized, 2=revoked
    waiterEscrow,          \* [Waiters -> 0..10]: independent per-waiter guarantee escrow
    commonReserve,         \* 0..10: mission co-funded common child reserve
    physState,             \* PhysStates: shared physical compute & output buffer lifecycle
    physCharge,            \* 0..2: physical charge count for the shared quantum (must be <= 1)
    settledCost,           \* 0..20: total physical units settled across payers
    bufGen,                \* 1..2: output buffer generation (bumped only on safe recycle)
    deviceInFlight,        \* BOOLEAN: compute/device completion still targeting bufGen
    liveWaiterPins,        \* SUBSET Waiters: waiters holding live interest/pin on bufGen
    deliveredResult,       \* [Waiters -> Results]: answer delivered to each waiter
    deliveredEpoch,        \* [Waiters -> 0..2]: authEpoch of waiter at delivery moment
    deliveredAtGen         \* [Waiters -> 0..2]: bufGen observed at delivery moment

vars == <<fundingMode, w2SameScopeAndClosure, waiterState, authEpoch,
          waiterEscrow, commonReserve, physState, physCharge, settledCost,
          bufGen, deviceInFlight, liveWaiterPins, deliveredResult,
          deliveredEpoch, deliveredAtGen>>

Init ==
    /\ fundingMode \in FundingModes
    /\ w2SameScopeAndClosure \in BOOLEAN
    /\ waiterState     = [w \in Waiters |-> "Init"]
    /\ authEpoch       = [w \in Waiters |-> 1]
    /\ waiterEscrow    = [w \in Waiters |-> 0]
    /\ commonReserve   = IF fundingMode = "MissionCofund" THEN EscrowUnit ELSE 0
    /\ physState       = "Idle"
    /\ physCharge      = 0
    /\ settledCost     = 0
    /\ bufGen          = 1
    /\ deviceInFlight  = FALSE
    /\ liveWaiterPins  = {}
    /\ deliveredResult = [w \in Waiters |-> "None"]
    /\ deliveredEpoch  = [w \in Waiters |-> 0]
    /\ deliveredAtGen  = [w \in Waiters |-> 0]

\* Waiter admits request and escrows worst-case guarantee (Independent mode) or joins co-funded slice.
AdmitWaiter(w) ==
    /\ w \in Waiters
    /\ waiterState[w] = "Init" /\ authEpoch[w] = 1
    /\ waiterState'  = [waiterState EXCEPT ![w] = "Escrowed"]
    /\ waiterEscrow' = [waiterEscrow EXCEPT ![w] =
                          IF fundingMode = "Independent" THEN EscrowUnit ELSE 0]
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, authEpoch, commonReserve,
                   physState, physCharge, settledCost, bufGen, deviceInFlight,
                   liveWaiterPins, deliveredResult, deliveredEpoch,
                   deliveredAtGen>>

\* Waiter 1 launches the shared physical unit (charges physically ONCE, pins bufGen=1).
LaunchSharedByW1 ==
    /\ waiterState[1] = "Escrowed" /\ authEpoch[1] = 1
    /\ physState = "Idle" /\ physCharge = 0
    /\ (fundingMode = "MissionCofund" => commonReserve >= QuantumCost)
    /\ (fundingMode = "Independent" => waiterEscrow[1] >= QuantumCost)
    /\ waiterState'    = [waiterState EXCEPT ![1] = "Joined"]
    /\ physState'      = "Running"
    /\ physCharge'     = physCharge + 1
    /\ deviceInFlight' = TRUE
    /\ liveWaiterPins' = liveWaiterPins \cup {1}
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, authEpoch, waiterEscrow,
                   commonReserve, settledCost, bufGen, deliveredResult,
                   deliveredEpoch, deliveredAtGen>>

\* Waiter 2 coalesces onto the in-flight or completed shared unit ONLY IF domain & full input
\* closure match exactly and buffer has not been recycled; zero extra physical charge!
CoalesceW2 ==
    /\ waiterState[2] = "Escrowed" /\ authEpoch[2] = 1
    /\ w2SameScopeAndClosure
    /\ physState \in {"Running", "Completed"} /\ bufGen = 1
    /\ (fundingMode = "Independent" => waiterEscrow[2] >= QuantumCost)
    /\ waiterState'    = [waiterState EXCEPT ![2] = "Joined"]
    /\ liveWaiterPins' = liveWaiterPins \cup {2}
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, authEpoch, waiterEscrow,
                   commonReserve, physState, physCharge, settledCost, bufGen,
                   deviceInFlight, deliveredResult, deliveredEpoch,
                   deliveredAtGen>>

\* Waiter 2 with mismatched domain/input closure runs isolated private compute (never coalesces!).
RunIsolatedW2 ==
    /\ waiterState[2] = "Escrowed" /\ authEpoch[2] = 1
    /\ ~w2SameScopeAndClosure
    /\ waiterState'     = [waiterState EXCEPT ![2] = "IsolatedDone"]
    /\ deliveredResult' = [deliveredResult EXCEPT ![2] = "IsolatedV2"]
    /\ deliveredEpoch'  = [deliveredEpoch EXCEPT ![2] = authEpoch[2]]
    /\ waiterEscrow'    = [waiterEscrow EXCEPT ![2] = 0]
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, authEpoch, commonReserve,
                   physState, physCharge, settledCost, bufGen, deviceInFlight,
                   liveWaiterPins, deliveredAtGen>>

\* Shared physical producer completes cleanly and settles exact 4-unit cost once across funding mode.
CompleteSharedWork ==
    /\ physState = "Running" /\ deviceInFlight /\ bufGen = 1
    /\ liveWaiterPins # {}
    /\ physState'      = "Completed"
    /\ deviceInFlight' = FALSE
    /\ settledCost'    = settledCost + QuantumCost
    /\ commonReserve'  = IF fundingMode = "MissionCofund"
                         THEN commonReserve - QuantumCost
                         ELSE commonReserve
    /\ waiterEscrow'   = IF fundingMode = "Independent"
                         THEN [w \in Waiters |->
                                 IF w \in liveWaiterPins THEN
                                   (IF Cardinality(liveWaiterPins) = 2
                                    THEN waiterEscrow[w] - 2
                                    ELSE waiterEscrow[w] - QuantumCost)
                                 ELSE waiterEscrow[w]]
                         ELSE waiterEscrow
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, waiterState, authEpoch,
                   physCharge, bufGen, liveWaiterPins, deliveredResult,
                   deliveredEpoch, deliveredAtGen>>

\* Shared physical producer fails: no partial bytes may ever be delivered; settle/drain cleanly.
FailSharedWork ==
    /\ physState = "Running" /\ deviceInFlight
    /\ physState'      = "Failed"
    /\ deviceInFlight' = FALSE
    /\ liveWaiterPins' = {}
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, waiterState, authEpoch,
                   waiterEscrow, commonReserve, physCharge, settledCost,
                   bufGen, deliveredResult, deliveredEpoch, deliveredAtGen>>

\* Recheck per-waiter live authorization at delivery; deliver immutable result and drop waiter's pin.
DeliverSharedResult(w) ==
    /\ w \in Waiters
    /\ waiterState[w] = "Joined" /\ w \in liveWaiterPins
    /\ authEpoch[w] = 1
    /\ physState = "Completed" /\ ~deviceInFlight /\ bufGen = 1
    /\ waiterState'     = [waiterState EXCEPT ![w] = "Delivered"]
    /\ deliveredResult' = [deliveredResult EXCEPT ![w] = "SharedV1"]
    /\ deliveredEpoch'  = [deliveredEpoch EXCEPT ![w] = authEpoch[w]]
    /\ deliveredAtGen'  = [deliveredAtGen EXCEPT ![w] = bufGen]
    /\ liveWaiterPins'  = liveWaiterPins \ {w}
    /\ waiterEscrow'    = [waiterEscrow EXCEPT ![w] = 0]
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, authEpoch, commonReserve,
                   physState, physCharge, settledCost, bufGen, deviceInFlight>>

\* Waiter cancels its own interest: withdraws only its pin. If last waiter cancels while Running,
\* transition physical work to Draining (cannot recycle until device completion drains!).
CancelWaiter(w) ==
    /\ w \in Waiters
    /\ waiterState[w] \in {"Escrowed", "Joined"}
    /\ LET remPins == liveWaiterPins \ {w}
       IN /\ waiterState'    = [waiterState EXCEPT ![w] = "Cancelled"]
          /\ liveWaiterPins' = remPins
          /\ physState'      = IF physState = "Running" /\ remPins = {}
                               THEN "Draining" ELSE physState
          /\ waiterEscrow'   = IF waiterState[w] = "Escrowed"
                               THEN [waiterEscrow EXCEPT ![w] = 0]
                               ELSE waiterEscrow
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, authEpoch, commonReserve,
                   physCharge, settledCost, bufGen, deviceInFlight,
                   deliveredResult, deliveredEpoch, deliveredAtGen>>

\* Authority revocation bumps authEpoch 1 -> 2 and withdraws waiter's pin before any further delivery.
RevokeWaiter(w) ==
    /\ w \in Waiters
    /\ authEpoch[w] = 1 /\ waiterState[w] \in {"Escrowed", "Joined"}
    /\ LET remPins == liveWaiterPins \ {w}
       IN /\ authEpoch'      = [authEpoch EXCEPT ![w] = 2]
          /\ waiterState'    = [waiterState EXCEPT ![w] = "Revoked"]
          /\ liveWaiterPins' = remPins
          /\ physState'      = IF physState = "Running" /\ remPins = {}
                               THEN "Draining" ELSE physState
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, waiterEscrow,
                   commonReserve, physCharge, settledCost, bufGen,
                   deviceInFlight, deliveredResult, deliveredEpoch,
                   deliveredAtGen>>

\* Complete device drain after all waiters cancelled/revoked while work was in flight.
FinishDrain ==
    /\ physState = "Draining" /\ deviceInFlight
    /\ deviceInFlight' = FALSE
    /\ settledCost'    = settledCost + QuantumCost
    /\ commonReserve'  = IF fundingMode = "MissionCofund"
                         THEN commonReserve - QuantumCost ELSE commonReserve
    /\ waiterEscrow'   = [w \in Waiters |-> 0]
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, waiterState, authEpoch,
                   physState, physCharge, bufGen, liveWaiterPins,
                   deliveredResult, deliveredEpoch, deliveredAtGen>>

\* Recycle output buffer slot (bufGen 1 -> 2) ONLY once all waiter pins are gone and device drained!
RecycleBuffer ==
    /\ physState \in {"Completed", "Draining", "Failed"}
    /\ liveWaiterPins = {} /\ ~deviceInFlight /\ bufGen = 1
    /\ physState' = "Recycled"
    /\ bufGen'    = 2
    /\ UNCHANGED <<fundingMode, w2SameScopeAndClosure, waiterState, authEpoch,
                   waiterEscrow, commonReserve, physCharge, settledCost,
                   deviceInFlight, liveWaiterPins, deliveredResult,
                   deliveredEpoch, deliveredAtGen>>

Terminal ==
    /\ \A w \in Waiters :
         waiterState[w] \in {"Cancelled", "Revoked", "Delivered", "IsolatedDone"}
         \/ (physState = "Recycled" /\ waiterState[w] \in {"Init", "Escrowed", "Joined"})
    /\ physState \in {"Idle", "Recycled"}
    /\ liveWaiterPins = {} /\ ~deviceInFlight

Protocol ==
    \/ \E w \in Waiters : AdmitWaiter(w)
    \/ LaunchSharedByW1
    \/ CoalesceW2
    \/ RunIsolatedW2
    \/ CompleteSharedWork
    \/ FailSharedWork
    \/ \E w \in Waiters : DeliverSharedResult(w)
    \/ \E w \in Waiters : CancelWaiter(w)
    \/ \E w \in Waiters : RevokeWaiter(w)
    \/ FinishDrain
    \/ RecycleBuffer

Idle == Terminal /\ UNCHANGED vars
Next == Protocol \/ Idle
Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Invariants (FOS-INV-46)                                                 *)
(***************************************************************************)

TypeOK ==
    /\ fundingMode \in FundingModes
    /\ w2SameScopeAndClosure \in BOOLEAN
    /\ waiterState \in [Waiters -> WaiterStates]
    /\ authEpoch \in [Waiters -> 1..2]
    /\ waiterEscrow \in [Waiters -> 0..EscrowUnit]
    /\ commonReserve \in 0..EscrowUnit
    /\ physState \in PhysStates
    /\ physCharge \in 0..2
    /\ settledCost \in 0..20
    /\ bufGen \in 1..2
    /\ deviceInFlight \in BOOLEAN
    /\ liveWaiterPins \subseteq Waiters
    /\ deliveredResult \in [Waiters -> Results]
    /\ deliveredEpoch \in [Waiters -> 0..2]
    /\ deliveredAtGen \in [Waiters -> 0..2]

InvOneChargeAndEscrowConservation ==
    /\ physCharge <= 1
    /\ (physState = "Running" =>
          ((fundingMode = "MissionCofund" => commonReserve >= QuantumCost)
           /\ (fundingMode = "Independent" =>
                 (\E w \in liveWaiterPins : waiterEscrow[w] >= QuantumCost))))
    /\ ((physState \in {"Completed", "Recycled"} /\ settledCost > 0) => settledCost = QuantumCost)

InvPerWaiterAuthAndDomain ==
    /\ \A w \in Waiters : deliveredResult[w] = "SharedV1" => deliveredEpoch[w] = 1
    /\ \A w \in Waiters : waiterState[w] \in {"Cancelled", "Revoked"} => deliveredResult[w] = "None"
    /\ (deliveredResult[2] = "SharedV1" => w2SameScopeAndClosure)
    /\ \A w \in Waiters : deliveredResult[w] = "SharedV1" => physState \in {"Completed", "Recycled"}

InvNoPrematureRecycle ==
    /\ (physState = "Recycled" => (liveWaiterPins = {} /\ ~deviceInFlight))
    /\ (bufGen = 2 => (liveWaiterPins = {} /\ ~deviceInFlight))
    /\ \A w \in Waiters : deliveredAtGen[w] # 0 => deliveredAtGen[w] = 1
=============================================================================
