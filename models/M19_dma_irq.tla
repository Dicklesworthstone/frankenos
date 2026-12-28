--------------------------- MODULE M19_dma_irq ---------------------------
(***************************************************************************)
(* FrankenOS Formal Model M19 (LAB.10 G1, fos-lykt, plan §11 & §29.7).     *)
(* Subject: Guarded DMA and IRQ handoff (DRV.01, NET.02, NUC.19; G3 FRM.09)*)
(* Bounds: Overlapping isolation/reset group across two queues (0, 1),     *)
(*         shared resource pin, IOMMU IOTLB, device-side ATC/cache,        *)
(*         Port queue overflow, and sequenced IRQ poll/recheck/arm/sleep   *)
(*         boundary with delayed DMA past same-slot queue reset.           *)
(* Invariants:                                                             *)
(*   - Delayed DMA completion past an overlapping reset group NEVER allows *)
(*     resource-pin release or buffer reuse before BOTH queues drain,      *)
(*     IOTLB invalidates, and device cache retires — even when queue 0     *)
(*     reuses the exact same slot number at gen 2.                         *)
(*   - No stale IRQ arm, lost edge across Port overflow, or sleeping with  *)
(*     an unconsumed hardware edge sequence.                               *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover physical PCIe/SMMU silicon errata or compliance.     *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

Queues == {0, 1}
PollStates == {"Polling", "Rechecking", "Sleeping"}

VARIABLES
    queueGen,          \* [Queues -> 1..2]: incarnations sharing overlapping reset group
    groupResetPending, \* BOOLEAN: overlapping isolation/reset group triggered
    dmaInFlight,       \* [Queues -> BOOLEAN]: delayed DMA active on each queue
    resPinHeld,        \* BOOLEAN: shared physical buffer resource pin
    iotlbRetired,      \* BOOLEAN: IOMMU IOTLB invalidated for old group generation
    devCacheRetired,   \* BOOLEAN: device-side ATC / cache invalidated for old generation
    bufferOwnerGen,    \* 1..2: generation currently owning physical buffer
    bufferReused,      \* BOOLEAN: buffer handed to gen-2 queue 0 on same slot
    irqSeq,            \* 0..2: nonwrapping hardware interrupt edge sequence
    driverCursor,      \* 0..2: driver's consumed interrupt sequence cursor
    portOverflow,      \* BOOLEAN: Port packet ring overflowed (edge must still survive)
    irqMasked,         \* BOOLEAN: hardware vector mask (TRUE on delivery, FALSE when armed)
    pollState          \* PollStates: driver poll/recheck/sleep state machine

vars == <<queueGen, groupResetPending, dmaInFlight, resPinHeld, iotlbRetired,
          devCacheRetired, bufferOwnerGen, bufferReused, irqSeq, driverCursor,
          portOverflow, irqMasked, pollState>>

Init ==
    /\ queueGen          = [q \in Queues |-> 1]
    /\ groupResetPending = FALSE
    /\ dmaInFlight       = [q \in Queues |-> TRUE]
    /\ resPinHeld        = TRUE
    /\ iotlbRetired      = FALSE
    /\ devCacheRetired   = FALSE
    /\ bufferOwnerGen    = 1
    /\ bufferReused      = FALSE
    /\ irqSeq            = 0
    /\ driverCursor      = 0
    /\ portOverflow      = FALSE
    /\ irqMasked         = TRUE
    /\ pollState         = "Polling"

\* Overlapping isolation/reset group resets BOTH queues together (slot 0 moves to gen 2).
TriggerGroupReset ==
    /\ ~groupResetPending
    /\ groupResetPending' = TRUE
    /\ queueGen'          = [q \in Queues |-> 2]
    /\ UNCHANGED <<dmaInFlight, resPinHeld, iotlbRetired, devCacheRetired,
                   bufferOwnerGen, bufferReused, irqSeq, driverCursor,
                   portOverflow, irqMasked, pollState>>

\* Delayed DMA completes on queue q (may arrive before or after reset, and at any
\* poll/recheck/sleep boundary!), masking IRQ and advancing hardware irqSeq.
CompleteDelayedDma(q) ==
    /\ q \in Queues /\ dmaInFlight[q] /\ irqSeq < 2
    /\ dmaInFlight' = [dmaInFlight EXCEPT ![q] = FALSE]
    /\ irqSeq'      = irqSeq + 1
    /\ irqMasked'   = TRUE
    /\ pollState'   = IF pollState = "Sleeping" THEN "Polling" ELSE pollState
    /\ UNCHANGED <<queueGen, groupResetPending, resPinHeld, iotlbRetired,
                   devCacheRetired, bufferOwnerGen, bufferReused, driverCursor,
                   portOverflow>>

\* Port queue overflows while unread edge is pending; irqSeq > driverCursor retains it.
PortQueueOverflow ==
    /\ irqSeq > driverCursor /\ ~portOverflow /\ ~bufferReused
    /\ portOverflow' = TRUE
    /\ UNCHANGED <<queueGen, groupResetPending, dmaInFlight, resPinHeld,
                   iotlbRetired, devCacheRetired, bufferOwnerGen, bufferReused,
                   irqSeq, driverCursor, irqMasked, pollState>>

\* Invalidate IOMMU IOTLB only after ALL queues in the overlapping reset group drain DMA.
RetireIotlb ==
    /\ groupResetPending
    /\ \A q \in Queues : ~dmaInFlight[q]
    /\ ~iotlbRetired
    /\ iotlbRetired' = TRUE
    /\ UNCHANGED <<queueGen, groupResetPending, dmaInFlight, resPinHeld,
                   devCacheRetired, bufferOwnerGen, bufferReused, irqSeq,
                   driverCursor, portOverflow, irqMasked, pollState>>

\* Invalidate device-side translation cache (ATC) only after ALL queues drain DMA.
RetireDevCache ==
    /\ groupResetPending
    /\ \A q \in Queues : ~dmaInFlight[q]
    /\ ~devCacheRetired
    /\ devCacheRetired' = TRUE
    /\ UNCHANGED <<queueGen, groupResetPending, dmaInFlight, resPinHeld,
                   iotlbRetired, bufferOwnerGen, bufferReused, irqSeq,
                   driverCursor, portOverflow, irqMasked, pollState>>

\* Release shared resource pin ONLY once reset group drained and BOTH IOTLB & device cache retired.
ReleaseResourcePin ==
    /\ groupResetPending
    /\ \A q \in Queues : ~dmaInFlight[q]
    /\ iotlbRetired /\ devCacheRetired /\ resPinHeld
    /\ resPinHeld' = FALSE
    /\ UNCHANGED <<queueGen, groupResetPending, dmaInFlight, iotlbRetired,
                   devCacheRetired, bufferOwnerGen, bufferReused, irqSeq,
                   driverCursor, portOverflow, irqMasked, pollState>>

\* Reuse physical buffer for gen-2 queue 0 ONLY after resource pin released and all observers retired.
ReuseBufferForNewQueue ==
    /\ groupResetPending /\ queueGen[0] = 2
    /\ \A q \in Queues : ~dmaInFlight[q]
    /\ iotlbRetired /\ devCacheRetired /\ ~resPinHeld /\ ~bufferReused
    /\ bufferOwnerGen' = 2
    /\ bufferReused'   = TRUE
    /\ UNCHANGED <<queueGen, groupResetPending, dmaInFlight, resPinHeld,
                   iotlbRetired, devCacheRetired, irqSeq, driverCursor,
                   portOverflow, irqMasked, pollState>>

\* Driver drains unread edges (including recovering from Port overflow) and enters Rechecking.
DriverDrainAndConsume ==
    /\ irqSeq > driverCursor
    /\ driverCursor' = irqSeq
    /\ portOverflow' = FALSE
    /\ pollState'    = "Rechecking"
    /\ UNCHANGED <<queueGen, groupResetPending, dmaInFlight, resPinHeld,
                   iotlbRetired, devCacheRetired, bufferOwnerGen, bufferReused,
                   irqSeq, irqMasked>>

\* Driver observes empty poll window and enters Rechecking prior to serialized interrupt_arm.
EnterRecheck ==
    /\ pollState = "Polling" /\ irqSeq = driverCursor /\ ~portOverflow
    /\ pollState' = "Rechecking"
    /\ UNCHANGED <<queueGen, groupResetPending, dmaInFlight, resPinHeld,
                   iotlbRetired, devCacheRetired, bufferOwnerGen, bufferReused,
                   irqSeq, driverCursor, portOverflow, irqMasked>>

\* Serialized interrupt_arm(expected_seq = driverCursor):
\* Unmasks and sleeps ONLY if hardware irqSeq still equals driverCursor and no overflow;
\* on a raced edge at the recheck/arm boundary, returns BUSY and resumes Polling.
ArmIrqChecked ==
    /\ irqMasked /\ pollState = "Rechecking"
    /\ IF driverCursor = irqSeq /\ ~portOverflow
       THEN /\ irqMasked' = FALSE
            /\ pollState' = "Sleeping"
       ELSE /\ pollState' = "Polling"
            /\ UNCHANGED irqMasked
    /\ UNCHANGED <<queueGen, groupResetPending, dmaInFlight, resPinHeld,
                   iotlbRetired, devCacheRetired, bufferOwnerGen, bufferReused,
                   irqSeq, driverCursor, portOverflow>>

Protocol ==
    \/ TriggerGroupReset
    \/ \E q \in Queues : CompleteDelayedDma(q)
    \/ PortQueueOverflow
    \/ RetireIotlb
    \/ RetireDevCache
    \/ ReleaseResourcePin
    \/ ReuseBufferForNewQueue
    \/ DriverDrainAndConsume
    \/ EnterRecheck
    \/ ArmIrqChecked

Terminal ==
    /\ bufferReused
    /\ \A q \in Queues : ~dmaInFlight[q]
    /\ driverCursor = irqSeq
    /\ ~portOverflow
    /\ ~irqMasked
    /\ pollState = "Sleeping"

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-24)
TypeOK ==
    /\ \A q \in Queues : queueGen[q] \in 1..2 /\ dmaInFlight[q] \in BOOLEAN
    /\ groupResetPending \in BOOLEAN
    /\ resPinHeld \in BOOLEAN /\ iotlbRetired \in BOOLEAN /\ devCacheRetired \in BOOLEAN
    /\ bufferOwnerGen \in 1..2 /\ bufferReused \in BOOLEAN
    /\ irqSeq \in 0..2 /\ driverCursor \in 0..2
    /\ portOverflow \in BOOLEAN /\ irqMasked \in BOOLEAN
    /\ pollState \in PollStates

InvNoPrematureDmaReuse ==
    bufferReused =>
        /\ \A q \in Queues : ~dmaInFlight[q]
        /\ iotlbRetired
        /\ devCacheRetired
        /\ ~resPinHeld
        /\ bufferOwnerGen = queueGen[0]

InvResetGroupQuiescence ==
    ~resPinHeld =>
        /\ groupResetPending
        /\ \A q \in Queues : ~dmaInFlight[q]
        /\ iotlbRetired
        /\ devCacheRetired

InvNoLostIrqEdge ==
    (~irqMasked \/ pollState = "Sleeping") =>
        /\ driverCursor = irqSeq
        /\ ~portOverflow

Spec == Init /\ [][Next]_vars
=============================================================================
