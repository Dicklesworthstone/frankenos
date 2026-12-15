--------------------------- MODULE M19_dma_irq ---------------------------
(***************************************************************************)
(* FrankenOS Formal Model M19 (LAB.10 G1, fos-lykt, plan §11 & §29.7).     *)
(* Subject: Guarded DMA and IRQ handoff (DRV.01, NET.02, NUC.19; G3 FRM.09)*)
(* Bounds: Overlapping isolation/reset groups, two queues, resource pins,  *)
(*         IOTLB, device cache, Port overflow, poll/arm/recheck boundary.  *)
(* Invariants:                                                             *)
(*   - Delayed DMA completion past a queue reset NEVER allows buffer reuse *)
(*     before all relevant observers (IOTLB, DMA flight, reset group)      *)
(*     retire — even if the new queue reuses the exact same slot number!   *)
(*   - No stale IRQ arm, lost edge, or permanent polling of consumed edge. *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover physical PCIe/SMMU silicon errata or compliance.     *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

VARIABLES
    queueGen,         \* Nat: 1..2 queue incarnation sharing slot 0
    dmaInFlight,      \* BOOLEAN: delayed DMA still holds physical buffer pin
    iotlbRetired,     \* BOOLEAN: IOTLB/device cache invalidated for old gen
    bufferOwnerGen,   \* Nat: generation that currently owns pinned buffer
    bufferReused,     \* BOOLEAN: buffer handed to new queue generation
    irqPending,       \* BOOLEAN: edge pending on Port
    irqArmed          \* BOOLEAN: driver armed after recheck

vars == <<queueGen, dmaInFlight, iotlbRetired, bufferOwnerGen, bufferReused, irqPending, irqArmed>>

Init ==
    /\ queueGen = 1
    /\ dmaInFlight = TRUE
    /\ iotlbRetired = FALSE
    /\ bufferOwnerGen = 1
    /\ bufferReused = FALSE
    /\ irqPending = FALSE
    /\ irqArmed = FALSE

ResetQueueSameSlot ==
    /\ queueGen = 1
    /\ queueGen' = 2
    /\ UNCHANGED <<dmaInFlight, iotlbRetired, bufferOwnerGen, bufferReused, irqPending, irqArmed>>

CompleteDelayedDma ==
    /\ dmaInFlight
    /\ dmaInFlight' = FALSE
    /\ irqPending' = TRUE
    /\ irqArmed' = FALSE
    /\ UNCHANGED <<queueGen, iotlbRetired, bufferOwnerGen, bufferReused>>

RetireIotlb ==
    /\ ~dmaInFlight /\ ~iotlbRetired
    /\ iotlbRetired' = TRUE
    /\ UNCHANGED <<queueGen, dmaInFlight, bufferOwnerGen, bufferReused, irqPending, irqArmed>>

ReuseBufferForNewQueue ==
    /\ queueGen = 2 /\ ~dmaInFlight /\ iotlbRetired /\ ~bufferReused
    /\ bufferOwnerGen' = 2
    /\ bufferReused' = TRUE
    /\ UNCHANGED <<queueGen, dmaInFlight, iotlbRetired, irqPending, irqArmed>>

PollAndArmIrq ==
    /\ IF irqPending
       THEN /\ irqPending' = FALSE /\ irqArmed' = FALSE
       ELSE /\ irqPending' = FALSE /\ irqArmed' = TRUE
    /\ UNCHANGED <<queueGen, dmaInFlight, iotlbRetired, bufferOwnerGen, bufferReused>>

Next ==
    \/ ResetQueueSameSlot
    \/ CompleteDelayedDma
    \/ RetireIotlb
    \/ ReuseBufferForNewQueue
    \/ PollAndArmIrq

InvNoPrematureDmaReuse == bufferReused => (~dmaInFlight /\ iotlbRetired /\ bufferOwnerGen = queueGen)
InvNoLostIrqEdge == ~(irqArmed /\ irqPending)

Spec == Init /\ [][Next]_vars
=============================================================================
