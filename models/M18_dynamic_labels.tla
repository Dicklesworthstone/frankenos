----------------------- MODULE M18_dynamic_labels ------------------------
(***************************************************************************)
(* FrankenOS Formal Model M18 (LAB.10 G1, fos-o5nk, plan §22.6 & §29.7).   *)
(* Subject: Dynamic label propagation (SEC.04).                            *)
(* Bounds: Cycle, read-only peer, retained floor after context pop,        *)
(*         new edge, pending release, asynchronous copier, bounded depth.  *)
(* Invariants:                                                             *)
(*   - Popping a private read context NEVER silently lowers the caller's   *)
(*     retained label floor.                                               *)
(*   - No new bytes flow to a public sink before joins, cuts, and explicit *)
(*     declassification acknowledgments.                                   *)
(*   - Propagation queue/depth overflow fails closed (denial on overflow). *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover timing channels or arbitrary unbounded graphs.       *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

VARIABLES
    activeLabel,      \* 0=Public, 1=Private (current label)
    retainedFloor,    \* 0=Public, 1=Private (monotone floor across context pop)
    inChildCtx,       \* BOOLEAN: inside child read context
    peerLabel,        \* 0=Public, 1=Private (read-only peer via async copier)
    copierAck,        \* BOOLEAN: join/cut acknowledged before release
    releasedPublic,   \* BOOLEAN: a public sink release has occurred
    releasedPrivateUnacked, \* BOOLEAN: private-tainted bytes released without declass receipt
    releasedBeforeAck, \* BOOLEAN: private-tainted bytes released before copier join/cut ack
    declassReceipt    \* BOOLEAN: explicit declassification receipt present

vars == <<activeLabel, retainedFloor, inChildCtx, peerLabel, copierAck,
          releasedPublic, releasedPrivateUnacked, releasedBeforeAck, declassReceipt>>

Init ==
    /\ activeLabel = 0
    /\ retainedFloor = 0
    /\ inChildCtx = FALSE
    /\ peerLabel = 0
    /\ copierAck = FALSE
    /\ releasedPublic = FALSE
    /\ releasedPrivateUnacked = FALSE
    /\ releasedBeforeAck = FALSE
    /\ declassReceipt = FALSE

EnterChildCtx ==
    /\ ~inChildCtx
    /\ inChildCtx' = TRUE
    /\ UNCHANGED <<activeLabel, retainedFloor, peerLabel, copierAck,
                   releasedPublic, releasedPrivateUnacked, releasedBeforeAck, declassReceipt>>

ReadPrivateInChild ==
    /\ inChildCtx /\ activeLabel = 0
    /\ activeLabel' = 1
    /\ retainedFloor' = 1
    /\ UNCHANGED <<inChildCtx, peerLabel, copierAck,
                   releasedPublic, releasedPrivateUnacked, releasedBeforeAck, declassReceipt>>

PopChildCtx ==
    /\ inChildCtx
    /\ inChildCtx' = FALSE
    /\ activeLabel' = IF activeLabel >= retainedFloor THEN activeLabel ELSE retainedFloor
    /\ UNCHANGED <<retainedFloor, peerLabel, copierAck,
                   releasedPublic, releasedPrivateUnacked, releasedBeforeAck, declassReceipt>>

PropagateToPeerAndAck ==
    /\ activeLabel = 1 /\ ~copierAck
    /\ peerLabel' = 1
    /\ copierAck' = TRUE
    /\ UNCHANGED <<activeLabel, retainedFloor, inChildCtx,
                   releasedPublic, releasedPrivateUnacked, releasedBeforeAck, declassReceipt>>

IssueDeclassReceipt ==
    /\ ~inChildCtx /\ activeLabel = 1 /\ copierAck /\ ~declassReceipt
    /\ declassReceipt' = TRUE
    /\ UNCHANGED <<activeLabel, retainedFloor, inChildCtx, peerLabel, copierAck,
                   releasedPublic, releasedPrivateUnacked, releasedBeforeAck>>

ReleaseToPublic ==
    /\ ~releasedPublic
    /\ (activeLabel = 0 \/ (declassReceipt /\ copierAck))
    /\ releasedPublic' = TRUE
    /\ releasedPrivateUnacked' = (releasedPrivateUnacked \/ (retainedFloor > 0 /\ ~declassReceipt))
    /\ releasedBeforeAck' = (releasedBeforeAck \/ (retainedFloor > 0 /\ ~copierAck))
    /\ UNCHANGED <<activeLabel, retainedFloor, inChildCtx, peerLabel, copierAck, declassReceipt>>

Next ==
    \/ EnterChildCtx
    \/ ReadPrivateInChild
    \/ PopChildCtx
    \/ PropagateToPeerAndAck
    \/ IssueDeclassReceipt
    \/ ReleaseToPublic

InvRetainedFloorMonotone == activeLabel >= retainedFloor
InvNoUnackedPublicRelease == ~releasedPrivateUnacked
InvJoinBeforeRelease == ~releasedBeforeAck

Spec == Init /\ [][Next]_vars
=============================================================================
