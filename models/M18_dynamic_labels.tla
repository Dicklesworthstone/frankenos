----------------------- MODULE M18_dynamic_labels ------------------------
(***************************************************************************)
(* FrankenOS Formal Model M18 (LAB.10 G1, fos-o5nk, plan §22.6 & §29.7).   *)
(* Subject: Dynamic label propagation (SEC.04, FOS-INV-12).                *)
(* Bounds: 3-node propagation graph with cycle (1 <-> 2), read-only peer   *)
(*         (node 2, clearance 1), dynamic new edge (2 -> 3 to low-clearance*)
(*         node 3, clearance 0), retained floor after child context pop,   *)
(*         pending public release, asynchronous copier, and fail-closed    *)
(*         propagation depth/budget overflow denial.                       *)
(* Invariants:                                                             *)
(*   - Popping a private read context NEVER lowers the retained label floor*)
(*   - Private exposure requires cycle-safe peer join, incompatible-edge   *)
(*     cut, and async copier drain/ack before committing.                  *)
(*   - No post-rise bytes flow to a public sink without explicit           *)
(*     declassification receipt AND completed joins, cuts, and copier ack. *)
(*   - Propagation overflow fails closed (denies without exposing bytes).  *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover timing channels or arbitrary unbounded graphs.       *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

Nodes == {1, 2, 3}
CtxStates == {"Before", "InChild", "Popped"}
EdgeStates == {"Absent", "Active", "Cut"}
CopierStates == {"Idle", "InFlight", "Acked"}
PropStates == {"Idle", "Propagating", "Committed", "Denied"}
ReleaseStates == {"None", "Pending", "Released", "Denied"}

VARIABLES
    nodeLabel,           \* [Nodes -> 0..1]: current label per domain (node 3 clearance = 0)
    activeLabel,         \* 0..1: current active context label on node 1
    retainedFloor,       \* 0..1: monotone retained memory floor on node 1
    ctxState,            \* CtxStates: bounded child-context lifecycle
    edge23,              \* EdgeStates: dynamic edge from peer 2 to clearance-0 node 3
    copierState,         \* CopierStates: asynchronous kernel/shared copier
    propState,           \* PropStates: barrier-fenced propagation transaction state
    propVisited,         \* SUBSET {1, 2}: cycle-safe fixed-point visited set (cycle 1 <-> 2)
    exposedPrivate,      \* BOOLEAN: private bytes exposed to node 1/2 after propagation commit
    overflowDenied,      \* BOOLEAN: propagation depth/budget overflow failed closed
    releaseState,        \* ReleaseStates: pending/completed/denied public sink release
    releaseFrozenPublic, \* BOOLEAN: TRUE iff queued release froze pre-rise immutable public bytes
    declassReceipt       \* BOOLEAN: explicit declassification receipt issued

vars == <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23, copierState,
          propState, propVisited, exposedPrivate, overflowDenied, releaseState,
          releaseFrozenPublic, declassReceipt>>

Init ==
    /\ nodeLabel           = [n \in Nodes |-> 0]
    /\ activeLabel         = 0
    /\ retainedFloor       = 0
    /\ ctxState            = "Before"
    /\ edge23              = "Absent"
    /\ copierState         = "Idle"
    /\ propState           = "Idle"
    /\ propVisited         = {}
    /\ exposedPrivate      = FALSE
    /\ overflowDenied      = FALSE
    /\ releaseState        = "None"
    /\ releaseFrozenPublic = FALSE
    /\ declassReceipt      = FALSE

\* Dynamic new edge added from read-only peer 2 to low-clearance node 3 (clearance 0).
AddEdge23 ==
    /\ edge23 = "Absent"
    /\ propState \in {"Idle", "Propagating"}
    /\ releaseState \in {"None", "Pending"}
    /\ edge23' = "Active"
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, copierState,
                   propState, propVisited, exposedPrivate, overflowDenied,
                   releaseState, releaseFrozenPublic, declassReceipt>>

\* Asynchronous copier starts reading from shared memory.
StartAsyncCopier ==
    /\ copierState = "Idle"
    /\ propState \in {"Idle", "Propagating"}
    /\ releaseState \in {"None", "Pending"}
    /\ copierState' = "InFlight"
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,
                   propState, propVisited, exposedPrivate, overflowDenied,
                   releaseState, releaseFrozenPublic, declassReceipt>>

\* Asynchronous copier finishes and acknowledges the label barrier cut.
DrainAsyncCopier ==
    /\ copierState = "InFlight"
    /\ copierState' = "Acked"
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,
                   propState, propVisited, exposedPrivate, overflowDenied,
                   releaseState, releaseFrozenPublic, declassReceipt>>

\* Enter child read context on node 1.
EnterChildCtx ==
    /\ ctxState = "Before"
    /\ ctxState' = "InChild"
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, edge23, copierState,
                   propState, propVisited, exposedPrivate, overflowDenied,
                   releaseState, releaseFrozenPublic, declassReceipt>>

\* Child context triggers private read: raises floor on node 1 and begins barrier-fenced
\* propagation before exposing private bytes.
ReadPrivateInChild ==
    /\ ctxState = "InChild" /\ propState = "Idle"
    /\ activeLabel'   = 1
    /\ retainedFloor' = 1
    /\ nodeLabel'     = [nodeLabel EXCEPT ![1] = 1]
    /\ propState'     = "Propagating"
    /\ propVisited'   = {1}
    /\ UNCHANGED <<ctxState, edge23, copierState, exposedPrivate, overflowDenied,
                   releaseState, releaseFrozenPublic, declassReceipt>>

\* Pop child context: activeLabel MUST NOT drop below retainedFloor.
PopChildCtx ==
    /\ ctxState = "InChild"
    /\ ctxState'    = "Popped"
    /\ activeLabel' = IF activeLabel >= retainedFloor THEN activeLabel ELSE retainedFloor
    /\ UNCHANGED <<nodeLabel, retainedFloor, edge23, copierState, propState,
                   propVisited, exposedPrivate, overflowDenied, releaseState,
                   releaseFrozenPublic, declassReceipt>>

\* Cycle-safe transitive join across edge 1 -> 2 (cycle 2 -> 1 terminates via propVisited).
PropagateToPeer ==
    /\ propState = "Propagating" /\ 1 \in propVisited /\ 2 \notin propVisited
    /\ nodeLabel'   = [nodeLabel EXCEPT ![2] = 1]
    /\ propVisited' = {1, 2}
    /\ UNCHANGED <<activeLabel, retainedFloor, ctxState, edge23, copierState,
                   propState, exposedPrivate, overflowDenied, releaseState,
                   releaseFrozenPublic, declassReceipt>>

\* Cut incompatible edge 2 -> 3 because node 3 has clearance 0 and cannot join Private.
CutIncompatibleEdge23 ==
    /\ propState = "Propagating" /\ 2 \in propVisited /\ edge23 = "Active"
    /\ edge23' = "Cut"
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, copierState,
                   propState, propVisited, exposedPrivate, overflowDenied,
                   releaseState, releaseFrozenPublic, declassReceipt>>

\* Commit propagation and expose private bytes ONLY after peer join, edge cut, and copier drain.
CommitPropagation ==
    /\ propState = "Propagating"
    /\ 2 \in propVisited
    /\ edge23 # "Active"
    /\ copierState # "InFlight"
    /\ propState'      = "Committed"
    /\ exposedPrivate' = TRUE
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,
                   copierState, propVisited, overflowDenied, releaseState,
                   releaseFrozenPublic, declassReceipt>>

\* Bounded depth/budget overflow fails closed: propagation denied, no private exposure.
DenyOnOverflow ==
    /\ propState = "Propagating" /\ ~exposedPrivate
    /\ propState'      = "Denied"
    /\ overflowDenied' = TRUE
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,
                   copierState, propVisited, exposedPrivate, releaseState,
                   releaseFrozenPublic, declassReceipt>>

\* Queue an outbound release to public sink (records whether immutable bytes were frozen pre-rise).
QueuePublicRelease ==
    /\ releaseState = "None"
    /\ releaseState'        = "Pending"
    /\ releaseFrozenPublic' = (retainedFloor = 0 /\ ~exposedPrivate)
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,
                   copierState, propState, propVisited, exposedPrivate,
                   overflowDenied, declassReceipt>>

\* Issue explicit declassification receipt after context pop and committed propagation.
IssueDeclassReceipt ==
    /\ ctxState = "Popped" /\ propState = "Committed"
    /\ releaseState = "Pending" /\ ~releaseFrozenPublic /\ ~declassReceipt
    /\ declassReceipt' = TRUE
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,
                   copierState, propState, propVisited, exposedPrivate,
                   overflowDenied, releaseState, releaseFrozenPublic>>

\* Complete public release ONLY if pre-rise frozen public bytes OR explicit declass receipt
\* with all joins, cuts, and async copier acknowledgements settled.
CompletePublicRelease ==
    /\ releaseState = "Pending"
    /\ \/ releaseFrozenPublic
       \/ (declassReceipt /\ propState = "Committed" /\ edge23 # "Active" /\ copierState # "InFlight")
    /\ releaseState' = "Released"
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,
                   copierState, propState, propVisited, exposedPrivate,
                   overflowDenied, releaseFrozenPublic, declassReceipt>>

\* Refuse pending post-rise release when declassification is absent or propagation was denied.
DenyPublicRelease ==
    /\ releaseState = "Pending"
    /\ ~releaseFrozenPublic /\ ~declassReceipt
    /\ (propState = "Denied" \/ (ctxState = "Popped" /\ propState = "Committed"))
    /\ releaseState' = "Denied"
    /\ UNCHANGED <<nodeLabel, activeLabel, retainedFloor, ctxState, edge23,
                   copierState, propState, propVisited, exposedPrivate,
                   overflowDenied, releaseFrozenPublic, declassReceipt>>

Protocol ==
    \/ AddEdge23
    \/ StartAsyncCopier
    \/ DrainAsyncCopier
    \/ EnterChildCtx
    \/ ReadPrivateInChild
    \/ PopChildCtx
    \/ PropagateToPeer
    \/ CutIncompatibleEdge23
    \/ CommitPropagation
    \/ DenyOnOverflow
    \/ QueuePublicRelease
    \/ IssueDeclassReceipt
    \/ CompletePublicRelease
    \/ DenyPublicRelease

Terminal ==
    /\ ctxState = "Popped"
    /\ copierState # "InFlight"
    /\ propState \in {"Idle", "Committed", "Denied"}
    /\ releaseState \in {"Released", "Denied"}

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-12)
TypeOK ==
    /\ \A n \in Nodes : nodeLabel[n] \in 0..1
    /\ activeLabel \in 0..1 /\ retainedFloor \in 0..1
    /\ ctxState \in CtxStates /\ edge23 \in EdgeStates
    /\ copierState \in CopierStates /\ propState \in PropStates
    /\ propVisited \subseteq {1, 2}
    /\ exposedPrivate \in BOOLEAN /\ overflowDenied \in BOOLEAN
    /\ releaseState \in ReleaseStates /\ releaseFrozenPublic \in BOOLEAN
    /\ declassReceipt \in BOOLEAN

InvRetainedFloorMonotone ==
    /\ activeLabel >= retainedFloor
    /\ (retainedFloor = 1 => nodeLabel[1] = 1)
    /\ nodeLabel[3] = 0   \* Clearance-0 node 3 is never forced above its clearance

InvJoinAndCutBeforeExposure ==
    exposedPrivate =>
        /\ nodeLabel[2] = 1
        /\ edge23 # "Active"
        /\ copierState # "InFlight"

InvNoUnackedPublicRelease ==
    (releaseState = "Released" /\ ~releaseFrozenPublic) =>
        /\ declassReceipt
        /\ propState = "Committed"

InvJoinBeforeRelease ==
    (releaseState = "Released" /\ ~releaseFrozenPublic) =>
        /\ nodeLabel[2] = 1
        /\ edge23 # "Active"
        /\ copierState # "InFlight"

InvOverflowFailsClosed ==
    overflowDenied =>
        /\ propState = "Denied"
        /\ ~exposedPrivate
        /\ (releaseState = "Released" => releaseFrozenPublic)

Spec == Init /\ [][Next]_vars
=============================================================================
