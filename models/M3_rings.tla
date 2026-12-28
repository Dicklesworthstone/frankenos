----------------------------- MODULE M3_rings -----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M3 (LAB.10 G1, fos-5j7e, plan §10.3 & §29.7).    *)
(* Subject: Completion rings and channel calls (NUC.07, NUC.08, FOS-INV-28)*)
(* Bounds: Two ring operations (Ops = {0, 1}), MaxCredit = 2, activation   *)
(*         fence & park/kick race, ring_control cancel under saturation,   *)
(*         late-cancel refusal, explicit generation-checked receive buffer *)
(*         return before reuse, and ring close fencing.                    *)
(* Invariants:                                                             *)
(*   - No lost wake-up across park/kick activation fences.                 *)
(*   - Exactly one terminal result per operation ID (publish vs cancel     *)
(*     race; late cancel never emits a second terminal CQE).               *)
(*   - No completion delivered after ring close.                           *)
(*   - Delivered receive buffer never reused before matching-gen return.   *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover latency, throughput, or hardware cache lines.        *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    MaxCredit         \* Bounded ring credit depth (e.g. 2)

Ops == {0, 1}
OpStates == {"Free", "Submitted", "Completed", "Cancelled"}
BufStates == {"KernelFree", "DeliveredToUser", "Returned"}

VARIABLES
    closed,           \* BOOLEAN: ring/channel closed
    publishedAtClose, \* Nat: cqPublished snapshot captured when ring closed
    parked,           \* BOOLEAN: consumer currently parked
    armedFence,       \* BOOLEAN: activation fence armed before park
    wakePending,      \* BOOLEAN: kick / wake notification pending
    cqPublished,      \* Nat: monotonically published terminal completions
    cqConsumed,       \* Nat: monotonically consumed terminal completions
    opState,          \* [Ops -> OpStates]: per-operation lifecycle
    termCount,        \* [Ops -> 0..2]: terminal CQE count emitted per op
    lateCancelDone,   \* [Ops -> BOOLEAN]: late ring_control cancel refused
    bufState,         \* BufStates: receive buffer ownership across op 0 delivery
    bufGen,           \* 1..2: receive buffer generation
    bufReused         \* BOOLEAN: kernel reused receive buffer for next delivery

vars == <<closed, publishedAtClose, parked, armedFence, wakePending,
          cqPublished, cqConsumed, opState, termCount, lateCancelDone,
          bufState, bufGen, bufReused>>

Init ==
    /\ closed           = FALSE
    /\ publishedAtClose = 0
    /\ parked           = FALSE
    /\ armedFence       = FALSE
    /\ wakePending      = FALSE
    /\ cqPublished      = 0
    /\ cqConsumed       = 0
    /\ opState          = [op \in Ops |-> "Free"]
    /\ termCount        = [op \in Ops |-> 0]
    /\ lateCancelDone   = [op \in Ops |-> FALSE]
    /\ bufState         = "KernelFree"
    /\ bufGen           = 1
    /\ bufReused        = FALSE

\* Submit operation op onto the ring (reserves terminal completion credit).
SubmitOp(op) ==
    /\ op \in Ops /\ ~closed /\ opState[op] = "Free"
    /\ opState' = [opState EXCEPT ![op] = "Submitted"]
    /\ UNCHANGED <<closed, publishedAtClose, parked, armedFence, wakePending,
                   cqPublished, cqConsumed, termCount, lateCancelDone,
                   bufState, bufGen, bufReused>>

\* Consumer arms activation fence prior to checking queue and parking.
ArmFence ==
    /\ ~closed /\ ~parked /\ ~armedFence
    /\ armedFence' = TRUE
    /\ UNCHANGED <<closed, publishedAtClose, parked, wakePending, cqPublished,
                   cqConsumed, opState, termCount, lateCancelDone,
                   bufState, bufGen, bufReused>>

\* Publisher commits terminal completion for op; op 0 transfers receive buffer to user.
PublishCompletion(op) ==
    /\ op \in Ops /\ ~closed /\ opState[op] = "Submitted"
    /\ cqPublished < MaxCredit
    /\ (op = 0 => bufState = "KernelFree")
    /\ opState'     = [opState EXCEPT ![op] = "Completed"]
    /\ termCount'   = [termCount EXCEPT ![op] = @ + 1]
    /\ cqPublished' = cqPublished + 1
    /\ wakePending' = IF armedFence \/ parked THEN TRUE ELSE wakePending
    /\ bufState'    = IF op = 0 THEN "DeliveredToUser" ELSE bufState
    /\ UNCHANGED <<closed, publishedAtClose, parked, armedFence, cqConsumed,
                   lateCancelDone, bufGen, bufReused>>

\* Owner-only ring_control CANCEL races with PublishCompletion without needing SQ space.
ControlCancelOp(op) ==
    /\ op \in Ops /\ ~closed /\ opState[op] = "Submitted"
    /\ cqPublished < MaxCredit
    /\ opState'        = [opState EXCEPT ![op] = "Cancelled"]
    /\ termCount'      = [termCount EXCEPT ![op] = @ + 1]
    /\ cqPublished'    = cqPublished + 1
    /\ wakePending'    = IF armedFence \/ parked THEN TRUE ELSE wakePending
    /\ lateCancelDone' = [lateCancelDone EXCEPT ![op] = TRUE]
    /\ UNCHANGED <<closed, publishedAtClose, parked, armedFence, cqConsumed,
                   bufState, bufGen, bufReused>>

\* Late ring_control CANCEL targeting an already-terminated op is refused with NO second CQE.
RefuseLateCancel(op) ==
    /\ op \in Ops /\ ~closed
    /\ opState[op] \in {"Completed", "Cancelled"}
    /\ ~lateCancelDone[op]
    /\ lateCancelDone' = [lateCancelDone EXCEPT ![op] = TRUE]
    /\ UNCHANGED <<closed, publishedAtClose, parked, armedFence, wakePending,
                   cqPublished, cqConsumed, opState, termCount,
                   bufState, bufGen, bufReused>>

\* Consumer rechecks after fence: aborts park if completion or wake pending, else parks.
ParkAfterFence ==
    /\ ~closed /\ armedFence /\ ~parked
    /\ IF cqPublished > cqConsumed \/ wakePending
       THEN /\ armedFence'  = FALSE
            /\ wakePending' = FALSE
            /\ UNCHANGED parked
       ELSE /\ parked'      = TRUE
            /\ armedFence'  = FALSE
            /\ UNCHANGED wakePending
    /\ UNCHANGED <<closed, publishedAtClose, cqPublished, cqConsumed, opState,
                   termCount, lateCancelDone, bufState, bufGen, bufReused>>

\* Consumer wakes and consumes one published CQE (does NOT implicitly return receive buffer!).
WakeAndConsume ==
    /\ cqConsumed < cqPublished
    /\ cqConsumed'  = cqConsumed + 1
    /\ parked'      = FALSE
    /\ wakePending' = FALSE
    /\ UNCHANGED <<closed, publishedAtClose, armedFence, cqPublished, opState,
                   termCount, lateCancelDone, bufState, bufGen, bufReused>>

\* Explicit user return of delivered receive buffer advances generation to 2.
ReturnBuffer ==
    /\ bufState = "DeliveredToUser" /\ cqConsumed > 0
    /\ bufState' = "Returned"
    /\ bufGen'   = 2
    /\ UNCHANGED <<closed, publishedAtClose, parked, armedFence, wakePending,
                   cqPublished, cqConsumed, opState, termCount, lateCancelDone,
                   bufReused>>

\* Kernel reuses receive buffer ONLY after explicit matching-generation return.
ReuseReturnedBuffer ==
    /\ ~closed /\ bufState = "Returned" /\ bufGen = 2 /\ ~bufReused
    /\ bufReused' = TRUE
    /\ UNCHANGED <<closed, publishedAtClose, parked, armedFence, wakePending,
                   cqPublished, cqConsumed, opState, termCount, lateCancelDone,
                   bufState, bufGen>>

\* Close ring once all operations terminated, all CQEs consumed, and no buffer stranded in user.
CloseRing ==
    /\ ~closed
    /\ \A op \in Ops : opState[op] \in {"Completed", "Cancelled"}
    /\ cqPublished = cqConsumed
    /\ bufState # "DeliveredToUser"
    /\ closed'           = TRUE
    /\ publishedAtClose' = cqPublished
    /\ parked'           = FALSE
    /\ armedFence'       = FALSE
    /\ UNCHANGED <<wakePending, cqPublished, cqConsumed, opState, termCount,
                   lateCancelDone, bufState, bufGen, bufReused>>

Protocol ==
    \/ \E op \in Ops :
           SubmitOp(op)
        \/ PublishCompletion(op)
        \/ ControlCancelOp(op)
        \/ RefuseLateCancel(op)
    \/ ArmFence
    \/ ParkAfterFence
    \/ WakeAndConsume
    \/ ReturnBuffer
    \/ ReuseReturnedBuffer
    \/ CloseRing

Terminal ==
    /\ closed
    /\ cqPublished = cqConsumed
    /\ \A op \in Ops : opState[op] \in {"Completed", "Cancelled"}
    /\ bufState # "DeliveredToUser"

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-28)
TypeOK ==
    /\ closed \in BOOLEAN /\ publishedAtClose \in 0..MaxCredit
    /\ parked \in BOOLEAN /\ armedFence \in BOOLEAN /\ wakePending \in BOOLEAN
    /\ cqPublished \in 0..MaxCredit /\ cqConsumed \in 0..MaxCredit
    /\ \A op \in Ops :
           opState[op] \in OpStates
        /\ termCount[op] \in 0..2
        /\ lateCancelDone[op] \in BOOLEAN
    /\ bufState \in BufStates /\ bufGen \in 1..2 /\ bufReused \in BOOLEAN

InvNoLostWake == ~(parked /\ cqPublished > cqConsumed /\ ~wakePending)

InvSingleTerminalReply ==
    /\ \A op \in Ops :
           termCount[op] <= 1
        /\ (opState[op] \in {"Completed", "Cancelled"} => termCount[op] = 1)
    /\ cqPublished = termCount[0] + termCount[1]
    /\ cqConsumed <= cqPublished

InvNoCompletionAfterClose ==
    closed =>
        /\ cqPublished = publishedAtClose
        /\ cqPublished = cqConsumed
        /\ \A op \in Ops : opState[op] # "Submitted"

InvBufferReturnBeforeReuse ==
    /\ (bufReused => (bufState = "Returned" /\ bufGen = 2))
    /\ (closed => bufState # "DeliveredToUser")

Spec == Init /\ [][Next]_vars
=============================================================================
