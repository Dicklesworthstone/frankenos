----------------------------- MODULE M3_rings -----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M3 (LAB.10 G1, fos-5j7e, plan §10.3 & §29.7).    *)
(* Subject: Completion rings and channel calls (NUC.07, NUC.08).           *)
(* Invariants:                                                             *)
(*   - Ordered credited progress and publisher serialization.              *)
(*   - Exactly one terminal result per reply token (no double consumption).*)
(*   - No completion delivered after ring/channel close.                   *)
(*   - No lost wake-up across park/kick activation fences.                 *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover latency, throughput, or hardware cache lines.        *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    Slots,            \* Finite ring slot indices, e.g. 0..1
    MaxCredit         \* Bounded ring credit depth

VARIABLES
    closed,           \* BOOLEAN: ring/channel closed
    parked,           \* BOOLEAN: consumer currently parked
    armedFence,       \* BOOLEAN: activation fence armed before park
    wakePending,      \* BOOLEAN: kick / wake notification pending
    published,        \* Nat: monotonically published completions
    consumed,         \* Nat: monotonically consumed completions
    replyConsumed,    \* Nat: terminal consumptions of active reply token
    lostWake          \* BOOLEAN: parked with unread published completion & no wake

vars == <<closed, parked, armedFence, wakePending, published, consumed, replyConsumed, lostWake>>

Init ==
    /\ closed = FALSE
    /\ parked = FALSE
    /\ armedFence = FALSE
    /\ wakePending = FALSE
    /\ published = 0
    /\ consumed = 0
    /\ replyConsumed = 0
    /\ lostWake = FALSE

ArmFence ==
    /\ ~closed /\ ~parked /\ ~armedFence
    /\ armedFence' = TRUE
    /\ UNCHANGED <<closed, parked, wakePending, published, consumed, replyConsumed, lostWake>>

PublishCompletion ==
    /\ ~closed /\ published < MaxCredit
    /\ published' = published + 1
    /\ wakePending' = IF armedFence \/ parked THEN TRUE ELSE wakePending
    /\ UNCHANGED <<closed, parked, armedFence, consumed, replyConsumed, lostWake>>

ParkAfterFence ==
    /\ ~closed /\ armedFence /\ ~parked
    /\ IF published > consumed \/ wakePending
       THEN /\ armedFence' = FALSE
            /\ wakePending' = FALSE
            /\ UNCHANGED <<parked, lostWake>>
       ELSE /\ parked' = TRUE
            /\ armedFence' = FALSE
            /\ UNCHANGED <<wakePending, lostWake>>
    /\ UNCHANGED <<closed, published, consumed, replyConsumed>>

WakeAndConsume ==
    /\ consumed < published
    /\ replyConsumed < published
    /\ consumed' = consumed + 1
    /\ replyConsumed' = replyConsumed + 1
    /\ parked' = FALSE
    /\ wakePending' = FALSE
    /\ UNCHANGED <<closed, armedFence, published, lostWake>>

CloseRing ==
    /\ ~closed /\ published = consumed
    /\ closed' = TRUE
    /\ parked' = FALSE
    /\ armedFence' = FALSE
    /\ UNCHANGED <<wakePending, published, consumed, replyConsumed, lostWake>>

Next == ArmFence \/ PublishCompletion \/ ParkAfterFence \/ WakeAndConsume \/ CloseRing

InvNoLostWake == ~lostWake /\ ~(parked /\ published > consumed /\ ~wakePending)
InvSingleTerminalReply == replyConsumed = consumed /\ consumed <= published
InvNoCompletionAfterClose == closed => (published = consumed)

Spec == Init /\ [][Next]_vars
=============================================================================
