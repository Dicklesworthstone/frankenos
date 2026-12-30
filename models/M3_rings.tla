----------------------------- MODULE M3_rings -----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M3 (LAB.10 G1, fos-5j7e, fos-9qmnm, plan §10.3,  *)
(* §10.4 & §29.7).                                                         *)
(* Subject: A completion ring and the channel call that it works for       *)
(*          (NUC.07, NUC.08, FOS-INV-28), as docs/spec/rings.md has it.    *)
(* Bounds: One ring with 4 or 5 places for records. Three operations:      *)
(*         operation 0 gives several records (multishot) and uses one      *)
(*         receive buffer, 1 and 2 are linked and give one record each.    *)
(*         MaxCredits events. One owner, one poller, one adopted call.     *)
(*         The owner sleeps until one record is there.                     *)
(* Invariants:                                                             *)
(*   - Neither the owner nor the poller sleeps past what it waits for.     *)
(*   - One last record per operation, and each event that was taken has    *)
(*     its record, also if a cancellation comes in between.                *)
(*   - Records have no hole before them, whichever operation ends first.   *)
(*   - Each last record has its place. Operations that never end leave one *)
(*     for the next event and one for a control entry.                     *)
(*   - A chain is taken as a whole. What is linked starts only after Ok,   *)
(*     and otherwise ends together with the one before it.                 *)
(*   - A cancellation reaches each operation, also behind a blocked entry  *)
(*     and beside an owner that reads nothing.                             *)
(*   - A delivered buffer is not used before it was given back.            *)
(*   - The end of the call is its only answer, and nothing is taken for    *)
(*     its activation after that. A closed ring has no operation left, and *)
(*     nobody waits for the owner to read.                                 *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover latency, throughput, or hardware cache lines.        *)
(*   - Steps are interleaved, so the barriers between an index and a flag  *)
(*     are not checked here. The weak-memory lane has to do that.          *)
(*   - Timer pairs, malformed chains, several buffers, a source that holds *)
(*     memory and a wait for more than one record are not in it.           *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    Sizes,            \* The numbers of places that a ring can have (e.g. {4, 5})
    MaxCredits        \* Events that operation 0 may have in all (e.g. 2)

Ops == {0, 1, 2}
Stages == {"Free", "Queued", "Linked", "Resting", "Acting", "Over"}
Records == 1..(MaxCredits + 3)

VARIABLES
    places,           \* Sizes: places for records of this ring
    stage,            \* [Ops -> Stages]: queued; taken and linked, resting or acting; over
    asked,            \* [Ops -> BOOLEAN]: a cancellation was noted, it cannot end the operation yet
    ends,             \* [Ops -> 0..2]: last records of each operation
    okay,             \* BOOLEAN: operation 1 has ended with Ok
    events,           \* Nat: records of operation 0 before its last
    taken,            \* Nat: events that its source has taken
    credits,          \* 0..MaxCredits: events that operation 0 may still have
    cqTail,           \* Nat: records that were written
    cqHead,           \* Nat: records that the owner has read
    written,          \* SUBSET Records: the indexes that have a record
    buffer,           \* {"Kernel", "Owner"}: who may use the receive buffer
    reader,           \* BOOLEAN: the owner has the event in it, and has not given it back
    owner,            \* {"Runs", "Arms", "Sleeps"}: Arms has said that it wants to sleep
    poller,           \* {"Runs", "Flags", "Rests"}: Flags shows NEED_ENTER and has to look again
    owesLook,         \* BOOLEAN: the owner has moved an index and not looked at the flag yet
    call,             \* {"Adopted", "Over"}: the call that the poller's activation belongs to
    answers,          \* 0..2: results that the caller has got
    stale,            \* BOOLEAN: an entry was taken after the call was over
    stopped,          \* BOOLEAN: the ring takes nothing new
    closed            \* BOOLEAN: its pages can go

vars == <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written, buffer,
          reader, owner, poller, owesLook, call, answers, stale, stopped, closed>>

Live(op) == stage[op] \in {"Linked", "Resting", "Acting"}
Unread == cqTail - cqHead
Promised == Cardinality({op \in Ops : Live(op)})
Kept == IF stage[0] = "Acting" THEN 1 ELSE 0
Used == Unread + Promised + Kept

\* The unit that begins with operation op: 0 alone, or the chain of 1 and 2.
Width(op) == IF op = 0 THEN 1 ELSE 2

\* While operation 0 lives, one place stays free for its next event and one for a control entry.
Fits(op) ==
    IF op = 0 \/ Live(0)
    THEN Used + Width(op) <= places - 1 /\ Promised + Width(op) <= places - 2
    ELSE Used + Width(op) <= places

\* Entries are written and taken in the order of their positions.
IsHead(op) == stage[op] = "Queued" /\ \A before \in Ops : before < op => stage[before] # "Queued"
HeadFits == ~stopped /\ \E op \in Ops : IsHead(op) /\ Fits(op)

Init ==
    /\ places \in Sizes
    /\ stage    = [op \in Ops |-> "Free"]
    /\ asked    = [op \in Ops |-> FALSE]
    /\ ends     = [op \in Ops |-> 0]
    /\ okay     = FALSE
    /\ events   = 0
    /\ taken    = 0
    /\ credits  = 1
    /\ cqTail   = 0
    /\ cqHead   = 0
    /\ written  = {}
    /\ buffer   = "Kernel"
    /\ reader   = FALSE
    /\ owner    = "Runs"
    /\ poller   = "Runs"
    /\ owesLook = FALSE
    /\ call     = "Adopted"
    /\ answers  = 0
    /\ stale    = FALSE
    /\ stopped  = FALSE
    /\ closed   = FALSE

OwnerActs == ~closed /\ owner = "Runs" /\ ~owesLook

\* The indexes that n new records get, for operation op. They are given out when the records are written.
NewIndexes(op, n) == (cqTail + 1)..(cqTail + n)

\* Writes n records under the lock of the ring and wakes an owner that sleeps.
WriteRecords(op, n) ==
    /\ written' = written \cup NewIndexes(op, n)
    /\ cqTail'  = cqTail + n
    /\ owner'   = IF n > 0 /\ owner = "Sleeps" THEN "Runs" ELSE owner

\* After each step of the kernel: a poller that rests is woken if its entry fits now.
GoOn == poller' = IF poller = "Rests" /\ HeadFits' THEN "Runs" ELSE poller

\* The owner writes the next unit and moves sq_tail behind it, once for a chain.
Write(unit) ==
    /\ OwnerActs /\ ~stopped
    /\ \A op \in unit : stage[op] = "Free"
    /\ stage'    = [op \in Ops |-> IF op \in unit THEN "Queued" ELSE stage[op]]
    /\ owesLook' = TRUE
    /\ UNCHANGED <<places, asked, ends, okay, events, taken, credits, cqTail, cqHead, written, buffer,
                   reader, owner, poller, call, answers, stale, stopped, closed>>

WriteEntry == stage[0] = "Free" /\ Write({0})
WriteChain == stage[0] # "Free" /\ Write({1, 2})

\* After sq_tail or cq_head has moved, the owner reads the flags. If one shows, it calls.
LookAtFlag ==
    /\ owesLook
    /\ owesLook' = FALSE
    /\ poller'   = "Runs"
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   buffer, reader, owner, call, answers, stale, stopped, closed>>

\* The poller shows the flag. What it has seen before may be old.
PollerShowsFlag ==
    /\ ~stopped /\ poller = "Runs"
    /\ poller' = "Flags"
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   buffer, reader, owner, owesLook, call, answers, stale, stopped, closed>>

PollerLooksAgain ==
    /\ poller = "Flags"
    /\ poller' = IF HeadFits THEN "Runs" ELSE "Rests"
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   buffer, reader, owner, owesLook, call, answers, stale, stopped, closed>>

\* A unit gets the places of all its last records at once. Whoever was cancelled in the queue ends in
\* this step, and takes along what is linked to it.
Take(op, unit, ended) ==
    /\ ~stopped /\ poller = "Runs" /\ IsHead(op) /\ Fits(op)
    /\ stage' = [o \in Ops |-> IF o \notin unit THEN stage[o]
                               ELSE IF o \in ended THEN "Over"
                               ELSE IF o = 2 THEN "Linked" ELSE "Resting"]
    /\ asked' = [o \in Ops |-> IF o \in unit THEN FALSE ELSE asked[o]]
    /\ ends'  = [o \in Ops |-> IF o \in ended THEN ends[o] + 1 ELSE ends[o]]
    /\ WriteRecords(op, Cardinality(ended))
    /\ stale' = (stale \/ call = "Over")
    /\ UNCHANGED <<places, okay, events, taken, credits, cqHead, buffer, reader, poller, owesLook,
                   call, answers, stopped, closed>>

TakeEntry == IsHead(0) /\ Take(0, {0}, IF asked[0] THEN {0} ELSE {})
TakeChain == IsHead(1) /\ Take(1, {1, 2}, IF asked[1] THEN {1, 2} ELSE IF asked[2] THEN {2} ELSE {})

\* The source of operation 0 may take an event: it has a credit, a place and a buffer.
BeginEvent ==
    /\ ~stopped /\ stage[0] = "Resting"
    /\ credits > 0
    /\ Used + 1 <= places - 1
    /\ buffer = "Kernel"
    /\ stage'   = [stage EXCEPT ![0] = "Acting"]
    /\ credits' = credits - 1
    /\ taken'   = taken + 1
    /\ UNCHANGED <<places, asked, ends, okay, events, cqTail, cqHead, written, buffer, reader, owner,
                   poller, owesLook, call, answers, stale, stopped, closed>>

\* The event gets its record. If a cancellation came in between, the last record is right behind it.
PublishEvent ==
    /\ stage[0] = "Acting"
    /\ stage'  = [stage EXCEPT ![0] = IF asked[0] THEN "Over" ELSE "Resting"]
    /\ asked'  = [asked EXCEPT ![0] = FALSE]
    /\ ends'   = [ends EXCEPT ![0] = IF asked[0] THEN @ + 1 ELSE @]
    /\ events' = events + 1
    /\ buffer' = "Owner"
    /\ reader' = TRUE
    /\ WriteRecords(0, IF asked[0] THEN 2 ELSE 1)
    /\ UNCHANGED <<places, okay, taken, credits, cqHead, owesLook, call, answers, stale, stopped,
                   closed>>
    /\ GoOn

\* There was no event. The credit, the place and the buffer are free again.
NoEvent ==
    /\ stage[0] = "Acting"
    /\ stage'   = [stage EXCEPT ![0] = IF asked[0] THEN "Over" ELSE "Resting"]
    /\ asked'   = [asked EXCEPT ![0] = FALSE]
    /\ ends'    = [ends EXCEPT ![0] = IF asked[0] THEN @ + 1 ELSE @]
    /\ credits' = credits + 1
    /\ taken'   = taken - 1
    /\ WriteRecords(0, IF asked[0] THEN 1 ELSE 0)
    /\ UNCHANGED <<places, okay, events, cqHead, buffer, reader, owesLook, call, answers, stale,
                   stopped, closed>>
    /\ GoOn

\* What waits for operation op to end.
Follower(op) == IF op = 1 /\ stage[2] = "Linked" THEN {2} ELSE {}

\* The operations of `ended` are over, and each gets its last record, in the place that it got when it
\* was taken. The ones of `started` begin.
EndOperation(op, ok, ended, started) ==
    /\ stage' = [o \in Ops |-> IF o \in ended THEN "Over"
                               ELSE IF o \in started THEN "Resting" ELSE stage[o]]
    /\ ends'  = [o \in Ops |-> IF o \in ended THEN ends[o] + 1 ELSE ends[o]]
    /\ okay'  = IF op = 1 THEN ok ELSE okay
    /\ WriteRecords(op, Cardinality(ended))
    /\ UNCHANGED <<places, asked, events, taken, credits, cqHead, buffer, reader, owesLook, call,
                   answers, stale, stopped, closed>>
    /\ GoOn

FinishOk(op) == stage[op] = "Resting" /\ EndOperation(op, TRUE, {op}, Follower(op))
FinishErr(op) == stage[op] = "Resting" /\ EndOperation(op, FALSE, {op} \cup Follower(op), {})

\* ring_control, a deadline or the end of the ring. It needs no entry, no place and no owner that reads.
Cancel(op) ==
    /\ ~closed /\ ~asked[op]
    /\ \/ /\ stage[op] \in {"Linked", "Resting"}
          /\ EndOperation(op, FALSE, {op} \cup Follower(op), {})
       \/ /\ stage[op] = "Acting" \/ (stage[op] = "Queued" /\ ~stopped)
          /\ asked' = [asked EXCEPT ![op] = TRUE]
          /\ UNCHANGED <<places, stage, ends, okay, events, taken, credits, cqTail, cqHead, written,
                         buffer, reader, owner, poller, owesLook, call, answers, stale, stopped,
                         closed>>

\* The name of an operation that is over changes nothing.
RefuseLateCancel(op) ==
    /\ ~closed /\ stage[op] = "Over"
    /\ ends' = ends
    /\ UNCHANGED <<places, stage, asked, okay, events, taken, credits, cqTail, cqHead, written,
                   buffer, reader, owner, poller, owesLook, call, answers, stale, stopped, closed>>

AddCredit ==
    /\ ~stopped /\ stage[0] \in {"Queued", "Resting", "Acting"}
    /\ credits + taken < MaxCredits
    /\ credits' = credits + 1
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, cqTail, cqHead, written, buffer,
                   reader, owner, poller, owesLook, call, answers, stale, stopped, closed>>

\* The owner says that it wants to sleep, looks again, and only then sleeps.
ArmWait ==
    /\ OwnerActs /\ ~stopped
    /\ owner' = "Arms"
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   buffer, reader, poller, owesLook, call, answers, stale, stopped, closed>>

LookBeforeSleep ==
    /\ owner = "Arms"
    /\ owner' = IF Unread > 0 THEN "Runs" ELSE "Sleeps"
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   buffer, reader, poller, owesLook, call, answers, stale, stopped, closed>>

ReadRecord ==
    /\ OwnerActs /\ Unread > 0
    /\ cqHead'   = cqHead + 1
    /\ owesLook' = ~stopped
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, written, buffer,
                   reader, owner, poller, call, answers, stale, stopped, closed>>

ReturnBuffer ==
    /\ OwnerActs /\ reader
    /\ reader' = FALSE
    /\ buffer' = "Kernel"
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   owner, poller, owesLook, call, answers, stale, stopped, closed>>

\* A second return with the generation of an earlier event changes nothing.
RefuseOldReturn ==
    /\ OwnerActs /\ events >= (IF reader THEN 2 ELSE 1)
    /\ buffer' = buffer
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   reader, owner, poller, owesLook, call, answers, stale, stopped, closed>>

\* From now on nothing is taken and no event begins. Whoever sleeps is woken.
Stop ==
    /\ stopped'  = TRUE
    /\ owner'    = "Runs"
    /\ poller'   = "Runs"
    /\ owesLook' = FALSE
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   buffer, reader, stale, closed>>

\* The answer or the time limit, whichever is first. The same step stops the ring of the activation.
EndCall ==
    /\ ~closed /\ call = "Adopted"
    /\ call'    = "Over"
    /\ answers' = answers + 1
    /\ Stop

\* The token of a call that is over gives no second result.
RefuseLateAnswer ==
    /\ ~closed /\ call = "Over"
    /\ answers' = answers
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   buffer, reader, owner, poller, owesLook, call, stale, stopped, closed>>

StopRing ==
    /\ ~stopped
    /\ Stop
    /\ UNCHANGED <<call, answers>>

\* Nobody waits for the owner to read or to give the buffer back.
CloseRing ==
    /\ stopped /\ ~closed
    /\ \A op \in Ops : ~Live(op)
    /\ closed' = TRUE
    /\ UNCHANGED <<places, stage, asked, ends, okay, events, taken, credits, cqTail, cqHead, written,
                   buffer, reader, owner, poller, owesLook, call, answers, stale, stopped>>

Protocol ==
    \/ \E op \in Ops :
           FinishOk(op)
        \/ FinishErr(op)
        \/ Cancel(op)
        \/ RefuseLateCancel(op)
    \/ WriteEntry
    \/ WriteChain
    \/ LookAtFlag
    \/ PollerShowsFlag
    \/ PollerLooksAgain
    \/ TakeEntry
    \/ TakeChain
    \/ BeginEvent
    \/ PublishEvent
    \/ NoEvent
    \/ AddCredit
    \/ ArmWait
    \/ LookBeforeSleep
    \/ ReadRecord
    \/ ReturnBuffer
    \/ RefuseOldReturn
    \/ EndCall
    \/ RefuseLateAnswer
    \/ StopRing
    \/ CloseRing

Idle == closed /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-28)
TypeOK ==
    /\ places \in Sizes
    /\ stage \in [Ops -> Stages] /\ asked \in [Ops -> BOOLEAN] /\ ends \in [Ops -> 0..2]
    /\ okay \in BOOLEAN
    /\ events \in 0..MaxCredits /\ taken \in 0..MaxCredits /\ credits \in 0..MaxCredits
    /\ cqTail \in 0..(MaxCredits + 3) /\ cqHead \in 0..cqTail /\ written \subseteq Records
    /\ buffer \in {"Kernel", "Owner"} /\ reader \in BOOLEAN
    /\ owner \in {"Runs", "Arms", "Sleeps"} /\ poller \in {"Runs", "Flags", "Rests"}
    /\ owesLook \in BOOLEAN /\ call \in {"Adopted", "Over"} /\ answers \in 0..2
    /\ stale \in BOOLEAN /\ stopped \in BOOLEAN /\ closed \in BOOLEAN

InvNoLostWake == ~(owner = "Sleeps" /\ (Unread > 0 \/ stopped))

InvSingleTerminalReply == \A op \in Ops : ends[op] = (IF stage[op] = "Over" THEN 1 ELSE 0)

InvNoCompletionAfterClose == closed => \A op \in Ops : ~Live(op)

InvBufferReturnBeforeReuse ==
    /\ (stage[0] = "Acting" => buffer = "Kernel")
    /\ (reader => buffer = "Owner")

InvNoHole == written = 1..cqTail /\ cqTail = ends[0] + ends[1] + ends[2] + events

InvRoom == Used <= places /\ (Live(0) => Promised <= places - 2)

InvPollerSeesEntries == (poller = "Rests" /\ HeadFits) => owesLook

InvTakenEventHasRecord == taken = events + Kept

InvUnitWhole == \A name \in {"Free", "Queued"} : (stage[1] = name) = (stage[2] = name)

InvLinkFollowsOk ==
    /\ (stage[2] = "Linked" => Live(1))
    /\ (stage[2] = "Resting" => stage[1] = "Over" /\ okay)

InvCancelReaches ==
    \A op \in Ops :
        (~closed /\ ~asked[op] /\ (Live(op) \/ (stage[op] = "Queued" /\ ~stopped))) => ENABLED Cancel(op)

InvNoStaleActivation == ~stale

InvOneAnswer == answers = (IF call = "Over" THEN 1 ELSE 0)

Spec == Init /\ [][Next]_vars
=============================================================================
