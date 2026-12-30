----------------------------- MODULE M4_pager -----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M4 (LAB.10 G1, fos-09ht, fos-a5k7, fos-ivw8,     *)
(* plan §9.7, §9.8 & §29.7).                                               *)
(* Subject: The book of changed pages of a volume and the disk under it    *)
(*          (NUC.09, FOS-INV-16, FOS-INV-31), as docs/spec/write-back.md   *)
(*          has it. What the server has and what is durable are apart.     *)
(* Bounds: One file with one page that can be cut, and its node.           *)
(*         MaxChanges changes: of the page, of page and node under one     *)
(*         number, a cut that takes the page, and one further up that      *)
(*         changes only the node. MaxFailures failed flushes, MaxRestarts  *)
(*         lost servers. Of all changes that the disk may have, only the   *)
(*         oldest is kept, because no rule asks for more.                  *)
(* Invariants:                                                             *)
(*   - Whatever a sync may promise is there after a power cut at any       *)
(*     moment: each change that is older than the oldest debt is durable.  *)
(*   - Halves of a write that come back in any order, an old image, a      *)
(*     flush that began earlier, a flush that failed and an answer for a   *)
(*     lost server are never taken for more than they are.                 *)
(*   - A cut and the page that it takes away are never under way together, *)
(*     and there is always a debt that has the cut.                        *)
(*   - A failure stays until somebody has heard of it.                     *)
(*   - While something is owed, there is a step that brings it forward.    *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover physical block-device behavior beyond fault model: a *)
(*     flush that works makes durable what came before it, and one that    *)
(*     fails says nothing about anything that is not durable yet.          *)
(*   - Room, accounts, the order in which files get their turn, cuts of    *)
(*     several steps and files without a name are not in it.               *)
(*   - That a place has at most one ticket is a rule here and no result.   *)
(*   - A lost server writes nothing any more once its tickets are back.    *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS
    MaxChanges,       \* Changes of the file, a cut is one of them (2)
    MaxFailures,      \* Flushes that fail (1)
    MaxRestarts       \* Servers that are lost (1)

Places == {"Page", "Node"}
Kinds == {"Page", "Both", "Cut", "CutAbove"}

\* The roles of a debt, the oldest first.
Now == 1              \* the flush that is under way covers it
Later == 2            \* the next flush covers it
Out == 3              \* a ticket has its image
Owed == 4             \* nobody writes it yet
Roles == 1..4

VARIABLES
    kinds,            \* Seq(Kinds): the changes so far. The number of a change is its place here
    debt,             \* [Places -> [Roles -> Nat]]: the age of each debt, 0 if there is none
    ticket,           \* [Places -> {"None", "Out", "Arrived"}]: Arrived: the server has the image
    image,            \* [Places -> Nat]: the newest change in the image, until it arrives
    old,              \* [Places -> BOOLEAN]: the answer to this ticket counts for nothing
    pending,          \* 0..2: a cut that waits. 0: none, 1: it takes the page, 2: it is further up
    cut,              \* 0..2: the same for the cut under way
    cutAt,            \* 0..3: the role of the node's debt that has the cut under way
    cutImage,         \* Nat: the change that the page has on the disk once that cut has arrived
    flush,            \* {"None", "Out", "Worked", "Failed", "FailedLater"}
    foreign,          \* BOOLEAN: the flush was for a server that is lost
    restart,          \* {"None", "Now", "Later"}: debts of a lost server come back
    may,              \* [Places -> Nat]: the oldest change that the disk may have after a power cut
    last,             \* [Places -> Nat]: the same after a flush that begins now and works
    after,            \* [Places -> Nat]: the same after the flush under way, if it works. 0 if there is none
    unheard,          \* BOOLEAN: the book knows of a failure that nobody has heard of
    hit,              \* BOOLEAN: the disk has said no to a change that is still there, and nobody
                      \* has heard of it
    failures,         \* 0..MaxFailures
    restarts          \* 0..MaxRestarts

vars == <<kinds, debt, ticket, image, old, pending, cut, cutAt, cutImage, flush, foreign, restart,
          may, last, after, unheard, hit, failures, restarts>>

disk == <<may, last, after>>
errors == <<unheard, hit>>
counts == <<failures, restarts>>
sweeps == <<flush, foreign, restart>>
cuts == <<pending, cut, cutAt, cutImage>>

Nothing == [p \in Places |-> 0]
NoImage == MaxChanges + 1
Min(set) == CHOOSE n \in set : \A other \in set : n <= other
Max(set) == CHOOSE n \in set : \A other \in set : n >= other
Older(a, b) == IF a = 0 THEN b ELSE IF b = 0 THEN a ELSE Min({a, b})

Touches(p) == IF p = "Page" THEN {"Page", "Both", "Cut"} ELSE Kinds \ {"Page"}
Changes(p) == {n \in 1..Len(kinds) : kinds[n] \in Touches(p)}
Newest(p) == Max(Changes(p) \cup {0})
Next1 == Len(kinds) + 1

Void == ticket["Page"] # "None" /\ debt["Page"][Out] = 0
Stopped == flush \in {"Failed", "FailedLater"} \/ restart # "None"
Ages == {debt[p][r] : p \in Places, r \in Roles} \ {0}

\* The disk has said no, and the book has not come to this debt yet.
NotSeenYet(p) == flush = "Failed" /\ debt[p][Now] > 0
SomeNotSeen == \E p \in Places : NotSeenYet(p)
Clean == Ages = {} /\ pending = 0 /\ cut = 0 /\ ticket["Page"] = "None" /\ flush = "None" /\ restart = "None"

Init ==
    /\ kinds    = <<>>
    /\ debt     = [p \in Places |-> [r \in Roles |-> 0]]
    /\ ticket   = [p \in Places |-> "None"]
    /\ image    = [p \in Places |-> 0]
    /\ old      = [p \in Places |-> FALSE]
    /\ pending  = 0
    /\ cut      = 0
    /\ cutAt    = 0
    /\ cutImage = 0
    /\ flush    = "None"
    /\ foreign  = FALSE
    /\ restart  = "None"
    /\ may      = Nothing
    /\ last     = Nothing
    /\ after    = Nothing
    /\ unheard  = FALSE
    /\ hit      = FALSE
    /\ failures = 0
    /\ restarts = 0

\* A debt has the age of its first change.
Begin(places) ==
    [p \in Places |-> [debt[p] EXCEPT ![Owed] = IF p \in places /\ @ = 0 THEN Next1 ELSE @]]

Change(kind, places) ==
    /\ Len(kinds) < MaxChanges
    /\ kinds' = Append(kinds, kind)
    /\ debt'  = Begin(places)
    /\ UNCHANGED <<ticket, image, old, sweeps, disk, errors, counts>>

ChangePage == Change("Page", {"Page"}) /\ UNCHANGED cuts
ChangeBoth == Change("Both", Places) /\ UNCHANGED cuts
CutAbove == Change("CutAbove", {"Node"}) /\ pending' = (IF pending = 0 THEN 2 ELSE pending)
                /\ UNCHANGED <<cut, cutAt, cutImage>>

\* All debts of the page end, and the node takes the oldest age. A ticket keeps its image.
CutPage ==
    /\ Len(kinds) < MaxChanges
    /\ kinds'   = Append(kinds, "Cut")
    /\ LET ages == ({debt["Page"][r] : r \in Roles} \cup {Begin({"Node"})["Node"][Owed]}) \ {0}
       IN debt' = [p \in Places |-> IF p = "Page" THEN [r \in Roles |-> 0]
                                    ELSE [debt[p] EXCEPT ![Owed] = Min(ages)]]
    /\ pending' = 1
    /\ hit'     = (hit /\ (unheard \/ NotSeenYet("Node")))
    /\ UNCHANGED <<ticket, image, old, cut, cutAt, cutImage, sweeps, disk, unheard, counts>>

GoOut(p) ==
    /\ ~Stopped /\ debt[p][Owed] > 0 /\ ticket[p] = "None"
    /\ debt'   = [debt EXCEPT ![p][Out] = debt[p][Owed], ![p][Owed] = 0]
    /\ ticket' = [ticket EXCEPT ![p] = "Out"]
    /\ image'  = [image EXCEPT ![p] = Newest(p)]
    /\ UNCHANGED <<kinds, old, sweeps, disk, errors, counts>>

\* What is behind a cut waits until the cut is durable.
TakePage == pending # 1 /\ cut # 1 /\ GoOut("Page") /\ UNCHANGED cuts

\* A cut goes out alone, and only after all old images of what it takes away.
TakeNode ==
    /\ (pending # 0 => cut = 0 /\ ~Void)
    /\ GoOut("Node")
    /\ IF pending = 0 THEN UNCHANGED cuts
       ELSE /\ pending'  = 0
            /\ cut'      = pending
            /\ cutAt'    = Out
            /\ cutImage' = IF pending = 1 THEN Max({n \in 1..Len(kinds) : kinds[n] = "Cut"}) ELSE 0

\* The server has the image, whatever the answer will be. That of the page may be newer than the ticket.
Arrive(p) ==
    /\ ticket[p] = "Out"
    /\ \E version \in (IF p = "Page" THEN {image[p], Newest(p)} ELSE {image[p]}) :
           LET got == [q \in Places |-> IF q = p THEN version
                                        ELSE IF p = "Node" /\ cutAt = Out /\ cut = 1 THEN cutImage
                                        ELSE NoImage]
           IN /\ may'   = [q \in Places |-> Min({may[q], got[q]})]
              /\ last'  = [q \in Places |-> IF got[q] = NoImage THEN last[q] ELSE got[q]]
              /\ after' = IF flush = "Out" /\ ~foreign THEN [q \in Places |-> Min({after[q], got[q]})] ELSE after
    /\ ticket'   = [ticket EXCEPT ![p] = "Arrived"]
    /\ image'    = [image EXCEPT ![p] = 0]
    /\ cutImage' = IF p = "Node" THEN 0 ELSE cutImage
    /\ UNCHANGED <<kinds, debt, old, pending, cut, cutAt, sweeps, errors, counts>>

TicketIsBack(p) ==
    /\ ticket'   = [ticket EXCEPT ![p] = "None"]
    /\ image'    = [image EXCEPT ![p] = 0]
    /\ old'      = [old EXCEPT ![p] = FALSE]
    /\ cutImage' = IF p = "Node" THEN 0 ELSE cutImage

\* It is written. The next flush covers it, and not the one that is under way.
Settle(p) ==
    /\ ticket[p] = "Arrived" /\ ~old[p] /\ debt[p][Out] > 0
    /\ debt'  = [debt EXCEPT ![p][Later] = Older(debt[p][Later], debt[p][Out]), ![p][Out] = 0]
    /\ cutAt' = IF p = "Node" /\ cutAt = Out THEN Later ELSE cutAt
    /\ TicketIsBack(p)
    /\ UNCHANGED <<kinds, pending, cut, sweeps, disk, errors, counts>>

\* The image of a page that was cut is free.
EndVoid ==
    /\ Void
    /\ TicketIsBack("Page")
    /\ UNCHANGED <<kinds, debt, pending, cut, cutAt, sweeps, disk, errors, counts>>

\* The debt is owed again, or the next one of its place stands for it too. A cut has to be owed again.
FallBack(p, role) ==
    LET hasCut == p = "Node" /\ cutAt = role
        newer  == {r \in Roles : r > role /\ debt[p][r] > 0 /\ (hasCut => r = Owed)}
        to     == IF newer = {} THEN Owed ELSE Min(newer)
    IN /\ debt'    = [debt EXCEPT ![p][to] = Older(debt[p][to], debt[p][role]), ![p][role] = 0]
       /\ pending' = IF ~hasCut THEN pending ELSE IF pending = 1 \/ cut = 1 THEN 1 ELSE 2
       /\ cut'     = IF hasCut THEN 0 ELSE cut
       /\ cutAt'   = IF hasCut THEN 0 ELSE cutAt

\* The write has failed, or nobody has tried it. Some of it may be on the disk all the same.
RefuseWrite(p) ==
    /\ ticket[p] # "None" /\ ~old[p] /\ debt[p][Out] > 0
    /\ FallBack(p, Out)
    /\ TicketIsBack(p)
    /\ \/ unheard' = TRUE /\ hit' = TRUE
       \/ UNCHANGED errors
    /\ UNCHANGED <<kinds, sweeps, disk, counts>>

\* A ticket from before a failed flush or for a lost server. Its answer is not looked at.
ReturnOldTicket(p) ==
    /\ old[p] /\ debt[p][Out] > 0
    /\ FallBack(p, Out)
    /\ TicketIsBack(p)
    /\ UNCHANGED <<kinds, sweeps, disk, errors, counts>>

BeginFlush ==
    /\ flush = "None" /\ ~Stopped
    /\ \E p \in Places : debt[p][Later] > 0
    /\ debt'   = [p \in Places |-> [debt[p] EXCEPT ![Now] = debt[p][Later], ![Later] = 0]]
    /\ cutAt'  = IF cutAt = Later THEN Now ELSE cutAt
    /\ flush'  = "Out"
    /\ after'  = last
    /\ UNCHANGED <<kinds, ticket, image, old, pending, cut, cutImage, foreign, restart, may, last, errors, counts>>

\* What was there before it is durable. What has come since then may be.
FlushWorks ==
    /\ flush = "Out"
    /\ flush'   = IF foreign THEN "None" ELSE "Worked"
    /\ may'     = IF foreign THEN may ELSE after
    /\ foreign' = FALSE
    /\ after'   = Nothing
    /\ UNCHANGED <<kinds, debt, ticket, image, old, cuts, restart, last, errors, counts>>

\* Nobody knows any more what the server has. All of it may be gone, also what came during the flush.
Lose ==
    /\ last'  = may
    /\ old'   = [p \in Places |-> ticket[p] # "None"]

FlushFails ==
    /\ flush = "Out" /\ failures < MaxFailures
    /\ Lose
    /\ flush'    = IF foreign THEN "FailedLater" ELSE "Failed"
    /\ foreign'  = FALSE
    /\ after'    = Nothing
    /\ hit'      = (hit \/ (~foreign /\ \E p \in Places : debt[p][Now] > 0))
    /\ failures' = failures + 1
    /\ UNCHANGED <<kinds, debt, ticket, image, cuts, restart, may, unheard, restarts>>

Durable(p) ==
    /\ flush = "Worked" /\ debt[p][Now] > 0
    /\ debt'  = [debt EXCEPT ![p][Now] = 0]
    /\ cut'   = IF p = "Node" /\ cutAt = Now THEN 0 ELSE cut
    /\ cutAt' = IF p = "Node" /\ cutAt = Now THEN 0 ELSE cutAt
    /\ UNCHANGED <<kinds, ticket, image, old, pending, cutImage, sweeps, disk, errors, counts>>

\* A flush that failed takes back what it covered, and then what was written meanwhile. A lost
\* server does the same, and that is no failure of the file, unless its flush had failed before.
ComeBack(p, role) ==
    /\ debt[p][role] > 0
    /\ \/ flush = (IF role = Now THEN "Failed" ELSE "FailedLater")
       \/ restart = (IF role = Now THEN "Now" ELSE "Later")
    /\ FallBack(p, role)
    /\ unheard' = (unheard \/ (role = Now /\ flush = "Failed"))
    /\ UNCHANGED <<kinds, ticket, image, old, cutImage, sweeps, disk, hit, counts>>

NoneLeft(role) == \A p \in Places : debt[p][role] = 0

EndSweep ==
    /\ \/ /\ flush = "Worked" /\ NoneLeft(Now)
          /\ flush' = "None"
       \/ /\ flush = "Failed" /\ NoneLeft(Now)
          /\ flush' = "FailedLater"
       \/ /\ flush = "FailedLater" /\ NoneLeft(Later)
          /\ flush' = "None"
    /\ UNCHANGED <<kinds, debt, ticket, image, old, cuts, foreign, restart, disk, errors, counts>>

LoseServer ==
    /\ restart = "None" /\ restarts < MaxRestarts
    /\ Lose
    /\ restart'  = "Now"
    /\ foreign'  = (flush = "Out")
    /\ after'    = Nothing
    /\ restarts' = restarts + 1
    /\ UNCHANGED <<kinds, debt, ticket, image, cuts, flush, may, errors, failures>>

EndRestart ==
    /\ \/ restart = "Now" /\ NoneLeft(Now) /\ restart' = "Later"
       \/ restart = "Later" /\ NoneLeft(Later) /\ restart' = "None"
    /\ UNCHANGED <<kinds, debt, ticket, image, old, cuts, flush, foreign, disk, errors, counts>>

\* The next sync of a description that was open hears of it, also if all is durable by then.
TellFailure ==
    /\ unheard
    /\ unheard' = FALSE
    /\ hit'     = SomeNotSeen
    /\ UNCHANGED <<kinds, debt, ticket, image, old, cuts, sweeps, disk, counts>>

\* Steps that bring forward what is owed. No failure, no new change and nobody who asks is needed.
Forward ==
    \/ TakePage
    \/ TakeNode
    \/ \E p \in Places :
           Arrive(p)
        \/ Settle(p)
        \/ ReturnOldTicket(p)
        \/ Durable(p)
        \/ ComeBack(p, Now)
        \/ ComeBack(p, Later)
    \/ EndVoid
    \/ BeginFlush
    \/ FlushWorks
    \/ EndSweep
    \/ EndRestart

Protocol ==
    \/ Forward
    \/ ChangePage
    \/ ChangeBoth
    \/ CutPage
    \/ CutAbove
    \/ \E p \in Places : RefuseWrite(p)
    \/ FlushFails
    \/ LoseServer
    \/ TellFailure

Idle == Clean /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-16, FOS-INV-31)
Versions == 0..MaxChanges

TypeOK ==
    /\ Len(kinds) \in Versions /\ \A n \in 1..Len(kinds) : kinds[n] \in Kinds
    /\ debt \in [Places -> [Roles -> Versions]]
    /\ ticket \in [Places -> {"None", "Out", "Arrived"}]
    /\ image \in [Places -> Versions] /\ old \in [Places -> BOOLEAN]
    /\ pending \in 0..2 /\ cut \in 0..2 /\ cutAt \in 0..3 /\ cutImage \in Versions
    /\ flush \in {"None", "Out", "Worked", "Failed", "FailedLater"} /\ foreign \in BOOLEAN
    /\ restart \in {"None", "Now", "Later"}
    /\ may \in [Places -> Versions] /\ last \in [Places -> Versions] /\ after \in [Places -> Versions]
    /\ \A p \in Places : may[p] <= last[p]
    /\ unheard \in BOOLEAN /\ hit \in BOOLEAN
    /\ failures \in 0..MaxFailures /\ restarts \in 0..MaxRestarts

\* A sync is over when no debt is as old as its cut-off. So every change before the oldest debt has
\* been promised to somebody, and has to be there whatever the disk has lost.
Oldest == IF Ages = {} THEN MaxChanges + 1 ELSE Min(Ages)

InvNoFalseSync ==
    \A p \in Places : \A n \in Changes(p) : n < Oldest => may[p] >= n

InvCutAlone == cut = 1 => ticket["Page"] = "None"

InvCutIsOwed ==
    /\ (pending # 0 => debt["Node"][Owed] > 0)
    /\ (cut # 0) = (cutAt # 0)
    /\ (cutAt # 0 => debt["Node"][cutAt] > 0)

InvFailureStays == hit => unheard \/ SomeNotSeen

InvGoesOn == Clean \/ ENABLED Forward

Spec == Init /\ [][Next]_vars
=============================================================================
