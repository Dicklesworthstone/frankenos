----------------------------- MODULE M4_pager -----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M4 (LAB.10 G1, fos-09ht, plan §9.8 & §29.7).     *)
(* Subject: Pager epochs and write-back (NUC.09, FOS-INV-16, FOS-INV-31).  *)
(* Bounds: Split subranges (1, 2), in-flight overwrite/redirty (gen 1->2), *)
(*         truncation fencing range 2, explicit stale-reply arrival and    *)
(*         rejection across epoch restart (1..MaxEpoch), out-of-order      *)
(*         completions, sticky write-back errors, and staged>=visible>=dur.*)
(* Invariants:                                                             *)
(*   - Complete prefix coverage at each durable synchronization cutoff.    *)
(*   - Out-of-order completion (range 2 before range 1) NEVER advances     *)
(*     syncedPrefix across an unresolved hole.                             *)
(*   - Stale replies from old epochs or truncated ranges NEVER advance     *)
(*     visible/durable state or clear dirty.                               *)
(*   - Redirty/overwrite invalidates clean certification until flushed.    *)
(*   - Sticky errors prevent false clean state; staged >= visible >= dur.  *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover physical block-device behavior beyond fault model.   *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    MaxWrites,        \* Number of split subranges (2)
    MaxEpoch          \* Bounded pager generation ceiling (2)

Ranges == 1..MaxWrites

VARIABLES
    epoch,            \* Current pager generation epoch (1..MaxEpoch)
    stagedGen,        \* [Ranges -> 1..2]: latest staged generation per subrange
    ticketEpoch,      \* [Ranges -> 0..MaxEpoch]: epoch of in-flight write-back ticket (0=none)
    ticketGen,        \* [Ranges -> 0..2]: staged generation captured by in-flight ticket
    visibleGen,       \* [Ranges -> 0..2]: highest server-visible generation per subrange
    durableGen,       \* [Ranges -> 0..2]: highest durable generation per subrange
    writeEpoch,       \* [Ranges -> 0..MaxEpoch]: epoch recorded on accepted completion
    syncedPrefix,     \* 0..MaxWrites: highest contiguous durable prefix covering current stagedGen
    truncated,        \* BOOLEAN: range 2 truncated beyond EOF and fenced
    stickyError,      \* BOOLEAN: unrecovered write-back failure
    dirty,            \* BOOLEAN: uncommitted dirty data exists
    staleRejected     \* BOOLEAN: delayed stale/post-truncate reply arrived and was rejected

vars == <<epoch, stagedGen, ticketEpoch, ticketGen, visibleGen, durableGen,
          writeEpoch, syncedPrefix, truncated, stickyError, dirty, staleRejected>>

Init ==
    /\ epoch         = 1
    /\ stagedGen     = [r \in Ranges |-> 1]
    /\ ticketEpoch   = [r \in Ranges |-> 0]
    /\ ticketGen     = [r \in Ranges |-> 0]
    /\ visibleGen    = [r \in Ranges |-> 0]
    /\ durableGen    = [r \in Ranges |-> 0]
    /\ writeEpoch    = [r \in Ranges |-> 0]
    /\ syncedPrefix  = 0
    /\ truncated     = FALSE
    /\ stickyError   = FALSE
    /\ dirty         = TRUE
    /\ staleRejected = FALSE

Max2(a, b) == IF a >= b THEN a ELSE b

\* Freeze a generation-bound write-back ticket for subrange r under current epoch.
SubmitWriteTicket(r) ==
    /\ r \in Ranges /\ ~stickyError /\ dirty
    /\ ~(truncated /\ r = 2)
    /\ ticketEpoch[r] = 0
    /\ durableGen[r] < stagedGen[r]
    /\ ticketEpoch' = [ticketEpoch EXCEPT ![r] = epoch]
    /\ ticketGen'   = [ticketGen EXCEPT ![r] = stagedGen[r]]
    /\ UNCHANGED <<epoch, stagedGen, visibleGen, durableGen, writeEpoch,
                   syncedPrefix, truncated, stickyError, dirty, staleRejected>>

\* Accept a current-epoch write-back reply for subrange r (out-of-order across ranges allowed).
CompleteWrite(r) ==
    /\ r \in Ranges /\ ~stickyError
    /\ ticketEpoch[r] = epoch
    /\ ~(truncated /\ r = 2)
    /\ visibleGen'  = [visibleGen EXCEPT ![r] = Max2(@, ticketGen[r])]
    /\ durableGen'  = [durableGen EXCEPT ![r] = Max2(@, ticketGen[r])]
    /\ writeEpoch'  = [writeEpoch EXCEPT ![r] = ticketEpoch[r]]
    /\ ticketEpoch' = [ticketEpoch EXCEPT ![r] = 0]
    /\ ticketGen'   = [ticketGen EXCEPT ![r] = 0]
    /\ UNCHANGED <<epoch, stagedGen, syncedPrefix, truncated, stickyError, dirty, staleRejected>>

\* Stale reply from an older epoch or truncated subrange arrives and is explicitly rejected.
RejectStaleReply(r) ==
    /\ r \in Ranges
    /\ ticketEpoch[r] > 0
    /\ (ticketEpoch[r] < epoch \/ (truncated /\ r = 2))
    /\ ticketEpoch'   = [ticketEpoch EXCEPT ![r] = 0]
    /\ ticketGen'     = [ticketGen EXCEPT ![r] = 0]
    /\ staleRejected' = TRUE
    /\ UNCHANGED <<epoch, stagedGen, visibleGen, durableGen, writeEpoch,
                   syncedPrefix, truncated, stickyError, dirty>>

\* Redirty/overwrite subrange r (bumps stagedGen 1 -> 2, potentially while gen-1 ticket is in flight!).
OverwriteRange(r) ==
    /\ r \in Ranges /\ ~stickyError /\ dirty
    /\ ~(truncated /\ r = 2)
    /\ stagedGen[r] = 1
    /\ stagedGen'    = [stagedGen EXCEPT ![r] = 2]
    /\ syncedPrefix' = IF syncedPrefix >= r THEN r - 1 ELSE syncedPrefix
    /\ UNCHANGED <<epoch, ticketEpoch, ticketGen, visibleGen, durableGen,
                   writeEpoch, truncated, stickyError, dirty, staleRejected>>

\* Truncate file to subrange 1, fencing any in-flight range-2 write-back ticket.
TruncateRange2 ==
    /\ ~truncated /\ ~stickyError /\ dirty
    /\ truncated'    = TRUE
    /\ syncedPrefix' = IF syncedPrefix = 2 THEN 1 ELSE syncedPrefix
    /\ UNCHANGED <<epoch, stagedGen, ticketEpoch, ticketGen, visibleGen,
                   durableGen, writeEpoch, stickyError, dirty, staleRejected>>

\* Advance durable syncedPrefix ONLY across contiguous ranges matching their CURRENT stagedGen.
SyncPrefix(cutoff) ==
    /\ cutoff \in Ranges /\ ~stickyError
    /\ (truncated => cutoff = 1)
    /\ \A k \in 1..cutoff : durableGen[k] = stagedGen[k] /\ writeEpoch[k] \in 1..epoch
    /\ LET fullClean == (truncated /\ cutoff = 1) \/ (~truncated /\ cutoff = 2)
       IN /\ (cutoff > syncedPrefix \/ (dirty /\ fullClean))
          /\ syncedPrefix' = IF cutoff > syncedPrefix THEN cutoff ELSE syncedPrefix
          /\ dirty'        = IF fullClean THEN FALSE ELSE dirty
    /\ UNCHANGED <<epoch, stagedGen, ticketEpoch, ticketGen, visibleGen,
                   durableGen, writeEpoch, truncated, stickyError, staleRejected>>

\* Inject sticky write-back failure: page remains dirty permanently and current tickets abort.
InjectStickyError ==
    /\ ~stickyError /\ dirty
    /\ stickyError' = TRUE
    /\ dirty'       = TRUE
    /\ ticketEpoch' = [r \in Ranges |-> IF ticketEpoch[r] = epoch THEN 0 ELSE ticketEpoch[r]]
    /\ ticketGen'   = [r \in Ranges |-> IF ticketEpoch[r] = epoch THEN 0 ELSE ticketGen[r]]
    /\ UNCHANGED <<epoch, stagedGen, visibleGen, durableGen, writeEpoch,
                   syncedPrefix, truncated, staleRejected>>

\* Server restart bumps pager epoch (fencing any in-flight epoch-1 tickets as stale!).
RestartNewEpoch ==
    /\ epoch < MaxEpoch
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<stagedGen, ticketEpoch, ticketGen, visibleGen, durableGen,
                   writeEpoch, syncedPrefix, truncated, stickyError, dirty, staleRejected>>

Protocol ==
    \/ \E r \in Ranges :
           SubmitWriteTicket(r)
        \/ CompleteWrite(r)
        \/ RejectStaleReply(r)
        \/ OverwriteRange(r)
    \/ TruncateRange2
    \/ \E c \in Ranges : SyncPrefix(c)
    \/ InjectStickyError
    \/ RestartNewEpoch

NoPendingStale == \A r \in Ranges : ~(ticketEpoch[r] > 0 /\ (ticketEpoch[r] < epoch \/ (truncated /\ r = 2)))

Terminal ==
    /\ epoch = MaxEpoch
    /\ NoPendingStale
    /\ (stickyError \/ (~dirty /\ (truncated => syncedPrefix = 1) /\ (~truncated => syncedPrefix = 2)))

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-16, FOS-INV-31)
TypeOK ==
    /\ epoch \in 1..MaxEpoch
    /\ \A r \in Ranges :
           stagedGen[r] \in 1..2
        /\ ticketEpoch[r] \in 0..MaxEpoch
        /\ ticketGen[r] \in 0..2
        /\ visibleGen[r] \in 0..2
        /\ durableGen[r] \in 0..2
        /\ writeEpoch[r] \in 0..MaxEpoch
    /\ syncedPrefix \in 0..MaxWrites
    /\ truncated \in BOOLEAN /\ stickyError \in BOOLEAN
    /\ dirty \in BOOLEAN /\ staleRejected \in BOOLEAN

InvCompletePrefix ==
    \A k \in 1..syncedPrefix :
        /\ (~truncated \/ k = 1)
        /\ durableGen[k] = stagedGen[k]

InvEpochOrder ==
    \A r \in Ranges : durableGen[r] <= visibleGen[r] /\ visibleGen[r] <= stagedGen[r]

InvWriteEpochBound ==
    \A r \in Ranges : durableGen[r] > 0 => (writeEpoch[r] >= 1 /\ writeEpoch[r] <= epoch)

InvNoFalseClean ==
    (~dirty) =>
        /\ ~stickyError
        /\ \A r \in Ranges : (~truncated \/ r = 1) => durableGen[r] = stagedGen[r]

Spec == Init /\ [][Next]_vars
=============================================================================
