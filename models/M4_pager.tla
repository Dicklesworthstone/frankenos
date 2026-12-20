----------------------------- MODULE M4_pager -----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M4 (LAB.10 G1, fos-09ht, plan §29.7).            *)
(* Subject: Pager epochs and write-back (NUC.09).                          *)
(* Invariants:                                                             *)
(*   - Complete prefix coverage at each durable synchronization cutoff.    *)
(*   - Out-of-order write completion (write 2 before write 1) NEVER        *)
(*     advances the contiguous synchronized prefix across an unresolved    *)
(*     prefix hole.                                                        *)
(*   - Sticky write-back errors and generation-safe stale-reply rejection. *)
(*   - No false clean state on dirty or truncated pages.                   *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover physical block-device behavior beyond fault model.   *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    MaxWrites,        \* Bounded write count per epoch, e.g. 2
    MaxEpoch          \* Bounded pager generation ceiling, e.g. 2

VARIABLES
    epoch,            \* Current pager generation epoch (1..MaxEpoch)
    writeEpoch,       \* [1..MaxWrites -> 0..MaxEpoch]: epoch recorded on completion
    writeDone,        \* [1..MaxWrites -> BOOLEAN]: individual write completions
    syncedPrefix,     \* Nat in 0..MaxWrites: highest contiguous durable prefix
    stickyError,      \* BOOLEAN: unrecovered write-back failure
    dirty             \* BOOLEAN: uncommitted dirty pages exist

vars == <<epoch, writeEpoch, writeDone, syncedPrefix, stickyError, dirty>>

Init ==
    /\ epoch = 1
    /\ writeEpoch = [i \in 1..MaxWrites |-> 0]
    /\ writeDone = [i \in 1..MaxWrites |-> FALSE]
    /\ syncedPrefix = 0
    /\ stickyError = FALSE
    /\ dirty = TRUE

CompleteWrite(i, replyEpoch) ==
    /\ i \in 1..MaxWrites
    /\ replyEpoch \in 1..MaxEpoch
    /\ replyEpoch = epoch
    /\ ~writeDone[i]
    /\ ~stickyError
    /\ writeDone' = [writeDone EXCEPT ![i] = TRUE]
    /\ writeEpoch' = [writeEpoch EXCEPT ![i] = replyEpoch]
    /\ UNCHANGED <<epoch, syncedPrefix, stickyError, dirty>>

SyncPrefix(cutoff) ==
    /\ cutoff \in 1..MaxWrites
    /\ ~stickyError
    /\ \A k \in 1..cutoff : writeDone[k]
    /\ syncedPrefix' = IF cutoff > syncedPrefix THEN cutoff ELSE syncedPrefix
    /\ dirty' = IF cutoff = MaxWrites THEN FALSE ELSE dirty
    /\ UNCHANGED <<epoch, writeEpoch, writeDone, stickyError>>

InjectStickyError ==
    /\ ~stickyError
    /\ stickyError' = TRUE
    /\ dirty' = TRUE
    /\ UNCHANGED <<epoch, writeEpoch, writeDone, syncedPrefix>>

RestartNewEpoch ==
    /\ epoch < MaxEpoch
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<writeEpoch, writeDone, syncedPrefix, stickyError, dirty>>

Protocol ==
    \/ \E i \in 1..MaxWrites, e \in 1..MaxEpoch : CompleteWrite(i, e)
    \/ \E c \in 1..MaxWrites : SyncPrefix(c)
    \/ InjectStickyError
    \/ RestartNewEpoch

Terminal == epoch = MaxEpoch /\ (stickyError \/ (~dirty /\ syncedPrefix = MaxWrites))
Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

InvCompletePrefix == \A k \in 1..syncedPrefix : writeDone[k]
InvWriteEpochBound == \A k \in 1..MaxWrites : writeDone[k] => (writeEpoch[k] >= 1 /\ writeEpoch[k] <= epoch)
InvNoFalseClean == (~dirty) => (syncedPrefix = MaxWrites /\ ~stickyError)

Spec == Init /\ [][Next]_vars
=============================================================================
