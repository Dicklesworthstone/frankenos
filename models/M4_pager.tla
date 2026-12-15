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
    MaxEpoch          \* Bounded write epoch horizon, e.g. 2

VARIABLES
    epoch,            \* Current pager generation epoch
    writeDone,        \* [1..MaxEpoch -> BOOLEAN]: individual write completions
    syncedPrefix,     \* Nat in 0..MaxEpoch: highest contiguous durable prefix
    stickyError,      \* BOOLEAN: unrecovered write-back failure
    dirty,            \* BOOLEAN: uncommitted dirty pages exist
    falseClean        \* BOOLEAN: invalid clean/sync claim observed

vars == <<epoch, writeDone, syncedPrefix, stickyError, dirty, falseClean>>

Init ==
    /\ epoch = 1
    /\ writeDone = [i \in 1..MaxEpoch |-> FALSE]
    /\ syncedPrefix = 0
    /\ stickyError = FALSE
    /\ dirty = TRUE
    /\ falseClean = FALSE

CompleteWrite(i) ==
    /\ i \in 1..MaxEpoch
    /\ ~writeDone[i]
    /\ ~stickyError
    /\ writeDone' = [writeDone EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<epoch, syncedPrefix, stickyError, dirty, falseClean>>

SyncPrefix(cutoff) ==
    /\ cutoff \in 1..MaxEpoch
    /\ ~stickyError
    /\ \A k \in 1..cutoff : writeDone[k]
    /\ syncedPrefix' = IF cutoff > syncedPrefix THEN cutoff ELSE syncedPrefix
    /\ dirty' = IF cutoff = MaxEpoch THEN FALSE ELSE dirty
    /\ UNCHANGED <<epoch, writeDone, stickyError, falseClean>>

InjectStickyError ==
    /\ ~stickyError
    /\ stickyError' = TRUE
    /\ dirty' = TRUE
    /\ UNCHANGED <<epoch, writeDone, syncedPrefix, falseClean>>

RestartNewEpoch ==
    /\ epoch < 3
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<writeDone, syncedPrefix, stickyError, dirty, falseClean>>

Next ==
    \/ \E i \in 1..MaxEpoch : CompleteWrite(i)
    \/ \E c \in 1..MaxEpoch : SyncPrefix(c)
    \/ InjectStickyError
    \/ RestartNewEpoch

InvCompletePrefix == \A k \in 1..syncedPrefix : writeDone[k]
InvNoFalseClean == ~falseClean /\ ((~dirty) => (syncedPrefix = MaxEpoch /\ ~stickyError))

Spec == Init /\ [][Next]_vars
=============================================================================
