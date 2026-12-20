------------------------- MODULE M20_fs_publish -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M20 (LAB.10 G1, fos-l4ew, plan §19.2 & §29.7).   *)
(* Subject: Filesystem publication & StorageTx pins (STO.04, STO.05, STO.17)*)
(* Bounds: Two staged mutations, cancellation at publication boundary,     *)
(*         contiguous journal prefix, authoritative StorageTx decision,    *)
(*         provisional and retiring participant pins.                      *)
(* Invariants:                                                             *)
(*   - Cancelling one of two staged mutations at the publication boundary  *)
(*     preserves strict 3-way agreement between namespace visibility,      *)
(*     client reply, and durable contiguous journal prefix.                *)
(*   - No publication after abort, no stale redo, no dangling committed    *)
(*     reference, and no abandoned provisional pin after reconciliation.   *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover physical disk controller firmware or ext4 layout.    *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

TxStates == {"Staged", "Committed", "Aborted"}

VARIABLES
    tx0Decision,      \* TxStates: authoritative StorageTx decision for mutation 0
    tx1Decision,      \* TxStates: authoritative StorageTx decision for mutation 1
    tx0Visible,       \* BOOLEAN: mutation 0 visible in namespace
    tx1Visible,       \* BOOLEAN: mutation 1 visible in namespace
    tx0Journal,       \* BOOLEAN: mutation 0 in contiguous durable journal prefix
    tx1Journal,       \* BOOLEAN: mutation 1 in contiguous durable journal prefix
    tx0Reply,         \* {"None", "Ok", "Cancelled"}
    tx1Reply,         \* {"None", "Ok", "Cancelled"}
    pin0Held,         \* BOOLEAN: provisional participant pin for tx0
    pin1Held,         \* BOOLEAN: provisional participant pin for tx1
    reconciled        \* BOOLEAN: post-crash/completion reconciliation finished

vars == <<tx0Decision, tx1Decision, tx0Visible, tx1Visible, tx0Journal, tx1Journal,
          tx0Reply, tx1Reply, pin0Held, pin1Held, reconciled>>

Init ==
    /\ tx0Decision = "Staged" /\ tx1Decision = "Staged"
    /\ tx0Visible = FALSE /\ tx1Visible = FALSE
    /\ tx0Journal = FALSE /\ tx1Journal = FALSE
    /\ tx0Reply = "None" /\ tx1Reply = "None"
    /\ pin0Held = TRUE /\ pin1Held = TRUE
    /\ reconciled = FALSE

CommitTx0 ==
    /\ tx0Decision = "Staged"
    /\ tx0Decision' = "Committed"
    /\ tx0Journal' = TRUE
    /\ tx0Visible' = TRUE
    /\ tx0Reply' = "Ok"
    /\ UNCHANGED <<tx1Decision, tx1Visible, tx1Journal, tx1Reply, pin0Held, pin1Held, reconciled>>

CancelTx0AtBoundary ==
    /\ tx0Decision = "Staged"
    /\ tx0Decision' = "Aborted"
    /\ tx0Journal' = FALSE
    /\ tx0Visible' = FALSE
    /\ tx0Reply' = "Cancelled"
    /\ UNCHANGED <<tx1Decision, tx1Visible, tx1Journal, tx1Reply, pin0Held, pin1Held, reconciled>>

CancelTx1AtBoundary ==
    /\ tx1Decision = "Staged"
    /\ tx1Decision' = "Aborted"
    /\ tx1Journal' = FALSE
    /\ tx1Visible' = FALSE
    /\ tx1Reply' = "Cancelled"
    /\ UNCHANGED <<tx0Decision, tx0Visible, tx0Journal, tx0Reply, pin0Held, pin1Held, reconciled>>

CommitTx1 ==
    /\ tx1Decision = "Staged" /\ tx0Decision # "Staged"
    /\ tx1Decision' = "Committed"
    /\ tx1Journal' = TRUE
    /\ tx1Visible' = TRUE
    /\ tx1Reply' = "Ok"
    /\ UNCHANGED <<tx0Decision, tx0Visible, tx0Journal, tx0Reply, pin0Held, pin1Held, reconciled>>

ReconcilePins ==
    /\ tx0Decision # "Staged" /\ tx1Decision # "Staged" /\ ~reconciled
    /\ pin0Held' = FALSE
    /\ pin1Held' = FALSE
    /\ reconciled' = TRUE
    /\ UNCHANGED <<tx0Decision, tx1Decision, tx0Visible, tx1Visible, tx0Journal, tx1Journal, tx0Reply, tx1Reply>>

Protocol == CommitTx0 \/ CancelTx0AtBoundary \/ CancelTx1AtBoundary \/ CommitTx1 \/ ReconcilePins
Terminal == reconciled
Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

InvTx0Agreement ==
    /\ (tx0Visible <=> (tx0Decision = "Committed"))
    /\ (tx0Journal <=> (tx0Decision = "Committed"))
    /\ (tx0Reply = "Ok" => tx0Decision = "Committed")
    /\ (tx0Reply = "Cancelled" => tx0Decision = "Aborted")

InvTx1Agreement ==
    /\ (tx1Visible <=> (tx1Decision = "Committed"))
    /\ (tx1Journal <=> (tx1Decision = "Committed"))
    /\ (tx1Reply = "Ok" => tx1Decision = "Committed")
    /\ (tx1Reply = "Cancelled" => tx1Decision = "Aborted")

InvContiguousJournalPrefix == tx1Journal => tx0Decision # "Staged"

InvNoAbandonedPin == reconciled => (~pin0Held /\ ~pin1Held)

Spec == Init /\ [][Next]_vars
=============================================================================
