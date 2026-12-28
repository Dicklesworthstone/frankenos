------------------------- MODULE M20_fs_publish -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M20 (LAB.10 G1, fos-l4ew, plan §18.5 & §29.7).   *)
(* Subject: Filesystem publication & StorageTx pins (STO.04, STO.05,       *)
(*          STO.17, UCR-37, FOS-INV-50).                                   *)
(* Bounds: Two writers/staged mutations (tx 0, tx 1), non-atomic           *)
(*         Prepare -> DecideCommit/Cancel -> Apply -> Journal -> Reply,    *)
(*         server crash & remount generation fence (gen 1 -> 2), lost      *)
(*         reply recovery, contiguous journal prefix, provisional and      *)
(*         retiring participant pins.                                      *)
(* Invariants:                                                             *)
(*   - Non-atomic staging, Nucleus CAS decision, contiguous engine apply,  *)
(*     contiguous durable journal commit, and reply delivery preserve      *)
(*     strict 3-way agreement across cancellation, crash, and remount.     *)
(*   - No publication after abort; no stale-generation commit after        *)
(*     remount; no journal hole; no premature pin drop or abandoned pin    *)
(*     after reconciliation.                                               *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover physical disk controller firmware or ext4 layout.    *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

Txs == {0, 1}
Decisions == {"Pending", "Committed", "Aborted"}
Replies == {"None", "Ok", "Cancelled", "Lost"}

VARIABLES
    serverGen,        \* 1..2: mount/server incarnation (bumped on remount fence)
    serverUp,         \* BOOLEAN: filesystem server currently alive
    txPrepared,       \* [Txs -> BOOLEAN]: detached staging_ref frozen
    txPrepGen,        \* [Txs -> 0..2]: serverGen that prepared staging_ref
    txCommitGen,      \* [Txs -> 0..2]: serverGen observed at Nucleus Commit CAS
    txDecision,       \* [Txs -> Decisions]: authoritative Nucleus decision table
    txLsn,            \* [Txs -> 0..2]: namespace LSN assigned at Commit CAS (0 if none)
    nextLsn,          \* 1..3: monotone Nucleus publication sequencer
    txVisible,        \* [Txs -> BOOLEAN]: visible in namespace cache
    txApplied,        \* [Txs -> BOOLEAN]: applied in contiguous LSN order in engine
    appliedLsn,       \* 0..2: highest contiguous LSN applied in volatile engine
    journalLsn,       \* 0..2: highest contiguous durable journal watermark
    txReply,          \* [Txs -> Replies]: client reply state
    pinHeld,          \* [Txs -> BOOLEAN]: provisional/retiring participant pin
    reconciled,       \* BOOLEAN: post-settlement reconciliation completed
    staleRefused      \* BOOLEAN: stale-generation commit attempt after remount refused

vars == <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen, txDecision,
          txLsn, nextLsn, txVisible, txApplied, appliedLsn, journalLsn,
          txReply, pinHeld, reconciled, staleRefused>>

Init ==
    /\ serverGen    = 1
    /\ serverUp     = TRUE
    /\ txPrepared   = [t \in Txs |-> FALSE]
    /\ txPrepGen    = [t \in Txs |-> 0]
    /\ txCommitGen  = [t \in Txs |-> 0]
    /\ txDecision   = [t \in Txs |-> "Pending"]
    /\ txLsn        = [t \in Txs |-> 0]
    /\ nextLsn      = 1
    /\ txVisible    = [t \in Txs |-> FALSE]
    /\ txApplied    = [t \in Txs |-> FALSE]
    /\ appliedLsn   = 0
    /\ journalLsn   = 0
    /\ txReply      = [t \in Txs |-> "None"]
    /\ pinHeld      = [t \in Txs |-> FALSE]
    /\ reconciled   = FALSE
    /\ staleRefused = FALSE

\* Step 1 (ffsd): privately stage mutation t under current serverGen and pin resources.
\* Nothing becomes decided, visible, journaled, or replied here.
PrepareTx(t) ==
    /\ t \in Txs /\ serverUp
    /\ txDecision[t] = "Pending" /\ ~txPrepared[t]
    /\ txPrepared' = [txPrepared EXCEPT ![t] = TRUE]
    /\ txPrepGen'  = [txPrepGen EXCEPT ![t] = serverGen]
    /\ pinHeld'    = [pinHeld EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<serverGen, serverUp, txCommitGen, txDecision, txLsn, nextLsn,
                   txVisible, txApplied, appliedLsn, journalLsn, txReply,
                   reconciled, staleRefused>>

\* Step 2a (Nucleus CAS): atomically decide Pending -> Committed, assign LSN,
\* and publish namespace visibility. Engine apply, durable journal commit, and
\* client reply remain separate non-atomic steps that can race with crash/remount.
DecideCommit(t) ==
    /\ t \in Txs
    /\ txDecision[t] = "Pending" /\ txPrepared[t]
    /\ txPrepGen[t] = serverGen
    /\ nextLsn <= 2
    /\ txDecision'  = [txDecision EXCEPT ![t] = "Committed"]
    /\ txCommitGen' = [txCommitGen EXCEPT ![t] = serverGen]
    /\ txLsn'       = [txLsn EXCEPT ![t] = nextLsn]
    /\ nextLsn'     = nextLsn + 1
    /\ txVisible'   = [txVisible EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txApplied,
                   appliedLsn, journalLsn, txReply, pinHeld, reconciled, staleRefused>>

\* Step 2b (Nucleus CAS): competing cancellation wins Pending -> Aborted without server.
\* Consumes no LSN; never publishes visibility.
CancelAtBoundary(t) ==
    /\ t \in Txs
    /\ txDecision[t] = "Pending"
    /\ txDecision' = [txDecision EXCEPT ![t] = "Aborted"]
    /\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,
                   txLsn, nextLsn, txVisible, txApplied, appliedLsn, journalLsn,
                   txReply, pinHeld, reconciled, staleRefused>>

\* Step 2c (Nucleus remount fence): refuse a prepared mutation from an older serverGen.
RefuseStaleCommit(t) ==
    /\ t \in Txs /\ serverUp
    /\ txDecision[t] = "Pending" /\ txPrepared[t]
    /\ txPrepGen[t] < serverGen
    /\ txDecision'   = [txDecision EXCEPT ![t] = "Aborted"]
    /\ staleRefused' = TRUE
    /\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,
                   txLsn, nextLsn, txVisible, txApplied, appliedLsn, journalLsn,
                   txReply, pinHeld, reconciled>>

\* Step 3 (ffsd): apply committed redo in strictly contiguous ascending LSN order.
ApplyCommitted(t) ==
    /\ t \in Txs /\ serverUp
    /\ txDecision[t] = "Committed" /\ ~txApplied[t]
    /\ txLsn[t] = appliedLsn + 1
    /\ txApplied'  = [txApplied EXCEPT ![t] = TRUE]
    /\ appliedLsn' = txLsn[t]
    /\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,
                   txDecision, txLsn, nextLsn, txVisible, journalLsn,
                   txReply, pinHeld, reconciled, staleRefused>>

\* Step 4 (ffsd + blockd): durably commit the next contiguous applied LSN to the journal.
CommitJournal ==
    /\ serverUp
    /\ journalLsn < appliedLsn
    /\ journalLsn' = journalLsn + 1
    /\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,
                   txDecision, txLsn, nextLsn, txVisible, txApplied,
                   appliedLsn, txReply, pinHeld, reconciled, staleRefused>>

\* Step 5a (Nucleus -> client): deliver authoritative reply from decision table.
DeliverReply(t) ==
    /\ t \in Txs
    /\ txDecision[t] # "Pending"
    /\ txReply[t] \in {"None", "Lost"}
    /\ txReply' = [txReply EXCEPT ![t] = IF txDecision[t] = "Committed" THEN "Ok" ELSE "Cancelled"]
    /\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,
                   txDecision, txLsn, nextLsn, txVisible, txApplied,
                   appliedLsn, journalLsn, pinHeld, reconciled, staleRefused>>

\* Step 5b (fault): reply transport lost after settlement; client must reconcile from decision.
LoseReply(t) ==
    /\ t \in Txs
    /\ txDecision[t] # "Pending"
    /\ txReply[t] = "None"
    /\ txReply' = [txReply EXCEPT ![t] = "Lost"]
    /\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,
                   txDecision, txLsn, nextLsn, txVisible, txApplied,
                   appliedLsn, journalLsn, pinHeld, reconciled, staleRefused>>

\* Fault: filesystem server crashes before remount (one crash in bounded gen 1 -> 2).
\* Volatile engine apply above durable journalLsn is lost; authoritative Nucleus
\* decisions and durable journalLsn survive.
ServerCrash ==
    /\ serverUp /\ serverGen = 1
    /\ (\E t \in Txs : txPrepared[t] \/ txDecision[t] # "Pending")
    /\ ~reconciled
    /\ serverUp'   = FALSE
    /\ appliedLsn' = journalLsn
    /\ txApplied'  = [t \in Txs |-> txDecision[t] = "Committed" /\ txLsn[t] > 0 /\ txLsn[t] <= journalLsn]
    /\ UNCHANGED <<serverGen, txPrepared, txPrepGen, txCommitGen, txDecision,
                   txLsn, nextLsn, txVisible, journalLsn, txReply, pinHeld,
                   reconciled, staleRefused>>

\* Recovery: supervisor remounts server with bumped generation fence (gen 1 -> 2).
\* Stale gen-1 Pending preparations are fenced; committed-but-unapplied redo replays via ApplyCommitted.
RemountFence ==
    /\ ~serverUp /\ serverGen = 1
    /\ serverUp'  = TRUE
    /\ serverGen' = 2
    /\ UNCHANGED <<txPrepared, txPrepGen, txCommitGen, txDecision, txLsn, nextLsn,
                   txVisible, txApplied, appliedLsn, journalLsn, txReply,
                   pinHeld, reconciled, staleRefused>>

\* Step 6: release participant pin for t ONLY once its verdict, reply, and (if committed)
\* durable journal coverage are settled.
ReconcilePin(t) ==
    /\ t \in Txs /\ serverUp /\ pinHeld[t]
    /\ \/ (txDecision[t] = "Aborted" /\ txReply[t] = "Cancelled")
       \/ (txDecision[t] = "Committed" /\ txApplied[t] /\ txLsn[t] <= journalLsn /\ txReply[t] = "Ok")
    /\ pinHeld' = [pinHeld EXCEPT ![t] = FALSE]
    /\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,
                   txDecision, txLsn, nextLsn, txVisible, txApplied,
                   appliedLsn, journalLsn, txReply, reconciled, staleRefused>>

\* Final settlement once both mutations are decided, replied, durably covered, and unpinned.
FinishReconcile ==
    /\ serverUp /\ ~reconciled
    /\ \A t \in Txs :
           txDecision[t] # "Pending"
        /\ txReply[t] \in {"Ok", "Cancelled"}
        /\ ~pinHeld[t]
        /\ (txDecision[t] = "Committed" => txLsn[t] <= journalLsn)
    /\ reconciled' = TRUE
    /\ UNCHANGED <<serverGen, serverUp, txPrepared, txPrepGen, txCommitGen,
                   txDecision, txLsn, nextLsn, txVisible, txApplied,
                   appliedLsn, journalLsn, txReply, pinHeld, staleRefused>>

Protocol ==
    \/ \E t \in Txs :
           PrepareTx(t)
        \/ DecideCommit(t)
        \/ CancelAtBoundary(t)
        \/ RefuseStaleCommit(t)
        \/ ApplyCommitted(t)
        \/ DeliverReply(t)
        \/ LoseReply(t)
        \/ ReconcilePin(t)
    \/ CommitJournal
    \/ ServerCrash
    \/ RemountFence
    \/ FinishReconcile

Terminal == reconciled /\ serverUp
Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-50, UCR-37)
TypeOK ==
    /\ serverGen \in 1..2
    /\ serverUp \in BOOLEAN
    /\ nextLsn \in 1..3
    /\ appliedLsn \in 0..2
    /\ journalLsn \in 0..2
    /\ \A t \in Txs :
           txPrepared[t] \in BOOLEAN
        /\ txPrepGen[t] \in 0..2
        /\ txCommitGen[t] \in 0..2
        /\ txDecision[t] \in Decisions
        /\ txLsn[t] \in 0..2
        /\ txVisible[t] \in BOOLEAN
        /\ txApplied[t] \in BOOLEAN
        /\ txReply[t] \in Replies
        /\ pinHeld[t] \in BOOLEAN
    /\ reconciled \in BOOLEAN
    /\ staleRefused \in BOOLEAN

InvTxDecisionAgreement ==
    \A t \in Txs :
        /\ (txVisible[t] <=> txDecision[t] = "Committed")
        /\ (txDecision[t] = "Aborted" => (~txVisible[t] /\ txLsn[t] = 0 /\ ~txApplied[t]))
        /\ (txReply[t] = "Ok" => (txDecision[t] = "Committed" /\ txVisible[t]))
        /\ (txReply[t] = "Cancelled" => (txDecision[t] = "Aborted" /\ ~txVisible[t]))

InvContiguousJournalPrefix ==
    /\ journalLsn <= appliedLsn
    /\ appliedLsn < nextLsn
    /\ \A l \in 1..journalLsn :
           \E t \in Txs : txDecision[t] = "Committed" /\ txLsn[t] = l /\ txApplied[t]
    /\ \A t \in Txs :
           txApplied[t] => (txDecision[t] = "Committed" /\ txLsn[t] \in 1..appliedLsn)

InvStaleGenFenced ==
    \A t \in Txs :
        txDecision[t] = "Committed" => (txPrepGen[t] > 0 /\ txPrepGen[t] = txCommitGen[t])

InvPinSafety ==
    /\ (\A t \in Txs : (txDecision[t] = "Committed" /\ txLsn[t] > journalLsn) => pinHeld[t])
    /\ (reconciled => (\A t \in Txs : ~pinHeld[t]))

Spec == Init /\ [][Next]_vars
=============================================================================
