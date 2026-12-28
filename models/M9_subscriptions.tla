------------------------- MODULE M9_subscriptions -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M9 (LAB.10 G2, STA.06, plan §20.6 & §29.7).      *)
(* Subject: Durable standing-query subscriptions: registration, coalescing *)
(*          across burst updates, lost acknowledgements, restarts, base    *)
(*          expiry, and scope narrowing/revocation.                        *)
(* Invariants & Liveness:                                                  *)
(*   - FOS-INV-40 (safety): A durable subscription never applies a delta   *)
(*     to a different base; a superseded generation cannot disclose more   *)
(*     rows; acknowledgements never advance beyond delivered results.      *)
(*   - FOS-INV-43 (liveness): Under fair delivery after writes, narrowing, *)
(*     and crashes settle, the subscriber converges to the exact           *)
(*     authorized rows and version of an independent full evaluation       *)
(*     (including coalesced {a} -> {a,b} -> {b} and lost-ACK replay).      *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Bounded keys {"a", "b"} and generations (1..2).                     *)
(*   - Delivery progress assumes a live authorized receiver, retained      *)
(*     state or full-snapshot reset, and sufficient budget.                *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

Rows == {"a", "b"}
Scopes == {"Full", "OnlyB"}
MsgKinds == {"None", "Snapshot", "Delta"}

\* Exact 3-version row evolution from plan §20.6: {a} -> {a,b} -> {b}.
DbRowsAt(v) ==
    IF v = 0 THEN {"a"}
    ELSE IF v = 1 THEN {"a", "b"}
    ELSE {"b"}

\* Independent full evaluation under effective capability scope.
AuthorizedAt(v, scope) ==
    IF scope = "Full" THEN DbRowsAt(v) ELSE DbRowsAt(v) \cap {"b"}

NoMsg == [kind |-> "None", gen |-> 0, baseVer |-> -1, targetVer |-> 0,
          addRows |-> {}, delRows |-> {}, expectedRows |-> {}]

VARIABLES
    dbVer,          \* 0..2: authoritative projected Witness cut
    authScope,      \* Scopes: effective capability scope ("Full" or narrowed "OnlyB")
    pubGen,         \* 1..2: authoritative subscription generation (bumped on narrowing)
    pubAckVer,      \* -1..2: publisher's saved subscriber acknowledgement version (-1=none)
    pubAckRows,     \* SUBSET Rows: publisher's retained row set at pubAckVer
    baseExpired,    \* BOOLEAN: retention window expired (forces full replacement snapshot)
    inFlight,       \* Single bounded in-flight Snapshot or Delta message
    subGen,         \* 0..2: subscriber's durable subscription generation
    subVer,         \* -1..2: subscriber's durable committed cursor version
    subRows,        \* SUBSET Rows: subscriber's durable materialized row set
    subVerAtNarrow, \* -1..2: subscriber cursor snapshot when scope narrowed (superseded gen must freeze!)
    subRowsAtNarrow,\* SUBSET Rows: subscriber rows snapshot when scope narrowed
    ackPending,     \* BOOLEAN: subscriber ACK in transit to publisher
    ackGen,         \* 0..2: generation carried in pending ACK
    ackVer,         \* -1..2: version carried in pending ACK
    ackLostOnce,    \* BOOLEAN: bounded lost-ACK fault injected once
    restartedOnce,  \* BOOLEAN: bounded peer crash/restart fault injected once
    staleRejected,  \* BOOLEAN: stale-generation message arrived and was rejected
    replayReacked   \* BOOLEAN: duplicate replay after lost ACK was re-acknowledged

vars == <<dbVer, authScope, pubGen, pubAckVer, pubAckRows, baseExpired,
          inFlight, subGen, subVer, subRows, subVerAtNarrow, subRowsAtNarrow,
          ackPending, ackGen, ackVer, ackLostOnce, restartedOnce,
          staleRejected, replayReacked>>

Init ==
    /\ dbVer           = 0
    /\ authScope       = "Full"
    /\ pubGen          = 1
    /\ pubAckVer       = -1
    /\ pubAckRows      = {}
    /\ baseExpired     = FALSE
    /\ inFlight        = NoMsg
    /\ subGen          = 0
    /\ subVer          = -1
    /\ subRows         = {}
    /\ subVerAtNarrow  = -1
    /\ subRowsAtNarrow = {}
    /\ ackPending      = FALSE
    /\ ackGen          = 0
    /\ ackVer          = -1
    /\ ackLostOnce     = FALSE
    /\ restartedOnce   = FALSE
    /\ staleRejected   = FALSE
    /\ replayReacked   = FALSE

\* Database advances {a} (v=0) -> {a,b} (v=1) -> {b} (v=2) concurrently with delivery!
AdvanceDb ==
    /\ dbVer < 2
    /\ dbVer' = dbVer + 1
    /\ UNCHANGED <<authScope, pubGen, pubAckVer, pubAckRows, baseExpired,
                   inFlight, subGen, subVer, subRows, subVerAtNarrow,
                   subRowsAtNarrow, ackPending, ackGen, ackVer, ackLostOnce,
                   restartedOnce, staleRejected, replayReacked>>

\* Capability scope narrows ("Full" -> "OnlyB"): bumps generation 1 -> 2, fences pending ACKs,
\* snapshots subscriber state so superseded gen 1 can never advance/disclose more rows, and
\* resets publisher acknowledgement base so next delivery is an authorized full snapshot.
NarrowScope ==
    /\ authScope = "Full" /\ pubGen = 1
    /\ authScope'       = "OnlyB"
    /\ pubGen'          = 2
    /\ pubAckVer'       = -1
    /\ pubAckRows'      = {}
    /\ subVerAtNarrow'  = subVer
    /\ subRowsAtNarrow' = subRows
    /\ UNCHANGED <<dbVer, baseExpired, inFlight, subGen, subVer, subRows,
                   ackPending, ackGen, ackVer, ackLostOnce, restartedOnce,
                   staleRejected, replayReacked>>

\* Retention expires the subscriber's acknowledged base, forcing full-snapshot replacement.
ExpireRetentionBase ==
    /\ ~baseExpired /\ pubAckVer >= 0 /\ pubAckVer < dbVer
    /\ inFlight.kind = "None"
    /\ baseExpired' = TRUE
    /\ UNCHANGED <<dbVer, authScope, pubGen, pubAckVer, pubAckRows, inFlight,
                   subGen, subVer, subRows, subVerAtNarrow, subRowsAtNarrow,
                   ackPending, ackGen, ackVer, ackLostOnce, restartedOnce,
                   staleRejected, replayReacked>>

\* Publisher sends an authorized full replacement Snapshot for (pubGen, dbVer).
SendSnapshot ==
    /\ inFlight.kind = "None" /\ ~ackPending
    /\ (pubAckVer = -1 \/ baseExpired)
    /\ LET targetRows == AuthorizedAt(dbVer, authScope)
       IN inFlight' = [kind |-> "Snapshot", gen |-> pubGen, baseVer |-> -1,
                       targetVer |-> dbVer, addRows |-> targetRows,
                       delRows |-> {}, expectedRows |-> targetRows]
    /\ UNCHANGED <<dbVer, authScope, pubGen, pubAckVer, pubAckRows, baseExpired,
                   subGen, subVer, subRows, subVerAtNarrow, subRowsAtNarrow,
                   ackPending, ackGen, ackVer, ackLostOnce, restartedOnce,
                   staleRejected, replayReacked>>

\* Publisher sends a coalesced net Delta computed from the subscriber's ACKNOWLEDGED base!
\* From {a} (v=0) through {a,b} (v=1) to {b} (v=2), addRows={"b"} and delRows={"a"}.
SendCoalescedDelta ==
    /\ inFlight.kind = "None" /\ ~ackPending
    /\ pubAckVer >= 0 /\ pubAckVer < dbVer /\ ~baseExpired
    /\ LET targetRows == AuthorizedAt(dbVer, authScope)
           addSet     == targetRows \ pubAckRows
           delSet     == pubAckRows \ targetRows
       IN inFlight' = [kind |-> "Delta", gen |-> pubGen, baseVer |-> pubAckVer,
                       targetVer |-> dbVer, addRows |-> addSet,
                       delRows |-> delSet, expectedRows |-> targetRows]
    /\ UNCHANGED <<dbVer, authScope, pubGen, pubAckVer, pubAckRows, baseExpired,
                   subGen, subVer, subRows, subVerAtNarrow, subRowsAtNarrow,
                   ackPending, ackGen, ackVer, ackLostOnce, restartedOnce,
                   staleRejected, replayReacked>>

\* Subscriber atomically receives a current-generation Snapshot, commits result+cursor, and sends ACK.
ApplySnapshot ==
    /\ inFlight.kind = "Snapshot"
    /\ inFlight.gen >= subGen /\ inFlight.gen = pubGen
    /\ (inFlight.gen > subGen \/ inFlight.targetVer > subVer \/ subVer = -1)
    /\ subGen'     = inFlight.gen
    /\ subVer'     = inFlight.targetVer
    /\ subRows'    = inFlight.expectedRows
    /\ ackPending' = TRUE
    /\ ackGen'     = inFlight.gen
    /\ ackVer'     = inFlight.targetVer
    /\ inFlight'   = NoMsg
    /\ UNCHANGED <<dbVer, authScope, pubGen, pubAckVer, pubAckRows, baseExpired,
                   subVerAtNarrow, subRowsAtNarrow, ackLostOnce, restartedOnce,
                   staleRejected, replayReacked>>

\* Subscriber checks generation + exact baseVer + result hash, applies Delta, persists, and sends ACK.
ApplyDelta ==
    /\ inFlight.kind = "Delta"
    /\ inFlight.gen = subGen /\ inFlight.gen = pubGen
    /\ inFlight.baseVer = subVer /\ inFlight.targetVer > subVer
    /\ LET nextRows == (subRows \ inFlight.delRows) \union inFlight.addRows
       IN /\ nextRows = inFlight.expectedRows
          /\ subVer'     = inFlight.targetVer
          /\ subRows'    = nextRows
          /\ ackPending' = TRUE
          /\ ackGen'     = inFlight.gen
          /\ ackVer'     = inFlight.targetVer
          /\ inFlight'   = NoMsg
    /\ UNCHANGED <<dbVer, authScope, pubGen, pubAckVer, pubAckRows, baseExpired,
                   subGen, subVerAtNarrow, subRowsAtNarrow, ackLostOnce,
                   restartedOnce, staleRejected, replayReacked>>

\* Replay of an already-committed (gen, targetVer, expectedRows) after a lost ACK:
\* re-acknowledge WITHOUT applying twice (prevents publisher stall per §20.6!).
ReackReplay ==
    /\ inFlight.kind \in {"Snapshot", "Delta"}
    /\ inFlight.gen = subGen /\ inFlight.gen = pubGen
    /\ inFlight.targetVer = subVer /\ inFlight.expectedRows = subRows
    /\ ackPending'    = TRUE
    /\ ackGen'        = subGen
    /\ ackVer'        = subVer
    /\ inFlight'      = NoMsg
    /\ replayReacked' = TRUE
    /\ UNCHANGED <<dbVer, authScope, pubGen, pubAckVer, pubAckRows, baseExpired,
                   subGen, subVer, subRows, subVerAtNarrow, subRowsAtNarrow,
                   ackLostOnce, restartedOnce, staleRejected>>

\* Reject a stale-generation message (gen < pubGen or gen < subGen) or base mismatch without mutating state.
\* On a current-generation Delta base mismatch (e.g., after a lost ACK + later DB writes), request
\* a full replacement snapshot (`baseExpired' = TRUE`) so delivery always converges (§20.6)!
RejectStaleOrMismatch ==
    /\ inFlight.kind \in {"Snapshot", "Delta"}
    /\ ( \/ inFlight.gen < pubGen
         \/ inFlight.gen < subGen
         \/ (inFlight.kind = "Delta" /\ inFlight.gen = subGen /\ inFlight.baseVer # subVer /\ inFlight.targetVer # subVer) )
    /\ baseExpired'   = IF inFlight.kind = "Delta" /\ inFlight.gen = pubGen /\ inFlight.gen = subGen /\ inFlight.baseVer # subVer
                        THEN TRUE ELSE baseExpired
    /\ inFlight'      = NoMsg
    /\ staleRejected' = TRUE
    /\ UNCHANGED <<dbVer, authScope, pubGen, pubAckVer, pubAckRows,
                   subGen, subVer, subRows, subVerAtNarrow, subRowsAtNarrow,
                   ackPending, ackGen, ackVer, ackLostOnce, restartedOnce,
                   replayReacked>>

\* Publisher receives subscriber ACK (rejects stale-generation ACKs after scope narrowing!).
ReceiveAck ==
    /\ ackPending
    /\ IF ackGen = pubGen /\ ackVer > pubAckVer
       THEN /\ pubAckVer'   = ackVer
            /\ pubAckRows'  = AuthorizedAt(ackVer, authScope)
            /\ baseExpired' = FALSE
       ELSE UNCHANGED <<pubAckVer, pubAckRows, baseExpired>>
    /\ ackPending' = FALSE
    /\ ackGen'     = 0
    /\ ackVer'     = -1
    /\ UNCHANGED <<dbVer, authScope, pubGen, inFlight, subGen, subVer, subRows,
                   subVerAtNarrow, subRowsAtNarrow, ackLostOnce, restartedOnce,
                   staleRejected, replayReacked>>

\* Fault: drop pending ACK in transit once (publisher must retry; subscriber must re-ACK!).
LoseAck ==
    /\ ackPending /\ ~ackLostOnce
    /\ ackLostOnce' = TRUE
    /\ ackPending'  = FALSE
    /\ ackGen'      = 0
    /\ ackVer'      = -1
    /\ UNCHANGED <<dbVer, authScope, pubGen, pubAckVer, pubAckRows, baseExpired,
                   inFlight, subGen, subVer, subRows, subVerAtNarrow,
                   subRowsAtNarrow, restartedOnce, staleRejected, replayReacked>>

\* Fault: crash/restart peer once (loses volatile inFlight/ACK; durable sub & pubAck survive;
\* reconnect reconciles mismatched base via full snapshot).
RestartPeer ==
    /\ ~restartedOnce
    /\ (inFlight.kind # "None" \/ ackPending \/ subVer >= 0)
    /\ restartedOnce' = TRUE
    /\ inFlight'      = NoMsg
    /\ ackPending'    = FALSE
    /\ ackGen'        = 0
    /\ ackVer'        = -1
    /\ UNCHANGED <<dbVer, authScope, pubGen, pubAckVer, pubAckRows, baseExpired,
                   subGen, subVer, subRows, subVerAtNarrow, subRowsAtNarrow,
                   ackLostOnce, staleRejected, replayReacked>>

Protocol ==
    \/ AdvanceDb
    \/ NarrowScope
    \/ ExpireRetentionBase
    \/ SendSnapshot
    \/ SendCoalescedDelta
    \/ ApplySnapshot
    \/ ApplyDelta
    \/ ReackReplay
    \/ RejectStaleOrMismatch
    \/ ReceiveAck
    \/ LoseAck
    \/ RestartPeer

Converged ==
    /\ dbVer = 2
    /\ inFlight.kind = "None"
    /\ ~ackPending
    /\ subGen = pubGen
    /\ subVer = dbVer
    /\ pubAckVer = dbVer
    /\ subRows = AuthorizedAt(dbVer, authScope)

\* Terminal quiescence when writes have finished and subscriber converged cleanly.
Terminal == Converged
Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Fair recovery & delivery progress (for temporal liveness FOS-INV-43):
\* Each delivery step independently makes progress once bounded faults settle.
Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(AdvanceDb)
    /\ WF_vars(SendSnapshot)
    /\ WF_vars(SendCoalescedDelta)
    /\ WF_vars(ApplySnapshot)
    /\ WF_vars(ApplyDelta)
    /\ WF_vars(ReackReplay)
    /\ WF_vars(RejectStaleOrMismatch)
    /\ WF_vars(ReceiveAck)

\* Safety Invariants (FOS-INV-40)
TypeOK ==
    /\ dbVer \in 0..2
    /\ authScope \in Scopes
    /\ pubGen \in 1..2
    /\ pubAckVer \in -1..2
    /\ pubAckRows \subseteq Rows
    /\ baseExpired \in BOOLEAN
    /\ inFlight.kind \in MsgKinds
    /\ subGen \in 0..2
    /\ subVer \in -1..2
    /\ subRows \subseteq Rows
    /\ subVerAtNarrow \in -1..2
    /\ subRowsAtNarrow \subseteq Rows
    /\ ackPending \in BOOLEAN
    /\ ackGen \in 0..2
    /\ ackVer \in -1..2
    /\ ackLostOnce \in BOOLEAN
    /\ restartedOnce \in BOOLEAN
    /\ staleRejected \in BOOLEAN
    /\ replayReacked \in BOOLEAN

\* Durable subscriber state at current generation ALWAYS matches independent full evaluation at subVer!
InvDeltaMatchesBaseAndResult ==
    /\ (subGen = pubGen /\ subVer >= 0) => (subRows = AuthorizedAt(subVer, authScope))
    /\ (subGen = 1 /\ subVer >= 0) => (subRows = AuthorizedAt(subVer, "Full"))
    /\ (inFlight.kind = "Delta" /\ inFlight.gen = pubGen) =>
           /\ inFlight.baseVer >= 0
           /\ ((AuthorizedAt(inFlight.baseVer, authScope) \ inFlight.delRows) \union inFlight.addRows) = inFlight.expectedRows

\* Superseded generation cannot advance or disclose more rows after scope narrowing (FOS-INV-40).
InvNoStaleGenDisclosure ==
    /\ subGen <= pubGen
    /\ (authScope = "OnlyB" /\ subGen = 1) =>
           (subVer = subVerAtNarrow /\ subRows = subRowsAtNarrow)
    /\ (authScope = "OnlyB" /\ subGen = 2) => ("a" \notin subRows)

\* Acknowledgements never advance beyond durably committed subscriber results.
InvAckNotAheadOfSubscriber ==
    /\ pubAckVer <= dbVer
    /\ (pubAckVer >= 0) => (subGen = pubGen /\ pubAckVer <= subVer)

\* Temporal Liveness Property (FOS-INV-43): under fair delivery, subscriber ALWAYS converges.
LivenessConverges == <>Converged
=============================================================================
