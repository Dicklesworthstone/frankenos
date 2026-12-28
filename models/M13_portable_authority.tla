----------------------- MODULE M13_portable_authority -----------------------
(***************************************************************************)
(* FrankenOS Formal Model M13 (LAB.10 G5, NET.14, plan §23.20.4 & §29.7).  *)
(* Subject: Portable mission authority over 3 fixed crash-fault peers,     *)
(*          Raft-style persistent votes/terms, log-up-to-date majority     *)
(*          leader election (single committed prefix across {1,2} or       *)
(*          {1,3} quorums), stale Term-1 peer rejoin as follower,          *)
(*          generation-fenced final broker/destination, stable logical     *)
(*          effect identity (vs generation-scoped keys), durable Unknown   *)
(*          uncertainty and escrow conservation across majority takeover   *)
(*          and paused old sender, and fair recovery under stable majority.*)
(* Invariant & Liveness:                                                   *)
(*   - FOS-INV-47 (safety): Portable publication and effect admissions     *)
(*     have one committed order across generations; takeover cannot renew  *)
(*     old rights, repeat an ambiguous spend, or free unsettled escrow.    *)
(*   - LivenessMajorityRecovery (liveness): Under a stable healthy         *)
(*     majority and fair scheduling, the mission either commits E1 in      *)
(*     Term 1 or completes majority takeover, broker fencing, and          *)
(*     independent next step E2 in Term 2.                                 *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Fixed 3 crash-fault peers, 2 terms, 2 logical effects (E1, E2).     *)
(*   - No Byzantine voting majority, unmediated sink, or liveness during   *)
(*     permanent quorum loss.                                              *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

Peers == {1, 2, 3}
Survivors == {2, 3}
Terms == 1..2
Quorums == {{1, 2}, {1, 3}, {2, 3}, {1, 2, 3}}
LogEntries == {"None", "AdmitE1", "FenceG2"}
E1States == {"Idle", "Admitted", "Dispatched", "Unknown", "Committed"}
E2States == {"Idle", "Admitted", "Committed"}
EffectIds == {"e1", "e2"}

TotalBudget == 10
EffectCost == 4

VARIABLES
    peerUp,              \* [Peers -> BOOLEAN]: Peer 1 may isolate & later rejoin as follower
    term1LeaderIsolated, \* BOOLEAN: Peer 1 partitioned/crashed during active Term 1
    currentTerm,         \* [Peers -> Terms]: persistent Raft currentTerm per peer
    votedFor,            \* [Peers -> 0..3]: persistent Raft vote in currentTerm
    leaderOf,            \* [Terms -> 0..3]: elected majority leader per term (0 = none)
    logSlot1,            \* [Peers -> LogEntries]: persistent log slot 1 per peer
    logSlot2,            \* [Peers -> LogEntries]: persistent log slot 2 per peer
    committedSlot1,      \* LogEntries: majority-committed slot 1 prefix
    committedSlot2,      \* LogEntries: majority-committed slot 2 prefix
    brokerFenceGen,      \* Terms: final broker's monotonic durable generation fence
    brokerSeenIds,       \* SUBSET EffectIds: final broker's stable logical effect deduplication set
    availBudget,         \* 0..TotalBudget: unencumbered mission budget
    escrowE1,            \* {0, EffectCost}: unsettled escrow held for E1
    escrowE2,            \* {0, EffectCost}: unsettled escrow held for E2
    spentTotal,          \* 0..12: confirmed settled spend
    e1Status,            \* E1States: logical effect E1 lifecycle
    e1Dispatches,        \* 0..2: total executions accepted by final broker for e1 (must be <= 1)
    oldSenderPaused,     \* BOOLEAN: Term-1 sender paused mid-send (attempts delayed send after takeover)
    e2Status,            \* E2States: independent Term-2 logical effect E2 lifecycle
    e2Dispatches         \* 0..2: total executions accepted by final broker for e2 (must be <= 1)

vars == <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,
          logSlot1, logSlot2, committedSlot1, committedSlot2, brokerFenceGen,
          brokerSeenIds, availBudget, escrowE1, escrowE2, spentTotal,
          e1Status, e1Dispatches, oldSenderPaused, e2Status, e2Dispatches>>

OtherSurvivor(c) == IF c = 2 THEN 3 ELSE 2

Init ==
    /\ peerUp              = [p \in Peers |-> TRUE]
    /\ term1LeaderIsolated = FALSE
    /\ currentTerm         = [p \in Peers |-> 1]
    /\ votedFor            = [p \in Peers |-> 1]
    /\ leaderOf            = [t \in Terms |-> IF t = 1 THEN 1 ELSE 0]
    /\ logSlot1            = [p \in Peers |-> "None"]
    /\ logSlot2            = [p \in Peers |-> "None"]
    /\ committedSlot1      = "None"
    /\ committedSlot2      = "None"
    /\ brokerFenceGen      = 1
    /\ brokerSeenIds       = {}
    /\ availBudget         = TotalBudget
    /\ escrowE1            = 0
    /\ escrowE2            = 0
    /\ spentTotal          = 0
    /\ e1Status            = "Idle"
    /\ e1Dispatches        = 0
    /\ oldSenderPaused     = FALSE
    /\ e2Status            = "Idle"
    /\ e2Dispatches        = 0

\* Term-1 leader (Peer 1) replicates AdmitE1 to follower f \in {2, 3} (forming quorum {1, f}),
\* commits slot 1, and escrows E1.
AdmitAndCommitE1(f) ==
    /\ f \in Survivors
    /\ peerUp[1] /\ ~term1LeaderIsolated /\ leaderOf[1] = 1 /\ leaderOf[2] = 0
    /\ e1Status = "Idle" /\ availBudget >= EffectCost
    /\ logSlot1'        = [logSlot1 EXCEPT ![1] = "AdmitE1", ![f] = "AdmitE1"]
    /\ committedSlot1'  = "AdmitE1"
    /\ availBudget'     = availBudget - EffectCost
    /\ escrowE1'        = EffectCost
    /\ e1Status'        = "Admitted"
    /\ oldSenderPaused' = TRUE
    /\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,
                   logSlot2, committedSlot2, brokerFenceGen, brokerSeenIds,
                   escrowE2, spentTotal, e1Dispatches, e2Status, e2Dispatches>>

\* Term-1 sender dispatches e1 at final broker while gen 1 is active and unfenced.
DispatchE1AtBroker ==
    /\ peerUp[1] /\ ~term1LeaderIsolated /\ leaderOf[1] = 1
    /\ e1Status = "Admitted" /\ oldSenderPaused
    /\ 1 >= brokerFenceGen /\ "e1" \notin brokerSeenIds
    /\ brokerSeenIds'   = brokerSeenIds \cup {"e1"}
    /\ e1Dispatches'    = e1Dispatches + 1
    /\ e1Status'        = "Dispatched"
    /\ oldSenderPaused' = FALSE
    /\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,
                   logSlot1, logSlot2, committedSlot1, committedSlot2,
                   brokerFenceGen, availBudget, escrowE1, escrowE2, spentTotal,
                   e2Status, e2Dispatches>>

\* Term-1 sender receives broker receipt for e1 and settles escrow -> spentTotal.
ConfirmE1Reply ==
    /\ peerUp[1] /\ ~term1LeaderIsolated /\ e1Status = "Dispatched" /\ escrowE1 = EffectCost
    /\ e1Status'   = "Committed"
    /\ escrowE1'   = 0
    /\ spentTotal' = spentTotal + EffectCost
    /\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,
                   logSlot1, logSlot2, committedSlot1, committedSlot2,
                   brokerFenceGen, brokerSeenIds, availBudget, escrowE2,
                   e1Dispatches, oldSenderPaused, e2Status, e2Dispatches>>

\* Fault: Peer 1 (Term-1 leader) partitions or crashes during active Term 1 (before E1 confirms).
\* {2, 3} remain a healthy majority; if E1 was admitted/dispatched, its outcome is uncertain
\* and Peer 1 may hold a paused/in-flight Term-1 send that arrives later at the final broker.
IsolatePeer1 ==
    /\ ~term1LeaderIsolated /\ e1Status \in {"Idle", "Admitted", "Dispatched"}
    /\ peerUp'              = [peerUp EXCEPT ![1] = FALSE]
    /\ term1LeaderIsolated' = TRUE
    /\ e1Status'            = IF e1Status \in {"Admitted", "Dispatched"} THEN "Unknown" ELSE e1Status
    /\ oldSenderPaused'     = IF e1Status \in {"Admitted", "Dispatched"} THEN TRUE ELSE oldSenderPaused
    /\ UNCHANGED <<currentTerm, votedFor, leaderOf, logSlot1, logSlot2,
                   committedSlot1, committedSlot2, brokerFenceGen,
                   brokerSeenIds, availBudget, escrowE1, escrowE2, spentTotal,
                   e1Dispatches, e2Status, e2Dispatches>>

\* Majority {2, 3} elects survivor candidate c \in {2, 3} in Term 2 enforcing Raft's
\* Log-Up-To-Date Election Restriction (candidate MUST hold committedSlot1 if committed,
\* i.e. at least as up-to-date as the other voter!), persisting Term 2 + votes and syncing slot 1.
ElectTerm2Majority(c) ==
    /\ c \in Survivors
    /\ term1LeaderIsolated /\ peerUp[2] /\ peerUp[3] /\ leaderOf[2] = 0
    /\ (logSlot1[OtherSurvivor(c)] # "None" => logSlot1[c] # "None")
    /\ currentTerm' = [currentTerm EXCEPT ![2] = 2, ![3] = 2]
    /\ votedFor'    = [votedFor EXCEPT ![2] = c, ![3] = c]
    /\ leaderOf'    = [leaderOf EXCEPT ![2] = c]
    /\ logSlot1'    = [logSlot1 EXCEPT ![OtherSurvivor(c)] = logSlot1[c]]
    /\ UNCHANGED <<peerUp, term1LeaderIsolated, logSlot2, committedSlot1,
                   committedSlot2, brokerFenceGen, brokerSeenIds, availBudget,
                   escrowE1, escrowE2, spentTotal, e1Status, e1Dispatches,
                   oldSenderPaused, e2Status, e2Dispatches>>

\* Term-2 leader commits FenceG2 on majority {2, 3} and atomically installs brokerFenceGen=2
\* at the final broker BEFORE activating successor work; unsettled escrowE1 stays encumbered!
InstallBrokerFenceG2 ==
    /\ leaderOf[2] \in Survivors /\ peerUp[2] /\ peerUp[3] /\ brokerFenceGen = 1
    /\ logSlot2'       = [logSlot2 EXCEPT ![2] = "FenceG2", ![3] = "FenceG2"]
    /\ committedSlot2' = "FenceG2"
    /\ brokerFenceGen' = 2
    /\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,
                   logSlot1, committedSlot1, brokerSeenIds, availBudget,
                   escrowE1, escrowE2, spentTotal, e1Status, e1Dispatches,
                   oldSenderPaused, e2Status, e2Dispatches>>

\* Isolated stale Peer 1 rejoins after Term-2 fence, stepping down to Term-2 follower without
\* rewinding committed prefix or renewing Term-1 leadership!
RejoinStalePeer1 ==
    /\ term1LeaderIsolated /\ ~peerUp[1] /\ leaderOf[2] \in Survivors /\ brokerFenceGen = 2
    /\ peerUp'      = [peerUp EXCEPT ![1] = TRUE]
    /\ currentTerm' = [currentTerm EXCEPT ![1] = 2]
    /\ votedFor'    = [votedFor EXCEPT ![1] = 0]
    /\ logSlot1'    = [logSlot1 EXCEPT ![1] = committedSlot1]
    /\ logSlot2'    = [logSlot2 EXCEPT ![1] = committedSlot2]
    /\ UNCHANGED <<term1LeaderIsolated, leaderOf, committedSlot1, committedSlot2,
                   brokerFenceGen, brokerSeenIds, availBudget, escrowE1, escrowE2,
                   spentTotal, e1Status, e1Dispatches, oldSenderPaused, e2Status,
                   e2Dispatches>>

\* Paused old Term-1 sender wakes behind the partition and attempts its stale e1 send at the broker!
\* Broker enforces BOTH generation fence (1 >= brokerFenceGen) AND stable logical ID dedup!
DelayedOldSenderE1 ==
    /\ term1LeaderIsolated /\ oldSenderPaused
    /\ IF 1 >= brokerFenceGen /\ "e1" \notin brokerSeenIds
       THEN /\ brokerSeenIds'   = brokerSeenIds \cup {"e1"}
            /\ e1Dispatches'    = e1Dispatches + 1
            /\ oldSenderPaused' = FALSE
       ELSE /\ oldSenderPaused' = FALSE
            /\ UNCHANGED <<brokerSeenIds, e1Dispatches>>
    /\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,
                   logSlot1, logSlot2, committedSlot1, committedSlot2,
                   brokerFenceGen, availBudget, escrowE1, escrowE2, spentTotal,
                   e1Status, e2Status, e2Dispatches>>

\* Authoritative Term-2 reconciliation of Unknown E1 after brokerFenceGen=2:
\* - If stable logical ID "e1" is ALREADY in brokerSeenIds, settle without re-executing!
\* - Otherwise (Term-1 sender is durably fenced at gen 2 and never ran e1), execute e1 ONCE.
ReconcileUnknownE1AtBroker ==
    /\ leaderOf[2] \in Survivors /\ brokerFenceGen = 2
    /\ e1Status = "Unknown" /\ escrowE1 = EffectCost
    /\ IF "e1" \in brokerSeenIds
       THEN /\ e1Status'   = "Committed"
            /\ escrowE1'   = 0
            /\ spentTotal' = spentTotal + EffectCost
            /\ UNCHANGED <<brokerSeenIds, e1Dispatches>>
       ELSE /\ brokerSeenIds' = brokerSeenIds \cup {"e1"}
            /\ e1Dispatches'  = e1Dispatches + 1
            /\ e1Status'      = "Committed"
            /\ escrowE1'      = 0
            /\ spentTotal'    = spentTotal + EffectCost
    /\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,
                   logSlot1, logSlot2, committedSlot1, committedSlot2,
                   brokerFenceGen, availBudget, escrowE2, oldSenderPaused,
                   e2Status, e2Dispatches>>

\* Term-2 leader admits independent next logical step E2 ONLY after brokerFenceGen=2 and from
\* remaining availBudget (NEVER freeing unsettled escrowE1 or retrying ambiguous e1!).
AdmitAndCommitE2 ==
    /\ leaderOf[2] \in Survivors /\ peerUp[2] /\ peerUp[3] /\ brokerFenceGen = 2
    /\ e2Status = "Idle" /\ availBudget >= EffectCost
    /\ availBudget' = availBudget - EffectCost
    /\ escrowE2'    = EffectCost
    /\ e2Status'    = "Admitted"
    /\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,
                   logSlot1, logSlot2, committedSlot1, committedSlot2,
                   brokerFenceGen, brokerSeenIds, escrowE1, spentTotal,
                   e1Status, e1Dispatches, oldSenderPaused, e2Dispatches>>

\* Term-2 leader dispatches and confirms E2 at fenced final broker under stable ID "e2".
DispatchAndConfirmE2 ==
    /\ leaderOf[2] \in Survivors /\ brokerFenceGen = 2 /\ e2Status = "Admitted"
    /\ "e2" \notin brokerSeenIds /\ escrowE2 = EffectCost
    /\ brokerSeenIds' = brokerSeenIds \cup {"e2"}
    /\ e2Dispatches'  = e2Dispatches + 1
    /\ e2Status'      = "Committed"
    /\ escrowE2'      = 0
    /\ spentTotal'    = spentTotal + EffectCost
    /\ UNCHANGED <<peerUp, term1LeaderIsolated, currentTerm, votedFor, leaderOf,
                   logSlot1, logSlot2, committedSlot1, committedSlot2,
                   brokerFenceGen, availBudget, escrowE1, e1Status,
                   e1Dispatches, oldSenderPaused>>

Terminal ==
    \/ (~term1LeaderIsolated /\ e1Status = "Committed")
    \/ (term1LeaderIsolated /\ e2Status = "Committed" /\ ~oldSenderPaused
        /\ e1Status # "Unknown" /\ peerUp[1])

Protocol ==
    \/ \E f \in Survivors : AdmitAndCommitE1(f)
    \/ DispatchE1AtBroker
    \/ ConfirmE1Reply
    \/ IsolatePeer1
    \/ \E c \in Survivors : ElectTerm2Majority(c)
    \/ InstallBrokerFenceG2
    \/ RejoinStalePeer1
    \/ DelayedOldSenderE1
    \/ ReconcileUnknownE1AtBroker
    \/ AdmitAndCommitE2
    \/ DispatchAndConfirmE2

Idle == Terminal /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Individual weak fairness on every recovery/progress action (plan §29.7).
Fairness ==
    /\ WF_vars(AdmitAndCommitE1(2))
    /\ WF_vars(AdmitAndCommitE1(3))
    /\ WF_vars(DispatchE1AtBroker)
    /\ WF_vars(ConfirmE1Reply)
    /\ WF_vars(ElectTerm2Majority(2))
    /\ WF_vars(ElectTerm2Majority(3))
    /\ WF_vars(InstallBrokerFenceG2)
    /\ WF_vars(AdmitAndCommitE2)
    /\ WF_vars(DispatchAndConfirmE2)

Spec == Init /\ [][Next]_vars /\ Fairness

(***************************************************************************)
(* Invariants & Liveness (FOS-INV-47)                                      *)
(***************************************************************************)

TypeOK ==
    /\ peerUp \in [Peers -> BOOLEAN]
    /\ term1LeaderIsolated \in BOOLEAN
    /\ currentTerm \in [Peers -> Terms]
    /\ votedFor \in [Peers -> 0..3]
    /\ leaderOf \in [Terms -> 0..3]
    /\ logSlot1 \in [Peers -> LogEntries]
    /\ logSlot2 \in [Peers -> LogEntries]
    /\ committedSlot1 \in LogEntries
    /\ committedSlot2 \in LogEntries
    /\ brokerFenceGen \in Terms
    /\ brokerSeenIds \subseteq EffectIds
    /\ availBudget \in 0..TotalBudget
    /\ escrowE1 \in {0, EffectCost}
    /\ escrowE2 \in {0, EffectCost}
    /\ spentTotal \in 0..12
    /\ e1Status \in E1States
    /\ e1Dispatches \in 0..2
    /\ oldSenderPaused \in BOOLEAN
    /\ e2Status \in E2States
    /\ e2Dispatches \in 0..2

\* Single committed prefix: any majority-committed slot 1 entry is present on a quorum
\* and preserved on the elected Term-2 leader before it commits slot 2.
InvSingleCommittedPrefix ==
    /\ (committedSlot1 # "None" =>
          (\E Q \in Quorums : \A p \in Q : logSlot1[p] = committedSlot1))
    /\ (leaderOf[2] # 0 /\ committedSlot1 # "None" =>
          logSlot1[leaderOf[2]] = committedSlot1)
    /\ (committedSlot2 # "None" =>
          (\E Q \in Quorums : \A p \in Q : logSlot2[p] = committedSlot2))

\* Stable logical effect identity & strict generation order at final broker.
InvOneSpendAndGenerationOrder ==
    /\ e1Dispatches <= 1
    /\ e2Dispatches <= 1
    /\ (e2Status # "Idle" => (leaderOf[2] \in Survivors /\ brokerFenceGen = 2))
    /\ (e1Status = "Unknown" => escrowE1 = EffectCost)

\* Exact escrow & spend conservation through takeover: never free unsettled escrow!
InvEscrowConservation ==
    availBudget + escrowE1 + escrowE2 + spentTotal = TotalBudget

\* Liveness under stable healthy majority and fair scheduling.
LivenessMajorityRecovery ==
    /\ <> (e2Status = "Committed" \/ (~term1LeaderIsolated /\ e1Status = "Committed"))
    /\ [] (term1LeaderIsolated => <> (e2Status = "Committed"))
=============================================================================
