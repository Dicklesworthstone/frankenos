------------------------- MODULE M14_pool_admission -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M14 (LAB.10 G3, RUN.13, plan §26.6.3 & §29.7).   *)
(* Subject: Worker pool admission, hedging/retries, private staging, and   *)
(*          single atomic verified publication over 1 primary ("P"),       *)
(*          2 workers ("A", "B"), 2 worker incarnations, 1 lost            *)
(*          publication ACK, cancellation, target/policy/attempt fences,   *)
(*          budget conservation with protected primary local reserve,      *)
(*          primary restart, paused worker sender, and graph-root commit   *)
(*          requiring all checked children.                                *)
(* Invariants & Liveness:                                                  *)
(*   - FOS-INV-51 (safety): A logical action admits at most one verified   *)
(*     publication in the order containing cancellation, target, policy,   *)
(*     and attempt fences; every committed graph root has all required     *)
(*     checked children.                                                   *)
(*   - FOS-INV-52 (security): Each attempt needs its own authorized scope  *)
(*     and bounded allocation; primary reserve and budget conservation     *)
(*     hold at every prefix.                                               *)
(*   - LivenessPoolProgress (liveness): Under fair scheduling with a       *)
(*     healthy/recoverable primary and uncancelled/unfenced job, progress  *)
(*     reaches verified graph-root publication and ACK delivery (falling   *)
(*     back to primary's reserved local route if both workers fail).       *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Abstract grants, monotonic local fences, atomic durable decisions.  *)
(*   - No physical network, energy, cryptographic, or worker-honesty proof.*)
(***************************************************************************)
EXTENDS Integers

Actors == {"P", "A", "B"}
Workers == {"A", "B"}
AttemptStates == {"Idle", "Running", "Verified", "Fenced", "Published"}

BudgetTotal == 12
AttemptCost == 4
PrimaryReserve == 4

NoPubMeta == [actor |-> "None", cancelledAtPub |-> FALSE, targetAtPub |-> 0,
              policyAtPub |-> 0, incAtPub |-> 0, verifiedAtPub |-> FALSE,
              actorTarget |-> 0, actorPolicy |-> 0, actorInc |-> 0]

VARIABLES
    primaryUp,          \* BOOLEAN: primary coordinator liveness (may crash & restart once)
    primaryRestarted,   \* BOOLEAN: bounded single primary restart fault
    jobCancelled,       \* BOOLEAN: job cancellation fence
    targetGen,          \* 1..2: workspace target generation (move invalidates gen-1 attempts)
    policyGen,          \* 1..2: policy generation (change invalidates gen-1 attempts)
    workerInc,          \* [Workers -> 1..2]: worker boot incarnation (reboot bumps 1 -> 2)
    attemptState,       \* [Actors -> AttemptStates]: per-actor attempt lifecycle
    attemptInc,         \* [Workers -> 0..2]: incarnation bound to worker's admitted grant
    attemptTargetGen,   \* [Actors -> 0..2]: targetGen frozen at admission
    attemptPolicyGen,   \* [Actors -> 0..2]: policyGen frozen at admission
    attemptVerified,    \* [Actors -> BOOLEAN]: independent primary verification passed
    winner,             \* {"None", "P", "A", "B"}: single authoritative committed winner
    pubCount,           \* 0..3: total publications admitted for logical action (must be <= 1)
    pubMeta,            \* Exact state snapshot captured at atomic publication
    pubAckLost,         \* BOOLEAN: reply dropped / primary crashed after durable publish
    pubAckDelivered,    \* BOOLEAN: committed result reply delivered/reconciled to caller
    child2Checked,      \* BOOLEAN: required sibling graph child verified
    graphRootCommitted, \* BOOLEAN: final build graph root committed
    budgetAvail,        \* 0..BudgetTotal: unreserved job budget
    escrow,             \* [Actors -> 0..AttemptCost]: live per-attempt reservation
    settled             \* 0..BudgetTotal: settled debits

vars == <<primaryUp, primaryRestarted, jobCancelled, targetGen, policyGen,
          workerInc, attemptState, attemptInc, attemptTargetGen,
          attemptPolicyGen, attemptVerified, winner, pubCount, pubMeta,
          pubAckLost, pubAckDelivered, child2Checked, graphRootCommitted,
          budgetAvail, escrow, settled>>

Init ==
    /\ primaryUp          = TRUE
    /\ primaryRestarted   = FALSE
    /\ jobCancelled       = FALSE
    /\ targetGen          = 1
    /\ policyGen          = 1
    /\ workerInc          = [w \in Workers |-> 1]
    /\ attemptState       = [a \in Actors |-> "Idle"]
    /\ attemptInc         = [w \in Workers |-> 0]
    /\ attemptTargetGen   = [a \in Actors |-> 0]
    /\ attemptPolicyGen   = [a \in Actors |-> 0]
    /\ attemptVerified    = [a \in Actors |-> FALSE]
    /\ winner             = "None"
    /\ pubCount           = 0
    /\ pubMeta            = NoPubMeta
    /\ pubAckLost         = FALSE
    /\ pubAckDelivered    = FALSE
    /\ child2Checked      = FALSE
    /\ graphRootCommitted = FALSE
    /\ budgetAvail        = BudgetTotal
    /\ escrow             = [a \in Actors |-> 0]
    /\ settled            = 0

\* Admit remote worker w ("A" or "B"), strictly protecting PrimaryReserve when "P" is still Idle.
AdmitRemoteWorker(w) ==
    /\ w \in Workers /\ primaryUp /\ ~jobCancelled /\ winner = "None"
    /\ targetGen = 1 /\ policyGen = 1
    /\ attemptState[w] = "Idle"
    /\ budgetAvail >= (IF attemptState["P"] = "Idle"
                       THEN AttemptCost + PrimaryReserve
                       ELSE AttemptCost)
    /\ attemptState'     = [attemptState EXCEPT ![w] = "Running"]
    /\ attemptInc'       = [attemptInc EXCEPT ![w] = workerInc[w]]
    /\ attemptTargetGen' = [attemptTargetGen EXCEPT ![w] = targetGen]
    /\ attemptPolicyGen' = [attemptPolicyGen EXCEPT ![w] = policyGen]
    /\ budgetAvail'      = budgetAvail - AttemptCost
    /\ escrow'           = [escrow EXCEPT ![w] = AttemptCost]
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   policyGen, workerInc, attemptVerified, winner, pubCount,
                   pubMeta, pubAckLost, pubAckDelivered, child2Checked,
                   graphRootCommitted, settled>>

\* Admit primary local fallback "P" using its protected PrimaryReserve.
AdmitPrimaryLocal ==
    /\ primaryUp /\ ~jobCancelled /\ winner = "None"
    /\ targetGen = 1 /\ policyGen = 1
    /\ attemptState["P"] = "Idle"
    /\ budgetAvail >= AttemptCost
    /\ attemptState'     = [attemptState EXCEPT !["P"] = "Running"]
    /\ attemptTargetGen' = [attemptTargetGen EXCEPT !["P"] = targetGen]
    /\ attemptPolicyGen' = [attemptPolicyGen EXCEPT !["P"] = policyGen]
    /\ budgetAvail'      = budgetAvail - AttemptCost
    /\ escrow'           = [escrow EXCEPT !["P"] = AttemptCost]
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   policyGen, workerInc, attemptInc, attemptVerified, winner,
                   pubCount, pubMeta, pubAckLost, pubAckDelivered,
                   child2Checked, graphRootCommitted, settled>>

\* Primary independently verifies private staged candidate output of actor a.
VerifyAttempt(a) ==
    /\ a \in Actors /\ primaryUp /\ attemptState[a] = "Running"
    /\ attemptState'    = [attemptState EXCEPT ![a] = "Verified"]
    /\ attemptVerified' = [attemptVerified EXCEPT ![a] = TRUE]
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   policyGen, workerInc, attemptInc, attemptTargetGen,
                   attemptPolicyGen, winner, pubCount, pubMeta, pubAckLost,
                   pubAckDelivered, child2Checked, graphRootCommitted,
                   budgetAvail, escrow, settled>>

\* Fault: Worker w reboots (incarnation 1 -> 2), fencing its prior grant!
RebootWorker(w) ==
    /\ w \in Workers /\ workerInc[w] = 1 /\ attemptState[w] \in {"Running", "Verified"}
    /\ workerInc' = [workerInc EXCEPT ![w] = 2]
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   policyGen, attemptState, attemptInc, attemptTargetGen,
                   attemptPolicyGen, attemptVerified, winner, pubCount,
                   pubMeta, pubAckLost, pubAckDelivered, child2Checked,
                   graphRootCommitted, budgetAvail, escrow, settled>>

\* Fault: Workspace target generation moves 1 -> 2 (invalidating gen-1 prepared attempts).
AdvanceTargetGen ==
    /\ targetGen = 1 /\ winner = "None" /\ ~jobCancelled
    /\ targetGen' = 2
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, policyGen,
                   workerInc, attemptState, attemptInc, attemptTargetGen,
                   attemptPolicyGen, attemptVerified, winner, pubCount,
                   pubMeta, pubAckLost, pubAckDelivered, child2Checked,
                   graphRootCommitted, budgetAvail, escrow, settled>>

\* Fault: Policy generation changes 1 -> 2 (fencing gen-1 attempts).
AdvancePolicyGen ==
    /\ policyGen = 1 /\ winner = "None" /\ ~jobCancelled
    /\ policyGen' = 2
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   workerInc, attemptState, attemptInc, attemptTargetGen,
                   attemptPolicyGen, attemptVerified, winner, pubCount,
                   pubMeta, pubAckLost, pubAckDelivered, child2Checked,
                   graphRootCommitted, budgetAvail, escrow, settled>>

\* Fault: Caller cancels open job (blocks publication if no winner yet).
CancelJob ==
    /\ ~jobCancelled /\ winner = "None"
    /\ jobCancelled' = TRUE
    /\ UNCHANGED <<primaryUp, primaryRestarted, targetGen, policyGen,
                   workerInc, attemptState, attemptInc, attemptTargetGen,
                   attemptPolicyGen, attemptVerified, winner, pubCount,
                   pubMeta, pubAckLost, pubAckDelivered, child2Checked,
                   graphRootCommitted, budgetAvail, escrow, settled>>

\* Explicitly fence and settle a stale/invalidated worker attempt (reboot, target/policy bump, or cancel).
FenceStaleWorker(w) ==
    /\ w \in Workers /\ primaryUp
    /\ attemptState[w] \in {"Running", "Verified"}
    /\ (workerInc[w] # attemptInc[w] \/ targetGen # attemptTargetGen[w]
        \/ policyGen # attemptPolicyGen[w] \/ jobCancelled)
    /\ attemptState' = [attemptState EXCEPT ![w] = "Fenced"]
    /\ escrow'       = [escrow EXCEPT ![w] = 0]
    /\ settled'      = settled + escrow[w]
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   policyGen, workerInc, attemptInc, attemptTargetGen,
                   attemptPolicyGen, attemptVerified, winner, pubCount,
                   pubMeta, pubAckLost, pubAckDelivered, child2Checked,
                   graphRootCommitted, budgetAvail>>

\* Atomic serialized publication at primary: rechecks cancellation, absence of winner,
\* verification, targetGen, policyGen, and worker incarnation TOGETHER at commit time!
PublishAtomic(a) ==
    /\ a \in Actors /\ primaryUp
    /\ attemptState[a] = "Verified" /\ attemptVerified[a]
    /\ winner = "None"
    /\ ~jobCancelled
    /\ attemptTargetGen[a] = targetGen
    /\ attemptPolicyGen[a] = policyGen
    /\ (a \in Workers => attemptInc[a] = workerInc[a])
    /\ winner'          = a
    /\ pubCount'        = pubCount + 1
    /\ attemptState'    = [attemptState EXCEPT ![a] = "Published"]
    /\ pubMeta'         = [actor          |-> a,
                           cancelledAtPub |-> jobCancelled,
                           targetAtPub    |-> targetGen,
                           policyAtPub    |-> policyGen,
                           incAtPub       |-> IF a \in Workers THEN workerInc[a] ELSE 0,
                           verifiedAtPub  |-> attemptVerified[a],
                           actorTarget    |-> attemptTargetGen[a],
                           actorPolicy    |-> attemptPolicyGen[a],
                           actorInc       |-> IF a \in Workers THEN attemptInc[a] ELSE 0]
    /\ escrow'          = [escrow EXCEPT ![a] = 0]
    /\ settled'         = settled + escrow[a]
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   policyGen, workerInc, attemptInc, attemptTargetGen,
                   attemptPolicyGen, attemptVerified, pubAckLost,
                   pubAckDelivered, child2Checked, graphRootCommitted,
                   budgetAvail>>

\* Fault: Primary crashes (and drops any undelivered publication ACK!) once; durable journal survives.
CrashPrimary ==
    /\ primaryUp /\ ~primaryRestarted
    /\ (winner # "None" => ~pubAckDelivered)
    /\ primaryUp'        = FALSE
    /\ primaryRestarted' = TRUE
    /\ pubAckLost'       = IF winner # "None" THEN TRUE ELSE pubAckLost
    /\ UNCHANGED <<jobCancelled, targetGen, policyGen, workerInc, attemptState,
                   attemptInc, attemptTargetGen, attemptPolicyGen,
                   attemptVerified, winner, pubCount, pubMeta, pubAckDelivered,
                   child2Checked, graphRootCommitted, budgetAvail, escrow,
                   settled>>

\* Primary restarts and recovers durable Witness state (never re-executes committed winner!).
RecoverPrimary ==
    /\ ~primaryUp
    /\ primaryUp' = TRUE
    /\ UNCHANGED <<primaryRestarted, jobCancelled, targetGen, policyGen,
                   workerInc, attemptState, attemptInc, attemptTargetGen,
                   attemptPolicyGen, attemptVerified, winner, pubCount,
                   pubMeta, pubAckLost, pubAckDelivered, child2Checked,
                   graphRootCommitted, budgetAvail, escrow, settled>>

\* Deliver publication ACK (or reconcile lost ACK by key after primary recovery!).
DeliverOrReconcilePubAck ==
    /\ primaryUp /\ winner # "None" /\ ~pubAckDelivered
    /\ pubAckDelivered' = TRUE
    /\ pubAckLost'      = FALSE
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   policyGen, workerInc, attemptState, attemptInc,
                   attemptTargetGen, attemptPolicyGen, attemptVerified, winner,
                   pubCount, pubMeta, child2Checked, graphRootCommitted,
                   budgetAvail, escrow, settled>>

\* Required sibling graph child (child 2) finishes verification on primary.
CheckChild2 ==
    /\ primaryUp /\ ~child2Checked /\ ~jobCancelled
    /\ child2Checked' = TRUE
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   policyGen, workerInc, attemptState, attemptInc,
                   attemptTargetGen, attemptPolicyGen, attemptVerified, winner,
                   pubCount, pubMeta, pubAckLost, pubAckDelivered,
                   graphRootCommitted, budgetAvail, escrow, settled>>

\* Commit final graph root ONCE only after BOTH winner and child2 are verified and uncancelled.
CommitGraphRoot ==
    /\ primaryUp /\ ~graphRootCommitted
    /\ winner # "None" /\ pubAckDelivered /\ child2Checked /\ ~jobCancelled
    /\ graphRootCommitted' = TRUE
    /\ UNCHANGED <<primaryUp, primaryRestarted, jobCancelled, targetGen,
                   policyGen, workerInc, attemptState, attemptInc,
                   attemptTargetGen, attemptPolicyGen, attemptVerified, winner,
                   pubCount, pubMeta, pubAckLost, pubAckDelivered,
                   child2Checked, budgetAvail, escrow, settled>>

Terminal ==
    /\ primaryUp
    /\ \/ (graphRootCommitted /\ pubAckDelivered)
       \/ jobCancelled
       \/ (targetGen = 2 /\ winner = "None")
       \/ (policyGen = 2 /\ winner = "None")

Protocol ==
    \/ \E w \in Workers : AdmitRemoteWorker(w)
    \/ AdmitPrimaryLocal
    \/ \E a \in Actors : VerifyAttempt(a)
    \/ \E w \in Workers : RebootWorker(w)
    \/ AdvanceTargetGen
    \/ AdvancePolicyGen
    \/ CancelJob
    \/ \E w \in Workers : FenceStaleWorker(w)
    \/ \E a \in Actors : PublishAtomic(a)
    \/ CrashPrimary
    \/ RecoverPrimary
    \/ DeliverOrReconcilePubAck
    \/ CheckChild2
    \/ CommitGraphRoot

Idle == Terminal /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Individual weak fairness on every progress/recovery action (plan §29.7).
Fairness ==
    /\ WF_vars(RecoverPrimary)
    /\ WF_vars(AdmitPrimaryLocal)
    /\ WF_vars(VerifyAttempt("P"))
    /\ WF_vars(VerifyAttempt("A"))
    /\ WF_vars(VerifyAttempt("B"))
    /\ WF_vars(PublishAtomic("P"))
    /\ WF_vars(PublishAtomic("A"))
    /\ WF_vars(PublishAtomic("B"))
    /\ WF_vars(DeliverOrReconcilePubAck)
    /\ WF_vars(CheckChild2)
    /\ WF_vars(CommitGraphRoot)

Spec == Init /\ [][Next]_vars /\ Fairness

(***************************************************************************)
(* Invariants & Liveness (FOS-INV-51, FOS-INV-52)                          *)
(***************************************************************************)

TypeOK ==
    /\ primaryUp \in BOOLEAN
    /\ primaryRestarted \in BOOLEAN
    /\ jobCancelled \in BOOLEAN
    /\ targetGen \in 1..2
    /\ policyGen \in 1..2
    /\ workerInc \in [Workers -> 1..2]
    /\ attemptState \in [Actors -> AttemptStates]
    /\ attemptInc \in [Workers -> 0..2]
    /\ attemptTargetGen \in [Actors -> 0..2]
    /\ attemptPolicyGen \in [Actors -> 0..2]
    /\ attemptVerified \in [Actors -> BOOLEAN]
    /\ winner \in {"None", "P", "A", "B"}
    /\ pubCount \in 0..3
    /\ pubMeta \in [actor: {"None", "P", "A", "B"}, cancelledAtPub: BOOLEAN,
                    targetAtPub: 0..2, policyAtPub: 0..2, incAtPub: 0..2,
                    verifiedAtPub: BOOLEAN, actorTarget: 0..2,
                    actorPolicy: 0..2, actorInc: 0..2]
    /\ pubAckLost \in BOOLEAN
    /\ pubAckDelivered \in BOOLEAN
    /\ child2Checked \in BOOLEAN
    /\ graphRootCommitted \in BOOLEAN
    /\ budgetAvail \in 0..BudgetTotal
    /\ escrow \in [Actors -> 0..AttemptCost]
    /\ settled \in 0..BudgetTotal

InvSingleVerifiedPublication ==
    /\ pubCount <= 1
    /\ (winner # "None" => (pubCount = 1 /\ pubMeta.actor = winner /\ pubMeta.verifiedAtPub))

InvNoPostFenceOrCancelledPublication ==
    winner # "None" =>
        /\ ~pubMeta.cancelledAtPub
        /\ pubMeta.actorTarget = pubMeta.targetAtPub
        /\ pubMeta.actorPolicy = pubMeta.policyAtPub
        /\ (winner \in Workers => pubMeta.actorInc = pubMeta.incAtPub)

InvBudgetConservationAndPrimaryReserve ==
    /\ budgetAvail + escrow["P"] + escrow["A"] + escrow["B"] + settled = BudgetTotal
    /\ ((winner = "None" /\ ~jobCancelled /\ attemptState["P"] = "Idle")
        => budgetAvail >= PrimaryReserve)

InvGraphRootRequiresCheckedChildren ==
    graphRootCommitted =>
        (winner # "None" /\ child2Checked /\ ~jobCancelled /\ pubMeta.verifiedAtPub)

LivenessPoolProgress ==
    /\ <> ((graphRootCommitted /\ pubAckDelivered)
           \/ jobCancelled \/ targetGen = 2 \/ policyGen = 2)
    /\ [] (winner # "None" => <> pubAckDelivered)
=============================================================================
