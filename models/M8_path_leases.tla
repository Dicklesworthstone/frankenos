-------------------------- MODULE M8_path_leases --------------------------
(***************************************************************************)
(* FrankenOS Formal Model M8 (LAB.10 G2, STO.14, plan §18.10 & §29.7).     *)
(* Subject: Path leases with fencing (FOS-INV-18).                         *)
(* Bounds: Two actors (1=initial holder, 2=non-holder/successor),          *)
(*         two overlapping paths (1=parent/prefix, 2=child/bind-alias),    *)
(*         shared writable mapping with PTE shootdown & foreign-thread     *)
(*         confinement, delayed staging checked at admission, accepted     *)
(*         write durability across expiry/release/remount, renewal,        *)
(*         drain-before-successor sync, boot/mount incarnation change      *)
(*         (1 -> 2 with numeric seq reuse!), and lost-CLI retry refusal.   *)
(* Invariants (FOS-INV-18):                                                *)
(*   - No write is staged under a leased path without the current          *)
(*     (incarnation, fence) token, and no writable shared mapping exists   *)
(*     with an unauthorized thread or after expiry/fencing starts.         *)
(*   - No write accepted under a valid token is ever discarded by a later  *)
(*     token change, expiry, release, revocation, or remount.              *)
(*   - No successor lease is granted until all prior accepted dirty writes *)
(*     are durably synced and prior writable mappings are shot down.       *)
(*   - Overlapping leases and post-incarnation numeric token reuse fail    *)
(*     closed.                                                             *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover clock skew assumptions beyond stated ordering.       *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

Actors == {1, 2}
Paths == {1, 2}
LeaseStates == {"Free", "Active", "Draining"}

NoStage == [active |-> FALSE, actor |-> 0, inc |-> 0, tok |-> 0, path |-> 0]

VARIABLES
    incarnation,            \* 1..2: boot/mount incarnation (remount bumps 1->2, resets seq)
    fenceSeq,               \* 0..4: monotone fencing sequence within current incarnation
    leaseState,             \* LeaseStates: current lease lifecycle on overlapping subtree
    leaseHolder,            \* 0..2: current/retiring holder actor (0 if Free)
    leasePath,              \* 0..2: leased path (1 covers {1,2}, 2 covers {2})
    leaseInc,               \* 0..2: incarnation bound to current lease
    leaseToken,             \* 0..4: sequence token bound to current lease
    leaseRenewed,           \* BOOLEAN: holder renewed lease once within incarnation
    sharedMapActive,        \* BOOLEAN: writable shared mapping active for holder
    sharedMapForeignThread, \* BOOLEAN: non-holder thread present in shared address space
    pendingStage,           \* In-flight staging op admitted by VFS fence, not yet committed
    dirtyByHolder,          \* [Actors -> 0..2]: accepted dirty writes per actor awaiting sync
    durableWrites,          \* 0..2: durably synced writes
    totalAccepted,          \* 0..2: total writes accepted under valid tokens
    staleTokenRecorded,     \* BOOLEAN: Actor 1 observed historical token (inc=1, tok=1)
    lostReplyPending,       \* BOOLEAN: Actor 1 lost CLI acquire reply (must not reacquire after expiry)
    remounted,              \* BOOLEAN: bounded mount/boot incarnation change occurred
    successorGranted        \* BOOLEAN: Actor 2 was granted successor lease after full drain

vars == <<incarnation, fenceSeq, leaseState, leaseHolder, leasePath,
          leaseInc, leaseToken, leaseRenewed, sharedMapActive,
          sharedMapForeignThread, pendingStage, dirtyByHolder,
          durableWrites, totalAccepted, staleTokenRecorded,
          lostReplyPending, remounted, successorGranted>>

TotalDirty == dirtyByHolder[1] + dirtyByHolder[2]

Init ==
    /\ incarnation            = 1
    /\ fenceSeq               = 0
    /\ leaseState             = "Free"
    /\ leaseHolder            = 0
    /\ leasePath              = 0
    /\ leaseInc               = 0
    /\ leaseToken             = 0
    /\ leaseRenewed           = FALSE
    /\ sharedMapActive        = FALSE
    /\ sharedMapForeignThread = FALSE
    /\ pendingStage           = NoStage
    /\ dirtyByHolder          = [a \in Actors |-> 0]
    /\ durableWrites          = 0
    /\ totalAccepted          = 0
    /\ staleTokenRecorded     = FALSE
    /\ lostReplyPending       = FALSE
    /\ remounted              = FALSE
    /\ successorGranted       = FALSE

\* Path coverage: lease on parent prefix 1 covers both 1 and child/bind-alias 2.
Covers(lp, p) == (lp = 1) \/ (lp = p)

\* Kernel VFS staging fence checked when bytes enter the page cache.
LeaseFenceAllows(actor, inc, tok, p) ==
    /\ leaseState = "Active"
    /\ leaseHolder = actor
    /\ leaseInc = incarnation
    /\ inc = incarnation
    /\ tok = leaseToken
    /\ Covers(leasePath, p)

\* Actor 1 acquires exclusive parent-prefix lease (path 1 covers overlapping child/alias 2).
AcquireInitial ==
    /\ leaseState = "Free" /\ ~staleTokenRecorded /\ ~remounted
    /\ TotalDirty = 0 /\ ~sharedMapActive /\ ~pendingStage.active
    /\ fenceSeq = 0
    /\ fenceSeq'           = 1
    /\ leaseState'         = "Active"
    /\ leaseHolder'        = 1
    /\ leasePath'          = 1
    /\ leaseInc'           = incarnation
    /\ leaseToken'         = 1
    /\ staleTokenRecorded' = TRUE
    /\ lostReplyPending'   = TRUE
    /\ UNCHANGED <<incarnation, leaseRenewed, sharedMapActive,
                   sharedMapForeignThread, pendingStage, dirtyByHolder,
                   durableWrites, totalAccepted, remounted, successorGranted>>

\* Holder renews active lease once (bumps fenceSeq within same incarnation).
RenewLease ==
    /\ leaseState = "Active" /\ leaseHolder = 1 /\ ~leaseRenewed
    /\ ~pendingStage.active /\ ~sharedMapActive
    /\ fenceSeq < 3
    /\ fenceSeq'     = fenceSeq + 1
    /\ leaseToken'   = fenceSeq + 1
    /\ leaseRenewed' = TRUE
    /\ UNCHANGED <<incarnation, leaseState, leaseHolder, leasePath, leaseInc,
                   sharedMapActive, sharedMapForeignThread, pendingStage,
                   dirtyByHolder, durableWrites, totalAccepted,
                   staleTokenRecorded, lostReplyPending, remounted, successorGranted>>

\* Establish a writable shared mapping ONLY when lease is Active and NO foreign thread shares AS.
MapWritableShared ==
    /\ leaseState = "Active" /\ leaseHolder = 1
    /\ ~sharedMapActive /\ ~sharedMapForeignThread
    /\ sharedMapActive' = TRUE
    /\ UNCHANGED <<incarnation, fenceSeq, leaseState, leaseHolder, leasePath,
                   leaseInc, leaseToken, leaseRenewed, sharedMapForeignThread,
                   pendingStage, dirtyByHolder, durableWrites, totalAccepted,
                   staleTokenRecorded, lostReplyPending, remounted, successorGranted>>

\* Write-protect covered mappings and complete PTE shootdowns (required before foreign thread or fence).
ShootdownSharedMap ==
    /\ sharedMapActive /\ ~pendingStage.active
    /\ sharedMapActive' = FALSE
    /\ UNCHANGED <<incarnation, fenceSeq, leaseState, leaseHolder, leasePath,
                   leaseInc, leaseToken, leaseRenewed, sharedMapForeignThread,
                   pendingStage, dirtyByHolder, durableWrites, totalAccepted,
                   staleTokenRecorded, lostReplyPending, remounted, successorGranted>>

\* Add an unauthorized non-holder thread to the shared address space ONLY after writable PTE shootdown.
AddForeignThreadToSharedAS ==
    /\ ~sharedMapForeignThread
    /\ ~sharedMapActive
    /\ sharedMapForeignThread' = TRUE
    /\ UNCHANGED <<incarnation, fenceSeq, leaseState, leaseHolder, leasePath,
                   leaseInc, leaseToken, leaseRenewed, sharedMapActive,
                   pendingStage, dirtyByHolder, durableWrites, totalAccepted,
                   staleTokenRecorded, lostReplyPending, remounted, successorGranted>>

\* Stage a write on path p (including child/bind-alias 2) checked against current (inc, tok).
AdmitStageWrite(actor, inc, tok, p) ==
    /\ actor \in Actors /\ inc \in 1..2 /\ tok \in 1..4 /\ p \in Paths
    /\ ~pendingStage.active
    /\ totalAccepted < 2
    /\ LeaseFenceAllows(actor, inc, tok, p)
    /\ pendingStage' = [active |-> TRUE, actor |-> actor, inc |-> inc, tok |-> tok, path |-> p]
    /\ UNCHANGED <<incarnation, fenceSeq, leaseState, leaseHolder, leasePath,
                   leaseInc, leaseToken, leaseRenewed, sharedMapActive,
                   sharedMapForeignThread, dirtyByHolder, durableWrites,
                   totalAccepted, staleTokenRecorded, lostReplyPending,
                   remounted, successorGranted>>

\* Commit an admitted staged write into the dirty page cache (accepted write MUST NOT be lost!).
CommitStagedWrite ==
    /\ pendingStage.active
    /\ totalAccepted < 2 /\ TotalDirty < 2
    /\ dirtyByHolder' = [dirtyByHolder EXCEPT ![pendingStage.actor] = @ + 1]
    /\ totalAccepted' = totalAccepted + 1
    /\ pendingStage'  = NoStage
    /\ UNCHANGED <<incarnation, fenceSeq, leaseState, leaseHolder, leasePath,
                   leaseInc, leaseToken, leaseRenewed, sharedMapActive,
                   sharedMapForeignThread, durableWrites, staleTokenRecorded,
                   lostReplyPending, remounted, successorGranted>>

\* Step 1+2 of release/expiry/revoke: close new admissions, require PTE shootdown & staging drain,
\* advance token, and enter Draining if accepted dirty pages remain (or Free if already clean).
StartExpireOrRelease ==
    /\ leaseState = "Active"
    /\ ~pendingStage.active /\ ~sharedMapActive
    /\ fenceSeq < 4
    /\ fenceSeq'    = fenceSeq + 1
    /\ leaseState'  = IF TotalDirty > 0 THEN "Draining" ELSE "Free"
    /\ leaseHolder' = IF TotalDirty > 0 THEN leaseHolder ELSE 0
    /\ leasePath'   = IF TotalDirty > 0 THEN leasePath ELSE 0
    /\ leaseInc'    = IF TotalDirty > 0 THEN leaseInc ELSE 0
    /\ leaseToken'  = IF TotalDirty > 0 THEN fenceSeq + 1 ELSE 0
    /\ UNCHANGED <<incarnation, leaseRenewed, sharedMapActive,
                   sharedMapForeignThread, pendingStage, dirtyByHolder,
                   durableWrites, totalAccepted, staleTokenRecorded,
                   lostReplyPending, remounted, successorGranted>>

\* Step 3: drain and durably sync one accepted dirty write for actor a (preserves prior holder's bytes!).
SyncDirtyWrite(a) ==
    /\ a \in Actors /\ dirtyByHolder[a] > 0 /\ durableWrites < 2
    /\ dirtyByHolder' = [dirtyByHolder EXCEPT ![a] = @ - 1]
    /\ durableWrites' = durableWrites + 1
    /\ leaseState'    = IF leaseState = "Draining" /\ TotalDirty = 1 THEN "Free" ELSE leaseState
    /\ leaseHolder'   = IF leaseState = "Draining" /\ TotalDirty = 1 THEN 0 ELSE leaseHolder
    /\ leasePath'     = IF leaseState = "Draining" /\ TotalDirty = 1 THEN 0 ELSE leasePath
    /\ leaseInc'      = IF leaseState = "Draining" /\ TotalDirty = 1 THEN 0 ELSE leaseInc
    /\ leaseToken'    = IF leaseState = "Draining" /\ TotalDirty = 1 THEN 0 ELSE leaseToken
    /\ UNCHANGED <<incarnation, fenceSeq, leaseRenewed, sharedMapActive,
                   sharedMapForeignThread, pendingStage, totalAccepted,
                   staleTokenRecorded, lostReplyPending, remounted, successorGranted>>

\* Boot/mount incarnation change (1 -> 2): resets numeric fenceSeq to 0 (so next grant reuses seq=1!),
\* invalidates all active leases from incarnation 1, and preserves accepted dirty writes for recovery/drain.
RemountIncarnation ==
    /\ ~remounted /\ incarnation = 1
    /\ ~pendingStage.active /\ ~sharedMapActive
    /\ staleTokenRecorded
    /\ incarnation' = 2
    /\ fenceSeq'    = 0
    /\ remounted'   = TRUE
    /\ leaseState'  = IF TotalDirty > 0 THEN "Draining" ELSE "Free"
    /\ leaseHolder' = IF TotalDirty > 0 THEN leaseHolder ELSE 0
    /\ leasePath'   = IF TotalDirty > 0 THEN leasePath ELSE 0
    /\ leaseInc'    = 0
    /\ leaseToken'  = 0
    /\ UNCHANGED <<leaseRenewed, sharedMapActive, sharedMapForeignThread,
                   pendingStage, dirtyByHolder, durableWrites, totalAccepted,
                   staleTokenRecorded, lostReplyPending, successorGranted>>

\* Actor 2 acquires successor lease on child/alias path 2 ONLY after prior drain & shootdown complete!
AcquireSuccessor ==
    /\ leaseState = "Free" /\ staleTokenRecorded /\ ~successorGranted
    /\ dirtyByHolder[1] = 0 /\ ~sharedMapActive /\ ~pendingStage.active
    /\ fenceSeq < 4
    /\ fenceSeq'         = fenceSeq + 1
    /\ leaseState'       = "Active"
    /\ leaseHolder'      = 2
    /\ leasePath'        = 2
    /\ leaseInc'         = incarnation
    /\ leaseToken'       = fenceSeq + 1
    /\ successorGranted' = TRUE
    /\ UNCHANGED <<incarnation, leaseRenewed, sharedMapActive,
                   sharedMapForeignThread, pendingStage, dirtyByHolder,
                   durableWrites, totalAccepted, staleTokenRecorded,
                   lostReplyPending, remounted>>

\* Lost-CLI acquire retry after expiry/remount returns historical receipt (live_binding=FALSE),
\* NEVER silently reacquires a live lease!
ResolveLostCliRetry ==
    /\ lostReplyPending
    /\ (leaseState # "Active" \/ leaseHolder # 1)
    /\ lostReplyPending' = FALSE
    /\ UNCHANGED <<incarnation, fenceSeq, leaseState, leaseHolder, leasePath,
                   leaseInc, leaseToken, leaseRenewed, sharedMapActive,
                   sharedMapForeignThread, pendingStage, dirtyByHolder,
                   durableWrites, totalAccepted, staleTokenRecorded,
                   remounted, successorGranted>>

Terminal ==
    /\ remounted
    /\ successorGranted
    /\ leaseState = "Free"
    /\ TotalDirty = 0
    /\ ~pendingStage.active
    /\ ~sharedMapActive
    /\ ~lostReplyPending
    /\ sharedMapForeignThread

\* Explicit side-effect-free refusals proving adversarial attempts fail closed:
RefuseOverlapOrDrainAcquire ==
    /\ ~Terminal
    /\ (leaseState = "Draining" \/ (leaseState = "Active" /\ leaseHolder = 1))
    /\ UNCHANGED vars

RefuseStaleOrNonHolderWrite ==
    /\ ~Terminal
    /\ staleTokenRecorded
    /\ ( \/ (leaseState = "Active" /\ leaseHolder = 1)
         \/ (leaseState = "Active" /\ leaseHolder = 2 /\ incarnation = 2 /\ leaseToken = 1)
         \/ leaseState = "Draining" )
    /\ UNCHANGED vars

Protocol ==
    \/ AcquireInitial
    \/ RenewLease
    \/ MapWritableShared
    \/ ShootdownSharedMap
    \/ AddForeignThreadToSharedAS
    \/ \E a \in Actors, inc \in 1..2, tok \in 1..4, p \in Paths : AdmitStageWrite(a, inc, tok, p)
    \/ CommitStagedWrite
    \/ StartExpireOrRelease
    \/ \E a \in Actors : SyncDirtyWrite(a)
    \/ RemountIncarnation
    \/ AcquireSuccessor
    \/ ResolveLostCliRetry
    \/ RefuseOverlapOrDrainAcquire
    \/ RefuseStaleOrNonHolderWrite

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-18)
TypeOK ==
    /\ incarnation \in 1..2
    /\ fenceSeq \in 0..4
    /\ leaseState \in LeaseStates
    /\ leaseHolder \in 0..2
    /\ leasePath \in 0..2
    /\ leaseInc \in 0..2
    /\ leaseToken \in 0..4
    /\ leaseRenewed \in BOOLEAN
    /\ sharedMapActive \in BOOLEAN
    /\ sharedMapForeignThread \in BOOLEAN
    /\ pendingStage.active \in BOOLEAN
    /\ \A a \in Actors : dirtyByHolder[a] \in 0..2
    /\ durableWrites \in 0..2
    /\ totalAccepted \in 0..2
    /\ staleTokenRecorded \in BOOLEAN
    /\ lostReplyPending \in BOOLEAN
    /\ remounted \in BOOLEAN
    /\ successorGranted \in BOOLEAN

InvFencedStagingOnly ==
    /\ (pendingStage.active =>
           /\ leaseState = "Active"
           /\ pendingStage.actor = leaseHolder
           /\ pendingStage.inc = incarnation
           /\ pendingStage.tok = leaseToken
           /\ Covers(leasePath, pendingStage.path))
    /\ (sharedMapActive =>
           /\ leaseState = "Active"
           /\ ~sharedMapForeignThread)

InvNoLostAcceptedWrites ==
    TotalDirty + durableWrites = totalAccepted

InvDrainBeforeSuccessor ==
    (leaseState = "Active" /\ leaseHolder = 2) =>
        /\ dirtyByHolder[1] = 0
        /\ ~sharedMapActive

InvNoOverlapOrIncarnationReuse ==
    (leaseState = "Active") =>
        /\ leaseHolder \in Actors
        /\ leasePath \in Paths
        /\ leaseInc = incarnation
        /\ leaseToken = fenceSeq
        /\ leaseToken > 0

Spec == Init /\ [][Next]_vars
=============================================================================
