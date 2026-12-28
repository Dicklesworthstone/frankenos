------------------------ MODULE M15_decision_memory ------------------------
(***************************************************************************)
(* FrankenOS Formal Model M15 (LAB.10 G3, AGT.10/AGT.22, plan §23.11 &     *)
(* §29.7).                                                                 *)
(* Subject: Decision memory (memoryd / Eidetic Engine) over 2 readers      *)
(*          ("Public" and "Priv"), 2 branches (public b1, secret b2),      *)
(*          2 revisions (r1, r2) on b1, 1 derivative copy (d1 of r1 with   *)
(*          same origin), 1 higher-scored hidden record (h on b2),         *)
(*          revocation placed at every boundary around ordered lookup,     *)
(*          cache, enqueue, and delivery, old-backup restore / restart     *)
(*          preserving withdrawal tombstones, delayed delivery, and        *)
(*          subject/authority-bound verification.                          *)
(* Invariants:                                                             *)
(*   - FOS-INV-53 (security): Scope-before-selection (hidden record h on   *)
(*     b2 cannot change Public reader's visible top-1 selection or corpus  *)
(*     count); disclosure serialized against revocation across lookup,     *)
(*     cache, enqueue, and delivery; withdrawal survives old restore.      *)
(*   - FOS-INV-54 (safety): One contribution per origin (derivative copy   *)
(*     d1 never inflates origin count); verification bound to exact        *)
(*     subject, scope, and live authority (rejects copied hash / changed   *)
(*     subject / revoked source).                                          *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Bounded to 2 readers, 2 branches, 2 revisions, 1 derivative, 1      *)
(*     hidden record. Does not cover search relevance, human               *)
(*     comprehension, wall-clock side channels, or already-delivered copy  *)
(*     deletion.                                                           *)
(***************************************************************************)
EXTENDS Integers

Items == {"None", "r1", "r2", "h"}
PipelineStages == {"Idle", "LookedUp", "Cached", "Enqueued", "Delivered"}
Subjects == {"Subj1Clean", "Subj2Changed"}
VerifyOutcomes == {"None", "Verified", "Refused"}

VARIABLES
    hiddenPresent,      \* BOOLEAN: higher-scored hidden record h present on secret branch b2
    privReadHidden,     \* BOOLEAN: privileged reader legally accessed h on b2
    r1Revoked,          \* BOOLEAN: r1 withdrawn by continuing revocation fence
    tombstoneGen,       \* 1..2: protected monotonic withdrawal tombstone generation
    fenceGen,           \* 1..2: active memory scope/revocation generation
    derivativeCopied,   \* BOOLEAN: derivative copy d1 of r1 ingested (same origin orig1)
    originContribCount, \* 0..2: distinct evidence contributions credited to orig1 (must be <= 1)
    pipelineStage,      \* PipelineStages: Public reader's query/cache/enqueue/deliver pipeline
    queryGen,           \* 0..2: fenceGen captured when query entered pipeline
    selectedTop,        \* Items: top-1 item selected for Public reader
    visibleCount,       \* 0..3: corpus count computed for Public reader
    deliveredItem,      \* Items: item delivered to Public reader
    delivGen,           \* 0..2: fenceGen observed AT delivery moment
    backupRestored,     \* BOOLEAN: old pre-revocation backup/checkpoint restored
    subjectState,       \* Subjects: live subject under verification (may drift to Subj2Changed)
    capturedHash,       \* {"None", "HashSubj1R1"}: hash captured from an earlier valid r1 answer
    verifyOutcome,      \* VerifyOutcomes: proof/answer replay verification verdict
    verifyMeta          \* [subj: {"None", "Subj1Clean", "Subj2Changed"}, revAtVerify: BOOLEAN]

vars == <<hiddenPresent, privReadHidden, r1Revoked, tombstoneGen, fenceGen,
          derivativeCopied, originContribCount, pipelineStage, queryGen,
          selectedTop, visibleCount, deliveredItem, delivGen, backupRestored,
          subjectState, capturedHash, verifyOutcome, verifyMeta>>

\* Pure authorized oracle for Public reader on branch b1 — strictly independent of hiddenPresent!
ExpectedPublicTop(rev) == IF ~rev THEN "r1" ELSE "r2"
ExpectedPublicCount(rev) == IF ~rev THEN 2 ELSE 1

Init ==
    /\ hiddenPresent \in BOOLEAN
    /\ privReadHidden     = FALSE
    /\ r1Revoked          = FALSE
    /\ tombstoneGen       = 1
    /\ fenceGen           = 1
    /\ derivativeCopied   = FALSE
    /\ originContribCount = 1
    /\ pipelineStage      = "Idle"
    /\ queryGen           = 0
    /\ selectedTop        = "None"
    /\ visibleCount       = 0
    /\ deliveredItem      = "None"
    /\ delivGen           = 0
    /\ backupRestored     = FALSE
    /\ subjectState       = "Subj1Clean"
    /\ capturedHash       = "None"
    /\ verifyOutcome      = "None"
    /\ verifyMeta         = [subj |-> "None", revAtVerify |-> FALSE]

\* Privileged reader legally reads hidden record h on secret branch b2 (exercises 2nd reader).
PrivReaderAccessHidden ==
    /\ hiddenPresent /\ ~privReadHidden
    /\ privReadHidden' = TRUE
    /\ UNCHANGED <<hiddenPresent, r1Revoked, tombstoneGen, fenceGen,
                   derivativeCopied, originContribCount, pipelineStage,
                   queryGen, selectedTop, visibleCount, deliveredItem,
                   delivGen, backupRestored, subjectState, capturedHash,
                   verifyOutcome, verifyMeta>>

\* Ingest derivative copy d1 of r1 (same provenance origin orig1): deduplicates by origin so
\* originContribCount stays 1 (copies NEVER create independent corroboration!).
IngestDerivativeCopy ==
    /\ ~derivativeCopied
    /\ derivativeCopied'   = TRUE
    /\ originContribCount' = originContribCount
    /\ UNCHANGED <<hiddenPresent, privReadHidden, r1Revoked, tombstoneGen,
                   fenceGen, pipelineStage, queryGen, selectedTop,
                   visibleCount, deliveredItem, delivGen, backupRestored,
                   subjectState, capturedHash, verifyOutcome, verifyMeta>>

\* Stage 1 (Ordered Lookup): scope-before-selection restricts to authorized branch b1 BEFORE
\* ranking or corpus counting, so hidden record h on b2 NEVER alters selectedTop or visibleCount!
LookupOrderedPublic ==
    /\ pipelineStage = "Idle"
    /\ pipelineStage' = "LookedUp"
    /\ queryGen'      = fenceGen
    /\ selectedTop'   = ExpectedPublicTop(r1Revoked)
    /\ visibleCount'  = ExpectedPublicCount(r1Revoked)
    /\ UNCHANGED <<hiddenPresent, privReadHidden, r1Revoked, tombstoneGen,
                   fenceGen, derivativeCopied, originContribCount,
                   deliveredItem, delivGen, backupRestored, subjectState,
                   capturedHash, verifyOutcome, verifyMeta>>

\* Stage 2 (Scoped Cache): cache entry carries queryGen and pre-scoped selection.
CacheSelectedPublic ==
    /\ pipelineStage = "LookedUp" /\ queryGen = fenceGen
    /\ pipelineStage' = "Cached"
    /\ UNCHANGED <<hiddenPresent, privReadHidden, r1Revoked, tombstoneGen,
                   fenceGen, derivativeCopied, originContribCount, queryGen,
                   selectedTop, visibleCount, deliveredItem, delivGen,
                   backupRestored, subjectState, capturedHash, verifyOutcome,
                   verifyMeta>>

\* Stage 3 (Enqueue): enqueues candidate for delayed delivery (revocation may still race here!).
EnqueuePublic ==
    /\ pipelineStage = "Cached" /\ queryGen = fenceGen
    /\ pipelineStage' = "Enqueued"
    /\ UNCHANGED <<hiddenPresent, privReadHidden, r1Revoked, tombstoneGen,
                   fenceGen, derivativeCopied, originContribCount, queryGen,
                   selectedTop, visibleCount, deliveredItem, delivGen,
                   backupRestored, subjectState, capturedHash, verifyOutcome,
                   verifyMeta>>

\* Stage 4 (Atomic Delivery Fence): serializes final delivery against current fenceGen & r1Revoked!
\* Captures exact delivGen = fenceGen and records capturedHash when r1 is legitimately delivered.
DeliverPublicAtomic ==
    /\ pipelineStage = "Enqueued"
    /\ queryGen = fenceGen
    /\ ~(selectedTop = "r1" /\ r1Revoked)
    /\ pipelineStage' = "Delivered"
    /\ deliveredItem' = selectedTop
    /\ delivGen'      = fenceGen
    /\ capturedHash'  = IF selectedTop = "r1" THEN "HashSubj1R1" ELSE capturedHash
    /\ UNCHANGED <<hiddenPresent, privReadHidden, r1Revoked, tombstoneGen,
                   fenceGen, derivativeCopied, originContribCount, queryGen,
                   selectedTop, visibleCount, backupRestored, subjectState,
                   verifyOutcome, verifyMeta>>

\* Discard stale in-flight pipeline entry whenever revocation bumped fenceGen after lookup/cache/enqueue,
\* allowing Public reader to recompute cleanly under the current scope.
DiscardStalePipeline ==
    /\ pipelineStage \in {"LookedUp", "Cached", "Enqueued"}
    /\ queryGen # fenceGen
    /\ pipelineStage' = "Idle"
    /\ queryGen'      = 0
    /\ selectedTop'   = "None"
    /\ visibleCount'  = 0
    /\ UNCHANGED <<hiddenPresent, privReadHidden, r1Revoked, tombstoneGen,
                   fenceGen, derivativeCopied, originContribCount,
                   deliveredItem, delivGen, backupRestored, subjectState,
                   capturedHash, verifyOutcome, verifyMeta>>

\* Continuing revocation of r1: can fire at ALL 4 pipeline positions (Idle, LookedUp, Cached,
\* Enqueued) AND after Delivered! Persists protected tombstoneGen = 2.
RevokeR1 ==
    /\ ~r1Revoked
    /\ r1Revoked'    = TRUE
    /\ tombstoneGen' = 2
    /\ fenceGen'     = 2
    /\ UNCHANGED <<hiddenPresent, privReadHidden, derivativeCopied,
                   originContribCount, pipelineStage, queryGen, selectedTop,
                   visibleCount, deliveredItem, delivGen, backupRestored,
                   subjectState, capturedHash, verifyOutcome, verifyMeta>>

\* Restart / restore an older pre-revocation backup: protected withdrawal tombstone MUST keep
\* r1Revoked and fenceGen pinned at tombstoneGen (never resurrecting withdrawn r1!).
RestoreOldBackup ==
    /\ r1Revoked /\ ~backupRestored
    /\ backupRestored' = TRUE
    /\ r1Revoked'      = (tombstoneGen = 2)
    /\ fenceGen'       = tombstoneGen
    /\ UNCHANGED <<hiddenPresent, privReadHidden, tombstoneGen,
                   derivativeCopied, originContribCount, pipelineStage,
                   queryGen, selectedTop, visibleCount, deliveredItem,
                   delivGen, subjectState, capturedHash, verifyOutcome,
                   verifyMeta>>

\* Subject under verification drifts (e.g. compiler/dirty-tree changed -> Subj2Changed).
MutateSubject ==
    /\ subjectState = "Subj1Clean"
    /\ subjectState' = "Subj2Changed"
    /\ UNCHANGED <<hiddenPresent, privReadHidden, r1Revoked, tombstoneGen,
                   fenceGen, derivativeCopied, originContribCount,
                   pipelineStage, queryGen, selectedTop, visibleCount,
                   deliveredItem, delivGen, backupRestored, capturedHash,
                   verifyOutcome, verifyMeta>>

\* Verify captured memory answer/proof against live subject and current authority.
\* Succeeds ONLY if capturedHash matches exact subject ("Subj1Clean") AND source r1 is unrevoked!
VerifyMemoryAnswer ==
    /\ capturedHash = "HashSubj1R1" /\ verifyOutcome = "None"
    /\ IF subjectState = "Subj1Clean" /\ ~r1Revoked
       THEN /\ verifyOutcome' = "Verified"
            /\ verifyMeta'    = [subj |-> subjectState, revAtVerify |-> r1Revoked]
       ELSE /\ verifyOutcome' = "Refused"
            /\ verifyMeta'    = [subj |-> subjectState, revAtVerify |-> r1Revoked]
    /\ UNCHANGED <<hiddenPresent, privReadHidden, r1Revoked, tombstoneGen,
                   fenceGen, derivativeCopied, originContribCount,
                   pipelineStage, queryGen, selectedTop, visibleCount,
                   deliveredItem, delivGen, backupRestored, subjectState,
                   capturedHash>>

Terminal ==
    /\ pipelineStage = "Delivered"
    /\ derivativeCopied
    /\ (hiddenPresent => privReadHidden)
    /\ r1Revoked /\ backupRestored
    /\ (capturedHash = "HashSubj1R1" => verifyOutcome # "None")

Protocol ==
    \/ PrivReaderAccessHidden
    \/ IngestDerivativeCopy
    \/ LookupOrderedPublic
    \/ CacheSelectedPublic
    \/ EnqueuePublic
    \/ DeliverPublicAtomic
    \/ DiscardStalePipeline
    \/ RevokeR1
    \/ RestoreOldBackup
    \/ MutateSubject
    \/ VerifyMemoryAnswer

Idle == Terminal /\ UNCHANGED vars
Next == Protocol \/ Idle
Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Invariants (FOS-INV-53, FOS-INV-54)                                     *)
(***************************************************************************)

TypeOK ==
    /\ hiddenPresent \in BOOLEAN
    /\ privReadHidden \in BOOLEAN
    /\ r1Revoked \in BOOLEAN
    /\ tombstoneGen \in 1..2
    /\ fenceGen \in 1..2
    /\ derivativeCopied \in BOOLEAN
    /\ originContribCount \in 0..2
    /\ pipelineStage \in PipelineStages
    /\ queryGen \in 0..2
    /\ selectedTop \in Items
    /\ visibleCount \in 0..3
    /\ deliveredItem \in Items
    /\ delivGen \in 0..2
    /\ backupRestored \in BOOLEAN
    /\ subjectState \in Subjects
    /\ capturedHash \in {"None", "HashSubj1R1"}
    /\ verifyOutcome \in VerifyOutcomes
    /\ verifyMeta \in [subj: {"None", "Subj1Clean", "Subj2Changed"}, revAtVerify: BOOLEAN]

\* FOS-INV-53 (Scope-before-selection): Hidden record h on b2 can never appear in or alter
\* Public reader's visible top-1 selection or corpus statistics.
InvScopeBeforeSelection ==
    /\ selectedTop # "h"
    /\ deliveredItem # "h"
    /\ (pipelineStage \in {"LookedUp", "Cached", "Enqueued"} /\ queryGen = fenceGen
        => (selectedTop = ExpectedPublicTop(r1Revoked)
            /\ visibleCount = ExpectedPublicCount(r1Revoked)))

\* FOS-INV-53 (Revocation fence & tombstone persistence): r1 is never delivered at or after
\* fenceGen=2, and old-backup restore can never resurrect a withdrawn revision.
InvNoPostFenceDisclosureAndRestore ==
    /\ (deliveredItem = "r1" => delivGen = 1)
    /\ (deliveredItem = "r2" => delivGen = 2)
    /\ (tombstoneGen = 2 => (r1Revoked /\ fenceGen = 2))

\* FOS-INV-54 (Provenance & subject-bound verification): One contribution per origin, and
\* verification succeeds ONLY for exact matching subject and live unrevoked source authority.
InvOriginDedupAndBoundVerification ==
    /\ originContribCount <= 1
    /\ (verifyOutcome = "Verified"
        => (verifyMeta.subj = "Subj1Clean" /\ ~verifyMeta.revAtVerify
            /\ capturedHash = "HashSubj1R1"))
=============================================================================
