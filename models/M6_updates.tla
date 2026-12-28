----------------------------- MODULE M6_updates -----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M6 (LAB.10 G3, STA.08, plan §21.3 & §29.7,       *)
(* docs/spec/updates.md).                                                  *)
(* Subject: A/B immutable slot updates, inactive-slot staging with power   *)
(*          cuts, cold selector vs warm health ledger separation, bounded  *)
(*          3-attempt trial boots (threshold k=2 distinct healthy boots,   *)
(*          unique boot IDs, watchdog rollback, failed-trial               *)
(*          disqualification), separate R3 FloorPending NV rollback-floor  *)
(*          fence (pre-separator loader-only increment, lost-reply         *)
(*          reconciliation without double advance), spent single-use       *)
(*          authority surviving rollback, and post-commit format migration *)
(*          fenced against eligible fallback/recovery readers and stale    *)
(*          write generations.                                             *)
(* Invariant:                                                              *)
(*   - FOS-INV-26 (safety): Commit requires configured k healthy boots     *)
(*     within 3 attempts; rollback floor is monotone and loader-only;      *)
(*     committed slot is untouched during updates; no launch through a     *)
(*     pending floor fence; no incompatible migration while an old         *)
(*     fallback/recovery reader remains eligible; no stale writer or       *)
(*     spent-authority rewind across rollback or migration.                *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Abstracts physical TPM 2.0 NV hardware, FAT/ESP block layout, and   *)
(*     boot-loader machine code; bounded to 2 slots, k=2, 3 attempts, and  *)
(*     versions/floors/write-generations 1..2.                             *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

Slots == {"A", "B"}
BootIds == 1..3
WriteGens == 1..2
SlotStates == {"CommittedV1", "Empty", "StagingPartial", "StagedV2",
               "CommittedV2", "FallbackV1", "RetiredV1"}
Phases == {"Idle", "Staging", "Staged", "Trial", "FloorPending",
           "Committed", "RolledBack"}
NvWriters == {"None", "PreSepLoader", "PostSepRuntime"}

ThresholdK == 2
MaxAttempts == 3

VARIABLES
    committedSlot,        \* Slots: authoritative committed slot ("A" -> "B")
    slotState,            \* [Slots -> SlotStates]: per-slot image lifecycle
    phase,                \* Phases: cold update state machine phase
    attemptsUsed,         \* 0..3: total trial boot attempts debited in cold journal
    activeBootId,         \* 0..3: currently executing trial boot ID (0 = none)
    usedBootIds,          \* SUBSET BootIds: all boot IDs ever debited (never reused)
    warmHealthBootId,     \* 0..3: warm-ledger health declaration for activeBootId
    creditedBootIds,      \* SUBSET BootIds: distinct healthy boots credited in cold selector
    trialDisqualified,    \* BOOLEAN: failed trial (id, digest) disqualified after rollback
    coldFloor,            \* 1..2: cold selector target/authoritative floor
    nvFloor,              \* 1..2: monotonic NV anti-rollback floor counter
    nvIncrCalls,          \* 0..2: physical NV increment invocations (must be <= 1 for 1->2)
    nvReplyLost,          \* BOOLEAN: lost reply after NV counter increment
    lastNvWriter,         \* NvWriters: provenance of last NV increment caller
    inLoaderPreSep,       \* BOOLEAN: loader is in pre-separator reconciliation phase
    opBootSlot,           \* {"None", "A", "B"}: currently launched operational slot
    grantSpent,           \* BOOLEAN: persistent monotonic spent-authority store (survives rollback)
    grantUseCount,        \* 0..2: total redemptions of single-use grant (must be <= 1)
    fallbackEligible,     \* BOOLEAN: whether Slot A v1 remains eligible operational fallback
    recoveryReaderPinned, \* BOOLEAN: whether dual-generation recovery reader is pinned
    writeGen,             \* WriteGens: authoritative Witness/FS write format generation
    lastWrite,            \* [writerGen: 0..2, activeGen: WriteGens]: last authoritative write provenance
    writesDone            \* 0..2: bounded count of authoritative format writes

vars == <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
          usedBootIds, warmHealthBootId, creditedBootIds, trialDisqualified,
          coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,
          inLoaderPreSep, opBootSlot, grantSpent, grantUseCount,
          fallbackEligible, recoveryReaderPinned, writeGen, lastWrite,
          writesDone>>

\* Total distinct healthy credits including an unharvested warm declaration for activeBootId.
EffectiveCredits ==
    IF activeBootId # 0 /\ warmHealthBootId = activeBootId
    THEN creditedBootIds \cup {activeBootId}
    ELSE creditedBootIds

Init ==
    /\ committedSlot        = "A"
    /\ slotState            = [s \in Slots |-> IF s = "A" THEN "CommittedV1" ELSE "Empty"]
    /\ phase                = "Idle"
    /\ attemptsUsed         = 0
    /\ activeBootId         = 0
    /\ usedBootIds          = {}
    /\ warmHealthBootId     = 0
    /\ creditedBootIds      = {}
    /\ trialDisqualified    = FALSE
    /\ coldFloor            = 1
    /\ nvFloor              = 1
    /\ nvIncrCalls          = 0
    /\ nvReplyLost          = FALSE
    /\ lastNvWriter         = "None"
    /\ inLoaderPreSep       = FALSE
    /\ opBootSlot           = "A"
    /\ grantSpent           = FALSE
    /\ grantUseCount        = 0
    /\ fallbackEligible     = TRUE
    /\ recoveryReaderPinned = TRUE
    /\ writeGen             = 1
    /\ lastWrite            = [writerGen |-> 0, activeGen |-> 1]
    /\ writesDone           = 0

\* Stage payload chunks strictly into inactive slot B (committed slot A untouched).
StageInactiveChunk ==
    /\ phase = "Idle" /\ slotState["B"] = "Empty"
    /\ phase'     = "Staging"
    /\ slotState' = [slotState EXCEPT !["B"] = "StagingPartial"]
    /\ UNCHANGED <<committedSlot, attemptsUsed, activeBootId, usedBootIds,
                   warmHealthBootId, creditedBootIds, trialDisqualified,
                   coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,
                   inLoaderPreSep, opBootSlot, grantSpent, grantUseCount,
                   fallbackEligible, recoveryReaderPinned, writeGen,
                   lastWrite, writesDone>>

\* Power cut mid-staging leaves committed slot A untouched and discards partial B.
CutPowerDuringStaging ==
    /\ phase = "Staging" /\ slotState["B"] = "StagingPartial"
    /\ phase'     = "Idle"
    /\ slotState' = [slotState EXCEPT !["B"] = "Empty"]
    /\ UNCHANGED <<committedSlot, attemptsUsed, activeBootId, usedBootIds,
                   warmHealthBootId, creditedBootIds, trialDisqualified,
                   coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,
                   inLoaderPreSep, opBootSlot, grantSpent, grantUseCount,
                   fallbackEligible, recoveryReaderPinned, writeGen,
                   lastWrite, writesDone>>

\* Complete readback verification publishes staged inactive slot B.
VerifyStagedSlot ==
    /\ phase = "Staging" /\ slotState["B"] = "StagingPartial"
    /\ phase'     = "Staged"
    /\ slotState' = [slotState EXCEPT !["B"] = "StagedV2"]
    /\ UNCHANGED <<committedSlot, attemptsUsed, activeBootId, usedBootIds,
                   warmHealthBootId, creditedBootIds, trialDisqualified,
                   coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,
                   inLoaderPreSep, opBootSlot, grantSpent, grantUseCount,
                   fallbackEligible, recoveryReaderPinned, writeGen,
                   lastWrite, writesDone>>

\* Arm reversible R2 trial (3 attempts, 0 credits, k=2 threshold, no active boot yet).
ArmTrial ==
    /\ phase = "Staged" /\ slotState["B"] = "StagedV2" /\ ~trialDisqualified
    /\ phase'            = "Trial"
    /\ attemptsUsed'     = 0
    /\ activeBootId'     = 0
    /\ warmHealthBootId' = 0
    /\ creditedBootIds'  = {}
    /\ opBootSlot'       = "None"
    /\ UNCHANGED <<committedSlot, slotState, usedBootIds, trialDisqualified,
                   coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,
                   inLoaderPreSep, grantSpent, grantUseCount, fallbackEligible,
                   recoveryReaderPinned, writeGen, lastWrite, writesDone>>

\* Debit a fresh trial attempt in cold journal, harvest any prior warm credit for activeBootId,
\* reserve a unique never-reused boot ID, and launch trial slot B.
DebitTrialBoot ==
    /\ phase = "Trial"
    /\ attemptsUsed < MaxAttempts
    /\ Cardinality(EffectiveCredits) < ThresholdK
    /\ LET nextId == attemptsUsed + 1
       IN /\ nextId \notin usedBootIds
          /\ attemptsUsed'     = nextId
          /\ activeBootId'     = nextId
          /\ usedBootIds'      = usedBootIds \cup {nextId}
          /\ creditedBootIds'  = EffectiveCredits
          /\ warmHealthBootId' = 0
          /\ opBootSlot'       = "B"
    /\ UNCHANGED <<committedSlot, slotState, phase, trialDisqualified,
                   coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,
                   inLoaderPreSep, grantSpent, grantUseCount, fallbackEligible,
                   recoveryReaderPinned, writeGen, lastWrite, writesDone>>

\* Warm ledger records an authenticated health declaration for the current active trial boot.
\* Warm evidence alone NEVER mutates committedSlot or cold selector credits directly.
RecordWarmHealth ==
    /\ phase = "Trial" /\ activeBootId # 0 /\ opBootSlot = "B"
    /\ warmHealthBootId = 0
    /\ warmHealthBootId' = activeBootId
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
                   usedBootIds, creditedBootIds, trialDisqualified, coldFloor,
                   nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,
                   inLoaderPreSep, opBootSlot, grantSpent, grantUseCount,
                   fallbackEligible, recoveryReaderPinned, writeGen,
                   lastWrite, writesDone>>

\* Watchdog reset or power loss during trial without health: attempt is spent, zero credit.
WatchdogOrPowerCutTrial ==
    /\ phase = "Trial" /\ activeBootId # 0 /\ warmHealthBootId = 0
    /\ activeBootId' = 0
    /\ opBootSlot'   = "None"
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, usedBootIds,
                   warmHealthBootId, creditedBootIds, trialDisqualified,
                   coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,
                   inLoaderPreSep, grantSpent, grantUseCount, fallbackEligible,
                   recoveryReaderPinned, writeGen, lastWrite, writesDone>>

\* Single-use grant spent during a trial boot on slot B; recorded in independent monotonic store.
SpendGrantInTrial ==
    /\ phase = "Trial" /\ opBootSlot = "B" /\ ~grantSpent
    /\ grantSpent'    = TRUE
    /\ grantUseCount' = grantUseCount + 1
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
                   usedBootIds, warmHealthBootId, creditedBootIds,
                   trialDisqualified, coldFloor, nvFloor, nvIncrCalls,
                   nvReplyLost, lastNvWriter, inLoaderPreSep, opBootSlot,
                   fallbackEligible, recoveryReaderPinned, writeGen,
                   lastWrite, writesDone>>

\* Once k=2 distinct healthy boots are achieved, publish commit + R3 FloorPending fence atomically.
\* Blocks all operational launches until pre-separator loader reconciles nvFloor == coldFloor.
CommitWithFloorPending ==
    /\ phase = "Trial"
    /\ Cardinality(EffectiveCredits) >= ThresholdK
    /\ creditedBootIds'  = EffectiveCredits
    /\ warmHealthBootId' = 0
    /\ activeBootId'     = 0
    /\ committedSlot'    = "B"
    /\ slotState'        = [slotState EXCEPT !["A"] = "FallbackV1", !["B"] = "CommittedV2"]
    /\ phase'            = "FloorPending"
    /\ coldFloor'        = 2
    /\ inLoaderPreSep'   = TRUE
    /\ opBootSlot'       = "None"
    /\ UNCHANGED <<attemptsUsed, usedBootIds, trialDisqualified, nvFloor,
                   nvIncrCalls, nvReplyLost, lastNvWriter, grantSpent,
                   grantUseCount, fallbackEligible, recoveryReaderPinned,
                   writeGen, lastWrite, writesDone>>

\* After 3 attempts without k=2 credits, roll back to untouched committed slot A and disqualify trial.
\* Spent-authority store is outside the rolled-back slot and MUST survive rollback.
RollbackExhaustedTrial ==
    /\ phase = "Trial"
    /\ attemptsUsed = MaxAttempts
    /\ Cardinality(EffectiveCredits) < ThresholdK
    /\ creditedBootIds'   = EffectiveCredits
    /\ warmHealthBootId'  = 0
    /\ activeBootId'      = 0
    /\ phase'             = "RolledBack"
    /\ trialDisqualified' = TRUE
    /\ opBootSlot'        = "None"
    /\ UNCHANGED <<committedSlot, slotState, attemptsUsed, usedBootIds,
                   coldFloor, nvFloor, nvIncrCalls, nvReplyLost, lastNvWriter,
                   inLoaderPreSep, grantSpent, grantUseCount, fallbackEligible,
                   recoveryReaderPinned, writeGen, lastWrite, writesDone>>

\* Single-use grant redemption on committed slot A (e.g., after rollback if NOT spent during trial).
SpendGrantOnSlotA ==
    /\ phase \in {"Idle", "RolledBack"} /\ opBootSlot = "A" /\ ~grantSpent
    /\ grantSpent'    = TRUE
    /\ grantUseCount' = grantUseCount + 1
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
                   usedBootIds, warmHealthBootId, creditedBootIds,
                   trialDisqualified, coldFloor, nvFloor, nvIncrCalls,
                   nvReplyLost, lastNvWriter, inLoaderPreSep, opBootSlot,
                   fallbackEligible, recoveryReaderPinned, writeGen,
                   lastWrite, writesDone>>

\* Pre-separator measured loader increments NV counter 1 -> 2 cleanly.
LoaderIncrementNvOk ==
    /\ phase \in {"FloorPending", "Committed"} /\ inLoaderPreSep /\ nvFloor < coldFloor
    /\ nvFloor'      = nvFloor + 1
    /\ nvIncrCalls'  = nvIncrCalls + 1
    /\ nvReplyLost'  = FALSE
    /\ lastNvWriter' = IF inLoaderPreSep THEN "PreSepLoader" ELSE "PostSepRuntime"
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
                   usedBootIds, warmHealthBootId, creditedBootIds,
                   trialDisqualified, coldFloor, inLoaderPreSep, opBootSlot,
                   grantSpent, grantUseCount, fallbackEligible,
                   recoveryReaderPinned, writeGen, lastWrite, writesDone>>

\* Pre-separator loader increments NV counter 1 -> 2, but reply is lost / power cuts before finalize.
LoaderIncrementNvLostReply ==
    /\ phase = "FloorPending" /\ inLoaderPreSep /\ nvFloor < coldFloor
    /\ nvFloor'      = nvFloor + 1
    /\ nvIncrCalls'  = nvIncrCalls + 1
    /\ nvReplyLost'  = TRUE
    /\ lastNvWriter' = IF inLoaderPreSep THEN "PreSepLoader" ELSE "PostSepRuntime"
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
                   usedBootIds, warmHealthBootId, creditedBootIds,
                   trialDisqualified, coldFloor, inLoaderPreSep, opBootSlot,
                   grantSpent, grantUseCount, fallbackEligible,
                   recoveryReaderPinned, writeGen, lastWrite, writesDone>>

\* Loader rereads actual NV floor (== coldFloor), finalizes FloorPending WITHOUT double incrementing,
\* retires below-floor fallback A, crosses separator, and launches operational slot B.
ReconcileAndFinalizeFloor ==
    /\ phase = "FloorPending" /\ inLoaderPreSep /\ nvFloor = coldFloor
    /\ phase'            = "Committed"
    /\ nvReplyLost'      = FALSE
    /\ inLoaderPreSep'   = FALSE
    /\ fallbackEligible' = FALSE
    /\ slotState'        = [slotState EXCEPT !["A"] = "RetiredV1"]
    /\ opBootSlot'       = "None"
    /\ UNCHANGED <<committedSlot, attemptsUsed, activeBootId, usedBootIds,
                   warmHealthBootId, creditedBootIds, trialDisqualified,
                   coldFloor, nvFloor, nvIncrCalls, lastNvWriter, grantSpent,
                   grantUseCount, recoveryReaderPinned, writeGen, lastWrite,
                   writesDone>>

\* Operational boot re-entry (forbidden while FloorPending is active!).
LaunchOperationalSlot ==
    /\ phase \in {"Idle", "Committed", "RolledBack"}
    /\ opBootSlot = "None"
    /\ opBootSlot' = committedSlot
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
                   usedBootIds, warmHealthBootId, creditedBootIds,
                   trialDisqualified, coldFloor, nvFloor, nvIncrCalls,
                   nvReplyLost, lastNvWriter, inLoaderPreSep, grantSpent,
                   grantUseCount, fallbackEligible, recoveryReaderPinned,
                   writeGen, lastWrite, writesDone>>

\* Adversarial withdrawal of the dual-generation recovery reader before migration.
WithdrawRecoveryReader ==
    /\ phase = "Committed" /\ writeGen = 1 /\ recoveryReaderPinned
    /\ recoveryReaderPinned' = FALSE
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
                   usedBootIds, warmHealthBootId, creditedBootIds,
                   trialDisqualified, coldFloor, nvFloor, nvIncrCalls,
                   nvReplyLost, lastNvWriter, inLoaderPreSep, opBootSlot,
                   grantSpent, grantUseCount, fallbackEligible, writeGen,
                   lastWrite, writesDone>>

\* Post-commit format migration (gen 1 -> gen 2): requires finalized floor, retired fallback A,
\* and pinned dual-generation recovery reader.
MigrateFormatToV2 ==
    /\ phase = "Committed" /\ committedSlot = "B" /\ nvFloor = 2
    /\ ~fallbackEligible /\ recoveryReaderPinned /\ writeGen = 1
    /\ writeGen' = 2
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
                   usedBootIds, warmHealthBootId, creditedBootIds,
                   trialDisqualified, coldFloor, nvFloor, nvIncrCalls,
                   nvReplyLost, lastNvWriter, inLoaderPreSep, opBootSlot,
                   grantSpent, grantUseCount, fallbackEligible,
                   recoveryReaderPinned, lastWrite, writesDone>>

\* Authoritative Witness/FS write: must match active writeGen (fences stale gen-1 writers after migration).
CommitAuthoritativeWrite(g) ==
    /\ g \in WriteGens
    /\ opBootSlot # "None"
    /\ writesDone < 2
    /\ g = writeGen
    /\ lastWrite'  = [writerGen |-> g, activeGen |-> writeGen]
    /\ writesDone' = writesDone + 1
    /\ UNCHANGED <<committedSlot, slotState, phase, attemptsUsed, activeBootId,
                   usedBootIds, warmHealthBootId, creditedBootIds,
                   trialDisqualified, coldFloor, nvFloor, nvIncrCalls,
                   nvReplyLost, lastNvWriter, inLoaderPreSep, opBootSlot,
                   grantSpent, grantUseCount, fallbackEligible,
                   recoveryReaderPinned, writeGen>>

Terminal ==
    \/ (phase = "Committed" /\ (writeGen = 2 \/ ~recoveryReaderPinned) /\ writesDone = 2)
    \/ (phase = "RolledBack" /\ grantSpent /\ writesDone = 2)

Protocol ==
    \/ StageInactiveChunk
    \/ CutPowerDuringStaging
    \/ VerifyStagedSlot
    \/ ArmTrial
    \/ DebitTrialBoot
    \/ RecordWarmHealth
    \/ WatchdogOrPowerCutTrial
    \/ SpendGrantInTrial
    \/ CommitWithFloorPending
    \/ RollbackExhaustedTrial
    \/ SpendGrantOnSlotA
    \/ LoaderIncrementNvOk
    \/ LoaderIncrementNvLostReply
    \/ ReconcileAndFinalizeFloor
    \/ LaunchOperationalSlot
    \/ WithdrawRecoveryReader
    \/ MigrateFormatToV2
    \/ \E g \in WriteGens : CommitAuthoritativeWrite(g)

Idle == Terminal /\ UNCHANGED vars
Next == Protocol \/ Idle
Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Invariants (FOS-INV-26)                                                 *)
(***************************************************************************)

TypeOK ==
    /\ committedSlot \in Slots
    /\ slotState \in [Slots -> SlotStates]
    /\ phase \in Phases
    /\ attemptsUsed \in 0..MaxAttempts
    /\ activeBootId \in 0..MaxAttempts
    /\ usedBootIds \subseteq BootIds
    /\ warmHealthBootId \in 0..MaxAttempts
    /\ creditedBootIds \subseteq BootIds
    /\ trialDisqualified \in BOOLEAN
    /\ coldFloor \in 1..2
    /\ nvFloor \in 1..2
    /\ nvIncrCalls \in 0..2
    /\ nvReplyLost \in BOOLEAN
    /\ lastNvWriter \in NvWriters
    /\ inLoaderPreSep \in BOOLEAN
    /\ opBootSlot \in {"None", "A", "B"}
    /\ grantSpent \in BOOLEAN
    /\ grantUseCount \in 0..2
    /\ fallbackEligible \in BOOLEAN
    /\ recoveryReaderPinned \in BOOLEAN
    /\ writeGen \in WriteGens
    /\ lastWrite \in [writerGen: 0..2, activeGen: WriteGens]
    /\ writesDone \in 0..2

InvCommittedSlotUntouched ==
    /\ (committedSlot = "A" => slotState["A"] = "CommittedV1")
    /\ (committedSlot = "B" => slotState["B"] = "CommittedV2")

InvTrialThresholdAndUniqueBoots ==
    /\ attemptsUsed <= MaxAttempts
    /\ Cardinality(creditedBootIds) <= attemptsUsed
    /\ creditedBootIds \subseteq usedBootIds
    /\ (committedSlot = "B" => Cardinality(creditedBootIds) >= ThresholdK)
    /\ (activeBootId # 0 => activeBootId \in usedBootIds)
    /\ (phase = "Trial" => committedSlot = "A")

InvFloorPendingAndMonotonicity ==
    /\ lastNvWriter # "PostSepRuntime"
    /\ nvIncrCalls <= 1
    /\ nvFloor <= coldFloor
    /\ (phase = "Committed" => (nvFloor = 2 /\ coldFloor = 2))
    /\ (phase = "FloorPending" => (opBootSlot = "None" /\ coldFloor = 2))
    /\ (opBootSlot = "A" => (nvFloor <= 1 /\ committedSlot = "A"))
    /\ (opBootSlot = "B" => (phase \in {"Trial", "Committed"} /\ ~trialDisqualified))

InvSpentGrantSurvivesRollback ==
    /\ grantUseCount <= 1
    /\ (grantSpent => grantUseCount = 1)

InvMigrationAndWriterFence ==
    /\ (writeGen = 2 => (phase = "Committed" /\ committedSlot = "B" /\ nvFloor = 2
                         /\ ~fallbackEligible /\ recoveryReaderPinned))
    /\ (lastWrite.writerGen # 0 => lastWrite.writerGen = lastWrite.activeGen)
=============================================================================
