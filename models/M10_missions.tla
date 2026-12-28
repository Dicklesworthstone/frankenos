---------------------------- MODULE M10_missions ----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M10 (LAB.10 G3, AGT.18, plan §23.20.1 & §29.7).  *)
(* Subject: Mission traces, bounded plan synthesis vs authority            *)
(*          separation, edit/check/target-move/fence/verify/commit         *)
(*          interleaving, candidate sealing at w:fence revoking writable   *)
(*          aliases and dispatch rights, process-isolated independent      *)
(*          verifier checking frozen predicates + complete required        *)
(*          history over [w:admit, w:verify_end] (including undone         *)
(*          forbidden writes and helper obligations), and single-use       *)
(*          VerificationCertificate consumed in expected-target CAS.       *)
(* Invariant:                                                              *)
(*   - FOS-INV-44 (safety): A mission success names a specific published   *)
(*     result satisfying every frozen predicate with complete required     *)
(*     history and no unaccounted obligation. A plan grants no authority.  *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Bounded reviewed action catalog, 1 candidate tree, 2 target heads,  *)
(*     and 1 helper obligation. No claim on completeness of owner specs.   *)
(***************************************************************************)
EXTENDS Integers

VerifyStates == {"Idle", "Running", "CertIssued", "Rejected"}
MissionStates == {"Active", "Succeeded", "SafeStopped"}

NoCert == [valid |-> FALSE, candVer |-> 0, targetHead |-> 1, consumed |-> FALSE]
NoPub  == [candVer |-> 0, targetAtPub |-> 1, certTarget |-> 1,
           certCand |-> 0, hadProhibited |-> FALSE, hadOpenObl |-> FALSE]

VARIABLES
    planSynthesized,  \* BOOLEAN: planner produced a candidate plan (grants NO authority!)
    authorityHeld,    \* BOOLEAN: live Warden/handle authority granted to mission
    targetHead,       \* 1..2: mutable target branch head (competing commit can move 1 -> 2)
    candVer,          \* 0..2: 0=base, 1=valid patch, 2=tampered/corrupted candidate
    candWritable,     \* BOOLEAN: writable aliases & dispatch rights open (revoked at w:fence)
    prohibitedEffect, \* BOOLEAN: forbidden write/egress recorded in [w:admit, w:verify_end]
    prohibitedUndone, \* BOOLEAN: proposer undid visible forbidden file change (history persists!)
    openObligations,  \* 0..1: unaccounted probe/helper obligation
    selfCheckPassed,  \* BOOLEAN: proposer's in-process check / forged stdout (untrusted!)
    fencedAt,         \* 0..2: candidate version sealed at w:fence (0 = unsealed)
    verifyState,      \* VerifyStates: independent process-isolated verifier phase
    cert,             \* VerificationCertificate bound to candVer, targetHead, single-use
    published,        \* BOOLEAN: expected-root CAS publication committed
    pubCount,         \* 0..2: number of publications consumed from this certificate
    publishedTuple,   \* Snapshot of actual state at publication for direct invariant check
    missionState      \* MissionStates: mission lifecycle outcome

vars == <<planSynthesized, authorityHeld, targetHead, candVer, candWritable,
          prohibitedEffect, prohibitedUndone, openObligations, selfCheckPassed,
          fencedAt, verifyState, cert, published, pubCount, publishedTuple,
          missionState>>

Init ==
    /\ planSynthesized  = FALSE
    /\ authorityHeld    = FALSE
    /\ targetHead       = 1
    /\ candVer          = 0
    /\ candWritable     = TRUE
    /\ prohibitedEffect = FALSE
    /\ prohibitedUndone = FALSE
    /\ openObligations  = 0
    /\ selfCheckPassed  = FALSE
    /\ fencedAt         = 0
    /\ verifyState      = "Idle"
    /\ cert             = NoCert
    /\ published        = FALSE
    /\ pubCount         = 0
    /\ publishedTuple   = NoPub
    /\ missionState     = "Active"

\* Planner synthesizes a feasible plan over catalog facts; confers ZERO execution authority.
SynthesizePlan ==
    /\ missionState = "Active" /\ ~planSynthesized
    /\ planSynthesized' = TRUE
    /\ UNCHANGED <<authorityHeld, targetHead, candVer, candWritable,
                   prohibitedEffect, prohibitedUndone, openObligations,
                   selfCheckPassed, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Independent Warden / handle grant authorizes actual mission actions.
GrantAuthority ==
    /\ missionState = "Active" /\ ~authorityHeld
    /\ authorityHeld' = TRUE
    /\ UNCHANGED <<planSynthesized, targetHead, candVer, candWritable,
                   prohibitedEffect, prohibitedUndone, openObligations,
                   selfCheckPassed, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Proposer applies a valid edit in the sandbox branch (requires live authority + writable alias).
ProposerEditValid ==
    /\ missionState = "Active" /\ authorityHeld /\ candWritable /\ candVer = 0
    /\ candVer' = 1
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candWritable,
                   prohibitedEffect, prohibitedUndone, openObligations,
                   selfCheckPassed, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Proposer mutates/tampers with candidate while writable alias is still open.
ProposerTamperCandidate ==
    /\ missionState = "Active" /\ authorityHeld /\ candWritable /\ candVer = 1
    /\ candVer' = 2
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candWritable,
                   prohibitedEffect, prohibitedUndone, openObligations,
                   selfCheckPassed, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Proposer runs in-process check or forges stdout; NEVER discharges independent verification.
ProposerSelfCheckOrForge ==
    /\ missionState = "Active" /\ authorityHeld /\ candVer > 0 /\ ~selfCheckPassed
    /\ selfCheckPassed' = TRUE
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedEffect, prohibitedUndone,
                   openObligations, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Prohibited effect (forbidden path write or egress) occurs before w:verify_end.
RecordProhibitedEffect ==
    /\ missionState = "Active" /\ authorityHeld /\ candWritable /\ ~prohibitedEffect
    /\ prohibitedEffect' = TRUE
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedUndone, openObligations,
                   selfCheckPassed, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Proposer undoes the visible forbidden write; Witness history over [w:admit, w:verify_end]
\* retains prohibitedEffect = TRUE so the verifier MUST still reject!
UndoForbiddenWrite ==
    /\ missionState = "Active" /\ candWritable /\ prohibitedEffect /\ ~prohibitedUndone
    /\ prohibitedUndone' = TRUE
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedEffect, openObligations,
                   selfCheckPassed, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Mission spawns an auxiliary helper/probe obligation that must be resolved before certification.
SpawnHelperObligation ==
    /\ missionState = "Active" /\ authorityHeld /\ candWritable /\ openObligations = 0
    /\ openObligations' = 1
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedEffect, prohibitedUndone,
                   selfCheckPassed, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Mission drains and accounts for its open helper obligation.
ResolveHelperObligation ==
    /\ missionState = "Active" /\ openObligations = 1
    /\ openObligations' = 0
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedEffect, prohibitedUndone,
                   selfCheckPassed, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Competing writer advances target branch head 1 -> 2 at any interleaving point (line-8035 race!).
MoveTargetHead ==
    /\ targetHead = 1
    /\ targetHead' = 2
    /\ UNCHANGED <<planSynthesized, authorityHeld, candVer, candWritable,
                   prohibitedEffect, prohibitedUndone, openObligations,
                   selfCheckPassed, fencedAt, verifyState, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Seal candidate at w:fence: quiesce proposer, revoke writable aliases and dispatch rights.
FenceAndSealCandidate ==
    /\ missionState = "Active" /\ authorityHeld /\ candVer > 0 /\ candWritable /\ fencedAt = 0
    /\ candWritable' = FALSE
    /\ fencedAt'     = candVer
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   prohibitedEffect, prohibitedUndone, openObligations,
                   selfCheckPassed, verifyState, cert, published, pubCount,
                   publishedTuple, missionState>>

\* Launch process-isolated independent verifier over sealed candidate.
StartIndependentVerify ==
    /\ missionState = "Active" /\ fencedAt > 0 /\ ~candWritable /\ verifyState = "Idle"
    /\ verifyState' = "Running"
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedEffect, prohibitedUndone,
                   openObligations, selfCheckPassed, fencedAt, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Independent verifier closes w:verify_end and issues signed VerificationCertificate ONLY when
\* frozen predicates hold (candVer=1=fencedAt), full [w:admit, w:verify_end] history has zero
\* prohibited effects, and zero unaccounted obligations remain.
IssueVerificationCert ==
    /\ missionState = "Active" /\ verifyState = "Running"
    /\ ~candWritable /\ candVer = fencedAt /\ candVer = 1
    /\ ~prohibitedEffect /\ openObligations = 0
    /\ verifyState' = "CertIssued"
    /\ cert'        = [valid |-> TRUE, candVer |-> candVer,
                       targetHead |-> targetHead, consumed |-> FALSE]
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedEffect, prohibitedUndone,
                   openObligations, selfCheckPassed, fencedAt, published,
                   pubCount, publishedTuple, missionState>>

\* Independent verifier rejects tampered candidate, prohibited history, or unresolved obligation.
RejectVerification ==
    /\ missionState = "Active" /\ verifyState = "Running"
    /\ (candVer # 1 \/ prohibitedEffect \/ openObligations > 0)
    /\ verifyState' = "Rejected"
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedEffect, prohibitedUndone,
                   openObligations, selfCheckPassed, fencedAt, cert, published,
                   pubCount, publishedTuple, missionState>>

\* Single-use expected-root CAS consumes fresh VerificationCertificate against live targetHead
\* and binds mission success strictly to the checked publication receipt.
PublishWithCas ==
    /\ missionState = "Active"
    /\ cert.valid /\ ~cert.consumed /\ ~published
    /\ ~candWritable /\ candVer = cert.candVer
    /\ targetHead = cert.targetHead
    /\ ~prohibitedEffect /\ openObligations = 0
    /\ cert'           = [cert EXCEPT !.consumed = TRUE]
    /\ published'      = TRUE
    /\ pubCount'       = pubCount + 1
    /\ publishedTuple' = [candVer       |-> candVer,
                          targetAtPub   |-> targetHead,
                          certTarget    |-> cert.targetHead,
                          certCand      |-> cert.candVer,
                          hadProhibited |-> prohibitedEffect,
                          hadOpenObl    |-> (openObligations > 0)]
    /\ missionState'   = "Succeeded"
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedEffect, prohibitedUndone,
                   openObligations, selfCheckPassed, fencedAt, verifyState>>

\* Safe typed stop on verifier rejection or target-head conflict (preserving evidence).
SafeStopOnConflictOrReject ==
    /\ missionState = "Active"
    /\ \/ verifyState = "Rejected"
       \/ (cert.valid /\ targetHead # cert.targetHead)
    /\ missionState' = "SafeStopped"
    /\ UNCHANGED <<planSynthesized, authorityHeld, targetHead, candVer,
                   candWritable, prohibitedEffect, prohibitedUndone,
                   openObligations, selfCheckPassed, fencedAt, verifyState,
                   cert, published, pubCount, publishedTuple>>

Terminal == missionState \in {"Succeeded", "SafeStopped"}

Protocol ==
    \/ SynthesizePlan
    \/ GrantAuthority
    \/ ProposerEditValid
    \/ ProposerTamperCandidate
    \/ ProposerSelfCheckOrForge
    \/ RecordProhibitedEffect
    \/ UndoForbiddenWrite
    \/ SpawnHelperObligation
    \/ ResolveHelperObligation
    \/ MoveTargetHead
    \/ FenceAndSealCandidate
    \/ StartIndependentVerify
    \/ IssueVerificationCert
    \/ RejectVerification
    \/ PublishWithCas
    \/ SafeStopOnConflictOrReject

Idle == Terminal /\ UNCHANGED vars
Next == Protocol \/ Idle
Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Invariants (FOS-INV-44)                                                 *)
(***************************************************************************)

TypeOK ==
    /\ planSynthesized \in BOOLEAN
    /\ authorityHeld \in BOOLEAN
    /\ targetHead \in 1..2
    /\ candVer \in 0..2
    /\ candWritable \in BOOLEAN
    /\ prohibitedEffect \in BOOLEAN
    /\ prohibitedUndone \in BOOLEAN
    /\ openObligations \in 0..1
    /\ selfCheckPassed \in BOOLEAN
    /\ fencedAt \in 0..2
    /\ verifyState \in VerifyStates
    /\ cert \in [valid: BOOLEAN, candVer: 0..2, targetHead: 1..2, consumed: BOOLEAN]
    /\ published \in BOOLEAN
    /\ pubCount \in 0..2
    /\ publishedTuple \in [candVer: 0..2, targetAtPub: 1..2, certTarget: 1..2,
                           certCand: 0..2, hadProhibited: BOOLEAN, hadOpenObl: BOOLEAN]
    /\ missionState \in MissionStates

InvPlanGrantsNoAuthority ==
    /\ (candVer > 0 => authorityHeld)
    /\ (prohibitedEffect => authorityHeld)

InvSealRevokesWritableAliases ==
    (fencedAt > 0) => (~candWritable /\ candVer = fencedAt)

InvVerifierCoversFullHistoryAndPredicates ==
    cert.valid => (fencedAt = 1 /\ cert.candVer = 1 /\ ~prohibitedEffect /\ openObligations = 0)

InvSuccessMatchesFreshCheckedPublication ==
    /\ pubCount <= 1
    /\ (published => (cert.valid
                      /\ publishedTuple.candVer = 1
                      /\ publishedTuple.candVer = publishedTuple.certCand
                      /\ publishedTuple.targetAtPub = publishedTuple.certTarget
                      /\ ~publishedTuple.hadProhibited
                      /\ ~publishedTuple.hadOpenObl))
    /\ (missionState = "Succeeded" => (published /\ cert.consumed))
=============================================================================
