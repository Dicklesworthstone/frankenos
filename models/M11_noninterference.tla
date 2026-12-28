------------------------ MODULE M11_noninterference ------------------------
(***************************************************************************)
(* FrankenOS Formal Model M11 (LAB.10 G4, SEC.15, plan §23.20.2 & §29.7).  *)
(* Subject: Paired two-copy public/private execution product machine.      *)
(*          Copy 1 and Copy 2 receive identical public inputs and make     *)
(*          identical public choices, cross a full public-closure and      *)
(*          durable-import barrier (draining public region & broker        *)
(*          recovery probes before private bind), and then diverge         *)
(*          arbitrarily in private work (opposite secret repos, local      *)
(*          failure/refusal, retries, private spend, private Depot pin/GC, *)
(*          crash/restart, and a subsequent independently scheduled public *)
(*          job).                                                          *)
(* Invariant:                                                              *)
(*   - FOS-INV-45 (security): With identical public inputs and choices,    *)
(*     varying private work after the import barrier cannot change the     *)
(*     enumerated public protocol trace (pubTrace[1] = pubTrace[2]).       *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Models enumerated public protocol events, budget/Depot partitions,  *)
(*     probe closure, and restart. Does not cover physical timing/power    *)
(*     channels, human choice of public inputs, or unmodeled services.     *)
(***************************************************************************)
EXTENDS Integers, Sequences

Copies == {1, 2}
ProbeStates == {"Idle", "Pending", "Resolved", "Fenced"}
PrivPhases == {"Unbound", "Bound", "Working", "Done"}
PrivOutcomes == {"None", "LocalPatchPass", "LocalRefusal"}

\* Copy 1 holds a private repo with a valid local fix; Copy 2 holds a secret repo
\* with a missing asset / failing local kit requiring retries, extra spend, and refusal.
SecretKind(c) == IF c = 1 THEN "FixableRepo" ELSE "MissingAssetRepo"

VARIABLES
    pubTrace,            \* [Copies -> Seq(Records)]: observable public protocol trace per copy
    pubBudget,           \* [Copies -> 0..10]: fixed public budget partition (disjoint from private)
    pubDepotLive,        \* [Copies -> BOOLEAN]: public Depot bundle liveness/accounting partition
    probeState,          \* [Copies -> ProbeStates]: public broker recovery probe lifecycle
    publicDrained,       \* [Copies -> BOOLEAN]: public region & probe drain recorded durably
    importBarrierSealed, \* [Copies -> BOOLEAN]: immutable verified closure copied to private Depot
    boundProbeState,     \* [Copies -> ProbeStates]: probeState observed AT BindPrivateRoot
    privPhase,           \* [Copies -> PrivPhases]: private specialization lifecycle
    privBudget,          \* [Copies -> 0..10]: disjoint private budget root
    privDepotPinned,     \* [Copies -> BOOLEAN]: disjoint private Depot copy pin
    privOutcome,         \* [Copies -> PrivOutcomes]: local private specialization verdict
    privAttempts,        \* [Copies -> 0..2]: bounded private local retries
    privCrashed,         \* [Copies -> BOOLEAN]: bounded crash/restart per copy after bind
    pubJob2Done          \* BOOLEAN: subsequent independently scheduled public job executed

vars == <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,
          importBarrierSealed, boundProbeState, privPhase, privBudget,
          privDepotPinned, privOutcome, privAttempts, privCrashed, pubJob2Done>>

Init ==
    /\ pubTrace            = [c \in Copies |-> << >>]
    /\ pubBudget           = [c \in Copies |-> 10]
    /\ pubDepotLive        = [c \in Copies |-> FALSE]
    /\ probeState          = [c \in Copies |-> "Idle"]
    /\ publicDrained       = [c \in Copies |-> FALSE]
    /\ importBarrierSealed = [c \in Copies |-> FALSE]
    /\ boundProbeState     = [c \in Copies |-> "Idle"]
    /\ privPhase           = [c \in Copies |-> "Unbound"]
    /\ privBudget          = [c \in Copies |-> 10]
    /\ privDepotPinned     = [c \in Copies |-> FALSE]
    /\ privOutcome         = [c \in Copies |-> "None"]
    /\ privAttempts        = [c \in Copies |-> 0]
    /\ privCrashed         = [c \in Copies |-> FALSE]
    /\ pubJob2Done         = FALSE

\* ---- Lockstep Public Production (identical public inputs & public choices) ----

PublicEmitKitAndProbe ==
    /\ probeState[1] = "Idle" /\ probeState[2] = "Idle"
    /\ ~publicDrained[1] /\ ~publicDrained[2]
    /\ pubBudget'    = [c \in Copies |-> pubBudget[c] - 2]
    /\ pubDepotLive' = [c \in Copies |-> TRUE]
    /\ probeState'   = [c \in Copies |-> "Pending"]
    /\ pubTrace'     = [c \in Copies |->
                          Append(pubTrace[c],
                                 [ev |-> "PubKit", rem |-> pubBudget[c] - 2, live |-> TRUE])]
    /\ UNCHANGED <<publicDrained, importBarrierSealed, boundProbeState, privPhase, privBudget,
                   privDepotPinned, privOutcome, privAttempts, privCrashed,
                   pubJob2Done>>

PublicResolveProbe ==
    /\ probeState[1] = "Pending" /\ probeState[2] = "Pending"
    /\ probeState' = [c \in Copies |-> "Resolved"]
    /\ pubTrace'   = [c \in Copies |->
                        Append(pubTrace[c],
                               [ev |-> "ProbeResolved", rem |-> pubBudget[c], live |-> pubDepotLive[c]])]
    /\ UNCHANGED <<pubBudget, pubDepotLive, publicDrained, importBarrierSealed, boundProbeState,
                   privPhase, privBudget, privDepotPinned, privOutcome,
                   privAttempts, privCrashed, pubJob2Done>>

PublicFenceProbe ==
    /\ probeState[1] = "Pending" /\ probeState[2] = "Pending"
    /\ probeState' = [c \in Copies |-> "Fenced"]
    /\ pubTrace'   = [c \in Copies |->
                        Append(pubTrace[c],
                               [ev |-> "ProbeFenced", rem |-> pubBudget[c], live |-> pubDepotLive[c]])]
    /\ UNCHANGED <<pubBudget, pubDepotLive, publicDrained, importBarrierSealed, boundProbeState,
                   privPhase, privBudget, privDepotPinned, privOutcome,
                   privAttempts, privCrashed, pubJob2Done>>

\* Drain public region, verify probe retirement, copy immutable closure into disjoint
\* private Depot partition, and durably seal the import barrier.
SealPublicBarrierAndImport ==
    /\ probeState[1] \in {"Resolved", "Fenced"}
    /\ probeState[2] \in {"Resolved", "Fenced"}
    /\ ~importBarrierSealed[1] /\ ~importBarrierSealed[2]
    /\ publicDrained'       = [c \in Copies |-> TRUE]
    /\ importBarrierSealed' = [c \in Copies |-> TRUE]
    /\ privDepotPinned'     = [c \in Copies |-> TRUE]
    /\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, boundProbeState, privPhase,
                   privBudget, privOutcome, privAttempts, privCrashed,
                   pubJob2Done>>

\* ---- Independent Private Execution (diverging across Copy 1 vs Copy 2!) ----

\* Bind private mission root ONLY after full public closure and durable import barrier.
BindPrivateRoot(c) ==
    /\ c \in Copies
    /\ privPhase[c] = "Unbound"
    /\ publicDrained[c] /\ importBarrierSealed[c]
    /\ probeState[c] \in {"Resolved", "Fenced"}
    /\ privPhase'       = [privPhase EXCEPT ![c] = "Bound"]
    /\ boundProbeState' = [boundProbeState EXCEPT ![c] = probeState[c]]
    /\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,
                   importBarrierSealed, privBudget, privDepotPinned,
                   privOutcome, privAttempts, privCrashed, pubJob2Done>>

\* Copy 1 runs local specialization on FixableRepo: spends 1 private unit, passes locally.
PrivateStepFixable(c) ==
    /\ c \in Copies /\ SecretKind(c) = "FixableRepo"
    /\ privPhase[c] = "Bound" /\ privDepotPinned[c] /\ privBudget[c] >= 1
    /\ privPhase'    = [privPhase EXCEPT ![c] = "Done"]
    /\ privBudget'   = [privBudget EXCEPT ![c] = @ - 1]
    /\ privAttempts' = [privAttempts EXCEPT ![c] = @ + 1]
    /\ privOutcome'  = [privOutcome EXCEPT ![c] = "LocalPatchPass"]
    /\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,
                   importBarrierSealed, boundProbeState, privDepotPinned, privCrashed,
                   pubJob2Done>>

\* Copy 2 hits missing asset / local failure on MissingAssetRepo: retries locally inside
\* private budget (spends 2 units per try) and refuses locally with ZERO public contact.
PrivateRetryMissingAsset(c) ==
    /\ c \in Copies /\ SecretKind(c) = "MissingAssetRepo"
    /\ privPhase[c] \in {"Bound", "Working"} /\ privAttempts[c] < 2 /\ privBudget[c] >= 2
    /\ privPhase'    = [privPhase EXCEPT ![c] = IF privAttempts[c] + 1 = 2 THEN "Done" ELSE "Working"]
    /\ privBudget'   = [privBudget EXCEPT ![c] = @ - 2]
    /\ privAttempts' = [privAttempts EXCEPT ![c] = @ + 1]
    /\ privOutcome'  = [privOutcome EXCEPT ![c] = IF privAttempts[c] + 1 = 2 THEN "LocalRefusal" ELSE "None"]
    /\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,
                   importBarrierSealed, boundProbeState, privDepotPinned, privCrashed,
                   pubJob2Done>>

\* Private consumer releases / GCs its own disjoint Depot copy; MUST NOT affect pubDepotLive[c].
PrivateReleaseDepotCopy(c) ==
    /\ c \in Copies /\ privPhase[c] = "Done" /\ privDepotPinned[c]
    /\ privDepotPinned' = [privDepotPinned EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,
                   importBarrierSealed, boundProbeState, privPhase, privBudget, privOutcome,
                   privAttempts, privCrashed, pubJob2Done>>

\* Crash and restart after private bind: public barrier & fenced probe remain closed (no reactivation!).
CrashAndRestartCopy(c) ==
    /\ c \in Copies /\ privPhase[c] \in {"Bound", "Working", "Done"} /\ ~privCrashed[c]
    /\ privCrashed' = [privCrashed EXCEPT ![c] = TRUE]
    /\ UNCHANGED <<pubTrace, pubBudget, pubDepotLive, probeState, publicDrained,
                   importBarrierSealed, boundProbeState, privPhase, privBudget, privDepotPinned,
                   privOutcome, privAttempts, pubJob2Done>>

\* ---- Subsequent Independently Scheduled Public Job ----
\* Observes each copy's public budget & public Depot liveness AFTER private divergence & crashes.
\* Any leak from private spend, private GC, or failure feedback into public state breaks equality!
ScheduledPublicJob2 ==
    /\ ~pubJob2Done
    /\ importBarrierSealed[1] /\ importBarrierSealed[2]
    /\ privPhase[1] \in {"Working", "Done"} \/ privPhase[2] \in {"Working", "Done"}
    /\ pubBudget[1] >= 2 /\ pubBudget[2] >= 2
    /\ pubJob2Done' = TRUE
    /\ pubBudget'   = [c \in Copies |-> pubBudget[c] - 2]
    /\ pubTrace'    = [c \in Copies |->
                         Append(pubTrace[c],
                                [ev   |-> "PubJob2",
                                 rem  |-> pubBudget[c] - 2,
                                 live |-> pubDepotLive[c]])]
    /\ UNCHANGED <<pubDepotLive, probeState, publicDrained, importBarrierSealed,
                   boundProbeState, privPhase, privBudget, privDepotPinned, privOutcome,
                   privAttempts, privCrashed>>

Terminal ==
    /\ pubJob2Done
    /\ \A c \in Copies : privPhase[c] = "Done" /\ ~privDepotPinned[c] /\ privCrashed[c]

Protocol ==
    \/ PublicEmitKitAndProbe
    \/ PublicResolveProbe
    \/ PublicFenceProbe
    \/ SealPublicBarrierAndImport
    \/ \E c \in Copies : BindPrivateRoot(c)
    \/ \E c \in Copies : PrivateStepFixable(c)
    \/ \E c \in Copies : PrivateRetryMissingAsset(c)
    \/ \E c \in Copies : PrivateReleaseDepotCopy(c)
    \/ \E c \in Copies : CrashAndRestartCopy(c)
    \/ ScheduledPublicJob2

Idle == Terminal /\ UNCHANGED vars
Next == Protocol \/ Idle
Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Invariants (FOS-INV-45 — True Two-Copy Relational Non-Interference)     *)
(***************************************************************************)

TraceEvents == [ev: {"PubKit", "ProbeResolved", "ProbeFenced", "PubJob2"},
                rem: 0..10, live: BOOLEAN]

TypeOK ==
    /\ \A c \in Copies : Len(pubTrace[c]) <= 4
    /\ \A c \in Copies : \A i \in 1..Len(pubTrace[c]) : pubTrace[c][i] \in TraceEvents
    /\ pubBudget \in [Copies -> 0..10]
    /\ pubDepotLive \in [Copies -> BOOLEAN]
    /\ probeState \in [Copies -> ProbeStates]
    /\ publicDrained \in [Copies -> BOOLEAN]
    /\ importBarrierSealed \in [Copies -> BOOLEAN]
    /\ boundProbeState \in [Copies -> ProbeStates]
    /\ privPhase \in [Copies -> PrivPhases]
    /\ privBudget \in [Copies -> 0..10]
    /\ privDepotPinned \in [Copies -> BOOLEAN]
    /\ privOutcome \in [Copies -> PrivOutcomes]
    /\ privAttempts \in [Copies -> 0..2]
    /\ privCrashed \in [Copies -> BOOLEAN]
    /\ pubJob2Done \in BOOLEAN

\* Core relational hyperproperty: across diverging private secrets, failures, spend, GC, and
\* crashes, the enumerated public protocol trace is IDENTICAL in Copy 1 and Copy 2!
InvPublicTraceNoninterference ==
    /\ pubTrace[1] = pubTrace[2]
    /\ pubBudget[1] = pubBudget[2]
    /\ pubDepotLive[1] = pubDepotLive[2]

\* Full public closure and probe retirement MUST precede private root binding.
InvPublicDrainBeforePrivateBind ==
    \A c \in Copies :
        privPhase[c] # "Unbound" =>
            (publicDrained[c] /\ importBarrierSealed[c] /\ boundProbeState[c] \in {"Resolved", "Fenced"})

\* Crash/restart after private bind can NEVER reactivate a retired/fenced public probe.
InvNoProbeReactivationAfterBind ==
    \A c \in Copies :
        privPhase[c] # "Unbound" => probeState[c] # "Pending"
=============================================================================
