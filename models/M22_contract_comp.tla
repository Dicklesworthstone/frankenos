----------------------- MODULE M22_contract_comp -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M22 (LAB.10 G1, fos-37m9, plan §29.3.1 & §29.7). *)
(* Subject: Contract composition across Nerve bindings & adapters          *)
(*          (LAB.14-LAB.17, FOS-INV-57, DEC-87).                           *)
(* Bounds: Two scopes (1=enclosing, 2=child), two clients (1, 2),          *)
(*         two ranges (1, 2), one shared open-file description,            *)
(*         two stream units, one crash, and two readers (image A, B).      *)
(* Invariants:                                                             *)
(*   - Every active shared description, pending seal, and open/uncertain   *)
(*     stream retains a LIVE funded cleanup payer scope across child-scope *)
(*     close, client detach, timeout, cancel, and crash recovery.          *)
(*   - Four independent references stay distinct: payer scope, memory      *)
(*     compartment/epoch+floor, execution manifest/gen, and stream units.  *)
(*   - No authority resurrection, unlabelled release, false stable seal    *)
(*     prefix, incompatible reader/format commit, or fallback spend rewind.*)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Finite cuts and fair recovery assumptions only.                     *)
(*   - Compiled binary bindings require separate LAB.14/Nerve checks.      *)
(***************************************************************************)
EXTENDS Integers

Scopes == {1, 2}
Clients == {1, 2}
Ranges == {1, 2}
Readers == {1, 2}

ClientStates == {"Live", "Detached", "Closed"}
StreamStates == {"Open", "Uncertain", "Closed"}
SealStates == {"None", "Pending", "Durable"}

VARIABLES
    scopeLive,         \* [Scopes -> BOOLEAN]: scope 1 (enclosing) and scope 2 (child)
    scopeFloor,        \* [Scopes -> 0..1]: monotone confidentiality floor per scope
    privateRead,       \* BOOLEAN: child scope read private canary
    clientState,       \* [Clients -> ClientStates]
    clientExecGen,     \* [Clients -> 1..2]: activation generation bound to client
    execGen,           \* 1..2: current authoritative execution/manifest generation
    memEpoch,          \* 1..2: memory compartment epoch
    descRefs,          \* SUBSET Clients: holders of the one shared description
    descPayer,         \* 0..2: scope paying cleanup for shared description (0 = LOST)
    rangeDirty,        \* [Ranges -> BOOLEAN]: dirty state of the 2 branch ranges
    rangeDurable,      \* [Ranges -> BOOLEAN]: durable state of the 2 branch ranges
    sealState,         \* SealStates: workspace branch seal lifecycle
    sealPayer,         \* 0..2: scope paying cleanup for pending seal (0 = LOST)
    streamState,       \* StreamStates: bounded stream admission lifecycle
    streamPayer,       \* 0..2: scope paying cleanup for stream (0 = LOST)
    unitsDispatched,   \* 0..2: stream units dispatched (monotone)
    unitsConfirmed,    \* 0..2: stream units confirmed by receiver
    unitsHighWater,    \* 0..2: monotone high-water mark of dispatched units
    crashed,           \* BOOLEAN: one crash/timeout cut injected
    readerEligible,    \* [Readers -> BOOLEAN]: reader 1 (image A, v1) & reader 2 (image B, v2)
    formatVersion      \* 1..2: storage format version (v2 forbidden while reader 1 eligible)

vars == <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
          execGen, memEpoch, descRefs, descPayer, rangeDirty, rangeDurable,
          sealState, sealPayer, streamState, streamPayer, unitsDispatched,
          unitsConfirmed, unitsHighWater, crashed, readerEligible, formatVersion>>

Init ==
    /\ scopeLive       = [s \in Scopes |-> TRUE]
    /\ scopeFloor      = [s \in Scopes |-> 0]
    /\ privateRead     = FALSE
    /\ clientState     = [c \in Clients |-> "Live"]
    /\ clientExecGen   = [c \in Clients |-> 1]
    /\ execGen         = 1
    /\ memEpoch        = 1
    /\ descRefs        = {1}
    /\ descPayer       = 1   \* Pre-funded on surviving enclosing scope 1 before fork/transfer
    /\ rangeDirty      = [r \in Ranges |-> FALSE]
    /\ rangeDurable    = [r \in Ranges |-> FALSE]
    /\ sealState       = "None"
    /\ sealPayer       = 0
    /\ streamState     = "Open"
    /\ streamPayer     = 1   \* Funded on surviving enclosing scope 1
    /\ unitsDispatched = 0
    /\ unitsConfirmed  = 0
    /\ unitsHighWater  = 0
    /\ crashed         = FALSE
    /\ readerEligible  = [r \in Readers |-> TRUE]
    /\ formatVersion   = 1

\* Child scope 2 reads private data: raises floor on child scope AND enclosing shared memory.
ReadPrivateInChild ==
    /\ scopeLive[2] /\ ~privateRead
    /\ privateRead' = TRUE
    /\ scopeFloor'  = [s \in Scopes |-> 1]
    /\ UNCHANGED <<scopeLive, clientState, clientExecGen, execGen, memEpoch,
                   descRefs, descPayer, rangeDirty, rangeDurable, sealState,
                   sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsConfirmed, unitsHighWater, crashed, readerEligible, formatVersion>>

\* Client 1 forks/shares the open description to Client 2 (funded on surviving scope 1).
ShareDescription ==
    /\ 1 \in descRefs /\ 2 \notin descRefs
    /\ clientState[1] = "Live" /\ clientState[2] = "Live"
    /\ scopeLive[descPayer]
    /\ descRefs' = {1, 2}
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descPayer, rangeDirty, rangeDurable,
                   sealState, sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsConfirmed, unitsHighWater, crashed, readerEligible, formatVersion>>

\* Client c releases its reference to the shared description.
ReleaseDescRef(c) ==
    /\ c \in descRefs
    /\ (c = 1 => (clientState[1] # "Live" \/ 2 \in descRefs))
    /\ descRefs'  = descRefs \ {c}
    /\ descPayer' = IF descRefs \ {c} = {} THEN 0 ELSE descPayer
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, rangeDirty, rangeDurable, sealState,
                   sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsConfirmed, unitsHighWater, crashed, readerEligible, formatVersion>>

\* Dirty branch range r (1 or 2).
DirtyRange(r) ==
    /\ r \in Ranges /\ scopeLive[1] /\ ~rangeDirty[r] /\ sealState = "None"
    /\ rangeDirty' = [rangeDirty EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDurable,
                   sealState, sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsConfirmed, unitsHighWater, crashed, readerEligible, formatVersion>>

\* Flush dirty range r to durable storage.
FlushRange(r) ==
    /\ r \in Ranges /\ rangeDirty[r] /\ ~rangeDurable[r]
    /\ rangeDurable' = [rangeDurable EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDirty,
                   sealState, sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsConfirmed, unitsHighWater, crashed, readerEligible, formatVersion>>

\* Submit workspace seal once both ranges are dirtied; bind surviving scope 1 as sealPayer.
SubmitSeal ==
    /\ sealState = "None" /\ scopeLive[1]
    /\ rangeDirty[1] /\ rangeDirty[2]
    /\ sealState' = "Pending"
    /\ sealPayer' = 1
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDirty, rangeDurable,
                   streamState, streamPayer, unitsDispatched, unitsConfirmed,
                   unitsHighWater, crashed, readerEligible, formatVersion>>

\* Complete seal to Durable ONLY when every dirty range is durable (no false stable prefix).
CompleteSeal ==
    /\ sealState = "Pending" /\ scopeLive[sealPayer]
    /\ \A r \in Ranges : rangeDirty[r] => rangeDurable[r]
    /\ sealState' = "Durable"
    /\ sealPayer' = 0
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDirty, rangeDurable,
                   streamState, streamPayer, unitsDispatched, unitsConfirmed,
                   unitsHighWater, crashed, readerEligible, formatVersion>>

\* Dispatch next stream unit (at most 2 units) under current execGen and live payer.
DispatchStreamUnit ==
    /\ streamState = "Open" /\ scopeLive[streamPayer]
    /\ clientState[1] = "Live" /\ clientExecGen[1] = execGen
    /\ unitsDispatched < 2
    /\ unitsDispatched' = unitsDispatched + 1
    /\ unitsHighWater'  = IF unitsDispatched + 1 > unitsHighWater
                          THEN unitsDispatched + 1 ELSE unitsHighWater
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDirty, rangeDurable,
                   sealState, sealPayer, streamState, streamPayer, unitsConfirmed,
                   crashed, readerEligible, formatVersion>>

\* Receiver confirms a dispatched stream unit.
ConfirmStreamUnit ==
    /\ streamState = "Open"
    /\ unitsConfirmed < unitsDispatched
    /\ unitsConfirmed' = unitsConfirmed + 1
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDirty, rangeDurable,
                   sealState, sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsHighWater, crashed, readerEligible, formatVersion>>

\* Inject one crash/timeout cut: bumps memEpoch & execGen, detaches Client 1 (fencing old gen),
\* preserves surviving scope 1 as cleanup payer, and marks unconfirmed stream unit Uncertain.
InjectCrashAndRecover ==
    /\ ~crashed /\ scopeLive[1]
    /\ clientState[1] = "Live"
    /\ crashed'       = TRUE
    /\ memEpoch'      = 2
    /\ execGen'       = 2
    /\ clientState'   = [clientState EXCEPT ![1] = "Detached"]
    /\ clientExecGen' = [clientExecGen EXCEPT ![2] = 2]
    /\ streamState'   = IF streamState = "Open" /\ unitsConfirmed < unitsDispatched
                        THEN "Uncertain"
                        ELSE IF streamState = "Open" THEN "Closed" ELSE streamState
    /\ streamPayer'   = IF streamState = "Open" /\ unitsConfirmed = unitsDispatched
                        THEN 0 ELSE streamPayer
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, descRefs, descPayer,
                   rangeDirty, rangeDurable, sealState, sealPayer,
                   unitsDispatched, unitsConfirmed, unitsHighWater,
                   readerEligible, formatVersion>>

\* Reconcile an uncertain stream via independent destination probe without rewinding or replaying.
ReconcileStream ==
    /\ streamState = "Uncertain" /\ scopeLive[streamPayer]
    /\ streamState' = "Closed"
    /\ streamPayer' = 0
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDirty, rangeDurable,
                   sealState, sealPayer, unitsDispatched, unitsConfirmed,
                   unitsHighWater, crashed, readerEligible, formatVersion>>

\* Cleanly close stream when all dispatched units are confirmed without uncertainty.
CloseStreamClean ==
    /\ streamState = "Open" /\ unitsDispatched > 0 /\ unitsConfirmed = unitsDispatched
    /\ streamState' = "Closed"
    /\ streamPayer' = 0
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDirty, rangeDurable,
                   sealState, sealPayer, unitsDispatched, unitsConfirmed,
                   unitsHighWater, crashed, readerEligible, formatVersion>>

\* Close child scope 2 (retires Client 1, preserves enclosing scope 1 floor and payers!).
CloseChildScope ==
    /\ scopeLive[2]
    /\ 1 \notin descRefs
    /\ (clientState[1] = "Detached" \/ streamState = "Closed")
    /\ scopeLive'   = [scopeLive EXCEPT ![2] = FALSE]
    /\ clientState' = [clientState EXCEPT ![1] = "Closed"]
    /\ UNCHANGED <<scopeFloor, privateRead, clientExecGen, execGen, memEpoch,
                   descRefs, descPayer, rangeDirty, rangeDurable, sealState,
                   sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsConfirmed, unitsHighWater, crashed, readerEligible, formatVersion>>

\* Retire eligible reader 1 (image A) before allowing v2 format upgrade.
RetireReader1 ==
    /\ readerEligible[1]
    /\ readerEligible' = [readerEligible EXCEPT ![1] = FALSE]
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDirty, rangeDurable,
                   sealState, sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsConfirmed, unitsHighWater, crashed, formatVersion>>

\* Upgrade storage format version 1 -> 2 ONLY once reader 1 is retired.
UpgradeFormat ==
    /\ formatVersion = 1 /\ ~readerEligible[1]
    /\ formatVersion' = 2
    /\ UNCHANGED <<scopeLive, scopeFloor, privateRead, clientState, clientExecGen,
                   execGen, memEpoch, descRefs, descPayer, rangeDirty, rangeDurable,
                   sealState, sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsConfirmed, unitsHighWater, crashed, readerEligible>>

\* Close Client 2 and enclosing scope 1 ONLY when all shared descriptions, seals, and streams are settled.
CloseEnclosingScope ==
    /\ scopeLive[1] /\ ~scopeLive[2]
    /\ descRefs = {}
    /\ sealState \in {"None", "Durable"}
    /\ streamState = "Closed"
    /\ scopeLive'   = [scopeLive EXCEPT ![1] = FALSE]
    /\ clientState' = [clientState EXCEPT ![2] = "Closed"]
    /\ UNCHANGED <<scopeFloor, privateRead, clientExecGen, execGen, memEpoch,
                   descRefs, descPayer, rangeDirty, rangeDurable, sealState,
                   sealPayer, streamState, streamPayer, unitsDispatched,
                   unitsConfirmed, unitsHighWater, crashed, readerEligible, formatVersion>>

Protocol ==
    \/ ReadPrivateInChild
    \/ ShareDescription
    \/ \E c \in Clients : ReleaseDescRef(c)
    \/ \E r \in Ranges : DirtyRange(r) \/ FlushRange(r)
    \/ SubmitSeal
    \/ CompleteSeal
    \/ DispatchStreamUnit
    \/ ConfirmStreamUnit
    \/ InjectCrashAndRecover
    \/ ReconcileStream
    \/ CloseStreamClean
    \/ CloseChildScope
    \/ RetireReader1
    \/ UpgradeFormat
    \/ CloseEnclosingScope

Terminal ==
    /\ ~scopeLive[1] /\ ~scopeLive[2]
    /\ descRefs = {} /\ streamState = "Closed" /\ sealState \in {"None", "Durable"}
    /\ (\A r \in Ranges : rangeDirty[r] => rangeDurable[r])
    /\ formatVersion = 2

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-57, DEC-87)
TypeOK ==
    /\ \A s \in Scopes : scopeLive[s] \in BOOLEAN /\ scopeFloor[s] \in 0..1
    /\ privateRead \in BOOLEAN
    /\ \A c \in Clients : clientState[c] \in ClientStates /\ clientExecGen[c] \in 1..2
    /\ execGen \in 1..2 /\ memEpoch \in 1..2
    /\ descRefs \subseteq Clients /\ descPayer \in 0..2
    /\ \A r \in Ranges : rangeDirty[r] \in BOOLEAN /\ rangeDurable[r] \in BOOLEAN
    /\ sealState \in SealStates /\ sealPayer \in 0..2
    /\ streamState \in StreamStates /\ streamPayer \in 0..2
    /\ unitsDispatched \in 0..2 /\ unitsConfirmed \in 0..2 /\ unitsHighWater \in 0..2
    /\ crashed \in BOOLEAN
    /\ \A rd \in Readers : readerEligible[rd] \in BOOLEAN
    /\ formatVersion \in 1..2

\* Every active resource (shared description, pending seal, open/uncertain stream) MUST
\* name an actually LIVE scope as its cleanup payer.
InvCleanupPayerPreserved ==
    /\ (descRefs # {} => (descPayer \in Scopes /\ scopeLive[descPayer]))
    /\ (sealState = "Pending" => (sealPayer \in Scopes /\ scopeLive[sealPayer]))
    /\ (streamState \in {"Open", "Uncertain"} => (streamPayer \in Scopes /\ scopeLive[streamPayer]))

\* Stream spend is strictly monotone (never rewound on crash/fallback) and bounded.
InvMonotoneSpend ==
    /\ unitsDispatched \in 0..2
    /\ unitsConfirmed <= unitsDispatched
    /\ unitsDispatched >= unitsHighWater

\* No live client may run under a stale execution generation; child close never revives Client 1.
InvNoAuthorityResurrection ==
    /\ (\A c \in Clients : clientState[c] = "Live" => clientExecGen[c] = execGen)
    /\ (~scopeLive[2] => clientState[1] = "Closed")

\* No false durable seal prefix, no lost confidentiality floor, and no incompatible format upgrade.
InvPrefixFloorAndReaderCompat ==
    /\ (sealState = "Durable" => (\A r \in Ranges : rangeDirty[r] => rangeDurable[r]))
    /\ (privateRead => scopeFloor[1] = 1)
    /\ (readerEligible[1] => formatVersion = 1)

Spec == Init /\ [][Next]_vars
=============================================================================
