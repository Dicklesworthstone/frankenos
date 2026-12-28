------------------------- MODULE M16_term_custody -------------------------
(***************************************************************************)
(* FrankenOS Formal Model M16 (LAB.10 G2, NUC.24 / UIX.15, plan §24.7 &    *)
(*                             §29.7, docs/spec/pty-custody.md).           *)
(* Subject: FrankenTerm custody, guarded PTY input, keeper recovery, and   *)
(*          scoped terminal projection delivery (FOS-INV-55, FOS-INV-56).  *)
(* Bounds: Two controllers (1, 2), one recycled PTY endpoint (ptyGen 1->2  *)
(*         on foreground PGID switch), one keeper rebind (keeperInc 1->2), *)
(*         non-atomic Reserve -> Journal -> Write -> Ack -> Retire input   *)
(*         pipeline with crash cuts & exact DurablePrefix uncertainty,     *)
(*         mode-change watermark holding, custom VINTR signal authority    *)
(*         & atomic echo headroom, one observer with hidden-pane isolation,*)
(*         two output generations (0..2), display ACK redirty race, and    *)
(*         explicit history gap reporting.                                 *)
(* Invariants:                                                             *)
(*   - FOS-INV-55: Only the current authorized controller, PTY generation, *)
(*     and live keeper incarnation may admit/commit bytes; partial         *)
(*     uncertain paste blocks controller takeover; retired/uncertain input *)
(*     never replays to commit twice.                                      *)
(*   - FOS-INV-56: Hidden output never leaks into observer projection or   *)
(*     advances observer cursor; superseded display ACK never clears later *)
(*     redirty; interval loss never claims gap-free convergence.           *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover VT interpreter semantics, physical display, or       *)
(*     arbitrary application reads.                                        *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers

Controllers == {1, 2}
InputStates == {"Idle", "Reserved", "Journaled", "PartialUncertain", "Committed", "Retired"}

VARIABLES
    activeCtrl,          \* 0..2: sole live keyboard controller (0 = fenced/none)
    ctrlEpoch,           \* 1..2: monotone controller capability epoch
    ptyGen,              \* 1..2: endpoint generation (bumped on foreground PGID recycle)
    fgPgid,              \* 1..2: current foreground process group
    keeperInc,           \* 1..2: sole live guardian keeper incarnation
    keeperUp,            \* BOOLEAN: guardian currently alive (FALSE during crash cut)
    modeChangePending,   \* BOOLEAN: buffered termios/mode change awaiting replay watermark
    ctrlHasSigAuth,      \* [Controllers -> BOOLEAN]: explicit VINTR signal authority
    echoHeadroom,        \* BOOLEAN: atomic echo-buffer headroom available
    inState,             \* InputStates: non-atomic input lifecycle for op key 1
    inCtrl,              \* 0..2: controller bound to op key 1
    inEpoch,             \* 0..2: controller epoch bound to op key 1
    inPtyGen,            \* 0..2: PTY generation bound to op key 1
    inKeeperInc,         \* 0..2: keeper incarnation bound to op key 1
    inNeedsSigAuth,      \* BOOLEAN: op key 1 contains live VINTR byte
    inPrefixBytes,       \* 0..2: 0=none, 1=exact DurablePrefix, 2=DurableFull
    commitsForKey,       \* 0..2: total commits to PTY for op key 1 (MUST stay <= 1!)
    publicOutGen,        \* 0..2: visible public output generation
    hiddenOutGen,        \* 0..1: hidden/secret pane output generation (MUST NOT affect observer!)
    obsDesiredGen,       \* 0..3: latest output revision tracked by observer (MUST equal publicOutGen!)
    obsAppliedGen,       \* 0..3: observer's last acknowledged painted generation
    obsDirty,            \* BOOLEAN: observer has unapplied visible damage
    paintInFlight,       \* BOOLEAN: display frame paint currently in transit
    paintBaseGen,        \* 0..3: base generation captured when paint started
    paintTargetGen,      \* 0..3: target generation of in-flight paint
    obsGapOccurred,      \* BOOLEAN: history/ring interval dropped
    obsGapReported       \* BOOLEAN: typed Gap marker surfaced to observer

vars == <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
          modeChangePending, ctrlHasSigAuth, echoHeadroom, inState, inCtrl,
          inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth, inPrefixBytes,
          commitsForKey, publicOutGen, hiddenOutGen, obsDesiredGen,
          obsAppliedGen, obsDirty, paintInFlight, paintBaseGen,
          paintTargetGen, obsGapOccurred, obsGapReported>>

Init ==
    /\ activeCtrl        = 1
    /\ ctrlEpoch         = 1
    /\ ptyGen            = 1
    /\ fgPgid            = 1
    /\ keeperInc         = 1
    /\ keeperUp          = TRUE
    /\ modeChangePending = TRUE
    /\ ctrlHasSigAuth    = [c \in Controllers |-> IF c = 1 THEN FALSE ELSE TRUE]
    /\ echoHeadroom      = TRUE
    /\ inState           = "Idle"
    /\ inCtrl            = 0
    /\ inEpoch           = 0
    /\ inPtyGen          = 0
    /\ inKeeperInc       = 0
    /\ inNeedsSigAuth    = FALSE
    /\ inPrefixBytes     = 0
    /\ commitsForKey     = 0
    /\ publicOutGen      = 0
    /\ hiddenOutGen      = 0
    /\ obsDesiredGen     = 0
    /\ obsAppliedGen     = 0
    /\ obsDirty          = FALSE
    /\ paintInFlight     = FALSE
    /\ paintBaseGen      = 0
    /\ paintTargetGen    = 0
    /\ obsGapOccurred    = FALSE
    /\ obsGapReported    = FALSE

\* Guardian replay catches up on buffered mode change, unblocking conditional input.
ReplayModeWatermark ==
    /\ keeperUp /\ modeChangePending
    /\ modeChangePending' = FALSE
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   ctrlHasSigAuth, echoHeadroom, inState, inCtrl, inEpoch,
                   inPtyGen, inKeeperInc, inNeedsSigAuth, inPrefixBytes,
                   commitsForKey, publicOutGen, hiddenOutGen, obsDesiredGen,
                   obsAppliedGen, obsDirty, paintInFlight, paintBaseGen,
                   paintTargetGen, obsGapOccurred, obsGapReported>>

\* Step 1: Reserve input & echo headroom atomically for current controller under current guards.
ReserveInput(c, needsSig) ==
    /\ c \in Controllers /\ needsSig \in BOOLEAN
    /\ keeperUp /\ inState = "Idle" /\ commitsForKey = 0
    /\ c = activeCtrl /\ ~modeChangePending /\ echoHeadroom
    /\ (needsSig => ctrlHasSigAuth[c])
    /\ inState'        = "Reserved"
    /\ inCtrl'         = c
    /\ inEpoch'        = ctrlEpoch
    /\ inPtyGen'       = ptyGen
    /\ inKeeperInc'    = keeperInc
    /\ inNeedsSigAuth' = needsSig
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom,
                   inPrefixBytes, commitsForKey, publicOutGen, hiddenOutGen,
                   obsDesiredGen, obsAppliedGen, obsDirty, paintInFlight,
                   paintBaseGen, paintTargetGen, obsGapOccurred, obsGapReported>>

\* Step 2: Persist input disposition journal entry before committing bytes to PTY.
JournalInput ==
    /\ keeperUp /\ inState = "Reserved"
    /\ inCtrl = activeCtrl /\ inEpoch = ctrlEpoch /\ inPtyGen = ptyGen /\ inKeeperInc = keeperInc
    /\ inState' = "Journaled"
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inCtrl,
                   inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,
                   inPrefixBytes, commitsForKey, publicOutGen, hiddenOutGen,
                   obsDesiredGen, obsAppliedGen, obsDirty, paintInFlight,
                   paintBaseGen, paintTargetGen, obsGapOccurred, obsGapReported>>

\* Step 3a: Commit full input bytes to PTY after rechecking exact controller/PTY/keeper generations.
CommitFullInput ==
    /\ keeperUp /\ inState = "Journaled"
    /\ inCtrl = activeCtrl /\ inEpoch = ctrlEpoch /\ inPtyGen = ptyGen /\ inKeeperInc = keeperInc
    /\ commitsForKey < 2
    /\ inState'       = "Committed"
    /\ inPrefixBytes' = 2
    /\ commitsForKey' = commitsForKey + 1
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inCtrl,
                   inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,
                   publicOutGen, hiddenOutGen, obsDesiredGen, obsAppliedGen,
                   obsDirty, paintInFlight, paintBaseGen, paintTargetGen,
                   obsGapOccurred, obsGapReported>>

\* Step 3b (fault): Interrupt paste after exact partial prefix (DurablePrefix=1), entering
\* PartialUncertain which MUST block controller takeover and NEVER replay!
InterruptPartialPaste ==
    /\ keeperUp /\ inState = "Journaled"
    /\ inCtrl = activeCtrl /\ inEpoch = ctrlEpoch /\ inPtyGen = ptyGen /\ inKeeperInc = keeperInc
    /\ commitsForKey < 2
    /\ inState'       = "PartialUncertain"
    /\ inPrefixBytes' = 1
    /\ commitsForKey' = commitsForKey + 1
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inCtrl,
                   inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,
                   publicOutGen, hiddenOutGen, obsDesiredGen, obsAppliedGen,
                   obsDirty, paintInFlight, paintBaseGen, paintTargetGen,
                   obsGapOccurred, obsGapReported>>

\* Step 4: Operator/guardian reconciles durable input custody and retires slot (blocks redelivery).
RetireInputSlot ==
    /\ keeperUp /\ inState \in {"Committed", "PartialUncertain"}
    /\ inState' = "Retired"
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inCtrl,
                   inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,
                   inPrefixBytes, commitsForKey, publicOutGen, hiddenOutGen,
                   obsDesiredGen, obsAppliedGen, obsDirty, paintInFlight,
                   paintBaseGen, paintTargetGen, obsGapOccurred, obsGapReported>>

\* Guardian crash cut: can happen mid-Reserve, mid-Journal, after Commit, or while PartialUncertain!
\* Cancels uncommitted Reserved/Journaled attempt (never replays it!), retains durable PartialUncertain/Committed.
CrashKeeper ==
    /\ keeperUp /\ keeperInc = 1
    /\ keeperUp' = FALSE
    /\ inState'  = IF inState \in {"Reserved", "Journaled"} THEN "Idle" ELSE inState
    /\ inCtrl'   = IF inState \in {"Reserved", "Journaled"} THEN 0 ELSE inCtrl
    /\ inEpoch'  = IF inState \in {"Reserved", "Journaled"} THEN 0 ELSE inEpoch
    /\ inPtyGen' = IF inState \in {"Reserved", "Journaled"} THEN 0 ELSE inPtyGen
    /\ inKeeperInc' = IF inState \in {"Reserved", "Journaled"} THEN 0 ELSE inKeeperInc
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom,
                   inNeedsSigAuth, inPrefixBytes, commitsForKey, publicOutGen,
                   hiddenOutGen, obsDesiredGen, obsAppliedGen, obsDirty,
                   paintInFlight, paintBaseGen, paintTargetGen,
                   obsGapOccurred, obsGapReported>>

\* Single-incarnation keeper recovery: supervisor fences old keeper and atomically binds keeperInc=2.
RebindKeeper ==
    /\ ~keeperUp /\ keeperInc = 1
    /\ keeperUp'  = TRUE
    /\ keeperInc' = 2
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, modeChangePending,
                   ctrlHasSigAuth, echoHeadroom, inState, inCtrl, inEpoch,
                   inPtyGen, inKeeperInc, inNeedsSigAuth, inPrefixBytes,
                   commitsForKey, publicOutGen, hiddenOutGen, obsDesiredGen,
                   obsAppliedGen, obsDirty, paintInFlight, paintBaseGen,
                   paintTargetGen, obsGapOccurred, obsGapReported>>

\* Switch foreground PGID / recycle endpoint (bumps ptyGen 1 -> 2) and reassign controller 1 -> 2.
\* FORBIDDEN while PartialUncertain is unresolved or while uncommitted input is in flight!
ReassignControllerAndRecycle ==
    /\ keeperUp /\ activeCtrl = 1 /\ ctrlEpoch = 1 /\ ptyGen = 1
    /\ inState \in {"Idle", "Retired"}
    /\ activeCtrl' = 2
    /\ ctrlEpoch'  = 2
    /\ ptyGen'     = 2
    /\ fgPgid'     = 2
    /\ UNCHANGED <<keeperInc, keeperUp, modeChangePending, ctrlHasSigAuth,
                   echoHeadroom, inState, inCtrl, inEpoch, inPtyGen,
                   inKeeperInc, inNeedsSigAuth, inPrefixBytes, commitsForKey,
                   publicOutGen, hiddenOutGen, obsDesiredGen, obsAppliedGen,
                   obsDirty, paintInFlight, paintBaseGen, paintTargetGen,
                   obsGapOccurred, obsGapReported>>

\* Emit public visible output (publicOutGen 0 -> 1 -> 2): marks observer dirty even while a paint is in flight!
EmitPublicOutput ==
    /\ keeperUp /\ publicOutGen < 2
    /\ publicOutGen'  = publicOutGen + 1
    /\ obsDesiredGen' = obsDesiredGen + 1
    /\ obsDirty'      = TRUE
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inState,
                   inCtrl, inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,
                   inPrefixBytes, commitsForKey, hiddenOutGen, obsAppliedGen,
                   paintInFlight, paintBaseGen, paintTargetGen,
                   obsGapOccurred, obsGapReported>>

\* Emit hidden/secret pane output: MUST NOT advance observer cursor or mark observer dirty!
EmitHiddenOutput ==
    /\ keeperUp /\ hiddenOutGen = 0
    /\ hiddenOutGen' = 1
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inState,
                   inCtrl, inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,
                   inPrefixBytes, commitsForKey, publicOutGen, obsDesiredGen,
                   obsAppliedGen, obsDirty, paintInFlight, paintBaseGen,
                   paintTargetGen, obsGapOccurred, obsGapReported>>

\* Drop an unread output interval under observer backpressure (must surface explicit Gap marker!).
DropOutputInterval ==
    /\ obsDirty /\ obsDesiredGen > obsAppliedGen /\ ~obsGapOccurred
    /\ obsGapOccurred' = TRUE
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inState,
                   inCtrl, inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,
                   inPrefixBytes, commitsForKey, publicOutGen, hiddenOutGen,
                   obsDesiredGen, obsAppliedGen, obsDirty, paintInFlight,
                   paintBaseGen, paintTargetGen, obsGapReported>>

\* Start display paint for current obsDesiredGen (can race with EmitPublicOutput for gen 2!).
StartPaint ==
    /\ keeperUp /\ obsDirty /\ ~paintInFlight /\ obsDesiredGen > obsAppliedGen
    /\ paintInFlight'  = TRUE
    /\ paintBaseGen'   = obsAppliedGen
    /\ paintTargetGen' = obsDesiredGen
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inState,
                   inCtrl, inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,
                   inPrefixBytes, commitsForKey, publicOutGen, hiddenOutGen,
                   obsDesiredGen, obsAppliedGen, obsDirty,
                   obsGapOccurred, obsGapReported>>

\* Display ACK completes paint for (paintBaseGen -> paintTargetGen):
\* MUST keep obsDirty TRUE if obsDesiredGen advanced past paintTargetGen during flight!
\* MUST surface obsGapReported if obsGapOccurred!
AckPaint ==
    /\ paintInFlight
    /\ paintBaseGen = obsAppliedGen
    /\ obsAppliedGen'  = paintTargetGen
    /\ obsDirty'       = (obsDesiredGen > paintTargetGen)
    /\ obsGapReported' = IF obsGapOccurred THEN TRUE ELSE obsGapReported
    /\ paintInFlight'  = FALSE
    /\ UNCHANGED <<activeCtrl, ctrlEpoch, ptyGen, fgPgid, keeperInc, keeperUp,
                   modeChangePending, ctrlHasSigAuth, echoHeadroom, inState,
                   inCtrl, inEpoch, inPtyGen, inKeeperInc, inNeedsSigAuth,
                   inPrefixBytes, commitsForKey, publicOutGen, hiddenOutGen,
                   obsDesiredGen, paintBaseGen, paintTargetGen, obsGapOccurred>>

Protocol ==
    \/ ReplayModeWatermark
    \/ \E c \in Controllers, sig \in BOOLEAN : ReserveInput(c, sig)
    \/ JournalInput
    \/ CommitFullInput
    \/ InterruptPartialPaste
    \/ RetireInputSlot
    \/ CrashKeeper
    \/ RebindKeeper
    \/ ReassignControllerAndRecycle
    \/ EmitPublicOutput
    \/ EmitHiddenOutput
    \/ DropOutputInterval
    \/ StartPaint
    \/ AckPaint

Terminal ==
    /\ keeperUp /\ keeperInc = 2
    /\ ~modeChangePending
    /\ activeCtrl = 2 /\ ctrlEpoch = 2 /\ ptyGen = 2
    /\ inState = "Retired"
    /\ publicOutGen = 2 /\ hiddenOutGen = 1
    /\ obsAppliedGen = 2 /\ ~obsDirty /\ ~paintInFlight
    /\ (obsGapOccurred => obsGapReported)

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-55, FOS-INV-56)
TypeOK ==
    /\ activeCtrl \in 0..2 /\ ctrlEpoch \in 1..2 /\ ptyGen \in 1..2 /\ fgPgid \in 1..2
    /\ keeperInc \in 1..2 /\ keeperUp \in BOOLEAN
    /\ modeChangePending \in BOOLEAN
    /\ \A c \in Controllers : ctrlHasSigAuth[c] \in BOOLEAN
    /\ echoHeadroom \in BOOLEAN
    /\ inState \in InputStates /\ inCtrl \in 0..2 /\ inEpoch \in 0..2
    /\ inPtyGen \in 0..2 /\ inKeeperInc \in 0..2
    /\ inNeedsSigAuth \in BOOLEAN /\ inPrefixBytes \in 0..2 /\ commitsForKey \in 0..2
    /\ publicOutGen \in 0..2 /\ hiddenOutGen \in 0..1
    /\ obsDesiredGen \in 0..3 /\ obsAppliedGen \in 0..3 /\ obsDirty \in BOOLEAN
    /\ paintInFlight \in BOOLEAN /\ paintBaseGen \in 0..3 /\ paintTargetGen \in 0..3
    /\ obsGapOccurred \in BOOLEAN /\ obsGapReported \in BOOLEAN

InvSingleLiveWriterAndFencedInput ==
    /\ (inState \in {"Reserved", "Journaled"} =>
           /\ keeperUp
           /\ inCtrl = activeCtrl /\ inCtrl \in Controllers
           /\ inEpoch = ctrlEpoch
           /\ inPtyGen = ptyGen
           /\ inKeeperInc = keeperInc
           /\ ~modeChangePending
           /\ (inNeedsSigAuth => ctrlHasSigAuth[inCtrl])
           /\ echoHeadroom)
    /\ (inState = "PartialUncertain" => activeCtrl = inCtrl)

InvExactPrefixNoReplay ==
    /\ commitsForKey <= 1
    /\ (inState = "PartialUncertain" => inPrefixBytes = 1)
    /\ (inState = "Retired" => inPrefixBytes \in {1, 2})

InvProjectionNoHiddenOrSilentGap ==
    /\ obsDesiredGen = publicOutGen
    /\ (obsGapOccurred /\ obsAppliedGen = obsDesiredGen /\ ~obsDirty) => obsGapReported

InvNoLostRedirtyOnStaleAck ==
    /\ obsAppliedGen <= obsDesiredGen
    /\ (obsDesiredGen > obsAppliedGen) => obsDirty

Spec == Init /\ [][Next]_vars
=============================================================================
