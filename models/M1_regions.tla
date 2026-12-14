---------------------------- MODULE M1_regions ----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M1 (LAB.10 G0, fos-9me, plan §29.7 & UCR-21).    *)
(* Subject: Regions, obligations, cancellation, budgets, and forced        *)
(*          finalization in the kernel profile (NUC.02).                   *)
(* Invariants: FOS-INV-04 (quiescence at close),                           *)
(*             FOS-INV-06 (exactly-once obligation resolution),            *)
(*             FOS-INV-07 (bounded cleanup & budget conservation).         *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover scheduler fairness beyond the cancel lane.           *)
(*   - Does NOT certify the Rust kernel implementation or memory layout.   *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    Regions,          \* Finite set of region IDs; 0 is ROOT
    Obligations,      \* Finite set of obligation ticket IDs
    RootBudget,       \* Total conserved cost budget at ROOT
    CleanupReserve    \* Bounded per-child cleanup budget

ASSUME RootBudget \in Nat /\ RootBudget > 0 /\ 0 \in Regions

Phases == {"Unallocated", "Open", "CancelRequested", "Draining", "Finalizing", "Closed"}
OblStates == {"Unused", "Reserved", "Committed", "Aborted"}

VARIABLES
    phase,            \* [Regions -> Phases]
    parent,           \* [Regions -> Regions]
    freeCost,         \* [Regions -> Nat]
    spentCost,        \* [Regions -> Nat]
    escrowCost,       \* [Regions -> Nat]
    cleanupLeft,      \* [Regions -> Nat]
    oblState,         \* [Obligations -> OblStates]
    oblOwner,         \* [Obligations -> Regions]
    oblCost,          \* [Obligations -> Nat]
    oblSettleCount,   \* [Obligations -> Nat]
    activeGuests      \* [Regions -> Nat]

vars == <<phase, parent, freeCost, spentCost, escrowCost, cleanupLeft,
          oblState, oblOwner, oblCost, oblSettleCount, activeGuests>>

RECURSIVE SumOver(_, _)
SumOver(S, f) ==
    IF S = {} THEN 0
    ELSE LET x == CHOOSE y \in S : TRUE
         IN f[x] + SumOver(S \ {x}, f)

Init ==
    /\ phase       = [r \in Regions |-> IF r = 0 THEN "Open" ELSE "Unallocated"]
    /\ parent      = [r \in Regions |-> 0]
    /\ freeCost    = [r \in Regions |-> IF r = 0 THEN RootBudget ELSE 0]
    /\ spentCost   = [r \in Regions |-> 0]
    /\ escrowCost  = [r \in Regions |-> 0]
    /\ cleanupLeft = [r \in Regions |-> 0]
    /\ oblState       = [o \in Obligations |-> "Unused"]
    /\ oblOwner       = [o \in Obligations |-> 0]
    /\ oblCost        = [o \in Obligations |-> 0]
    /\ oblSettleCount = [o \in Obligations |-> 0]
    /\ activeGuests   = [r \in Regions |-> 0]

\* Rule UCR-21.CarveChild: atomic budget carve from open parent into unallocated child.
CarveChild(p, c, amt) ==
    /\ c \in Regions /\ c # 0 /\ phase[c] = "Unallocated"
    /\ p \in Regions /\ phase[p] = "Open"
    /\ amt \in 1..freeCost[p]
    /\ phase'       = [phase EXCEPT ![c] = "Open"]
    /\ parent'      = [parent EXCEPT ![c] = p]
    /\ freeCost'    = [freeCost EXCEPT ![p] = @ - amt, ![c] = amt]
    /\ cleanupLeft' = [cleanupLeft EXCEPT ![c] = CleanupReserve]
    /\ UNCHANGED <<spentCost, escrowCost, oblState, oblOwner, oblCost, oblSettleCount, activeGuests>>

\* Rule UCR-21.Spend: consume free budget into spent within an Open region.
Spend(r, amt) ==
    /\ r \in Regions /\ phase[r] = "Open"
    /\ amt \in 1..freeCost[r]
    /\ freeCost'  = [freeCost EXCEPT ![r] = @ - amt]
    /\ spentCost' = [spentCost EXCEPT ![r] = @ + amt]
    /\ UNCHANGED <<phase, parent, escrowCost, cleanupLeft, oblState, oblOwner, oblCost, oblSettleCount, activeGuests>>

\* Rule UCR-21.EnterGuest / LeaveGuest: bounded guest entry & departure gating Finalizing/Closed.
EnterGuest(r) ==
    /\ r \in Regions /\ r # 0 /\ phase[r] = "Open"
    /\ activeGuests[r] = 0
    /\ activeGuests' = [activeGuests EXCEPT ![r] = 1]
    /\ UNCHANGED <<phase, parent, freeCost, spentCost, escrowCost, cleanupLeft, oblState, oblOwner, oblCost, oblSettleCount>>

LeaveGuest(r) ==
    /\ r \in Regions /\ r # 0 /\ phase[r] \in {"Open", "CancelRequested", "Draining"}
    /\ activeGuests[r] > 0
    /\ activeGuests' = [activeGuests EXCEPT ![r] = @ - 1]
    /\ UNCHANGED <<phase, parent, freeCost, spentCost, escrowCost, cleanupLeft, oblState, oblOwner, oblCost, oblSettleCount>>

\* Rule UCR-21.ReserveObligation: move cost from free into escrow; ticket becomes Reserved.
ReserveObligation(r, o, amt) ==
    /\ r \in Regions /\ phase[r] = "Open"
    /\ o \in Obligations /\ oblState[o] = "Unused"
    /\ amt \in 1..freeCost[r]
    /\ freeCost'   = [freeCost EXCEPT ![r] = @ - amt]
    /\ escrowCost' = [escrowCost EXCEPT ![r] = @ + amt]
    /\ oblState'   = [oblState EXCEPT ![o] = "Reserved"]
    /\ oblOwner'   = [oblOwner EXCEPT ![o] = r]
    /\ oblCost'    = [oblCost EXCEPT ![o] = amt]
    /\ UNCHANGED <<phase, parent, spentCost, cleanupLeft, oblSettleCount, activeGuests>>

\* Rule UCR-21.CommitObligation: Reserved -> Committed (exactly once); escrow -> spent.
CommitObligation(o) ==
    /\ o \in Obligations /\ oblState[o] = "Reserved"
    /\ LET r == oblOwner[o]
           c == oblCost[o]
       IN /\ phase[r] \in {"Open", "CancelRequested", "Draining"}
          /\ escrowCost'     = [escrowCost EXCEPT ![r] = @ - c]
          /\ spentCost'      = [spentCost EXCEPT ![r] = @ + c]
          /\ oblState'       = [oblState EXCEPT ![o] = "Committed"]
          /\ oblSettleCount' = [oblSettleCount EXCEPT ![o] = @ + 1]
          /\ UNCHANGED <<phase, parent, freeCost, cleanupLeft, oblOwner, oblCost, activeGuests>>

\* Rule UCR-21.AbortObligation: Reserved -> Aborted (exactly once); escrow -> free.
AbortObligation(o) ==
    /\ o \in Obligations /\ oblState[o] = "Reserved"
    /\ LET r == oblOwner[o]
           c == oblCost[o]
       IN /\ phase[r] \in {"Open", "CancelRequested", "Draining", "Finalizing"}
          /\ escrowCost'     = [escrowCost EXCEPT ![r] = @ - c]
          /\ freeCost'       = [freeCost EXCEPT ![r] = @ + c]
          /\ oblState'       = [oblState EXCEPT ![o] = "Aborted"]
          /\ oblSettleCount' = [oblSettleCount EXCEPT ![o] = @ + 1]
          /\ UNCHANGED <<phase, parent, spentCost, cleanupLeft, oblOwner, oblCost, activeGuests>>

\* Rule UCR-21.RequestCancel: Open -> CancelRequested.
RequestCancel(r) ==
    /\ r \in Regions /\ r # 0 /\ phase[r] = "Open"
    /\ phase' = [phase EXCEPT ![r] = "CancelRequested"]
    /\ UNCHANGED <<parent, freeCost, spentCost, escrowCost, cleanupLeft,
                   oblState, oblOwner, oblCost, oblSettleCount, activeGuests>>

\* Rule UCR-21.EnterDrain: CancelRequested -> Draining.
EnterDrain(r) ==
    /\ r \in Regions /\ phase[r] = "CancelRequested"
    /\ phase' = [phase EXCEPT ![r] = "Draining"]
    /\ UNCHANGED <<parent, freeCost, spentCost, escrowCost, cleanupLeft,
                   oblState, oblOwner, oblCost, oblSettleCount, activeGuests>>

\* Rule UCR-21.EnterFinalize: Draining -> Finalizing once all guests departed.
EnterFinalize(r) ==
    /\ r \in Regions /\ phase[r] = "Draining"
    /\ activeGuests[r] = 0
    /\ phase' = [phase EXCEPT ![r] = "Finalizing"]
    /\ UNCHANGED <<parent, freeCost, spentCost, escrowCost, cleanupLeft,
                   oblState, oblOwner, oblCost, oblSettleCount, activeGuests>>

\* Rule UCR-21.ForcedFinalizeOnDrainCutoff: consume 1 bounded cleanup unit to abort a Reserved obligation.
ForcedFinalizeStep(r, o) ==
    /\ r \in Regions /\ phase[r] = "Finalizing"
    /\ cleanupLeft[r] > 0
    /\ o \in Obligations /\ oblState[o] = "Reserved" /\ oblOwner[o] = r
    /\ LET c == oblCost[o]
       IN /\ cleanupLeft'    = [cleanupLeft EXCEPT ![r] = @ - 1]
          /\ escrowCost'     = [escrowCost EXCEPT ![r] = @ - c]
          /\ freeCost'       = [freeCost EXCEPT ![r] = @ + c]
          /\ oblState'       = [oblState EXCEPT ![o] = "Aborted"]
          /\ oblSettleCount' = [oblSettleCount EXCEPT ![o] = @ + 1]
          /\ UNCHANGED <<phase, parent, spentCost, oblOwner, oblCost, activeGuests>>

\* Rule UCR-21.CloseRegion: Finalizing -> Closed ONLY when all children closed, all obligations settled, no active guests.
CloseRegion(r) ==
    /\ r \in Regions /\ r # 0 /\ phase[r] = "Finalizing"
    /\ activeGuests[r] = 0
    /\ \A c \in Regions : (parent[c] = r /\ c # r) => phase[c] \in {"Unallocated", "Closed"}
    /\ \A o \in Obligations : oblOwner[o] = r => oblState[o] # "Reserved"
    /\ LET p == parent[r]
           remFree  == freeCost[r]
           remSpent == spentCost[r]
       IN /\ phase'     = [phase EXCEPT ![r] = "Closed"]
          /\ freeCost'  = [freeCost EXCEPT ![r] = 0, ![p] = @ + remFree]
          /\ spentCost' = [spentCost EXCEPT ![r] = 0, ![p] = @ + remSpent]
          /\ UNCHANGED <<parent, escrowCost, cleanupLeft, oblState, oblOwner, oblCost, oblSettleCount, activeGuests>>

Protocol ==
    \/ \E p, c \in Regions, amt \in 1..RootBudget : CarveChild(p, c, amt)
    \/ \E r \in Regions, amt \in 1..RootBudget : Spend(r, amt)
    \/ \E r \in Regions : EnterGuest(r) \/ LeaveGuest(r)
    \/ \E r \in Regions, o \in Obligations, amt \in 1..RootBudget : ReserveObligation(r, o, amt)
    \/ \E o \in Obligations : CommitObligation(o) \/ AbortObligation(o)
    \/ \E r \in Regions : RequestCancel(r) \/ EnterDrain(r) \/ EnterFinalize(r) \/ CloseRegion(r)
    \/ \E r \in Regions, o \in Obligations : ForcedFinalizeStep(r, o)

\* Spend can exhaust the finite experiment even without a child.
\* A reserved ticket, guest or unfinished close can never end it.
Terminal ==
    /\ phase[0] = "Open" /\ spentCost[0] = RootBudget
    /\ \A r \in Regions : freeCost[r] = 0 /\ escrowCost[r] = 0 /\ activeGuests[r] = 0
    /\ \A r \in Regions \ {0} : phase[r] \in {"Unallocated", "Closed"}
    /\ \A o \in Obligations : oblState[o] # "Reserved"

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-04, FOS-INV-06, FOS-INV-07)
TypeOK ==
    /\ \A r \in Regions : phase[r] \in Phases /\ freeCost[r] \in Nat /\ spentCost[r] \in Nat /\ escrowCost[r] \in Nat /\ activeGuests[r] \in Nat
    /\ \A o \in Obligations : oblState[o] \in OblStates /\ oblSettleCount[o] \in Nat

InvQuiescenceAtClose ==
    \A r \in Regions :
        phase[r] = "Closed" =>
            /\ activeGuests[r] = 0
            /\ freeCost[r] = 0
            /\ spentCost[r] = 0
            /\ escrowCost[r] = 0
            /\ \A o \in Obligations : oblOwner[o] = r => oblState[o] # "Reserved"
            /\ \A c \in Regions : (parent[c] = r /\ c # r) => phase[c] \in {"Unallocated", "Closed"}

InvObligationLinearity ==
    \A o \in Obligations :
        /\ oblSettleCount[o] <= 1
        /\ (oblState[o] = "Reserved" => escrowCost[oblOwner[o]] >= oblCost[o])

InvBudgetConservation ==
    SumOver(Regions, [r \in Regions |-> freeCost[r] + spentCost[r] + escrowCost[r]]) = RootBudget

InvCleanupBounded ==
    \A r \in Regions : cleanupLeft[r] \in 0..CleanupReserve

Spec == Init /\ [][Next]_vars
=============================================================================
