---------------------------- MODULE M2_handles ----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M2 (LAB.10 G0, fos-eo8, plan §29.7).             *)
(* Subject: Handle rights, duplication, cross-region transfer, and the two *)
(*          revocation tiers (local entry release vs whole-object revoke)  *)
(*          with monotone slot-generation reuse (NUC.01).                  *)
(* Invariants: FOS-INV-02 (revoked or stale-generation handle never acts), *)
(*             FOS-INV-03 (rights never grow / monotone attenuation).      *)
(*                                                                         *)
(* NON-CLAIMS (explicit boundary, plan §29.7):                             *)
(*   - Does NOT cover physical handle-table memory layout or lock-free     *)
(*     pointer reclamation (verified separately by FRM.11 / FRM.18).       *)
(*   - Bounded state-space check supplies no native hardware evidence.     *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    Regions,      \* Finite set of region IDs (e.g. {1, 2})
    Slots,        \* Finite set of handle slots (e.g. {0, 1})
    Objects,      \* Finite set of kernel object IDs (e.g. {0, 1})
    MaxGen        \* Bounded slot generation ceiling (e.g. 3)

RightsSet == {"READ", "WRITE", "DUPLICATE", "REVOKE", "TRANSFER"}

VARIABLES
    objLive,      \* [Objects -> BOOLEAN]
    objRevoked,   \* [Objects -> BOOLEAN]
    objHome,      \* [Objects -> Regions]
    slotLive,     \* [Slots -> BOOLEAN]
    slotGen,      \* [Slots -> 0..MaxGen]
    slotOwner,    \* [Slots -> Regions]
    slotObj,      \* [Slots -> Objects]
    slotRights,   \* [Slots -> SUBSET RightsSet]
    maxGranted,   \* [Slots -> SUBSET RightsSet] (monotone upper bound for this generation)
    issuedLog,    \* Set of <<slot, gen>> tokens ever handed to callers. Access
                  \* checks a token against the slot's current state, so the
                  \* object and rights at issue are not kept: they would
                  \* multiply the state space (~1e9 at MaxGen = 3) unread.
    badAccess     \* BOOLEAN (set TRUE iff a stale or revoked handle succeeded)

vars == <<objLive, objRevoked, objHome, slotLive, slotGen, slotOwner,
          slotObj, slotRights, maxGranted, issuedLog, badAccess>>

Init ==
    /\ objLive    = [o \in Objects |-> FALSE]
    /\ objRevoked = [o \in Objects |-> FALSE]
    /\ objHome    = [o \in Objects |-> CHOOSE r \in Regions : TRUE]
    /\ slotLive   = [s \in Slots |-> FALSE]
    /\ slotGen    = [s \in Slots |-> 0]
    /\ slotOwner  = [s \in Slots |-> CHOOSE r \in Regions : TRUE]
    /\ slotObj    = [s \in Slots |-> CHOOSE o \in Objects : TRUE]
    /\ slotRights = [s \in Slots |-> {}]
    /\ maxGranted = [s \in Slots |-> {}]
    /\ issuedLog  = {}
    /\ badAccess  = FALSE

Create(r, o, s) ==
    /\ r \in Regions /\ o \in Objects /\ s \in Slots
    /\ ~objLive[o] /\ ~slotLive[s] /\ slotGen[s] < MaxGen
    /\ LET g == slotGen[s] + 1
       IN /\ objLive'    = [objLive EXCEPT ![o] = TRUE]
          /\ objRevoked' = [objRevoked EXCEPT ![o] = FALSE]
          /\ objHome'    = [objHome EXCEPT ![o] = r]
          /\ slotLive'   = [slotLive EXCEPT ![s] = TRUE]
          /\ slotGen'    = [slotGen EXCEPT ![s] = g]
          /\ slotOwner'  = [slotOwner EXCEPT ![s] = r]
          /\ slotObj'    = [slotObj EXCEPT ![s] = o]
          /\ slotRights' = [slotRights EXCEPT ![s] = RightsSet]
          /\ maxGranted' = [maxGranted EXCEPT ![s] = RightsSet]
          /\ issuedLog'  = issuedLog \union {<<s, g>>}
          /\ UNCHANGED badAccess

Duplicate(src, dst, mask) ==
    /\ src \in Slots /\ dst \in Slots /\ src # dst
    /\ slotLive[src] /\ ~slotLive[dst] /\ slotGen[dst] < MaxGen
    /\ ~objRevoked[slotObj[src]]
    /\ "DUPLICATE" \in slotRights[src]
    /\ mask \subseteq slotRights[src]
    /\ LET g == slotGen[dst] + 1
           o == slotObj[src]
       IN /\ slotLive'   = [slotLive EXCEPT ![dst] = TRUE]
          /\ slotGen'    = [slotGen EXCEPT ![dst] = g]
          /\ slotOwner'  = [slotOwner EXCEPT ![dst] = slotOwner[src]]
          /\ slotObj'    = [slotObj EXCEPT ![dst] = o]
          /\ slotRights' = [slotRights EXCEPT ![dst] = mask]
          /\ maxGranted' = [maxGranted EXCEPT ![dst] = slotRights[src]]
          /\ issuedLog'  = issuedLog \union {<<dst, g>>}
          /\ UNCHANGED <<objLive, objRevoked, objHome, badAccess>>

Transfer(src, dst, target) ==
    /\ src \in Slots /\ dst \in Slots /\ src # dst /\ target \in Regions
    /\ slotLive[src] /\ ~slotLive[dst] /\ slotGen[dst] < MaxGen
    /\ ~objRevoked[slotObj[src]]
    /\ "TRANSFER" \in slotRights[src]
    /\ LET g == slotGen[dst] + 1
           o == slotObj[src]
           rts == slotRights[src]
       IN /\ slotLive'   = [slotLive EXCEPT ![src] = FALSE, ![dst] = TRUE]
          /\ slotGen'    = [slotGen EXCEPT ![dst] = g]
          /\ slotOwner'  = [slotOwner EXCEPT ![dst] = target]
          /\ slotObj'    = [slotObj EXCEPT ![dst] = o]
          /\ slotRights' = [slotRights EXCEPT ![dst] = rts]
          /\ maxGranted' = [maxGranted EXCEPT ![dst] = slotRights[src]]
          /\ issuedLog'  = issuedLog \union {<<dst, g>>}
          /\ UNCHANGED <<objLive, objRevoked, objHome, badAccess>>

\* Tier 1 revocation: local handle entry release (does not revoke sibling aliases).
ReleaseEntry(s) ==
    /\ s \in Slots /\ slotLive[s]
    /\ slotLive' = [slotLive EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<objLive, objRevoked, objHome, slotGen, slotOwner, slotObj,
                   slotRights, maxGranted, issuedLog, badAccess>>

\* Tier 2 revocation: whole-object revocation (fences every alias across all regions).
RevokeObject(s) ==
    /\ s \in Slots /\ slotLive[s]
    /\ ~objRevoked[slotObj[s]]
    /\ "REVOKE" \in slotRights[s]
    /\ objRevoked' = [objRevoked EXCEPT ![slotObj[s]] = TRUE]
    /\ UNCHANGED <<objLive, objHome, slotLive, slotGen, slotOwner, slotObj,
                   slotRights, maxGranted, issuedLog, badAccess>>

\* Valid authorized access on a live, unrevoked, current-generation handle.
Access(h, reqRight) ==
    /\ h \in issuedLog
    /\ LET s == h[1]
           g == h[2]
       IN /\ slotLive[s] /\ slotGen[s] = g
          /\ ~objRevoked[slotObj[s]]
          /\ reqRight \in slotRights[s]
          /\ badAccess' = (badAccess \/ ~slotLive[s] \/ slotGen[s] # g
                           \/ objRevoked[slotObj[s]] \/ reqRight \notin slotRights[s])
          /\ UNCHANGED <<objLive, objRevoked, objHome, slotLive, slotGen,
                         slotOwner, slotObj, slotRights, maxGranted, issuedLog>>

Protocol ==
    \/ \E r \in Regions, o \in Objects, s \in Slots : Create(r, o, s)
    \/ \E src, dst \in Slots, mask \in SUBSET RightsSet : Duplicate(src, dst, mask)
    \/ \E src, dst \in Slots, target \in Regions : Transfer(src, dst, target)
    \/ \E s \in Slots : ReleaseEntry(s) \/ RevokeObject(s)
    \/ \E h \in issuedLog, req \in {"READ", "WRITE"} : Access(h, req)

\* Release retires an entry, never an object id or a spent generation.
\* Only an empty table with no remaining capacity can end the run.
Terminal ==
    /\ \A s \in Slots : ~slotLive[s]
    /\ ((\A o \in Objects : objLive[o]) \/ (\A s \in Slots : slotGen[s] = MaxGen))

Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-02, FOS-INV-03)
TypeOK ==
    /\ \A s \in Slots : slotGen[s] \in 0..MaxGen /\ slotRights[s] \subseteq RightsSet
    /\ badAccess \in BOOLEAN

InvRightsNeverGrow ==
    \A s \in Slots : slotLive[s] => slotRights[s] \subseteq maxGranted[s]

InvNoStaleOrRevokedAccess ==
    ~badAccess

Spec == Init /\ [][Next]_vars
=============================================================================
