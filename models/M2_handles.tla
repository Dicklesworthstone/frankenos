---------------------------- MODULE M2_handles ----------------------------
(***************************************************************************)
(* FrankenOS Formal Model M2 (LAB.10 G0, fos-eo8, plan §29.7).             *)
(* Subject: Handle rights, duplication, cross-region transfer, and the two *)
(*          revocation tiers (local entry release vs whole-object revoke)  *)
(*          with monotone slot-generation reuse, explicit refusal paths,   *)
(*          in-flight access fencing, and object mutation tracking (NUC.01)*)
(* Invariants: FOS-INV-02 (revoked, stale-generation, released, or         *)
(*                         under-privileged handle never acts or mutates), *)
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
OpRights == {"READ", "WRITE"}
MaxCleanWrites == 1
MaxObjWrites == 2

DefaultRegion == CHOOSE r \in Regions : TRUE
DefaultSlot == CHOOSE s \in Slots : TRUE
DefaultObj == CHOOSE o \in Objects : TRUE
NoOp == [active |-> FALSE, slot |-> DefaultSlot, gen |-> 0, obj |-> DefaultObj, right |-> "NONE"]

VARIABLES
    objLive,         \* [Objects -> BOOLEAN]
    objRevoked,      \* [Objects -> BOOLEAN]
    objHome,         \* [Objects -> Regions]
    objWrites,       \* [Objects -> 0..MaxObjWrites]: observable object mutations
    writesAtRevoke,  \* [Objects -> 0..MaxObjWrites]: write count snapshot at Tier-2 revoke
    slotLive,        \* [Slots -> BOOLEAN]
    slotGen,         \* [Slots -> 0..MaxGen]
    slotOwner,       \* [Slots -> Regions]
    slotObj,         \* [Slots -> Objects]
    slotRights,      \* [Slots -> SUBSET RightsSet]
    maxGranted,      \* [Slots -> SUBSET RightsSet] (monotone upper bound for this generation)
    issuedLog,       \* Set of <<slot, gen>> tokens ever handed to callers
    activeOp         \* Currently admitted in-flight kernel operation (fenced by revoke/release)

vars == <<objLive, objRevoked, objHome, objWrites, writesAtRevoke,
          slotLive, slotGen, slotOwner, slotObj, slotRights, maxGranted,
          issuedLog, activeOp>>

Init ==
    /\ objLive        = [o \in Objects |-> FALSE]
    /\ objRevoked     = [o \in Objects |-> FALSE]
    /\ objHome        = [o \in Objects |-> DefaultRegion]
    /\ objWrites      = [o \in Objects |-> 0]
    /\ writesAtRevoke = [o \in Objects |-> 0]
    /\ slotLive       = [s \in Slots |-> FALSE]
    /\ slotGen        = [s \in Slots |-> 0]
    /\ slotOwner      = [s \in Slots |-> DefaultRegion]
    /\ slotObj        = [s \in Slots |-> DefaultObj]
    /\ slotRights     = [s \in Slots |-> {}]
    /\ maxGranted     = [s \in Slots |-> {}]
    /\ issuedLog      = {}
    /\ activeOp       = NoOp

Create(r, o, s) ==
    /\ r \in Regions /\ o \in Objects /\ s \in Slots
    /\ ~objLive[o] /\ ~slotLive[s] /\ slotGen[s] < MaxGen
    /\ LET g == slotGen[s] + 1
       IN /\ objLive'        = [objLive EXCEPT ![o] = TRUE]
          /\ objRevoked'     = [objRevoked EXCEPT ![o] = FALSE]
          /\ objHome'        = [objHome EXCEPT ![o] = r]
          /\ slotLive'       = [slotLive EXCEPT ![s] = TRUE]
          /\ slotGen'        = [slotGen EXCEPT ![s] = g]
          /\ slotOwner'      = [slotOwner EXCEPT ![s] = r]
          /\ slotObj'        = [slotObj EXCEPT ![s] = o]
          /\ slotRights'     = [slotRights EXCEPT ![s] = RightsSet]
          /\ maxGranted'     = [maxGranted EXCEPT ![s] = RightsSet]
          /\ issuedLog'      = issuedLog \union {<<s, g>>}
          /\ UNCHANGED <<objWrites, writesAtRevoke, activeOp>>

Duplicate(src, dst, mask) ==
    /\ src \in Slots /\ dst \in Slots /\ src # dst
    /\ slotLive[src] /\ ~slotLive[dst] /\ slotGen[dst] < MaxGen
    /\ ~objRevoked[slotObj[src]]
    /\ "DUPLICATE" \in slotRights[src]
    /\ mask \subseteq slotRights[src]
    /\ LET g == slotGen[dst] + 1
           o == slotObj[src]
       IN /\ slotLive'    = [slotLive EXCEPT ![dst] = TRUE]
          /\ slotGen'     = [slotGen EXCEPT ![dst] = g]
          /\ slotOwner'   = [slotOwner EXCEPT ![dst] = slotOwner[src]]
          /\ slotObj'     = [slotObj EXCEPT ![dst] = o]
          /\ slotRights'  = [slotRights EXCEPT ![dst] = mask]
          /\ maxGranted'  = [maxGranted EXCEPT ![dst] = slotRights[src]]
          /\ issuedLog'   = issuedLog \union {<<dst, g>>}
          /\ UNCHANGED <<objLive, objRevoked, objHome, objWrites, writesAtRevoke, activeOp>>

Transfer(src, dst, target) ==
    /\ src \in Slots /\ dst \in Slots /\ src # dst /\ target \in Regions
    /\ slotLive[src] /\ ~slotLive[dst] /\ slotGen[dst] < MaxGen
    /\ ~(activeOp.active /\ activeOp.slot = src)
    /\ ~objRevoked[slotObj[src]]
    /\ "TRANSFER" \in slotRights[src]
    /\ LET g == slotGen[dst] + 1
           o == slotObj[src]
           rts == slotRights[src]
       IN /\ slotLive'    = [slotLive EXCEPT ![src] = FALSE, ![dst] = TRUE]
          /\ slotGen'     = [slotGen EXCEPT ![dst] = g]
          /\ slotOwner'   = [slotOwner EXCEPT ![src] = DefaultRegion, ![dst] = target]
          /\ slotObj'     = [slotObj EXCEPT ![src] = DefaultObj, ![dst] = o]
          /\ slotRights'  = [slotRights EXCEPT ![src] = {}, ![dst] = rts]
          /\ maxGranted'  = [maxGranted EXCEPT ![src] = {}, ![dst] = rts]
          /\ issuedLog'   = issuedLog \union {<<dst, g>>}
          /\ UNCHANGED <<objLive, objRevoked, objHome, objWrites, writesAtRevoke, activeOp>>

\* Tier 1 revocation: local handle entry release (fences in-flight op on s; scrubs dead entry).
ReleaseEntry(s) ==
    /\ s \in Slots /\ slotLive[s]
    /\ ~(activeOp.active /\ activeOp.slot = s)
    /\ slotLive'   = [slotLive EXCEPT ![s] = FALSE]
    /\ slotOwner'  = [slotOwner EXCEPT ![s] = DefaultRegion]
    /\ slotObj'    = [slotObj EXCEPT ![s] = DefaultObj]
    /\ slotRights' = [slotRights EXCEPT ![s] = {}]
    /\ maxGranted' = [maxGranted EXCEPT ![s] = {}]
    /\ UNCHANGED <<objLive, objRevoked, objHome, objWrites, writesAtRevoke, slotGen, issuedLog, activeOp>>

\* Tier 2 revocation: whole-object revocation (fences every in-flight access on the object
\* and snapshots objWrites so post-revoke mutation is independently detectable).
RevokeObject(s) ==
    /\ s \in Slots /\ slotLive[s]
    /\ LET o == slotObj[s]
       IN /\ ~objRevoked[o]
          /\ "REVOKE" \in slotRights[s]
          /\ ~(activeOp.active /\ activeOp.obj = o)
          /\ objRevoked'     = [objRevoked EXCEPT ![o] = TRUE]
          /\ writesAtRevoke' = [writesAtRevoke EXCEPT ![o] = objWrites[o]]
          /\ UNCHANGED <<objLive, objHome, objWrites, slotLive, slotGen,
                         slotOwner, slotObj, slotRights, maxGranted, issuedLog, activeOp>>

\* Kernel admission gate checked before starting an in-flight handle operation.
\* Broken-check mutants disable individual conjuncts here; invariants check the
\* resulting admitted activeOp and post-revoke objWrites independently.
KernelAdmitsAccess(s, g, reqRight) ==
    /\ slotLive[s]
    /\ slotGen[s] = g
    /\ ~objRevoked[slotObj[s]]
    /\ reqRight \in slotRights[s]

\* Admit an authorized access into activeOp (two-step TOCTOU-checked execution).
Access(h, reqRight) ==
    /\ ~activeOp.active
    /\ h \in issuedLog
    /\ reqRight \in OpRights
    /\ LET s == h[1]
           g == h[2]
       IN /\ KernelAdmitsAccess(s, g, reqRight)
          /\ (reqRight = "WRITE" => objWrites[slotObj[s]] < MaxCleanWrites)
          /\ activeOp' = [active |-> TRUE, slot |-> s, gen |-> g, obj |-> slotObj[s], right |-> reqRight]
          /\ UNCHANGED <<objLive, objRevoked, objHome, objWrites, writesAtRevoke,
                         slotLive, slotGen, slotOwner, slotObj, slotRights, maxGranted, issuedLog>>

\* Finish an admitted in-flight access, applying observable mutation for WRITE.
CompleteAccess ==
    /\ activeOp.active
    /\ objWrites' = IF activeOp.right = "WRITE" /\ objWrites[activeOp.obj] < MaxObjWrites
                    THEN [objWrites EXCEPT ![activeOp.obj] = @ + 1]
                    ELSE objWrites
    /\ activeOp' = NoOp
    /\ UNCHANGED <<objLive, objRevoked, objHome, writesAtRevoke,
                   slotLive, slotGen, slotOwner, slotObj, slotRights, maxGranted, issuedLog>>

\* Only an empty table with no active access and no remaining creation/reuse capacity
\* can end the run (matches Refine.tla Terminal contract).
TableExhausted ==
    /\ ~activeOp.active
    /\ \A s \in Slots : ~slotLive[s]
    /\ ((\A o \in Objects : objLive[o]) \/ (\A s \in Slots : slotGen[s] = MaxGen))

\* Explicit side-effect-free refusal paths (never admit activeOp, never mutate objWrites):
RefuseReleased ==
    /\ ~activeOp.active /\ ~TableExhausted
    /\ \E h \in issuedLog, reqRight \in OpRights : ~slotLive[h[1]]
    /\ UNCHANGED vars

RefuseStaleGen ==
    /\ ~activeOp.active
    /\ \E h \in issuedLog, reqRight \in OpRights : slotLive[h[1]] /\ slotGen[h[1]] # h[2]
    /\ UNCHANGED vars

RefuseRevoked ==
    /\ ~activeOp.active
    /\ \E h \in issuedLog, reqRight \in OpRights :
           slotLive[h[1]] /\ slotGen[h[1]] = h[2] /\ objRevoked[slotObj[h[1]]]
    /\ UNCHANGED vars

RefuseInsufficientRights ==
    /\ ~activeOp.active
    /\ \E h \in issuedLog, reqRight \in OpRights :
           slotLive[h[1]] /\ slotGen[h[1]] = h[2]
        /\ ~objRevoked[slotObj[h[1]]] /\ reqRight \notin slotRights[h[1]]
    /\ UNCHANGED vars

AttenMasks == {
    {"READ", "DUPLICATE", "TRANSFER", "REVOKE"},
    {"READ", "TRANSFER"},
    {"WRITE"},
    {}
}

Protocol ==
    \/ \E r \in Regions, o \in Objects, s \in Slots : Create(r, o, s)
    \/ \E src, dst \in Slots, mask \in AttenMasks : Duplicate(src, dst, mask)
    \/ \E src, dst \in Slots, target \in Regions : Transfer(src, dst, target)
    \/ \E s \in Slots : ReleaseEntry(s) \/ RevokeObject(s)
    \/ \E s \in Slots, g \in 1..MaxGen, req \in OpRights : Access(<<s, g>>, req)
    \/ CompleteAccess
    \/ RefuseReleased
    \/ RefuseStaleGen
    \/ RefuseRevoked
    \/ RefuseInsufficientRights

Terminal == TableExhausted
Idle == Terminal /\ ~ENABLED Protocol /\ UNCHANGED vars
Next == Protocol \/ Idle

\* Safety Invariants (FOS-INV-02, FOS-INV-03)
TypeOK ==
    /\ \A o \in Objects :
           objLive[o] \in BOOLEAN
        /\ objRevoked[o] \in BOOLEAN
        /\ objHome[o] \in Regions
        /\ objWrites[o] \in 0..MaxObjWrites
        /\ writesAtRevoke[o] \in 0..MaxObjWrites
    /\ \A s \in Slots :
           slotLive[s] \in BOOLEAN
        /\ slotGen[s] \in 0..MaxGen
        /\ slotOwner[s] \in Regions
        /\ slotObj[s] \in Objects
        /\ slotRights[s] \subseteq RightsSet
        /\ maxGranted[s] \subseteq RightsSet
    /\ activeOp.active \in BOOLEAN

InvRightsNeverGrow ==
    \A s \in Slots :
        slotLive[s] =>
            /\ slotRights[s] \subseteq maxGranted[s]
            /\ objLive[slotObj[s]]
            /\ slotGen[s] \in 1..MaxGen

\* Non-tautological check across in-flight admission, TOCTOU fencing, and post-revoke writes.
InvNoStaleOrRevokedAccess ==
    /\ (activeOp.active =>
           /\ slotLive[activeOp.slot]
           /\ slotGen[activeOp.slot] = activeOp.gen
           /\ slotObj[activeOp.slot] = activeOp.obj
           /\ objLive[activeOp.obj]
           /\ ~objRevoked[activeOp.obj]
           /\ activeOp.right \in slotRights[activeOp.slot])
    /\ (\A o \in Objects : objRevoked[o] => objWrites[o] = writesAtRevoke[o])

Spec == Init /\ [][Next]_vars
=============================================================================
