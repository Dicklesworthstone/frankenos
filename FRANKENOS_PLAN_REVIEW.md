# FrankenOS comprehensive plan: architectural review and proposed revisions

**Review date:** December 11, 2026 (America/New_York).  
**Reviewed document:** COMPREHENSIVE_PLAN_FOR_FRANKENOS.md, 8,105 lines, approximately 199,536 words.  
**Source SHA-256:** df084e7166ed72ee593ef80857a2f342f3186b35053b31c81a57c4e3cfe7f836.  
**Status:** Proposed revisions; the original plan is unchanged.

## Executive assessment

Keep the project's scope and ambition. The strongest opportunities are to make its existing guarantees compose, and then turn that composition into a major technical advantage. Regions, capability revocation, information-flow tracking, Linux compatibility, durable branches, effect admission, executable provenance and deterministic testing can reinforce one another. They need explicit contracts at their intersections.

Several problems arise because one abstraction is implicitly asked to represent different boundaries. A lifetime region is not automatically a memory compartment, a safely abortable computation, a Linux open-file description, a hardware isolation group or a durable transaction. The most consequential revision is to distinguish those boundaries while specifying how they interact.

This review covers the supplied plan through complementary kernel, compatibility/storage and security/agent reviews, with cross-checks against its global invariants and later sections. Selected external technical claims were checked against primary documentation. It is a specification review, not an audit of an implemented FrankenOS or an independent revalidation of every repository observation in the plan. Counterexamples below show what the current wording permits or leaves unresolved; they are not claims of demonstrated implementation vulnerabilities.

The plan already handles many difficult issues well: uncertain external outcomes, durable intent before effects, authority generations, fail-closed unknown records, cross-volume publication ordering, recovery bootstrap and independent test oracles. The proposed changes build on those mechanisms.

### Priority map

| ID | Finding | Nature | Revision priority |
|---|---|---|---|
| R1 | Region labels need an address-space floor | Missing link between intended guarantee and operational rules | Foundational |
| R2 | Forced request detachment needs an abortable execution boundary | Missing load-bearing mechanism | Foundational |
| R3 | Linux shared resources need homes independent of creating processes | Lifetime-contract gap | Foundational |
| R4 | Bounded close and durable branch sealing need separate completion states | Contract collision under storage failure | Foundational |
| R5 | Retained fallback images need post-commit state compatibility | Availability guarantee gap | Before update protocol freezes |
| R6 | Depot root publication must synchronize with collection | Missing concurrency protocol | Before store implementation |
| R7 | Mutable writeback needs generation-specific acknowledgements | Missing durability protocol | Before pager ABI freezes |
| R8 | Vessel needs a mechanism that preserves global W^X | Direct collision between stated contracts | Before VM/memory ABI freezes |
| R9 | Frame needs complete mapping and instruction-publication transitions | Missing architecture contract | Before port qualification |
| R10 | Hardware isolation groups must govern all device grants | Missing universal enforcement rule | Before driver admission |
| R11 | Console approval needs authenticated human authorization | Threat/mechanism mismatch | Before approval qualification |
| R12 | Harness identity must include executable code closure | Incomplete identity boundary | Before autonomy qualification |
| R13 | Future streams need distinct authorization records | Schema and semantics mismatch | Before effect ABI freezes |
| R14 | Optimization equivalence must account for budgets | Overbroad verification wording | Before oracle implementation |
| R15 | Emulator replay claim is incorrect; add executable replay | Factual correction and expanded capability | Early verification work |

“Foundational” means that later mechanisms depend on the answer; it does not mean other goals should be dropped. Implementation order should reflect dependencies while the full product requirements remain intact.

## 1. Information-flow labels must follow accessible memory

**Plan anchors:** §§7.3, 7.6, 7.8, 17.4, 22.6; Appendix A.4; FOS-INV-12; DEC-61.  
**Assessment:** High-confidence ambiguity with potentially critical consequences if implemented literally at region granularity.

The plan already states the correct intent in §22.6: one tainted read taints a whole process, because the process is the memory unit the kernel can reason about. Operationally, however, labels live on a Cx/region, reads raise the reading region, mappings belong to their creating region, and a thread can enter and exit child contexts within one address space.

Consider a thread running in low context P with clearance to read secret X. It enters child Q, reads X into its existing stack or heap, exits Q and resumes P. The bytes and register contents remain accessible. If only Q's label rose, an egress check using the restored P can miss the retained information. Two async tasks sharing a heap produce the same problem. This trace does not require creating a new shared mapping, so the existing rule joining regions that map the same object cannot be assumed to settle it.

**Proposed normative revision:**

> Every ordinary untrusted address space has a monotone information-flow floor. Every effective context executing with access to that memory joins that floor. Acquisition of labelled information raises the floor before the data becomes usable, with synchronization against concurrent release. Context exit, IPC detachment and region closure cannot restore a less restrictive effective label while the acquired information remains accessible. Shared writable memory extends the dependency relation across address spaces. Trusted explicit-label services obey a separately specified and auditable contract.

The sharing relation must cover CLONE_VM, vfork, cross-process writable VMOs and transitive sharing. Define when an edge can be removed without erasing retained information. Do not depend on intercepting ordinary heap stores.

This preserves fine-grained regions for lifetime, scheduling and accounting. It also creates a stronger research target: verified in-process compartments that permit more precise labels because they actually restrict memory visibility. The explicit-mode service exception remains intentional; its request separation and declassification obligations must be stated rather than accidentally erased by a universal process-taint rule.

**Acceptance tests:** enter/read/exit/send; sibling tasks; threads with different home regions; CLONE_VM; two-hop VMO sharing; concurrent label raise and egress; a trusted service handling two differently labelled clients.

## 2. Bounded request cancellation needs an execution boundary

**Plan anchors:** §§7.3, 7.6, 10.4, 17.4; Appendix A.4; compare the component boundary in §7.9.  
**Assessment:** High-confidence missing mechanism.

The plan fences an expired adopted context, detaches a guest in bounded work, and requires the server to unwind through restricted cleanup and return to its receive loop without running the interrupted request under broader home rights. Its ordinary Rust runtime model and exposed context operations do not yet establish how this forced retirement is safe.

A handler can be interrupted while holding a shared mutex and halfway through updating shared state. Restoring the server's home context and resuming the same instruction violates the authority promise. Discarding or asynchronously unwinding the stack does not prove that locks, invariants and destructors are safe. Waiting indefinitely for cooperation does not provide the promised bounded retirement and service recovery.

**Proposed normative revision:**

> Cancellation fences a request activation, not merely its current Cx handle. A fenced activation cannot regain service authority. Cleanup executes in a distinct restricted context whose resource payer may be the service. The runtime must retire the activation at a qualified safe point or abort its isolated execution unit under a defined shared-state recovery protocol. Only a validated request-boundary transition may admit subsequent independent service work.

Add an activation identity, nested-adoption rules, registered continuations or safe points, ownership rules for request-local state, and an explicit transition back to receiving new work. Separate the cleanup CPU payer from cleanup authority. A server paying for cleanup must not grant the failed request its service capabilities.

The fast path can remain cooperative and cheap. The non-cooperative path needs an isolated worker/compartment or a restartable service boundary, with recoverable shared-state updates. The plan already specifies analogous rigor for kernel component retirement; extend it to user-service requests.

**Acceptance tests:** timeout during lock ownership, partial mutation, nested adoption, destructor execution and a pure user-code loop; cancellation racing a reply; expired request attempting home-authority reentry. Require bounded caller closure, no authority resurrection, and the declared recovery behavior for unaffected clients.

## 3. Linux shared resources cannot inherit the creator's death

**Plan anchors:** §§7.2–7.3, 14.3, 14.7, 18.4; Appendix A.4.  
**Assessment:** High-confidence lifetime gap.

The native rule is clear: transferring a handle does not move its home, and closing the home revokes the object even from foreign holders. Graft separately promises that fork shares open-file descriptions and creates processes that can outlive their parents. The lock section groups POSIX, flock and open-file-description locks under region-owned release rules.

Linux fork shares open-file descriptions. flock locks and OFD locks have description-based lifetimes, while traditional POSIX record locks have different process-based semantics. Those distinctions are part of the compatibility contract. [S1], [S2], [S3]

A parent opens a file or pipe, acquires a description-based lock, forks and exits. The child must retain the applicable descriptor and lock. If the backing description remains homed in the parent's closing process region, literal native revocation breaks that behavior. Descriptor passing raises the same issue across independently terminating processes.

**Proposed normative revision:**

> Graft descriptor entries are process-owned references. Shared open-file descriptions and other Linux resources whose lifetime exceeds one process have explicitly funded homes in an authorized shared-resource region. Establish the home and its accounting atomically before inheritance or transfer becomes visible. Reclaim on the resource's specified final-reference condition. Closing the enclosing instance or zone still fences all such resources.

Define permitted homes, funding transfer and failure atomicity for fork, dup, CLONE_FILES and SCM_RIGHTS. Keep native creator-home revocation as the native default; compatibility should implement its own explicit ownership construction. Separately specify process locks, OFD locks and flock locks instead of relying on one generic region-close rule.

This is also a useful native feature: explicit, budgeted shared lifetimes without global immortal objects or unaccounted orphans.

**Acceptance tests:** parent exit with a live child descriptor; dup and final close; each lock family; descriptor transfer racing cancellation; inability to fund the shared home; zone-wide closure reclaiming everything exactly once.

## 4. Branch sealing must separate bounded closure from durable completion

**Plan anchors:** §§7.3, 9.7, 19.1–19.2, 20.9, 23.8.  
**Assessment:** Direct conflict under an unavailable storage service unless completion is split.

Closing a region-bound branch is specified to seal it into a retained snapshot. A snapshot is separately specified to sync dirty nodes and directories and then publish a Sync Witness record. Region close must finish in bounded time. An unavailable data device or Witness service prevents the durable steps from completing within that bound.

The existing transfer of dirty-page obligations to surviving ancestors is a sound precedent. The branch snapshot needs the same explicit ownership and recovery protocol.

**Proposed normative revision:**

> Region closure freezes the branch, revokes writers and transfers a funded sealing obligation with stable identity to a surviving owner. It completes its bounded lifetime work independently of storage availability. The retained branch then moves through explicit pending, sealing, durable and failed states. Only durable completion certifies crash persistence; all accepted in-memory work remains owned and accounted for until completion or a declared failure.

Use states such as FrozenPendingDurability, Sealing, DurableSnapshot and SealFailed. Reserve the handoff metadata and cleanup resources before the branch can accumulate work. Repeated recovery must complete the same snapshot identity, not silently create replacements with different contents.

If the product promises crash-safe retention while the primary storage path is unavailable, preserve that ambition by adding an independent journal or replica into the acceptance path for those writes. Merely renaming an in-memory freeze “durable” cannot deliver it.

**Acceptance tests:** stall ffsd, blockd and Witness separately; close within the declared bound; verify there are no writable aliases and charges have one owner; recover and finish the same snapshot; power-cut while pending and report exactly the state actually persisted.

## 5. Keep state readable for every image advertised as a usable fallback

**Plan anchors:** §§20.3, 21.3, 21.7; OQ-69.  
**Assessment:** High-confidence post-commit availability gap; the existing Trial rollback protocol is not disproved.

The plan correctly constrains Trial writes to formats readable by the previous committed image. It then permits migrations after commit while retaining the previous image as a fallback until a later floor transition. An old image can therefore remain selectable and executable but be unable to interpret the current filesystem or an authority-bearing Witness record.

The fail-closed unknown-record rule is appropriate. The problem is that the advertised fallback may now boot only into blocked recovery. Retaining old boot code alone does not preserve a usable rollback.

**Proposed normative revision:**

> While an image remains an eligible operational fallback, committed writes must remain within the read-compatibility intersection of all eligible fallback images. An incompatible migration requires a separately committed transition that installs a qualified recovery reader and retires incompatible fallback eligibility without creating a recovery gap.

Use expand/contract migrations: new readers first, compatible writes while old readers remain eligible, then an explicit migration/retirement transaction. Specify crash ordering among boot metadata, schema versions, recovery images and authority heads. A rollback can select older code; it must never rewind spent grants, revocation generations or external-effect history.

If “bootable” intentionally means only “reaches a recovery shell,” say that explicitly, but maintain the stronger goal of an operational fallback as a separate requirement until implemented.

**Acceptance tests:** commit B, migrate state, spend the final unit of a grant, leave an external effect with unknown outcome, then select eligible A. A qualified fallback must preserve current authority and either operate correctly or invoke the qualified recovery reader. Crash at every migration/retirement boundary.

## 6. Depot collection needs a root-publication barrier

**Plan anchors:** §§21.1–21.2, 21.6; STA.05.  
**Assessment:** High-confidence concurrency protocol gap.

Tracing durable roots plus a grace period does not settle publication racing a collector. Consider an old object X that is beyond the grace period. A collection marks X unreachable. An installer then durably publishes a root naming X. The sweep deletes X based on its earlier mark.

The existing create/sync-before-reference ordering is necessary, but both operations in this example can obey it. An age-based grace period protects recently created objects; it does not protect newly referenced old ones.

**Proposed normative revision:**

> Acquiring an object for root publication establishes a collector-visible pin before publication begins. Publication, pin retirement and object deletion have a defined serialization rule. Collection uses a verified root cut plus all relevant additions, or revalidates candidates under an equivalent publication barrier before deletion. Object generation prevents reuse ambiguity.

Apply this to installation, active execution mappings, checkpoint payloads, retained receipts, recovery roots and transfers. Use the authoritative root owner rather than a potentially lagging Atlas projection. Define cancellation cleanup for abandoned pins so safety does not create permanent storage leaks.

Nix's primary collector implementation is useful comparative evidence: it explicitly coordinates temporary roots with collection and rechecks deletion candidates. The design requirement is the synchronization property, not copying Nix's implementation. [S4]

**Acceptance tests:** pause after mark, publish an old object as a root, resume sweep; cancel before and after publication; delete/recreate a generation; crash during root installation. Assert both reachable-object preservation and eventual collection of abandoned pins.

## 7. Writeback must acknowledge particular versions and complete prefixes

**Plan anchors:** §§9.7–9.8, 18.5–18.6.  
**Assessment:** High-confidence missing pager protocol detail with major durability consequences.

The single page cache is a strong design. Its frames are shared by writes, mappings and filesystem writeback. The pager lends dirty frames and carries staged epochs; a node tracks staged, visible and durable scalar epochs. The document does not yet define the version of a mutable page that an acknowledgement covers, how redirty is tracked, or how out-of-order range completion becomes a node-wide durable frontier.

Two separate counterexamples matter. First, epoch 1 on range A stalls while epoch 2 on range B reaches storage; the maximum acknowledged epoch is not a proof that everything through 2 is durable. Second, a page is rewritten while an earlier writeback is in flight; the earlier completion must not clear the newer dirty generation. Truncation and frame reuse add incarnation hazards.

**Proposed normative revision:**

> Every writeback ticket binds node incarnation, range, page generation and the version or synchronization rule governing the bytes supplied. Completion retires only the covered dirty generation. A durable node epoch denotes a complete prefix of satisfied persistence obligations, including obligations subsumed by a later durable generation of the same range; it is not merely the maximum completed request. Sync captures a cutoff and completes only when all obligations through that cutoff are durably satisfied.

Choose and measure a concrete strategy: stable writeback images, temporary writer exclusion, COW generations or a carefully specified redirty protocol. Persistent read-only DMA mappings still read bytes that CPUs can mutate; their use must fit the chosen rule. This need not promise atomic whole-page snapshots for arbitrary concurrent application writes. It must prevent false-clean pages and false fsync success.

**Acceptance tests:** reorder two ranges; rewrite during writeback; truncate and reuse; restart the server and deliver an old completion; race fsync with redirty. Verify the cutoff, retained dirty state and exact accounting.

## 8. Preserve W^X through an explicit Vessel execution protocol

**Plan anchors:** DEC-25; §§6.2, 9.3, 12.1, 12.5, 14.9, 22.9; FOS-INV-11.  
**Assessment:** Direct collision between unconditional physical-frame W^X and the stated compatibility/passthrough behavior.

The plan forbids any physical frame from being writable through CPU, handle, pager or DMA aliases while executable, and applies the rule on every rung. It also sends JITs that cannot satisfy the native flip strategy to Vessel, gives guest translation the same memory primitives, and allows an assigned device broad writable access to guest RAM. A guest can execute from that RAM.

Calling it a VM does not reconcile those statements. Intel's documentation explicitly distinguishes EPT execution permission and describes ordinary VMM mappings that permit read, write and execute together. Virtualization supplies enforcement tools, not automatic satisfaction of this stronger invariant. [S5]

**Proposed revision that preserves the stated ambition:**

> Vessel must implement a specified executable-memory virtualization protocol that preserves physical-frame W^X while presenting the admitted guest's required memory semantics. The protocol accounts for guest CPUs, host mappings, outstanding handles, pager access and DMA. Full direct passthrough qualifies only where the same exclusion property is proved. Otherwise the device remains usable through a mediated path that preserves the invariant.

Candidate mechanisms include execution shadows, trapped or emulated code writes, generation-specific instruction publication, synchronized code-cache invalidation and mediated/bounce DMA. These are research obligations, not a claim that a few permission flips solve arbitrary concurrent self-modification. The plan must spell out the guest-visible coherence and memory-order semantics and measure the cost against its compatibility and performance targets.

Shadow pages alone are insufficient: instruction/data backing and synchronization differ across hardware profiles. Ordinary device DMA faults are not a universal transparent write-emulation facility. A mediated path needs device-aware completion/publication rules. If completeness requires guest CPU emulation, explicitly revisit the no-emulation choice in §12.8. Expanding the mechanism is preferable to quietly weakening either W^X or compatibility.

Make host execution, guest instruction fetch and translated execution distinct types so the proof can track each. Do not silently redefine guest execution as irrelevant to FOS-INV-11; that would narrow the current promise. Preserve the complete workload and hardware compatibility goals while qualifying which execution route earns them.

**Acceptance tests:** the actual concurrent-patching JIT that forced the Vessel route; guest kernel text changes; device DMA targeting a code-containing page; VM clone, DAX sharing and frame rehome during execution. The mapping oracle must track every writer and instruction-fetch domain, and the guest's observed behavior must match the specified architecture.

## 9. Frame must distinguish mapping updates from instruction publication

**Plan anchors:** §§6.2, 6.13, 9.3, 9.5–9.6, 14.9; FRM.05; NUC.05–06.  
**Assessment:** High-confidence missing hardware contract.

Atomic PTE updates, safe translation changes and publication of newly written instructions are three different obligations. The generic Frame seam describes entry read/write/CAS and invalidation acknowledgement, while sealing emphasizes writer retirement and TLB shootdown. That is not yet a complete architecture-independent contract.

Arm requires break-before-make for particular translation changes, with requirements dependent on architectural features. Instruction publication also needs the relevant data/instruction-cache maintenance and synchronization on executing cores; a local instruction barrier does not automatically synchronize other cores. [S6], [S7]

**Proposed normative revision:**

> Frame exposes typed mapping transitions that identify the old and new descriptor classes and the required maintenance sequence. Completion proves all required invalidation and ordering stages. A separate executable-publication operation proves writer retirement and instruction visibility for the target execution domain before execution is admitted.

Apply the contract to COW replacement, huge-page splits, loader publication, JIT flips, executable page fills, debugger patching and relevant VM transitions. Keep feature-specific sequences behind the architecture seam, but model their intermediate states and stale instruction visibility in the lab. Do not assume a TLB acknowledgement also certifies instruction-cache coherence.

**Acceptance tests:** write code on one core and execute on another; huge-page split with stale remote translations; debugger patch; page reuse between data and code; idle-core reentry; negative controls omitting one required maintenance stage. Qualify on real Arm hardware as well as the seam model.

## 10. Device isolation groups must govern native grants too

**Plan anchors:** §§11.1, 11.6, 12.5; FOS-INV-24.  
**Assessment:** High-confidence missing universal rule.

The driver design speaks of one host and IOMMU domain per PCI function. The VM passthrough and SR-IOV sections correctly demand topology, ACS and reset-isolation evidence. Native untrusted drivers need the same admission rule.

A per-function software grant does not make the hardware function an isolation boundary. Peer routing and multifunction topology can allow paths that bypass the expected upstream isolation point. Linux VFIO's documentation explicitly treats the group as the minimum ownership unit when such topology reduces isolation. [S8]

**Proposed normative revision:**

> Device-grant creation first proves the hardware isolation and reset domain. Native drivers, driver VMs and SR-IOV use the same admission mechanism. Per-function subgrants exist only where the hardware proves separation. Quarantine, reset and translation retirement cover the full affected domain.

Represent requester identity, peer reachability, interrupt remapping, address-translation caches and reset blast radius in the grant's qualified topology. Devices that cannot be separated remain supported under an owner or mediator for the whole group. The scope of usable hardware can remain broad without claiming isolation the interconnect does not provide.

**Acceptance tests:** non-ACS peers, internal multifunction paths, shared requester identity, sibling-affecting reset and stale device translations. A native malicious driver must fail the same confinement attacks as a malicious driver VM.

## 11. Trusted console chrome does not authenticate the human

**Plan anchors:** A5 in §22.1; §§22.8, 24.2, 25.5; S6; Appendix D.8; FOS-INV-30.  
**Assessment:** Direct mismatch between the stated malicious-keyboard threat and the default console approval mechanism.

The plan includes a USB device pretending to be a keyboard and requires it to be unable to approve an action. Class 1 relies on trusted presentation and a secure attention chord, while the presence-signature requirement is explicit for class 2.

A malicious HID can send the chord and the approval keystrokes. The genuine compositor can draw the genuine prompt throughout. This attack needs no forged window or software input-injection permission. Linux's HID gadget documentation shows programmatically generated keyboard reports, including modifiers. [S9]

**Proposed normative revision:**

> All human approval surfaces produce a canonical, request-bound authorization proof. Trusted presentation and authenticated operator action are separate requirements. Ordinary HID events may navigate an approval, but cannot alone authorize an effect under the malicious-input-device threat model. Console authorization uses an enrolled authenticator or an independently specified authenticated physical path.

The existing class-2 challenge can be reused. Bind the signature to the exact action or stream contract, principal, current authority generation, nonce and expiry. Require the appropriate presence and user-verification properties from the enrolled authenticator; WebAuthn explicitly distinguishes these facts. [S10]

Apply the same protection to recovery-policy rollback. Device names or USB vendor/product identifiers are not an authenticated physical path. Authenticator presence must also be linked to the trusted presentation so an unrelated gesture cannot approve a different pending action.

**Acceptance tests:** programmable keyboard performs the entire interaction; device replacement and replay; held keys across focus changes; no new authenticator gesture; concurrent approval requests; recovery-policy rollback attempt.

## 12. Executable identity must include the harness's code closure

**Plan anchors:** A10; §22.10; S15; §23.6; compare §15.5.  
**Assessment:** High-confidence identity gap, not proof of general confinement failure.

Demotion when an unadmitted executable hash appears at exec works for a monolithic binary. It does not identify all code in an interpreted or plugin-based harness. The Node executable can be unchanged while a script or imported module changes, and code can be loaded after startup without another exec. Node's module documentation explicitly describes runtime loading, resolution and reload behavior. [S11]

The existing libc dependency-closure work helps but does not bind the agent principal's full identity. Integrity labels can independently restrict untrusted imports; they do not prove that the recorded harness code remained the same.

**Proposed normative revision:**

> An admitted execution identity binds a manifest covering the runtime, entry point, immutable code roots, native-library closure, executable modules/plugins and relevant loader configuration. Admitting code outside that manifest creates a new execution generation. Effects cannot spend the earlier generation's authority until the configured identity transition completes.

Use immutable roots and qualified loaders to make this efficient. For a compatibility route whose dynamic code/data boundary cannot be enforced, report precisely what is verified and retain the full-closure goal as an outstanding qualification requirement. Do not label an interpreter hash as verified application identity.

Keep executable provenance, prompts/data provenance, requested versus verified model identity, and effective authority as separate fields. Hashing a prompt does not make its behavioral influence trustworthy.

**Acceptance tests:** unchanged interpreter/different entry script; different imported module; module load after startup; executable plugin; LD_PRELOAD; changed resolution path; code admission racing permit spend; a fully sealed manifest retaining its grade.

## 13. Streaming needs a distinct authorization type

**Plan anchors:** §§13.7, 22.5, 25.10; Appendix D.7.  
**Assessment:** High-confidence schema mismatch.

The effect identity freezes payload digest and size before durable intent and dispatch. Elsewhere, an opaque interactive connection is one effect and a remote-desktop session produces future pixels and inputs. Those future bytes do not exist when the session starts. The reference to registered stream units does not yet define their schema, authority or crash protocol.

Hashing a stream contract is useful, but it is not the digest of future payload bytes. Buffering an entire interactive session before sending it defeats the feature.

**Proposed schema revision:**

| Record | Commitment | Admission and release rule |
|---|---|---|
| FrozenEffect | Known immutable bytes or a pinned Merkle root | The approved identity binds those exact bytes |
| StreamAdmission | Sink, protocol/grammar, label ceiling, message classes, byte/cost/time bounds, expiry and revocation | The approved identity binds a bounded future interaction |
| StreamUnit | Admission identity, sequence, immutable payload digest, labels and accounting debit | Release only under a live admission and the specified commitment rule |

Define per-family durability and batching. A unit cannot escape before the commitment that is supposed to cover it; not every low-risk packet needs a separately invented synchronous transaction. Preserve the existing risk classification while making the unit of intent exact.

Receipts should distinguish “these exact bytes were reviewed” from “these bytes conformed to a reviewed stream contract.” Use sequence-bound replay protection, accounting and authority-generation checks at release. A stream is not an indefinitely renewable generic permit.

**Acceptance tests:** unknown-length HTTP body, opaque interactive connection, remote desktop, revocation between units, labels rising midstream, altered duplicate, crash after release before receipt and partial transmission. Use an independent receiver to record what actually escaped.

## 14. Define equivalence when resources affect outcomes

**Plan anchors:** C6/C7 in §2.1; §§7.5, 8.12, 9.10, 29.3, 31.3; FOS-INV-20.  
**Assessment:** Overbroad oracle wording, not an objection to semantics-preserving optimization.

The plan asks controller disabling to change cost but not results. It also makes deadlines, memory exhaustion and cancellation observable. A fast policy completing in 9 ms and a fixed policy taking 11 ms can legitimately differ under a 10 ms deadline. Concurrent scheduling can also choose different legal interleavings.

Identical results on a controlled golden corpus remain a useful, achievable gate. The universal wording needs an explicit equivalence relation.

**Proposed normative revision:**

> Every policy refines the same authority, information-flow, durability and effect-safety contracts. Completed deterministic computations with matched inputs and adequate resources produce identical values. Under finite budgets, deadline, exhaustion and permitted scheduling outcomes are compared against an explicit resource-sensitive trace contract. Performance and liveness gains are reported separately from semantic validity.

For concurrent programs, either hold the relevant schedule fixed or compare permitted trace sets. Do not accept arbitrary changed answers as a performance optimization. Conversely, do not fail a correct faster policy merely because it avoids a legitimate timeout that the fallback experiences.

**Acceptance tests:** sweep deadlines and memory budgets around completion thresholds; compare policy-on and fixed-policy traces; preserve authority and effect accounting in both; require value equality whenever the controlled computation completes in both.

## 15. Correct the emulator claim and add executable replay

**Plan anchors:** §§12.10, 23.8, 29.2–29.3.  
**Assessment:** Definite factual correction and an opportunity to expand verification.

Section 29.2 says an emulator executes one interleaving and cannot replay it. QEMU has documented deterministic record/replay, including nondeterministic input logging and checkpoints. The general statement is incorrect. [S12]

The better distinction is that fos-lab systematically explores modeled interleavings, while a qualified machine emulator can replay an actual machine-code execution. The plan explicitly says real guest code cannot run in fos-lab. That leaves a valuable complementary lane for signal frames, runtime startup, instruction behavior, JITs and real compatibility workloads.

**Proposed normative revision:**

> Verification uses complementary model exploration, replayable machine execution and native hardware lanes. Pinned executable replay records supported machine configurations, artifacts and external inputs, then reproduces the earliest observed divergence. A replayed counterexample is minimized into a semantic lab fixture where possible. Each lane declares its coverage limits.

Qualify a pinned QEMU replay configuration rather than assuming every accelerator/device combination supports replay. Instruction counting is not cycle-accurate and is incompatible with multithreaded TCG in the documented implementation, so this lane does not replace multicore scaling or hardware timing tests. [S13]

**Acceptance tests:** seed a fault visible only in an actual executable, record it, replay the same divergence from a checkpoint, minimize the case and verify that the independent oracle catches the fault. Keep real multicore hardware campaigns for behaviors this lane does not represent.

## 16. Further substantive corrections

These findings are narrower than the foundational issues, but should enter the same revision pass.

### R16. Structural consistency after a lying flush needs a recovery mechanism

**Anchors:** §18.12; DRV.03; FOS-INV-17.

The fault campaign permits a lying flush to lose acknowledged data while still requiring a structurally consistent filesystem. For an in-place journaled format, the device can retain a partial home-block update while losing the journal material needed to recover it. Detection of an invalid journal does not recreate missing blocks. The ext4 documentation describes write barriers as part of protecting journal ordering; this dependency must be represented in the fault contract. [S14]

Retain the stronger resilience objective and add the mechanism needed to earn it: a qualified independent recovery copy, protected old versions, or redundancy across specified failure domains. Partition fault profiles by the facts the hardware actually guarantees and require the chosen recovery design to establish structural consistency for each claimed profile. A driver cannot generally infer a dishonest persistence acknowledgement from the acknowledgement alone.

**Test:** independently control persistence of journal payload, commit record and overwritten home blocks. Separate detection, refusal, repair and successful recovery in the oracle. If all authoritative copies are destroyed, no software-only claim can reconstruct them; preventing that case is part of the storage architecture.

### R17. Healing actions need individual preservation predicates

**Anchors:** §15.6; C8; LBC.05.

The text says four default healing actions leave computed data unchanged, including ReallocAsMalloc. Ordinary realloc of a valid non-null allocation preserves its prefix through the smaller of the old and new sizes; malloc alone does not. [S15] For an invalid pointer, undefined behavior does not provide a proof that the application's intended data was preserved.

Specify a precondition and preservation argument for every action. ReallocAsMalloc may be equivalent for a null input or another precisely established case; its name alone is insufficient. Unknown-data repairs should follow the existing explicit opt-in/recorded-exception mechanism unless preservation is proved. This is a correction to the plan's classification, not a claim about uninspected upstream code.

**Test:** distinguish null, valid live, freed and foreign pointers; check retained bytes and failure behavior, not merely survival.

### R18. FFS-N commit markers should not enumerate every live branch

**Anchors:** §19.5, especially the commit-stream sketch; STO.11–12.

The marker contains the new root pointer of each live branch. Taken literally, every commit has work and metadata proportional to total live branch count, even if one branch changed. That undermines the intended economics of thousands of agent branches.

Commit one authenticated root of a persistent branch-root map, plus the changed paths or equivalent delta structure. Unchanged branch entries remain shared. Preserve the existing authority relationship with Witness and prove recovery across both publications; this optimization must not create a second independent source of branch truth.

**Test:** hold changed data constant while scaling live branches from 1 to 100 to 10,000. Measure marker size, commit CPU and contention. Verify crash recovery against a complete reference map.

### R19. Ranked retrieval must be scoped before scoring

**Anchors:** §27.4; RUN.08; §23.11; compare §20.5 and FOS-INV-32/-42.

Partitioning by label scope and removing inaccessible hits does not fully scope search to a caller's capabilities. Same-label documents can have different access rights, and hidden documents can affect global term statistics or vector-search topology. Elastic explicitly documents that document-level filtering can leave global relevance statistics in use. [S16]

Extend the plan's strong visibility-before-query rule to scoring, ANN candidate generation, reranking, snippets, totals, facets, cursors and caches. Use authority-equivalent partitions or a qualified caller-scoped computation. This is semantic-output isolation; it need not expand the plan into a promise to eliminate every timing channel.

**Test:** keep the visible corpus fixed while changing an inaccessible same-label subtree. Visible result identities, ranks, scores, totals and cursor behavior remain unchanged. Repeat during revocation and stale index generations.

### R20. GPU safety needs initialization and enforceable execution bounds

**Anchors:** §§25.6, 27.2; UIX.08.

Bounds checking and well-typed shaders do not prevent reading recycled in-bounds memory or running a nonterminating loop. WebGPU treats initialization and denial of service as distinct security concerns. [S17] The plan's software interpreter counts steps, but the hardware path needs a corresponding qualified mechanism.

Specify a backend execution contract covering initialized resources and workgroup state, bounded dispatch or instrumentation, preemption, cancellation, reset guarantees and the reset failure domain. A watchdog that resets every tenant is not equivalent to isolated per-client cancellation. Make these obligations part of the admitted GPU job, alongside the shader proof.

**Test:** recycled-memory disclosure, a well-typed infinite loop, cancellation during dispatch, reset while another tenant is active and a device that misses its preemption guarantee.

### R21. Terminal recovery requires a state checkpoint plus a suffix

**Anchor:** §24.11.

The proposed reconstruction from a bounded raw-byte tail cannot recover state established before the retained tail. Different scroll regions, saved cursors or alternate-screen contents can produce different terminal behavior after the same suffix. XTerm's controls illustrate this persistent state. [S18]

Checkpoint complete versioned emulator state and an exact stream position, then replay the suffix from that position. Include partial parser sequences, both screens, current and saved cursor state, modes, tabs, scroll regions and hyperlink state. If the checkpoint is unavailable, report a reset/gap and request redraw rather than inventing a faithful reconstruction.

**Test:** establish persistent nondefault state, emit more than the tail capacity, crash, and compare both restored display and subsequent behavior with an uninterrupted control.

### R22. Benchmark variability can be a product result

**Anchor:** §30.1.4 and its coefficient-of-variation gate.

The plan already keeps attempts and treats wrong answers as failures. Preserve that discipline, but distinguish independently established harness noise from variability produced by the system itself. A controller, allocator or background compactor can cause legitimate latency variation. Reclassifying every high-variance cell as did-not-run can prevent the benchmark from reporting that behavior.

Use a predefined decision rule: verified harness failure invalidates a run; product instability remains a measured distribution and may miss its SLO; insufficient precision is inconclusive. Keep all attempts and prohibit selective reruns until the distribution looks favorable. This improves the evidence for the ambitious performance targets.

## 17. Three additions that raise the ambition

### A. Extend Nerve into a compiler for composable system contracts

The plan already generates interfaces, command surfaces and tests and already contains formal models. The new step should be to connect them at subsystem boundaries.

A service contract should declare its authority transitions, memory-sharing relation, ownership changes, durable publication point, cancellation boundary, resource payer, schema compatibility and external-effect commitments. Generate typestate adapters and model inputs from those declarations. Require an independent validator to check that a service binding preserves the declared obligations.

The independence matters. Generating implementation and expected answers from the same incorrect rule can produce impressive agreement with no assurance. Preserve the independent reference oracles and add separately checked refinement obligations between generated code, abstract protocols and admitted binaries. seL4's proof descriptions distinguish specification, implementation, binary and initialization guarantees; that distinction is a useful precedent, not a proposal to replace FrankenOS with seL4. [S19]

The initial vertical slice should connect request cancellation, a shared resource, a branch mutation, a stream permit and crash recovery. A build should reject, for example, a client that expects durable completion from a server that promises only an in-memory freeze, or a binding that restores authority to a cancelled activation.

This is a significant feature: services and adapters become mechanically checkable participants in the OS's guarantees. It directly attacks the class of errors found in this review.

### B. Make verified compartments a first-class performance frontier

Specify a relationship among four distinct concepts:

| Concept | What it establishes |
|---|---|
| Region | Who owns lifetime, cancellation and resource charges |
| Memory compartment | Which retained information a computation can access |
| Execution manifest | Which executable code has been admitted |
| Effect authorization | Which frozen action or bounded future stream may leave the compartment |

Do not merge them into one identifier. Define checked transitions between them. Ordinary compatibility programs retain conservative, enforceable address-space rules. Qualified runtimes can earn finer in-process isolation through a real memory and execution boundary, then demonstrate lower taint spread and cheaper request retirement without weakening policy.

This gives label precision, cancellation, provenance and autonomy one shared research target. The meaningful benchmark is a complete multi-client service or agent workflow with equivalent security and recovery guarantees, not an isolated context-switch number.

### C. Connect executable replay to automatic counterexample reduction

Beyond adding QEMU replay, define a path from a production-shaped failure to an independently checked minimal case: capture artifacts and permitted inputs, reproduce the first divergence, minimize the workload, identify the violated protocol transition, and retain a lab regression plus the original executable trace.

Some failures will not reduce into the lab's modeled scope. Keep those executable regressions and state their coverage. Some hardware races cannot be reproduced by a serialized emulation lane. Retain the hardware trace and adversarial native campaign. The expanded goal is a chain of evidence across layers, with each layer contributing its strongest capability.

## 18. Preserve ambition in the kill criteria

Section 34.4 already says to replace failing architecture in pursuit of the original goals. Apply that rule consistently to §34.1 and §34.3, where some fallbacks weaken properties or remove product capabilities.

**Suggested governing text:**

> A kill criterion retires an implementation hypothesis. It does not silently retire a product capability, security property or performance objective. A replacement architecture is evaluated against the original requirement. A weaker experimental posture may be useful evidence, but cannot mark the original gate complete. Any proposed change to the requirement itself is identified separately and is not part of this revision's scope.

Examples: label creep should trigger real compartments, better trusted-service separation or verified declassification research; it should not quietly turn the desired policy into advisory metadata. A simulator bottleneck should motivate a different model architecture and executable replay; it should not erase the systematic-exploration goal. Poor native-format scaling should trigger a changed commit/index design while keeping the branching and recovery objectives.

This does not require protecting every original implementation choice. The most ambitious plan is willing to replace those choices while holding on to the capabilities that justified them.

## 19. Suggested integration sequence

1. **State the boundary types and invariants first.** Resolve R1–R3 and R8: memory visibility, request activation, shared ownership and executable-memory virtualization. Update the affected decision records and Appendix C together.
2. **Freeze durable protocol semantics.** Resolve R4–R7: closure handoff, eligible fallback readers, root publication versus reclamation, and versioned writeback. Put their crash/interleaving traces into the independent reference models before both sides of the ABI are implemented.
3. **Unify admission.** Resolve R9–R13: hardware transitions, device topology, human authorization, executable manifests and stream records. Carry the same semantics through kernel interfaces, services, console/UI and Appendix D.
4. **Strengthen verification without changing its targets.** Integrate R14–R15, the contract compiler slice and executable replay. Add the secondary counterexamples where their owning tasks already live.
5. **Reconcile dependent gates.** Preserve identifiers, allocate new ones only where needed, and update §33 dependencies, work-item acceptance criteria and §34 reopen conditions. Do not let a local wording fix leave an older contradictory invariant or acceptance test behind.

The first acceptance milestone should be one adversarial end-to-end workflow: a dynamically loaded agent reads labelled input, forks a Linux helper, writes a branch, opens a bounded stream, times out during an adopted request, suffers a storage restart, and recovers under a retained update image. Every authority, ownership, label and durability transition should have a single specified meaning. This is an integration test of the central architecture, not a substitute for the individual campaigns.

## Primary technical sources

External sources support the specific technical facts identified above. The counterexamples and proposed revisions are this review's reasoning from the supplied plan. Mutable documentation and source files should be pinned to revisions before they become normative build inputs.

- **S1.** [Linux man-pages: fork](https://man7.org/linux/man-pages/man2/fork.2.html) — inherited descriptors and shared open-file descriptions.
- **S2.** [Linux man-pages: flock](https://man7.org/linux/man-pages/man2/flock.2.html) — description-associated locking and duplicated descriptors.
- **S3.** [Linux man-pages: fcntl locking](https://man7.org/linux/man-pages/man2/fcntl_locking.2.html) — process-associated and open-file-description locks.
- **S4.** [Nix collector source](https://github.com/NixOS/nix/blob/master/src/libstore/gc.cc) — coordination of temporary roots and collection.
- **S5.** [Intel: Machine Check Error Avoidance on Page Size Change](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/machine-check-error-avoidance-on-page-size-change.html) — EPT execution permissions and ordinary guest mapping behavior.
- **S6.** [Arm AArch64 memory management guide](https://documentation-service.arm.com/static/68e680a2587fd957f5efd742?token=) — translation-maintenance and break-before-make requirements.
- **S7.** [Arm: Caches and Self-Modifying Code—Working with Threads](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/caches-self-modifying-code-working-with-threads) — instruction visibility and executing-thread synchronization.
- **S8.** [Linux kernel: VFIO](https://docs.kernel.org/driver-api/vfio.html) — topology-dependent isolation groups.
- **S9.** [Linux kernel: USB HID gadget driver](https://docs.kernel.org/usb/gadget_hid.html) — programmatically generated keyboard reports.
- **S10.** [W3C: Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/) — authenticated user-presence and user-verification properties.
- **S11.** [Node.js: CommonJS modules](https://nodejs.org/api/modules.html) — module resolution, runtime loading and cache/reload behavior.
- **S12.** [QEMU: Record/replay](https://www.qemu.org/docs/master/system/replay.html) — executable deterministic replay and checkpoints.
- **S13.** [QEMU: TCG Instruction Counting](https://www.qemu.org/docs/master/devel/tcg-icount.html) — instruction-counting scope and multithreaded-TCG limitation.
- **S14.** [Linux kernel: ext4 administration](https://docs.kernel.org/admin-guide/ext4.html) — barriers, ordering and journal protection.
- **S15.** [Linux man-pages: malloc and realloc](https://man7.org/linux/man-pages/man3/malloc.3.html) — realloc preservation semantics.
- **S16.** [Elastic: Security limitations](https://www.elastic.co/docs/deploy-manage/security/limitations) — document filtering versus global relevance statistics.
- **S17.** [W3C: WebGPU](https://www.w3.org/TR/webgpu/) — initialization and denial-of-service considerations.
- **S18.** [XTerm control sequences](https://invisible-island.net/xterm/ctlseqs/ctlseqs.html) — stateful terminal controls.
- **S19.** [seL4 proof descriptions](https://sel4.systems/Verification/proofs.html) — distinct specification, code, binary and initialization guarantees.


[S1]: https://man7.org/linux/man-pages/man2/fork.2.html
[S2]: https://man7.org/linux/man-pages/man2/flock.2.html
[S3]: https://man7.org/linux/man-pages/man2/fcntl_locking.2.html
[S4]: https://github.com/NixOS/nix/blob/master/src/libstore/gc.cc
[S5]: https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/machine-check-error-avoidance-on-page-size-change.html
[S6]: https://documentation-service.arm.com/static/68e680a2587fd957f5efd742?token=
[S7]: https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/caches-self-modifying-code-working-with-threads
[S8]: https://docs.kernel.org/driver-api/vfio.html
[S9]: https://docs.kernel.org/usb/gadget_hid.html
[S10]: https://www.w3.org/TR/webauthn-3/
[S11]: https://nodejs.org/api/modules.html
[S12]: https://www.qemu.org/docs/master/system/replay.html
[S13]: https://www.qemu.org/docs/master/devel/tcg-icount.html
[S14]: https://docs.kernel.org/admin-guide/ext4.html
[S15]: https://man7.org/linux/man-pages/man3/malloc.3.html
[S16]: https://www.elastic.co/docs/deploy-manage/security/limitations
[S17]: https://www.w3.org/TR/webgpu/
[S18]: https://invisible-island.net/xterm/ctlseqs/ctlseqs.html
[S19]: https://sel4.systems/Verification/proofs.html
