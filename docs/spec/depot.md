# Depot: Content-Addressed Store, Sealing, Roots, Pins, and Collection (`STA.05`)

Normative foundation: [COMPREHENSIVE_PLAN_FOR_FRANKENOS.md](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§21.1, 21.2, 20.9, 19.2, 18.3, 22.9, 22.11; DEC-25, DEC-26; Appendix C (`FOS-INV-22`).

## Scope

`STA.05` first exercises sealing and pin recovery in the lab and hosted arms at G1.
DEC-25 governs executable admission and DEC-26 governs the image slots whose
roots must survive collection.

- **Principal:** `depotd` (service principal identified by manifest and binary hash; holds zero network capabilities — external fetches route through the egress broker `NET.06` at G2+).
- **Supported G1 increment (`fos-n9d38`):**
  - Algorithm-tagged BLAKE3 content addressing (`blake3:<64-hex>`) with sharing-domain isolation (a content digest identifies bytes and never authorizes reading across incompatible sharing domains).
  - Immutable object kinds (`Blob`, `Tree`, `Manifest`, `SealedExecutable`, `NativePackage`, `OciImage`, `Model`), stage-1 fan-out durable storage (temp file → sync → atomic rename → dir sync), and per-page hash sealing (`depot.seal`) rejecting any post-digest payload byte mutation before exposing a manifest or mapping (`fos-fxx`).
  - BLAKE3-checksummed local pin WAL with `Provisional` holds (`StorageTxId`, owner, sharing scope, object incarnations, closure, `depot_gc_epoch`) surviving crash cuts on both sides of provisional pin transfer (`fos-s6s`). These checksums detect corruption. Authenticating the publisher requires the signed manifest and an independent scoped key.
  - Collector-visible generation pins, `last_touched_gc_epoch` refresh on every `depot.put` including dedup hits, and barrier-serialized mark/sweep preventing stale sweeps from reclaiming a recreated digest generation (`fos-uuz`).
  - Two-source pin recovery on restart: durable pin WAL + `ReopenDepotPins` live kernel-pin census fencing sweep until gap-free reopening completes (`fos-o51`).
  - Budgeted background reclamation reclaiming orphaned objects after last pin release on cancelled installs while preserving independently rooted neighbors (`fos-ls4`).
  - Both `Simulated` (`fos-lab` deterministic fault-cut storage) and `Hosted` (real Unix filesystem fan-out + durable WAL) embeddings kept strictly separated by `fos-seam::Evidence<Origin, T>`.
- **G2 signed import and source handoff** (`fos-7iv`, `fos-247`). The trusted caller selects a publisher key scoped to one sharing domain and one leaf kind. For the single-object manifest, Ed25519 signs the ASCII bytes `FOS-DEPOT-V1\0<domain>\0<kind>\0<blake3:digest>` (each `\0` is one NUL). Store this message followed by the 64 signature bytes as a Manifest with the payload as its only child. An input cannot select its verifier.
  - Quarantine is an untrusted caller buffer outside the store. Verify the signature and hash the actual bytes before the first put, including on a dedup hit. Hold the payload until the manifest pin covers it. A put cannot change an existing object's kind or edges.
  - A root alone grants no signed status. On each signed open, resolve the named root in the configured domain, check its manifest and single child, and verify with the current scoped key. Hand off a private read-only snapshot of the exact bytes checked. A later backing write cannot affect that snapshot and causes a fresh open to fail. This is the isolated copy path of §21.1.
- **G2 OCI layer import** (`fos-3dj`, §§16.3 and 21.1). The caller supplies ordered, digest-pinned, uncompressed USTAR layers. Accept up to 64 layers, 64 MiB combined and 16,384 entries. Support regular files, explicit directories and relative symlinks as data. Never extract to the host or follow links. Preserve mode, uid, gid, mtime and contents. Reject unsafe paths, missing parents, duplicate entries, incomplete archives and unsupported encodings or types.
  - Verify every SHA-256 and build the merged tree before storing any layer. Whiteouts mask inherited names and their descendants. Opaque markers mask inherited children only. Apply the layer's entries afterwards regardless of archive order.
  - Store a domain-local OciImage index containing `FOS-OCI-LAYERS-V1\0` and ordered raw SHA-256 values. Its child list holds corresponding Depot blob identifiers. Publish via one root transfer. Recheck both kinds of digest and reconstruct the tree and aliases on reopen.
- **Exclusions (deferred to G2/G3):**
  - Registry transport, manifest/config negotiation, compressed layers, extended tar formats and `SEC.09` native executable mapping policy. The signed source itself grants no execution authority.
  - Native boot-order bring-up alongside `witnessd` and `atlasd` (`STA.12`, G2) and installer crash acceptance (`STA.13`, G2).
  - Native FFS-N content-addressed extents and ATP delta transfers (`STA.08`, `NET.09`, G3).

## Objects and transitions

| Object | Owner | Precondition | Linearization Point | Terminal State | Recovery Path |
|---|---|---|---|---|---|
| `ObjectRecord` | `depotd` per sharing domain | Bytes hashed with BLAKE3; temp file written & synced | Atomic rename into fan-out path + parent dir sync | `Immutable` → `Deleted` (only when unreachable & epoch-safe) | Incomplete temp files discarded on restart; verified bytes intact |
| `SealedObject` | `depotd` (handed to Nucleus VMO / caller) | Every 4 KiB page hash & full BLAKE3 digest verified against stored payload | `Seal` succeeds only if full digest + all per-page hashes match | `Sealed` (immutable forever; no write/truncate/replace) | Any byte mismatch fails closed (`DigestMismatch`) and leaves manifest unreachable |
| `ProvisionalPin` | `depotd` pin WAL + publishing owner | Closure objects durable; `depot_gc_epoch` recorded under GC barrier | Authenticated WAL sync containing `(pub_id, tx_id, domain, closure, gen, epoch)` | `TransferredToRoot` or `Aborted` (single terminal decision) | On crash before Witness/owner decision, hold stays pinned until authoritative resolution; on crash after decision, transfer to root or release & reclaim |
| `LiveKernelPin` | Nucleus (or Hosted reader custodian) | Registration precedes reader exposure | `ReopenDepotPins` gap-free census + delta barrier | `Released` (after last use/eviction & retirement) | Disconnect invalidates collector authority; restart fences sweep until `ReopenDepotPins` completes under fresh collector generation |
| `RootEntry` | Authoritative owner (Witness/Atlas/Depot) | Closure pinned at current generation; conditional generation & digest match | Authoritative root commit | `Active` → `Removed` | Replayed from durable root store before sweep enablement |
| `SweepRun` | `depotd` GC region (budgeted) | `sweep_fenced == false` (WAL + `ReopenDepotPins` complete); fresh `collector_gen` | Barrier recheck of `last_touched_gc_epoch`, roots, provisional pins, and live kernel pins before unlink | `Completed` or `Fenced/Invalidated` | Stale sweep generation refused at barrier; restart invalidates pre-crash sweep |

## Invariants

- **`FOS-INV-22` (Content-addressed verified artifacts):** Every sealed or executed artifact matches its recorded BLAKE3 digest and per-page hash list; a single altered payload byte fails sealing closed and leaves the manifest unreachable (`fos-fxx`).
  Execution also requires a verified signed manifest. G1 sealing alone grants no execution rights.
- **Sharing-domain isolation (§21.1, §22.11):** A digest never authorizes cross-domain reads; existence, lookup, dedup hits, and quota accounting are strictly partitioned per sharing domain.
- **No reachable loss under publish/collect/dedup races:** Every `put` (including dedup hits) refreshes `last_touched_gc_epoch` and acquires a closure pin under the GC barrier before returning. Sweep only unlinks candidates untouched in `last_touched_gc_epoch < sweep_mark_epoch` that hold zero roots, zero unresolved provisional pins, and zero live kernel pins under the same barrier (`fos-uuz`, `fos-s6s`).
- **Two-source restart fencing:** After restart, `sweep_fenced` starts `true` and cannot clear until both the local pin WAL is replayed and `ReopenDepotPins` completes gap-free under a fresh collector generation (`fos-o51`).
  - A live mapping ID binds one verified domain and digest until release. Install the census once per restart. Reject duplicate IDs, conflicting mappings or unverifiable holds as a batch and keep the fence on failure. Apply registrations and releases that arrived during enumeration after the snapshot, including release followed by ID reuse.
  - The local service receives one complete snapshot from its custodian. These checks cannot detect a hold omitted by that custodian or certify a native transport.
- **Eventual reclamation under fairness:** Once the last root/provisional/kernel pin on an unreachable object is released and quiescence holds, a clean sweep reclaims the orphan while preserving every independently rooted neighbor (`fos-ls4`).

## Failures

- **Tampered payload (`DigestMismatch`):** Fail closed at `seal` or `scrub`; refuse to expose manifest or sealed mapping; emit audit record.
- **Crash before WAL sync:** No publishable receipt was acknowledged; temp artifact is unreferenced and eligible for safe cleanup.
- **Append error:** A failed write or sync can leave a durable decision. Stop log mutations and collection on that instance until restart reconciles both logs. A pin census alone cannot resolve the error.
- **Crash between WAL sync and owner root decision (`fos-s6s`):** Provisional hold persists across restart and blocks collection until authoritative `commit` (transfers to durable root) or `abort` (releases hold).
- **Crash after root commit before provisional drop:** Recovery observes authoritative root, drops redundant provisional hold, and preserves the closure.
- **Unfinished last line (`fos-zckc7.8`):** `Depot::open_hosted` and `Depot::read_hosted` refuse a journal whose last line has no newline. They never repair it. Repair belongs to the program that owns the directory and keeps other writers out: the hosted plane cuts such a line off before it opens Depot, and records that in Witness (see `docs/spec/witness.md`). Every other fault in a journal stays refused.
- **No space for the opening record:** `Depot::open_hosted` adds a collector generation, so it needs a disk that takes writes. `Depot::read_hosted` checks both journals just as strictly, adds nothing and refuses every change. When the store directory does not exist yet, `Depot::read_hosted` opens an empty read-only view without creating the directory and read methods return `NotFound` while still checking whether the directory or a symlink appears concurrently.
- **Another program uses the store:** In the hosted embedding a call that writes to the store or reads an object holds a lock on the store's directory. It waits up to 5 seconds for the lock (`Depot::open_hosted_with_timeout` sets another limit; a duration that overflows the clock waits without a deadline) and then ends with `StoreBusy` before it changes anything. The lock ends with the program that holds it. If another program has appended to a journal since this instance was opened, the call is refused, and this instance writes nothing more until it is opened again. When `Depot::open_hosted` creates the store directory (or missing folders above it), it syncs the parent of every folder it created before returning.
- **Not a regular file:** A journal, an object or a directory of the store that is a symbolic link or of another type is refused, never followed. On every locked call, `StoreLock::acquire` checks that the store root is a non-symlink directory and that the opened descriptor matches its device and inode. Every journal open checks the path with `symlink_metadata` and verifies that the opened descriptor is a regular file with the same device and inode. Every object read, write and sweep delete validates the store directory chain (`root`, `domains`, `<domain>`, `objects`, `<fan>`) outer-to-inner before touching the object, and refuses any non-regular object file; reads also check the opened descriptor's device and inode, while writes still allow atomic replacement of an existing regular file. Limit: these checks run by path before opening or unlinking rather than through directory-descriptor-relative operations (`openat`/`unlinkat`), so an uncooperative program that exchanges a folder while a call is already running is not covered.
- **Invalid recovery records:** Refuse incomplete or unknown frames, contradictory decisions, a root without its matching offer or a transfer without a recorded root. Journal counters (`COLLECTOR_GEN`, publication sequence, object generation and `gc_epoch`) must be canonical base-10 integers advancing strictly by `+1` in lockstep with the live writer. A journal with a gap in one of them is refused. The writer counts a number only after its line is in the file, so a failed append leaves no gap. Versions before 16 December 2026 (`4046db55b`) counted first, and a store from then can have a gap after a failed append. `COLLECTOR_GEN` never advances to `u64::MAX`, transfers and roots must preserve causal and per-digest generation order, and root-only replay refuses duplicate publications, conflicting closures and multi-node cycles. A later removal can retire a committed root. During recovery a missing or quarantined member of a still-live closure keeps sweep fenced. A retry of a committed publication returns its original matching root even after a later dedup hit. An unresolved offer must still match the live generation.
- **Collector disconnect / stale sweep generation (`fos-uuz`, `fos-o51`):** Stale collector generation is invalidated; sweep refuses deletion (`SweepFenced` / `StaleCollectorGeneration`).
- **Cancelled install (`fos-ls4`):** Cancellation resolves by publication ID, makes later commit impossible, releases provisional holds after active readers drain, and permits reclamation.

## Nerve interface

Defined by `fos.depot@1` (exposed through `nervec` contract kit and `fos depot` commands):
- `depot.put` (R1, idempotency `key`, dry-run): store immutable bytes in caller's sharing domain, sync provisional WAL hold, return `(digest, generation, gc_epoch, pub_id)`.
- `depot.seal` (R0/R1, requires domain read + seal grant): verify full BLAKE3 digest and per-page hashes, return sealed object handle.
- `depot.publish_root` (R1, idempotency `key`, dry-run): conditionally transfer a live provisional hold into a named durable root on matching `(digest, generation)`.
- `depot.cancel_publish` (R1, idempotency `key`): irreversibly abort an unresolved publication ID and release provisional holds.
- `depot.reopen_pins` (S / system custodian): transfer generation-bound live kernel pin census and clear `sweep_fenced` under a new collector generation.
- `depot.sweep` (R1, budgeted): mark from durable roots + provisional pins + reopened kernel pins, recheck barrier, reclaim eligible orphans.

## Lab scenarios

Each scenario executes deterministically on `Simulated` (with injected crash cuts) and on `Hosted` (real fan-out filesystem + WAL), reconciled by `scripts/test_sta05_e2e.py` (`fos-zot`):
1. **`fos-fxx` (Tamper at seal):** Store payload + manifest, mutate 1 payload byte after digest recording → `seal` returns `DigestMismatch` and manifest remains unreachable.
2. **`fos-ls4` (Reclamation after cancelled install):** Stage install + independently rooted neighbor, cancel install, release last pin, run sweep → orphan reclaimed, independently rooted neighbor intact and readable byte-for-byte.
3. **`fos-o51` (Restart with live kernel pin absent from roots):** Remove package root while live kernel pin holds sealed mapping, restart `depotd` → sweep refused while `sweep_fenced == true`; after `ReopenDepotPins` census, sweep preserves mapped object and every refaulted byte matches; after kernel pin release, subsequent sweep reclaims it.
4. **`fos-s6s` (Crash on both sides of provisional pin transfer):** (a) Crash after WAL sync before owner root commit → restart preserves object through sweep until owner commits or aborts; (b) crash after owner root commit before provisional pin drop → restart reconciles root, drops provisional pin, preserves object through sweep.
5. **`fos-uuz` (Mark/dedup/sweep race with restart):** Start mark phase on unrooted digest `D`, pause sweep after marking `D` candidate, recreate `D` via `put` (dedup/recreate under new owner & bumped `last_touched_gc_epoch`), restart, attempt stale sweep continuation → stale sweep refused and fresh generation preserved.
   Also race a nested manifest against a paused sweep without restarting. Cancel the new hold before sweep resumes. Every descendant touched by the put must remain readable until a fresh mark can collect the unrooted graph.
6. **Domain isolation negative control:** Put identical bytes in domain A and domain B → domain B cannot read domain A's root or observe domain A's existence/quota.

## Open questions

- **Owner:** None blocking G1. Content-defined chunk tree thresholds and Ed25519 signature trust-root rotation follow §21.1 defaults (whole-object BLAKE3 + 4 KiB page hashes at G1; signed quarantine & OCI alias index at G2).
