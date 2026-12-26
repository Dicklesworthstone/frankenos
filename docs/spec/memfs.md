# Memory filesystem, pipes, and native device nodes

## Scope

This specification covers work item `STO.06`, design decision `DEC-12`, and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§18.8, §14.3, §7.3).

* **Principal:** Nucleus VFS and memory-object runtime backing `/tmp`, `/run`, zone shared-memory directories, kernel ring-buffer pipes, and capability-backed pseudo-devices (`null`, `zero`, `full`, `random`, controlling terminal).
* **Supported increment:** Region-budgeted memory files (anonymous and named under surviving mounts/zones), shared open-file-description pipes surviving producer exit until reader drain, strict refusal of device nodes on persistent mounts, and reference-counted capability-backed memory pseudo-device nodes surviving path unlink until final handle close.
* **Exclusions:** Persistent on-disk filesystems (`STO.05`), hardware device drivers (`DRV.01`), and Linux `/dev` presentation translation (`GFT.03`).

## Objects and transitions

* **`RegionBudget` (funded home under §7.3):** Tracks `limit_bytes` and `used_bytes`. Every byte allocated to a `MemFile` body or `PipeObject` ring buffer is charged atomically before admission and refunded atomically on truncate, shrink, or final close.
* **`MemFile`:** Pager-less memory object backed by region-charged byte storage. Transitions: `Live -> UnlinkedOpen -> Reclaimed`. Reclaiming returns 100% of charged bytes to the owning `RegionBudget`.
  * A regular-file mount names one funded home. Keep the complete final
    component and mount identity for each name. An inode stays in that home
    while it has a name or an open description. A second name or open
    description owns no copy of the bytes. Removing the last name prevents
    lookup. Recreating the name gives it a fresh identity, even when the old
    open description still works.
  * Charge growth including the zero-filled gap before changing any bytes.
    Overwrites need no new charge. A failed growth leaves the old contents,
    length and charge intact. Shrink refunds the removed bytes and later
    extension reads as zeros. A zero-byte write cannot extend a file.
  * Bound both inodes and names, including unlinked inodes still held open.
    No new mount can use a closed home. Quota exhaustion, a name collision
    and an allocation failure each leave the namespace intact.
  * Refuse retirement while any file on the mount is open. Otherwise
    release exactly that mount's names and charges without allocating.
  * A file of `memfd_create` is on no mount and takes none of its inodes. It
    has the same home and pays there for its bytes. It carries the label that
    it was made with, which finds nothing, and its seals, which no other file
    here has. No name can be added. It goes with its last open description.
* **`PipeObject` (homed under §14.3):** Bounded kernel ring buffer with separate reader and writer open-file-description reference counts (`readers`, `writers`) and region byte charge for its ring capacity.
  * Producer exit closes the write end (`writers == 0`) without dropping buffered bytes; readers continue draining buffered data and observe EOF once empty.
  * Closing the final reference (`readers == 0 && writers == 0`) frees the ring buffer and reconciles the owning `RegionBudget` charge to zero.
* **`MountBacking` & `DeviceNode`:**
  * `MountBacking::Persistent`: Unconditionally refuses creating (`mknod`) or opening any device node (`DeviceNodeDeniedOnPersistentMount`).
  * `MountBacking::MemoryDev`: Permits authorized capability-backed pseudo-device nodes (`Null`, `Zero`, `Full`, `Random`, `ControllingTty`) referencing a live `PseudoTarget` (`refcount` counts active mount entries + open handles). Unlinking the path decrements the mount reference while keeping the target alive through the final open handle close.

## Invariants

* **`FOS-INV-04` / `FOS-INV-05` (G1):** Every memory file and pipe byte is charged to an explicit funded region home; growth beyond `limit_bytes` fails closed (`BudgetExhausted`) without unfunded allocation; final close reconciles charged bytes to exact zero. Enforced by `MemfsRuntime` and checked by `verify_invariants`.
* **`FOS-INV-02` (G1):** No ambient device authority via filesystem paths; persistent mounts host zero device nodes and every memory pseudo-device requires an explicit target capability whose lifetime covers all open handles. Enforced by `MemfsRuntime` and checked by `verify_invariants`.

## Failures

* **Region budget exhaustion (`BudgetExhausted`):** Writing to a pipe or extending an anonymous memory file beyond `limit_bytes` fails atomically without altering existing contents or leaking charges.
* **Broken pipe / EOF (`BrokenPipe`):** Writing to a pipe with zero readers fails closed; reading from a pipe with zero writers drains buffered bytes and then returns 0 bytes (EOF).
* **Persistent device node refusal (`DeviceNodeDeniedOnPersistentMount`):** `mknod` or opening a device node on a persistent mount is unconditionally refused and audited.
* **Pseudo-device `/dev/full` (`NoSpace`):** Writes to `Full` fail with `NoSpace` while reads yield zero bytes.
* **Revoked or missing target (`InvalidHandle` / `UnauthorizedTarget`):** Opening an ungranted device target or operating on a closed handle fails closed.

## Nerve interface

* **Caller:** Nucleus VFS layer, early boot services, and Graft Linux zone `/dev` and pipe syscalls under caller `Cx`.
* **Rights:** Region funding capability for memory growth; mount capability (`WRITE` for `create`/`unlink`); explicit target device capability for authorized memory pseudo-device creation.
* **Effects:** R0 (`read`, `stat`, budget query), R1 (`create`, `write`, `unlink`, `pipe`, `close`, confined to funded region/mount).
* **Evidence:** Structured per-case records reporting `region_id`, `limit_bytes`, `used_bytes`, `reconciled_bytes`, `persistent_mknod_refused`, `target_refcount_after_unlink`, and `target_reclaimed_on_final_close`.

## Lab scenarios

Executed via `fos-nucleus-region sto06` and orchestrated by `scripts/test_sto06_e2e.py` (`Simulated` embedding):

* **`fos-9tcu`:** Fill a pipe and an anonymous memory file to the owning region's byte limit; verify unfunded growth is refused without corruption, producer exit preserves buffered pipe bytes for the reader, and final close reconciles charged bytes to exact zero.
* **`fos-jxpz`:** Attempt to create and open a device node on a persistent mount (verify refusal), then create an authorized memory pseudo-device node, open it, unlink its directory entry, verify the target stays alive and serves operations through the open handle, and confirm target reclamation upon final handle close.
* **`fos-1jp4`:** Integrated E2E run reconciling both rows plus `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random` semantics, region-close teardown, and clean-fixture replay.

## Open questions

* **Owner:** Default pipe ring size and per-zone `/tmp` quota splits use the safe G1 explicit `RegionBudget::limit_bytes` contract until G2 policy profiles land.
