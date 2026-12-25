# VFS core: directory capabilities, name cache, leases, permissions and locks

## Scope

Fixes the `STO.03 G1` contract (`fos-sukll`: `fos-9koh`, `fos-qlbo`, `fos-izui`, `fos-7q3l`, `fos-94bn`, `fos-qz49`, `fos-fr1d`, `fos-v7py`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§18.4, 9.7, 18.7 and 18.1, `DEC-12`, `FOS-INV-10`, `FOS-INV-12` and `FOS-INV-16`.

* **Owner:** Kernel Nucleus VFS core (`fos-nucleus-region::vfs`), strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
* **Supported G1 increment:** Per-zone mount isolation and `(mount_id, mount_gen, inode_id, inode_gen)` node identity preventing cross-mount aliasing and recycled-inode handle rebinding (`fos-9koh`); beneath-only capability path and nested-symlink resolution refusing escape before consulting any outside node (`fos-qlbo`); positive and `ProvenAbsent`-only negative name cache coherent across create and rename-over-hit (`fos-izui`); per-mount rename-sequence lock-free lookup validation retrying on concurrent rename/unlink (`fos-qz49`); full §18.4 POSIX process-lock vs open-file-description (`OFD`) lock matrix across unrelated close, `dup`, last-duplicate close and creator exit (`fos-7q3l`); truncate tail invalidation fencing mapped peer reads of stale tail bytes (`fos-94bn`); attribute-lease revocation on server kill and stale-generation reply rejection after remount (`fos-fr1d`); and dual Native capability+label plus Linux-zone POSIX permission checks with reserved `fos.*` attribute namespace protection.
* **Exclusions:** On-disk ext4 parsing (`STO.05` `ffsd`), full Graft Tier-1/Tier-2 Linux syscall wiring (`GFT.03`/`GFT.04`), and multi-host distributed leases.

## Objects and transitions

1. **Mount & Node identity (`VfsMount`, `NodeKey`).** Owned per zone; keyed by `(mount_id, mount_gen, inode_id, inode_gen)`. Unlink + recycle bumps `inode_gen`; server loss + remount bumps `mount_gen`.
2. **Directory capability (`VfsHandle`) & Open File Description (`OpenFileDesc`).** Carries capability rights, label ceiling, zone ID, owning PID, OFD ID, and pinned `NodeKey`. Every path lookup is bounded by a `DirHandle` and starts at it, or at a directory beneath it that is open or was found before; `depth_below_cap` counts from the `DirHandle`, and a lookup fails closed on any escape. The label ceiling of both directories applies. An open file outlives its last name (plan §18.4): its handle still reads, writes and locks it. Once the inode number belongs to a later node the handle is `StaleHandle`. A directory that was removed outlives its name in the same way for whoever holds it: `.` still leads to it, also to open it again, `..` leads to the directory that it was in, and every name is `NotFound`. It has no path any more, and a new directory of the same name is another one.
3. **Name cache (`NameCacheEntry`) & Attribute lease (`AttributeLease`).** Caches only `Present` and `ProvenAbsent` (never `Unknown`), validated by `mount.rename_seq`. Server kill invalidates all leases for that mount immediately.
4. **Times (`FileTimes`, `fos-k2d41`).** A node keeps when it was read, modified and changed last, and when it was made. The runtime has no clock: its owner says what time it is (`set_date`) before it asks for a change, and every change that succeeds takes that moment. Data and length change `modified` and `changed` of the file; a name that comes, goes or moves changes both of each directory concerned, and `changed` of the file it names; mode and owner change `changed`. A change that is refused leaves all times alone. Reading changes none.
5. **File locks (`FileLock`).** `PosixProcess` locks release when the owning PID closes ANY descriptor to that `NodeKey`; `OpenFileDescription` locks persist until `ofd.ref_count` drops to `0`.
6. **Special inodes.** A FIFO or local socket has a `NodeKey`, permissions, times and
   link count like a regular file. It has no file bytes. Read, write, truncate and
   file mappings of its backing inode must fail. The bytes of a pipe belong to the
   open endpoints. No VFS operation on such an inode creates a device.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-10` | Beneath-only traversal rejects `/`, `..` above handle depth, and escaping nested symlinks before touching outside nodes. | `outside_nodes_consulted == 0` in `VfsRuntime::verify_invariants()` + `fos-qlbo`. |
| `FOS-INV-12` | Native open/read/write checks handle rights + label clearance; Linux zone additionally enforces POSIX UID/GID/mode bits. | Permission & label controls in `verify_sto03_unit_suite()`. |
| `FOS-INV-16` | Truncation clears tail bytes and bumps `trunc_epoch`, invalidating peer tail mappings immediately. | `fos-94bn` + `verify_invariants()`. |

## Failures

Stop resolution at the capability boundary. Preserve the distinction between
`NotFound`, `PermissionDenied` and `LabelDenied` so a refusal cannot seed a
negative lookup. Reject stale mount replies and invalidated leases. A read
through a discarded tail mapping returns `TruncatedTailInvalidated`.

## Nerve interface

The internal VFS operates on typed directory and file handles. It adds no
public Nerve method. A service binding must preserve the caller's zone,
rights and label limits through lookup and report the typed refusal.

## Lab scenarios

`fos-v7py` runs `scripts/test_sto03_e2e.py` twice with clean fixtures for deterministic replay of `fos-9koh`, `fos-qlbo`, `fos-izui`, `fos-7q3l`, `fos-94bn`, `fos-qz49` and `fos-fr1d`.

## Open questions

* **`OQ-VFS-01` (default, owner: storage):** Maximum symlink hop bound defaults to `8` in G1 (`SymlinkLoop` beyond 8 hops). This is the bound of a path below a native handle. Graft walks a Linux path itself, one name at a time, with the bound of Linux (`graft.md`).
