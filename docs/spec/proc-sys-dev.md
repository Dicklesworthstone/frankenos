# Synthetic `/proc`, `/sys` and `/dev` Specification (`GFT.06`)

## Scope

- Work item: `GFT.06` (`fos-41s5b`: `fos-8on5`, `fos-0vjs`, `fos-3w5y`, `fos-u9oa`, `fos-3zpg`)
- Decision: `DEC-06` (zone-isolated synthetic filesystems bound to process/exec generations)
- First gate: `G2` (`plan §15`)

This specification defines zone-scoped synthetic `/proc`, `/sys`, and `/dev` views
(`crates/nucleus/fos-nucleus-region/src/proc_sys_dev.rs`, `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`).

## Objects and transitions

- `ProcHandle`: binds `(zone_id, pid, pid_generation, exec_incarnation, kind)` at open time.
- `SyntheticProcFs`: maintains per-zone process tables with monotonic `last_pid_generation`,
  per-process FD-to-`KernelFileObject` bindings, and `ProcGeneratorCap` ownership checks.

## Invariants

- PID recycling isolation (`fos-8on5`): recycling a numeric PID increments `pid_generation`;
  any pre-exit `ProcHandle` fails closed with `StalePidGeneration`.
- `exec` view invalidation (`fos-0vjs`): `exec_replace` increments `exec_incarnation`; pre-exec
  `/proc/<pid>/mem` and `/proc/<pid>/maps` handles fail closed with `StaleExecIncarnation` while
  fresh views describe the replacement image.
- Cross-zone confinement (`fos-3w5y`, `C12`): transferring a live `/proc` generator capability
  across zones fails closed (`CrossZoneProcTransferForbidden`) and `/proc` enumeration excludes
  foreign-zone processes.
- Object-identity magic links (`fos-u9oa`): `/proc/<pid>/fd/<n>` resolves strictly by original
  `KernelFileObject` identity even after unlink and pathname recreation, and fails closed with
  `MagicLinkBlockedEloop` under `RESOLVE_NO_MAGICLINKS`.

## Failures

- `ProcError::StalePidGeneration` / `StaleExecIncarnation` / `CrossZoneProcTransferForbidden` /
  `MagicLinkBlockedEloop` / `ProcessNotFound` / `BadFd`.

## Nerve interface

Exposed via Graft Linux zone VFS mounts (`/proc`, `/sys`, `/dev`) and verified via
`tests/gft06.rs`.

## Lab scenarios

- `fos-8on5`: open `/proc/42/status`, exit PID 42, respawn PID 42, verify old handle fails
  closed while fresh open sees the replacement.
- `fos-0vjs`: hold `/proc/77/mem` across `exec`, verify old handle fails closed while fresh
  `/proc/77/maps` shows the replacement image.
- `fos-3w5y`: attempt cross-zone generator transfer (refused) and verify per-zone PID
  enumeration excludes foreign zones.
- `fos-u9oa`: open file `O1`, unlink and recreate `O2` at same path, verify `/proc/10/fd/3`
  resolves to `O1` and fails with `MagicLinkBlockedEloop` when `RESOLVE_NO_MAGICLINKS` is set.

## Open questions

- Extended `/sys/devices` topology views for virtualized hardware stay staged behind `DRV.01` /
  `VMM.02` native device publication (default: enforce exact generation, `exec`, zone, and
  magic-link isolation invariants in `fos-nucleus-region` first).
