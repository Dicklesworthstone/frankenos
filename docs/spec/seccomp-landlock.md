# Seccomp Classic BPF, Landlock and `no_new_privs` Specification (`GFT.17`)

## Scope

- Work item: `GFT.17` (`fos-0j4t2`: `fos-6byw`, `fos-099m`, `fos-0yil`, `fos-jqt8`, `fos-w6yn`, `fos-7rum`)
- Decision: `DEC-57` (Linux confinement compatibility never weakens native guarantees, `C12`)
- First gate: `G2` (`plan §15`)

This specification defines classic BPF (`cBPF`) `seccomp` filter verification and evaluation,
pre-decode syscall filtering, atomic `TSYNC`, `SIGSYS` metadata delivery, Landlock path/port
stacking, `no_new_privs`, and native gateway isolation
(`crates/nucleus/fos-nucleus-region/src/seccomp_landlock.rs`, `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`).

## Objects and transitions

- `VerifiedBpfProgram` / `SockFilter` / `SeccompData`: verified classic BPF filter program
  bounded to `<= 4096` instructions with forward-only jumps, aligned `SeccompData` reads, and
  mandatory `BPF_RET` termination.
- `FilteredThread` / `ThreadGroupSeccomp`: per-thread `no_new_privs` sticky bit, stacked
  `seccomp` filter chain, stacked `LandlockLayer` path and TCP bind/connect port restrictions,
  and two-phase atomic `install_with_tsync`.
- `SyscallDispatchOutcome` / `SigSysMetadata`: pre-decode filter result distinguishing
  `KilledProcess`, `KilledThread`, `TrapSigSys`, `Errno`, `LoggedAndAllowed`, and
  `UnknownSyscallEnosys`.

## Invariants

- Bounded cBPF & monotonic composition (`fos-6byw`): programs exceeding `BPF_MAXINSNS` (`4096`),
  containing invalid offsets/opcodes, or lacking `BPF_RET` fail closed; stacked filters combine
  by most-restrictive action rank (`KILL_PROCESS > KILL_THREAD > TRAP > ERRNO(min) > ALLOW`).
- Pre-decode evaluation (`fos-099m`): filters run before Linux syscall table decoding so an
  unknown raw syscall number returns its configured filter action rather than generic `ENOSYS`.
- Atomic `TSYNC` & `SIGSYS` (`fos-0yil`): if any sibling has a non-ancestor filter stack,
  `TSYNC` fails naming the incompatible `tid` with zero mutations to any thread; trapped calls
  report exact `(call_addr, syscall_nr, arch, trap_data)`.
- Monotonic Landlock stacking (`fos-jqt8`, `C12`): successive Landlock layers intersect path
  and TCP port sets and never widen outer zone authority.
- Filters in the boot image (`fos-gmu0o.19`): a filter that ends a process leaves a `policy_deny`
  record. If the audit log does not take it, the whole program ends, not only that process.
- Landlock in the boot image (`fos-6hmhv`, `crates/frame/fos-boot/src/nucleus.rs`) answers as Linux
  does. `crates/frame/fos-boot/tests/linux_open_flags.txt` holds the recorded answers, made on both
  ISAs by `scripts/probe_linux_open_flags.py`, and a kernel test makes the same calls:
  - A policy refuses only the rights that it handles (`landlock_create_ruleset(2)`), and `REFER`. A
    program that wants no file opened outside its directories has to handle those rights.
  - The object that a path names decides which right a call needs, not the flags: `READ_DIR` for a
    directory, `READ_FILE`, `WRITE_FILE` and `TRUNCATE` for anything else.
  - The path is followed first. What is not there is `ENOENT`, and not refused.
  - The rights to make, remove and move a name are those of the directory that it is in.
  - Between two directories a rename needs `REFER` in both, also under a policy that does not handle
    that right, and what moves may gain no right. Otherwise it fails with `EXDEV`.
  - Making a name, including a second name or a rename, takes the right for the inode's type.
    A regular file needs `MAKE_REG`, a symbolic link `MAKE_SYM`, a FIFO `MAKE_FIFO` and a socket
    `MAKE_SOCK`. A second name in another directory must also meet the rules for a rename.
    A missing right to make comes first, with `EACCES`. Opening an existing FIFO still requires
    the applicable read and write rights, even if the process just made the name.
  - What a link leads to is judged where it is. `readlink` needs no right; that was asked of Linux on
    both ISAs, but is not in the table.
  - A rule is for a directory and not for its path. It follows a rename, and ends when the directory
    is removed.
  - `stat`, `access`, `chdir`, `chmod` and `open` with `O_PATH` need no right.
  - Each refusal leaves a `policy_deny` record.

  One difference is on purpose. When only `READ_FILE` or `WRITE_FILE` is missing for a new file, Linux
  makes the file and then refuses to open it. The boot image refuses before it makes the file.
- Native gateway isolation (`fos-w6yn`): copied native gateway instructions submitted under a
  filtered Linux thread evaluate strictly through Linux `seccomp` with zero native Nucleus
  gateway dispatches.

## Failures

- `FilterError::ExceedsMaxInstructions` / `UnsupportedOpcode` / `OutOfBoundsDataOffset` /
  `JumpOutOfBounds` / `NonTerminatingProgram`: malformed or over-limit cBPF rejected at load.
- `FilterError::NoNewPrivsRequired`: filter or Landlock installation refused before
  `no_new_privs` is set.
- `FilterError::TsyncIncompatibleSibling`: atomic thread-group sync aborted naming offending TID.

## Nerve interface

Exposed via Graft Linux zone control plane and `tests/gft17.rs` conformance checks.

## Lab scenarios

- `fos-6byw`: submit an over-limit `4097`-instruction cBPF program (refused) and stack two valid
  filters verifying most-restrictive composition.
- `fos-099m`: filter unknown raw syscall `9999` and verify configured `ERRNO(1)` precedes
  `ENOSYS`.
- `fos-0yil`: fail `TSYNC` on an incompatible sibling naming its TID with unchanged stacks,
  succeed once compatible, and verify exact `SIGSYS` metadata.
- `fos-jqt8`: apply two Landlock layers with differing paths/ports confirming strict
  intersection and zero widening past zone boundaries.
- `fos-w6yn`: submit copied native gateway syscall number under filtered Linux confirming filter
  enforcement and `native_gateway_dispatches == 0`.

## Open questions

- Full x86_64/aarch64 real-Linux probe trace parity for `SECCOMP_RET_USER_NOTIF` stays staged
  behind `GFT.08` Tier 1/2 syscalls (default: verify cBPF verifier/VM, pre-decode order,
  atomic `TSYNC`, `SIGSYS`, Landlock intersection, and gateway isolation in `fos-nucleus-region`
  first).
