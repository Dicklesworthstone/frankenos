# Signals, Sessions, Terminals and Job Control Specification (`GFT.04`)

## Scope

- Work item: `GFT.04` (`fos-3iai1`: `fos-tzap`, `fos-jsup`, `fos-h73n`, `fos-1onx`, `fos-93a3`)
- Decision: `DEC-06` (clean-room POSIX/Linux signal and job-control semantics per zone)
- First gate: `G2` (`plan §15`)

This specification defines Linux-compatible signal masks, writable `ucontext` delivery and
`sigreturn`, `SA_RESTART` vs `EINTR` partial-progress preservation, sessions, process groups,
foreground controlling-terminal routing, and PTY hangup semantics
(`crates/nucleus/fos-nucleus-region/src/graft_signals.rs`, `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`).

## Objects and transitions

- `SignalProcess`: holds `(pid, pgid, sid, state, blocked_mask, pending_mask, pc, handlers)` and
  emits `DeliveredFrame` with writable `UserSignalContext` restored via `sigreturn`.
- `ControllingSession`: tracks `(sid, fg_pgid, hung_up)` and member processes, routing terminal
  signals (`SIGINT`, `SIGTSTP`, `SIGQUIT`), `SIGCONT`, and `pty_hangup()`.

## Invariants

- Exact masks & writable `ucontext` (`fos-tzap`): blocked signals remain pending while unblocked
  signals deliver in lowest-number order; `sigreturn` applies handler edits to PC and mask while
  stripping unblockable `SIGKILL`/`SIGSTOP`.
- Partial-progress preservation (`fos-h73n`): interrupting blocking I/O after `> 0` transferred
  bytes returns `ShortReturn(n)` without restarting or duplicating bytes regardless of
  `SA_RESTART`; `0` transferred bytes honors `SA_RESTART` vs `EINTR`.
- Foreground routing & PTY hangup (`fos-1onx`, `fos-jsup`): terminal-generated signals hit only
  the foreground `fg_pgid` selected at the event; `pty_hangup` delivers `SIGHUP` (and `SIGCONT`
  for stopped jobs) to controlling-session recipients.

## Failures

- Attempting to install handlers for `SIGKILL`/`SIGSTOP` returns `false`.
- `tcsetpgrp` after `hung_up == true` returns `false`.

## Nerve interface

Exposed via Graft Linux syscall personality (`rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`,
`setsid`, `setpgid`, `ioctl(TIOCSPGRP)`) and verified via `tests/gft04.rs`.

## Lab scenarios

- `fos-tzap`: queue blocked `SIGUSR2` and unblocked `SIGUSR1`, edit `ucontext` PC and mask in
  handler, and verify restored state and deferred `SIGUSR2` delivery.
- `fos-jsup` & `fos-1onx`: stop job A, switch foreground to job B, send `SIGINT` (hits B only),
  foreground and resume job A, and trigger PTY hangup.
- `fos-h73n`: interrupt blocking I/O at `0` bytes vs `17` bytes with and without `SA_RESTART`.

## Open questions

- Full architecture-specific signal trampoline frames (`x86_64` vs `aarch64` `ucontext_t`
  offsets) stay staged behind `GFT.01` black-box Linux probes (default: prove exact mask,
  `ucontext` edit, restart, job-control, and hangup invariants in `fos-nucleus-region` first).
