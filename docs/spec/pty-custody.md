# PTY Custody and Atomic Endpoint Checks Specification (`NUC.24`)

## Scope

- Work item: `NUC.24` (`fos-f8r2n`: `fos-oc23`, `fos-khqf`, `fos-po8f`, `fos-nykv`, `fos-swtr`, `fos-go8d`)
- Decision: `DEC-85` (atomic capability/generation-checked PTY custody; no kernel VT parser)
- First gate: `G2` (`plan §NUC.24`)

This specification defines region-owned PTY custody, atomic foreground controller and
generation checks, buffered mode-change watermark holding across guardian replacement,
durable prefix / retired-sequence input status, single-incarnation keeper recovery, and custom
`VINTR` signal authority with atomic echo-headroom reservation
(`crates/nucleus/fos-nucleus-region/src/pty_custody.rs`, `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`).

## Objects and transitions

- `ControllerToken`: `(pty_generation, foreground_pgid, keeper_incarnation, observed_watermark)`
  presented on every conditional input write.
- `PtyCustody`: owns `pty_generation`, `foreground_pgid`, `keeper_incarnation`, live
  `TermiosState`, output replay watermarks, echo buffer accounting, per-PGID delivered byte
  streams, and durable `InputStatusRecord` table indexed by operation key.
- `InputDisposition`: distinguishes `KnownNotApplied`, `DurablePrefix { accepted_bytes,
  exit_code: 10 }`, `DurableFull`, and `RetiredHistoryGap`.

## Invariants

- Controller & generation binding (`fos-oc23`): changing foreground PGID increments
  `pty_generation` so any stale pre-switch token admits zero bytes to the new foreground job.
- Mode-change watermark holding (`fos-khqf`): a buffered mode change prior to guardian takeover
  withholds conditional input until replay catches up and advances `applied_watermark`.
- Exact durable prefix & slot retirement (`fos-po8f`): an interrupted paste records exact
  `DurablePrefix` bytes (exit `10`), remains queryable via `pty_input_status` across keeper
  rebinds, and rejects redelivery after `retire_input_slot`.
- Single-incarnation keeper custody (`fos-nykv`): concurrent keeper rebinds after supervisor
  loss admit strictly one monotonic `keeper_incarnation`; displaced keepers fail closed on every
  mutation.
- Signal authority & atomic echo headroom (`fos-swtr`): custom `VINTR` bytes inside a paste
  require explicit `has_signal_authority`, and echo buffer pressure rejects the entire write
  atomically with zero partial admission.

## Failures

- `PtyError::StaleControllerGeneration`: foreground PGID or PTY generation changed.
- `PtyError::WithheldPendingWatermark`: guardian replay has not revalidated the mode watermark.
- `PtyError::DisplacedKeeperIncarnation`: stale keeper attempted rebind or mutation.
- `PtyError::SignalAuthorityRequired`: paste contained live `termios.vintr_byte` without
  signal authority.
- `PtyError::EchoHeadroomExhausted`: echo buffer cannot cover the full atomic write.
- `PtyError::OperationRetiredNoRedelivery`: operation key already retired.

## Nerve interface

`pty.enqueue_input`, `pty.input_status`, `pty.retire_input_slot`, `pty.set_foreground_pgid`,
and `pty.rebind_keeper` bind directly to `PtyCustody`.

## Lab scenarios

- `fos-oc23`: switch foreground PGID between auth and enqueue; verify zero stale bytes reach the
  new target.
- `fos-khqf`: buffer a mode change before guardian takeover; verify conditional input is
  withheld until replay completes and watermark advances.
- `fos-po8f`: interrupt a 10-byte paste after 4 bytes, rebind keeper, query exact `DurablePrefix`
  status, retire slot, and verify redelivery refusal.
- `fos-nykv`: race two keeper rebinds after supervisor loss; verify one winner and refusal of
  displaced keeper mutations.
- `fos-swtr`: set custom `VINTR`, refuse unauthorized paste, deliver authorized paste, then
  exhaust echo headroom confirming zero partial admission.

## Open questions

- Native `GFT.04` POSIX termios ioctl translation and `UIX.15` FrankenTerm guardian wire
  framing stay staged behind their respective G2 epics (default: prove the exact atomic PTY
  custody model in `fos-nucleus-region` first).
