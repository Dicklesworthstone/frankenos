# Native Shell Specification (`RUN.01`)

## Scope

- Work item: `RUN.01` (`fos-2bgmd`: `fos-b9yp`, `fos-owp7`, `fos-jqm8`, `fos-46tm`, `fos-x1v6`)
- Decision: `DEC-07` (no C userland; native memory-safe shell with zero external dependencies)
- First gate: `G3` (`plan §26.4`)

This specification defines `fos-sh` (`crates/tools/fos-sh`), the native POSIX-compatible shell
with region-bound pipeline jobs, `.nerve`-generated completion, injection-safe argument quoting,
and secret-redacted Atlas history.

The interactive QEMU demonstration (`fos-uqeza`) is a bounded subset. The
[REL.01 disk](image.md) pins a static Linux-musl multicall program on ext4.
It runs under Graft on the boot CPU. Its guest prompt accepts one printable
ASCII line at a time over port zero of the virtio console. The host owns
terminal editing and optional colour. It forwards complete commands and
displays guest output without evaluating it. No desktop, host shell, or
arbitrary executable loader is required.

## Objects and transitions

- `run primes N` and `run file` launch fresh Linux processes. The former
  counts primes through N. The latter reads the executable from DATA.
- `save NAME TEXT` creates `/data/note-NAME` exclusively, writes a single
  printable line with a trailing newline, syncs it and checks it by reopening.
  Names have 1 to 11 ASCII letters, digits or underscores so the complete
  name fits in a Witness target. Only these notes are visible to `ls`,
  `cat NAME` and `wc NAME`. The count runs in a fresh Linux child and
  uses the same text counts as the host shell. A failed write may have
  reached disk. Never replace or retry it automatically.
- `reboot` drains both jobs and exits. The launcher checks the signed image
  and shutdown markers before starting a fresh QEMU process on the same
  disk with the same pinned slot. It preserves separate logs per boot.
  The new shell uses the checkpoint directories to avoid reusing job IDs.
  Reboot here means a clean restart inside one console invocation. Starting
  the launcher again prepares a new private disk.
- `start`, `ping`, `restart` and `stop` manage a pipe service. Require a
  generation-bound response from the process before announcing readiness.
  Kill and wait for the predecessor before starting its replacement.
- `tree` starts a separate two-stage pipeline. `cancel` closes the job and
  shows the stage and byte reservations returned to the shell. Quit drains
  all jobs. Each child is a leaf owned by this shell. A failed wait retains
  ownership and withholds the refund. Shell reservations measure application
  buffers, independently of kernel page accounting.
- `inspect` reports the shell's live jobs and session, tool grants and
  Warden counters from guest procfs. `witness` reads the actual journal.
  `atlas` reads the replayed projection. `atlas N` queries the guest's
  scoped view at sequence N. The query itself may append a later record.
  Job checkpoints on the disposable DATA volume use a distinct directory
  for each transition. Witness records the filesystem effect. Process
  completion requires a wait result independently of that effect.

- `Word` / `Command` (`src/parser.rs`): recursive-descent POSIX AST covering single/double
  quotes, backslash escapes, arbitrarily nested `$(...)` substitutions containing quoted
  delimiters, pipelines, `&&`/`||`/`;`, `if`/`for`/`while`, functions with `local`, `[[ ... ]]`,
  `set -o pipefail`, and redirections.
- `JobRegion` (`src/job_region.rs`): funded child region owning `StageHandle` slots,
  `PipeSlot` descriptors, and byte/slot reservations across `Open -> CancelRequested ->
  Draining -> Closed`.
- `NerveMethodSpec` / `LineEditor` (`src/completion.rs`): parses `.nerve` interfaces for
  subcommand, flag, and reversibility-class completions; quotes completed path/argument tokens
  in POSIX single quotes so accepting a completion never splits arguments or executes embedded
  substitutions.

## Invariants

- `FOS-INV-04` (quiescence): after pipeline completion, mid-pipeline admission failure
  (`fos-owp7`), or `SIGINT` cancellation of a blocked reader (`fos-46tm`), `JobRegion` transitions
  to `Closed` with `active_stages == 0`, `open_pipes == 0`, `active_reservations == 0`, and
  `reserved_bytes == 0`.
- Exact POSIX argument boundaries (`fos-b9yp`): nested command substitutions containing quoted
  delimiters (`|`, `;`, `)`) preserve exact argument boundaries matching `dash`.
- Injection-safe completion (`fos-jqm8`): accepting a completion with whitespace or `$(...)`
  yields one single argument with zero `CmdSubst` nodes and redacts secret tokens in history.
- No `disown` (`plan §7.3`, `§26.4`): running regions never reparent; `disown` fails closed and
  directs callers to `fos run --persist`.
- Structural safety (`C1`, `C2`): `#![forbid(unsafe_code)]`, `[lints.clippy] all = "deny"`, and
  zero external crates.

## Failures

The demo rejects unsupported commands, duplicate starts, out-of-range
numbers and oversized lines before effects. An idle console poll supplies no
command. Consume every complete line in each input buffer exactly once and
retain the remaining fragment. A failed worker exchange removes readiness.
Missing device, journal, authorization, or replay evidence cannot
be reported as a successful operation. Host interruption cannot establish
guest cleanup.

- `ParseError`: unterminated single/double quote, unterminated `$(...)`, empty pipeline stage,
  or unexpected token (exit status `2`).
- `JobError::MemoryBudgetExceeded` / `StageBudgetExceeded` / `PipeBudgetExceeded`: triggers
  immediate `cancel_and_drain()` retiring every previously admitted stage, pipe, and reservation.
- `JobError::WardenApprovalRequired`: refuses `R2`/`R3` commands without Warden approval unless
  invoked in `--dry-run` mode.
- `JobError::DisownForbiddenUsePersistRegion`: fails closed on `disown`.
- `SIGINT` (`128 + 2 = 130`): drains blocked pipeline readers and returns exit `130` matching
  `dash`.

## Nerve interface

`fos-sh` reads `.nerve` interface files (such as `nerve/lease.nerve`) to synthesize CLI
subcommand/flag completions, reversibility annotations (`R0`–`R3`), and `--dry-run` discovery.
Interactive history entries pass through secret redaction prior to Atlas persistence.

## Lab scenarios

For the guest console, exercise bounded parsing, admission rollback, stale
responses and a failed reap before attaching the real child backend. Drive
the same terminal protocol on x86_64 and aarch64. Require boot, process
identity, distinct generations, replies, live reservations, exact release,
Witness records, Atlas replay and clean program exit in one run. Retain
each attempt's serial stream and console transcript. Missing artifacts or
an unexecuted architecture carry no Native credit.
Check the create-only and crash-before-sync cases in a bounded model first.
For a clean restart, require a fresh input on the first boot, refusal to
replace it and exact recovery on the second. Check retained Witness effects
and fresh service generation independently of the file contents.

- `fos-b9yp`: nested `$(...)` with quoted delimiters compared byte-for-byte against `dash` on a
  pinned script corpus (`scripts/test_run01_e2e.py`).
- `fos-owp7`: mid-pipeline memory/budget admission failure verifying zero leaked stages, pipes,
  or reservations.
- `fos-jqm8`: `.nerve` completion plus completing a filename containing whitespace and
  `$(echo PWNED)`, verifying single-argument preservation and zero substitution execution.
- `fos-46tm`: interrupting a pipeline with a blocked reader, verifying exit `130` matching
  `dash` and `JobRegion` quiescence (`FOS-INV-04`).

## Open questions

- Full Oils/yash conformance suite runs and FrankenTUI inline line-editor rendering on native
  console stay open pending `GFT.04` terminal job-control and `RTM.01` process bring-up (default:
  verify the core POSIX parser, differential `dash` corpus, job-region quiescence, and `.nerve`
  completion now under `Hosted` and `Simulated` lanes).
