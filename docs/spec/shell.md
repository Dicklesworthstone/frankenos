# Native Shell Specification (`RUN.01`)

## Scope

- Work item: `RUN.01` (`fos-2bgmd`: `fos-b9yp`, `fos-owp7`, `fos-jqm8`, `fos-46tm`, `fos-x1v6`)
- Decision: `DEC-07` (no C userland; native memory-safe shell with zero external dependencies)
- First gate: `G3` (`plan §26.4`)

This specification defines `fos-sh` (`crates/tools/fos-sh`), the native POSIX-compatible shell
with region-bound pipeline jobs, `.nerve`-generated completion, injection-safe argument quoting,
and secret-redacted Atlas history.

## Objects and transitions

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
