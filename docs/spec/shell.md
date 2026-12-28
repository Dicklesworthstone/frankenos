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
- `NerveMethodSpec` / `LineEditor` / `FOS_COMMANDS` (`src/completion.rs`): `FOS_COMMANDS` is the
  single authoritative table of every `fos` command, its accepted options, positional bounds, and
  `--json`/`--require-approval`/`--dry-run`/`--deadline` support. Both `complete_line` and
  `validate_fos_command` (`src/exec.rs`) read this table so completion and execution stay in sync.
  `complete_line` also merges `.nerve` interface specs for subcommand, flag, and reversibility-class
  completions and quotes completed path/argument tokens in POSIX single quotes so accepting a
  completion never splits arguments or executes embedded substitutions.
- `LineEditor::commit_history_to_file` (`src/completion.rs`): writes secret-redacted interactive
  history lines to a real history file with `0o600` permissions on Unix, redacting secrets across
  `fos secret`, `fos crash`, `fos service check-auth`, and `fos identity password-login` even when
  interleaved with `--require-approval`, `--deadline`, `--clearance`, `--dry-run`, or `--key`.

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
- Unknown or unsupported `fos` options, duplicate or mutually exclusive option groups
  (`-r`/`--recursive`, `--max`/`--max-events`, `--confirm`/`--withhold`), empty `--opt=` values,
  and extra positional arguments: refused centrally from `FOS_COMMANDS` before any plane request
  or local state change, exiting `2`, naming the offending token, and printing the command usage
  line. `--` terminates options on all commands; negative integers in numeric positional slots are
  parsed as values without requiring `--`; options may appear before, between, or after positionals.
  `--require-approval <op_id>` is the single approval flag across all approval-gated commands
  (legacy `--approval-op-id` is rejected with exit `2`; `fos situation` forwards it only to
  `capsule.assemble`). `--dry-run` is accepted only on commands whose plane method implements
  preview (`SelfPreview` or `EffectPreview`), sends `dry_run: true`, and refuses with
  `MALFORMED_REPLY` (exit `14`) if the reply omits `dry_run: true`.
- Negative or contradictory plane/local results never exit `0`: `fos anchor verify` exits `3` on
  `outcome: "Unknown"` (printing `detail`) and `14` on `verified: false`; `fos anchor export-verify`
  exits `14` if any verification boolean is `false`; `fos crash unlock-vault`/`lock-vault` exit `14`
  (`MALFORMED_REPLY`) if `vault_unlocked` contradicts the requested state; `fos fsck`/`sync` exit
  `13` on `valid: false` without printing `valid`; `fos capsule` and `fos situation` exit `13`
  (`CAPSULE_RECEIPT_FAILED`, showing `receipt_verified=false` in text) on `receipt_verified: false`.
  Missing or wrong-typed required reply fields (including malformed `oci.materialize` replies in
  `fos zone create --image`, malformed `secret.list` rows before `secret.rotate`, and non-string
  `missing_prerequisites` or malformed `passed` findings in `fos doctor`) fail closed with
  `MALFORMED_REPLY` (exit `14`).
- `fos situation` without a connected plane stays exit `0` with `unknown` sections and a next
  command. When a connected plane refuses or fails any query, `fos situation` names the plane error
  code (never `"unreachable"`), still queries the remaining methods, never invents `0`/`false` or
  marks a refused source `known`, preserves all answered sections and sibling fields in both JSON
  and text output, and exits `10` (`PARTIAL_SITUATION`, class `partial`, `ok: false`).
- With `--json`, every refusal (plane, terminal, `ffsd`, missing file, or usage) emits one JSON
  error envelope on `stdout` (runtime refusals keep `stderr` empty).
- `fos config trial-start` accepts `--window-ms <ms>` and `fos config trial-eval` accepts
  `--confirm` or `--withhold` (mutually exclusive); the plane's own clock decides trial deadlines.
- Agent mail (`fos-lvb12.1`): `fos mail send`, `fos mail inbox`, `fos mail events`,
  `fos mail reply`, `fos mail ack`, and `fos mail mark-read` are registered in `FOS_COMMANDS`
  (all refuse `--dry-run` and `--require-approval` with exit `2`). `send` and `reply` take body
  text from `--body <text>` or standard input (refusing with exit `2` when standard input is a
  terminal and `--body` is omitted). Any request whose encoded JSON frame exceeds the plane's
  `65,536`-byte frame cap is refused with exit `2` before connecting or sending, naming the exact
  encoded size and byte excess. Mail subjects, bodies, and senders are foreign untrusted text:
  text output declares them untrusted, escapes all control/bidi characters, and prefixes every
  body line with `  | ` so no body line can imitate shell output. Text mode for `inbox` and
  `events` forwards plane warnings to `stderr` through `visible()`. An `Unknown` body from the
  plane is reported as `body=unknown` with its reason and exits `10` (`MAIL_BODY_UNKNOWN`), never
  as an empty letter. Truncated `inbox`/`events` pages require `count == rows.len()`, at least one
  row, and `next_cursor` strictly greater than the requested cursor (supporting full `u64` cursors
  above `i64::MAX`), printing the exact continuation command (`next: fos mail inbox --after <n>` /
  `fos mail events --after <n>`) and adding it to `commands` under `--json`; if `--actor` contains
  characters `visible()` would change, no runnable `--actor` command is printed (`next: repeat the
  same call with --after <n>`). Mutating mail commands accept `--idem <key>` (or generate a unique
  key); on a lost reply they exit `11` (`OUTCOME_UNKNOWN`) with text and `--json` carrying the
  same message and never printing a mutated argument: if the body came from `--body` and
  `visible()` leaves it unchanged, the retry command includes `--body`; if the body came from
  standard input or `visible()` would change it, the retry command omits `--body` and instructs
  feeding the same body on standard input; if `visible()` would change the recipient, subject,
  message id, actor, or key, no command is printed and the message tells the caller to repeat the
  same call with `--idem <key>`. Plane refusals map `MESSAGE_NOT_FOUND` -> exit `3`,
  `IDEMPOTENCY_CONFLICT` -> exit `4`, and foreign-session refusals (`SESSION_MISMATCH` /
  `PERMISSION_DENIED`) -> exit `5`. Missing or wrong-typed reply fields, zero `delivered_count`,
  or mismatched sender/recipient/idempotency key/`reply_to`/`message_id` receipts on any of the
  six methods fail closed with `MALFORMED_REPLY` (exit `14`).
- Lost-reply recovery for `approval.vote`: an omitted `approved` field counts as an approval
  (matching `hosted-plane`); for an approval the advice names `fos approval status <id> --json`
  and tells the caller to check `admitted_count`, `consumed`, and expiry (`admitted_count` drops
  to `0` after expiry even when a vote or consumption was recorded); for a denial no query shows
  whether it was recorded, and the advice directs the caller to read `fos approval status <id>
  --json` first because the id may have been re-issued and a new vote would then count for the
  new request.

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
