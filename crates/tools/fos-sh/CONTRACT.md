# `fos-sh` Contract (`RUN.01` G3 / `fos-2bgmd`)

Safe `#![forbid(unsafe_code)]` POSIX-subset interactive/script shell with region-funded job pipelines, `.nerve`-generated completion, and secret-redacted history ([shell spec](../../../docs/spec/shell.md)).

## Contract metadata

- **Package:** `fos-sh`
- **Purpose:** Parse and execute POSIX shell commands with nested quoted substitutions, fund multi-stage pipelines under explicit job regions with admission rollback and `SIGINT` quiescence, provide injection-safe `.nerve` completion quoting, and record secret-redacted Atlas command history (`RUN.01`).
- **Layer:** tools
- **Principal:** Caller-owned user CLI executable and library (runs with the invoking user/agent principal's explicit grants and budgets; holds no ambient daemon privilege).
- **Provided Interfaces:** Lexer/parser, pipeline job-region planner/executor, `.nerve` completion engine, redacted history log, and `fos-sh` CLI (`src/lib.rs`, `src/main.rs`, `src/parser.rs`, `src/exec.rs`, `src/complete.rs`, `src/history.rs`).
- **Consumed Interfaces:** `nervec` (`plane_session`: the files with the secrets of sessions with a hosted plane, `fos-9is0m.1`), a tool crate of this repository. No external crates.
- **Grants:** Caller-owned process stdio, working directory, explicit command execution within caller environment, and optional caller-specified history path (reason: interactive/script command execution and completion without ambient escalation).
- **Effects:** R0 (parsing, `.nerve` completion lookup, history search), R1 (bounded in-process pipeline staging and job-region state), R2 (invoking caller-requested child processes within the job's process group/region).
- **Payer:** Invoking user/agent session region budget.
- **Limits:** Bounded substitution nesting depth, bounded pipeline stage and pipe counts, bounded completion candidate and history entry sizes, explicit job admission budget checks before spawning stages.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-04` (`src/exec.rs` — failed pipeline admission or `SIGINT` drains and retires all stages, pipes, and reservations before returning), `FOS-INV-21` (`src/complete.rs`, `src/history.rs` — completion quoting blocks command substitution injection and history redacts secrets).
- **Refusal:** Fails closed on syntax errors, unterminated quotes/substitutions, pipeline budget exhaustion, or blocked injection tokens in completions without spawning partial pipeline stages.
- **Cancellation:** `SIGINT` targets the active job process group/region, drains blocked readers, retires all descriptors and reservations, and exits with status `130`.
- **Recovery:** Ephemeral job state per shell invocation; history appends are line-delimited and redacted prior to persistence.
- **Evidence Class:** Static, Simulated, Hosted
- **Determinism:** Parser, admission rollback, completion quoting, and redaction are fully deterministic; live child-process execution is verified differentially against `/bin/dash` in the Hosted lane.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Does not claim native FrankenOS kernel job-control syscalls yet (Hosted process-group execution only; native PTY/signal kernel integration is tracked under `GFT.04` / `NUC.24`).
