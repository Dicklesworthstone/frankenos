# `fos-utils` Contract (`RUN.02` G3 / `fos-81ogv`)

Safe `#![forbid(unsafe_code)]` standalone zero-dependency multi-call POSIX core utilities, pure-Rust SHA-256, Appendix D `--json` robot envelopes, quarantine-by-default `rm`, and capability-gated `fos-ssh-client` ([core utils spec](../../../docs/spec/core-utils.md)).

## Contract metadata

- **Package:** `fos-utils`
- **Purpose:** Provide 21 native multi-call POSIX utilities (`ls`, `cat`, `cp`, `mv`, `rm`, `mkdir`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, `grep`, `find`, `sha256sum`, `stat`, `touch`, `ln`, `readlink`, `env`) with GNU-compatible option boundaries and symlink-tree preservation, Appendix D `--json` failure envelopes, quarantine `rm`, and capability-gated `fos-ssh-client` (`RUN.02`).
- **Layer:** tools
- **Principal:** Caller-owned multi-call CLI executable and library (executes strictly under invoking user/agent principal grants; never elevates privilege).
- **Provided Interfaces:** Multi-call utility dispatcher, pure-Rust `sha256` module, Appendix D JSON envelope formatter, quarantine `rm`, and capability-gated `fos-ssh-client` (`src/lib.rs`, `src/main.rs`, `src/utils.rs`, `src/sha256.rs`).
- **Consumed Interfaces:** none (standalone `std`-only crate, zero external crates).
- **Grants:** Caller-owned filesystem paths passed on command line, quarantine directory within caller-authorized root for `rm`, and explicit public-key + port-forwarding capability grants for `fos-ssh-client` (reason: file inspection/manipulation and explicit capability-checked SSH sessions without ambient forwarding).
- **Effects:** R0 (`ls`, `cat`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, `grep`, `find`, `sha256sum`, `stat`, `readlink`, `env`), R1 (`cp`, `mv`, `mkdir`, `touch`, `ln`, quarantine `rm`), R3 (explicitly authorized non-quarantine delete or `fos-ssh-client` remote session/port-forward only when granted).
- **Payer:** Invoking caller process / session budget.
- **Limits:** Bounded recursive directory traversal depth, bounded line/buffer sizes, strict `--` option termination, explicit SSH forwarding allowlist.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02` (`src/utils.rs` — `fos-ssh-client` refuses ungranted local/remote/dynamic port forwarding), `FOS-INV-21` (`src/utils.rs`, `src/main.rs` — malformed robot `--json` requests emit parseable Appendix D error envelopes on stdout with human diagnostics confined to stderr).
- **Refusal:** Fails closed on unknown flags, invalid UTF-8/JSON robot options, ungranted SSH port forwarding, or symlink/path escapes outside quarantine root without mutating targets.
- **Cancellation:** Short-lived synchronous CLI invocations terminate cleanly on `SIGINT`/`SIGPIPE` without leaving corrupted JSON stdout streams.
- **Recovery:** Stateless per invocation; quarantine `rm` moves deleted entries intact to quarantine outside active working trees so accidental deletes remain recoverable.
- **Evidence Class:** Static, Simulated, Hosted
- **Determinism:** Fully deterministic output formatting, SHA-256 digests, symlink-tree copy semantics, and Appendix D JSON error envelopes; verified differentially against GNU coreutils in the Hosted lane.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Does not implement full OpenSSH wire encryption/GSSAPI/agent-forwarding protocols beyond the capability-gated client contract verified in `RUN.02`.
