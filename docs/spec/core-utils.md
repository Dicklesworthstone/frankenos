# Native Core Utilities and SSH Client Specification (`RUN.02`)

## Scope

- Work item: `RUN.02` (`fos-81ogv`: `fos-bzo5`, `fos-rlps`, `fos-rviv`, `fos-3l7v`, `fos-lhhz`)
- Decision: `DEC-07` (no C userland; single memory-safe multi-call utility binary with zero external dependencies)
- First gate: `G3` (`plan §26.4`, `§13.9`)

This specification defines `fos-utils` (`crates/tools/fos-utils`), the native multi-call POSIX
utility suite and capability-gated `fos-ssh-client` supporting both POSIX strict mode and
Appendix D `--json` robot envelopes with `--dry-run` and quarantine-by-default `rm`.

## Objects and transitions

- `run_utility` (`src/utils.rs`): dispatches 21 utilities (`ls`, `cat`, `cp`, `mv`, `rm`, `mkdir`,
  `ln`, `stat`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, `find`, `grep`, `sha256sum`,
  `env`, `du`, `ssh`), preserving POSIX symlink tree identity under `cp -RP` and moving `rm`
  targets to quarantine outside a workspace branch (`--branch`).
- `ok_envelope` / `error_envelope` (`src/envelope.rs`): emits Appendix D JSON envelopes on
  stdout with bounded row counts and confines human diagnostics strictly to stderr.
- `SshClientSession` (`src/ssh.rs`): models public-key-only sessions against `fos-sshd` and
  pinned OpenSSH server profiles, enforcing `sk-*` presence checks, `ControlMaster`
  multiplexing, and capability-gated local/remote/dynamic port forwarding.

## Invariants

- Differential POSIX parity (`fos-bzo5`, `fos-rlps`): symlink tree copy identity/contents and
  extended option boundaries (`head -n 0`, `tail -n +2`, `sort -nru`, `cut -d: -f1,3`, `wc`,
  `sha256sum`) match GNU coreutils byte-for-byte.
- Robot contract honesty (`fos-rviv`, `C10`): malformed robot requests on every utility return
  exit code `2`, a parseable `{"ok":false,"schema_version":"1.0",...}` JSON envelope on stdout,
  and human diagnostics confined to stderr.
- Capability-gated SSH forwarding (`fos-3l7v`, `B4`): logging into both `fos-sshd` and OpenSSH
  reference profiles without forwarding authority succeeds for login/exec while refusing every
  port-forward request with zero open listeners.
- Structural safety (`C1`, `C2`): `#![forbid(unsafe_code)]`, `[lints.clippy] all = "deny"`, and
  zero external crates.

## Failures

- `USAGE_ERROR` (`exit 2`): unrecognized flags, missing option operands, or malformed robot
  requests.
- `IO_ERROR` / `IS_DIRECTORY` (`exit 1`): missing paths or directory removal without `-r`.
- `AUTH_REFUSED` / `FORWARDING_CAPABILITY_REQUIRED` (`exit 1`/`3`): password auth, missing
  `sk-*` presence, revoked key generation, or ungranted `-L`/`-R`/`-D` port forwarding.

## Nerve interface

Every utility implements the Appendix D robot face via `--json`, `--dry-run`, and `--limit <N>`
while preserving its POSIX strict mode when invoked without `--json`.

## Lab scenarios

- `fos-bzo5`: copy a directory tree containing a symlink via `cp -RP` and compare symlink
  identity, target, file contents, and exit status against GNU `cp -RP`; verify `rm` outside a
  workspace branch moves targets to quarantine.
- `fos-rlps`: verify extended boundaries (`head -n 0`, `tail -n +2`, `sort -nru`, `cut -d: -f1,3`,
  `sha256sum`) differentially against pinned GNU coreutils (`scripts/test_run02_e2e.py`).
- `fos-rviv`: feed every utility a malformed `--json` request and require a parseable failure
  envelope on stdout with diagnostics confined to stderr.
- `fos-3l7v`: verify SSH login against both `fos-sshd` and OpenSSH profiles without forwarding
  authority and verify forwarded ports are refused on each.

## Open questions

- Live TCP socket transport against an external OpenSSH daemon and BusyBox suite expansion stay
  staged behind `NET.08` (`UCR-22` `fgit-ssh` extensions) and native networking bring-up
  (default: verify the full multi-call POSIX/GNU differential corpus, Appendix D error envelopes,
  and SSH capability enforcement now under `Hosted`).
