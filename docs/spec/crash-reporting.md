# Local Crash Reporting Specification (`REL.06`)

## Scope

- Work item: `REL.06` (`fos-se6vq`: `fos-644h7`, `fos-qzqix`, `fos-9ocx0`)
- Decision: none of its own; plan §31.5 governs (`DEC-69`; local-only diagnostics; zero external telemetry egress)
- First gate: `G2` (`plan §30`)

This specification defines local-only service, component, and core-fault crash capture,
clearance-scoped projection (`Public`, `Operator`, `PrivateSecret`), single-use per-CPU sealed
core-fault recording, and once-only fallback-boot harvesting (`crates/services/hosted-plane/src/crash.rs`).

## Objects and transitions

- Hosted worker reports (`fos-jm7ea`) come from the supervisor's terminal wait status.
  Publish exactly one of `exit_code` and `signal`. Keep the process identity and generation
  in the restricted diagnostic. Omit the boot slot and frames and report
  `backtrace_state=unavailable`. A wait error cannot establish an exit or authorize
  a replacement. An explicit service fault must record the outcome of the wait too.
- `fos crash seal-core <crash_id>` selects a local observation and reads the vault key as
  every secret ([secrets-broker.md](secrets-broker.md)). Reject unknown
  records and caller-supplied fault fields before touching the partition. Preserve the
  observed kind and status through harvest, and refuse to replace an unharvested record.
  A repeated call is therefore refused with `CRASH_CONFLICT` (`fos-3uuir`), or with
  `APPROVAL_ALREADY_CONSUMED` if it names the approval of the first one.
  The separate `rel06` exercise models slot fallback and nested core faults.
- Sealing is R2. On a socket it needs a person's approval ([approvals.md](approvals.md)), because
  whoever has the vault key can read the sealed record. The approval names the crash, the
  `record_digest`, the component and who asks. A crash that could not be saved is gone after a
  restart, and the next one gets its ID, but not its approval. It also names what gets lost, if
  anything does. `replaces_crash_id` is
  a sealed record that the seal overwrites, because the harvest history is full and it cannot be
  harvested. `replaces_unopenable_core` says that the partition holds a core of an earlier version
  that nobody can open. `next_harvest_drops` is the harvested record that the harvest of this one
  drops, because only 256 are kept. If one of these changes before the call, the call is refused
  with `APPROVAL_EFFECT_MISMATCH`. The approval does not bind the vault key. A crash recipient key
  that is registered with the profile (plan §31.5) does not exist yet.
- The log gets a `crash.seal` event with the `crash_id` and the `record_digest` before the
  partition is written ([hosted-plane.md](hosted-plane.md)). If the disk refuses the partition
  afterwards, or the store of the other crashes that is saved before it, the refusal says that
  nothing was sealed. The approval stays used up, and the crash
  can be sealed with another one until the server restarts. A restart does not keep the private
  payload of an unsealed crash, so sealing it is then refused with `REPORT_UNAVAILABLE`.
- `CrashRecord` / `CrashView`: separates public fault metadata (`crash_id`, `component`,
  `boot_slot`, `trap_or_signal`, `record_digest`), operator diagnostic fields (`region_id`,
  `symbolized_frames`, `witness_seq`), and private secret payload (`private_payload`).
- `PerCpuCrashContext` / `SealedCrashBlob`: single-use per-CPU capture context sealing core
  faults with a BLAKE3 keystream and MAC; re-entrant nested faults degrade to metadata-only
  records with empty frames and empty private payloads.
- `LocalCrashStore`: holds local records, an isolated crash partition slot (`Slot B -> Slot A`
  fallback harvest before vault unlock), once-only deduplication set, and vault unlock state
  with an explicit `external_egress_bytes == 0` counter.

## Invariants

- Clearance isolation (`fos-644h7`): `Public` viewers never observe operator frames or private
  data; `Operator` viewers never observe private data; canary values in `private_payload` never
  appear in lower-clearance views or sealed ciphertext on disk.
- Zero external egress (`REL.06` acceptance): `external_egress_bytes == 0` across all capture,
  harvest, and query operations.
- Once-only fallback harvest (`fos-qzqix`): a sealed core-fault blob written on `Slot B` is
  harvested into local storage on fallback `Slot A` before vault unlock, cannot be harvested a
  second time (`AlreadyHarvested`), refuses unauthorized or locked reads (`VaultLocked`,
  `UnauthorizedReader`, `WrongVaultKey`), and fails closed on MAC tampering (`TamperedRecord`).
- Structural safety (`C1`): `#![forbid(unsafe_code)]` and zero external crates.

## Failures

- `CrashError::UnauthorizedReader`: reader clearance below `Operator` attempts to read a
  harvested core-fault record.
- `CrashError::VaultLocked` / `WrongVaultKey`: decryption attempted before vault unlock or with
  a mismatched vault key.
- `CrashError::TamperedRecord`: sealed blob MAC check fails on corrupted or modified bytes.
- `CrashError::AlreadyHarvested`: duplicate harvest or partition replay is rejected.

## Nerve interface

`fos crash list`, `fos crash show --clearance <tier>`, and `fos crash harvest` expose typed
Appendix D envelopes with clearance enforcement and redacted diagnostics. Local execution is
driven by `hosted-plane rel06 --profile <dir>`.

## Lab scenarios

- `fos-644h7`: crash a component carrying a private canary payload and verify `Public`,
  `Operator`, and `PrivateSecret` viewers receive strictly their authorized fields.
- `fos-qzqix`: seal a core fault on `Slot B` (plus a nested-fault metadata-only control),
  reboot into `Slot A`, harvest once before vault unlock, reject duplicate harvest and
  unauthorized readers, decrypt after unlock, and verify tampered ciphertext fails MAC check.

## Open questions

- Native QEMU core-fault partition harvesting across actual EFI reboot transitions remains
  staged behind `FRM.01` / `STA.08` boot-slot journal wiring (default: prove the exact sealed
  blob format, clearance tiers, nested-fault degradation, and once-only harvest state machine
  under `Hosted` first).
