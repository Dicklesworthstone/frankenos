# Local Crash Reporting Specification (`REL.06`)

## Scope

- Work item: `REL.06` (`fos-se6vq`: `fos-644h7`, `fos-qzqix`, `fos-9ocx0`)
- Decision: `DEC-27` (local-only diagnostics; zero external telemetry egress)
- First gate: `G2` (`plan §30`)

This specification defines local-only service, component, and core-fault crash capture,
clearance-scoped projection (`Public`, `Operator`, `PrivateSecret`), single-use per-CPU sealed
core-fault recording, and once-only fallback-boot harvesting (`crates/services/hosted-plane/src/crash.rs`).

## Objects and transitions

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
