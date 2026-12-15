# Secrets and credential broker (`SEC.05`)

## Scope

* **Work item:** `SEC.05` (`fos-phl4l`: `fos-o8t7`, `fos-pio9`, `fos-86nr`, `fos-p148`, `fos-dq7u`)
* **Decision:** `DEC-19` (Credentials used on behalf of a zone never enter that zone's address space; operator unlock and broker credential custody are strictly separate roles; simulated composite sealing enforces release profile and rollback floor; all diagnostics and crash records scrub secret material)
* **First gate:** `G2`
* **Plan references:** [§22.7 Secrets](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#227-secrets), [§31.5 Crashes](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#315-crashes)
* **Principal:** `hosted-plane` secrets service (`crates/services/hosted-plane/src/secrets.rs`) anchored in `HostedWitness`.
* **Supported increment:**
  1. Role separation between operator unlock and broker custody (`fos-o8t7`): `OperatorUnlock` manages vault unlock, addition, rotation, revocation, and write-only metadata listing (never printing raw secret bytes); `BrokerClient` holds scoped `CredentialRef` capabilities and is refused raw secret bytes (`RawBytesForbiddenOutsideCustody`), permitted only its authorized custody operations (`SignRequest`, `MintShortLivedToken`, `InjectUpstreamHeader`). An explicit R3 `declassify_to_zone` escape hatch emits a distinct `UnbrokeredDisclosure` posture, Witness receipt, and tightened egress flag.
  2. Simulated composite sealing and release denial (`fos-pio9`): binds sealed vault release to both a reproducible release measurement profile and a host config digest plus minimum rollback floor. Allows vault unlock across signed updates and permitted rollbacks at or above the floor without re-sealing; keeps sealed credentials locked and reports `ReleaseProfileMismatch` or `RollbackBelowFloor` when the simulated release profile is altered or below floor even under a valid operator unlock.
  3. Operation- and session-bound broker signing (`fos-86nr`): checks destination, operation, remaining uses, active (non-revoked) secret version, and exact `session_binding` on every custody request. A changed session binding fails closed (`SessionBindingMismatch`) with zero credential exposure and a Witness denial record; rotation and revocation take effect immediately without restarting zones.
  4. Crash and operator redaction (`fos-p148`): wraps secret bytes in redacted `SecretBytes` (`<REDACTED:len=N>`), scrubs raw secrets and derived hex forms from crash records, diagnostics, error text, and operator listings (`NO_DUMP`), verifying a synthetic credential canary never escapes.
* **Exclusions:** Physical TPM 2.0 sealing (`DRV.09`), hardware `SEC.07` attestation, and bare-metal `STA.08` PCR integration (qualified at G3).

## Objects and transitions

* **`SecretBytes`:** Opaque wrapper around raw credential bytes whose `Debug`/`Display` never expose plaintext.
* **`SimulatedSealPolicy` & `ObservedBootProfile`:** Composite seal requirement `(expected_release_profile, min_rollback_floor, host_config_digest)` checked against the live observed boot profile before releasing any sealed credential.
* **`CredentialRef`:** Capability handle scoped to `(client_id, secret_id, adapter, destination, allowed_ops, bound_session_id, remaining_uses)`.
* **`SecretsVault`:** Enforces `Locked -> Unlocked` via `OperatorUnlock`, immediate `rotate`/`revoke` without zone restart, brokered custody operations (`SignRequest`, `MintShortLivedToken`, `InjectUpstreamHeader`), explicit R3 `UnbrokeredDisclosure` accounting, and scrubbed `CrashRecord` emission.

## Invariants

* **FOS-INV-13:** Brokered credentials remain strictly within their named custody scope; no broker client receives raw secret bytes through any custody operation (`fos-o8t7`, `fos-86nr`).
* **FOS-INV-23:** Crash records, Witness audit entries, error messages, and operator surfaces never contain raw secret bytes or synthetic credential canaries (`fos-p148`).

## Failures

* **Broker requests raw bytes (`fos-o8t7`):** Refused (`RawBytesForbiddenOutsideCustody`) while authorized custody operation succeeds.
* **Altered simulated release profile or below-floor boot (`fos-pio9`):** Sealed credentials stay locked (`ReleaseProfileMismatch` / `RollbackBelowFloor`) even under a valid operator unlock.
* **Changed session binding on signature request (`fos-86nr`):** Refused (`SessionBindingMismatch`), emitting zero credential bytes and recording a Witness denial.
* **Crash during secret handling (`fos-p148`):** Emits a sanitized crash record scrubbed of all secret canaries and derivatives.

## Nerve interface

* **Callers:** `hosted-plane sec05`, `fos secret add | rotate | revoke | list`, and `scripts/test_sec05_e2e.py`.
* **Operations:** `secret.unlock`, `secret.add`, `secret.rotate`, `secret.revoke`, `secret.list`, `secret.broker_sign`, `secret.broker_mint`, `secret.broker_inject`, `secret.declassify`.

## Lab scenarios

1. `fos_o8t7_operator_unlock_and_broker_custody_separation`: Unlocks vault under operator profile, denies raw bytes to a broker client, permits its authorized custody operation, verifies write-only metadata listing, and checks distinct `UnbrokeredDisclosure` posture on explicit R3 declassification.
2. `fos_pio9_simulated_seal_update_rollback_and_profile_mismatch`: Opens vault across a signed update and permitted rollback without re-sealing; alters simulated release profile and drops below floor under valid operator unlock, proving sealed credentials stay unavailable with explicit mismatch diagnosis.
3. `fos_86nr_session_bound_signing_rotation_and_revocation`: Executes an authorized bound signature, refuses an otherwise identical request with a changed session binding, and verifies live rotation and revocation take effect without restarting zones.
4. `fos_p148_crash_and_operator_redaction_zero_canary_leak`: Triggers a crash while handling a synthetic credential canary and proves zero canary occurrences across crash records, diagnostics, Witness log, and operator output.

## Open questions

* **OQ-68 (owner: security lead):** Whether non-rewritable SSH remotes remain denied in the default agent template until G3. Safe default: HTTPS mediation with broker custody is mandatory in default templates; opaque agent signing is disabled by default.
* **VM key provisioning without virtual TPM (owner: project owner):** Safe default: operator-supplied unlock passphrase at each boot, including trial boots.
