# Secrets and credential broker (`SEC.05`)

## Scope

* **Work item:** `SEC.05` (`fos-phl4l`: `fos-o8t7`, `fos-pio9`, `fos-86nr`, `fos-p148`, `fos-dq7u`; `fos-k378y`)
* **Decision:** `DEC-56` (Credentials used on behalf of a zone never enter that zone's address space; operator unlock and broker credential custody are strictly separate roles; simulated composite sealing enforces release profile and rollback floor; all diagnostics and crash records scrub secret material)
* **First gate:** `G2`
* **Plan references:** [§22.7 Secrets](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#227-secrets), [§31.5 Crashes](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#315-crashes)
* **Principal:** `hosted-plane` secrets service (`crates/services/hosted-plane/src/secrets.rs`) anchored in `HostedWitness`.
* **Supported increment:**
  1. Role separation between operator unlock and broker custody (`fos-o8t7`): `OperatorUnlock` manages vault unlock, addition, rotation, revocation, and write-only metadata listing (never printing raw secret bytes); `BrokerClient` holds scoped `CredentialRef` capabilities and is refused raw secret bytes (`RawBytesForbiddenOutsideCustody`), permitted only its authorized custody operations (`SignRequest`, `MintShortLivedToken`, `InjectUpstreamHeader`). An explicit R3 `declassify_to_zone` escape hatch emits a distinct `UnbrokeredDisclosure` posture, Witness receipt, and tightened egress flag.
  2. Simulated composite sealing and release denial (`fos-pio9`): binds sealed vault release to both a reproducible release measurement profile and a host config digest plus minimum rollback floor. Allows vault unlock across signed updates and permitted rollbacks at or above the floor without re-sealing; keeps sealed credentials locked and reports `ReleaseProfileMismatch` or `RollbackBelowFloor` when the simulated release profile is altered or below floor even under a valid operator unlock.
  3. Operation- and session-bound broker signing (`fos-86nr`): checks destination, operation, remaining uses, active (non-revoked) secret version, and the session that sends the request on every custody request. The server knows that session from the connection's secret; no argument names it (`fos-zckc7.19`). A request from another session fails closed (`SessionBindingMismatch`) with zero credential exposure and a Witness denial record; rotation and revocation take effect immediately without restarting zones.
  4. Crash and operator redaction (`fos-p148`): wraps secret bytes in redacted `SecretBytes` (`<REDACTED:len=N>`), scrubs raw secrets and derived hex forms from crash records, diagnostics, error text, and operator listings (`NO_DUMP`), verifying a synthetic credential canary never escapes.
  5. Cold-restart custody (`fos-k378y`, `fos-phl4l.2`): with each add, rotation, revocation or disclosure to a zone the vault seals its credential state (every secret's version, revocation and complete material history) into `secrets-custody.sealed` beside its Witness log. The state is encrypted with ChaCha20-Poly1305 from `fos-kernel-crypto`. Its key is derived with BLAKE3 from the operator passphrase and a per-profile random salt, whose digest the first record of the vault commits to the Witness (`secret.custody_bind`). The additional data binds the state to the seal policy (release profile, rollback floor and host config digest) and to the Witness record of the change that made it. A new server process restores the state only during an authorized operator unlock, and only when it agrees exactly with the Witness. Credential references and grants are never restored: the operator issues new ones.
* **Exclusions:** Physical TPM 2.0 sealing (`DRV.09`), hardware `SEC.07` attestation, and bare-metal `STA.08` PCR integration (qualified at G3). The sealed custody state is a simulated seal. Its strength is the operator passphrase's: there is no key stretching and no hardware binding, and it is never hardware evidence.

## Objects and transitions

* **`SecretBytes`:** Opaque wrapper around raw credential bytes whose `Debug`/`Display` never expose plaintext.
* **`SimulatedSealPolicy` & `ObservedBootProfile`:** Composite seal requirement `(expected_release_profile, min_rollback_floor, host_config_digest)` checked against the live observed boot profile before releasing any sealed credential.
* **Sealed custody state (`fos-k378y`):** `secrets-custody.sealed`, a JSON envelope `(schema, salt, nonce, witness_seq, witness_head, ciphertext, tag)`. No raw or hex credential material appears outside the ciphertext.
* **Pending custody state (`fos-phl4l.2`):** `secrets-custody.pending`, the state after a change that is not finished. It has the format, key, additional data and permissions of the sealed state. A change of the vault is an add, a rotation, a revocation, a disclosure to a zone, or the record that binds the salt. It takes four steps, all under the profile lock:
  1. Make the Witness record of the change in memory, without writing it. The end of the log and the contents give its number and hash. Its field `change_id` holds 32 random bytes, so two attempts at the same change never have the same hash.
  2. Seal the new state against that record into the pending file. Sync the file, rename it into place and sync the directory.
  3. Append exactly this record and sync the log. **This makes the change real.**
  4. Rename the pending file over `secrets-custody.sealed` and sync the directory.

  The first change of a profile comes after another one: the record of the salt's digest, with an empty vault as its state. So the salt is on the disk before the log names it.

  A stop before the record is in the log leaves the old state, and a stop after that leaves the new one. An unlock reads the sealed file first. Only if that one is `stale` or `missing`, the same checks run on the pending file. If they pass, the unlock takes this state and does step 4. That is the one case that is finished and not refused. If the sealed file passes, the pending one means nothing and the next change replaces it.
* **`CredentialRef`:** Capability handle scoped to `(client_id, secret_id, adapter, destination, allowed_ops, bound_session_id, remaining_uses)`. `bound_session_id` is the number of the session that `client_id` has when the reference is issued. The reference is useless after that session ends, also to a new session of the same name.
* **`SecretsVault`:** Enforces `Locked -> Unlocked` via `OperatorUnlock`, immediate `rotate`/`revoke` without zone restart, brokered custody operations (`SignRequest`, `MintShortLivedToken`, `InjectUpstreamHeader`), explicit R3 `UnbrokeredDisclosure` accounting, and scrubbed `CrashRecord` emission.

## Invariants

* **FOS-INV-23:** Brokered credentials remain strictly within their named custody scope; no broker client receives raw secret bytes through any custody operation (`fos-o8t7`, `fos-86nr`).
* **FOS-INV-23:** Crash records, Witness audit entries, error messages, and operator surfaces never contain raw secret bytes or synthetic credential canaries (`fos-p148`).

## Failures

* **Broker requests raw bytes (`fos-o8t7`):** Refused (`RawBytesForbiddenOutsideCustody`) while authorized custody operation succeeds.
* **Altered simulated release profile or below-floor boot (`fos-pio9`):** Sealed credentials stay locked (`ReleaseProfileMismatch` / `RollbackBelowFloor`) even under a valid operator unlock.
* **Signature request from another session (`fos-86nr`, `fos-zckc7.19`):** Refused (`SessionBindingMismatch`), emitting zero credential bytes, recording a Witness denial and using up nothing.
* **Reference for a client without a session (`fos-zckc7.19`):** Refused (`SESSION_NOT_FOUND`) before a person is asked. The client gets its session with its first request.
* **The client's name passes to another session between the approval and its use (`fos-zckc7.19`):** Refused (`APPROVAL_EFFECT_MISMATCH`), because the approval names the session that the person saw.
* **Crash during secret handling (`fos-p148`):** Emits a sanitized crash record scrubbed of all secret canaries and derivatives.
* **Restore that does not match the Witness (`fos-k378y`):** The unlock is refused, the vault stays locked and a `secret.unlock_denied` record is written. The refusal is `WITNESS_ERROR` with one of these reasons:
  * `custody_unavailable:missing`: recorded credentials have no state.
  * `custody_unavailable:stale`: a change was recorded after the seal, so history was lost.
  * `custody_unavailable:mismatched`: another profile, release policy or passphrase, or tampered ciphertext.
  * `custody_unavailable:partial`: a damaged file.
  * `custody_unavailable:lost_history`: versions, materials or revocations disagree with the Witness.

  Workspace writes stay `CUSTODY_UNAVAILABLE` until a restore succeeds. For `missing` and `stale`, no pending file can finish the last recorded change. An older pending file, one of another profile, one of an attempt that was never recorded and one that is cut short are all refused in this way. If the pending file names that change and its ciphertext does not open, the reason is `mismatched`.
* **Stop in the middle of a change (`fos-phl4l.2`):** The next unlock gives the complete old or the complete new state, as the log says. Nothing else is lost. An unlock needs a log whose end is certain. If the log cannot be synced, the unlock is refused and both files stay as they are. Otherwise a power cut could keep the new file and lose its record.
* **A step of a change fails in a running server (`fos-phl4l.2`):**
  * Before the record: the call fails, the old state stays, and the call can be repeated. The first credential of a profile comes after the record of the salt. If only the salt was recorded, `wrote` is still `none`, because there is no credential. An approval of the call stays used up, and the repetition needs another one.
  * While the record is written: if the log can be cut back, nothing happened. If not, the record may be there. The call then fails with `OUTCOME_UNKNOWN`, `wrote` is `unknown`, and an approval of it stays used up. No log keeps the name of an add or a rotation, so `fix` does not name `fos op status`. It names `fos doctor`, which says whether the end of the log is certain, and `fos secret list`. The log takes no record, so every change of the vault and every use of a credential is refused, because the credential may be revoked already. Each following request without `dry_run` tries again to cut the line off. Once that works, the change did not happen.
  * After the record: the call succeeds and the new state applies at once. A credential that was revoked is not used again. The following requests without `dry_run` repeat step 4. Until it works, the vault takes no other change, and `plane.doctor` names `secrets-custody.sealed` and the reason. Workspace writes do not wait for it, because the open vault has all that the log says.
* **Profile from before `fos-phl4l.2`:** It opens. The format of the file is the same, and a record without `change_id` stays valid. A profile that an older version left between the record and the file has no pending file, so it stays refused.

## Nerve interface

* **Callers:** `hosted-plane sec05`, `fos secret add | rotate | revoke | list`, and `scripts/test_sec05_e2e.py`.
* **Input** (`fos-zckc7.21`): a secret that a person or a program gives to a command comes on standard input (a pipe or `<`), or `fos` asks for it at the terminal and shows none of it. It is never a word of the command, because every process of the computer can read those. A command with one among its words is refused with exit code 2 before it sends anything, and the refusal does not repeat the word. A secret is one line of at most 64 KiB without control characters. The terminal gets its settings back also after Ctrl-C, and when another process ends `fos` with a signal. Nerve calls the type of such a parameter `SecretText` ([nerve.md](nerve.md)). `secret.unlock`, `secret.add`, `secret.rotate`, `crash.seal-core`, `crash.unlock-vault`, `crash.open-harvest`, `service.check-auth` and `identity.password-login` take one. A command that may need more than one secret takes each from a file that an option names: `--session-mac-file` and `--approval-token-file` of `nervec fos`, `--session-mac-file` and `--session-secret-file` of `nervec approve-challenge` and `--session-secret-file` of `nervec hosted-sample`. `/dev/stdin` is such a file.
* **Passphrase:** `hosted-plane workspace-serve` reads it from `FOS_VAULT_PASSPHRASE` when it starts. There is no default. Without one, every unlock is refused with `PASSPHRASE_NOT_SET` and the vault stays locked.
* **Approval:** over a socket, `secret.unlock`, `secret.add`, `secret.rotate`, `secret.revoke` and `secret.issue-ref` need the approval of a person ([approvals.md](approvals.md)). Every session may call `secret.list`: it shows names, versions and a digest of both, and nothing that depends on a value.
* **Repetition** (`fos-3uuir`): `secret.rotate` replaces only the version named in `expected_version` and otherwise returns `SECRET_VERSION_CONFLICT`, so a repeated call replaces nothing. `fos secret rotate` takes the current version unless `--expected-version` names one. `secret.sign` uses its reference up by one with every call, also a repeated one, because the log keeps no signature.
* **Session** (`fos-zckc7.19`): `secret.issue-ref` and `secret.sign` take no session as an argument. Their replies name it in `session_id`. Every agent can read a reference and its session's number in the log, so neither one is a proof.
* **Operations:** `secret.unlock`, `secret.add`, `secret.rotate`, `secret.revoke`, `secret.list`, `secret.broker_sign`, `secret.broker_mint`, `secret.broker_inject`, `secret.declassify`.

## Lab scenarios

1. `fos_o8t7_operator_unlock_and_broker_custody_separation`: Unlocks vault under operator profile, denies raw bytes to a broker client, permits its authorized custody operation, verifies write-only metadata listing, and checks distinct `UnbrokeredDisclosure` posture on explicit R3 declassification.
2. `fos_pio9_simulated_seal_update_rollback_and_profile_mismatch`: Opens vault across a signed update and permitted rollback without re-sealing; alters simulated release profile and drops below floor under valid operator unlock, proving sealed credentials stay unavailable with explicit mismatch diagnosis.
3. `fos_86nr_session_bound_signing_rotation_and_revocation`: Executes an authorized bound signature, refuses an otherwise identical request with a changed session binding, and verifies live rotation and revocation take effect without restarting zones. Over the bus, `fos_zckc7_19_a_reference_works_for_the_session_that_got_it` refuses a client without a session, another agent, a new session of the same name, a request without a session, an approval for an earlier session, and every reference after a restart. Seeded defect: compare a session that the caller names.
4. `fos_p148_crash_and_operator_redaction_zero_canary_leak`: Triggers a crash while handling a synthetic credential canary and proves zero canary occurrences across crash records, diagnostics, Witness log, and operator output.
5. `fos_k378y_cold_restart_restores_sealed_custody_and_fails_closed` (`tests/sec05.rs`): A first `hosted-plane workspace-serve` process registers random material, rotates it, revokes a second secret and issues a reference, then is killed. A second process on the same profile behaves as follows:
   * It refuses workspace edits as `CUSTODY_UNAVAILABLE` before an authorized unlock, after a wrong passphrase, and after each bad recovery (a stale lost-history snapshot, tampered ciphertext, a truncated file, a missing file).
   * After the authorized unlock, it restores versions 2 and 1 and the revocation.
   * It refuses old, current and hex-encoded protected content, refuses the old reference, keeps the revoked secret revoked and rotates the live one to version 3.
   * It accepts and charges an unrelated leased edit exactly once.

   No raw or hex material appears in any profile or workspace file. Seeded defects make the test fail: no restore, lost history (with and without the Witness cross-check), no stale check, dropped revocation, and missing state treated as a fresh profile.
6. A change of the vault that is stopped in the middle (`fos-phl4l.2`):
   * `fos_phl4l_2_a_stop_at_any_point_leaves_the_old_or_the_new_state` (`src/secrets.rs`): Adds the first credential, adds another, rotates, discloses and revokes. Before each step on the disk it notes everything that a kill or a power cut there can leave, with torn lines. From each of these states it unlocks the vault, and stops that unlock at each of its steps too. Each time the vault holds the old state, or the new one if the log has the record.
   * `fos_phl4l_2_only_the_file_of_the_last_change_opens`: Takes ten files and puts each of them in the place of the sealed file and of the pending file, with ten logs, in every way. The files are of each change from the salt to the last one, of another profile, of an abandoned attempt, damaged, cut short, empty or missing. The logs end before, in and after the record of each change.
   * `fos_phl4l_2_a_failed_step_of_an_unlock_loses_nothing`: Each step of an unlock that finishes a change fails once.
   * `fos_phl4l_2_a_failed_step_keeps_the_old_state_or_is_done_later`, `fos_phl4l_2_a_change_that_may_be_recorded_stops_the_vault`, `fos_phl4l_2_a_workspace_does_not_wait_for_the_file` and, over the bus, `fos_phl4l_2_the_server_finishes_a_change_of_its_vault`: One step on the disk fails and the server goes on.
   * `fos_phl4l_2_a_profile_from_before_opens`: Opens a profile that the version before wrote.
   * `scripts/test_sec05_e2e.py`: Kills a served plane at each step of each change that the bus offers, and in the unlock that finishes one. The files say where the kill hit. The next server has to list what the log says, know the first value and the last two that the vault took, and refuse a revoked credential.

## Open questions

* **OQ-68 (owner: security lead):** Whether non-rewritable SSH remotes remain denied in the default agent template until G3. Safe default: HTTPS mediation with broker custody is mandatory in default templates; opaque agent signing is disabled by default.
* **VM key provisioning without virtual TPM (owner: project owner):** Safe default: operator-supplied unlock passphrase at each boot, including trial boots.
