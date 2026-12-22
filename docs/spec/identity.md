# Identity and authentication (`SEC.08`)

## Scope

* **Work item:** `SEC.08` (`fos-tlkc3`: `fos-nffg`, `fos-6165`, `fos-84jd`)
* **Decision:** none of its own; plan §22.10 governs (`DEC-69`; principals are kernel/system objects of four kinds—human, agent, service, host—authenticated strictly against the Witness-backed authoritative identity owner rather than Atlas projections; recovery keys are local-console-only; every declared model identity carries an explicit epistemic tag)
* **First gate:** `G2`
* **Plan references:** [§22.10 Identity and authentication](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2210-identity-and-authentication)
* **Principal:** `hosted-plane` authoritative identity service (`crates/services/hosted-plane/src/identity.rs`) anchored in `HostedWitness`.
* **Supported increment:**
  1. Authoritative authentication and revocation (`fos-nffg`): SSH-key-only human login checked directly against the Witness-backed `IdentityAuthority`, never an Atlas projection. Presenting a revoked key while a lagging Atlas cache still lists it active fails closed (`KeyRevokedAuthoritatively`). Remote password authentication is refused (`RemotePasswordAuthForbidden`). When the authoritative owner is unavailable or its Witness chain cannot be replayed cleanly, every auth/approval/bind call fails closed (`AuthorityUnavailable`, `§13.9`) even if Atlas lists keys active.
  2. Single-use first-authority enrollment & Witness-first durability (`§22.10`): binds host challenge, measured image, distinct login/approval/offline-recovery keys (distinct IDs and public-key fingerprints), and enrollment ID in Witness BEFORE mutating in-memory state; cold restart replays `witness.log` deterministically, preserving consumed enrollments, revocations, `auth_epoch`, and active sessions; refuses enrollment replay before and after restart, refuses a login key granting itself approval authority, refuses an approval key authenticating interactive login (`KeyRoleForbidden`), and refuses console-recovery keys delegating agent keys.
  3. Transitive delegated revocation & local-console-only recovery keys (`fos-6165`): revoking a delegated key before session binding refuses subsequent session creation (`DelegatedKeyRevokedBeforeBind`), and revoking an ancestor delegator transitively revokes every descendant delegated key and invalidates active sessions on `verify_session_active`; offering a console-only emergency recovery key over remote network transport fails closed (`ConsoleRecoveryKeyForbiddenRemotely`) while succeeding only over `LocalConsole` with exact current `auth_epoch`.
  4. Attribution completeness (`FOS-INV-19`) and mandatory epistemic tagging (`fos-nffg`): every authenticated session and action produces a complete `AttributionRecord` naming principal, delegator chain, key ID, auth epoch, and Witness anchor; every interface returning an agent's model identity separates `declared` from `requested-at-broker` and `verified-local-artifact` with mandatory epistemic tags verified by an independent contract checker (`assert_no_untagged_declared_model`, which also rejects untagged broker/artifact sub-objects and stray top-level model leaks).
* **Exclusions:** Live SSH daemon wire framing and kernel `Cx` principal handle binding (handled by `NUC.13` / `NET.08`).

## Objects and transitions

* **`PrincipalKind`:** `Human | Agent | Service | Host`.
* **`EnrolledKey`:** `{ key_id, principal_id, role: Login | Approval | ConsoleRecovery | DelegatedAgent, revoked, epoch }`.
* **`IdentityAuthority`:** Owns single-use first-authority enrollment, authoritative Witness-backed key/revocation state, delegated session minting, and complete attribution records.
* **`StaleAtlasIdentityCache`:** Deliberately lagging read projection used in tests to prove authentication never consults Atlas.
* **`ModelIdentityView`:** Separates `declared` (tagged `"declared"`), `requested_at_broker` (tagged `"requested-at-broker"`), and `local_verified_digest` (tagged `"verified-local-artifact"`).

## Invariants

* **FOS-INV-19:** Attribution completeness: every authenticated session and action carries an unambiguous principal ID, delegator chain, key ID, authoritative epoch, and Witness anchor; no self-chosen display name or lagging Atlas view can forge identity (`fos-nffg`, `fos-6165`).
* **FOS-INV-15:** Atlas projections remain derived read views and are never consulted as authoritative authentication or revocation state (`fos-nffg`).

## Failures

* **Revoked key presented while Atlas shows active (`fos-nffg`):** Fails closed (`KeyRevokedAuthoritatively`) with Witness denial record.
* **Delegated key revoked before session binding (`fos-6165`):** Fails closed (`DelegatedKeyRevokedBeforeBind`) with zero session created.
* **Console recovery key offered remotely (`fos-6165`):** Fails closed (`ConsoleRecoveryKeyForbiddenRemotely`) over remote transport; permitted only on `LocalConsole` with matching epoch.
* **Untagged declared model in response payload:** Rejected by `assert_no_untagged_declared_model` contract check.
* **Login key attempting self-approval or enrollment replay:** Fails closed (`SelfApprovalForbidden`, `EnrollmentAlreadyConsumed`).

## Nerve interface

* **Callers:** `hosted-plane sec08`, `fos session`, `fos audit`, and `scripts/test_sec08_e2e.py`.
* **Operations:** `identity.enroll`, `identity.authenticate`, `identity.revoke_key`, `identity.bind_delegated_session`, `identity.describe_principal`.

## Lab scenarios

1. `fos_nffg_authoritative_revocation_over_stale_atlas_and_epistemic_tags`: Revokes a key in the authoritative Witness-backed store while leaving a stale Atlas projection showing it active; proves login is refused, verifies no remote password login is accepted, and asserts every declared model response carries its mandatory epistemic tag (with negative control rejecting an untagged payload).
2. `fos_6165_revoked_delegation_remote_recovery_refusal_and_attribution_oracle`: Revokes a delegated key before session binding (rejected), offers a console-only recovery key over remote network (rejected) vs local console (admitted under epoch check), blocks login-key self-approval and enrollment replay, and validates the `FOS-INV-19` attribution-completeness oracle on every emitted record.

## Open questions

* **Local console authentication factor at v1.0 (owner: project owner):** Whether local console login requires passphrase, hardware key, or both (`§22.10`). Safe default: enrolled hardware/public key with epoch-checked local console presence; zero password auth over network.
