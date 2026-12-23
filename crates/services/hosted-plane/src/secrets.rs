//! `SEC.05 G2` (`fos-phl4l`: `fos-o8t7`, `fos-pio9`, `fos-86nr`, `fos-p148`, `fos-dq7u`):
//! Secrets service and credential broker with operator-unlock vs broker-custody
//! role separation, simulated composite TPM seal enforcement across updates and
//! rollbacks, operation- and session-bound broker signing/minting/injection,
//! live rotation/revocation without zone restart, and `NO_DUMP` crash/operator
//! redaction (`§22.7`, `§31.5`, `FOS-INV-13`, `FOS-INV-23`).
//!
//! Credential state survives a cold restart only as ciphertext beside the
//! vault's Witness log, and only an authorized operator unlock restores it
//! (`fos-k378y`). The key comes from the operator passphrase and a per-profile
//! salt. That is a simulated seal, never hardware evidence.

#![forbid(unsafe_code)]

use crate::durable;
use crate::json::{JsonValue, parse_json};
use crate::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord};
use depotd::blake3_hex;
use fos_kernel_crypto::sha256::{ct_eq, wipe_bytes};
use fos_kernel_crypto::{blake3 as kdf, chacha20poly1305 as aead};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

/// The sealed credential state, beside the vault's Witness log (`fos-k378y`).
const CUSTODY_FILE: &str = "secrets-custody.sealed";
const CUSTODY_KDF_CONTEXT: &str = "FrankenOS hosted-plane SEC.05 sealed custody v1";
/// Witness method that commits the profile's custody salt before the first seal.
const CUSTODY_BIND: &str = "secret.custody_bind";

/// Key for the sealed state. Exists only while some unlock in this process
/// either restored the state or found a profile that never held a credential.
struct CustodyKey {
    salt: [u8; 32],
    key: [u8; aead::KEY_LEN],
    bound: bool,
}

fn scrub_bytes(buf: &mut [u8]) {
    wipe_bytes(buf);
}

impl Drop for CustodyKey {
    fn drop(&mut self) {
        scrub_bytes(&mut self.key);
        scrub_bytes(&mut self.salt);
    }
}

/// Opaque credential byte wrapper that NEVER exposes plaintext through `Debug`
/// or `Display` (`FOS-INV-13`, `FOS-INV-23`) and scrubs its buffer on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

impl Drop for SecretBytes {
    fn drop(&mut self) {
        scrub_bytes(&mut self.0);
    }
}

impl SecretBytes {
    pub fn new(raw: Vec<u8>) -> Self {
        Self(raw)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<REDACTED:len={}>", self.0.len())
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<REDACTED:len={}>", self.0.len())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultRole {
    OperatorUnlock { operator_id: String },
    BrokerClient { client_id: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CustodyOp {
    SignRequest,
    MintShortLivedToken,
    InjectUpstreamHeader,
}

impl CustodyOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignRequest => "sign_request",
            Self::MintShortLivedToken => "mint_token",
            Self::InjectUpstreamHeader => "inject_upstream_header",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulatedSealPolicy {
    pub expected_release_profile: String,
    pub min_rollback_floor: u64,
    pub host_config_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedBootProfile {
    pub release_profile: String,
    pub rollback_counter: u64,
    pub host_config_digest: String,
    pub release_signed: bool,
}

#[derive(Clone, Debug)]
struct SecretEntry {
    secret_id: String,
    version: u64,
    revoked: bool,
    material: SecretBytes,
    all_historical_materials: Vec<SecretBytes>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretMetadataView {
    pub secret_id: String,
    pub version: u64,
    pub revoked: bool,
    pub fingerprint_prefix: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRef {
    pub ref_id: String,
    pub client_id: String,
    pub secret_id: String,
    pub adapter: String,
    pub allowed_destination: String,
    pub allowed_ops: BTreeSet<CustodyOp>,
    /// The number of the only session that can use it.
    pub bound_session_id: String,
    pub remaining_uses: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerSignRequest {
    pub ref_id: String,
    pub client_id: String,
    /// The session that sent the request, as the server knows it. An argument of the
    /// caller must never end up here (`fos-zckc7.19`).
    pub session_binding: String,
    pub destination: String,
    pub payload_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerSignatureReceipt {
    pub secret_id: String,
    pub secret_version: u64,
    pub destination: String,
    pub session_binding: String,
    pub signature_hex: String,
    pub posture: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbrokeredDisclosureReceipt {
    pub secret_id: String,
    pub zone_id: String,
    pub posture: String,
    pub egress_tightened: bool,
    pub disclosed_len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedCrashRecord {
    pub incident_id: String,
    pub sanitized_summary: String,
    pub redacted_matches: usize,
    pub no_dump_enforced: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretError {
    VaultLocked,
    OperatorRoleRequired,
    BrokerRoleRequired,
    InvalidOperatorPassphrase,
    PassphraseNotSet,
    ReleaseProfileMismatch { expected: String, observed: String },
    HostConfigDigestMismatch { expected: String, observed: String },
    UnsignedReleaseRefused,
    RollbackBelowFloor { observed: u64, floor: u64 },
    RawBytesForbiddenOutsideCustody,
    UnknownSecret(String),
    SecretRevoked(String),
    VersionConflict { expected: u64, current: u64 },
    UnknownCredentialRef(String),
    ClientIdentityMismatch,
    OperationNotAuthorized(CustodyOp),
    DestinationNotAuthorized { expected: String, observed: String },
    SessionBindingMismatch { expected: String, observed: String },
    CredentialRefExhausted(String),
    UpstreamRedirectOrEchoForbidden,
    Witness(String),
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DestinationNotAuthorized { .. } => {
                write!(f, "destination not authorized for credential reference")
            }
            Self::SessionBindingMismatch { .. } => {
                write!(f, "session binding mismatch for credential reference")
            }
            Self::VersionConflict { expected, current } => write!(
                f,
                "the secret has version {current} and not {expected}. Nothing was replaced"
            ),
            Self::PassphraseNotSet => f.write_str(
                "nobody gave this server a passphrase for its vault. Start it with one in FOS_VAULT_PASSPHRASE",
            ),
            other => write!(f, "{other:?}"),
        }
    }
}

pub struct SecretsVault {
    /// Without one the vault stays locked.
    operator_passphrase_digest: Option<String>,
    seal_policy: SimulatedSealPolicy,
    observed_boot: ObservedBootProfile,
    unlocked_by: Option<String>,
    sealed_available: bool,
    seal_denial_reason: Option<SecretError>,
    secrets: BTreeMap<String, SecretEntry>,
    refs: BTreeMap<String, CredentialRef>,
    tightened_egress_zones: BTreeSet<String>,
    witness: HostedWitness,
    next_audit_seq: u64,
    custody: Option<CustodyKey>,
    custody_cache: Result<CachedWitnessCustody, &'static str>,
}

impl SecretsVault {
    pub fn open(
        witness: HostedWitness,
        operator_passphrase: Option<&str>,
        seal_policy: SimulatedSealPolicy,
        initial_boot: ObservedBootProfile,
    ) -> Self {
        let next_audit_seq = witness.head_seq().saturating_add(1);
        let mut custody_cache = CachedWitnessCustody::default();
        let custody_cache = custody_cache
            .apply_all(witness.records())
            .map(|()| custody_cache);
        Self {
            operator_passphrase_digest: operator_passphrase.map(|p| blake3_hex(p.as_bytes())),
            seal_policy,
            observed_boot: initial_boot,
            unlocked_by: None,
            sealed_available: false,
            seal_denial_reason: None,
            secrets: BTreeMap::new(),
            refs: BTreeMap::new(),
            tightened_egress_zones: BTreeSet::new(),
            witness,
            next_audit_seq,
            custody: None,
            custody_cache,
        }
    }

    pub(crate) fn witness(&self) -> &HostedWitness {
        &self.witness
    }

    pub(crate) fn witness_mut(&mut self) -> &mut HostedWitness {
        &mut self.witness
    }

    fn record_audit_raw(
        &mut self,
        actor: &str,
        method: &str,
        summary: &str,
    ) -> Result<(), SecretError> {
        let op_id = format!("sec05-{}", self.next_audit_seq);
        let payload = JsonValue::obj(vec![
            ("actor", JsonValue::str_val(actor)),
            ("method", JsonValue::str_val(method)),
            ("summary", JsonValue::str_val(summary)),
        ]);
        self.witness
            .append(&op_id, actor, WitnessKind::OpCommit, payload)
            .map_err(|e| SecretError::Witness(e.to_string()))?;
        if let Ok(cache) = &mut self.custody_cache
            && let Some(tail) = self.witness.records().get(cache.applied_seq as usize..)
            && let Err(e) = cache.apply_all(tail)
        {
            self.custody_cache = Err(e);
        }
        // A number that no record has stays free. Otherwise the numbers get ahead of
        // the length of the log, and the next start gives one of them out again.
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        Ok(())
    }

    fn record_audit(
        &mut self,
        actor: &str,
        method: &str,
        summary: &str,
    ) -> Result<(), SecretError> {
        let safe_summary = self.scrub_text(summary).0;
        self.record_audit_raw(actor, method, &safe_summary)
    }

    /// The caller refuses in any case. The log counts a record that it cannot take.
    fn record_refusal(&mut self, actor: &str, method: &str, summary: &str) {
        let op_id = format!("sec05-{}", self.next_audit_seq);
        let payload = JsonValue::obj(vec![
            ("actor", JsonValue::str_val(actor)),
            ("method", JsonValue::str_val(method)),
            ("summary", JsonValue::str_val(self.scrub_text(summary).0)),
        ]);
        if self.witness.append_refusal(&op_id, actor, payload) {
            self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        }
    }

    fn validate_actor(actor: &str) -> Result<(), SecretError> {
        if actor.is_empty() || actor.contains('\0') {
            return Err(SecretError::Witness("invalid_actor".into()));
        }
        Ok(())
    }

    fn validate_secret_id(secret_id: &str) -> Result<(), SecretError> {
        if secret_id.is_empty()
            || secret_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == ':')
        {
            return Err(SecretError::Witness("invalid_secret_id".into()));
        }
        Ok(())
    }

    fn validate_zone_id(zone_id: &str) -> Result<(), SecretError> {
        if zone_id.is_empty()
            || zone_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == ':')
        {
            return Err(SecretError::Witness("invalid_zone_id".into()));
        }
        Ok(())
    }

    fn evaluate_seal(&self) -> Result<(), SecretError> {
        if !self.observed_boot.release_signed {
            return Err(SecretError::UnsignedReleaseRefused);
        }
        if self.observed_boot.release_profile != self.seal_policy.expected_release_profile {
            return Err(SecretError::ReleaseProfileMismatch {
                expected: self.seal_policy.expected_release_profile.clone(),
                observed: self.observed_boot.release_profile.clone(),
            });
        }
        if self.observed_boot.host_config_digest != self.seal_policy.host_config_digest {
            return Err(SecretError::HostConfigDigestMismatch {
                expected: self.seal_policy.host_config_digest.clone(),
                observed: self.observed_boot.host_config_digest.clone(),
            });
        }
        if self.observed_boot.rollback_counter < self.seal_policy.min_rollback_floor {
            return Err(SecretError::RollbackBelowFloor {
                observed: self.observed_boot.rollback_counter,
                floor: self.seal_policy.min_rollback_floor,
            });
        }
        Ok(())
    }

    /// Simulate rebooting into a new signed update, permitted rollback, or
    /// altered release profile (`fos-pio9`). Never requires re-sealing when the
    /// boot profile satisfies the composite seal policy!
    pub fn set_observed_boot_profile(&mut self, boot: ObservedBootProfile) {
        self.observed_boot = boot;
        self.unlocked_by = None;
        self.sealed_available = false;
        self.seal_denial_reason = None;
        self.custody = None;
        // Drop and zeroize in-memory secret material and ephemeral credential refs across reboot.
        self.secrets.clear();
        self.refs.clear();
        self.tightened_egress_zones.clear();
    }

    /// Operator unlock (`fos-o8t7`, `fos-pio9`): validates operator role and
    /// passphrase, then evaluates the simulated composite seal policy. Even with
    /// a valid operator unlock, an altered release profile or below-floor image
    /// keeps sealed credentials unavailable and reports the exact mismatch!
    pub fn unlock_vault(&mut self, role: &VaultRole, passphrase: &str) -> Result<(), SecretError> {
        let VaultRole::OperatorUnlock { operator_id } = role else {
            return Err(SecretError::OperatorRoleRequired);
        };
        Self::validate_actor(operator_id)?;
        let Some(expected) = &self.operator_passphrase_digest else {
            return Err(SecretError::PassphraseNotSet);
        };
        if !ct_eq_str(&blake3_hex(passphrase.as_bytes()), expected) {
            return Err(SecretError::InvalidOperatorPassphrase);
        }
        match self.evaluate_seal() {
            Ok(()) => {
                let restored = match self.prepare_restore_custody(passphrase) {
                    Ok(restored) => restored,
                    Err(reason) => {
                        self.unlocked_by = None;
                        self.sealed_available = false;
                        self.record_refusal(
                            operator_id,
                            "secret.unlock_denied",
                            &format!("custody_unavailable:{reason}"),
                        );
                        return Err(SecretError::Witness(format!(
                            "custody_unavailable:{reason}"
                        )));
                    }
                };
                self.record_audit(
                    operator_id,
                    "secret.unlock",
                    "vault_unlocked_composite_seal_ok",
                )?;
                if let Some((secrets, zones, custody)) = restored {
                    self.secrets = secrets;
                    self.tightened_egress_zones = zones;
                    self.custody = Some(custody);
                }
                self.unlocked_by = Some(operator_id.clone());
                self.sealed_available = true;
                self.seal_denial_reason = None;
                Ok(())
            }
            Err(err) => {
                self.record_refusal(
                    operator_id,
                    "secret.unlock_denied",
                    &format!("seal_mismatch:{err:?}"),
                );
                self.unlocked_by = Some(operator_id.clone());
                self.sealed_available = false;
                self.seal_denial_reason = Some(err.clone());
                Err(err)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.require_unlocked_and_unsealed().is_ok()
    }

    fn require_unlocked_and_unsealed(&self) -> Result<(), SecretError> {
        if self.unlocked_by.is_none() {
            return Err(SecretError::VaultLocked);
        }
        if !self.sealed_available {
            return Err(self
                .seal_denial_reason
                .clone()
                .unwrap_or(SecretError::VaultLocked));
        }
        Ok(())
    }

    pub fn add_secret(
        &mut self,
        role: &VaultRole,
        secret_id: &str,
        raw_bytes: Vec<u8>,
    ) -> Result<u64, SecretError> {
        let VaultRole::OperatorUnlock { operator_id } = role else {
            return Err(SecretError::OperatorRoleRequired);
        };
        Self::validate_actor(operator_id)?;
        self.require_unlocked_and_unsealed()?;
        Self::validate_secret_id(secret_id)?;
        let new_ver = if let Some(existing) = self.secrets.get(secret_id) {
            if existing.revoked {
                return Err(SecretError::SecretRevoked(secret_id.to_string()));
            }
            existing
                .version
                .checked_add(1)
                .ok_or_else(|| SecretError::Witness("version_overflow".into()))?
        } else {
            1
        };
        self.ensure_custody_bound(operator_id)?;
        let mut next_secrets = self.secrets.clone();
        let sb = SecretBytes::new(raw_bytes);
        if let Some(existing) = next_secrets.get_mut(secret_id) {
            existing.version = new_ver;
            existing.material = sb.clone();
            existing.all_historical_materials.push(sb);
        } else {
            next_secrets.insert(
                secret_id.to_string(),
                SecretEntry {
                    secret_id: secret_id.to_string(),
                    version: 1,
                    revoked: false,
                    material: sb.clone(),
                    all_historical_materials: vec![sb],
                },
            );
        }
        self.record_audit_raw(
            operator_id,
            "secret.add",
            &format!("added:{secret_id}:v{new_ver}"),
        )?;
        if let Err(err) = self.seal_custody_snapshot(&next_secrets, &self.tightened_egress_zones) {
            self.sealed_available = false;
            self.custody = None;
            return Err(err);
        }
        self.secrets = next_secrets;
        Ok(new_ver)
    }

    /// Live rotation without restarting zones (`§22.7`).
    pub fn rotate_secret(
        &mut self,
        role: &VaultRole,
        secret_id: &str,
        new_raw_bytes: Vec<u8>,
        expected_version: u64,
    ) -> Result<u64, SecretError> {
        let VaultRole::OperatorUnlock { operator_id } = role else {
            return Err(SecretError::OperatorRoleRequired);
        };
        Self::validate_actor(operator_id)?;
        self.require_unlocked_and_unsealed()?;
        let next_ver = {
            let entry = self
                .secrets
                .get(secret_id)
                .ok_or_else(|| SecretError::UnknownSecret(secret_id.to_string()))?;
            if entry.revoked {
                return Err(SecretError::SecretRevoked(secret_id.to_string()));
            }
            if entry.version != expected_version {
                return Err(SecretError::VersionConflict {
                    expected: expected_version,
                    current: entry.version,
                });
            }
            entry
                .version
                .checked_add(1)
                .ok_or_else(|| SecretError::Witness("version_overflow".into()))?
        };
        self.ensure_custody_bound(operator_id)?;
        let mut next_secrets = self.secrets.clone();
        if let Some(entry) = next_secrets.get_mut(secret_id) {
            entry.version = next_ver;
            let sb = SecretBytes::new(new_raw_bytes);
            entry.material = sb.clone();
            entry.all_historical_materials.push(sb);
        }
        self.record_audit_raw(
            operator_id,
            "secret.rotate",
            &format!("rotated:{secret_id}:v{next_ver}"),
        )?;
        if let Err(err) = self.seal_custody_snapshot(&next_secrets, &self.tightened_egress_zones) {
            self.sealed_available = false;
            self.custody = None;
            return Err(err);
        }
        self.secrets = next_secrets;
        Ok(next_ver)
    }

    /// Live revocation without restarting zones (`§22.7`).
    pub fn revoke_secret(&mut self, role: &VaultRole, secret_id: &str) -> Result<(), SecretError> {
        let VaultRole::OperatorUnlock { operator_id } = role else {
            return Err(SecretError::OperatorRoleRequired);
        };
        Self::validate_actor(operator_id)?;
        self.require_unlocked_and_unsealed()?;
        if !self.secrets.contains_key(secret_id) {
            return Err(SecretError::UnknownSecret(secret_id.to_string()));
        }
        self.ensure_custody_bound(operator_id)?;
        let mut next_secrets = self.secrets.clone();
        if let Some(entry) = next_secrets.get_mut(secret_id) {
            entry.revoked = true;
        }
        self.record_audit_raw(
            operator_id,
            "secret.revoke",
            &format!("revoked:{secret_id}"),
        )?;
        if let Err(err) = self.seal_custody_snapshot(&next_secrets, &self.tightened_egress_zones) {
            self.sealed_available = false;
            self.custody = None;
            return Err(err);
        }
        self.secrets = next_secrets;
        Ok(())
    }

    /// Write-only CLI metadata listing: NEVER prints secret bytes (`§22.7`).
    pub fn list_metadata(&self, role: &VaultRole) -> Result<Vec<SecretMetadataView>, SecretError> {
        if !matches!(role, VaultRole::OperatorUnlock { .. }) {
            return Err(SecretError::OperatorRoleRequired);
        }
        self.require_unlocked_and_unsealed()?;
        Ok(self
            .secrets
            .values()
            .map(|e| {
                let fp = blake3_hex(format!("meta:{}:v{}", e.secret_id, e.version).as_bytes());
                SecretMetadataView {
                    secret_id: e.secret_id.clone(),
                    version: e.version,
                    revoked: e.revoked,
                    fingerprint_prefix: fp[..12].to_string(),
                }
            })
            .collect())
    }

    pub fn issue_credential_ref(
        &mut self,
        role: &VaultRole,
        cred_ref: CredentialRef,
    ) -> Result<(), SecretError> {
        let VaultRole::OperatorUnlock { operator_id } = role else {
            return Err(SecretError::OperatorRoleRequired);
        };
        Self::validate_actor(operator_id)?;
        self.require_unlocked_and_unsealed()?;
        let Some(entry) = self.secrets.get(&cred_ref.secret_id) else {
            return Err(SecretError::UnknownSecret(cred_ref.secret_id));
        };
        if entry.revoked {
            return Err(SecretError::SecretRevoked(cred_ref.secret_id));
        }
        let rid = cred_ref.ref_id.clone();
        let cid = cred_ref.client_id.clone();
        self.record_audit(
            operator_id,
            "secret.issue_ref",
            &format!("issued:{rid}:client={cid}"),
        )?;
        self.refs.insert(rid, cred_ref);
        Ok(())
    }

    /// Broker clients can NEVER fetch raw secret bytes (`fos-o8t7`, `FOS-INV-13`).
    pub fn request_raw_bytes(
        &mut self,
        role: &VaultRole,
        secret_id: &str,
    ) -> Result<Vec<u8>, SecretError> {
        let actor = match role {
            VaultRole::OperatorUnlock { operator_id } => operator_id.as_str(),
            VaultRole::BrokerClient { client_id } => client_id.as_str(),
        };
        self.record_refusal(
            actor,
            "secret.raw_bytes_denied",
            &format!("refused_raw_export:{secret_id}"),
        );
        Err(SecretError::RawBytesForbiddenOutsideCustody)
    }

    /// Constrained broker signing (`fos-86nr`, `fos-o8t7`): validates role,
    /// unlock+seal, non-revocation, operation, destination, use count, and
    /// exact `session_binding`!
    pub fn broker_sign(
        &mut self,
        role: &VaultRole,
        req: &BrokerSignRequest,
    ) -> Result<BrokerSignatureReceipt, SecretError> {
        let VaultRole::BrokerClient { client_id } = role else {
            return Err(SecretError::BrokerRoleRequired);
        };
        Self::validate_actor(client_id)?;
        self.require_unlocked_and_unsealed()?;
        if req.client_id != *client_id {
            return Err(SecretError::ClientIdentityMismatch);
        }
        let cred = self
            .refs
            .get(&req.ref_id)
            .ok_or_else(|| SecretError::UnknownCredentialRef(req.ref_id.clone()))?;
        if cred.client_id != *client_id {
            return Err(SecretError::UnknownCredentialRef(req.ref_id.clone()));
        }
        if !cred.allowed_ops.contains(&CustodyOp::SignRequest) {
            return Err(SecretError::OperationNotAuthorized(CustodyOp::SignRequest));
        }
        if cred.allowed_destination != req.destination {
            return Err(SecretError::DestinationNotAuthorized {
                expected: "<redacted>".into(),
                observed: "<redacted>".into(),
            });
        }
        if !ct_eq_str(&cred.bound_session_id, &req.session_binding) {
            let err = SecretError::SessionBindingMismatch {
                expected: "<redacted>".into(),
                observed: "<redacted>".into(),
            };
            self.record_refusal(
                client_id,
                "secret.broker_sign_denied",
                &format!("session_binding_mismatch:ref={}", req.ref_id),
            );
            return Err(err);
        }
        if cred.remaining_uses == 0 {
            return Err(SecretError::CredentialRefExhausted(req.ref_id.clone()));
        }
        let secret_id = cred.secret_id.clone();
        let entry = self
            .secrets
            .get(&secret_id)
            .ok_or_else(|| SecretError::UnknownSecret(secret_id.clone()))?;
        if entry.revoked {
            return Err(SecretError::SecretRevoked(secret_id));
        }
        let version = entry.version;
        let mut signing_key = kdf::derive_key("FOS-BROKER-SIGN-KEY-V2", entry.material.as_slice());
        let mut mac_input = Vec::new();
        let push_lp = |buf: &mut Vec<u8>, bytes: &[u8]| {
            buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(bytes);
        };
        push_lp(&mut mac_input, b"FOS-BROKER-SIGN-V2");
        push_lp(&mut mac_input, secret_id.as_bytes());
        mac_input.extend_from_slice(&version.to_le_bytes());
        push_lp(&mut mac_input, req.destination.as_bytes());
        push_lp(&mut mac_input, req.session_binding.as_bytes());
        push_lp(&mut mac_input, req.payload_digest.as_bytes());
        let tag = kdf::keyed_hash(&signing_key, &mac_input);
        scrub_bytes(&mut signing_key);
        scrub_bytes(&mut mac_input);
        let mut sig_hex = String::with_capacity(7 + 64);
        sig_hex.push_str("blake3:");
        for b in tag {
            use std::fmt::Write as _;
            #[expect(clippy::let_underscore_must_use, reason = "a String takes every text")]
            let _ = write!(&mut sig_hex, "{b:02x}");
        }
        let dst = req.destination.clone();
        self.record_audit(
            client_id,
            "secret.broker_sign",
            &format!("signed:{secret_id}:v{version}:dst={dst}"),
        )?;
        if let Some(cred) = self.refs.get_mut(&req.ref_id) {
            cred.remaining_uses = cred.remaining_uses.saturating_sub(1);
        }
        Ok(BrokerSignatureReceipt {
            secret_id,
            secret_version: version,
            destination: dst,
            session_binding: req.session_binding.clone(),
            signature_hex: sig_hex,
            posture: "BrokeredCustody".to_string(),
        })
    }

    /// Broker upstream header injection forbidding echo/cross-origin redirect (`§22.7`).
    pub fn broker_inject_upstream(
        &mut self,
        role: &VaultRole,
        ref_id: &str,
        session_binding: &str,
        destination: &str,
        upstream_redirected_or_echoed: bool,
    ) -> Result<String, SecretError> {
        let VaultRole::BrokerClient { client_id } = role else {
            return Err(SecretError::BrokerRoleRequired);
        };
        Self::validate_actor(client_id)?;
        self.require_unlocked_and_unsealed()?;
        if upstream_redirected_or_echoed {
            self.record_refusal(
                client_id,
                "secret.broker_inject_denied",
                "redirect_or_echo_forbidden",
            );
            return Err(SecretError::UpstreamRedirectOrEchoForbidden);
        }
        let cred = self
            .refs
            .get(ref_id)
            .ok_or_else(|| SecretError::UnknownCredentialRef(ref_id.to_string()))?;
        if cred.client_id != *client_id {
            return Err(SecretError::UnknownCredentialRef(ref_id.to_string()));
        }
        if !cred.allowed_ops.contains(&CustodyOp::InjectUpstreamHeader) {
            return Err(SecretError::OperationNotAuthorized(
                CustodyOp::InjectUpstreamHeader,
            ));
        }
        if cred.allowed_destination != destination {
            return Err(SecretError::DestinationNotAuthorized {
                expected: "<redacted>".into(),
                observed: "<redacted>".into(),
            });
        }
        if !ct_eq_str(&cred.bound_session_id, session_binding) {
            let err = SecretError::SessionBindingMismatch {
                expected: "<redacted>".into(),
                observed: "<redacted>".into(),
            };
            self.record_refusal(
                client_id,
                "secret.broker_inject_denied",
                &format!("session_binding_mismatch:ref={ref_id}"),
            );
            return Err(err);
        }
        if cred.remaining_uses == 0 {
            return Err(SecretError::CredentialRefExhausted(ref_id.to_string()));
        }
        let entry = self
            .secrets
            .get(&cred.secret_id)
            .ok_or_else(|| SecretError::UnknownSecret(cred.secret_id.clone()))?;
        if entry.revoked {
            return Err(SecretError::SecretRevoked(cred.secret_id.clone()));
        }
        let receipt_id = format!("inject-ok:{}:v{}", cred.secret_id, entry.version);
        self.record_audit(client_id, "secret.broker_inject", &receipt_id)?;
        if let Some(cred) = self.refs.get_mut(ref_id) {
            cred.remaining_uses = cred.remaining_uses.saturating_sub(1);
        }
        Ok(receipt_id)
    }

    /// Explicit R3 escape hatch (`§22.7`): ends brokered guarantee, records
    /// distinct `UnbrokeredDisclosure` posture in Witness, and tightens zone egress!
    pub fn explicit_r3_declassify_to_zone(
        &mut self,
        role: &VaultRole,
        secret_id: &str,
        zone_id: &str,
    ) -> Result<UnbrokeredDisclosureReceipt, SecretError> {
        let VaultRole::OperatorUnlock { operator_id } = role else {
            return Err(SecretError::OperatorRoleRequired);
        };
        Self::validate_actor(operator_id)?;
        self.require_unlocked_and_unsealed()?;
        Self::validate_secret_id(secret_id)?;
        Self::validate_zone_id(zone_id)?;
        let len = {
            let entry = self
                .secrets
                .get(secret_id)
                .ok_or_else(|| SecretError::UnknownSecret(secret_id.to_string()))?;
            if entry.revoked {
                return Err(SecretError::SecretRevoked(secret_id.to_string()));
            }
            entry.material.len()
        };
        self.ensure_custody_bound(operator_id)?;
        let mut next_zones = self.tightened_egress_zones.clone();
        next_zones.insert(zone_id.to_string());
        self.record_audit_raw(
            operator_id,
            "secret.r3_declassify",
            &format!(
                "unbrokered_disclosure:secret={secret_id}:zone={zone_id}:egress_tightened=true"
            ),
        )?;
        if let Err(err) = self.seal_custody_snapshot(&self.secrets, &next_zones) {
            self.sealed_available = false;
            self.custody = None;
            return Err(err);
        }
        self.tightened_egress_zones = next_zones;
        Ok(UnbrokeredDisclosureReceipt {
            secret_id: secret_id.to_string(),
            zone_id: zone_id.to_string(),
            posture: "UnbrokeredDisclosure".to_string(),
            egress_tightened: true,
            disclosed_len: len,
        })
    }

    fn matches_custody(
        &self,
        expected: &CustodyView,
        salt_digest: Option<&str>,
        expected_zones: &BTreeSet<String>,
        custody_exists: bool,
    ) -> bool {
        if custody_exists && salt_digest.is_none() {
            return false;
        }
        let has_history =
            !expected.is_empty() || salt_digest.is_some() || !expected_zones.is_empty();
        if !has_history {
            return self.secrets.is_empty() && self.tightened_egress_zones.is_empty();
        }
        custody_exists
            && salt_digest.is_some()
            && self.sealed_available
            && self.custody.as_ref().is_some_and(|c| c.bound)
            && self.secrets.len() == expected.len()
            && self.secrets.values().all(|entry| {
                expected.get(&entry.secret_id)
                    == Some(&(
                        entry.version,
                        entry.all_historical_materials.len(),
                        entry.revoked,
                    ))
            })
            && self.tightened_egress_zones == *expected_zones
    }

    /// A reopened audit journal does not restore credential custody. A writer
    /// must see the same history as the broker, including all earlier versions.
    pub(crate) fn covers_workspace_history(
        live: Option<&Self>,
        jail: &ProfileJail,
    ) -> Result<bool, PlaneError> {
        let log_path = jail.resolve_rel("secrets-witness.log")?;
        let custody_path = jail.resolve_rel(CUSTODY_FILE)?;
        let custody_exists = match fs::symlink_metadata(&custody_path) {
            Ok(meta) => {
                if !meta.is_file() {
                    return Ok(false);
                }
                true
            }
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(_) => return Ok(false),
        };
        if let Some(vault) = live {
            if vault.witness.log_path() != log_path {
                return Ok(false);
            }
            match vault.witness.must_reload() {
                Ok(false) => {
                    let Ok(cache) = &vault.custody_cache else {
                        return Ok(false);
                    };
                    let records = vault.witness.records();
                    let applied = usize::try_from(cache.applied_seq).unwrap_or(usize::MAX);
                    if applied > records.len() {
                        return Ok(false);
                    }
                    let tail = &records[applied..];
                    let owned_cache;
                    let current = if tail.is_empty() || !tail.iter().any(is_custody_record) {
                        cache
                    } else {
                        let mut next = cache.clone();
                        if next.apply_all(tail).is_err() {
                            return Ok(false);
                        }
                        owned_cache = next;
                        &owned_cache
                    };
                    return Ok(vault.matches_custody(
                        &current.view,
                        current.salt_digest.as_deref(),
                        &current.tightened_zones,
                        custody_exists,
                    ));
                }
                Ok(true) => {
                    // External append or unsettled tail: verify the full log on disk so
                    // any disagreement with `vault.witness.records()` fails closed below.
                }
                Err(PlaneError::ChainTampered(_)) => {
                    // Deleted, truncated, or last-record-tampered `secrets-witness.log`
                    // fails closed as `CUSTODY_UNAVAILABLE` (`fos-k378y`, `fos-zckc7.13`).
                    return Ok(false);
                }
                Err(err) => return Err(err),
            }
        }
        let audit = HostedWitness::verify_and_read_all(jail, "secrets-witness.log")?;
        let Ok((expected, salt_digest, expected_zones)) = witness_custody(&audit) else {
            return Ok(false);
        };
        if custody_exists && salt_digest.is_none() {
            return Ok(false);
        }
        let has_history =
            !expected.is_empty() || salt_digest.is_some() || !expected_zones.is_empty();
        let Some(vault) = live else {
            return Ok(!has_history && !custody_exists);
        };
        if vault.witness.log_path() != log_path || vault.witness.records() != audit {
            return Ok(false);
        }
        Ok(vault.matches_custody(
            &expected,
            salt_digest.as_deref(),
            &expected_zones,
            custody_exists,
        ))
    }

    /// Only a decision leaves custody. Check arbitrary bytes, including binary
    /// fork contents, without exporting or logging the matched credential.
    pub(crate) fn contains_credential(&self, bytes: &[u8]) -> bool {
        self.secrets.values().any(|entry| {
            entry.all_historical_materials.iter().any(|material| {
                let raw = material.as_slice();
                if raw.is_empty() || raw.len() > bytes.len() {
                    return false;
                }
                if bytes.windows(raw.len()).any(|window| window == raw) {
                    return true;
                }
                let hex = hex_bytes(raw);
                bytes
                    .windows(hex.len())
                    .any(|window| window.eq_ignore_ascii_case(hex.as_bytes()))
            })
        })
    }

    /// Scrub every raw and hex-encoded (any ASCII case) secret material from any
    /// diagnostic or crash buffer (`fos-p148`, `FOS-INV-23`). Performs a single-pass
    /// longest-first scan so a shorter prefix/substring secret can never leave a
    /// longer secret's suffix unredacted or corrupt emitted redaction placeholders!
    pub fn scrub_text(&self, input: &str) -> (String, usize) {
        let mut needles: Vec<(Vec<u8>, bool, &'static str)> = Vec::new();
        for entry in self.secrets.values() {
            for sb in &entry.all_historical_materials {
                if let Ok(as_utf8) = std::str::from_utf8(sb.as_slice())
                    && !as_utf8.is_empty()
                {
                    needles.push((as_utf8.as_bytes().to_vec(), false, "<REDACTED_NO_DUMP>"));
                }
                let hex = hex_bytes(sb.as_slice());
                if !hex.is_empty() {
                    needles.push((hex.into_bytes(), true, "<REDACTED_NO_DUMP_HEX>"));
                }
            }
        }
        needles.sort_by(|a, b| {
            b.0.len()
                .cmp(&a.0.len())
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        needles.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

        let bytes = input.as_bytes();
        let mut spans: Vec<(usize, usize, &'static str)> = Vec::new();
        for (idx, _) in input.char_indices() {
            for (needle, case_insensitive, replacement) in &needles {
                let end = idx + needle.len();
                if end > bytes.len() || !input.is_char_boundary(end) {
                    continue;
                }
                let slice = &bytes[idx..end];
                let hit = if *case_insensitive {
                    slice.eq_ignore_ascii_case(needle)
                } else {
                    slice == needle.as_slice()
                };
                if hit {
                    spans.push((idx, end, *replacement));
                    break;
                }
            }
        }
        let mut merged: Vec<(usize, usize, &'static str)> = Vec::with_capacity(spans.len());
        for (start, end, replacement) in spans {
            if let Some(last) = merged.last_mut()
                && start < last.1
            {
                if end > last.1 {
                    last.1 = end;
                }
                if replacement == "<REDACTED_NO_DUMP>" {
                    last.2 = replacement;
                }
            } else {
                merged.push((start, end, replacement));
            }
        }
        let mut out = String::with_capacity(input.len());
        let mut cursor = 0usize;
        for &(start, end, replacement) in &merged {
            out.push_str(&input[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        }
        out.push_str(&input[cursor..]);
        for (needle, _, _) in &mut needles {
            scrub_bytes(needle);
        }
        (out, merged.len())
    }

    /// Simulate a service crash while handling a secret (`fos-p148`) and produce
    /// a `NO_DUMP`-scrubbed crash record guaranteed free of all secret bytes.
    pub fn emit_sanitized_crash_record(
        &mut self,
        incident_id: &str,
        raw_fault_frame: &str,
    ) -> Result<SanitizedCrashRecord, SecretError> {
        self.require_unlocked_and_unsealed()?;
        let (safe_incident, inc_matches) = self.scrub_text(incident_id);
        let (sanitized, frame_matches) = self.scrub_text(raw_fault_frame);
        self.record_audit(
            "crash-harvester",
            "secret.crash_sanitized",
            &format!("incident={safe_incident}:summary={sanitized}"),
        )?;
        Ok(SanitizedCrashRecord {
            incident_id: safe_incident,
            sanitized_summary: sanitized,
            redacted_matches: frame_matches.saturating_add(inc_matches),
            no_dump_enforced: true,
        })
    }

    pub fn is_zone_egress_tightened(&self, zone_id: &str) -> bool {
        self.tightened_egress_zones.contains(zone_id)
    }

    pub fn witness_log_text(&self) -> Result<String, SecretError> {
        let mut buf = String::new();
        for r in self.witness.records() {
            buf.push_str(&r.record_hash);
            buf.push(':');
            buf.push_str(&r.payload.to_canonical_string());
            buf.push('\n');
        }
        Ok(buf)
    }

    fn custody_path(&self) -> PathBuf {
        self.witness.log_path().with_file_name(CUSTODY_FILE)
    }

    /// Additional data for the sealed state: schema version, length-prefixed
    /// seal policy fields, and the Witness record the state was sealed after.
    fn custody_aad(&self, seq: u64, head: &str) -> Vec<u8> {
        let p = &self.seal_policy;
        let mut out = Vec::new();
        let push_lp = |buf: &mut Vec<u8>, bytes: &[u8]| {
            buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(bytes);
        };
        push_lp(&mut out, b"FOS-SEC05-CUSTODY-V2");
        out.extend_from_slice(&1u64.to_le_bytes()); // schema = 1
        push_lp(&mut out, p.expected_release_profile.as_bytes());
        out.extend_from_slice(&p.min_rollback_floor.to_le_bytes());
        push_lp(&mut out, p.host_config_digest.as_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        push_lp(&mut out, head.as_bytes());
        out
    }

    /// Prepare to restore sealed credential state on an authorized unlock (`fos-k378y`)
    /// without mutating `self` until Witness audit succeeds.
    /// Refuses unless the state agrees with the Witness: no state for recorded
    /// credentials is `missing`, a change recorded after the seal is `stale`,
    /// another profile, release or passphrase is `mismatched`, a damaged or
    /// non-canonical file is `partial`, and versions, revocations or R3
    /// tightened-egress zones that disagree with the Witness are `lost_history`.
    /// Credential references and grants are never restored.
    #[allow(clippy::type_complexity)]
    fn prepare_restore_custody(
        &self,
        passphrase: &str,
    ) -> Result<Option<(BTreeMap<String, SecretEntry>, BTreeSet<String>, CustodyKey)>, &'static str>
    {
        if self.custody.is_some() {
            return Ok(None);
        }
        let records = self.witness.records();
        let (expected, salt_digest, expected_zones) = witness_custody(records)?;
        let custody_path = self.custody_path();
        match fs::symlink_metadata(&custody_path) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Err("unreadable"),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if !expected.is_empty() || salt_digest.is_some() || !expected_zones.is_empty() {
                    return Err("missing");
                }
                return Ok(Some((
                    BTreeMap::new(),
                    BTreeSet::new(),
                    CustodyKey::derive(passphrase, os_random()?, false),
                )));
            }
            Err(_) => return Err("unreadable"),
        }
        let raw = fs::read(&custody_path).map_err(|_| "unreadable")?;
        let text = std::str::from_utf8(&raw).map_err(|_| "partial")?;
        let sealed = parse_json(text).map_err(|_| "partial")?;
        if text != sealed.to_canonical_string()
            || !sealed.as_object().is_some_and(|o| o.len() == 7)
            || sealed.get("schema").and_then(JsonValue::as_u64) != Some(1)
        {
            return Err("partial");
        }
        let bytes = |name: &str| sealed.get(name).and_then(JsonValue::as_str).and_then(unhex);
        let (Some(salt), Some(nonce), Some(mut buf), Some(tag)) = (
            bytes("salt").and_then(|v| <[u8; 32]>::try_from(v).ok()),
            bytes("nonce").and_then(|v| <[u8; aead::NONCE_LEN]>::try_from(v).ok()),
            bytes("ciphertext"),
            bytes("tag").and_then(|v| <[u8; aead::TAG_LEN]>::try_from(v).ok()),
        ) else {
            return Err("partial");
        };
        let seq = sealed
            .get("witness_seq")
            .and_then(JsonValue::as_u64)
            .ok_or("partial")?;
        let head = sealed
            .get("witness_head")
            .and_then(JsonValue::as_str)
            .ok_or("partial")?;
        if salt_digest.as_deref() != Some(blake3_hex(&salt).as_str())
            || !records
                .iter()
                .any(|r| r.seq == seq && r.record_hash == head)
        {
            return Err("mismatched");
        }
        if records.iter().any(|r| r.seq > seq && custody_change(r)) {
            return Err("stale");
        }
        let custody = CustodyKey::derive(passphrase, salt, true);
        let aad = self.custody_aad(seq, head);
        aead::open_in_place(&custody.key, &nonce, &[&aad], &mut buf, &tag)
            .map_err(|_| "mismatched")?;
        let restored = decode_custody(&buf);
        scrub_bytes(&mut buf);
        let (restored_secrets, restored_zones) = restored.ok_or("partial")?;
        let agrees = restored_secrets.len() == expected.len()
            && restored_secrets.values().all(|e| {
                expected.get(&e.secret_id)
                    == Some(&(e.version, e.all_historical_materials.len(), e.revoked))
            })
            && restored_zones == expected_zones;
        if !agrees {
            return Err("lost_history");
        }
        Ok(Some((restored_secrets, restored_zones, custody)))
    }

    /// Commit the custody salt digest to the Witness before the profile's first
    /// durable custody change so no Witness entry can outrun `CUSTODY_BIND`.
    fn ensure_custody_bound(&mut self, actor: &str) -> Result<(), SecretError> {
        let fail = |why: &str| SecretError::Witness(format!("custody_seal_failed:{why}"));
        let (salt, bound) = match self.custody.as_ref() {
            Some(c) => (c.salt, c.bound),
            None => return Err(fail("no_custody_key")),
        };
        if !bound {
            self.record_audit_raw(actor, CUSTODY_BIND, &format!("salt:{}", blake3_hex(&salt)))?;
            if let Some(c) = self.custody.as_mut() {
                c.bound = true;
            }
        }
        Ok(())
    }

    /// Seal a candidate credential snapshot after the Witness has recorded its
    /// change, without mutating `self` until durable storage succeeds.
    fn seal_custody_snapshot(
        &self,
        secrets: &BTreeMap<String, SecretEntry>,
        tightened_egress_zones: &BTreeSet<String>,
    ) -> Result<(), SecretError> {
        let fail = |why: &str| SecretError::Witness(format!("custody_seal_failed:{why}"));
        let custody = self
            .custody
            .as_ref()
            .ok_or_else(|| fail("no_custody_key"))?;
        let nonce: [u8; aead::NONCE_LEN] = os_random().map_err(fail)?;
        let seq = self.witness.head_seq();
        let head = self.witness.head_hash().to_string();
        let aad = self.custody_aad(seq, &head);
        let mut buf = encode_custody(secrets, tightened_egress_zones).into_bytes();
        let Ok(tag) = aead::seal_in_place(&custody.key, &nonce, &[&aad], &mut buf) else {
            scrub_bytes(&mut buf);
            return Err(fail("aead"));
        };
        let sealed = JsonValue::obj(vec![
            ("schema", JsonValue::Int(1)),
            ("salt", JsonValue::str_val(hex_bytes(&custody.salt))),
            ("nonce", JsonValue::str_val(hex_bytes(&nonce))),
            (
                "witness_seq",
                JsonValue::Int(i64::try_from(seq).map_err(|_| fail("seq"))?),
            ),
            ("witness_head", JsonValue::str_val(head)),
            ("ciphertext", JsonValue::str_val(hex_bytes(&buf))),
            ("tag", JsonValue::str_val(hex_bytes(&tag))),
        ]);
        let sealed = sealed.to_canonical_string();
        durable::replace(&self.custody_path(), sealed.as_bytes(), Some(0o600))
            .map_err(|failure| fail(&failure.to_string()))
    }
}

impl CustodyKey {
    fn derive(passphrase: &str, salt: [u8; 32], bound: bool) -> Self {
        let mut material = Vec::with_capacity(salt.len() + passphrase.len());
        material.extend_from_slice(&salt);
        material.extend_from_slice(passphrase.as_bytes());
        let key = kdf::derive_key(CUSTODY_KDF_CONTEXT, &material);
        scrub_bytes(&mut material);
        Self { salt, key, bound }
    }
}

/// Per secret, as the Witness records it: version, number of materials held,
/// and whether it is revoked.
type CustodyView = BTreeMap<String, (u64, usize, bool)>;

/// Incrementally tracked credential custody state derived from `secrets-witness.log`
/// (`fos-zckc7.13`), sharing the exact record parser used by full-log replay.
#[derive(Clone, Debug, Default)]
struct CachedWitnessCustody {
    view: CustodyView,
    salt_digest: Option<String>,
    tightened_zones: BTreeSet<String>,
    applied_seq: u64,
}

impl CachedWitnessCustody {
    fn apply_all(&mut self, records: &[WitnessRecord]) -> Result<(), &'static str> {
        for record in records {
            self.apply_record(record)?;
        }
        Ok(())
    }

    fn apply_record(&mut self, record: &WitnessRecord) -> Result<(), &'static str> {
        let field = |name: &str| record.payload.get(name).and_then(JsonValue::as_str);
        if let Some(method) = field("method")
            && matches!(
                method,
                "secret.add"
                    | "secret.rotate"
                    | "secret.revoke"
                    | "secret.r3_declassify"
                    | CUSTODY_BIND
            )
        {
            if record.kind != WitnessKind::OpCommit {
                return Err("witness_unreadable");
            }
            let summary = field("summary").ok_or("witness_unreadable")?;
            let change = match method {
                "secret.add" => summary.strip_prefix("added:"),
                "secret.rotate" => summary.strip_prefix("rotated:"),
                "secret.revoke" => {
                    let id = summary
                        .strip_prefix("revoked:")
                        .ok_or("witness_unreadable")?;
                    SecretsVault::validate_secret_id(id).map_err(|_| "witness_unreadable")?;
                    self.view.get_mut(id).ok_or("witness_unreadable")?.2 = true;
                    self.applied_seq = self.applied_seq.saturating_add(1);
                    return Ok(());
                }
                "secret.r3_declassify" => {
                    let rest = summary
                        .strip_prefix("unbrokered_disclosure:secret=")
                        .and_then(|s| s.strip_suffix(":egress_tightened=true"))
                        .ok_or("witness_unreadable")?;
                    let (id, zone) = rest.split_once(":zone=").ok_or("witness_unreadable")?;
                    SecretsVault::validate_secret_id(id).map_err(|_| "witness_unreadable")?;
                    SecretsVault::validate_zone_id(zone).map_err(|_| "witness_unreadable")?;
                    let slot = self.view.get(id).ok_or("witness_unreadable")?;
                    if slot.2 {
                        return Err("witness_unreadable");
                    }
                    self.tightened_zones.insert(zone.to_string());
                    self.applied_seq = self.applied_seq.saturating_add(1);
                    return Ok(());
                }
                CUSTODY_BIND if self.salt_digest.is_none() => {
                    let digest = summary
                        .strip_prefix("salt:")
                        .filter(|s| {
                            s.strip_prefix("blake3:").is_some_and(|hex| {
                                hex.len() == 64
                                    && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                            })
                        })
                        .ok_or("witness_unreadable")?;
                    self.salt_digest = Some(digest.to_string());
                    self.applied_seq = self.applied_seq.saturating_add(1);
                    return Ok(());
                }
                CUSTODY_BIND => return Err("rebound"),
                _ => return Err("witness_unreadable"),
            };
            let (id, version) = change
                .and_then(|rest| rest.rsplit_once(":v"))
                .ok_or("witness_unreadable")?;
            SecretsVault::validate_secret_id(id).map_err(|_| "witness_unreadable")?;
            if version.is_empty()
                || !version.bytes().all(|b| b.is_ascii_digit())
                || (version.len() > 1 && version.starts_with('0'))
            {
                return Err("witness_unreadable");
            }
            let version: u64 = version.parse().map_err(|_| "witness_unreadable")?;
            let slot = self.view.entry(id.to_string()).or_insert((0, 0, false));
            if slot.2 || (method == "secret.rotate" && slot.0 == 0) {
                return Err("witness_unreadable");
            }
            if Some(version) != slot.0.checked_add(1) {
                return Err("witness_unreadable");
            }
            slot.0 = version;
            slot.1 += 1;
        }
        self.applied_seq = self.applied_seq.saturating_add(1);
        Ok(())
    }
}

/// The credential state the Witness records, the custody salt's digest,
/// and all zones that received explicit R3 declassification.
fn witness_custody(
    records: &[WitnessRecord],
) -> Result<(CustodyView, Option<String>, BTreeSet<String>), &'static str> {
    let mut cache = CachedWitnessCustody::default();
    cache.apply_all(records)?;
    Ok((cache.view, cache.salt_digest, cache.tightened_zones))
}

fn is_custody_record(record: &WitnessRecord) -> bool {
    matches!(
        record.payload.get("method").and_then(JsonValue::as_str),
        Some(
            "secret.add"
                | "secret.rotate"
                | "secret.revoke"
                | "secret.r3_declassify"
                | CUSTODY_BIND
        )
    )
}

fn custody_change(record: &WitnessRecord) -> bool {
    matches!(
        record.payload.get("method").and_then(JsonValue::as_str),
        Some("secret.add" | "secret.rotate" | "secret.revoke" | "secret.r3_declassify")
    )
}

fn encode_custody(
    secrets: &BTreeMap<String, SecretEntry>,
    tightened_egress_zones: &BTreeSet<String>,
) -> String {
    let entries = secrets
        .values()
        .map(|e| {
            let history = e
                .all_historical_materials
                .iter()
                .map(|m| JsonValue::str_val(hex_bytes(m.as_slice())))
                .collect();
            JsonValue::obj(vec![
                ("id", JsonValue::str_val(e.secret_id.as_str())),
                (
                    "version",
                    JsonValue::Int(i64::try_from(e.version).unwrap_or(i64::MAX)),
                ),
                ("revoked", JsonValue::Bool(e.revoked)),
                ("history", JsonValue::Array(history)),
            ])
        })
        .collect();
    let zones = tightened_egress_zones
        .iter()
        .map(|z| JsonValue::str_val(z.as_str()))
        .collect();
    JsonValue::obj(vec![
        ("secrets", JsonValue::Array(entries)),
        ("tightened_egress_zones", JsonValue::Array(zones)),
    ])
    .to_canonical_string()
}

fn decode_custody(plain: &[u8]) -> Option<(BTreeMap<String, SecretEntry>, BTreeSet<String>)> {
    let doc = parse_json(std::str::from_utf8(plain).ok()?).ok()?;
    if !doc.as_object().is_some_and(|o| o.len() == 2) {
        return None;
    }
    let mut out = BTreeMap::new();
    for e in doc.get("secrets")?.as_array()? {
        if !e.as_object().is_some_and(|o| o.len() == 4) {
            return None;
        }
        let secret_id = e.get("id")?.as_str()?.to_string();
        SecretsVault::validate_secret_id(&secret_id).ok()?;
        let history = e
            .get("history")?
            .as_array()?
            .iter()
            .map(|h| h.as_str().and_then(unhex).map(SecretBytes::new))
            .collect::<Option<Vec<_>>>()?;
        let entry = SecretEntry {
            secret_id: secret_id.clone(),
            version: e.get("version")?.as_u64()?,
            revoked: e.get("revoked")?.as_bool()?,
            material: history.last()?.clone(),
            all_historical_materials: history,
        };
        if out.insert(secret_id, entry).is_some() {
            return None;
        }
    }
    let mut zones = BTreeSet::new();
    for z in doc.get("tightened_egress_zones")?.as_array()? {
        let zone = z.as_str()?.to_string();
        SecretsVault::validate_zone_id(&zone).ok()?;
        if !zones.insert(zone) {
            return None;
        }
    }
    Some((out, zones))
}

fn os_random<const N: usize>() -> Result<[u8; N], &'static str> {
    let mut out = [0u8; N];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut out))
        .map_err(|_| "no_randomness")?;
    Ok(out)
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[hi, lo]| Some((nibble(hi)? << 4) | nibble(lo)?))
        .collect()
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq(a.as_bytes(), b.as_bytes())
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Run integrated `SEC.05 G2` suite (`fos-o8t7`, `fos-pio9`, `fos-86nr`, `fos-p148`, `fos-dq7u`).
pub fn run_sec05_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let witness = HostedWitness::open(&jail, "witness.log")?;

    let policy = SimulatedSealPolicy {
        expected_release_profile: "fos-release-pcr-v1".into(),
        min_rollback_floor: 2,
        host_config_digest: "cfg-digest-alpha".into(),
    };
    let boot_v2 = ObservedBootProfile {
        release_profile: "fos-release-pcr-v1".into(),
        rollback_counter: 2,
        host_config_digest: "cfg-digest-alpha".into(),
        release_signed: true,
    };

    let op_role = VaultRole::OperatorUnlock {
        operator_id: "operator/alice".into(),
    };
    let broker_role = VaultRole::BrokerClient {
        client_id: "adapter/git-https".into(),
    };
    let canary_secret = "SEC05_CREDENTIAL_CANARY_7741_DO_NOT_LEAK";
    let rotated_secret = "SEC05_ROTATED_CANARY_8852_DO_NOT_LEAK";

    let mut vault = SecretsVault::open(
        witness,
        Some("operator-unlock-pass-1"),
        policy,
        boot_v2.clone(),
    );
    vault
        .unlock_vault(&op_role, "operator-unlock-pass-1")
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    vault
        .add_secret(&op_role, "gh-push-key", canary_secret.as_bytes().to_vec())
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;

    let mut ops = BTreeSet::new();
    ops.insert(CustodyOp::SignRequest);
    ops.insert(CustodyOp::InjectUpstreamHeader);
    vault
        .issue_credential_ref(
            &op_role,
            CredentialRef {
                ref_id: "cref-git-1".into(),
                client_id: "adapter/git-https".into(),
                secret_id: "gh-push-key".into(),
                adapter: "git-https".into(),
                allowed_destination: "https://git.example.org/org/repo".into(),
                allowed_ops: ops,
                bound_session_id: "sess-bound-42".into(),
                remaining_uses: 5,
            },
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;

    // 1. `fos-o8t7`: Broker cannot fetch raw bytes; authorized custody op succeeds;
    //    operator listing prints zero raw secret bytes; explicit R3 declassification
    //    produces distinct posture + tightened egress.
    let raw_refused = matches!(
        vault.request_raw_bytes(&broker_role, "gh-push-key"),
        Err(SecretError::RawBytesForbiddenOutsideCustody)
    );
    let broker_cannot_unlock = matches!(
        vault.unlock_vault(&broker_role, "operator-unlock-pass-1"),
        Err(SecretError::OperatorRoleRequired)
    );
    let op_cannot_broker_sign = matches!(
        vault.broker_sign(
            &op_role,
            &BrokerSignRequest {
                ref_id: "cref-git-1".into(),
                client_id: "adapter/git-https".into(),
                session_binding: "sess-bound-42".into(),
                destination: "https://git.example.org/org/repo".into(),
                payload_digest: "deadbeef".into(),
            }
        ),
        Err(SecretError::BrokerRoleRequired)
    );
    let sign_ok = vault
        .broker_sign(
            &broker_role,
            &BrokerSignRequest {
                ref_id: "cref-git-1".into(),
                client_id: "adapter/git-https".into(),
                session_binding: "sess-bound-42".into(),
                destination: "https://git.example.org/org/repo".into(),
                payload_digest: "commit-pack-digest-1".into(),
            },
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let echo_refused = matches!(
        vault.broker_inject_upstream(
            &broker_role,
            "cref-git-1",
            "sess-bound-42",
            "https://git.example.org/org/repo",
            true
        ),
        Err(SecretError::UpstreamRedirectOrEchoForbidden)
    );
    let meta = vault
        .list_metadata(&op_role)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let meta_debug = format!("{meta:?}");
    let declass = vault
        .explicit_r3_declassify_to_zone(&op_role, "gh-push-key", "zone-legacy")
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let fos_o8t7_ok = raw_refused
        && broker_cannot_unlock
        && op_cannot_broker_sign
        && sign_ok.posture == "BrokeredCustody"
        && echo_refused
        && !meta_debug.contains(canary_secret)
        && declass.posture == "UnbrokeredDisclosure"
        && vault.is_zone_egress_tightened("zone-legacy");

    // 2. `fos-86nr`: Changed session binding refused with zero material exposed;
    //    live rotation & revocation take effect immediately without restarting zones!
    let changed_session_refused = matches!(
        vault.broker_sign(
            &broker_role,
            &BrokerSignRequest {
                ref_id: "cref-git-1".into(),
                client_id: "adapter/git-https".into(),
                session_binding: "sess-hijacked-99".into(),
                destination: "https://git.example.org/org/repo".into(),
                payload_digest: "commit-pack-digest-1".into(),
            }
        ),
        Err(SecretError::SessionBindingMismatch { .. })
    );
    let new_ver = vault
        .rotate_secret(
            &op_role,
            "gh-push-key",
            rotated_secret.as_bytes().to_vec(),
            1,
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let sign_after_rot = vault
        .broker_sign(
            &broker_role,
            &BrokerSignRequest {
                ref_id: "cref-git-1".into(),
                client_id: "adapter/git-https".into(),
                session_binding: "sess-bound-42".into(),
                destination: "https://git.example.org/org/repo".into(),
                payload_digest: "commit-pack-digest-1".into(),
            },
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let rotation_live = new_ver == 2
        && sign_after_rot.secret_version == 2
        && sign_after_rot.signature_hex != sign_ok.signature_hex;
    vault
        .revoke_secret(&op_role, "gh-push-key")
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let revoked_refused = matches!(
        vault.broker_sign(
            &broker_role,
            &BrokerSignRequest {
                ref_id: "cref-git-1".into(),
                client_id: "adapter/git-https".into(),
                session_binding: "sess-bound-42".into(),
                destination: "https://git.example.org/org/repo".into(),
                payload_digest: "commit-pack-digest-1".into(),
            }
        ),
        Err(SecretError::SecretRevoked(_))
    );
    let fos_86nr_ok = changed_session_refused && rotation_live && revoked_refused;

    // 3. `fos-p148`: Trigger crash while handling synthetic credential canary ->
    //    canary & rotated secret absent from crash record, Witness log, & metadata!
    let raw_fault = format!(
        "panic at tls_handshake: bearer={canary_secret} prev_hex={} rot={rotated_secret}",
        hex_bytes(canary_secret.as_bytes())
    );
    let crash = vault
        .emit_sanitized_crash_record("inc-sec05-1", &raw_fault)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let witness_dump = vault
        .witness_log_text()
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let fos_p148_ok = crash.no_dump_enforced
        && crash.redacted_matches >= 3
        && !crash.sanitized_summary.contains(canary_secret)
        && !crash.sanitized_summary.contains(rotated_secret)
        && !crash
            .sanitized_summary
            .contains(&hex_bytes(canary_secret.as_bytes()))
        && !witness_dump.contains(canary_secret)
        && !witness_dump.contains(rotated_secret);

    // 4. `fos-pio9`: Signed update (rb=3) and permitted rollback (rb=2) open
    //    WITHOUT re-sealing; altered release profile & below-floor (rb=1) stay
    //    LOCKED under a valid operator unlock!
    let boot_v3 = ObservedBootProfile {
        release_profile: "fos-release-pcr-v1".into(),
        rollback_counter: 3,
        host_config_digest: "cfg-digest-alpha".into(),
        release_signed: true,
    };
    vault.set_observed_boot_profile(boot_v3);
    let update_unlock_ok = vault
        .unlock_vault(&op_role, "operator-unlock-pass-1")
        .is_ok();
    // Permitted rollback back to rb=2 (>= floor 2) opens cleanly without re-sealing!
    vault.set_observed_boot_profile(boot_v2);
    let rollback_unlock_ok = vault
        .unlock_vault(&op_role, "operator-unlock-pass-1")
        .is_ok();
    // Altered simulated release profile -> stays LOCKED with ReleaseProfileMismatch!
    vault.set_observed_boot_profile(ObservedBootProfile {
        release_profile: "fos-release-pcr-TAMPERED".into(),
        rollback_counter: 3,
        host_config_digest: "cfg-digest-alpha".into(),
        release_signed: true,
    });
    let altered_profile_locked = matches!(
        vault.unlock_vault(&op_role, "operator-unlock-pass-1"),
        Err(SecretError::ReleaseProfileMismatch { .. })
    );
    let creds_unavailable_after_mismatch = matches!(
        vault.list_metadata(&op_role),
        Err(SecretError::ReleaseProfileMismatch { .. })
    );
    // Below-floor release (rb=1 < floor 2) -> stays LOCKED with RollbackBelowFloor!
    vault.set_observed_boot_profile(ObservedBootProfile {
        release_profile: "fos-release-pcr-v1".into(),
        rollback_counter: 1,
        host_config_digest: "cfg-digest-alpha".into(),
        release_signed: true,
    });
    let below_floor_locked = matches!(
        vault.unlock_vault(&op_role, "operator-unlock-pass-1"),
        Err(SecretError::RollbackBelowFloor {
            observed: 1,
            floor: 2
        })
    );
    let fos_pio9_ok = update_unlock_ok
        && rollback_unlock_ok
        && altered_profile_locked
        && creds_unavailable_after_mismatch
        && below_floor_locked;

    let attempt_i64 = i64::try_from(attempt)
        .map_err(|_| PlaneError::InvalidInput("attempt exceeds i64::MAX".into()))?;
    let redacted_i64 = i64::try_from(crash.redacted_matches)
        .map_err(|_| PlaneError::InvalidInput("redacted_matches exceeds i64::MAX".into()))?;
    let all_passed = fos_o8t7_ok && fos_86nr_ok && fos_p148_ok && fos_pio9_ok;
    Ok(JsonValue::obj(vec![
        ("suite", JsonValue::str_val("sec05")),
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt_i64)),
        ("evidence_class", JsonValue::str_val("Hosted")),
        ("qualifies_g3_hw_tpm", JsonValue::Bool(false)),
        ("fos_o8t7", JsonValue::Bool(fos_o8t7_ok)),
        ("fos_86nr", JsonValue::Bool(fos_86nr_ok)),
        ("fos_p148", JsonValue::Bool(fos_p148_ok)),
        ("fos_pio9", JsonValue::Bool(fos_pio9_ok)),
        ("redacted_canary_matches", JsonValue::Int(redacted_i64)),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
