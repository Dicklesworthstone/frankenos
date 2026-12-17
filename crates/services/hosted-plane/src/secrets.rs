//! `SEC.05 G2` (`fos-phl4l`: `fos-o8t7`, `fos-pio9`, `fos-86nr`, `fos-p148`, `fos-dq7u`):
//! Secrets service and credential broker with operator-unlock vs broker-custody
//! role separation, simulated composite TPM seal enforcement across updates and
//! rollbacks, operation- and session-bound broker signing/minting/injection,
//! live rotation/revocation without zone restart, and `NO_DUMP` crash/operator
//! redaction (`§22.7`, `§31.5`, `FOS-INV-13`, `FOS-INV-23`).

#![forbid(unsafe_code)]

use crate::json::JsonValue;
use crate::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

/// Opaque credential byte wrapper that NEVER exposes plaintext through `Debug`
/// or `Display` (`FOS-INV-13`, `FOS-INV-23`).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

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
    pub bound_session_id: String,
    pub remaining_uses: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerSignRequest {
    pub ref_id: String,
    pub client_id: String,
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
    ReleaseProfileMismatch { expected: String, observed: String },
    HostConfigDigestMismatch { expected: String, observed: String },
    UnsignedReleaseRefused,
    RollbackBelowFloor { observed: u64, floor: u64 },
    RawBytesForbiddenOutsideCustody,
    UnknownSecret(String),
    SecretRevoked(String),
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
        write!(f, "{self:?}")
    }
}

pub struct SecretsVault {
    operator_passphrase_digest: String,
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
}

impl SecretsVault {
    pub fn open(
        witness: HostedWitness,
        operator_passphrase: &str,
        seal_policy: SimulatedSealPolicy,
        initial_boot: ObservedBootProfile,
    ) -> Self {
        Self {
            operator_passphrase_digest: blake3_hex(operator_passphrase.as_bytes()),
            seal_policy,
            observed_boot: initial_boot,
            unlocked_by: None,
            sealed_available: false,
            seal_denial_reason: None,
            secrets: BTreeMap::new(),
            refs: BTreeMap::new(),
            tightened_egress_zones: BTreeSet::new(),
            witness,
            next_audit_seq: 1,
        }
    }

    fn record_audit(&mut self, actor: &str, method: &str, summary: &str) -> Result<(), SecretError> {
        let safe_summary = self.scrub_text(summary).0;
        let op_id = format!("sec05-{}", self.next_audit_seq);
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        let payload = JsonValue::obj(vec![
            ("actor", JsonValue::str_val(actor)),
            ("method", JsonValue::str_val(method)),
            ("summary", JsonValue::str_val(&safe_summary)),
        ]);
        self.witness
            .append(&op_id, actor, WitnessKind::OpCommit, payload)
            .map_err(|e| SecretError::Witness(e.to_string()))?;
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
    }

    /// Operator unlock (`fos-o8t7`, `fos-pio9`): validates operator role and
    /// passphrase, then evaluates the simulated composite seal policy. Even with
    /// a valid operator unlock, an altered release profile or below-floor image
    /// keeps sealed credentials unavailable and reports the exact mismatch!
    pub fn unlock_vault(
        &mut self,
        role: &VaultRole,
        passphrase: &str,
    ) -> Result<(), SecretError> {
        let VaultRole::OperatorUnlock { operator_id } = role else {
            return Err(SecretError::OperatorRoleRequired);
        };
        if !ct_eq_str(
            &blake3_hex(passphrase.as_bytes()),
            &self.operator_passphrase_digest,
        ) {
            return Err(SecretError::InvalidOperatorPassphrase);
        }
        self.unlocked_by = Some(operator_id.clone());
        match self.evaluate_seal() {
            Ok(()) => {
                self.sealed_available = true;
                self.seal_denial_reason = None;
                self.record_audit(operator_id, "secret.unlock", "vault_unlocked_composite_seal_ok")?;
                Ok(())
            }
            Err(err) => {
                self.sealed_available = false;
                self.seal_denial_reason = Some(err.clone());
                self.record_audit(
                    operator_id,
                    "secret.unlock_denied",
                    &format!("seal_mismatch:{err:?}"),
                )?;
                Err(err)
            }
        }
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
        self.require_unlocked_and_unsealed()?;
        let sb = SecretBytes::new(raw_bytes);
        let new_ver = if let Some(existing) = self.secrets.get_mut(secret_id) {
            if existing.revoked {
                return Err(SecretError::SecretRevoked(secret_id.to_string()));
            }
            existing.version = existing.version.saturating_add(1);
            existing.material = sb.clone();
            existing.all_historical_materials.push(sb);
            existing.version
        } else {
            self.secrets.insert(
                secret_id.to_string(),
                SecretEntry {
                    secret_id: secret_id.to_string(),
                    version: 1,
                    revoked: false,
                    material: sb.clone(),
                    all_historical_materials: vec![sb],
                },
            );
            1
        };
        self.record_audit(operator_id, "secret.add", &format!("added:{secret_id}:v{new_ver}"))?;
        Ok(new_ver)
    }

    /// Live rotation without restarting zones (`§22.7`).
    pub fn rotate_secret(
        &mut self,
        role: &VaultRole,
        secret_id: &str,
        new_raw_bytes: Vec<u8>,
    ) -> Result<u64, SecretError> {
        let VaultRole::OperatorUnlock { operator_id } = role else {
            return Err(SecretError::OperatorRoleRequired);
        };
        self.require_unlocked_and_unsealed()?;
        let entry = self
            .secrets
            .get_mut(secret_id)
            .ok_or_else(|| SecretError::UnknownSecret(secret_id.to_string()))?;
        if entry.revoked {
            return Err(SecretError::SecretRevoked(secret_id.to_string()));
        }
        entry.version = entry.version.saturating_add(1);
        let sb = SecretBytes::new(new_raw_bytes);
        entry.material = sb.clone();
        entry.all_historical_materials.push(sb);
        let v = entry.version;
        self.record_audit(operator_id, "secret.rotate", &format!("rotated:{secret_id}:v{v}"))?;
        Ok(v)
    }

    /// Live revocation without restarting zones (`§22.7`).
    pub fn revoke_secret(&mut self, role: &VaultRole, secret_id: &str) -> Result<(), SecretError> {
        let VaultRole::OperatorUnlock { operator_id } = role else {
            return Err(SecretError::OperatorRoleRequired);
        };
        self.require_unlocked_and_unsealed()?;
        let entry = self
            .secrets
            .get_mut(secret_id)
            .ok_or_else(|| SecretError::UnknownSecret(secret_id.to_string()))?;
        entry.revoked = true;
        self.record_audit(operator_id, "secret.revoke", &format!("revoked:{secret_id}"))?;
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
        self.require_unlocked_and_unsealed()?;
        let Some(entry) = self.secrets.get(&cred_ref.secret_id) else {
            return Err(SecretError::UnknownSecret(cred_ref.secret_id));
        };
        if entry.revoked {
            return Err(SecretError::SecretRevoked(cred_ref.secret_id));
        }
        let rid = cred_ref.ref_id.clone();
        let cid = cred_ref.client_id.clone();
        self.refs.insert(rid.clone(), cred_ref);
        self.record_audit(
            operator_id,
            "secret.issue_ref",
            &format!("issued:{rid}:client={cid}"),
        )?;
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
        let _ = self.record_audit(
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
        self.require_unlocked_and_unsealed()?;
        let cred = self
            .refs
            .get_mut(&req.ref_id)
            .ok_or_else(|| SecretError::UnknownCredentialRef(req.ref_id.clone()))?;
        if cred.client_id != *client_id || req.client_id != *client_id {
            return Err(SecretError::ClientIdentityMismatch);
        }
        if !cred.allowed_ops.contains(&CustodyOp::SignRequest) {
            return Err(SecretError::OperationNotAuthorized(CustodyOp::SignRequest));
        }
        if cred.allowed_destination != req.destination {
            return Err(SecretError::DestinationNotAuthorized {
                expected: cred.allowed_destination.clone(),
                observed: req.destination.clone(),
            });
        }
        if cred.bound_session_id != req.session_binding {
            let err = SecretError::SessionBindingMismatch {
                expected: cred.bound_session_id.clone(),
                observed: req.session_binding.clone(),
            };
            self.record_audit(
                client_id,
                "secret.broker_sign_denied",
                &format!("session_binding_mismatch:ref={}", req.ref_id),
            )?;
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
        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(b"FOS-BROKER-SIGN-V1\0");
        mac_input.extend_from_slice(entry.material.as_slice());
        mac_input.extend_from_slice(b"|");
        mac_input.extend_from_slice(req.destination.as_bytes());
        mac_input.extend_from_slice(b"|");
        mac_input.extend_from_slice(req.session_binding.as_bytes());
        mac_input.extend_from_slice(b"|");
        mac_input.extend_from_slice(req.payload_digest.as_bytes());
        let sig_hex = blake3_hex(&mac_input);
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
        self.require_unlocked_and_unsealed()?;
        if upstream_redirected_or_echoed {
            self.record_audit(
                client_id,
                "secret.broker_inject_denied",
                "redirect_or_echo_forbidden",
            )?;
            return Err(SecretError::UpstreamRedirectOrEchoForbidden);
        }
        let cred = self
            .refs
            .get_mut(ref_id)
            .ok_or_else(|| SecretError::UnknownCredentialRef(ref_id.to_string()))?;
        if cred.client_id != *client_id {
            return Err(SecretError::ClientIdentityMismatch);
        }
        if !cred.allowed_ops.contains(&CustodyOp::InjectUpstreamHeader) {
            return Err(SecretError::OperationNotAuthorized(
                CustodyOp::InjectUpstreamHeader,
            ));
        }
        if cred.allowed_destination != destination {
            return Err(SecretError::DestinationNotAuthorized {
                expected: cred.allowed_destination.clone(),
                observed: destination.to_string(),
            });
        }
        if cred.bound_session_id != session_binding {
            let err = SecretError::SessionBindingMismatch {
                expected: cred.bound_session_id.clone(),
                observed: session_binding.to_string(),
            };
            self.record_audit(
                client_id,
                "secret.broker_inject_denied",
                &format!("session_binding_mismatch:ref={ref_id}"),
            )?;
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
        self.require_unlocked_and_unsealed()?;
        let entry = self
            .secrets
            .get(secret_id)
            .ok_or_else(|| SecretError::UnknownSecret(secret_id.to_string()))?;
        if entry.revoked {
            return Err(SecretError::SecretRevoked(secret_id.to_string()));
        }
        let len = entry.material.len();
        self.tightened_egress_zones.insert(zone_id.to_string());
        self.record_audit(
            operator_id,
            "secret.r3_declassify",
            &format!("unbrokered_disclosure:secret={secret_id}:zone={zone_id}:egress_tightened=true"),
        )?;
        Ok(UnbrokeredDisclosureReceipt {
            secret_id: secret_id.to_string(),
            zone_id: zone_id.to_string(),
            posture: "UnbrokeredDisclosure".to_string(),
            egress_tightened: true,
            disclosed_len: len,
        })
    }

    /// A reopened audit journal does not restore credential custody. A writer
    /// must see the same history as the broker, including all earlier versions.
    pub(crate) fn covers_workspace_history(
        live: Option<&Self>,
        jail: &ProfileJail,
    ) -> Result<bool, PlaneError> {
        let audit = HostedWitness::open(jail, "secrets-witness.log")?;
        let versions = audit
            .records()
            .iter()
            .filter(|row| {
                matches!(
                    row.payload.get("method").and_then(JsonValue::as_str),
                    Some("secret.add" | "secret.rotate")
                )
            })
            .count();
        let Some(vault) = live else {
            return Ok(versions == 0);
        };
        Ok(vault.witness.log_path() == audit.log_path()
            && vault.witness.head_hash() == audit.head_hash()
            && vault
                .secrets
                .values()
                .map(|entry| entry.all_historical_materials.len())
                .sum::<usize>()
                == versions)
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

    /// Scrub every raw and hex-encoded secret material from any diagnostic or
    /// crash buffer (`fos-p148`, `FOS-INV-23`). Applies needles longest-first so
    /// a shorter prefix/substring secret can never leave a longer secret's suffix
    /// unredacted!
    pub fn scrub_text(&self, input: &str) -> (String, usize) {
        let mut needles: Vec<(String, &'static str)> = Vec::new();
        for entry in self.secrets.values() {
            for sb in &entry.all_historical_materials {
                if let Ok(as_utf8) = std::str::from_utf8(sb.as_slice())
                    && !as_utf8.is_empty()
                {
                    needles.push((as_utf8.to_string(), "<REDACTED_NO_DUMP>"));
                }
                let hex = hex_bytes(sb.as_slice());
                if !hex.is_empty() {
                    let hex_upper = hex.to_ascii_uppercase();
                    needles.push((hex, "<REDACTED_NO_DUMP_HEX>"));
                    needles.push((hex_upper, "<REDACTED_NO_DUMP_HEX>"));
                }
            }
        }
        needles.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        needles.dedup_by(|a, b| a.0 == b.0);

        let mut out = input.to_string();
        let mut matches = 0usize;
        for (needle, replacement) in needles {
            if out.contains(&needle) {
                let count = out.matches(&needle).count();
                out = out.replace(&needle, replacement);
                matches += count;
            }
        }
        (out, matches)
    }

    /// Simulate a service crash while handling a secret (`fos-p148`) and produce
    /// a `NO_DUMP`-scrubbed crash record guaranteed free of all secret bytes.
    pub fn emit_sanitized_crash_record(
        &mut self,
        incident_id: &str,
        raw_fault_frame: &str,
    ) -> Result<SanitizedCrashRecord, SecretError> {
        let (sanitized, redacted_matches) = self.scrub_text(raw_fault_frame);
        self.record_audit(
            "crash-harvester",
            "secret.crash_sanitized",
            &format!("incident={incident_id}:summary={sanitized}"),
        )?;
        Ok(SanitizedCrashRecord {
            incident_id: incident_id.to_string(),
            sanitized_summary: sanitized,
            redacted_matches,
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
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

    let mut vault = SecretsVault::open(witness, "operator-unlock-pass-1", policy, boot_v2.clone());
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
        .rotate_secret(&op_role, "gh-push-key", rotated_secret.as_bytes().to_vec())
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
        && !crash.sanitized_summary.contains(&hex_bytes(canary_secret.as_bytes()))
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
    let update_unlock_ok = vault.unlock_vault(&op_role, "operator-unlock-pass-1").is_ok();
    // Permitted rollback back to rb=2 (>= floor 2) opens cleanly without re-sealing!
    vault.set_observed_boot_profile(boot_v2);
    let rollback_unlock_ok = vault.unlock_vault(&op_role, "operator-unlock-pass-1").is_ok();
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

    let all_passed = fos_o8t7_ok && fos_86nr_ok && fos_p148_ok && fos_pio9_ok;
    Ok(JsonValue::obj(vec![
        ("suite", JsonValue::str_val("sec05")),
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt as i64)),
        ("evidence_class", JsonValue::str_val("Hosted")),
        ("qualifies_g3_hw_tpm", JsonValue::Bool(false)),
        ("fos_o8t7", JsonValue::Bool(fos_o8t7_ok)),
        ("fos_86nr", JsonValue::Bool(fos_86nr_ok)),
        ("fos_p148", JsonValue::Bool(fos_p148_ok)),
        ("fos_pio9", JsonValue::Bool(fos_pio9_ok)),
        ("redacted_canary_matches", JsonValue::Int(crash.redacted_matches as i64)),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
