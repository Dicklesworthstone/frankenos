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

use crate::durable::{self, Failure};
use crate::json::{JsonValue, parse_json};
use crate::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord};
use crate::workflow::{RegularReadError, read_regular_file};
use depotd::blake3_hex;
use fos_kernel_crypto::sha256::{ct_eq, wipe_bytes};
use fos_kernel_crypto::{blake3 as kdf, chacha20poly1305 as aead};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};

/// The sealed credential state, beside the vault's Witness log (`fos-k378y`).
pub(crate) const CUSTODY_FILE: &str = "secrets-custody.sealed";
/// The state after a change that is not finished (`fos-phl4l.2`).
pub(crate) const PENDING_FILE: &str = "secrets-custody.pending";
const CUSTODY_KDF_CONTEXT: &str = "FrankenOS hosted-plane SEC.05 sealed custody v1";
/// Witness method that commits the profile's custody salt before the first seal.
const CUSTODY_BIND: &str = "secret.custody_bind";
/// Witness method of a change of the passphrase (`fos-phl4l.1`).
const RESEAL: &str = "secret.reseal";
const RESEALED: &str = "resealed:passphrase";
/// The digest of the passphrase that older versions had built in. Everybody can read
/// it there, so it opens no vault. `docs/spec/secrets-broker.md` has the words.
const PUBLIC_PASSPHRASE: &str =
    "blake3:f626da522f143bceba4793d91def2f7d487eb819e7e493b8ef46d13055ab6d7f";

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultCustodySummary {
    Locked,
    SealDenied,
    Unlocked { total: usize, active: usize },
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
    PassphraseIsPublic,
    /// A new passphrase that changes nothing.
    PassphraseNotNew,
    /// There is nothing yet that has a passphrase.
    NothingSealed,
    ReleaseProfileMismatch {
        expected: String,
        observed: String,
    },
    HostConfigDigestMismatch {
        expected: String,
        observed: String,
    },
    UnsignedReleaseRefused,
    RollbackBelowFloor {
        observed: u64,
        floor: u64,
    },
    RawBytesForbiddenOutsideCustody,
    UnknownSecret(String),
    SecretRevoked(String),
    VersionConflict {
        expected: u64,
        current: u64,
    },
    UnknownCredentialRef(String),
    ClientIdentityMismatch,
    OperationNotAuthorized(CustodyOp),
    DestinationNotAuthorized {
        expected: String,
        observed: String,
    },
    SessionBindingMismatch {
        expected: String,
        observed: String,
    },
    CredentialRefExhausted(String),
    UpstreamRedirectOrEchoForbidden,
    Witness(String),
    /// The log may have the record of the call (`fos-phl4l.2`).
    OutcomeUnknown(String),
}

impl SecretError {
    /// Why a record failed, and whether the log can have it all the same.
    fn not_recorded(e: PlaneError) -> Self {
        match e {
            PlaneError::OutcomeUnknown(why) => Self::OutcomeUnknown(why),
            e => Self::Witness(e.to_string()),
        }
    }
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
            Self::VaultLocked => {
                f.write_str("the vault is locked. Open it with `fos secret unlock`, after each start of the server")
            }
            Self::InvalidOperatorPassphrase => {
                f.write_str("this is not the passphrase that the server got when it was started")
            }
            Self::PassphraseNotSet => f.write_str(
                "nobody gave this server a passphrase for its vault. Start it with --vault-passphrase-file <file>",
            ),
            Self::PassphraseIsPublic => f.write_str(
                "older versions had one passphrase built in, so everybody can know it. A server that was started with it opens no vault, and no vault gets it as its new one. Start the server with a passphrase of your own. If the vault is still sealed with the built-in one, stop the server and run `hosted-plane vault-reseal` first",
            ),
            Self::Witness(why) if why == "custody_unavailable:mismatched" => write!(
                f,
                "this passphrase does not open the vault, or its files are damaged or of another profile ({why}). If an older version sealed it with its built-in passphrase, which docs/spec/secrets-broker.md names, give it another one with `hosted-plane vault-reseal`"
            ),
            Self::PassphraseNotNew => {
                f.write_str("the new passphrase is empty or the same as the old one. Nothing changed")
            }
            Self::NothingSealed => f.write_str(
                "nothing is sealed here. Either this is not the directory of a profile, or its vault never held a credential. A new vault gets the passphrase of the server that adds the first one",
            ),
            Self::OutcomeUnknown(why) => write!(
                f,
                "this may or may not be recorded, look at the vault before you retry: {why}"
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
    seal_denial_text: Option<String>,
    secrets: BTreeMap<String, SecretEntry>,
    refs: BTreeMap<String, CredentialRef>,
    tightened_egress_zones: BTreeSet<String>,
    witness: HostedWitness,
    next_audit_seq: u64,
    custody: Option<CustodyKey>,
    custody_cache: Result<CachedWitnessCustody, &'static str>,
    disk_custody_unsettled: Option<DiskCustodyFault>,
    unfinished: Option<Unfinished>,
    orphan_pending: Option<String>,
}

const PENDING_UNLOCK_REASON: &str = "pending custody file awaits unlock to finish";

const VERIFIED_UNLOCK_MISMATCH_REASON: &str = "custody_unavailable:mismatched (the sealed file does not open with the server's passphrase: it is either damaged, bound to another release policy, or sealed with an older passphrase; if it was sealed with an older passphrase, run `hosted-plane vault-reseal`)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiskCustodyFaultKind {
    /// A required custody file could not be read (e.g. permission denied).
    CouldNotCheck,
    /// Proven by byte-level inspection without a passphrase (including pending unlock).
    ByteLevel,
    /// Proven during decrypt or witness reconciliation on a syntactically valid envelope.
    PostDecrypt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DiskCustodyFault {
    kind: DiskCustodyFaultKind,
    reason: String,
}

impl DiskCustodyFault {
    fn is_byte_level(&self) -> bool {
        matches!(
            self.kind,
            DiskCustodyFaultKind::CouldNotCheck | DiskCustodyFaultKind::ByteLevel
        )
    }

    fn is_could_not_check(&self) -> bool {
        self.kind == DiskCustodyFaultKind::CouldNotCheck
    }
}

/// A change of the vault that is recorded, while its file is not in place yet
/// (`fos-phl4l.2`).
#[derive(Default)]
struct Unfinished {
    /// The file has its name, and only its directory is not synced.
    renamed: bool,
    why: String,
}

/// What an unlock found on the disk.
struct Restored {
    secrets: BTreeMap<String, SecretEntry>,
    tightened_egress_zones: BTreeSet<String>,
    custody: CustodyKey,
    /// It was in the pending file, so the change that made it is not finished.
    unfinished: bool,
}

struct RestoreFailure {
    code: &'static str,
    disk_fault: Option<DiskCustodyFault>,
}

impl SecretsVault {
    pub fn open(
        witness: HostedWitness,
        operator_passphrase: Option<&str>,
        seal_policy: SimulatedSealPolicy,
        initial_boot: ObservedBootProfile,
    ) -> Self {
        let next_audit_seq = witness.head_seq().saturating_add(1);
        let custody_cache = CachedWitnessCustody::from_records(witness.records());
        let log_dir = witness
            .log_path()
            .parent()
            .unwrap_or_else(|| Path::new("."));
        let disk_custody_unsettled =
            disk_verdict_fault(&inspect_custody_dir(log_dir, witness.records()));
        let seal_denial_text = Self::check_seal(&seal_policy, &initial_boot)
            .err()
            .map(|e| e.to_string());
        Self {
            operator_passphrase_digest: operator_passphrase.map(|p| blake3_hex(p.as_bytes())),
            seal_policy,
            observed_boot: initial_boot,
            unlocked_by: None,
            sealed_available: false,
            seal_denial_reason: None,
            seal_denial_text,
            secrets: BTreeMap::new(),
            refs: BTreeMap::new(),
            tightened_egress_zones: BTreeSet::new(),
            witness,
            next_audit_seq,
            custody: None,
            custody_cache,
            disk_custody_unsettled,
            unfinished: None,
            orphan_pending: None,
        }
    }

    pub(crate) fn witness(&self) -> &HostedWitness {
        &self.witness
    }

    pub(crate) fn witness_mut(&mut self) -> &mut HostedWitness {
        &mut self.witness
    }

    fn record_audit(
        &mut self,
        actor: &str,
        method: &str,
        summary: &str,
    ) -> Result<(), SecretError> {
        let op_id = format!("sec05-{}", self.next_audit_seq);
        let payload = JsonValue::obj(vec![
            ("actor", JsonValue::str_val(actor)),
            ("method", JsonValue::str_val(method)),
            ("summary", JsonValue::str_val(self.scrub_text(summary).0)),
        ]);
        self.witness
            .append(&op_id, actor, WitnessKind::OpCommit, payload)
            .map_err(SecretError::not_recorded)?;
        self.take_in_record();
        Ok(())
    }

    fn take_in_record(&mut self) {
        if let Ok(cache) = &mut self.custody_cache
            && let Some(tail) = self.witness.records().get(cache.applied_seq as usize..)
            && let Err(e) = cache.apply_all(tail)
        {
            self.custody_cache = Err(e);
        }
        // A number that no record has stays free. Otherwise the numbers get ahead of
        // the length of the log, and the next start gives one of them out again.
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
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

    fn check_seal(
        policy: &SimulatedSealPolicy,
        boot: &ObservedBootProfile,
    ) -> Result<(), SecretError> {
        if !boot.release_signed {
            return Err(SecretError::UnsignedReleaseRefused);
        }
        if boot.release_profile != policy.expected_release_profile {
            return Err(SecretError::ReleaseProfileMismatch {
                expected: policy.expected_release_profile.clone(),
                observed: boot.release_profile.clone(),
            });
        }
        if boot.host_config_digest != policy.host_config_digest {
            return Err(SecretError::HostConfigDigestMismatch {
                expected: policy.host_config_digest.clone(),
                observed: boot.host_config_digest.clone(),
            });
        }
        if boot.rollback_counter < policy.min_rollback_floor {
            return Err(SecretError::RollbackBelowFloor {
                observed: boot.rollback_counter,
                floor: policy.min_rollback_floor,
            });
        }
        Ok(())
    }

    fn evaluate_seal(&self) -> Result<(), SecretError> {
        Self::check_seal(&self.seal_policy, &self.observed_boot)
    }

    /// Simulate rebooting into a new signed update, permitted rollback, or
    /// altered release profile (`fos-pio9`). Never requires re-sealing when the
    /// boot profile satisfies the composite seal policy!
    pub fn set_observed_boot_profile(&mut self, boot: ObservedBootProfile) {
        self.observed_boot = boot;
        self.unlocked_by = None;
        self.sealed_available = false;
        self.seal_denial_reason = None;
        self.seal_denial_text = self.evaluate_seal().err().map(|e| e.to_string());
        match disk_verdict_fault(&self.inspect_disk_custody()) {
            Some(fault) => self.disk_custody_unsettled = Some(fault),
            None if self
                .disk_custody_unsettled
                .as_ref()
                .is_some_and(DiskCustodyFault::is_byte_level) =>
            {
                self.disk_custody_unsettled = None;
            }
            None => {}
        }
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
        if expected == PUBLIC_PASSPHRASE {
            return Err(SecretError::PassphraseIsPublic);
        }
        if !ct_eq_str(&blake3_hex(passphrase.as_bytes()), expected) {
            return Err(SecretError::InvalidOperatorPassphrase);
        }
        self.open_custody(operator_id, passphrase, true)
    }

    /// Give the vault another passphrase (`fos-phl4l.1`). This is the way out for one
    /// that was sealed with the passphrase of older versions. It is a change like any
    /// other, so after a stop at any point the vault opens with one of the two.
    ///
    /// The salt stays, because the Witness names it once and for all. The new
    /// passphrase gives another key with it.
    pub(crate) fn reseal(
        &mut self,
        operator_id: &str,
        old: &str,
        new: &str,
    ) -> Result<(), SecretError> {
        Self::validate_actor(operator_id)?;
        if new.is_empty() || new == old {
            return Err(SecretError::PassphraseNotNew);
        }
        if blake3_hex(new.as_bytes()) == PUBLIC_PASSPHRASE {
            return Err(SecretError::PassphraseIsPublic);
        }
        // An unlock would open an empty vault with `old` and record that.
        if matches!(
            self.inspect_disk_custody(),
            CustodyDiskVerdict::InOrder { sealed: None, .. }
        ) {
            return Err(SecretError::NothingSealed);
        }
        // Two records are written here, the unlock and the new passphrase. Whoever reads
        // this cannot know which of them is in doubt, so they must not lose either one.
        let keep_both = |error| match error {
            SecretError::OutcomeUnknown(why) => SecretError::OutcomeUnknown(format!(
                "keep both passphrases, because the next start opens the vault with one of them: {why}"
            )),
            known => known,
        };
        self.open_custody(operator_id, old, false)
            .map_err(keep_both)?;
        let Some(custody) = &mut self.custody else {
            return Err(SecretError::NothingSealed);
        };
        // A vault that was open already did not look at `old`.
        if CustodyKey::derive(old, custody.salt, true).key != custody.key {
            return Err(SecretError::InvalidOperatorPassphrase);
        }
        let key = CustodyKey::derive(new, custody.salt, true);
        let before = std::mem::replace(custody, key);
        let (secrets, zones) = (self.secrets.clone(), self.tightened_egress_zones.clone());
        let done = self.change_custody(operator_id, RESEAL, RESEALED, secrets, zones);
        if done.is_err() {
            // The file still needs the old one, and so does the next change.
            self.custody = Some(before);
        }
        done.map_err(keep_both)
    }

    /// Restore what the files have, if nobody did that yet, and open the vault.
    fn open_custody(
        &mut self,
        operator_id: &str,
        passphrase: &str,
        passphrase_verified: bool,
    ) -> Result<(), SecretError> {
        match self.evaluate_seal() {
            Ok(()) => {
                let restored = match self.prepare_restore_custody(passphrase, passphrase_verified) {
                    Ok(restored) => restored,
                    Err(failure) => {
                        let detail = format!("custody_unavailable:{}", failure.code);
                        self.unlocked_by = None;
                        self.sealed_available = false;
                        if let Some(fault) = failure.disk_fault {
                            self.disk_custody_unsettled = Some(fault);
                        }
                        self.record_refusal(operator_id, "secret.unlock_denied", &detail);
                        return Err(SecretError::Witness(detail));
                    }
                };
                if let Some(restored) = restored.as_ref() {
                    self.disk_custody_unsettled = restored.unfinished.then(|| DiskCustodyFault {
                        kind: DiskCustodyFaultKind::ByteLevel,
                        reason: PENDING_UNLOCK_REASON.into(),
                    });
                }
                self.record_audit(
                    operator_id,
                    "secret.unlock",
                    "vault_unlocked_composite_seal_ok",
                )?;
                if let Some(restored) = restored {
                    self.secrets = restored.secrets;
                    self.tightened_egress_zones = restored.tightened_egress_zones;
                    self.custody = Some(restored.custody);
                    self.disk_custody_unsettled = None;
                    if restored.unfinished {
                        // The log took the record of this unlock, so its end is
                        // synced, and with it the record of the change.
                        self.must_finish();
                    } else {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "`orphan_pending` keeps any removal failure, and the next request tries again"
                        )]
                        let _ = self.discard_orphan_pending();
                    }
                }
                self.unlocked_by = Some(operator_id.to_owned());
                self.sealed_available = true;
                self.seal_denial_reason = None;
                self.seal_denial_text = None;
                self.disk_custody_unsettled = None;
                Ok(())
            }
            Err(err) => {
                self.record_refusal(
                    operator_id,
                    "secret.unlock_denied",
                    &format!("seal_mismatch:{err:?}"),
                );
                self.unlocked_by = Some(operator_id.to_owned());
                self.sealed_available = false;
                self.seal_denial_text = Some(err.to_string());
                self.seal_denial_reason = Some(err.clone());
                Err(err)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.require_unlocked_and_unsealed().is_ok()
    }

    /// Read-only custody summary for capsules and diagnostics: returns only the
    /// lock/seal state or total/active counts, with no secret names or material.
    pub fn custody_summary(&self) -> VaultCustodySummary {
        if self.unlocked_by.is_none() {
            return VaultCustodySummary::Locked;
        }
        if !self.sealed_available {
            return if self.seal_denial_reason.is_some() {
                VaultCustodySummary::SealDenied
            } else {
                VaultCustodySummary::Locked
            };
        }
        let total = self.secrets.len();
        let active = self.secrets.values().filter(|e| !e.revoked).count();
        VaultCustodySummary::Unlocked { total, active }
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
        self.change_custody(
            operator_id,
            "secret.add",
            &format!("added:{secret_id}:v{new_ver}"),
            next_secrets,
            self.tightened_egress_zones.clone(),
        )?;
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
        self.change_custody(
            operator_id,
            "secret.rotate",
            &format!("rotated:{secret_id}:v{next_ver}"),
            next_secrets,
            self.tightened_egress_zones.clone(),
        )?;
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
        self.change_custody(
            operator_id,
            "secret.revoke",
            &format!("revoked:{secret_id}"),
            next_secrets,
            self.tightened_egress_zones.clone(),
        )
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
        self.change_custody(
            operator_id,
            "secret.r3_declassify",
            &format!(
                "unbrokered_disclosure:secret={secret_id}:zone={zone_id}:egress_tightened=true"
            ),
            self.secrets.clone(),
            next_zones,
        )?;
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
        // The file of the last change can still wait for its name (`fos-phl4l.2`).
        let waits = || {
            let file = fs::symlink_metadata(self.pending_path());
            self.unfinished.is_some() && file.is_ok_and(|file| file.is_file())
        };
        (custody_exists || waits())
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

    fn pending_path(&self) -> PathBuf {
        self.witness.log_path().with_file_name(PENDING_FILE)
    }

    fn inspect_disk_custody(&self) -> CustodyDiskVerdict {
        let log_dir = self
            .witness
            .log_path()
            .parent()
            .unwrap_or_else(|| Path::new("."));
        inspect_custody_dir(log_dir, self.witness.records())
    }

    /// Prepare to restore sealed credential state on an authorized unlock (`fos-k378y`)
    /// without mutating `self` until Witness audit succeeds.
    /// Refuses unless the state agrees with the Witness: no state for recorded
    /// credentials is `missing`, a change recorded after the seal is `stale`,
    /// another profile, release or passphrase is `mismatched`, a damaged or
    /// non-canonical file is `partial`, and versions, revocations or R3
    /// tightened-egress zones that disagree with the Witness are `lost_history`.
    /// Credential references and grants are never restored.
    ///
    /// A server that stopped after the record of a change left the state in the
    /// pending file (`fos-phl4l.2`). That file has to pass the same checks.
    fn prepare_restore_custody(
        &self,
        passphrase: &str,
        passphrase_verified: bool,
    ) -> Result<Option<Restored>, RestoreFailure> {
        if self.custody.is_some() {
            return Ok(None);
        }
        let verdict = self.inspect_disk_custody();
        let verdict_fault = disk_verdict_fault(&verdict);
        let (sealed, unfinished) = match verdict {
            CustodyDiskVerdict::InOrder { sealed: None, .. } => {
                let salt = os_random().map_err(|code| RestoreFailure {
                    code,
                    disk_fault: verdict_fault,
                })?;
                return Ok(Some(Restored {
                    secrets: BTreeMap::new(),
                    tightened_egress_zones: BTreeSet::new(),
                    custody: CustodyKey::derive(passphrase, salt, false),
                    unfinished: false,
                }));
            }
            CustodyDiskVerdict::InOrder {
                sealed: Some(sealed),
                ..
            } => (sealed, false),
            CustodyDiskVerdict::PendingUnlock { sealed } => (sealed, true),
            CustodyDiskVerdict::Failed { code, .. } => {
                return Err(RestoreFailure {
                    code,
                    disk_fault: verdict_fault,
                });
            }
            CustodyDiskVerdict::CouldNotCheck { .. } => {
                return Err(RestoreFailure {
                    code: "unreadable",
                    disk_fault: verdict_fault,
                });
            }
        };
        let (expected, _, expected_zones) =
            witness_custody(self.witness.records()).map_err(|code| RestoreFailure {
                code,
                disk_fault: Some(DiskCustodyFault {
                    kind: DiskCustodyFaultKind::ByteLevel,
                    reason: format!("custody_unavailable:{code}"),
                }),
            })?;
        let (secrets, tightened_egress_zones, custody) =
            sealed.open(passphrase, &self.seal_policy).map_err(|code| {
                // When the server already checked the passphrase (`unlock_vault`), AEAD
                // failure means either damage, a policy mismatch, or an older passphrase,
                // and custody must stay unsettled. When the passphrase is unverified
                // (`reseal`), a wrong guess proves nothing and preserves prior state.
                let disk_fault = if code == "mismatched" {
                    if passphrase_verified {
                        Some(DiskCustodyFault {
                            kind: DiskCustodyFaultKind::PostDecrypt,
                            reason: VERIFIED_UNLOCK_MISMATCH_REASON.into(),
                        })
                    } else {
                        verdict_fault
                    }
                } else {
                    Some(DiskCustodyFault {
                        kind: DiskCustodyFaultKind::PostDecrypt,
                        reason: format!("custody_unavailable:{code}"),
                    })
                };
                RestoreFailure { code, disk_fault }
            })?;
        let agrees = secrets.len() == expected.len()
            && secrets.values().all(|e| {
                expected.get(&e.secret_id)
                    == Some(&(e.version, e.all_historical_materials.len(), e.revoked))
            })
            && tightened_egress_zones == expected_zones;
        if !agrees {
            return Err(RestoreFailure {
                code: "lost_history",
                disk_fault: Some(DiskCustodyFault {
                    kind: DiskCustodyFaultKind::PostDecrypt,
                    reason: "custody_unavailable:lost_history".into(),
                }),
            });
        }
        Ok(Some(Restored {
            secrets,
            tightened_egress_zones,
            custody,
            unfinished,
        }))
    }

    /// Commit the custody salt digest to the Witness before the profile's first
    /// credential, so no Witness entry can outrun `CUSTODY_BIND`. That is a change
    /// of its own with an empty vault, so the salt is on the disk before the log
    /// names it (`fos-phl4l.2`).
    fn ensure_custody_bound(&mut self, actor: &str) -> Result<(), SecretError> {
        let salt = match &self.custody {
            Some(custody) if custody.bound => return Ok(()),
            Some(custody) => format!("salt:{}", blake3_hex(&custody.salt)),
            None => return Err(SecretError::Witness("no_custody_key".into())),
        };
        self.change_custody(
            actor,
            CUSTODY_BIND,
            &salt,
            self.secrets.clone(),
            self.tightened_egress_zones.clone(),
        )
    }

    /// Give the vault this state (`fos-phl4l.2`). The record makes the change real.
    /// The state is on the disk before that in the pending file, and the file gets
    /// its name after it. So a stop at any point leaves the old state or the new one.
    ///
    /// After an error the old state stays. If the log cannot tell whether it has the
    /// record, it takes no other one until `HostedWitness::settle` cut this one off,
    /// and without a record nobody uses or changes a credential.
    fn change_custody(
        &mut self,
        actor: &str,
        method: &str,
        summary: &str,
        secrets: BTreeMap<String, SecretEntry>,
        tightened_egress_zones: BTreeSet<String>,
    ) -> Result<(), SecretError> {
        // This needs the pending file, and the last change may need it still.
        self.finish_change()?;
        let change_id: [u8; 32] = os_random().map_err(|why| SecretError::Witness(why.into()))?;
        let payload = JsonValue::obj(vec![
            ("actor", JsonValue::str_val(actor)),
            ("method", JsonValue::str_val(method)),
            ("summary", JsonValue::str_val(summary)),
            // Without it, two attempts at one change could have the same hash. Then
            // the file of the first one would pass for the state of the second.
            ("change_id", JsonValue::str_val(hex_bytes(&change_id))),
        ]);
        let op_id = format!("sec05-{}", self.next_audit_seq);
        let pending = self.pending_path();
        let Some(custody) = &self.custody else {
            return Err(SecretError::Witness("no_custody_key".into()));
        };
        let ready = |record: &WitnessRecord| {
            let not_saved = |why: &dyn fmt::Display| {
                PlaneError::Io(format!("not recorded: the new state is not saved: {why}"))
            };
            let sealed = custody
                .seal(&self.seal_policy, record, &secrets, &tightened_egress_zones)
                .map_err(|why| not_saved(&why))?;
            // A name that is not synced is not enough. A power cut could take the file
            // and leave the record.
            durable::replace(&pending, sealed.as_bytes(), Some(0o600)).map_err(|failure| {
                let (Failure::Unchanged(why) | Failure::Unsettled(why)) = failure;
                not_saved(&why)
            })
        };
        self.witness
            .append_after(&op_id, actor, WitnessKind::OpCommit, payload, ready)
            .map_err(SecretError::not_recorded)?;
        self.take_in_record();
        self.secrets = secrets;
        self.tightened_egress_zones = tightened_egress_zones;
        if let Some(custody) = &mut self.custody {
            custody.bound = true;
        }
        self.must_finish();
        Ok(())
    }

    /// The change is recorded, so what is left cannot fail it any more.
    fn must_finish(&mut self) {
        self.unfinished = Some(Unfinished::default());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "`unfinished` keeps the failure, and the next request tries again"
        )]
        let _ = self.finish_change();
    }

    /// Remove an unneeded `secrets-custody.pending` after unlock confirmed that
    /// nothing recorded in the log depends on it (`fos-phl4l.2`). If removal or
    /// directory sync fails, record the error so custody stays unsettled and
    /// `finish_change` retries on the next request. If the file disappears while
    /// removal is unsettled, the directory must still be synced before settling.
    fn discard_orphan_pending(&mut self) -> Result<(), SecretError> {
        let pending = self.pending_path();
        let done = match fs::symlink_metadata(&pending) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if self.orphan_pending.is_some() {
                    durable::sync_dir_of(&pending).map_err(Failure::Unsettled)
                } else {
                    Ok(())
                }
            }
            Ok(meta) if meta.is_file() => durable::remove(&pending),
            Ok(_) => Err(Failure::Unchanged(io::Error::other(
                "pending custody path is not a regular file",
            ))),
            Err(e) => Err(Failure::Unchanged(e)),
        };
        match done {
            Ok(()) => {
                self.orphan_pending = None;
                Ok(())
            }
            Err(failure) => {
                let why = failure.to_string();
                self.orphan_pending = Some(why);
                Err(SecretError::Witness(format!(
                    "removing unneeded pending custody file did not settle: {failure}"
                )))
            }
        }
    }

    /// Put the file of the last change in its place, if that is still to do.
    pub(crate) fn finish_change(&mut self) -> Result<(), SecretError> {
        if self.custody.is_none()
            && self
                .disk_custody_unsettled
                .as_ref()
                .is_some_and(DiskCustodyFault::is_byte_level)
        {
            self.disk_custody_unsettled = disk_verdict_fault(&self.inspect_disk_custody());
        }
        if self.orphan_pending.is_some() {
            self.discard_orphan_pending()?;
        }
        let (pending, sealed) = (self.pending_path(), self.custody_path());
        let Some(left) = &mut self.unfinished else {
            return Ok(());
        };
        let done = if left.renamed {
            durable::sync_dir_of(&sealed).map_err(Failure::Unsettled)
        } else {
            durable::rename(&pending, &sealed)
        };
        if let Err(failure) = done {
            left.renamed |= matches!(failure, Failure::Unsettled(_));
            left.why = failure.to_string();
            return Err(SecretError::Witness(format!(
                "the last change is recorded, and its file is not in place: {failure}"
            )));
        }
        self.unfinished = None;
        Ok(())
    }

    /// Why the vault takes no change now, if its file is the reason.
    pub(crate) fn unfinished(&self) -> Option<&str> {
        self.unfinished.as_ref().map(|left| left.why.as_str())
    }

    /// Why vault custody cannot take changes now, excluding a normal locked state.
    pub(crate) fn custody_unsettled(&self) -> Option<&str> {
        if let Some(left) = &self.unfinished {
            return Some(left.why.as_str());
        }
        if let Some(why) = self.orphan_pending.as_deref() {
            return Some(why);
        }
        if let Err(why) = &self.custody_cache {
            return Some(*why);
        }
        if let Some(fault) = self.disk_custody_unsettled.as_ref() {
            return Some(fault.reason.as_str());
        }
        if let Some(why) = self.seal_denial_text.as_deref() {
            return Some(why);
        }
        if self.seal_denial_reason.is_some() {
            return Some("vault seal verification failed");
        }
        None
    }

    /// True when the only reason custody is unsettled is that a required file on disk
    /// could not be read (e.g. permission denied), rather than a proven custody fault.
    pub(crate) fn custody_unreadable_only(&self) -> bool {
        self.unfinished.is_none()
            && self.orphan_pending.is_none()
            && self.custody_cache.is_ok()
            && self.seal_denial_text.is_none()
            && self.seal_denial_reason.is_none()
            && self
                .disk_custody_unsettled
                .as_ref()
                .is_some_and(DiskCustodyFault::is_could_not_check)
    }
}

/// File type of a custody path observed without following symlinks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CustodyEntryKind {
    Missing,
    Regular,
    Symlink,
    Other,
}

/// Read-only filesystem interface for the shared byte-level custody check.
pub(crate) trait CustodyReader {
    fn stat_entry(&mut self, rel: &'static str) -> Result<CustodyEntryKind, io::Error>;
    fn read_regular(&mut self, rel: &'static str) -> Result<Vec<u8>, RegularReadError>;
}

struct DirCustodyReader<'a>(&'a Path);

impl CustodyReader for DirCustodyReader<'_> {
    fn stat_entry(&mut self, rel: &'static str) -> Result<CustodyEntryKind, io::Error> {
        match fs::symlink_metadata(self.0.join(rel)) {
            Ok(meta) if meta.file_type().is_symlink() => Ok(CustodyEntryKind::Symlink),
            Ok(meta) if meta.file_type().is_file() => Ok(CustodyEntryKind::Regular),
            Ok(_) => Ok(CustodyEntryKind::Other),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(CustodyEntryKind::Missing),
            Err(e) => Err(e),
        }
    }

    fn read_regular(&mut self, rel: &'static str) -> Result<Vec<u8>, RegularReadError> {
        read_regular_file(&self.0.join(rel))
    }
}

/// Byte-level verdict for `secrets-custody.sealed` and `secrets-custody.pending`
/// against verified `secrets-witness.log` records, without a passphrase.
pub(crate) enum CustodyDiskVerdict {
    /// `secrets-custody.sealed` fits the log (or nothing is recorded and there is
    /// no sealed file), and `secrets-custody.pending` is absent or a regular file
    /// regardless of its permissions; the next unlock removes any unneeded pending file.
    InOrder {
        sealed: Option<SealedCustody>,
        orphan_pending: bool,
    },
    /// `secrets-custody.sealed` is missing or older than the log while
    /// `secrets-custody.pending` fits the log; unsettled until unlock finishes it.
    PendingUnlock { sealed: SealedCustody },
    /// Custody files or log replay failed from the start.
    Failed {
        code: &'static str,
        detail: String,
        missing_file: Option<&'static str>,
    },
    /// A file that had to be checked could not be read or stat'ed.
    CouldNotCheck {
        rel: &'static str,
        permission_denied: bool,
        err: String,
    },
}

enum OneSealed {
    Missing,
    Fits(SealedCustody),
    Stale,
    Damaged {
        code: &'static str,
        detail: String,
    },
    Unreadable {
        rel: &'static str,
        permission_denied: bool,
        err: String,
    },
}

fn inspect_one_sealed<R: CustodyReader>(
    rel: &'static str,
    reader: &mut R,
    records: &[WitnessRecord],
    salt_digest: Option<&str>,
) -> OneSealed {
    match reader.stat_entry(rel) {
        Ok(CustodyEntryKind::Missing) => return OneSealed::Missing,
        Ok(CustodyEntryKind::Symlink) => {
            return OneSealed::Damaged {
                code: "unreadable",
                detail: format!("{rel} symlink refused"),
            };
        }
        Ok(CustodyEntryKind::Other) => {
            return OneSealed::Damaged {
                code: "unreadable",
                detail: format!("{rel} is not a regular file"),
            };
        }
        Err(e) => {
            return OneSealed::Unreadable {
                rel,
                permission_denied: e.kind() == ErrorKind::PermissionDenied,
                err: e.to_string(),
            };
        }
        Ok(CustodyEntryKind::Regular) => {}
    }
    let raw = match reader.read_regular(rel) {
        Ok(raw) => raw,
        Err(RegularReadError::NotRegular(e)) => {
            return OneSealed::Damaged {
                code: "unreadable",
                detail: format!("{rel} is not a regular file: {e}"),
            };
        }
        Err(RegularReadError::Io(e)) if e.kind() == ErrorKind::NotFound => {
            return OneSealed::Missing;
        }
        Err(RegularReadError::Io(e)) => {
            return OneSealed::Unreadable {
                rel,
                permission_denied: e.kind() == ErrorKind::PermissionDenied,
                err: e.to_string(),
            };
        }
    };
    match parse_sealed_custody(&raw, records, salt_digest) {
        Ok(sealed) => OneSealed::Fits(sealed),
        Err("stale") => OneSealed::Stale,
        Err(code) => OneSealed::Damaged {
            code,
            detail: format!("{rel} custody envelope invalid ({code})"),
        },
    }
}

/// Judge `secrets-custody.sealed` and `secrets-custody.pending` against verified
/// `secrets-witness.log` records on the bytes alone, without a passphrase.
/// Both `SecretsVault` (on open and unlock) and offline `doctor` call this rule.
pub(crate) fn inspect_custody_files<R: CustodyReader>(
    records: &[WitnessRecord],
    reader: &mut R,
) -> CustodyDiskVerdict {
    let pending_kind = match reader.stat_entry(PENDING_FILE) {
        Ok(CustodyEntryKind::Symlink) => {
            return CustodyDiskVerdict::Failed {
                code: "unreadable",
                detail: format!("{PENDING_FILE} symlink refused"),
                missing_file: None,
            };
        }
        Ok(CustodyEntryKind::Other) => {
            return CustodyDiskVerdict::Failed {
                code: "unreadable",
                detail: format!("{PENDING_FILE} is not a regular file"),
                missing_file: None,
            };
        }
        Ok(kind) => Ok(kind),
        Err(e) => Err(e),
    };

    let replay = match CachedWitnessCustody::from_records(records) {
        Ok(state) => state,
        Err(why) => {
            return CustodyDiskVerdict::Failed {
                code: why,
                detail: format!("secrets-witness.log custody replay failed: {why}"),
                missing_file: None,
            };
        }
    };
    let nothing_recorded = replay.is_empty();
    let salt_digest = replay.salt_digest();

    if nothing_recorded {
        let empty_verdict = |pending: &Result<CustodyEntryKind, io::Error>| match pending {
            Ok(CustodyEntryKind::Missing) => CustodyDiskVerdict::InOrder {
                sealed: None,
                orphan_pending: false,
            },
            Ok(CustodyEntryKind::Regular) => CustodyDiskVerdict::InOrder {
                sealed: None,
                orphan_pending: true,
            },
            Err(e) => CustodyDiskVerdict::CouldNotCheck {
                rel: PENDING_FILE,
                permission_denied: e.kind() == ErrorKind::PermissionDenied,
                err: e.to_string(),
            },
            Ok(CustodyEntryKind::Symlink | CustodyEntryKind::Other) => unreachable!(),
        };
        return match reader.stat_entry(CUSTODY_FILE) {
            Ok(CustodyEntryKind::Missing) => empty_verdict(&pending_kind),
            Ok(CustodyEntryKind::Symlink) => CustodyDiskVerdict::Failed {
                code: "unreadable",
                detail: format!("{CUSTODY_FILE} symlink refused"),
                missing_file: None,
            },
            Ok(CustodyEntryKind::Other) => CustodyDiskVerdict::Failed {
                code: "unreadable",
                detail: format!("{CUSTODY_FILE} is not a regular file"),
                missing_file: None,
            },
            Err(e) => CustodyDiskVerdict::CouldNotCheck {
                rel: CUSTODY_FILE,
                permission_denied: e.kind() == ErrorKind::PermissionDenied,
                err: e.to_string(),
            },
            Ok(CustodyEntryKind::Regular) => match reader.read_regular(CUSTODY_FILE) {
                Ok(raw) => {
                    let code = parse_sealed_custody(&raw, records, salt_digest)
                        .err()
                        .unwrap_or("mismatched");
                    CustodyDiskVerdict::Failed {
                        code,
                        detail: format!("{CUSTODY_FILE} custody envelope invalid ({code})"),
                        missing_file: None,
                    }
                }
                Err(RegularReadError::NotRegular(e)) => CustodyDiskVerdict::Failed {
                    code: "unreadable",
                    detail: format!("{CUSTODY_FILE} is not a regular file: {e}"),
                    missing_file: None,
                },
                Err(RegularReadError::Io(e)) if e.kind() == ErrorKind::NotFound => {
                    empty_verdict(&pending_kind)
                }
                // Nothing is recorded, so no bytes in `secrets-custody.sealed` can be valid;
                // presence alone proves the fault even when permissions prevent reading it.
                Err(RegularReadError::Io(_)) => CustodyDiskVerdict::Failed {
                    code: "mismatched",
                    detail: format!(
                        "{CUSTODY_FILE} is present while secrets-witness.log records no sealed custody"
                    ),
                    missing_file: None,
                },
            },
        };
    }

    match inspect_one_sealed(CUSTODY_FILE, reader, records, salt_digest) {
        OneSealed::Fits(sealed) => match pending_kind {
            Ok(CustodyEntryKind::Missing) => CustodyDiskVerdict::InOrder {
                sealed: Some(sealed),
                orphan_pending: false,
            },
            Ok(CustodyEntryKind::Regular) => CustodyDiskVerdict::InOrder {
                sealed: Some(sealed),
                orphan_pending: true,
            },
            Err(e) => CustodyDiskVerdict::CouldNotCheck {
                rel: PENDING_FILE,
                permission_denied: e.kind() == ErrorKind::PermissionDenied,
                err: e.to_string(),
            },
            Ok(CustodyEntryKind::Symlink | CustodyEntryKind::Other) => unreachable!(),
        },
        OneSealed::Damaged { code, detail } => CustodyDiskVerdict::Failed {
            code,
            detail,
            missing_file: None,
        },
        OneSealed::Unreadable {
            rel,
            permission_denied,
            err,
        } => CustodyDiskVerdict::CouldNotCheck {
            rel,
            permission_denied,
            err,
        },
        main @ (OneSealed::Missing | OneSealed::Stale) => {
            let (main_code, main_detail, main_missing) = match main {
                OneSealed::Missing => (
                    "missing",
                    format!(
                        "{CUSTODY_FILE} missing while secrets-witness.log records sealed custody"
                    ),
                    Some(CUSTODY_FILE),
                ),
                OneSealed::Stale => (
                    "stale",
                    format!(
                        "{CUSTODY_FILE} is stale behind a newer custody change in secrets-witness.log"
                    ),
                    None,
                ),
                _ => unreachable!(),
            };
            match pending_kind {
                Err(e) => CustodyDiskVerdict::CouldNotCheck {
                    rel: PENDING_FILE,
                    permission_denied: e.kind() == ErrorKind::PermissionDenied,
                    err: e.to_string(),
                },
                Ok(CustodyEntryKind::Missing) => CustodyDiskVerdict::Failed {
                    code: main_code,
                    detail: main_detail,
                    missing_file: main_missing,
                },
                Ok(CustodyEntryKind::Regular) => {
                    match inspect_one_sealed(PENDING_FILE, reader, records, salt_digest) {
                        OneSealed::Fits(sealed) => CustodyDiskVerdict::PendingUnlock { sealed },
                        OneSealed::Unreadable {
                            rel,
                            permission_denied,
                            err,
                        } => CustodyDiskVerdict::CouldNotCheck {
                            rel,
                            permission_denied,
                            err,
                        },
                        OneSealed::Damaged {
                            code: "unreadable",
                            detail,
                        } => CustodyDiskVerdict::Failed {
                            code: "unreadable",
                            detail,
                            missing_file: None,
                        },
                        OneSealed::Missing | OneSealed::Stale | OneSealed::Damaged { .. } => {
                            CustodyDiskVerdict::Failed {
                                code: main_code,
                                detail: main_detail,
                                missing_file: main_missing,
                            }
                        }
                    }
                }
                Ok(CustodyEntryKind::Symlink | CustodyEntryKind::Other) => unreachable!(),
            }
        }
    }
}

fn inspect_custody_dir(dir: &Path, records: &[WitnessRecord]) -> CustodyDiskVerdict {
    let mut reader = DirCustodyReader(dir);
    inspect_custody_files(records, &mut reader)
}

fn disk_verdict_fault(verdict: &CustodyDiskVerdict) -> Option<DiskCustodyFault> {
    match verdict {
        CustodyDiskVerdict::InOrder { .. } => None,
        CustodyDiskVerdict::PendingUnlock { .. } => Some(DiskCustodyFault {
            kind: DiskCustodyFaultKind::ByteLevel,
            reason: PENDING_UNLOCK_REASON.into(),
        }),
        CustodyDiskVerdict::Failed { code, .. } => Some(DiskCustodyFault {
            kind: DiskCustodyFaultKind::ByteLevel,
            reason: format!("custody_unavailable:{code}"),
        }),
        CustodyDiskVerdict::CouldNotCheck { .. } => Some(DiskCustodyFault {
            kind: DiskCustodyFaultKind::CouldNotCheck,
            reason: "custody_unavailable:unreadable".into(),
        }),
    }
}

/// The contents of a file with a sealed state.
pub(crate) struct SealedCustody {
    salt: [u8; 32],
    nonce: [u8; aead::NONCE_LEN],
    /// The record of the change that made this state.
    seq: u64,
    head: String,
    ciphertext: Vec<u8>,
    tag: [u8; aead::TAG_LEN],
}

type OpenCustody = (BTreeMap<String, SecretEntry>, BTreeSet<String>, CustodyKey);

impl SealedCustody {
    pub(crate) fn witness_seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn ciphertext_len(&self) -> usize {
        self.ciphertext.len()
    }

    fn open(
        mut self,
        passphrase: &str,
        policy: &SimulatedSealPolicy,
    ) -> Result<OpenCustody, &'static str> {
        let custody = CustodyKey::derive(passphrase, self.salt, true);
        let aad = custody_aad(policy, self.seq, &self.head);
        let buf = &mut self.ciphertext;
        aead::open_in_place(&custody.key, &self.nonce, &[&aad], buf, &self.tag)
            .map_err(|_| "mismatched")?;
        let restored = decode_custody(buf);
        scrub_bytes(buf);
        let (secrets, zones) = restored.ok_or("partial")?;
        Ok((secrets, zones, custody))
    }
}

/// Additional data for the sealed state: schema version, length-prefixed seal
/// policy fields, and the Witness record of the change that made the state.
fn custody_aad(policy: &SimulatedSealPolicy, seq: u64, head: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let push_lp = |buf: &mut Vec<u8>, bytes: &[u8]| {
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(bytes);
    };
    push_lp(&mut out, b"FOS-SEC05-CUSTODY-V2");
    out.extend_from_slice(&1u64.to_le_bytes()); // schema = 1
    push_lp(&mut out, policy.expected_release_profile.as_bytes());
    out.extend_from_slice(&policy.min_rollback_floor.to_le_bytes());
    push_lp(&mut out, policy.host_config_digest.as_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    push_lp(&mut out, head.as_bytes());
    out
}

impl CustodyKey {
    /// The content of the file for this state, sealed against the record of the
    /// change that makes it.
    fn seal(
        &self,
        policy: &SimulatedSealPolicy,
        record: &WitnessRecord,
        secrets: &BTreeMap<String, SecretEntry>,
        tightened_egress_zones: &BTreeSet<String>,
    ) -> Result<String, &'static str> {
        let nonce: [u8; aead::NONCE_LEN] = os_random()?;
        let seq = i64::try_from(record.seq).map_err(|_| "seq")?;
        let aad = custody_aad(policy, record.seq, &record.record_hash);
        let mut buf = encode_custody(secrets, tightened_egress_zones).into_bytes();
        let Ok(tag) = aead::seal_in_place(&self.key, &nonce, &[&aad], &mut buf) else {
            scrub_bytes(&mut buf);
            return Err("aead");
        };
        let sealed = JsonValue::obj(vec![
            ("schema", JsonValue::Int(1)),
            ("salt", JsonValue::str_val(hex_bytes(&self.salt))),
            ("nonce", JsonValue::str_val(hex_bytes(&nonce))),
            ("witness_seq", JsonValue::Int(seq)),
            (
                "witness_head",
                JsonValue::str_val(record.record_hash.as_str()),
            ),
            ("ciphertext", JsonValue::str_val(hex_bytes(&buf))),
            ("tag", JsonValue::str_val(hex_bytes(&tag))),
        ]);
        Ok(sealed.to_canonical_string())
    }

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

/// Parse and validate a sealed custody file's raw bytes against the vault's
/// verified Witness records and committed salt digest without decrypting.
pub(crate) fn parse_sealed_custody(
    raw: &[u8],
    records: &[WitnessRecord],
    salt_digest: Option<&str>,
) -> Result<SealedCustody, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "partial")?;
    let sealed = parse_json(text).map_err(|_| "partial")?;
    if text != sealed.to_canonical_string()
        || !sealed.as_object().is_some_and(|o| o.len() == 7)
        || sealed.get("schema").and_then(JsonValue::as_u64) != Some(1)
    {
        return Err("partial");
    }
    let bytes = |name: &str| sealed.get(name).and_then(JsonValue::as_str).and_then(unhex);
    let (Some(salt), Some(nonce), Some(ciphertext), Some(tag)) = (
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
    if salt_digest != Some(blake3_hex(&salt).as_str())
        || !records
            .iter()
            .any(|r| r.seq == seq && r.record_hash == head)
    {
        return Err("mismatched");
    }
    if records.iter().any(|r| r.seq > seq && custody_change(r)) {
        return Err("stale");
    }
    Ok(SealedCustody {
        salt,
        nonce,
        seq,
        head: head.to_owned(),
        ciphertext,
        tag,
    })
}

/// Incrementally tracked credential custody state derived from `secrets-witness.log`
/// (`fos-zckc7.13`), sharing the exact record parser used by full-log replay.
#[derive(Clone, Debug, Default)]
pub(crate) struct CachedWitnessCustody {
    view: CustodyView,
    salt_digest: Option<String>,
    tightened_zones: BTreeSet<String>,
    applied_seq: u64,
}

impl CachedWitnessCustody {
    pub(crate) fn from_records(records: &[WitnessRecord]) -> Result<Self, &'static str> {
        let mut cache = Self::default();
        cache.apply_all(records)?;
        Ok(cache)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.view.is_empty() && self.salt_digest.is_none() && self.tightened_zones.is_empty()
    }

    pub(crate) fn salt_digest(&self) -> Option<&str> {
        self.salt_digest.as_deref()
    }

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
                    | RESEAL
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
                // The credentials stay as they are.
                RESEAL if summary == RESEALED && self.salt_digest.is_some() => {
                    self.applied_seq = self.applied_seq.saturating_add(1);
                    return Ok(());
                }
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
    let cache = CachedWitnessCustody::from_records(records)?;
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
                | RESEAL
        )
    )
}

fn custody_change(record: &WitnessRecord) -> bool {
    matches!(
        record.payload.get("method").and_then(JsonValue::as_str),
        Some("secret.add" | "secret.rotate" | "secret.revoke" | "secret.r3_declassify" | RESEAL)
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

pub(crate) fn os_random<const N: usize>() -> Result<[u8; N], &'static str> {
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

pub(crate) fn hex_bytes(bytes: &[u8]) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::DiskStep::{self, Cut, Rename, Sync, SyncDir, Write};
    use crate::witness::settle_tests::{all_failed, fail, fail_after, profile, watch};
    use std::cell::RefCell;
    use std::mem::take;
    use std::os::unix::fs::PermissionsExt;
    use std::rc::Rc;

    const LOG: &str = "secrets-witness.log";
    const PASS: &str = "passphrase-of-the-tests";
    const NEW_PASS: &str = "another-of-the-tests";
    /// The files that a change of the vault writes.
    const FILES: [&str; 3] = [LOG, CUSTODY_FILE, PENDING_FILE];
    const VALUES: [&str; 5] = [
        "canary-one",
        "canary-two",
        "canary-three",
        "canary-four",
        "canary-later",
    ];
    /// The disk's part in one change.
    const STEPS: [DiskStep; 8] = [Write, Sync, Rename, SyncDir, Write, Sync, Rename, SyncDir];

    type Bytes = Option<Vec<u8>>;
    type Change = fn(&mut SecretsVault) -> Result<(), SecretError>;
    /// Each credential with its version, whether it is revoked, and all its values.
    /// Then the zones that got one.
    type State = (Vec<(String, u64, bool, Vec<String>)>, Vec<String>);

    /// Every kind of change, one after the other, and what its record says.
    const CHANGES: [(&str, Change); 5] = [
        ("added:key:v1", |v| add(v, "key", VALUES[0])),
        ("added:other:v1", |v| add(v, "other", VALUES[1])),
        ("rotated:key:v2", |v| {
            v.rotate_secret(&me(), "key", VALUES[2].into(), 1).map(drop)
        }),
        (
            "unbrokered_disclosure:secret=key:zone=z:egress_tightened=true",
            |v| {
                v.explicit_r3_declassify_to_zone(&me(), "key", "z")
                    .map(drop)
            },
        ),
        ("revoked:key", |v| v.revoke_secret(&me(), "key")),
    ];

    /// The state after so many of these changes.
    fn state(changes: usize) -> State {
        let entry = |id: &str, version, revoked, values: &[&str]| {
            let values = values.iter().map(ToString::to_string).collect();
            (id.to_owned(), version, revoked, values)
        };
        let secrets = match changes {
            0 => vec![],
            1 => vec![entry("key", 1, false, &["canary-one"])],
            2 => vec![
                entry("key", 1, false, &["canary-one"]),
                entry("other", 1, false, &["canary-two"]),
            ],
            _ => vec![
                entry("key", 2, changes == 5, &["canary-one", "canary-three"]),
                entry("other", 1, false, &["canary-two"]),
            ],
        };
        let zones = if changes < 4 {
            vec![]
        } else {
            vec!["z".into()]
        };
        (secrets, zones)
    }

    /// The same with one more credential, which `finish` adds.
    fn with_later(mut state: State) -> State {
        let later = ("later".into(), 1, false, vec!["canary-later".into()]);
        state.0.push(later);
        state.0.sort();
        state
    }

    fn me() -> VaultRole {
        VaultRole::OperatorUnlock {
            operator_id: "operator".into(),
        }
    }

    fn add(vault: &mut SecretsVault, id: &str, value: &str) -> Result<(), SecretError> {
        vault.add_secret(&me(), id, value.into()).map(drop)
    }

    /// The passphrase that older versions had built in, from its parts, so that no
    /// source has the whole text.
    fn public() -> String {
        ["frankenos", "operator", "unlock"].join("-")
    }

    /// Start on this profile and unlock the vault.
    fn unlocked(root: &Path) -> Result<SecretsVault, SecretError> {
        unlocked_with(root, PASS)
    }

    fn unlocked_with(root: &Path, passphrase: &str) -> Result<SecretsVault, SecretError> {
        let mut vault = started(root, Some(passphrase));
        vault.unlock_vault(&me(), passphrase)?;
        Ok(vault)
    }

    /// Start on this profile. The vault stays locked.
    fn started(root: &Path, passphrase: Option<&str>) -> SecretsVault {
        let log = HostedWitness::open(&ProfileJail::open(root).unwrap(), LOG).unwrap();
        let policy = SimulatedSealPolicy {
            expected_release_profile: "release".into(),
            min_rollback_floor: 1,
            host_config_digest: "config".into(),
        };
        let boot = ObservedBootProfile {
            release_profile: "release".into(),
            rollback_counter: 1,
            host_config_digest: "config".into(),
            release_signed: true,
        };
        SecretsVault::open(log, passphrase, policy, boot)
    }

    fn held(vault: &SecretsVault) -> State {
        let text = |value: &SecretBytes| String::from_utf8(value.as_slice().to_vec()).unwrap();
        let secrets = vault.secrets.iter().map(|(id, entry)| {
            assert_eq!(*id, entry.secret_id);
            let values: Vec<_> = entry.all_historical_materials.iter().map(text).collect();
            assert_eq!(values.last(), Some(&text(&entry.material)));
            (id.clone(), entry.version, entry.revoked, values)
        });
        let zones = vault.tightened_egress_zones.iter().cloned();
        (secrets.collect(), zones.collect())
    }

    /// A profile after so many changes.
    fn after(name: &str, changes: usize) -> PathBuf {
        let (root, _) = profile(name);
        for (n, (_, change)) in CHANGES.iter().enumerate().take(changes) {
            let mut vault = unlocked(&root).unwrap();
            assert_eq!(held(&vault), state(n));
            change(&mut vault).unwrap();
            assert_eq!(held(&vault), state(n + 1));
        }
        root
    }

    /// No file of the profile has a credential, its digest or the passphrase, and
    /// nobody else may read one, also while it is written.
    fn assert_quiet(root: &Path) {
        for file in fs::read_dir(root).unwrap() {
            let path = file.unwrap().path();
            if path.is_file() {
                assert_no_secret(&String::from_utf8_lossy(&fs::read(&path).unwrap()));
                let mode = fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{}", path.display());
            }
        }
    }

    fn assert_no_secret(text: &str) {
        let public = public();
        let words = VALUES.iter().chain([&PASS, &NEW_PASS]).copied();
        for secret in words.chain([public.as_str()]) {
            let digest = blake3_hex(secret.as_bytes());
            let digest = digest.strip_prefix("blake3:").unwrap_or(&digest);
            for form in [secret, &hex_bytes(secret.as_bytes()), digest] {
                assert!(!text.contains(form), "{form} is in {text}");
            }
        }
    }

    /// The log has the whole line of this change.
    fn recorded(log: &Bytes, summary: &str) -> bool {
        let log = String::from_utf8_lossy(log.as_deref().unwrap_or_default());
        let summary = format!("\"{summary}\"");
        let mut lines = log.split_inclusive('\n');
        lines.any(|line| line.ends_with('\n') && line.contains(&summary))
    }

    /// What a stop leaves. The last ones are what the system has. After a power cut
    /// it can be any of them, because nothing after the first one is synced yet. The
    /// two files change by one rename, so they belong together.
    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct Stop {
        logs: Vec<Bytes>,
        files: Vec<[Bytes; 2]>,
    }

    impl Stop {
        fn now(root: &Path) -> Self {
            let [log, main, pending] = FILES.map(|name| fs::read(root.join(name)).ok());
            Self {
                logs: vec![log],
                files: vec![[main, pending]],
            }
        }

        fn log(&self) -> &Bytes {
            self.logs.last().unwrap()
        }

        fn put(&self, root: &Path) {
            let [main, pending] = self.files.last().unwrap();
            for (name, bytes) in FILES.iter().zip([self.log(), main, pending]) {
                let path = root.join(name);
                match bytes {
                    Some(bytes) => {
                        fs::write(&path, bytes).unwrap();
                        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
                    }
                    None if path.exists() => fs::remove_file(path).unwrap(),
                    None => {}
                }
            }
        }
    }

    struct Seen {
        root: PathBuf,
        disk: Stop,
        steps: Vec<DiskStep>,
        /// The last step, if it was one of the log or of the directory.
        last: Option<DiskStep>,
        stops: BTreeMap<Stop, String>,
    }

    impl Seen {
        /// All that a stop before the next step can leave.
        fn look(&mut self, next: Option<DiskStep>) -> Vec<Stop> {
            assert_quiet(&self.root);
            let now = Stop::now(&self.root);
            match self.last {
                Some(Sync) => self.disk.logs.clear(),
                Some(SyncDir) => self.disk.files.clear(),
                _ => {}
            }
            if self.disk.logs.last() != now.logs.last() {
                self.disk.logs.extend(now.logs);
            }
            if self.disk.files.last() != now.files.last() {
                self.disk.files.extend(now.files);
            }
            let mut logs = self.disk.logs.clone();
            for pair in self.disk.logs.windows(2) {
                let [Some(old), Some(new)] = pair else {
                    continue;
                };
                // A part of a line can be there too.
                if let Some(line) = new.strip_prefix(old.as_slice()) {
                    let parts = [1, line.len() / 2, line.len() - 1];
                    logs.extend(parts.map(|len| Some(new[..old.len() + len].to_vec())));
                }
            }
            let mut stops = vec![self.disk.clone()];
            for log in logs {
                stops.extend(self.disk.files.iter().map(|files| Stop {
                    logs: vec![log.clone()],
                    files: vec![files.clone()],
                }));
            }
            for stop in &stops {
                let place = || format!("after {:?}", self.steps);
                self.stops.entry(stop.clone()).or_insert_with(place);
            }
            let names = fs::read_dir(&self.root).unwrap();
            let mut names = names.map(|file| file.unwrap().file_name());
            let of_the_log = !names.any(|name| name.to_string_lossy().starts_with(".fos-tmp-"));
            self.last = next.filter(|step| *step != Sync || of_the_log);
            self.steps.extend(next);
            stops
        }
    }

    /// Every stop during `work`, which begins with this disk, and the ones after it.
    fn stops(
        root: &Path,
        begin: &Stop,
        work: impl FnOnce(),
    ) -> (BTreeMap<Stop, String>, Vec<Stop>, Vec<DiskStep>) {
        let seen = Rc::new(RefCell::new(Seen {
            root: root.to_owned(),
            disk: begin.clone(),
            steps: Vec::new(),
            last: None,
            stops: BTreeMap::new(),
        }));
        let watched = Rc::clone(&seen);
        let look = move |step| {
            watched.borrow_mut().look(Some(step));
        };
        watch(look, work);
        let mut seen = seen.borrow_mut();
        let end = seen.look(None);
        (take(&mut seen.stops), end, take(&mut seen.steps))
    }

    /// Stop one change at every point, and each recovery from that at every point.
    fn stop_everywhere(done: usize) {
        let (summary, change) = CHANGES[done];
        let root = after(&format!("stop-{done}"), done);
        let mut vault = unlocked(&root).unwrap();
        let begin = Stop::now(&root);
        let (found, end, _) = stops(&root, &begin, || change(&mut vault).unwrap());
        // What the caller was told stays, whatever happens.
        assert!(end.iter().all(|stop| recorded(stop.log(), summary)));
        let expected = |stop: &Stop| state(done + usize::from(recorded(stop.log(), summary)));
        let open = |stop: &Stop, place: &str| {
            let vault = unlocked(&root);
            let vault = vault.unwrap_or_else(|e| panic!("{summary}, stopped {place}: {e}"));
            assert_eq!(held(&vault), expected(stop), "{summary}, stopped {place}");
            vault
        };
        let (mut before, mut with, mut again) = (0, 0, 0);
        for (stop, place) in &found {
            stop.put(&root);
            let (nested, ..) = stops(&root, stop, || drop(open(stop, place)));
            // The vault works as before, and a file that was left is not in the way.
            let mut vault = open(stop, place);
            add(&mut vault, "later", VALUES[4]).unwrap();
            let wanted = with_later(expected(stop));
            assert_eq!(held(&vault), wanted, "{summary}, stopped {place}");
            assert_eq!(held(&unlocked(&root).unwrap()), wanted);
            for (second, then) in &nested {
                second.put(&root);
                open(second, &format!("{place}, and then {then}"));
            }
            again += nested.len();
            *(if recorded(stop.log(), summary) {
                &mut with
            } else {
                &mut before
            }) += 1;
        }
        println!("VAULT_STOPS|{summary}|old={before}|new={with}|in_recovery={again}");
        assert!(before > 3 && with > 3 && again > found.len());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fos_phl4l_2_a_stop_at_any_point_leaves_the_old_or_the_new_state() {
        std::thread::scope(|threads| {
            for done in 0..CHANGES.len() {
                threads.spawn(move || stop_everywhere(done));
            }
        });
    }

    /// A file that somebody can find under one of the two names. `change` is the one
    /// that it belongs to, 0 if that is none of this log.
    #[derive(Clone, Copy)]
    struct Found<'a> {
        name: &'a str,
        change: usize,
        bytes: Option<&'a Vec<u8>>,
    }

    impl Found<'_> {
        /// Why this file is not the one of the last change in the log.
        fn refused(self, last: usize) -> Option<&'static str> {
            match self.name {
                "missing" => Some("missing"),
                "half" | "empty" => Some("partial"),
                _ if self.change == 0 || self.change > last => Some("mismatched"),
                _ if self.change < last => Some("stale"),
                _ => None,
            }
        }
    }

    /// Every main file with every pending file, all of these, for one log.
    fn open_with_all(at: usize, last: usize, log: &Bytes, files: &[Found<'_>]) -> [usize; 2] {
        let (root, _) = profile(&format!("files-{at}"));
        let values = VALUES[..last.saturating_sub(1)].iter();
        let values: Vec<String> = values.map(ToString::to_string).collect();
        // The first change is the one of the salt, and it brings no credential.
        let key = (last > 1).then(|| ("key".to_owned(), last as u64 - 1, false, values));
        let state: State = (key.into_iter().collect(), vec![]);
        let (mut opened, mut refused) = (0, 0);
        for main in files {
            for pending in files {
                let case = format!("log {at}, main={} pending={}", main.name, pending.name);
                let given = [main.bytes.cloned(), pending.bytes.cloned()];
                let stop = Stop {
                    logs: vec![log.clone()],
                    files: vec![given.clone()],
                };
                stop.put(&root);
                // Nothing is recorded yet, and nothing is there.
                let fresh = last == 0 && main.name == "missing";
                let expected = match main.refused(last).filter(|_| !fresh) {
                    None if main.name == "damaged" => Err("mismatched"),
                    // The main file is the state, so the unlock removes the other one.
                    None => Ok([main.bytes.cloned(), None]),
                    Some(why @ ("missing" | "stale")) => match pending.refused(last) {
                        None if pending.name == "damaged" => Err("mismatched"),
                        None => Ok([pending.bytes.cloned(), None]),
                        Some(_) => Err(why),
                    },
                    Some(why) => Err(why),
                };
                let vault = unlocked(&root);
                let left = Stop::now(&root).files.remove(0);
                match expected {
                    Err(why) => {
                        let why = format!("custody_unavailable:{why}");
                        let error = vault.err();
                        assert_eq!(error, Some(SecretError::Witness(why)), "{case}");
                        assert!(left == given, "{case}: other files than before");
                        refused += 1;
                    }
                    Ok(files) => {
                        let mut vault = vault.unwrap_or_else(|e| panic!("{case}: {e}"));
                        assert_eq!(held(&vault), state, "{case}");
                        assert!(left == files, "{case}: other files than expected");
                        // The next change does not mind what was left.
                        add(&mut vault, "later", VALUES[4]).unwrap();
                        let state = with_later(state.clone());
                        assert_eq!(held(&unlocked(&root).unwrap()), state, "{case}");
                        opened += 1;
                    }
                }
            }
        }
        fs::remove_dir_all(root).unwrap();
        [opened, refused]
    }

    #[test]
    fn fos_phl4l_2_only_the_file_of_the_last_change_opens() {
        /// The files after the salt and after each value of one credential, and the log.
        fn history(name: &str) -> (PathBuf, Vec<Stop>) {
            let (root, _) = profile(name);
            let salt = unlocked(&root).unwrap().ensure_custody_bound("operator");
            salt.unwrap();
            let mut disks = vec![Stop::now(&root)];
            for value in &VALUES[..3] {
                add(&mut unlocked(&root).unwrap(), "key", value).unwrap();
                disks.push(Stop::now(&root));
            }
            (root, disks)
        }
        let main = |stop: &Stop| stop.files[0][0].clone().unwrap();
        let (root, disks) = history("files");
        let (other, foreign) = history("files-other");
        // The same change from the same log, with another value. It has the same
        // number, version and summary.
        disks[2].put(&other);
        add(&mut unlocked(&other).unwrap(), "key", VALUES[3]).unwrap();
        let abandoned = main(&Stop::now(&other));
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(other).unwrap();
        let foreign = main(&foreign[3]);
        let [salt, first, old, new] = [0, 1, 2, 3].map(|n| main(&disks[n]));
        let mut damaged = new.clone();
        let text = String::from_utf8_lossy(&new);
        let at = text.find("\"ciphertext\":\"").unwrap() + 14;
        damaged[at] = if new[at] == b'0' { b'1' } else { b'0' };
        let half = new[..new.len() / 2].to_vec();
        let empty = Vec::new();
        let files = [
            ("missing", 0, None),
            ("salt", 1, Some(&salt)),
            ("first", 2, Some(&first)),
            ("old", 3, Some(&old)),
            ("new", 4, Some(&new)),
            ("damaged", 4, Some(&damaged)),
            ("abandoned", 0, Some(&abandoned)),
            ("foreign", 0, Some(&foreign)),
            ("half", 0, Some(&half)),
            ("empty", 0, Some(&empty)),
        ];
        let files = files.map(|(name, change, bytes)| Found {
            name,
            change,
            bytes,
        });

        // No log, the log before each change, with a part of its line, and all of it.
        let whole = disks[3].log().clone().unwrap();
        let (mut logs, mut end) = (vec![(0, None)], 0);
        for line in whole.split_inclusive(|b| *b == b'\n') {
            let text = String::from_utf8_lossy(line);
            if text.contains("\"secret.custody_bind\"") || text.contains("\"added:key:v") {
                let last = logs.len() / 2;
                logs.push((last, Some(whole[..end].to_vec())));
                logs.push((last, Some(whole[..end + line.len() / 2].to_vec())));
            }
            end += line.len();
        }
        logs.push((logs.len() / 2, Some(whole)));
        let lasts: Vec<usize> = logs.iter().map(|(last, _)| *last).collect();
        assert_eq!(lasts, [0, 0, 0, 1, 1, 2, 2, 3, 3, 4]);
        let counts: Vec<[usize; 2]> = std::thread::scope(|threads| {
            let mut running = Vec::new();
            for (at, (last, log)) in logs.iter().enumerate() {
                let files = &files;
                running.push(threads.spawn(move || open_with_all(at, *last, log, files)));
            }
            let ended = running.into_iter().map(|thread| thread.join().unwrap());
            ended.collect()
        });
        let [opened, refused] = [0, 1].map(|n| counts.iter().map(|count| count[n]).sum::<usize>());
        println!("VAULT_FILES|opened={opened}|refused={refused}");
        // With `last` changes, a good main file opens with all ten pending files, and a
        // good pending file with a missing main file and with each older one.
        let good = lasts.iter().map(|last| 10 + last).sum::<usize>();
        assert_eq!((opened, refused), (good, 1000 - good));
        assert_eq!(good, 116);
    }

    /// A stop left the last change with its file still pending. Now the disk refuses
    /// each step of the unlock that finishes it.
    #[test]
    fn fos_phl4l_2_a_failed_step_of_an_unlock_loses_nothing() {
        let root = after("unlock", 4);
        let mut vault = unlocked(&root).unwrap();
        fail_after(1, &[Rename]);
        vault.revoke_secret(&me(), "key").unwrap();
        assert!(all_failed());
        drop(vault);
        let found = Stop::now(&root);
        assert!(found.files[0][1].is_some());
        let steps = stops(&root, &found, || drop(unlocked(&root).unwrap())).2;
        // The end of the log, the record of the unlock, and then the file.
        assert_eq!(steps, [Write, Sync, Write, Sync, Rename, SyncDir]);
        for (n, step) in steps.iter().enumerate() {
            let place = format!("step {n}, {step:?}");
            found.put(&root);
            fail_after(steps[..n].iter().filter(|s| *s == step).count(), &[*step]);
            let vault = unlocked(&root);
            assert!(all_failed(), "{place}");
            if n < 4 {
                let error = vault.err().unwrap_or_else(|| panic!("{place}: it opened"));
                assert_no_secret(&error.to_string());
                // Both files stay as they were.
                assert!(Stop::now(&root).files == found.files, "{place}");
            } else {
                let mut vault = vault.unwrap_or_else(|e| panic!("{place}: {e}"));
                assert_eq!(held(&vault), state(5), "{place}");
                assert!(vault.unfinished().is_some(), "{place}");
                fail(&[*step]);
                add(&mut vault, "later", VALUES[4]).unwrap_err();
                assert!(all_failed(), "{place}");
                vault.finish_change().unwrap();
            }
            assert_eq!(held(&unlocked(&root).unwrap()), state(5), "{place}");
            assert_eq!(Stop::now(&root).files[0][1], None, "{place}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    /// A reference to `key`, or to `other`, that somebody got before.
    fn sign(vault: &mut SecretsVault, id: &str) -> Result<(), SecretError> {
        let client = "client".to_owned();
        let request = BrokerSignRequest {
            ref_id: format!("ref-{id}"),
            client_id: client.clone(),
            session_binding: "session".into(),
            destination: "destination".into(),
            payload_digest: "payload".into(),
        };
        vault
            .broker_sign(&VaultRole::BrokerClient { client_id: client }, &request)
            .map(drop)
    }

    fn refer(vault: &mut SecretsVault, id: &str) {
        let reference = CredentialRef {
            ref_id: format!("ref-{id}"),
            client_id: "client".into(),
            secret_id: id.into(),
            adapter: "adapter".into(),
            allowed_destination: "destination".into(),
            allowed_ops: BTreeSet::from([CustodyOp::SignRequest]),
            bound_session_id: "session".into(),
            remaining_uses: 9,
        };
        vault.issue_credential_ref(&me(), reference).unwrap();
        sign(vault, id).unwrap();
    }

    /// The disk refuses each step of each change once, while the server runs.
    #[test]
    fn fos_phl4l_2_a_failed_step_keeps_the_old_state_or_is_done_later() {
        let (copy, _) = profile("step-copy");
        for (done, (_, change)) in CHANGES.iter().enumerate() {
            // The first credential comes after the record of the salt.
            let steps = STEPS.repeat(if done == 0 { 2 } else { 1 });
            let root = after(&format!("step-{done}"), done);
            let begin = Stop::now(&root);
            let mut vault = unlocked(&root).unwrap();
            let seen = stops(&root, &begin, || change(&mut vault).unwrap()).2;
            assert_eq!(seen, steps);
            for (n, step) in steps.iter().enumerate() {
                let place = format!("change {done}, step {n}, {step:?}");
                begin.put(&root);
                let mut vault = unlocked(&root).unwrap();
                if done == 4 {
                    refer(&mut vault, "key");
                    refer(&mut vault, "other");
                }
                fail_after(steps[..n].iter().filter(|s| *s == step).count(), &[*step]);
                let result = change(&mut vault);
                assert!(all_failed(), "{place}");
                // Two steps come after the record.
                let real = n % STEPS.len() > 5;
                assert_eq!(result.is_ok(), real, "{place}: {result:?}");
                if let Err(error) = result {
                    assert_no_secret(&error.to_string());
                }
                let now = state(done + usize::from(real));
                assert_eq!(held(&vault), now, "{place}");
                Stop::now(&root).put(&copy);
                assert_eq!(held(&unlocked(&copy).unwrap()), now, "{place}");
                if done == 4 {
                    let gone = Err(SecretError::SecretRevoked("key".into()));
                    let wanted = if real { gone } else { Ok(()) };
                    assert_eq!(sign(&mut vault, "key"), wanted, "{place}");
                    assert_eq!(sign(&mut vault, "other"), Ok(()), "{place}");
                }
                // While the file is not in its place, there is no other change.
                let left = n >= steps.len() - 2;
                assert_eq!(vault.unfinished().is_some(), left, "{place}");
                if left {
                    let log = Stop::now(&root).logs;
                    fail(&[*step]);
                    let error = add(&mut vault, "later", VALUES[4]).unwrap_err();
                    assert!(all_failed(), "{place}");
                    assert_no_secret(&error.to_string());
                    assert_eq!(held(&vault), now, "{place}");
                    assert!(Stop::now(&root).logs == log, "{place}: a record");
                    vault.finish_change().unwrap();
                    assert_eq!(vault.unfinished(), None);
                }
                if !real {
                    change(&mut vault).unwrap();
                    assert_eq!(held(&vault), state(done + 1), "{place}");
                }
                assert_eq!(held(&unlocked(&root).unwrap()), state(done + 1), "{place}");
                assert_eq!(Stop::now(&root).files[0][1], None, "{place}");
                assert_quiet(&root);
            }
            fs::remove_dir_all(root).unwrap();
        }
        fs::remove_dir_all(copy).unwrap();
    }

    /// The first file of a vault does not get its name. The vault has all that the
    /// log says, so only its own changes wait for that.
    #[test]
    fn fos_phl4l_2_a_workspace_does_not_wait_for_the_file() {
        let (root, jail) = profile("no-name");
        let covers = |vault: &SecretsVault| {
            SecretsVault::covers_workspace_history(Some(vault), &jail).unwrap()
        };
        let mut vault = unlocked(&root).unwrap();
        // The name of the first pending file is no problem.
        fail_after(1, &[Rename, Rename]);
        add(&mut vault, "key", VALUES[0]).unwrap_err();
        assert!(all_failed());
        let waiting = Stop::now(&root);
        assert_eq!(waiting.files[0][0], None);
        assert!(covers(&vault));
        // Without its file, no other server could open the vault.
        fs::remove_file(root.join(PENDING_FILE)).unwrap();
        assert!(!covers(&vault));
        waiting.put(&root);
        add(&mut vault, "key", VALUES[0]).unwrap();
        assert!(covers(&vault));
        // Without a change that waits, a file that is gone is a loss.
        fs::remove_file(root.join(CUSTODY_FILE)).unwrap();
        assert!(!covers(&vault));
        fs::remove_dir_all(root).unwrap();
    }

    /// Written by the code of `1f6397cd`: a credential, a rotation and a disclosure.
    const OLD_LOG: &str = concat!(
        r#"{"kind":"OpCommit","op_id":"sec05-1","payload":{"actor":"operator","method":"secret.unlock","summary":"vault_unlocked_composite_seal_ok"},"prev_hash":"blake3:0000000000000000000000000000000000000000000000000000000000000000","principal":"operator","record_hash":"blake3:c5c87d0f0354d9bf5d016f668b1f56f944503e82a53aaecb77a48324ce83143d","seq":1}"#,
        "\n",
        r#"{"kind":"OpCommit","op_id":"sec05-2","payload":{"actor":"operator","method":"secret.custody_bind","summary":"salt:blake3:42dd5c9b6a82014fd4a09d89bfef127043c1e40eed3b7101a5b59d096f767b2f"},"prev_hash":"blake3:c5c87d0f0354d9bf5d016f668b1f56f944503e82a53aaecb77a48324ce83143d","principal":"operator","record_hash":"blake3:d9c99646b95b052a1abe4d0b0a499bf61f70fb810ba6e3d8b0d77f29c084910b","seq":2}"#,
        "\n",
        r#"{"kind":"OpCommit","op_id":"sec05-3","payload":{"actor":"operator","method":"secret.add","summary":"added:key:v1"},"prev_hash":"blake3:d9c99646b95b052a1abe4d0b0a499bf61f70fb810ba6e3d8b0d77f29c084910b","principal":"operator","record_hash":"blake3:00c6c877ff5538752f09dca0f59c5c4465fafa565ad21122d6b65e734bdc0eb8","seq":3}"#,
        "\n",
        r#"{"kind":"OpCommit","op_id":"sec05-4","payload":{"actor":"operator","method":"secret.rotate","summary":"rotated:key:v2"},"prev_hash":"blake3:00c6c877ff5538752f09dca0f59c5c4465fafa565ad21122d6b65e734bdc0eb8","principal":"operator","record_hash":"blake3:937d744d5fea90560f2dc6323f05cd6d96561cb85442cd3a3d27bddaade742d1","seq":4}"#,
        "\n",
        r#"{"kind":"OpCommit","op_id":"sec05-5","payload":{"actor":"operator","method":"secret.r3_declassify","summary":"unbrokered_disclosure:secret=key:zone=z:egress_tightened=true"},"prev_hash":"blake3:937d744d5fea90560f2dc6323f05cd6d96561cb85442cd3a3d27bddaade742d1","principal":"operator","record_hash":"blake3:6252f95a35d45d43573db7e65697e402a2a8b61adfc2d4b27e5a3918445988b8","seq":5}"#,
        "\n",
    );
    const OLD_FILE: &str = r#"{"ciphertext":"ff8eb9542ddbaf6505a490f0b8aa23d2739d6088669b52cc328581e6e5cb90f2c745dba77a1b7c5c6f7e6b7175036f868a68ca14a8cd189001e65c1143dec273568baa3f4c59bcba21d170978624acdf7d59adda54fc0a67647ce187ca08e4e8438cf897ef8ebd1041e8aa1bfa78d57317d25b8dc089a807113779f3258dd34f9d7e79bbf94865849228c8e36026c707edbddd","nonce":"c0a4a72569e4885cdc560e02","salt":"1f5558253a5872f87e86fe509957e4a1e720b55d40bca7d3ce9f48ac1555ae9a","schema":1,"tag":"3bad7e0bac6422278cf5e6d09a6bda02","witness_head":"blake3:6252f95a35d45d43573db7e65697e402a2a8b61adfc2d4b27e5a3918445988b8","witness_seq":5}"#;

    #[test]
    fn fos_phl4l_2_a_profile_from_before_opens() {
        let (root, _) = profile("before");
        fs::write(root.join(LOG), OLD_LOG).unwrap();
        fs::write(root.join(CUSTODY_FILE), OLD_FILE).unwrap();
        let values = vec![VALUES[0].into(), VALUES[2].into()];
        let state: State = (vec![("key".into(), 2, false, values)], vec!["z".into()]);
        let mut vault = unlocked(&root).unwrap();
        assert_eq!(held(&vault), state);
        add(&mut vault, "later", VALUES[4]).unwrap();
        assert_eq!(held(&unlocked(&root).unwrap()), with_later(state));
        fs::remove_dir_all(root).unwrap();
    }

    /// This passphrase opens the vault, and the other one does not.
    fn opens_with(root: &Path, passphrase: &str, other: &str, place: &str) -> SecretsVault {
        let mismatched = SecretError::Witness("custody_unavailable:mismatched".into());
        let refused = unlocked_with(root, other).err();
        assert_eq!(refused.as_ref(), Some(&mismatched), "{place}");
        // It says what to do with a vault of an older version.
        let told = refused.unwrap().to_string();
        assert!(told.contains("hosted-plane vault-reseal"), "{told}");
        assert_no_secret(&told);
        unlocked_with(root, passphrase).unwrap_or_else(|e| panic!("{place}: {e}"))
    }

    /// A new passphrase is a change like the others. The log says which of the two
    /// opens the vault after a stop at any point.
    #[test]
    fn fos_phl4l_1_a_stop_leaves_the_old_or_the_new_passphrase() {
        let root = after("reseal", 5);
        let begin = Stop::now(&root);
        let mut vault = started(&root, None);
        let work = || vault.reseal("operator", PASS, NEW_PASS).unwrap();
        let (found, end, seen) = stops(&root, &begin, work);
        // First comes the record of the unlock.
        let steps = [[Write, Sync].as_slice(), &STEPS].concat();
        assert_eq!(seen, steps);
        assert!(end.iter().all(|stop| recorded(stop.log(), RESEALED)));
        let (mut old, mut new) = (0, 0);
        for (stop, place) in &found {
            stop.put(&root);
            let (passphrase, other) = if recorded(stop.log(), RESEALED) {
                new += 1;
                (NEW_PASS, PASS)
            } else {
                old += 1;
                (PASS, NEW_PASS)
            };
            let mut vault = opens_with(&root, passphrase, other, place);
            assert_eq!(held(&vault), state(5), "{place}");
            add(&mut vault, "later", VALUES[4]).unwrap();
            let vault = opens_with(&root, passphrase, other, place);
            assert_eq!(held(&vault), with_later(state(5)), "{place}");
        }
        println!("VAULT_RESEAL|old={old}|new={new}");
        assert!(old > 3 && new > 3);

        // The disk refuses each step once, and the vault goes on.
        for (n, step) in steps.iter().enumerate() {
            let place = format!("step {n}, {step:?}");
            begin.put(&root);
            let mut vault = unlocked(&root).unwrap();
            fail_after(steps[..n].iter().filter(|s| *s == step).count(), &[*step]);
            let result = vault.reseal("operator", PASS, NEW_PASS);
            assert!(all_failed(), "{place}");
            // Two steps come after the record.
            let real = n >= steps.len() - 2;
            assert_eq!(result.is_ok(), real, "{place}: {result:?}");
            let (passphrase, other) = match result {
                Ok(()) => (NEW_PASS, PASS),
                Err(error) => {
                    assert_no_secret(&error.to_string());
                    (PASS, NEW_PASS)
                }
            };
            add(&mut vault, "later", VALUES[4]).unwrap();
            let vault = opens_with(&root, passphrase, other, &place);
            assert_eq!(held(&vault), with_later(state(5)), "{place}");
        }

        // The disk takes the record, does not say so, and does not let it be cut off.
        // Who loses one of the passphrases now can lose every credential.
        let doubt = |vault: &mut SecretsVault, syncs: usize| {
            fail_after(syncs, &[Sync, Cut]);
            let error = vault.reseal("operator", PASS, NEW_PASS).unwrap_err();
            assert!(all_failed());
            assert!(matches!(error, SecretError::OutcomeUnknown(_)), "{error}");
            assert!(error.to_string().contains("keep both passphrases"));
            assert_no_secret(&error.to_string());
        };
        // It is the record of the unlock.
        begin.put(&root);
        doubt(&mut started(&root, None), 0);
        assert_eq!(held(&opens_with(&root, PASS, NEW_PASS, "unlock")), state(5));
        // It is the record of the new passphrase.
        begin.put(&root);
        let (copy, _) = profile("reseal-doubt");
        let mut vault = unlocked(&root).unwrap();
        doubt(&mut vault, 2);
        Stop::now(&root).put(&copy);
        let vault_of_the_copy = opens_with(&copy, NEW_PASS, PASS, "recorded");
        assert_eq!(held(&vault_of_the_copy), state(5));
        vault.witness_mut().settle();
        add(&mut vault, "later", VALUES[4]).unwrap();
        let vault = opens_with(&root, PASS, NEW_PASS, "cut off");
        assert_eq!(held(&vault), with_later(state(5)));
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(copy).unwrap();
    }

    /// An older version sealed this vault with the passphrase that it had built in.
    #[test]
    fn fos_phl4l_1_the_public_passphrase_only_gives_way_to_another() {
        let public = public();
        let public = public.as_str();
        assert_eq!(blake3_hex(public.as_bytes()), PUBLIC_PASSPHRASE);
        let (root, _) = profile("public");
        let mut vault = started(&root, None);
        let nothing = Stop::now(&root);
        let done = vault.reseal("operator", public, NEW_PASS);
        assert_eq!(done, Err(SecretError::NothingSealed));
        // It is not open now, and least of all with the old passphrase.
        assert_eq!(add(&mut vault, "key", "x"), Err(SecretError::VaultLocked));
        assert!(Stop::now(&root) == nothing, "a refusal wrote something");
        // The older version went on here, without the question who knows it.
        let mut vault = started(&root, Some(public));
        vault.open_custody("operator", public, true).unwrap();
        CHANGES[0].1(&mut vault).unwrap();
        let begin = Stop::now(&root);

        let refused = unlocked_with(&root, public).err().unwrap();
        assert_eq!(refused, SecretError::PassphraseIsPublic);
        assert!(refused.to_string().contains("hosted-plane vault-reseal"));
        assert_no_secret(&refused.to_string());
        // Whatever the person says, this server cannot open the vault.
        let other = started(&root, Some(public)).unlock_vault(&me(), PASS);
        assert_eq!(other, Err(SecretError::PassphraseIsPublic));
        for (old, new, why) in [
            (public, "", SecretError::PassphraseNotNew),
            (public, public, SecretError::PassphraseNotNew),
            (PASS, public, SecretError::PassphraseIsPublic),
        ] {
            let done = started(&root, None).reseal("operator", old, new);
            assert_eq!(done, Err(why));
        }
        assert!(Stop::now(&root) == begin, "a refusal wrote something");
        started(&root, None)
            .reseal("operator", PASS, NEW_PASS)
            .unwrap_err();
        assert!(Stop::now(&root).files == begin.files);

        let again = || started(&root, None).reseal("operator", public, NEW_PASS);
        again().unwrap();
        assert_eq!(held(&unlocked_with(&root, NEW_PASS).unwrap()), state(1));
        // It works once.
        let files = Stop::now(&root).files;
        assert!(again().is_err());
        assert!(Stop::now(&root).files == files);
        // A vault that is open knows its passphrase as well.
        let mut vault = unlocked_with(&root, NEW_PASS).unwrap();
        assert_eq!(
            vault.reseal("operator", public, PASS),
            Err(SecretError::InvalidOperatorPassphrase)
        );
        assert!(Stop::now(&root).files == files);
        assert_quiet(&root);
        fs::remove_dir_all(root).unwrap();
    }

    /// The disk takes the record of a revocation, does not say so, and does not let
    /// it be cut off. Until somebody knows, nothing is used and nothing is changed.
    #[test]
    fn fos_phl4l_2_a_change_that_may_be_recorded_stops_the_vault() {
        let root = after("doubt", 4);
        let (copy, _) = profile("doubt-copy");
        let mut vault = unlocked(&root).unwrap();
        refer(&mut vault, "key");
        fail_after(1, &[Sync, Cut]);
        let error = vault.revoke_secret(&me(), "key").unwrap_err();
        assert!(all_failed());
        assert!(matches!(error, SecretError::OutcomeUnknown(_)), "{error}");
        assert_no_secret(&error.to_string());
        let doubt = Stop::now(&root);
        assert!(recorded(doubt.log(), "revoked:key"));
        assert!(sign(&mut vault, "key").is_err());
        add(&mut vault, "later", VALUES[4]).unwrap_err();
        // The file of the change stays. A new server that finds the record needs it.
        assert!(Stop::now(&root) == doubt);
        doubt.put(&copy);
        assert_eq!(held(&unlocked(&copy).unwrap()), state(5));

        // This server told nobody that it is recorded, so it can still go.
        vault.witness_mut().settle();
        assert!(!recorded(Stop::now(&root).log(), "revoked:key"));
        assert_eq!(held(&vault), state(4));
        sign(&mut vault, "key").unwrap();
        assert_eq!(held(&unlocked(&root).unwrap()), state(4));
        let mut vault = unlocked(&root).unwrap();
        vault.revoke_secret(&me(), "key").unwrap();
        assert_eq!(held(&unlocked(&root).unwrap()), state(5));
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(copy).unwrap();
    }

    /// Unified byte-level custody verdict on `SecretsVault::open`, `reseal`,
    /// `set_observed_boot_profile`, and `discard_orphan_pending` directory sync.
    #[test]
    fn vault_byte_verdict_reseal_boot_profile_and_orphan_sync() {
        use std::os::unix::fs::symlink;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Initial bad boot profile sets `custody_unsettled` immediately on `open`.
        let (root_boot, _) = profile("init-bad-boot");
        let log = HostedWitness::open(&ProfileJail::open(&root_boot).unwrap(), LOG).unwrap();
        let policy = SimulatedSealPolicy {
            expected_release_profile: "release".into(),
            min_rollback_floor: 2,
            host_config_digest: "config".into(),
        };
        let bad_boot = ObservedBootProfile {
            release_profile: "tampered".into(),
            rollback_counter: 1,
            host_config_digest: "config".into(),
            release_signed: true,
        };
        let vault_bad = SecretsVault::open(log, Some(PASS), policy, bad_boot);
        assert!(
            vault_bad
                .custody_unsettled()
                .is_some_and(|why| why.contains("tampered")),
            "initial bad boot profile must unsettle custody immediately: {:?}",
            vault_bad.custody_unsettled()
        );
        fs::remove_dir_all(root_boot).unwrap();

        // 2. Wrong old passphrase in `reseal` on good bytes (both InOrder and PendingUnlock)
        //    must not change `custody_unsettled`, and `set_observed_boot_profile` must not
        //    clear an existing damaged-file verdict.
        let root = after("verdict-rules", 2);
        let good_sealed = fs::read(root.join(CUSTODY_FILE)).unwrap();

        // 2a. InOrder + regular mode-000 orphan pending: settled on open, wrong `reseal` old
        //     passphrase keeps it settled, valid unlock removes the pending file.
        let pend = root.join(PENDING_FILE);
        fs::write(&pend, b"unneeded-orphan").unwrap();
        fs::set_permissions(&pend, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&pend).is_ok() {
            eprintln!(
                "SKIP: unreadable pending permission check is not strict because process can read mode 000 files"
            );
        }
        let mut v_ok = started(&root, Some(PASS));
        assert_eq!(v_ok.custody_unsettled(), None);
        assert_eq!(
            v_ok.reseal("operator", "WRONG_OLD", NEW_PASS),
            Err(SecretError::Witness(
                "custody_unavailable:mismatched".into()
            ))
        );
        assert_eq!(
            v_ok.custody_unsettled(),
            None,
            "wrong reseal old passphrase on good bytes must not unsettle vault"
        );
        v_ok.unlock_vault(&me(), PASS).unwrap();
        assert_eq!(v_ok.custody_unsettled(), None);
        assert!(!pend.exists());

        // 2b. Non-regular pending (symlink & dir) beside valid sealed fails from the start.
        symlink(root.join(CUSTODY_FILE), &pend).unwrap();
        let mut v_sym = started(&root, Some(PASS));
        assert_eq!(
            v_sym.custody_unsettled(),
            Some("custody_unavailable:unreadable")
        );
        assert_eq!(
            v_sym.unlock_vault(&me(), PASS),
            Err(SecretError::Witness(
                "custody_unavailable:unreadable".into()
            ))
        );
        fs::remove_file(&pend).unwrap();

        fs::create_dir(&pend).unwrap();
        let mut v_dir = started(&root, Some(PASS));
        assert_eq!(
            v_dir.custody_unsettled(),
            Some("custody_unavailable:unreadable")
        );
        assert_eq!(
            v_dir.unlock_vault(&me(), PASS),
            Err(SecretError::Witness(
                "custody_unavailable:unreadable".into()
            ))
        );
        fs::remove_dir(&pend).unwrap();

        // 2c. PendingUnlock (missing main + fitting pending): unsettled from open, wrong
        //     `reseal` old passphrase preserves the PendingUnlock reason, valid unlock settles.
        fs::remove_file(root.join(CUSTODY_FILE)).unwrap();
        fs::write(&pend, &good_sealed).unwrap();
        let mut v_pend = started(&root, Some(PASS));
        assert_eq!(
            v_pend.custody_unsettled(),
            Some("pending custody file awaits unlock to finish")
        );
        assert_eq!(
            v_pend.reseal("operator", "WRONG_OLD", NEW_PASS),
            Err(SecretError::Witness(
                "custody_unavailable:mismatched".into()
            ))
        );
        assert_eq!(
            v_pend.custody_unsettled(),
            Some("pending custody file awaits unlock to finish")
        );
        v_pend.unlock_vault(&me(), PASS).unwrap();
        assert_eq!(v_pend.custody_unsettled(), None);
        assert!(!pend.exists());

        // 2d. Damaged sealed file fails from the start, and `set_observed_boot_profile`
        //     with a valid profile must NOT clear that failure.
        fs::write(root.join(CUSTODY_FILE), b"{truncated").unwrap();
        let mut v_dmg = started(&root, Some(PASS));
        assert_eq!(
            v_dmg.custody_unsettled(),
            Some("custody_unavailable:partial")
        );
        v_dmg.set_observed_boot_profile(ObservedBootProfile {
            release_profile: "release".into(),
            rollback_counter: 1,
            host_config_digest: "config".into(),
            release_signed: true,
        });
        assert_eq!(
            v_dmg.custody_unsettled(),
            Some("custody_unavailable:partial"),
            "set_observed_boot_profile must not clear damaged custody verdict"
        );
        fs::write(root.join(CUSTODY_FILE), &good_sealed).unwrap();
        v_dmg.unlock_vault(&me(), PASS).unwrap();
        assert_eq!(v_dmg.custody_unsettled(), None);
        fs::remove_dir_all(root).unwrap();

        // 3. Orphan pending disappearing after a pre-unlink failure still requires `SyncDir`
        //    before the vault counts as settled.
        let (root_orphan, _) = profile("orphan-gone-sync");
        let pend_o = root_orphan.join(PENDING_FILE);
        fs::write(&pend_o, b"orphan").unwrap();
        let mut v_o = started(&root_orphan, Some(PASS));
        assert_eq!(v_o.custody_unsettled(), None);
        fail(&[Rename]);
        v_o.unlock_vault(&me(), PASS).unwrap();
        assert!(all_failed());
        assert!(pend_o.is_file());
        assert!(v_o.custody_unsettled().is_some());

        // File disappears externally while removal is unsettled -> still needs `SyncDir`.
        fs::remove_file(&pend_o).unwrap();
        fail(&[SyncDir]);
        assert!(v_o.finish_change().is_err());
        assert!(all_failed());
        assert!(v_o.custody_unsettled().is_some());

        let syncs = Arc::new(AtomicUsize::new(0));
        let seen_syncs = Arc::clone(&syncs);
        let mut finished = Err(SecretError::VaultLocked);
        watch(
            move |step| {
                if step == SyncDir {
                    seen_syncs.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                finished = v_o.finish_change();
            },
        );
        finished.unwrap();
        assert_eq!(
            syncs.load(Ordering::Relaxed),
            1,
            "disappeared unsettled orphan pending must sync its directory once before clearing"
        );
        assert_eq!(v_o.custody_unsettled(), None);
        fs::remove_dir_all(root_orphan).unwrap();
    }

    /// Verifies post-decrypt fault preservation across failed restores, verified-unlock
    /// mismatch unsettling, byte-level fault recovery across all repair paths, mode-000
    /// orphaned sealed files when nothing is recorded, and non-regular reseal refusals.
    #[test]
    fn vault_custody_fault_preservation_recovery_and_reseal_checks() {
        use std::os::unix::fs::symlink;

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort chmod restore")]
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        let valid_boot = || ObservedBootProfile {
            release_profile: "release".into(),
            rollback_counter: 1,
            host_config_digest: "config".into(),
            release_signed: true,
        };
        let policy = SimulatedSealPolicy {
            expected_release_profile: "release".into(),
            min_rollback_floor: 1,
            host_config_digest: "config".into(),
        };

        // 1. Nothing recorded + non-regular paths in `reseal`: broken symlink on `CUSTODY_FILE`
        //    and symlink/dir on `PENDING_FILE` must fail as `custody_unavailable:unreadable`,
        //    never `NothingSealed`.
        let (root_empty, _) = profile("empty-reseal-and-zero-mode");
        symlink(
            root_empty.join("missing-target"),
            root_empty.join(CUSTODY_FILE),
        )
        .unwrap();
        assert_eq!(
            started(&root_empty, None).reseal("operator", PASS, NEW_PASS),
            Err(SecretError::Witness(
                "custody_unavailable:unreadable".into()
            ))
        );
        fs::remove_file(root_empty.join(CUSTODY_FILE)).unwrap();

        symlink(root_empty.join(LOG), root_empty.join(PENDING_FILE)).unwrap();
        assert_eq!(
            started(&root_empty, None).reseal("operator", PASS, NEW_PASS),
            Err(SecretError::Witness(
                "custody_unavailable:unreadable".into()
            ))
        );
        fs::remove_file(root_empty.join(PENDING_FILE)).unwrap();

        fs::create_dir(root_empty.join(PENDING_FILE)).unwrap();
        assert_eq!(
            started(&root_empty, None).reseal("operator", PASS, NEW_PASS),
            Err(SecretError::Witness(
                "custody_unavailable:unreadable".into()
            ))
        );
        fs::remove_dir(root_empty.join(PENDING_FILE)).unwrap();

        // 2. Nothing recorded + mode-000 regular `secrets-custody.sealed`: presence alone is
        //    a proven `Failed` verdict, never `CouldNotCheck`.
        let orphan_sealed = root_empty.join(CUSTODY_FILE);
        fs::write(&orphan_sealed, b"orphan-regular-bytes").unwrap();
        let orphan_guard = RestoreMode(orphan_sealed.clone(), 0o600);
        fs::set_permissions(&orphan_sealed, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&orphan_sealed).is_ok() {
            eprintln!(
                "SKIP: mode-000 orphan sealed check is not strict because process can read mode 000 files"
            );
        }
        let verdict_empty = inspect_custody_dir(&root_empty, &[]);
        assert!(
            matches!(verdict_empty, CustodyDiskVerdict::Failed { .. }),
            "mode-000 sealed file with nothing recorded must fail directly"
        );
        let mut v_empty = started(&root_empty, Some(PASS));
        assert!(v_empty.custody_unsettled().is_some());
        assert!(!v_empty.custody_unreadable_only());
        assert!(v_empty.unlock_vault(&me(), PASS).is_err());
        drop(orphan_guard);
        fs::remove_dir_all(root_empty).unwrap();

        // 3. Post-decrypt `lost_history` and post-AEAD `partial` faults are recorded on unlock
        //    and must NEVER be cleared by wrong-passphrase `reseal`, `set_observed_boot_profile`,
        //    or `finish_change`.
        let root = after("post-decrypt-faults", 2);
        let good_sealed = fs::read(root.join(CUSTODY_FILE)).unwrap();
        let good_doc = parse_json(std::str::from_utf8(&good_sealed).unwrap()).unwrap();
        let salt: [u8; 32] = unhex(good_doc.get("salt").unwrap().as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let last_rec = started(&root, Some(PASS))
            .witness()
            .records()
            .last()
            .unwrap()
            .clone();
        let key = CustodyKey::derive(PASS, salt, true);

        // 3a. Valid outer envelope whose decrypted payload omits recorded secrets (`lost_history`).
        let lost_sealed = key
            .seal(&policy, &last_rec, &BTreeMap::new(), &BTreeSet::new())
            .unwrap();
        fs::write(root.join(CUSTODY_FILE), lost_sealed.as_bytes()).unwrap();
        let mut v_lost = started(&root, Some(PASS));
        assert_eq!(v_lost.custody_unsettled(), None);
        assert_eq!(
            v_lost.unlock_vault(&me(), PASS),
            Err(SecretError::Witness(
                "custody_unavailable:lost_history".into()
            ))
        );
        assert_eq!(
            v_lost.custody_unsettled(),
            Some("custody_unavailable:lost_history")
        );
        assert_eq!(
            v_lost.reseal("operator", "WRONG_OLD", NEW_PASS),
            Err(SecretError::Witness(
                "custody_unavailable:mismatched".into()
            ))
        );
        assert_eq!(
            v_lost.custody_unsettled(),
            Some("custody_unavailable:lost_history"),
            "wrong old passphrase in reseal must never clear proven lost_history"
        );
        v_lost.set_observed_boot_profile(valid_boot());
        assert_eq!(
            v_lost.custody_unsettled(),
            Some("custody_unavailable:lost_history")
        );
        v_lost.finish_change().unwrap();
        assert_eq!(
            v_lost.custody_unsettled(),
            Some("custody_unavailable:lost_history")
        );

        // 3b. Valid outer envelope whose decrypted plaintext fails `decode_custody` (`partial`).
        let nonce: [u8; aead::NONCE_LEN] = os_random().unwrap();
        let aad = custody_aad(&policy, last_rec.seq, &last_rec.record_hash);
        let mut bad_plain = b"not-valid-custody-json".to_vec();
        let bad_tag = aead::seal_in_place(&key.key, &nonce, &[&aad], &mut bad_plain)
            .ok()
            .unwrap();
        let bad_decode_sealed = JsonValue::obj(vec![
            ("schema", JsonValue::Int(1)),
            ("salt", JsonValue::str_val(hex_bytes(&salt))),
            ("nonce", JsonValue::str_val(hex_bytes(&nonce))),
            (
                "witness_seq",
                JsonValue::Int(i64::try_from(last_rec.seq).unwrap()),
            ),
            (
                "witness_head",
                JsonValue::str_val(last_rec.record_hash.as_str()),
            ),
            ("ciphertext", JsonValue::str_val(hex_bytes(&bad_plain))),
            ("tag", JsonValue::str_val(hex_bytes(&bad_tag))),
        ])
        .to_canonical_string();
        fs::write(root.join(CUSTODY_FILE), bad_decode_sealed.as_bytes()).unwrap();
        let mut v_bad_plain = started(&root, Some(PASS));
        assert_eq!(
            v_bad_plain.unlock_vault(&me(), PASS),
            Err(SecretError::Witness("custody_unavailable:partial".into()))
        );
        assert_eq!(
            v_bad_plain.custody_unsettled(),
            Some("custody_unavailable:partial")
        );
        assert_eq!(
            v_bad_plain.reseal("operator", "WRONG_OLD", NEW_PASS),
            Err(SecretError::Witness(
                "custody_unavailable:mismatched".into()
            ))
        );
        assert_eq!(
            v_bad_plain.custody_unsettled(),
            Some("custody_unavailable:partial")
        );

        // 4. Verified-passphrase `unlock_vault` failing AEAD (tampered ciphertext or file sealed
        //    with an older passphrase) must unsettle custody with text naming both causes, while
        //    wrong-passphrase `reseal` on good bytes leaves custody settled.
        let mut tampered = good_sealed.clone();
        let ct_text = std::str::from_utf8(&good_sealed).unwrap();
        let ct_pos = ct_text.find("\"ciphertext\":\"").unwrap() + 14;
        tampered[ct_pos] = if good_sealed[ct_pos] == b'0' {
            b'1'
        } else {
            b'0'
        };
        fs::write(root.join(CUSTODY_FILE), &tampered).unwrap();
        let mut v_tampered = started(&root, Some(PASS));
        assert_eq!(v_tampered.custody_unsettled(), None);
        assert_eq!(
            v_tampered.unlock_vault(&me(), PASS),
            Err(SecretError::Witness(
                "custody_unavailable:mismatched".into()
            ))
        );
        let mismatch_why = v_tampered
            .custody_unsettled()
            .expect("verified-passphrase unlock AEAD failure must unsettle vault")
            .to_owned();
        assert!(
            mismatch_why.contains("custody_unavailable:mismatched")
                && mismatch_why.contains("damaged")
                && mismatch_why.contains("older passphrase")
                && mismatch_why.contains("hosted-plane vault-reseal"),
            "unexpected mismatch reason: {mismatch_why}"
        );
        // Boot-profile refresh and `finish_change` do not clear a proven post-decrypt mismatch.
        v_tampered.set_observed_boot_profile(valid_boot());
        assert_eq!(v_tampered.custody_unsettled(), Some(mismatch_why.as_str()));
        v_tampered.finish_change().unwrap();
        assert_eq!(v_tampered.custody_unsettled(), Some(mismatch_why.as_str()));
        // Wrong passphrase on `reseal` leaves that proven mismatch intact.
        assert_eq!(
            v_tampered.reseal("operator", "WRONG_OLD", NEW_PASS),
            Err(SecretError::Witness(
                "custody_unavailable:mismatched".into()
            ))
        );
        assert_eq!(v_tampered.custody_unsettled(), Some(mismatch_why.as_str()));
        // Restoring good bytes and unlocking clears it.
        fs::write(root.join(CUSTODY_FILE), &good_sealed).unwrap();
        v_tampered.unlock_vault(&me(), PASS).unwrap();
        assert_eq!(v_tampered.custody_unsettled(), None);

        // Older passphrase mismatch on a server started with a different passphrase unsettles too.
        let mut v_other_pass = started(&root, Some(NEW_PASS));
        assert_eq!(
            v_other_pass.unlock_vault(&me(), NEW_PASS),
            Err(SecretError::Witness(
                "custody_unavailable:mismatched".into()
            ))
        );
        assert!(
            v_other_pass
                .custody_unsettled()
                .is_some_and(|why| why.contains("older passphrase") && why.contains("damaged"))
        );

        // 5. Healthy vault corrupted on disk after open: `set_observed_boot_profile` notices
        //    the corruption, and once repaired clears the byte-level fault.
        let mut v_healthy_then_dmg = started(&root, Some(PASS));
        assert_eq!(v_healthy_then_dmg.custody_unsettled(), None);
        fs::write(root.join(CUSTODY_FILE), b"{truncated").unwrap();
        v_healthy_then_dmg.set_observed_boot_profile(valid_boot());
        assert_eq!(
            v_healthy_then_dmg.custody_unsettled(),
            Some("custody_unavailable:partial")
        );
        fs::write(root.join(CUSTODY_FILE), &good_sealed).unwrap();
        v_healthy_then_dmg.set_observed_boot_profile(valid_boot());
        assert_eq!(v_healthy_then_dmg.custody_unsettled(), None);

        // 6. Byte-level fault recovery without operator passphrase via `finish_change()`.
        fs::write(root.join(CUSTODY_FILE), b"{truncated").unwrap();
        let mut v_no_pass = started(&root, None);
        assert_eq!(
            v_no_pass.custody_unsettled(),
            Some("custody_unavailable:partial")
        );
        fs::write(root.join(CUSTODY_FILE), &good_sealed).unwrap();
        v_no_pass.finish_change().unwrap();
        assert_eq!(v_no_pass.custody_unsettled(), None);

        // 7. Repaired disk where `prepare_restore_custody` succeeds and `record_audit` fails
        //    cleanly on `Write`: stale disk fault clears immediately, while `PendingUnlock`
        //    stays unsettled until rename finishes.
        fs::write(root.join(CUSTODY_FILE), b"{truncated").unwrap();
        let mut v_clean_write_fail = started(&root, Some(PASS));
        assert_eq!(
            v_clean_write_fail.custody_unsettled(),
            Some("custody_unavailable:partial")
        );
        fs::write(root.join(CUSTODY_FILE), &good_sealed).unwrap();
        fail(&[Write]);
        assert!(v_clean_write_fail.unlock_vault(&me(), PASS).is_err());
        assert!(all_failed());
        assert!(v_clean_write_fail.witness().unsettled().is_none());
        assert_eq!(
            v_clean_write_fail.custody_unsettled(),
            None,
            "verified restore must clear stale disk fault even if record_audit fails cleanly"
        );

        fs::remove_file(root.join(CUSTODY_FILE)).unwrap();
        fs::write(root.join(PENDING_FILE), &good_sealed).unwrap();
        let mut v_pend_write_fail = started(&root, Some(PASS));
        assert_eq!(
            v_pend_write_fail.custody_unsettled(),
            Some(PENDING_UNLOCK_REASON)
        );
        fail(&[Write]);
        assert!(v_pend_write_fail.unlock_vault(&me(), PASS).is_err());
        assert!(all_failed());
        assert_eq!(
            v_pend_write_fail.custody_unsettled(),
            Some(PENDING_UNLOCK_REASON),
            "pending unlock must stay unsettled when record_audit fails before rename"
        );
        v_pend_write_fail.unlock_vault(&me(), PASS).unwrap();
        assert_eq!(v_pend_write_fail.custody_unsettled(), None);
        fs::remove_dir_all(root).unwrap();
    }
}
