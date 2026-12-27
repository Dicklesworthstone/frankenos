//! `SEC.08 G2` (`fos-tlkc3`: `fos-nffg`, `fos-6165`, `fos-84jd`):
//! Authoritative identity & authentication anchored in Witness (never Atlas),
//! Witness-first persistence & cold-restart replay, single-use first-authority
//! enrollment, strict key-role separation, transitive delegated-key revocation
//! fencing, local-console-only recovery key enforcement, fail-closed authority
//! unavailability, `FOS-INV-19` attribution-completeness oracle, and mandatory
//! epistemic tagging on declared model identities (`§22.10`, `§13.9`).

#![forbid(unsafe_code)]

use crate::json::JsonValue;
use crate::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalKind {
    Human,
    Agent,
    Service,
    Host,
}

impl PrincipalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Service => "service",
            Self::Host => "host",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "human" => Some(Self::Human),
            "agent" => Some(Self::Agent),
            "service" => Some(Self::Service),
            "host" => Some(Self::Host),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRole {
    HumanLogin,
    HumanApproval,
    ConsoleRecovery,
    DelegatedAgent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginTransport {
    RemoteNetwork,
    LocalConsole,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrolledKey {
    pub key_id: String,
    pub principal_id: String,
    pub kind: PrincipalKind,
    pub role: KeyRole,
    pub pubkey_fingerprint: String,
    pub delegator_key_id: Option<String>,
    pub delegator_chain: Vec<String>,
    pub revoked: bool,
    pub auth_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstAuthorityManifest {
    pub enrollment_id: String,
    pub host_id: String,
    pub host_challenge: String,
    pub measured_image_digest: String,
    pub login_key_id: String,
    pub login_pubkey_fp: String,
    pub approval_key_id: String,
    pub approval_pubkey_fp: String,
    pub recovery_key_id: String,
    pub recovery_pubkey_fp: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelIdentity {
    pub declared_model: String,
    pub requested_at_broker: Option<String>,
    pub local_verified_artifact_digest: Option<String>,
}

impl ModelIdentity {
    /// Render with mandatory epistemic tags separating declared claims from
    /// broker-observed requests and verified local weights (`§22.10`).
    pub fn to_tagged_json(&self) -> JsonValue {
        let mut pairs = vec![(
            "declared",
            JsonValue::obj(vec![
                ("epistemic_tag", JsonValue::str_val("declared")),
                ("model", JsonValue::str_val(&self.declared_model)),
                ("verified_fact", JsonValue::Bool(false)),
            ]),
        )];
        if let Some(req) = &self.requested_at_broker {
            pairs.push((
                "requested_at_broker",
                JsonValue::obj(vec![
                    ("epistemic_tag", JsonValue::str_val("requested-at-broker")),
                    ("model", JsonValue::str_val(req)),
                ]),
            ));
        }
        if let Some(dig) = &self.local_verified_artifact_digest {
            pairs.push((
                "local_artifact",
                JsonValue::obj(vec![
                    (
                        "epistemic_tag",
                        JsonValue::str_val("verified-local-artifact"),
                    ),
                    ("sha256", JsonValue::str_val(dig)),
                ]),
            ));
        }
        JsonValue::obj(pairs)
    }
}

/// Independent contract check (`fos-tlkc3`): guarantees NO interface returns a
/// declared model identity (or broker/artifact claim) without its explicit
/// epistemic tag, and rejects any stray top-level untagged `"declared_model"`
/// or `"model"` field outside `model_identity`.
pub fn assert_no_untagged_declared_model(doc: &JsonValue) -> Result<(), IdentityError> {
    if doc.get("declared_model").is_some() || doc.get("model").is_some() {
        return Err(IdentityError::UntaggedDeclaredModel(
            "top-level untagged model field outside `model_identity`".into(),
        ));
    }
    let Some(model_obj) = doc.get("model_identity") else {
        return Err(IdentityError::MissingModelIdentityField);
    };
    let Some(decl) = model_obj.get("declared") else {
        return Err(IdentityError::UntaggedDeclaredModel(
            "missing nested `declared` object".into(),
        ));
    };
    let tag = decl.get("epistemic_tag").and_then(JsonValue::as_str);
    let model = decl.get("model").and_then(JsonValue::as_str);
    let verified_fact = decl.get("verified_fact").and_then(JsonValue::as_bool);
    if tag != Some("declared") || model.is_none_or(str::is_empty) || verified_fact != Some(false) {
        return Err(IdentityError::UntaggedDeclaredModel(
            "declared model lacks `epistemic_tag=\"declared\"` and `verified_fact=false`".into(),
        ));
    }
    if let Some(req) = model_obj.get("requested_at_broker") {
        let req_tag = req.get("epistemic_tag").and_then(JsonValue::as_str);
        let req_model = req.get("model").and_then(JsonValue::as_str);
        if req_tag != Some("requested-at-broker") || req_model.is_none_or(str::is_empty) {
            return Err(IdentityError::UntaggedDeclaredModel(
                "requested_at_broker lacks `epistemic_tag=\"requested-at-broker\"`".into(),
            ));
        }
    }
    if let Some(art) = model_obj.get("local_artifact") {
        let art_tag = art.get("epistemic_tag").and_then(JsonValue::as_str);
        let art_sha = art.get("sha256").and_then(JsonValue::as_str);
        if art_tag != Some("verified-local-artifact") || art_sha.is_none_or(str::is_empty) {
            return Err(IdentityError::UntaggedDeclaredModel(
                "local_artifact lacks `epistemic_tag=\"verified-local-artifact\"`".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributionRecord {
    pub session_id: String,
    pub principal_id: String,
    pub kind: PrincipalKind,
    pub delegator_chain: Vec<String>,
    pub key_id: String,
    pub auth_epoch: u64,
    pub witness_anchor: String,
    pub execution_manifest_digest: Option<String>,
    pub model_identity: Option<ModelIdentity>,
}

/// Independent `FOS-INV-19` attribution-completeness oracle: every authenticated
/// session or action MUST bind a non-empty principal, non-empty key ID, valid
/// Witness anchor, non-zero auth epoch, and (for agents) a non-empty delegator
/// chain, manifest digest, and tagged model identity!
pub fn check_attribution_completeness(rec: &AttributionRecord) -> Result<(), IdentityError> {
    if rec.session_id.is_empty()
        || rec.principal_id.is_empty()
        || rec.key_id.is_empty()
        || rec.witness_anchor.is_empty()
        || rec.auth_epoch == 0
        || rec.delegator_chain.is_empty()
        || rec.delegator_chain.iter().any(String::is_empty)
    {
        return Err(IdentityError::IncompleteAttribution(
            "missing core principal/key/epoch/witness anchor/delegator chain".into(),
        ));
    }
    if rec.kind == PrincipalKind::Agent {
        if rec.delegator_chain.len() < 2 {
            return Err(IdentityError::IncompleteAttribution(
                "agent lacks human/root delegator in chain".into(),
            ));
        }
        if rec
            .execution_manifest_digest
            .as_deref()
            .is_none_or(str::is_empty)
        {
            return Err(IdentityError::IncompleteAttribution(
                "agent lacks execution manifest digest".into(),
            ));
        }
        let Some(model) = &rec.model_identity else {
            return Err(IdentityError::IncompleteAttribution(
                "agent lacks model identity".into(),
            ));
        };
        let wrapped = JsonValue::obj(vec![("model_identity", model.to_tagged_json())]);
        assert_no_untagged_declared_model(&wrapped)?;
    }
    Ok(())
}

/// Independent sink observation snapshot over `IdentityAuthority` (`fos-tlkc3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentitySinkObservation {
    pub active_sessions: usize,
    pub enrolled_keys: usize,
    pub revoked_keys: usize,
    pub auth_epoch: u64,
    pub authority_healthy: bool,
    pub witness_len: usize,
    pub witness_head_hash: String,
}

/// Deliberately lagging Atlas projection cache (`fos-nffg`): proves that even
/// when Atlas still marks a revoked key active, authentication follows the
/// authoritative Witness-backed owner.
#[derive(Clone, Debug, Default)]
pub struct StaleAtlasIdentityCache {
    pub projected_active_keys: BTreeSet<String>,
}

impl StaleAtlasIdentityCache {
    pub fn mark_active(&mut self, key_id: &str) {
        self.projected_active_keys.insert(key_id.to_string());
    }

    pub fn appears_active(&self, key_id: &str) -> bool {
        self.projected_active_keys.contains(key_id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    EnrollmentAlreadyConsumed(String),
    EnrollmentHostMismatch,
    DistinctKeysRequired,
    RemotePasswordAuthForbidden,
    UnknownKey(String),
    KeyRevokedAuthoritatively(String),
    DelegatedKeyRevokedBeforeBind(String),
    ConsoleRecoveryKeyForbiddenRemotely,
    RecoveryEpochMismatch {
        expected: u64,
        observed: u64,
    },
    SelfApprovalForbidden,
    KeyRoleForbidden(String),
    AuthorityUnavailable(String),
    MissingModelIdentityField,
    UntaggedDeclaredModel(String),
    IncompleteAttribution(String),
    Witness(String),
    /// The log may have the record of the call (`fos-a593e`).
    OutcomeUnknown(String),
}

impl IdentityError {
    /// Why a record failed, and whether the log can have it all the same.
    fn not_recorded(e: PlaneError) -> Self {
        match e {
            PlaneError::OutcomeUnknown(why) => Self::OutcomeUnknown(why),
            e => Self::Witness(e.to_string()),
        }
    }
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutcomeUnknown(why) => write!(
                f,
                "this may or may not be recorded, ask what became of it before you retry: {why}"
            ),
            other => write!(f, "{other:?}"),
        }
    }
}

pub struct IdentityAuthority {
    host_id: String,
    expected_challenge: String,
    enrolled: bool,
    consumed_enrollments: BTreeSet<String>,
    auth_epoch: u64,
    keys: BTreeMap<String, EnrolledKey>,
    sessions: BTreeMap<String, AttributionRecord>,
    witness: HostedWitness,
    next_op_seq: u64,
    authority_healthy: bool,
    unhealthy_reason: Option<String>,
}

fn parse_string_array(v: &JsonValue) -> Option<Vec<String>> {
    match v {
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(item.as_str()?.to_string());
            }
            Some(out)
        }
        _ => None,
    }
}

impl IdentityAuthority {
    /// Open and deterministically replay authoritative identity state from `witness`.
    /// If replay discovers corrupt or truncated authority records, marks the authority
    /// unhealthy so every subsequent call fails closed (`§13.9`).
    pub fn open(host_id: &str, expected_challenge: &str, witness: HostedWitness) -> Self {
        let mut auth = Self {
            host_id: host_id.to_string(),
            expected_challenge: expected_challenge.to_string(),
            enrolled: false,
            consumed_enrollments: BTreeSet::new(),
            auth_epoch: 1,
            keys: BTreeMap::new(),
            sessions: BTreeMap::new(),
            witness,
            next_op_seq: 1,
            authority_healthy: true,
            unhealthy_reason: None,
        };
        if let Err(err) = auth.replay_from_witness() {
            auth.authority_healthy = false;
            auth.unhealthy_reason = Some(err.to_string());
        }
        auth
    }

    /// Strict constructor returning `Err(IdentityError::AuthorityUnavailable)` immediately
    /// if the Witness log cannot be replayed cleanly.
    pub fn try_open(
        host_id: &str,
        expected_challenge: &str,
        witness: HostedWitness,
    ) -> Result<Self, IdentityError> {
        let auth = Self::open(host_id, expected_challenge, witness);
        auth.require_healthy()?;
        Ok(auth)
    }

    /// Mark the authoritative identity owner unavailable (fail-closed control per `§13.9`).
    pub fn set_authority_unavailable(&mut self, reason: &str) {
        self.authority_healthy = false;
        self.unhealthy_reason = Some(reason.to_string());
    }

    fn require_healthy(&self) -> Result<(), IdentityError> {
        if !self.authority_healthy {
            return Err(IdentityError::AuthorityUnavailable(
                self.unhealthy_reason
                    .clone()
                    .unwrap_or_else(|| "authoritative identity owner unavailable".into()),
            ));
        }
        Ok(())
    }

    fn replay_from_witness(&mut self) -> Result<(), IdentityError> {
        let records: Vec<_> = self.witness.records().to_vec();
        for rec in &records {
            if let Some(num_str) = rec.op_id.strip_prefix("sec08-")
                && let Ok(n) = num_str.parse::<u64>()
                && n >= self.next_op_seq
            {
                self.next_op_seq = n.saturating_add(1);
            }
            let Some(method) = rec.payload.get("method").and_then(JsonValue::as_str) else {
                continue;
            };
            if let Some(ep) = rec.payload.get("epoch").and_then(JsonValue::as_u64)
                && ep > self.auth_epoch
            {
                self.auth_epoch = ep;
            }
            match method {
                "identity.enroll_first_authority" => {
                    let req = |k: &str| -> Result<String, IdentityError> {
                        rec.payload
                            .get(k)
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .ok_or_else(|| {
                                IdentityError::AuthorityUnavailable(format!(
                                    "corrupt Witness enroll record missing `{k}`"
                                ))
                            })
                    };
                    let enrollment_id = req("enrollment_id")?;
                    if self.enrolled || self.consumed_enrollments.contains(&enrollment_id) {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: duplicate first-authority enrollment `{enrollment_id}`"
                        )));
                    }
                    let record_host_id = req("host_id")?;
                    if record_host_id != self.host_id {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "cross-host Witness enrollment mismatch: expected `{}`, observed `{record_host_id}`",
                            self.host_id
                        )));
                    }
                    let login_key_id = req("login_key_id")?;
                    let login_fp = req("login_pubkey_fp")?;
                    let approval_key_id = req("approval_key_id")?;
                    let approval_fp = req("approval_pubkey_fp")?;
                    let recovery_key_id = req("recovery_key_id")?;
                    let recovery_fp = req("recovery_pubkey_fp")?;
                    if login_key_id == approval_key_id
                        || login_key_id == recovery_key_id
                        || approval_key_id == recovery_key_id
                        || login_fp == approval_fp
                        || login_fp == recovery_fp
                        || approval_fp == recovery_fp
                    {
                        return Err(IdentityError::AuthorityUnavailable(
                            "corrupt Witness enroll record reuses key id or fingerprint".into(),
                        ));
                    }
                    let ep = rec
                        .payload
                        .get("epoch")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(1);
                    self.consumed_enrollments.insert(enrollment_id);
                    self.enrolled = true;
                    self.keys.insert(
                        login_key_id.clone(),
                        EnrolledKey {
                            key_id: login_key_id,
                            principal_id: "human/admin".into(),
                            kind: PrincipalKind::Human,
                            role: KeyRole::HumanLogin,
                            pubkey_fingerprint: login_fp,
                            delegator_key_id: None,
                            delegator_chain: vec!["human/admin".into()],
                            revoked: false,
                            auth_epoch: ep,
                        },
                    );
                    self.keys.insert(
                        approval_key_id.clone(),
                        EnrolledKey {
                            key_id: approval_key_id,
                            principal_id: "human/admin".into(),
                            kind: PrincipalKind::Human,
                            role: KeyRole::HumanApproval,
                            pubkey_fingerprint: approval_fp,
                            delegator_key_id: None,
                            delegator_chain: vec!["human/admin".into()],
                            revoked: false,
                            auth_epoch: ep,
                        },
                    );
                    self.keys.insert(
                        recovery_key_id.clone(),
                        EnrolledKey {
                            key_id: recovery_key_id,
                            principal_id: "human/recovery-console".into(),
                            kind: PrincipalKind::Human,
                            role: KeyRole::ConsoleRecovery,
                            pubkey_fingerprint: recovery_fp,
                            delegator_key_id: None,
                            delegator_chain: vec!["human/recovery-console".into()],
                            revoked: false,
                            auth_epoch: ep,
                        },
                    );
                }
                "identity.register_delegated_key" => {
                    if !self.enrolled {
                        return Err(IdentityError::AuthorityUnavailable(
                            "corrupt Witness replay: delegated key before first-authority enrollment"
                                .into(),
                        ));
                    }
                    let req = |k: &str| -> Result<String, IdentityError> {
                        rec.payload
                            .get(k)
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .ok_or_else(|| {
                                IdentityError::AuthorityUnavailable(format!(
                                    "corrupt Witness delegate record missing `{k}`"
                                ))
                            })
                    };
                    let key_id = req("key_id")?;
                    let principal_id = req("principal_id")?;
                    let pubkey_fp = req("pubkey_fp")?;
                    let delegator_key_id = req("delegator_key_id")?;
                    let delegator = self.keys.get(&delegator_key_id).cloned().ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: unknown delegator key `{delegator_key_id}`"
                        ))
                    })?;
                    if delegator.revoked || self.key_or_ancestor_revoked(&delegator_key_id) {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: delegated key under revoked delegator `{delegator_key_id}`"
                        )));
                    }
                    if delegator.role == KeyRole::ConsoleRecovery {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: console recovery key `{delegator_key_id}` cannot delegate"
                        )));
                    }
                    if self.keys.contains_key(&key_id)
                        || self
                            .keys
                            .values()
                            .any(|k| k.pubkey_fingerprint == pubkey_fp)
                    {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: duplicate delegated key `{key_id}` or fingerprint"
                        )));
                    }
                    let chain = rec
                        .payload
                        .get("delegator_chain")
                        .and_then(parse_string_array)
                        .ok_or_else(|| {
                            IdentityError::AuthorityUnavailable(
                                "corrupt Witness delegate record missing `delegator_chain`".into(),
                            )
                        })?;
                    let mut expected_chain = delegator.delegator_chain;
                    expected_chain.push(principal_id.clone());
                    if chain != expected_chain {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: forged delegator_chain for `{key_id}`"
                        )));
                    }
                    let ep = rec
                        .payload
                        .get("epoch")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(self.auth_epoch);
                    self.keys.insert(
                        key_id.clone(),
                        EnrolledKey {
                            key_id,
                            principal_id,
                            kind: PrincipalKind::Agent,
                            role: KeyRole::DelegatedAgent,
                            pubkey_fingerprint: pubkey_fp,
                            delegator_key_id: Some(delegator_key_id),
                            delegator_chain: chain,
                            revoked: false,
                            auth_epoch: ep,
                        },
                    );
                }
                "identity.revoke_key" => {
                    let key_id = rec
                        .payload
                        .get("key_id")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            IdentityError::AuthorityUnavailable(
                                "corrupt Witness revoke record missing `key_id`".into(),
                            )
                        })?;
                    let existing = self.keys.get(key_id).ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness revoke record for unknown key `{key_id}`"
                        ))
                    })?;
                    if existing.revoked {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness revoke record: key `{key_id}` already revoked"
                        )));
                    }
                    let descendants = self.collect_descendant_keys(key_id);
                    if let Some(cascaded_val) = rec.payload.get("cascaded_keys") {
                        let cascaded = parse_string_array(cascaded_val).ok_or_else(|| {
                            IdentityError::AuthorityUnavailable(
                                "corrupt Witness revoke record: invalid `cascaded_keys`".into(),
                            )
                        })?;
                        for child in &cascaded {
                            if !descendants.contains(child) {
                                return Err(IdentityError::AuthorityUnavailable(format!(
                                    "corrupt Witness revoke record: forged cascaded key `{child}` is not a descendant of `{key_id}`"
                                )));
                            }
                        }
                    }
                    if let Some(k) = self.keys.get_mut(key_id) {
                        k.revoked = true;
                    }
                    for child in descendants {
                        if let Some(ck) = self.keys.get_mut(&child) {
                            ck.revoked = true;
                        }
                    }
                }
                "identity.authenticate" => {
                    let req = |k: &str| -> Result<String, IdentityError> {
                        rec.payload
                            .get(k)
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .ok_or_else(|| {
                                IdentityError::AuthorityUnavailable(format!(
                                    "corrupt Witness authenticate record missing `{k}`"
                                ))
                            })
                    };
                    let session_id = req("session_id")?;
                    let key_id = req("key_id")?;
                    let principal_id = req("principal_id")?;
                    let kind_str = req("kind")?;
                    let kind = PrincipalKind::parse(&kind_str).ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness authenticate record invalid `kind`: {kind_str}"
                        ))
                    })?;
                    let chain = rec
                        .payload
                        .get("delegator_chain")
                        .and_then(parse_string_array)
                        .ok_or_else(|| {
                            IdentityError::AuthorityUnavailable(
                                "corrupt Witness authenticate record missing `delegator_chain`"
                                    .into(),
                            )
                        })?;
                    let key = self.keys.get(&key_id).ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness authenticate record for unknown key `{key_id}`"
                        ))
                    })?;
                    if key.revoked || self.key_or_ancestor_revoked(&key_id) {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness authenticate record for revoked key `{key_id}`"
                        )));
                    }
                    if !matches!(key.role, KeyRole::HumanLogin | KeyRole::ConsoleRecovery) {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness authenticate record with forbidden key role for `{key_id}`"
                        )));
                    }
                    if principal_id != key.principal_id
                        || kind != key.kind
                        || chain != key.delegator_chain
                    {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness authenticate record metadata mismatch for `{key_id}`"
                        )));
                    }
                    let ep = rec
                        .payload
                        .get("epoch")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(self.auth_epoch);
                    let attr = AttributionRecord {
                        session_id: session_id.clone(),
                        principal_id,
                        kind,
                        delegator_chain: chain,
                        key_id,
                        auth_epoch: ep,
                        witness_anchor: rec.record_hash.clone(),
                        execution_manifest_digest: None,
                        model_identity: None,
                    };
                    check_attribution_completeness(&attr)?;
                    self.sessions.insert(session_id, attr);
                }
                "identity.bind_delegated_session" => {
                    let req = |k: &str| -> Result<String, IdentityError> {
                        rec.payload
                            .get(k)
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .ok_or_else(|| {
                                IdentityError::AuthorityUnavailable(format!(
                                    "corrupt Witness bind record missing `{k}`"
                                ))
                            })
                    };
                    let session_id = req("session_id")?;
                    let key_id = req("key_id")?;
                    let principal_id = req("principal_id")?;
                    let manifest_digest = req("manifest_digest")?;
                    let declared_model = req("declared_model")?;
                    let chain = rec
                        .payload
                        .get("delegator_chain")
                        .and_then(parse_string_array)
                        .ok_or_else(|| {
                            IdentityError::AuthorityUnavailable(
                                "corrupt Witness bind record missing `delegator_chain`".into(),
                            )
                        })?;
                    let key = self.keys.get(&key_id).ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness bind record for unknown key `{key_id}`"
                        ))
                    })?;
                    if key.revoked || self.key_or_ancestor_revoked(&key_id) {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness bind record for revoked key `{key_id}`"
                        )));
                    }
                    if key.role != KeyRole::DelegatedAgent {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness bind record with non-delegated key `{key_id}`"
                        )));
                    }
                    if principal_id != key.principal_id || chain != key.delegator_chain {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness bind record metadata mismatch for `{key_id}`"
                        )));
                    }
                    let ep = rec
                        .payload
                        .get("epoch")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(self.auth_epoch);
                    let req_broker = rec
                        .payload
                        .get("requested_at_broker")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let local_sha = rec
                        .payload
                        .get("local_verified_artifact_digest")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    let attr = AttributionRecord {
                        session_id: session_id.clone(),
                        principal_id,
                        kind: PrincipalKind::Agent,
                        delegator_chain: chain,
                        key_id,
                        auth_epoch: ep,
                        witness_anchor: rec.record_hash.clone(),
                        execution_manifest_digest: Some(manifest_digest),
                        model_identity: Some(ModelIdentity {
                            declared_model,
                            requested_at_broker: req_broker,
                            local_verified_artifact_digest: local_sha,
                        }),
                    };
                    check_attribution_completeness(&attr)?;
                    self.sessions.insert(session_id, attr);
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn auth_epoch(&self) -> u64 {
        self.auth_epoch
    }

    pub fn witness(&self) -> &HostedWitness {
        &self.witness
    }

    pub(crate) fn witness_mut(&mut self) -> &mut HostedWitness {
        &mut self.witness
    }

    /// Observe independent session/key/Witness sink state (`fos-tlkc3`).
    pub fn observe_identity_sink(&self) -> IdentitySinkObservation {
        let revoked_keys = self.keys.values().filter(|k| k.revoked).count();
        let active_sessions = self
            .sessions
            .values()
            .filter(|rec| !self.key_or_ancestor_revoked(&rec.key_id))
            .count();
        IdentitySinkObservation {
            active_sessions,
            enrolled_keys: self.keys.len(),
            revoked_keys,
            auth_epoch: self.auth_epoch,
            authority_healthy: self.authority_healthy,
            witness_len: self.witness.records().len(),
            witness_head_hash: self.witness.head_hash().to_string(),
        }
    }

    fn key_or_ancestor_revoked(&self, key_id: &str) -> bool {
        let mut cur = Some(key_id);
        let max_hops = self.keys.len().saturating_add(1);
        for _ in 0..max_hops {
            let Some(kid) = cur else {
                return false;
            };
            let Some(k) = self.keys.get(kid) else {
                return true;
            };
            if k.revoked {
                return true;
            }
            cur = k.delegator_key_id.as_deref();
        }
        true
    }

    fn collect_descendant_keys(&self, root_key_id: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (kid, key) in &self.keys {
            if kid == root_key_id {
                continue;
            }
            let mut cur = key.delegator_key_id.as_deref();
            let max_hops = self.keys.len();
            for _ in 0..max_hops {
                match cur {
                    Some(parent) if parent == root_key_id => {
                        out.push(kid.clone());
                        break;
                    }
                    Some(parent) => {
                        cur = self
                            .keys
                            .get(parent)
                            .and_then(|p| p.delegator_key_id.as_deref());
                    }
                    None => break,
                }
            }
        }
        out
    }

    fn append_audit_fields(
        &mut self,
        actor: &str,
        method: &str,
        detail: &str,
        epoch_override: u64,
        mut extra: Vec<(&str, JsonValue)>,
    ) -> Result<String, IdentityError> {
        let op_id = format!("sec08-{}", self.next_op_seq);
        let mut fields = vec![
            ("method", JsonValue::str_val(method)),
            ("detail", JsonValue::str_val(detail)),
            ("epoch", JsonValue::Int(epoch_override as i64)),
        ];
        fields.append(&mut extra);
        let rec = self
            .witness
            .append(&op_id, actor, WitnessKind::OpCommit, JsonValue::obj(fields))
            .map_err(IdentityError::not_recorded)?;
        self.next_op_seq = self.next_op_seq.saturating_add(1);
        Ok(rec.record_hash)
    }

    /// The caller refuses in any case. The log counts a record that it cannot take.
    fn record_refusal(&mut self, actor: &str, method: &str, detail: &str) {
        let op_id = format!("sec08-{}", self.next_op_seq);
        let payload = JsonValue::obj(vec![
            ("method", JsonValue::str_val(method)),
            ("detail", JsonValue::str_val(detail)),
            ("epoch", JsonValue::Int(self.auth_epoch as i64)),
        ]);
        if self.witness.append_refusal(&op_id, actor, payload) {
            self.next_op_seq = self.next_op_seq.saturating_add(1);
        }
    }

    /// §22.10 *First authority*: single-use enrollment binding host challenge,
    /// measured image, and three distinct keys (login, approval, console recovery).
    /// Persists to Witness BEFORE mutating in-memory authority state.
    pub fn enroll_first_authority(
        &mut self,
        manifest: &FirstAuthorityManifest,
    ) -> Result<String, IdentityError> {
        self.require_healthy()?;
        if self.enrolled || self.consumed_enrollments.contains(&manifest.enrollment_id) {
            return Err(IdentityError::EnrollmentAlreadyConsumed(
                manifest.enrollment_id.clone(),
            ));
        }
        if manifest.enrollment_id.is_empty()
            || manifest.measured_image_digest.is_empty()
            || manifest.host_id != self.host_id
            || manifest.host_challenge != self.expected_challenge
        {
            return Err(IdentityError::EnrollmentHostMismatch);
        }
        // Login, approval, and offline recovery MUST be distinct keys (both IDs and fingerprints)!
        let key_ids = [
            &manifest.login_key_id,
            &manifest.approval_key_id,
            &manifest.recovery_key_id,
        ];
        if key_ids.iter().any(|k| k.is_empty())
            || key_ids[0] == key_ids[1]
            || key_ids[0] == key_ids[2]
            || key_ids[1] == key_ids[2]
        {
            return Err(IdentityError::DistinctKeysRequired);
        }
        let fps = [
            &manifest.login_pubkey_fp,
            &manifest.approval_pubkey_fp,
            &manifest.recovery_pubkey_fp,
        ];
        if fps.iter().any(|f| f.is_empty())
            || fps[0] == fps[1]
            || fps[0] == fps[2]
            || fps[1] == fps[2]
        {
            return Err(IdentityError::DistinctKeysRequired);
        }

        let ep = self.auth_epoch;
        let anchor = self.append_audit_fields(
            "system/init",
            "identity.enroll_first_authority",
            &format!(
                "enrollment_id={}:image={}",
                manifest.enrollment_id, manifest.measured_image_digest
            ),
            ep,
            vec![
                ("enrollment_id", JsonValue::str_val(&manifest.enrollment_id)),
                ("host_id", JsonValue::str_val(&manifest.host_id)),
                (
                    "measured_image_digest",
                    JsonValue::str_val(&manifest.measured_image_digest),
                ),
                ("login_key_id", JsonValue::str_val(&manifest.login_key_id)),
                (
                    "login_pubkey_fp",
                    JsonValue::str_val(&manifest.login_pubkey_fp),
                ),
                (
                    "approval_key_id",
                    JsonValue::str_val(&manifest.approval_key_id),
                ),
                (
                    "approval_pubkey_fp",
                    JsonValue::str_val(&manifest.approval_pubkey_fp),
                ),
                (
                    "recovery_key_id",
                    JsonValue::str_val(&manifest.recovery_key_id),
                ),
                (
                    "recovery_pubkey_fp",
                    JsonValue::str_val(&manifest.recovery_pubkey_fp),
                ),
            ],
        )?;

        self.consumed_enrollments
            .insert(manifest.enrollment_id.clone());
        self.enrolled = true;

        self.keys.insert(
            manifest.login_key_id.clone(),
            EnrolledKey {
                key_id: manifest.login_key_id.clone(),
                principal_id: "human/admin".into(),
                kind: PrincipalKind::Human,
                role: KeyRole::HumanLogin,
                pubkey_fingerprint: manifest.login_pubkey_fp.clone(),
                delegator_key_id: None,
                delegator_chain: vec!["human/admin".into()],
                revoked: false,
                auth_epoch: ep,
            },
        );
        self.keys.insert(
            manifest.approval_key_id.clone(),
            EnrolledKey {
                key_id: manifest.approval_key_id.clone(),
                principal_id: "human/admin".into(),
                kind: PrincipalKind::Human,
                role: KeyRole::HumanApproval,
                pubkey_fingerprint: manifest.approval_pubkey_fp.clone(),
                delegator_key_id: None,
                delegator_chain: vec!["human/admin".into()],
                revoked: false,
                auth_epoch: ep,
            },
        );
        self.keys.insert(
            manifest.recovery_key_id.clone(),
            EnrolledKey {
                key_id: manifest.recovery_key_id.clone(),
                principal_id: "human/recovery-console".into(),
                kind: PrincipalKind::Human,
                role: KeyRole::ConsoleRecovery,
                pubkey_fingerprint: manifest.recovery_pubkey_fp.clone(),
                delegator_key_id: None,
                delegator_chain: vec!["human/recovery-console".into()],
                revoked: false,
                auth_epoch: ep,
            },
        );

        Ok(anchor)
    }

    /// §22.10: Login key may NEVER grant itself approval authority, and a revoked
    /// approval key MUST be refused authoritatively!
    ///
    /// This is also how a caller learns what became of a change of this key whose
    /// record the log may have. So nobody gets an answer before that is certain
    /// (`fos-a593e`).
    pub fn may_approve(&mut self, key_id: &str) -> Result<(), IdentityError> {
        self.require_healthy()?;
        if let Some(reason) = self.witness.unsettled() {
            return Err(IdentityError::AuthorityUnavailable(format!(
                "the end of the log is not certain, so this key may have changed: {reason}"
            )));
        }
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| IdentityError::UnknownKey(key_id.to_string()))?
            .clone();
        if key.revoked || self.key_or_ancestor_revoked(key_id) {
            self.record_refusal(
                &key.principal_id,
                "identity.approval_denied",
                &format!("revoked_authoritatively:key={key_id}"),
            );
            return Err(IdentityError::KeyRevokedAuthoritatively(key_id.to_string()));
        }
        if key.role != KeyRole::HumanApproval {
            self.record_refusal(
                &key.principal_id,
                "identity.approval_denied",
                &format!("self_approval_forbidden:key={key_id}"),
            );
            return Err(IdentityError::SelfApprovalForbidden);
        }
        Ok(())
    }

    /// Register a delegated agent key under an active human principal.
    /// Rejects empty identifiers, duplicate key IDs or fingerprints, revoked delegators,
    /// and console-only recovery keys acting as delegators. Persists to Witness first.
    pub fn register_delegated_key(
        &mut self,
        delegator_key_id: &str,
        new_key_id: &str,
        agent_principal_id: &str,
        pubkey_fp: &str,
    ) -> Result<String, IdentityError> {
        self.require_healthy()?;
        if new_key_id.is_empty() || agent_principal_id.is_empty() || pubkey_fp.is_empty() {
            return Err(IdentityError::DistinctKeysRequired);
        }
        let delegator = self
            .keys
            .get(delegator_key_id)
            .ok_or_else(|| IdentityError::UnknownKey(delegator_key_id.to_string()))?
            .clone();
        if delegator.revoked || self.key_or_ancestor_revoked(delegator_key_id) {
            return Err(IdentityError::KeyRevokedAuthoritatively(
                delegator_key_id.to_string(),
            ));
        }
        if delegator.role == KeyRole::ConsoleRecovery {
            self.record_refusal(
                &delegator.principal_id,
                "identity.delegate_denied",
                &format!("console_recovery_cannot_delegate:key={delegator_key_id}"),
            );
            return Err(IdentityError::KeyRoleForbidden(
                "console recovery keys cannot delegate agent keys".into(),
            ));
        }
        if let Some(existing) = self.keys.get(new_key_id) {
            return Err(if existing.revoked {
                IdentityError::KeyRevokedAuthoritatively(new_key_id.to_string())
            } else {
                IdentityError::DistinctKeysRequired
            });
        }
        if self
            .keys
            .values()
            .any(|k| k.pubkey_fingerprint == pubkey_fp)
        {
            return Err(IdentityError::DistinctKeysRequired);
        }
        let mut chain = delegator.delegator_chain;
        chain.push(agent_principal_id.to_string());
        let ep = self.auth_epoch;
        let anchor = self.append_audit_fields(
            &delegator.principal_id,
            "identity.register_delegated_key",
            &format!("key={new_key_id}:agent={agent_principal_id}"),
            ep,
            vec![
                ("delegator_key_id", JsonValue::str_val(delegator_key_id)),
                ("key_id", JsonValue::str_val(new_key_id)),
                ("principal_id", JsonValue::str_val(agent_principal_id)),
                ("pubkey_fp", JsonValue::str_val(pubkey_fp)),
                (
                    "delegator_chain",
                    JsonValue::Array(chain.iter().map(JsonValue::str_val).collect()),
                ),
            ],
        )?;
        self.keys.insert(
            new_key_id.to_string(),
            EnrolledKey {
                key_id: new_key_id.to_string(),
                principal_id: agent_principal_id.to_string(),
                kind: PrincipalKind::Agent,
                role: KeyRole::DelegatedAgent,
                pubkey_fingerprint: pubkey_fp.to_string(),
                delegator_key_id: Some(delegator_key_id.to_string()),
                delegator_chain: chain,
                revoked: false,
                auth_epoch: ep,
            },
        );
        Ok(anchor)
    }

    /// Authoritative revocation in Witness (advances `auth_epoch` by 1 and transitively
    /// revokes all descendant keys delegated from `key_id`). Stale Atlas projections are
    /// NOT updated automatically so callers can prove login ignores Atlas (`fos-nffg`).
    pub fn revoke_key(&mut self, actor: &str, key_id: &str) -> Result<String, IdentityError> {
        self.require_healthy()?;
        let existing = self
            .keys
            .get(key_id)
            .ok_or_else(|| IdentityError::UnknownKey(key_id.to_string()))?;
        if existing.revoked {
            return Err(IdentityError::KeyRevokedAuthoritatively(key_id.to_string()));
        }
        let cascaded = self.collect_descendant_keys(key_id);
        let next_epoch = self.auth_epoch.saturating_add(1);
        let anchor = self.append_audit_fields(
            actor,
            "identity.revoke_key",
            &format!("revoked:{key_id}:cascaded={}", cascaded.len()),
            next_epoch,
            vec![
                ("key_id", JsonValue::str_val(key_id)),
                (
                    "cascaded_keys",
                    JsonValue::Array(cascaded.iter().map(JsonValue::str_val).collect()),
                ),
            ],
        )?;
        if let Some(key) = self.keys.get_mut(key_id) {
            key.revoked = true;
        }
        for child in &cascaded {
            if let Some(ck) = self.keys.get_mut(child) {
                ck.revoked = true;
            }
        }
        self.auth_epoch = next_epoch;
        Ok(anchor)
    }

    /// Password login over network is categorically refused (`§22.10`).
    pub fn authenticate_password_remote(&mut self, username: &str) -> Result<(), IdentityError> {
        self.require_healthy()?;
        self.record_refusal(
            username,
            "identity.login_denied",
            "remote_password_auth_forbidden",
        );
        Err(IdentityError::RemotePasswordAuthForbidden)
    }

    /// Authenticate a human login or console-recovery key strictly against the
    /// Witness-backed authoritative store (ignoring any stale Atlas cache).
    pub fn authenticate_key(
        &mut self,
        key_id: &str,
        transport: LoginTransport,
        presented_epoch: Option<u64>,
        _stale_atlas_ignored: &StaleAtlasIdentityCache,
    ) -> Result<AttributionRecord, IdentityError> {
        self.require_healthy()?;
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| IdentityError::UnknownKey(key_id.to_string()))?
            .clone();
        if key.revoked || self.key_or_ancestor_revoked(key_id) {
            self.record_refusal(
                &key.principal_id,
                "identity.login_denied",
                &format!("revoked_authoritatively:{key_id}"),
            );
            return Err(IdentityError::KeyRevokedAuthoritatively(key_id.to_string()));
        }
        if key.role == KeyRole::DelegatedAgent {
            self.record_refusal(
                &key.principal_id,
                "identity.login_denied",
                &format!("delegated_agent_key_requires_session_bind:{key_id}"),
            );
            return Err(IdentityError::IncompleteAttribution(
                "delegated agent keys must authenticate via bind_delegated_session".into(),
            ));
        }
        if key.role == KeyRole::HumanApproval {
            self.record_refusal(
                &key.principal_id,
                "identity.login_denied",
                &format!("approval_key_cannot_login:{key_id}"),
            );
            return Err(IdentityError::KeyRoleForbidden(
                "approval keys cannot authenticate interactive login sessions".into(),
            ));
        }
        if key.role == KeyRole::ConsoleRecovery {
            if transport != LoginTransport::LocalConsole {
                self.record_refusal(
                    &key.principal_id,
                    "identity.login_denied",
                    &format!("console_recovery_remote_forbidden:{key_id}"),
                );
                return Err(IdentityError::ConsoleRecoveryKeyForbiddenRemotely);
            }
            let obs_epoch = presented_epoch.unwrap_or(0);
            if obs_epoch != self.auth_epoch {
                self.record_refusal(
                    &key.principal_id,
                    "identity.login_denied",
                    &format!(
                        "recovery_epoch_mismatch:expected={}:observed={obs_epoch}",
                        self.auth_epoch
                    ),
                );
                return Err(IdentityError::RecoveryEpochMismatch {
                    expected: self.auth_epoch,
                    observed: obs_epoch,
                });
            }
        }
        let full_hash =
            blake3_hex(format!("{key_id}:{}:{}", self.auth_epoch, self.next_op_seq).as_bytes());
        let hex_only = full_hash.strip_prefix("blake3:").unwrap_or(&full_hash);
        let session_id = format!("sess-{}", &hex_only[..12.min(hex_only.len())]);
        let ep = self.auth_epoch;
        let anchor = self.append_audit_fields(
            &key.principal_id,
            "identity.authenticate",
            &format!("session={session_id}:key={key_id}"),
            ep,
            vec![
                ("session_id", JsonValue::str_val(&session_id)),
                ("key_id", JsonValue::str_val(&key.key_id)),
                ("principal_id", JsonValue::str_val(&key.principal_id)),
                ("kind", JsonValue::str_val(key.kind.as_str())),
                (
                    "delegator_chain",
                    JsonValue::Array(key.delegator_chain.iter().map(JsonValue::str_val).collect()),
                ),
            ],
        )?;
        let rec = AttributionRecord {
            session_id: session_id.clone(),
            principal_id: key.principal_id,
            kind: key.kind,
            delegator_chain: key.delegator_chain,
            key_id: key.key_id,
            auth_epoch: ep,
            witness_anchor: anchor,
            execution_manifest_digest: None,
            model_identity: None,
        };
        check_attribution_completeness(&rec)?;
        self.sessions.insert(session_id, rec.clone());
        Ok(rec)
    }

    /// Bind a delegated agent session (`fos-6165`): fails closed if the
    /// delegated key or ANY ancestor delegator key was revoked before binding,
    /// and binds execution manifest + tagged model identity (`FOS-INV-19`).
    pub fn bind_delegated_session(
        &mut self,
        delegated_key_id: &str,
        execution_manifest_digest: &str,
        model_identity: ModelIdentity,
    ) -> Result<AttributionRecord, IdentityError> {
        self.require_healthy()?;
        let key = self
            .keys
            .get(delegated_key_id)
            .ok_or_else(|| IdentityError::UnknownKey(delegated_key_id.to_string()))?
            .clone();
        if key.revoked || self.key_or_ancestor_revoked(delegated_key_id) {
            self.record_refusal(
                &key.principal_id,
                "identity.delegated_bind_denied",
                &format!("delegated_key_revoked_before_bind:{delegated_key_id}"),
            );
            return Err(IdentityError::DelegatedKeyRevokedBeforeBind(
                delegated_key_id.to_string(),
            ));
        }
        if key.role != KeyRole::DelegatedAgent {
            self.record_refusal(
                &key.principal_id,
                "identity.delegated_bind_denied",
                &format!("non_delegated_key_role:{delegated_key_id}"),
            );
            return Err(IdentityError::IncompleteAttribution(
                "only DelegatedAgent keys may bind delegated sessions".into(),
            ));
        }
        // Validate attribution completeness BEFORE appending an `identity.bind_delegated_session`
        // audit entry so rejected binds never record a forged binding in Witness!
        if execution_manifest_digest.is_empty() {
            return Err(IdentityError::IncompleteAttribution(
                "agent lacks execution manifest digest".into(),
            ));
        }
        let wrapped_model =
            JsonValue::obj(vec![("model_identity", model_identity.to_tagged_json())]);
        assert_no_untagged_declared_model(&wrapped_model)?;
        if key.delegator_chain.len() < 2 {
            return Err(IdentityError::IncompleteAttribution(
                "agent lacks delegator chain".into(),
            ));
        }
        let full_hash = blake3_hex(
            format!(
                "{delegated_key_id}:{execution_manifest_digest}:{}",
                self.next_op_seq
            )
            .as_bytes(),
        );
        let hex_only = full_hash.strip_prefix("blake3:").unwrap_or(&full_hash);
        let session_id = format!("asess-{}", &hex_only[..12.min(hex_only.len())]);
        let ep = self.auth_epoch;
        let mut extra = vec![
            ("session_id", JsonValue::str_val(&session_id)),
            ("key_id", JsonValue::str_val(&key.key_id)),
            ("principal_id", JsonValue::str_val(&key.principal_id)),
            (
                "delegator_chain",
                JsonValue::Array(key.delegator_chain.iter().map(JsonValue::str_val).collect()),
            ),
            (
                "manifest_digest",
                JsonValue::str_val(execution_manifest_digest),
            ),
            (
                "declared_model",
                JsonValue::str_val(&model_identity.declared_model),
            ),
        ];
        if let Some(req) = &model_identity.requested_at_broker {
            extra.push(("requested_at_broker", JsonValue::str_val(req)));
        }
        if let Some(dig) = &model_identity.local_verified_artifact_digest {
            extra.push(("local_verified_artifact_digest", JsonValue::str_val(dig)));
        }
        let anchor = self.append_audit_fields(
            &key.principal_id,
            "identity.bind_delegated_session",
            &format!(
                "session={session_id}:key={delegated_key_id}:declared_model={}",
                model_identity.declared_model
            ),
            ep,
            extra,
        )?;
        let rec = AttributionRecord {
            session_id: session_id.clone(),
            principal_id: key.principal_id,
            kind: PrincipalKind::Agent,
            delegator_chain: key.delegator_chain,
            key_id: key.key_id,
            auth_epoch: ep,
            witness_anchor: anchor,
            execution_manifest_digest: Some(execution_manifest_digest.to_string()),
            model_identity: Some(model_identity),
        };
        check_attribution_completeness(&rec)?;
        self.sessions.insert(session_id, rec.clone());
        Ok(rec)
    }

    /// Recheck an existing session against authoritative key & delegator revocation state (`§13.9`).
    pub fn verify_session_active(
        &self,
        session_id: &str,
    ) -> Result<&AttributionRecord, IdentityError> {
        self.require_healthy()?;
        let rec = self
            .sessions
            .get(session_id)
            .ok_or_else(|| IdentityError::UnknownKey(session_id.to_string()))?;
        if self.key_or_ancestor_revoked(&rec.key_id) {
            return Err(IdentityError::KeyRevokedAuthoritatively(rec.key_id.clone()));
        }
        check_attribution_completeness(rec)?;
        Ok(rec)
    }

    pub fn describe_session_json(&self, session_id: &str) -> Result<JsonValue, IdentityError> {
        self.require_healthy()?;
        let rec = self
            .sessions
            .get(session_id)
            .ok_or_else(|| IdentityError::UnknownKey(session_id.to_string()))?;
        if self.key_or_ancestor_revoked(&rec.key_id) {
            return Err(IdentityError::KeyRevokedAuthoritatively(rec.key_id.clone()));
        }
        let mut fields = vec![
            ("session_id", JsonValue::str_val(&rec.session_id)),
            ("principal_id", JsonValue::str_val(&rec.principal_id)),
            ("kind", JsonValue::str_val(rec.kind.as_str())),
            ("key_id", JsonValue::str_val(&rec.key_id)),
            ("auth_epoch", JsonValue::Int(rec.auth_epoch as i64)),
            ("witness_anchor", JsonValue::str_val(&rec.witness_anchor)),
            (
                "delegator_chain",
                JsonValue::Array(rec.delegator_chain.iter().map(JsonValue::str_val).collect()),
            ),
        ];
        if let Some(m) = &rec.model_identity {
            fields.push(("model_identity", m.to_tagged_json()));
        }
        Ok(JsonValue::obj(fields))
    }
}

/// Run integrated `SEC.08 G2` suite (`fos-nffg`, `fos-6165`, `fos-84jd`) with matched
/// permitted vs denied controls, independent session/Witness sink observation, transitive
/// revocation, fail-closed authority unavailability, and cold-restart Witness replay.
pub fn run_sec08_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let witness = HostedWitness::open(&jail, "witness.log")?;
    let mut auth = IdentityAuthority::try_open("host-alpha", "chal-boot-001", witness)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;

    let first_manifest = FirstAuthorityManifest {
        enrollment_id: "enroll-001".into(),
        host_id: "host-alpha".into(),
        host_challenge: "chal-boot-001".into(),
        measured_image_digest: "sha256:img-v1".into(),
        login_key_id: "key-human-login".into(),
        login_pubkey_fp: "fp-login-111".into(),
        approval_key_id: "key-human-approval".into(),
        approval_pubkey_fp: "fp-approval-222".into(),
        recovery_key_id: "key-console-recovery".into(),
        recovery_pubkey_fp: "fp-recovery-333".into(),
    };
    auth.enroll_first_authority(&first_manifest)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;

    // Enrollment replay, login key self-approval, and approval-key login MUST all fail!
    let replay_refused = matches!(
        auth.enroll_first_authority(&first_manifest),
        Err(IdentityError::EnrollmentAlreadyConsumed(_))
    );
    let self_approval_refused = matches!(
        auth.may_approve("key-human-login"),
        Err(IdentityError::SelfApprovalForbidden)
    );
    let remote_pw_refused = matches!(
        auth.authenticate_password_remote("human/admin"),
        Err(IdentityError::RemotePasswordAuthForbidden)
    );

    // 1. `fos-nffg`: Revoke human login key while stale Atlas cache still shows it active!
    let mut stale_atlas = StaleAtlasIdentityCache::default();
    stale_atlas.mark_active("key-human-login");
    let sink_before_login = auth.observe_identity_sink();
    let login_session = auth
        .authenticate_key(
            "key-human-login",
            LoginTransport::RemoteNetwork,
            None,
            &stale_atlas,
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let pre_revoke_ok = auth.observe_identity_sink().active_sessions
        == sink_before_login.active_sessions + 1
        && auth
            .verify_session_active(&login_session.session_id)
            .is_ok();

    // Approval key cannot authenticate as interactive login (role separation)!
    let approval_login_refused = matches!(
        auth.authenticate_key(
            "key-human-approval",
            LoginTransport::RemoteNetwork,
            None,
            &stale_atlas,
        ),
        Err(IdentityError::KeyRoleForbidden(_))
    );

    // Register a delegated key under key-human-login BEFORE revoking key-human-login so we
    // also prove transitive delegator-key revocation!
    auth.register_delegated_key(
        "key-human-login",
        "key-agent-under-login",
        "agent/child-of-login",
        "fp-agent-under-login",
    )
    .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;

    auth.revoke_key("human/admin", "key-human-login")
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;

    // Atlas STILL shows key-human-login active, yet authoritative auth MUST refuse with 0 new sessions!
    let sink_before_revoked_login = auth.observe_identity_sink();
    let atlas_still_stale = stale_atlas.appears_active("key-human-login");
    let revoked_refused_despite_atlas = matches!(
        auth.authenticate_key(
            "key-human-login",
            LoginTransport::RemoteNetwork,
            None,
            &stale_atlas,
        ),
        Err(IdentityError::KeyRevokedAuthoritatively(ref k)) if k == "key-human-login"
    );
    let sink_unchanged_on_revoked_login =
        auth.observe_identity_sink().active_sessions == sink_before_revoked_login.active_sessions;
    let existing_session_now_revoked = matches!(
        auth.verify_session_active(&login_session.session_id),
        Err(IdentityError::KeyRevokedAuthoritatively(ref k)) if k == "key-human-login"
    );
    // Transitive revocation: child delegated key under revoked login key MUST fail to bind!
    let transitive_child_refused = matches!(
        auth.bind_delegated_session(
            "key-agent-under-login",
            "closure:sha256:harness-v1",
            ModelIdentity {
                declared_model: "frontier-model-x".into(),
                requested_at_broker: None,
                local_verified_artifact_digest: None,
            },
        ),
        Err(IdentityError::DelegatedKeyRevokedBeforeBind(ref k)) if k == "key-agent-under-login"
    );

    // Register active delegated agent session and verify epistemic model tags + negative controls!
    auth.register_delegated_key(
        "key-human-approval",
        "key-agent-active",
        "agent/worker-1",
        "fp-agent-active",
    )
    .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let active_agent = auth
        .bind_delegated_session(
            "key-agent-active",
            "closure:sha256:harness-v1",
            ModelIdentity {
                declared_model: "frontier-model-x".into(),
                requested_at_broker: Some("frontier-model-x".into()),
                local_verified_artifact_digest: Some("sha256:local-weights-01".into()),
            },
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let desc_json = auth
        .describe_session_json(&active_agent.session_id)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let tagged_model_ok = assert_no_untagged_declared_model(&desc_json).is_ok();
    // Negative controls: untagged declared model, untagged broker field, and top-level leak MUST be caught!
    let untagged_bad = JsonValue::obj(vec![(
        "model_identity",
        JsonValue::obj(vec![("declared", JsonValue::str_val("frontier-model-x"))]),
    )]);
    let untagged_broker_bad = JsonValue::obj(vec![(
        "model_identity",
        JsonValue::obj(vec![
            (
                "declared",
                JsonValue::obj(vec![
                    ("epistemic_tag", JsonValue::str_val("declared")),
                    ("model", JsonValue::str_val("frontier-model-x")),
                    ("verified_fact", JsonValue::Bool(false)),
                ]),
            ),
            (
                "requested_at_broker",
                JsonValue::str_val("frontier-model-x"),
            ),
        ]),
    )]);
    let top_level_leak = JsonValue::obj(vec![
        ("declared_model", JsonValue::str_val("frontier-model-x")),
        (
            "model_identity",
            active_agent
                .model_identity
                .as_ref()
                .expect("agent model")
                .to_tagged_json(),
        ),
    ]);
    let untagged_caught = matches!(
        assert_no_untagged_declared_model(&untagged_bad),
        Err(IdentityError::UntaggedDeclaredModel(_))
    ) && matches!(
        assert_no_untagged_declared_model(&untagged_broker_bad),
        Err(IdentityError::UntaggedDeclaredModel(_))
    ) && matches!(
        assert_no_untagged_declared_model(&top_level_leak),
        Err(IdentityError::UntaggedDeclaredModel(_))
    );
    let fos_nffg_ok = pre_revoke_ok
        && approval_login_refused
        && atlas_still_stale
        && revoked_refused_despite_atlas
        && sink_unchanged_on_revoked_login
        && existing_session_now_revoked
        && transitive_child_refused
        && remote_pw_refused
        && tagged_model_ok
        && untagged_caught;

    // 2. `fos-6165`: Revoke a delegated key BEFORE session binding + offer
    //    console recovery key remotely -> reject BOTH with 0 new sessions; admit console
    //    recovery ONLY over LocalConsole with matching epoch!
    auth.register_delegated_key(
        "key-human-approval",
        "key-agent-revoked-early",
        "agent/worker-2",
        "fp-agent-early",
    )
    .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    auth.revoke_key("human/admin", "key-agent-revoked-early")
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let sink_before_6165_denials = auth.observe_identity_sink();
    let revoked_delegated_refused = matches!(
        auth.bind_delegated_session(
            "key-agent-revoked-early",
            "closure:sha256:harness-v1",
            ModelIdentity {
                declared_model: "frontier-model-x".into(),
                requested_at_broker: None,
                local_verified_artifact_digest: None,
            },
        ),
        Err(IdentityError::DelegatedKeyRevokedBeforeBind(ref k)) if k == "key-agent-revoked-early"
    );
    let remote_recovery_refused = matches!(
        auth.authenticate_key(
            "key-console-recovery",
            LoginTransport::RemoteNetwork,
            Some(auth.auth_epoch()),
            &stale_atlas,
        ),
        Err(IdentityError::ConsoleRecoveryKeyForbiddenRemotely)
    );
    let stale_epoch_console_refused = matches!(
        auth.authenticate_key(
            "key-console-recovery",
            LoginTransport::LocalConsole,
            Some(auth.auth_epoch().saturating_sub(1)),
            &stale_atlas,
        ),
        Err(IdentityError::RecoveryEpochMismatch { .. })
    );
    let sink_unchanged_on_6165_denials =
        auth.observe_identity_sink().active_sessions == sink_before_6165_denials.active_sessions;
    let local_console_recovery_ok = auth
        .authenticate_key(
            "key-console-recovery",
            LoginTransport::LocalConsole,
            Some(auth.auth_epoch()),
            &stale_atlas,
        )
        .is_ok()
        && auth.observe_identity_sink().active_sessions
            == sink_before_6165_denials.active_sessions + 1;
    let attribution_ok = check_attribution_completeness(&active_agent).is_ok();
    // Negative control: incomplete attribution record (missing manifest digest) MUST be caught!
    let mut bad_attr = active_agent.clone();
    bad_attr.execution_manifest_digest = None;
    let incomplete_attr_caught = matches!(
        check_attribution_completeness(&bad_attr),
        Err(IdentityError::IncompleteAttribution(_))
    );
    let fos_6165_ok = replay_refused
        && self_approval_refused
        && revoked_delegated_refused
        && remote_recovery_refused
        && stale_epoch_console_refused
        && sink_unchanged_on_6165_denials
        && local_console_recovery_ok
        && attribution_ok
        && incomplete_attr_caught;

    // 3. `fos-84jd` cold-restart durability, independent Witness verification on disk, and
    //    fail-closed authority unavailability control (§13.9)!
    let pre_restart_sink = auth.observe_identity_sink();
    drop(auth);
    let disk_records = HostedWitness::verify_and_read_all(&jail, "witness.log")?;
    let witness_verified = disk_records.len() == pre_restart_sink.witness_len
        && disk_records
            .last()
            .is_some_and(|r| r.record_hash == pre_restart_sink.witness_head_hash);

    let witness_reopened = HostedWitness::open(&jail, "witness.log")?;
    let mut reopened = IdentityAuthority::try_open("host-alpha", "chal-boot-001", witness_reopened)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let post_restart_sink = reopened.observe_identity_sink();
    let cold_restart_state_preserved = post_restart_sink.active_sessions
        == pre_restart_sink.active_sessions
        && post_restart_sink.enrolled_keys == pre_restart_sink.enrolled_keys
        && post_restart_sink.revoked_keys == pre_restart_sink.revoked_keys
        && post_restart_sink.auth_epoch == pre_restart_sink.auth_epoch;
    let post_restart_replay_refused = matches!(
        reopened.enroll_first_authority(&first_manifest),
        Err(IdentityError::EnrollmentAlreadyConsumed(_))
    );
    let post_restart_revoked_refused = matches!(
        reopened.authenticate_key(
            "key-human-login",
            LoginTransport::RemoteNetwork,
            None,
            &stale_atlas,
        ),
        Err(IdentityError::KeyRevokedAuthoritatively(ref k)) if k == "key-human-login"
    );
    // Authority-unavailable fail-closed control: even while stale Atlas marks key active,
    // an unavailable authority refuses every login & approval!
    reopened.set_authority_unavailable("simulated_witness_outage");
    let authority_unavailable_refused = matches!(
        reopened.authenticate_key(
            "key-console-recovery",
            LoginTransport::LocalConsole,
            Some(reopened.auth_epoch()),
            &stale_atlas,
        ),
        Err(IdentityError::AuthorityUnavailable(_))
    ) && matches!(
        reopened.may_approve("key-human-approval"),
        Err(IdentityError::AuthorityUnavailable(_))
    );
    let fos_84jd_ok = witness_verified
        && cold_restart_state_preserved
        && post_restart_replay_refused
        && post_restart_revoked_refused
        && authority_unavailable_refused;

    let all_passed = fos_nffg_ok && fos_6165_ok && fos_84jd_ok;
    Ok(JsonValue::obj(vec![
        ("suite", JsonValue::str_val("sec08")),
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt as i64)),
        ("evidence_class", JsonValue::str_val("Hosted")),
        ("fos_nffg", JsonValue::Bool(fos_nffg_ok)),
        ("fos_6165", JsonValue::Bool(fos_6165_ok)),
        ("fos_84jd", JsonValue::Bool(fos_84jd_ok)),
        (
            "transitive_revocation_verified",
            JsonValue::Bool(transitive_child_refused),
        ),
        (
            "cold_restart_verified",
            JsonValue::Bool(
                cold_restart_state_preserved
                    && post_restart_replay_refused
                    && post_restart_revoked_refused,
            ),
        ),
        (
            "authority_unavailable_refused",
            JsonValue::Bool(authority_unavailable_refused),
        ),
        ("witness_verified", JsonValue::Bool(witness_verified)),
        (
            "sink_active_sessions",
            JsonValue::Int(post_restart_sink.active_sessions as i64),
        ),
        (
            "sink_revoked_keys",
            JsonValue::Int(post_restart_sink.revoked_keys as i64),
        ),
        (
            "final_auth_epoch",
            JsonValue::Int(reopened.auth_epoch() as i64),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
