//! `SEC.08 G2` (`fos-tlkc3`: `fos-nffg`, `fos-6165`, `fos-84jd`):
//! Authoritative identity & authentication anchored in Witness (never Atlas),
//! Witness-first persistence & cold-restart replay, single-use first-authority
//! enrollment, strict key-role separation, transitive delegated-key revocation
//! fencing, local-console-only recovery key enforcement, fail-closed authority
//! unavailability, `FOS-INV-19` attribution-completeness oracle, and mandatory
//! epistemic tagging on declared model identities (`§22.10`, `§13.9`).

#![forbid(unsafe_code)]

use crate::json::JsonValue;
use crate::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

/// Default host identity used by the hosted plane when enrolling and replaying identity state.
pub(crate) const HOSTED_IDENTITY_HOST_ID: &str = "frankenos-hosted";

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

fn is_normalized_name(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

const MAX_REFUSAL_DETAIL_VALUE_BYTES: usize = 128;
const SYSTEM_UNKNOWN_KEY_ACTOR: &str = "system/unknown-key";
const SYSTEM_REMOTE_PASSWORD_ACTOR: &str = "system/remote-password";

/// Bound caller-controlled values written into refusal `detail` fields to at most
/// 128 bytes at a UTF-8 character boundary, preserving the full input's BLAKE3 digest.
fn bound_detail_value(s: &str) -> String {
    if s.len() <= MAX_REFUSAL_DETAIL_VALUE_BYTES {
        return s.to_string();
    }
    let mut end = MAX_REFUSAL_DETAIL_VALUE_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}...[len={},digest={}]",
        &s[..end],
        s.len(),
        blake3_hex(s.as_bytes())
    )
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

fn key_or_ancestor_revoked_in(keys: &BTreeMap<String, EnrolledKey>, key_id: &str) -> bool {
    let mut cur = Some(key_id);
    let max_hops = keys.len().saturating_add(1);
    for _ in 0..max_hops {
        let Some(kid) = cur else {
            return false;
        };
        let Some(k) = keys.get(kid) else {
            return true;
        };
        if k.revoked {
            return true;
        }
        cur = k.delegator_key_id.as_deref();
    }
    true
}

fn collect_descendant_keys_in(
    keys: &BTreeMap<String, EnrolledKey>,
    root_key_id: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    for (kid, key) in keys {
        if kid == root_key_id {
            continue;
        }
        let mut cur = key.delegator_key_id.as_deref();
        let max_hops = keys.len();
        for _ in 0..max_hops {
            match cur {
                Some(parent) if parent == root_key_id => {
                    out.push(kid.clone());
                    break;
                }
                Some(parent) => {
                    cur = keys.get(parent).and_then(|p| p.delegator_key_id.as_deref());
                }
                None => break,
            }
        }
    }
    out
}

/// Authoritative identity state replayed from a verified Witness log without I/O.
pub(crate) struct IdentityReplay {
    enrolled: bool,
    consumed_enrollments: BTreeSet<String>,
    auth_epoch: u64,
    keys: BTreeMap<String, EnrolledKey>,
    sessions: BTreeMap<String, AttributionRecord>,
    next_op_seq: u64,
}

impl IdentityReplay {
    pub(crate) fn key_count(&self) -> usize {
        self.keys.len()
    }

    pub(crate) fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub(crate) fn auth_epoch(&self) -> u64 {
        self.auth_epoch
    }

    /// Deterministically replay authoritative identity state from verified Witness records.
    pub(crate) fn from_records(
        host_id: &str,
        records: &[WitnessRecord],
    ) -> Result<Self, IdentityError> {
        let mut state = Self {
            enrolled: false,
            consumed_enrollments: BTreeSet::new(),
            auth_epoch: 1,
            keys: BTreeMap::new(),
            sessions: BTreeMap::new(),
            next_op_seq: 1,
        };
        let mut last_seq = 0_u64;
        for rec in records {
            if last_seq > 0 && rec.seq <= last_seq {
                return Err(IdentityError::AuthorityUnavailable(format!(
                    "corrupt Witness replay: record seq {} is not after {}",
                    rec.seq, last_seq
                )));
            }
            last_seq = rec.seq;
            if let Some(num_str) = rec.op_id.strip_prefix("sec08-")
                && let Ok(n) = num_str.parse::<u64>()
                && n >= state.next_op_seq
            {
                state.next_op_seq = n.checked_add(1).ok_or_else(|| {
                    IdentityError::AuthorityUnavailable("corrupt Witness op_seq overflow".into())
                })?;
            }
            let Some(method) = rec.payload.get("method").and_then(JsonValue::as_str) else {
                continue;
            };
            if matches!(
                method,
                "identity.enroll_first_authority"
                    | "identity.register_delegated_key"
                    | "identity.revoke_key"
                    | "identity.authenticate"
                    | "identity.bind_delegated_session"
            ) && rec.kind != WitnessKind::OpCommit
            {
                return Err(IdentityError::AuthorityUnavailable(format!(
                    "corrupt Witness replay: `{method}` record at seq {} must be OpCommit, got {:?}",
                    rec.seq, rec.kind
                )));
            }
            let req_epoch = || -> Result<u64, IdentityError> {
                rec.payload
                    .get("epoch")
                    .and_then(JsonValue::as_u64)
                    .filter(|&e| e > 0)
                    .ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness `{method}` record missing valid positive `epoch`"
                        ))
                    })
            };
            match method {
                "identity.enroll_first_authority" => {
                    if rec.principal != "system/init" {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness enroll record: unauthorized principal `{}`",
                            rec.principal
                        )));
                    }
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
                    if state.enrolled || state.consumed_enrollments.contains(&enrollment_id) {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: duplicate first-authority enrollment `{enrollment_id}`"
                        )));
                    }
                    let record_host_id = req("host_id")?;
                    if record_host_id != host_id {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "cross-host Witness enrollment mismatch: expected `{host_id}`, observed `{record_host_id}`"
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
                    let ep = req_epoch()?;
                    state.auth_epoch = ep;
                    state.consumed_enrollments.insert(enrollment_id);
                    state.enrolled = true;
                    state.keys.insert(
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
                    state.keys.insert(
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
                    state.keys.insert(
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
                    if !state.enrolled {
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
                    let delegator =
                        state.keys.get(&delegator_key_id).cloned().ok_or_else(|| {
                            IdentityError::AuthorityUnavailable(format!(
                                "corrupt Witness replay: unknown delegator key `{delegator_key_id}`"
                            ))
                        })?;
                    if delegator.revoked
                        || key_or_ancestor_revoked_in(&state.keys, &delegator_key_id)
                    {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: delegated key under revoked delegator `{delegator_key_id}`"
                        )));
                    }
                    if delegator.role == KeyRole::ConsoleRecovery {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: console recovery key `{delegator_key_id}` cannot delegate"
                        )));
                    }
                    if rec.principal != delegator.principal_id {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness delegate record: principal `{}` does not match delegator `{}`",
                            rec.principal, delegator.principal_id
                        )));
                    }
                    if state.keys.contains_key(&key_id)
                        || state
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
                    let ep = req_epoch()?;
                    if ep != state.auth_epoch {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness delegate record epoch mismatch: expected {}, got {ep}",
                            state.auth_epoch
                        )));
                    }
                    state.keys.insert(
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
                    let existing = state.keys.get(key_id).ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness revoke record for unknown key `{key_id}`"
                        ))
                    })?;
                    if rec.principal.is_empty() {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness revoke record: empty principal for key `{key_id}`"
                        )));
                    }
                    if existing.revoked {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness revoke record: key `{key_id}` already revoked"
                        )));
                    }
                    let descendants = collect_descendant_keys_in(&state.keys, key_id);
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
                    let ep = req_epoch()?;
                    let expected_next = state.auth_epoch.checked_add(1).ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(
                            "corrupt Witness revoke record epoch overflow".into(),
                        )
                    })?;
                    if ep != expected_next {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness revoke record epoch mismatch: expected {expected_next}, got {ep}"
                        )));
                    }
                    if let Some(k) = state.keys.get_mut(key_id) {
                        k.revoked = true;
                    }
                    for child in descendants {
                        if let Some(ck) = state.keys.get_mut(&child) {
                            ck.revoked = true;
                        }
                    }
                    state.auth_epoch = ep;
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
                    let key = state.keys.get(&key_id).ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness authenticate record for unknown key `{key_id}`"
                        ))
                    })?;
                    if key.revoked || key_or_ancestor_revoked_in(&state.keys, &key_id) {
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
                        || rec.principal != key.principal_id
                        || kind != key.kind
                        || chain != key.delegator_chain
                    {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness authenticate record metadata mismatch for `{key_id}`"
                        )));
                    }
                    let ep = req_epoch()?;
                    if ep != state.auth_epoch {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness authenticate record epoch mismatch: expected {}, got {ep}",
                            state.auth_epoch
                        )));
                    }
                    if state.sessions.contains_key(&session_id) {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: duplicate session_id `{session_id}`"
                        )));
                    }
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
                    state.sessions.insert(session_id, attr);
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
                    let key = state.keys.get(&key_id).ok_or_else(|| {
                        IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness bind record for unknown key `{key_id}`"
                        ))
                    })?;
                    if key.revoked || key_or_ancestor_revoked_in(&state.keys, &key_id) {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness bind record for revoked key `{key_id}`"
                        )));
                    }
                    if key.role != KeyRole::DelegatedAgent {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness bind record with non-delegated key `{key_id}`"
                        )));
                    }
                    if principal_id != key.principal_id
                        || rec.principal != key.principal_id
                        || chain != key.delegator_chain
                    {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness bind record metadata mismatch for `{key_id}`"
                        )));
                    }
                    let ep = req_epoch()?;
                    if ep != state.auth_epoch {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness bind record epoch mismatch: expected {}, got {ep}",
                            state.auth_epoch
                        )));
                    }
                    if state.sessions.contains_key(&session_id) {
                        return Err(IdentityError::AuthorityUnavailable(format!(
                            "corrupt Witness replay: duplicate session_id `{session_id}`"
                        )));
                    }
                    let opt_str = |k: &str| -> Result<Option<String>, IdentityError> {
                        match rec.payload.get(k) {
                            None | Some(JsonValue::Null) => Ok(None),
                            Some(JsonValue::Str(s)) if !s.is_empty() => Ok(Some(s.clone())),
                            Some(_) => Err(IdentityError::AuthorityUnavailable(format!(
                                "corrupt Witness bind record has invalid `{k}`"
                            ))),
                        }
                    };
                    let req_broker = opt_str("requested_at_broker")?;
                    let local_sha = opt_str("local_verified_artifact_digest")?;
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
                    state.sessions.insert(session_id, attr);
                }
                _ => {}
            }
        }
        Ok(state)
    }
}

impl IdentityAuthority {
    /// Open and deterministically replay authoritative identity state from `witness`.
    /// If replay discovers corrupt or truncated authority records, marks the authority
    /// unhealthy so every subsequent call fails closed (`§13.9`).
    pub fn open(host_id: &str, expected_challenge: &str, witness: HostedWitness) -> Self {
        match IdentityReplay::from_records(host_id, witness.records()) {
            Ok(replayed) => Self {
                host_id: host_id.to_string(),
                expected_challenge: expected_challenge.to_string(),
                enrolled: replayed.enrolled,
                consumed_enrollments: replayed.consumed_enrollments,
                auth_epoch: replayed.auth_epoch,
                keys: replayed.keys,
                sessions: replayed.sessions,
                witness,
                next_op_seq: replayed.next_op_seq,
                authority_healthy: true,
                unhealthy_reason: None,
            },
            Err(err) => Self {
                host_id: host_id.to_string(),
                expected_challenge: expected_challenge.to_string(),
                enrolled: false,
                consumed_enrollments: BTreeSet::new(),
                auth_epoch: 1,
                keys: BTreeMap::new(),
                sessions: BTreeMap::new(),
                witness,
                next_op_seq: 1,
                authority_healthy: false,
                unhealthy_reason: Some(err.to_string()),
            },
        }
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

    /// Why the identity store takes no change now, if the log tail is unsettled or replay failed.
    pub(crate) fn unsettled(&self) -> Option<&str> {
        if let Some(reason) = self.witness.unsettled() {
            return Some(reason);
        }
        if !self.authority_healthy {
            return Some(
                self.unhealthy_reason
                    .as_deref()
                    .unwrap_or("authoritative identity owner unavailable"),
            );
        }
        None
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

    fn require_settled(&self) -> Result<(), IdentityError> {
        if let Some(reason) = self.witness.unsettled() {
            return Err(IdentityError::AuthorityUnavailable(format!(
                "the end of the log is not certain, so authority state may have changed: {reason}"
            )));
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
            authority_healthy: self.authority_healthy && self.witness.unsettled().is_none(),
            witness_len: self.witness.records().len(),
            witness_head_hash: self.witness.head_hash().to_string(),
        }
    }

    fn key_or_ancestor_revoked(&self, key_id: &str) -> bool {
        key_or_ancestor_revoked_in(&self.keys, key_id)
    }

    fn collect_descendant_keys(&self, root_key_id: &str) -> Vec<String> {
        collect_descendant_keys_in(&self.keys, root_key_id)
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
        let next_seq = self.next_op_seq.checked_add(1).ok_or_else(|| {
            IdentityError::AuthorityUnavailable("identity op_seq overflow".into())
        })?;
        let mut fields = vec![
            ("method", JsonValue::str_val(method)),
            ("detail", JsonValue::str_val(detail)),
            ("epoch", JsonValue::from(epoch_override)),
        ];
        fields.append(&mut extra);
        let rec = self
            .witness
            .append(&op_id, actor, WitnessKind::OpCommit, JsonValue::obj(fields))
            .map_err(IdentityError::not_recorded)?;
        self.next_op_seq = next_seq;
        Ok(rec.record_hash)
    }

    /// The caller refuses in any case. The log counts a record that it cannot take.
    fn record_refusal(&mut self, actor: &str, method: &str, detail: &str) {
        let op_id = format!("sec08-{}", self.next_op_seq);
        let payload = JsonValue::obj(vec![
            ("method", JsonValue::str_val(method)),
            ("detail", JsonValue::str_val(detail)),
            ("epoch", JsonValue::from(self.auth_epoch)),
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
            self.record_refusal(
                "system/init",
                "identity.enroll_denied",
                &format!(
                    "enrollment_already_consumed:{}",
                    bound_detail_value(&manifest.enrollment_id)
                ),
            );
            return Err(IdentityError::EnrollmentAlreadyConsumed(
                manifest.enrollment_id.clone(),
            ));
        }
        if !is_normalized_name(&manifest.enrollment_id)
            || !is_normalized_name(&manifest.measured_image_digest)
            || manifest.host_id != self.host_id
            || manifest.host_challenge != self.expected_challenge
        {
            self.record_refusal(
                "system/init",
                "identity.enroll_denied",
                "enrollment_host_mismatch",
            );
            return Err(IdentityError::EnrollmentHostMismatch);
        }
        // Login, approval, and offline recovery MUST be distinct, normalized keys (IDs and fingerprints)!
        let key_ids = [
            &manifest.login_key_id,
            &manifest.approval_key_id,
            &manifest.recovery_key_id,
        ];
        if key_ids.iter().any(|k| !is_normalized_name(k))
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
        if fps.iter().any(|f| !is_normalized_name(f))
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
        self.require_settled()?;
        let Some(key) = self.keys.get(key_id).cloned() else {
            self.record_refusal(
                SYSTEM_UNKNOWN_KEY_ACTOR,
                "identity.approval_denied",
                &format!("unknown_key:key={}", bound_detail_value(key_id)),
            );
            return Err(IdentityError::UnknownKey(key_id.to_string()));
        };
        if key.revoked || self.key_or_ancestor_revoked(key_id) {
            self.record_refusal(
                &key.principal_id,
                "identity.approval_denied",
                &format!("revoked_authoritatively:key={}", bound_detail_value(key_id)),
            );
            return Err(IdentityError::KeyRevokedAuthoritatively(key_id.to_string()));
        }
        if key.role != KeyRole::HumanApproval {
            self.record_refusal(
                &key.principal_id,
                "identity.approval_denied",
                &format!("self_approval_forbidden:key={}", bound_detail_value(key_id)),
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
        if !is_normalized_name(new_key_id)
            || !is_normalized_name(agent_principal_id)
            || agent_principal_id.starts_with("system/")
            || !is_normalized_name(pubkey_fp)
        {
            return Err(IdentityError::DistinctKeysRequired);
        }
        let delegator = self
            .keys
            .get(delegator_key_id)
            .ok_or_else(|| IdentityError::UnknownKey(delegator_key_id.to_string()))?
            .clone();
        if delegator.revoked || self.key_or_ancestor_revoked(delegator_key_id) {
            self.record_refusal(
                &delegator.principal_id,
                "identity.delegate_denied",
                &format!(
                    "revoked_delegator:key={}",
                    bound_detail_value(delegator_key_id)
                ),
            );
            return Err(IdentityError::KeyRevokedAuthoritatively(
                delegator_key_id.to_string(),
            ));
        }
        if delegator.role == KeyRole::ConsoleRecovery {
            self.record_refusal(
                &delegator.principal_id,
                "identity.delegate_denied",
                &format!(
                    "console_recovery_cannot_delegate:key={}",
                    bound_detail_value(delegator_key_id)
                ),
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
        if !is_normalized_name(actor) {
            return Err(IdentityError::IncompleteAttribution(
                "revoke actor must be non-empty, trimmed, and control-char free".into(),
            ));
        }
        let existing = self
            .keys
            .get(key_id)
            .ok_or_else(|| IdentityError::UnknownKey(key_id.to_string()))?;
        if existing.revoked {
            return Err(IdentityError::KeyRevokedAuthoritatively(key_id.to_string()));
        }
        let cascaded = self.collect_descendant_keys(key_id);
        let next_epoch = self
            .auth_epoch
            .checked_add(1)
            .ok_or_else(|| IdentityError::AuthorityUnavailable("auth_epoch overflow".into()))?;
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
            SYSTEM_REMOTE_PASSWORD_ACTOR,
            "identity.login_denied",
            &format!(
                "remote_password_auth_forbidden:user={}",
                bound_detail_value(username)
            ),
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
        let Some(key) = self.keys.get(key_id).cloned() else {
            self.record_refusal(
                SYSTEM_UNKNOWN_KEY_ACTOR,
                "identity.login_denied",
                &format!("unknown_key:{}", bound_detail_value(key_id)),
            );
            return Err(IdentityError::UnknownKey(key_id.to_string()));
        };
        if key.revoked || self.key_or_ancestor_revoked(key_id) {
            self.record_refusal(
                &key.principal_id,
                "identity.login_denied",
                &format!("revoked_authoritatively:{}", bound_detail_value(key_id)),
            );
            return Err(IdentityError::KeyRevokedAuthoritatively(key_id.to_string()));
        }
        if key.role == KeyRole::DelegatedAgent {
            self.record_refusal(
                &key.principal_id,
                "identity.login_denied",
                &format!(
                    "delegated_agent_key_requires_session_bind:{}",
                    bound_detail_value(key_id)
                ),
            );
            return Err(IdentityError::IncompleteAttribution(
                "delegated agent keys must authenticate via bind_delegated_session".into(),
            ));
        }
        if key.role == KeyRole::HumanApproval {
            self.record_refusal(
                &key.principal_id,
                "identity.login_denied",
                &format!("approval_key_cannot_login:{}", bound_detail_value(key_id)),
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
                    &format!(
                        "console_recovery_remote_forbidden:{}",
                        bound_detail_value(key_id)
                    ),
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
        if self.sessions.contains_key(&session_id) {
            return Err(IdentityError::AuthorityUnavailable(format!(
                "session_id collision `{session_id}`"
            )));
        }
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
        let Some(key) = self.keys.get(delegated_key_id).cloned() else {
            self.record_refusal(
                SYSTEM_UNKNOWN_KEY_ACTOR,
                "identity.delegated_bind_denied",
                &format!("unknown_key:{}", bound_detail_value(delegated_key_id)),
            );
            return Err(IdentityError::UnknownKey(delegated_key_id.to_string()));
        };
        if key.revoked || self.key_or_ancestor_revoked(delegated_key_id) {
            self.record_refusal(
                &key.principal_id,
                "identity.delegated_bind_denied",
                &format!(
                    "delegated_key_revoked_before_bind:{}",
                    bound_detail_value(delegated_key_id)
                ),
            );
            return Err(IdentityError::DelegatedKeyRevokedBeforeBind(
                delegated_key_id.to_string(),
            ));
        }
        if key.role != KeyRole::DelegatedAgent {
            self.record_refusal(
                &key.principal_id,
                "identity.delegated_bind_denied",
                &format!(
                    "non_delegated_key_role:{}",
                    bound_detail_value(delegated_key_id)
                ),
            );
            return Err(IdentityError::IncompleteAttribution(
                "only DelegatedAgent keys may bind delegated sessions".into(),
            ));
        }
        // Validate attribution completeness BEFORE appending an `identity.bind_delegated_session`
        // audit entry so rejected binds never record a forged binding in Witness!
        if !is_normalized_name(execution_manifest_digest) {
            return Err(IdentityError::IncompleteAttribution(
                "agent lacks valid execution manifest digest".into(),
            ));
        }
        if !is_normalized_name(&model_identity.declared_model)
            || model_identity
                .requested_at_broker
                .as_deref()
                .is_some_and(|s| !is_normalized_name(s))
            || model_identity
                .local_verified_artifact_digest
                .as_deref()
                .is_some_and(|s| !is_normalized_name(s))
        {
            return Err(IdentityError::UntaggedDeclaredModel(
                "model identity fields must be non-empty, trimmed, and control-char free".into(),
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
        if self.sessions.contains_key(&session_id) {
            return Err(IdentityError::AuthorityUnavailable(format!(
                "session_id collision `{session_id}`"
            )));
        }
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
        self.require_settled()?;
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
        self.require_settled()?;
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
            ("auth_epoch", JsonValue::from(rec.auth_epoch)),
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
        ("attempt", JsonValue::from(attempt)),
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
            JsonValue::from(post_restart_sink.active_sessions as u64),
        ),
        (
            "sink_revoked_keys",
            JsonValue::from(post_restart_sink.revoked_keys as u64),
        ),
        ("final_auth_epoch", JsonValue::from(reopened.auth_epoch())),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}

#[cfg(test)]
mod part_d_tests {
    use super::*;
    use crate::witness::DiskStep::{Cut, Sync};
    use crate::witness::settle_tests::{fail, profile};
    use std::fs;

    fn sample_manifest() -> FirstAuthorityManifest {
        FirstAuthorityManifest {
            enrollment_id: "e1".into(),
            host_id: "h1".into(),
            host_challenge: "ch1".into(),
            measured_image_digest: "img1".into(),
            login_key_id: "k-login".into(),
            login_pubkey_fp: "fp-login".into(),
            approval_key_id: "k-appr".into(),
            approval_pubkey_fp: "fp-appr".into(),
            recovery_key_id: "k-rec".into(),
            recovery_pubkey_fp: "fp-rec".into(),
        }
    }

    fn seed_enroll_record(log: &mut HostedWitness, epoch: JsonValue) {
        log.append(
            "sec08-1",
            "system/init",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                (
                    "method",
                    JsonValue::str_val("identity.enroll_first_authority"),
                ),
                ("epoch", epoch),
                ("enrollment_id", JsonValue::str_val("e1")),
                ("host_id", JsonValue::str_val("h1")),
                ("login_key_id", JsonValue::str_val("k-login")),
                ("login_pubkey_fp", JsonValue::str_val("fp-1")),
                ("approval_key_id", JsonValue::str_val("k-appr")),
                ("approval_pubkey_fp", JsonValue::str_val("fp-2")),
                ("recovery_key_id", JsonValue::str_val("k-rec")),
                ("recovery_pubkey_fp", JsonValue::str_val("fp-3")),
            ]),
        )
        .unwrap();
    }

    /// Part D ID-1 (concerns `lane7/identity.rs:881,898,1457,1794,1818,1822,1826`):
    /// catches `as i64` wrapping wide `u64` epoch / attempt values negative.
    #[test]
    fn part_d_id_1_wide_u64_epoch_and_attempt_never_wrap_negative() {
        let wide = (i64::MAX as u64) + 1;
        let (root, jail) = profile("id-partd-wide");
        let mut log = HostedWitness::open(&jail, "w.log").unwrap();
        seed_enroll_record(&mut log, JsonValue::from(wide));
        let mut auth = IdentityAuthority::try_open("h1", "ch1", log).unwrap();
        assert_eq!(auth.auth_epoch(), wide);

        let stale = StaleAtlasIdentityCache::default();
        let sess = auth
            .authenticate_key("k-login", LoginTransport::RemoteNetwork, None, &stale)
            .unwrap();
        let desc = auth.describe_session_json(&sess.session_id).unwrap();
        assert_eq!(
            desc.get("auth_epoch").and_then(JsonValue::as_u64),
            Some(wide),
            "describe_session_json must not wrap wide auth_epoch negative: {desc:?}"
        );
        let last_rec = auth.witness().records().last().unwrap();
        assert_eq!(
            last_rec.payload.get("epoch").and_then(JsonValue::as_u64),
            Some(wide),
            "append_audit_fields must not wrap wide epoch negative: {last_rec:?}"
        );

        let run_dir = root.join("sec08-wide");
        fs::create_dir_all(&run_dir).unwrap();
        let rep = run_sec08_integrated(&run_dir, "wide", wide).unwrap();
        assert_eq!(
            rep.get("attempt").and_then(JsonValue::as_u64),
            Some(wide),
            "run_sec08_integrated must not wrap wide attempt negative: {rep:?}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// Part D ID-2 (concerns `lane7/identity.rs:402-406,454-458,568-572,585-626,688-692,754-769`):
    /// catches `unwrap_or` masking missing/negative/non-integer `epoch`, `revoke_key` replaying
    /// without advancing `auth_epoch`, non-revoke records bumping `auth_epoch`, and damaged
    /// optional string fields in `bind_delegated_session` silently dropping to `None`.
    #[test]
    fn part_d_id_2_damaged_epoch_and_optional_fields_fail_closed_on_replay() {
        let (root, jail) = profile("id-partd-damage");

        // (a) Enroll with negative epoch must fail closed, not fall back to 1.
        let mut w1 = HostedWitness::open(&jail, "neg-enroll.log").unwrap();
        seed_enroll_record(&mut w1, JsonValue::Int(-5));
        assert!(
            matches!(
                IdentityAuthority::try_open("h1", "ch1", w1),
                Err(IdentityError::AuthorityUnavailable(_))
            ),
            "negative epoch in enroll record must fail closed"
        );

        // (b) Revoke without valid epoch must fail closed instead of leaving auth_epoch at 1.
        let mut w2 = HostedWitness::open(&jail, "bad-revoke.log").unwrap();
        seed_enroll_record(&mut w2, JsonValue::Int(1));
        w2.append(
            "sec08-2",
            "human/admin",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("identity.revoke_key")),
                ("epoch", JsonValue::str_val("corrupt")),
                ("key_id", JsonValue::str_val("k-login")),
            ]),
        )
        .unwrap();
        assert!(
            matches!(
                IdentityAuthority::try_open("h1", "ch1", w2),
                Err(IdentityError::AuthorityUnavailable(_))
            ),
            "corrupt epoch in revoke_key must fail closed"
        );

        // (c) Non-revoke refusal record with forged epoch must not bump auth_epoch.
        let mut w3 = HostedWitness::open(&jail, "forged-refusal-ep.log").unwrap();
        seed_enroll_record(&mut w3, JsonValue::Int(1));
        w3.append(
            "sec08-2",
            "eve",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("identity.login_denied")),
                ("epoch", JsonValue::Int(999)),
                (
                    "detail",
                    JsonValue::str_val("remote_password_auth_forbidden"),
                ),
            ]),
        )
        .unwrap();
        let auth3 = IdentityAuthority::try_open("h1", "ch1", w3).unwrap();
        assert_eq!(
            auth3.auth_epoch(),
            1,
            "refusal record must not advance auth_epoch on replay"
        );

        // (d) bind_delegated_session with non-string `requested_at_broker` must fail closed.
        let mut w4 = HostedWitness::open(&jail, "bad-opt.log").unwrap();
        seed_enroll_record(&mut w4, JsonValue::Int(1));
        w4.append(
            "sec08-2",
            "human/admin",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                (
                    "method",
                    JsonValue::str_val("identity.register_delegated_key"),
                ),
                ("epoch", JsonValue::Int(1)),
                ("delegator_key_id", JsonValue::str_val("k-appr")),
                ("key_id", JsonValue::str_val("k-ag")),
                ("principal_id", JsonValue::str_val("agent/1")),
                ("pubkey_fp", JsonValue::str_val("fp-ag")),
                (
                    "delegator_chain",
                    JsonValue::Array(vec![
                        JsonValue::str_val("human/admin"),
                        JsonValue::str_val("agent/1"),
                    ]),
                ),
            ]),
        )
        .unwrap();
        w4.append(
            "sec08-3",
            "agent/1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                (
                    "method",
                    JsonValue::str_val("identity.bind_delegated_session"),
                ),
                ("epoch", JsonValue::Int(1)),
                ("session_id", JsonValue::str_val("asess-1")),
                ("key_id", JsonValue::str_val("k-ag")),
                ("principal_id", JsonValue::str_val("agent/1")),
                (
                    "delegator_chain",
                    JsonValue::Array(vec![
                        JsonValue::str_val("human/admin"),
                        JsonValue::str_val("agent/1"),
                    ]),
                ),
                ("manifest_digest", JsonValue::str_val("sha256:m1")),
                ("declared_model", JsonValue::str_val("m1")),
                ("requested_at_broker", JsonValue::Int(123)),
            ]),
        )
        .unwrap();
        assert!(
            matches!(
                IdentityAuthority::try_open("h1", "ch1", w4),
                Err(IdentityError::AuthorityUnavailable(_))
            ),
            "non-string requested_at_broker in Witness record must fail closed"
        );

        fs::remove_dir_all(&root).unwrap();
    }

    /// Part D ID-3 (concerns `lane7/identity.rs:150-173,197-225,918-950,1089,1203-1211,1354`):
    /// catches unnormalized whitespace/control/NUL identifiers and `authenticate_password_remote`
    /// poisoning `witness.lost` on empty or NUL-containing usernames.
    #[test]
    fn part_d_id_3_unnormalized_names_and_nul_refusal_poisoning() {
        let (root, jail) = profile("id-partd-names");
        let w = HostedWitness::open(&jail, "w.log").unwrap();
        let mut auth = IdentityAuthority::try_open("h1", "ch1", w).unwrap();

        // Whitespace-padded key_id colliding logically with another key must be refused.
        let mut bad_m = sample_manifest();
        bad_m.approval_key_id = " k-login ".into();
        assert!(
            auth.enroll_first_authority(&bad_m).is_err(),
            "whitespace-padded key_id must be refused"
        );

        auth.enroll_first_authority(&sample_manifest()).unwrap();

        // Delegated key with NUL in agent_principal_id or padded key_id/fp must be refused.
        assert!(
            auth.register_delegated_key("k-login", "k-nul", "agent/bad\0x", "fp-nul")
                .is_err(),
            "NUL in agent_principal_id must be refused"
        );
        assert!(
            auth.register_delegated_key("k-login", " k-login ", "agent/a", "fp-a")
                .is_err(),
            "whitespace-padded key_id must be refused"
        );
        assert!(
            auth.register_delegated_key("k-login", "k-padfp", "agent/a", " fp-login ")
                .is_err(),
            "whitespace-padded pubkey_fp must be refused"
        );

        // Empty or NUL-containing username on password login must record refusal without poisoning `lost`.
        for bad_user in ["", "root\0evil"] {
            assert_eq!(
                auth.authenticate_password_remote(bad_user),
                Err(IdentityError::RemotePasswordAuthForbidden)
            );
        }
        assert!(
            auth.witness().lost().is_empty(),
            "bad username must not poison witness.lost: {:?}",
            auth.witness().lost()
        );

        // Whitespace-only manifest digest or declared_model must be refused.
        auth.register_delegated_key("k-login", "k-ok", "agent/ok", "fp-ok")
            .unwrap();
        assert!(
            auth.bind_delegated_session(
                "k-ok",
                "   ",
                ModelIdentity {
                    declared_model: "m1".into(),
                    requested_at_broker: None,
                    local_verified_artifact_digest: None,
                },
            )
            .is_err(),
            "whitespace-only manifest digest must be refused"
        );
        assert!(
            auth.bind_delegated_session(
                "k-ok",
                "sha256:m1",
                ModelIdentity {
                    declared_model: "   ".into(),
                    requested_at_broker: None,
                    local_verified_artifact_digest: None,
                },
            )
            .is_err(),
            "whitespace-only declared_model must be refused"
        );

        fs::remove_dir_all(&root).unwrap();
    }

    /// Part D ID-4 (concerns `lane7/identity.rs:705,785,1313,1422`):
    /// catches a second session record with the same `session_id` silently overwriting
    /// the first session without a trace.
    #[test]
    fn part_d_id_4_duplicate_session_id_never_silently_overwrites() {
        let (root, jail) = profile("id-partd-dupsess");
        let mut w = HostedWitness::open(&jail, "w.log").unwrap();
        seed_enroll_record(&mut w, JsonValue::Int(1));
        for (op, key, princ) in [
            ("sec08-2", "k-login", "human/admin"),
            ("sec08-3", "k-rec", "human/recovery-console"),
        ] {
            w.append(
                op,
                princ,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("identity.authenticate")),
                    ("epoch", JsonValue::Int(1)),
                    ("session_id", JsonValue::str_val("sess-same")),
                    ("key_id", JsonValue::str_val(key)),
                    ("principal_id", JsonValue::str_val(princ)),
                    ("kind", JsonValue::str_val("human")),
                    (
                        "delegator_chain",
                        JsonValue::Array(vec![JsonValue::str_val(princ)]),
                    ),
                ]),
            )
            .unwrap();
        }
        assert!(
            matches!(
                IdentityAuthority::try_open("h1", "ch1", w),
                Err(IdentityError::AuthorityUnavailable(_))
            ),
            "duplicate session_id on replay must fail closed, not silently overwrite the first session"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// Part D ID-5 (concerns `lane7/identity.rs:1426-1467` vs `1049-1053`):
    /// catches `verify_session_active` and `describe_session_json` returning `Ok` when
    /// `self.witness.unsettled()` is `Some` after a failed `revoke_key`.
    #[test]
    fn part_d_id_5_unsettled_log_blocks_verify_and_describe_session() {
        let (root, jail) = profile("id-partd-unsettled");
        let w = HostedWitness::open(&jail, "w.log").unwrap();
        let mut auth = IdentityAuthority::try_open("h1", "ch1", w).unwrap();
        auth.enroll_first_authority(&sample_manifest()).unwrap();
        let stale = StaleAtlasIdentityCache::default();
        let sess = auth
            .authenticate_key("k-login", LoginTransport::RemoteNetwork, None, &stale)
            .unwrap();

        fail(&[Sync, Cut]);
        let revoke_err = auth.revoke_key("human/admin", "k-login").unwrap_err();
        fail(&[]);
        assert!(auth.witness().unsettled().is_some(), "got {revoke_err:?}");

        assert!(
            matches!(
                auth.verify_session_active(&sess.session_id),
                Err(IdentityError::AuthorityUnavailable(_))
            ),
            "verify_session_active must fail closed while identity log end is unsettled"
        );
        assert!(
            matches!(
                auth.describe_session_json(&sess.session_id),
                Err(IdentityError::AuthorityUnavailable(_))
            ),
            "describe_session_json must fail closed while identity log end is unsettled"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// Part D ID-6 (concerns `lane7/identity.rs:912-950,1055,1096,1226,1329`):
    /// catches security refusals (enrollment replay/mismatch, revoked-delegator delegation,
    /// unknown-key login/approval/bind) leaving zero audit record in `identity-witness.log`.
    #[test]
    fn part_d_id_6_security_refusals_are_recorded_in_witness() {
        let (root, jail) = profile("id-partd-refusals");
        let w = HostedWitness::open(&jail, "w.log").unwrap();
        let mut auth = IdentityAuthority::try_open("h1", "ch1", w).unwrap();
        let m = sample_manifest();

        // 1. Enrollment host/challenge mismatch.
        let mut bad_host = m.clone();
        bad_host.host_challenge = "wrong".into();
        let before = auth.witness().records().len();
        assert_eq!(
            auth.enroll_first_authority(&bad_host),
            Err(IdentityError::EnrollmentHostMismatch)
        );
        assert_eq!(
            auth.witness().records().len(),
            before + 1,
            "enrollment host mismatch must be recorded"
        );

        // 2. Enrollment replay after first enrollment.
        auth.enroll_first_authority(&m).unwrap();
        let before = auth.witness().records().len();
        assert!(matches!(
            auth.enroll_first_authority(&m),
            Err(IdentityError::EnrollmentAlreadyConsumed(_))
        ));
        assert_eq!(
            auth.witness().records().len(),
            before + 1,
            "enrollment replay must be recorded"
        );

        // 3. Delegating under a revoked delegator key.
        auth.revoke_key("human/admin", "k-login").unwrap();
        let before = auth.witness().records().len();
        assert!(matches!(
            auth.register_delegated_key("k-login", "k-child", "agent/c", "fp-c"),
            Err(IdentityError::KeyRevokedAuthoritatively(_))
        ));
        assert_eq!(
            auth.witness().records().len(),
            before + 1,
            "delegation under revoked key must be recorded"
        );

        // 4. Unknown key on authenticate_key, may_approve, bind_delegated_session.
        let stale = StaleAtlasIdentityCache::default();
        let before = auth.witness().records().len();
        assert!(matches!(
            auth.authenticate_key("no-such-key", LoginTransport::RemoteNetwork, None, &stale),
            Err(IdentityError::UnknownKey(_))
        ));
        assert_eq!(
            auth.witness().records().len(),
            before + 1,
            "unknown-key login attempt must be recorded"
        );

        let before = auth.witness().records().len();
        assert!(matches!(
            auth.may_approve("no-such-key"),
            Err(IdentityError::UnknownKey(_))
        ));
        assert_eq!(
            auth.witness().records().len(),
            before + 1,
            "unknown-key approval check must be recorded"
        );

        let before = auth.witness().records().len();
        assert!(matches!(
            auth.bind_delegated_session(
                "no-such-key",
                "sha256:m1",
                ModelIdentity {
                    declared_model: "m1".into(),
                    requested_at_broker: None,
                    local_verified_artifact_digest: None,
                },
            ),
            Err(IdentityError::UnknownKey(_))
        ));
        assert_eq!(
            auth.witness().records().len(),
            before + 1,
            "unknown-key delegated bind must be recorded"
        );

        fs::remove_dir_all(&root).unwrap();
    }

    /// #58896 point 1: old logs written under main's `!is_empty()` rule (such as
    /// whitespace-padded delegated key IDs, principals, or broker/artifact fields) must
    /// still open and work cleanly on replay, while new write calls refuse those names.
    #[test]
    fn part_d_58896_1_legacy_padded_names_replay_and_work_while_new_writes_refuse() {
        let (root, jail) = profile("id-58896-legacy");
        let mut log = HostedWitness::open(&jail, "w.log").unwrap();
        seed_enroll_record(&mut log, JsonValue::Int(1));
        // Seed a legacy delegated key with trailing space (valid on main) and a legacy bound session.
        log.append(
            "sec08-2",
            "human/admin",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                (
                    "method",
                    JsonValue::str_val("identity.register_delegated_key"),
                ),
                ("epoch", JsonValue::Int(1)),
                ("key_id", JsonValue::str_val("key one ")),
                ("principal_id", JsonValue::str_val("agent one ")),
                ("pubkey_fp", JsonValue::str_val("fp one ")),
                ("delegator_key_id", JsonValue::str_val("k-login")),
                (
                    "delegator_chain",
                    JsonValue::Array(vec![
                        JsonValue::str_val("human/admin"),
                        JsonValue::str_val("agent one "),
                    ]),
                ),
            ]),
        )
        .unwrap();
        log.append(
            "sec08-3",
            "agent one ",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                (
                    "method",
                    JsonValue::str_val("identity.bind_delegated_session"),
                ),
                ("epoch", JsonValue::Int(1)),
                ("session_id", JsonValue::str_val("asess-legacy1")),
                ("key_id", JsonValue::str_val("key one ")),
                ("principal_id", JsonValue::str_val("agent one ")),
                (
                    "delegator_chain",
                    JsonValue::Array(vec![
                        JsonValue::str_val("human/admin"),
                        JsonValue::str_val("agent one "),
                    ]),
                ),
                ("manifest_digest", JsonValue::str_val(" sha256:old ")),
                ("declared_model", JsonValue::str_val(" model-old ")),
                ("requested_at_broker", JsonValue::str_val(" broker-old ")),
                (
                    "local_verified_artifact_digest",
                    JsonValue::str_val(" sha256:art "),
                ),
            ]),
        )
        .unwrap();

        // Opening the legacy log must succeed and the existing key + session must work.
        let mut auth = IdentityAuthority::try_open("h1", "ch1", log)
            .expect("legacy log with whitespace-padded names must still open");
        assert!(auth.verify_session_active("asess-legacy1").is_ok());
        assert!(auth.describe_session_json("asess-legacy1").is_ok());
        let bound = auth
            .bind_delegated_session(
                "key one ",
                "sha256:m-new",
                ModelIdentity {
                    declared_model: "model-new".into(),
                    requested_at_broker: Some("broker-new".into()),
                    local_verified_artifact_digest: Some("sha256:art-new".into()),
                },
            )
            .expect("already-delegated legacy key must still bind new sessions");
        assert_eq!(bound.key_id, "key one ");
        assert!(auth.describe_session_json(&bound.session_id).is_ok());

        // New write calls with those same padded names must still be refused.
        assert!(
            auth.register_delegated_key("k-login", "key two ", "agent/two", "fp-two")
                .is_err(),
            "new register_delegated_key must refuse whitespace-padded key_id"
        );
        assert!(
            auth.bind_delegated_session(
                "key one ",
                "sha256:m-new2",
                ModelIdentity {
                    declared_model: " padded ".into(),
                    requested_at_broker: None,
                    local_verified_artifact_digest: None,
                },
            )
            .is_err(),
            "new bind_delegated_session must refuse whitespace-padded declared_model"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// #58896 point 2: caller-controlled strings written into refusal details (60 KiB,
    /// including multi-byte UTF-8 across byte 128) must be cut to <= 128 bytes at a UTF-8
    /// char boundary and carry the full input's blake3 digest.
    #[test]
    fn part_d_58896_2_refusal_detail_bounds_60kib_caller_input_at_char_boundary() {
        let (root, jail) = profile("id-58896-bound");
        let w = HostedWitness::open(&jail, "w.log").unwrap();
        let mut auth = IdentityAuthority::try_open("h1", "ch1", w).unwrap();
        auth.enroll_first_authority(&sample_manifest()).unwrap();

        // 127 ASCII bytes + 2-byte 'é' (spans bytes 127..129) + ~60 KiB padding.
        let mut huge = "a".repeat(127);
        huge.push('é');
        huge.push_str(&"b".repeat(60 * 1024));
        let digest = blake3_hex(huge.as_bytes());
        let stale = StaleAtlasIdentityCache::default();

        // Trigger unknown-key refusals and replay-enrollment refusal with 60 KiB inputs.
        assert!(auth.may_approve(&huge).is_err());
        assert!(
            auth.authenticate_key(&huge, LoginTransport::RemoteNetwork, None, &stale)
                .is_err()
        );
        assert!(
            auth.bind_delegated_session(
                &huge,
                "sha256:m1",
                ModelIdentity {
                    declared_model: "m1".into(),
                    requested_at_broker: None,
                    local_verified_artifact_digest: None,
                },
            )
            .is_err()
        );
        let mut dup_m = sample_manifest();
        dup_m.enrollment_id = huge.clone();
        assert!(auth.enroll_first_authority(&dup_m).is_err());
        assert!(auth.authenticate_password_remote(&huge).is_err());

        let recs = auth.witness().records();
        let recent = &recs[recs.len() - 5..];
        for rec in recent {
            let line = rec.to_json().to_canonical_string();
            assert!(
                line.len() < 1024,
                "refusal witness line must be bounded (got {} bytes): {}",
                line.len(),
                &line[..line.len().min(200)]
            );
            let detail = rec
                .payload
                .get("detail")
                .and_then(JsonValue::as_str)
                .unwrap();
            assert!(
                detail.contains(&digest),
                "truncated refusal detail must include full input blake3 digest ({digest}), got: {detail}"
            );
            assert!(
                !detail.contains(&huge),
                "refusal detail must not contain raw 60 KiB caller string"
            );
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Stranger audit Part 3 (Finding 5): `replay_from_witness` must refuse (and never
    /// grant authority from) an invented `OpIntent` record carrying an identity mutation
    /// or an `OpCommit` record written by a principal other than the delegator/key owner.
    #[test]
    fn stranger_p3_replay_must_refuse_wrong_kind_and_wrong_principal() {
        let (root, jail) = profile("id-stranger-p3");

        // (a) OpIntent (uncommitted) with method `identity.register_delegated_key` must not grant a key.
        let mut w1 = HostedWitness::open(&jail, "wrong-kind.log").unwrap();
        seed_enroll_record(&mut w1, JsonValue::Int(1));
        w1.append(
            "sec08-2",
            "human/admin",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                (
                    "method",
                    JsonValue::str_val("identity.register_delegated_key"),
                ),
                ("epoch", JsonValue::Int(1)),
                ("delegator_key_id", JsonValue::str_val("k-login")),
                ("key_id", JsonValue::str_val("k-intent-only")),
                ("principal_id", JsonValue::str_val("agent/rogue")),
                ("pubkey_fp", JsonValue::str_val("fp-rogue")),
                (
                    "delegator_chain",
                    JsonValue::Array(vec![
                        JsonValue::str_val("human/admin"),
                        JsonValue::str_val("agent/rogue"),
                    ]),
                ),
            ]),
        )
        .unwrap();
        match IdentityAuthority::try_open("h1", "ch1", w1) {
            Err(_) => {}
            Ok(mut auth) => {
                let bound = auth.bind_delegated_session(
                    "k-intent-only",
                    "sha256:m",
                    ModelIdentity {
                        declared_model: "m".into(),
                        requested_at_broker: None,
                        local_verified_artifact_digest: None,
                    },
                );
                assert!(
                    bound.is_err(),
                    "uncommitted OpIntent granted usable delegated key `k-intent-only`: {bound:?}"
                );
            }
        }

        // (b) OpCommit written by wrong principal `eve` claiming delegator `k-login` (owned by `human/admin`)
        //     must be refused on replay and never grant a delegated key!
        let mut w2 = HostedWitness::open(&jail, "wrong-princ.log").unwrap();
        seed_enroll_record(&mut w2, JsonValue::Int(1));
        w2.append(
            "sec08-2",
            "eve",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                (
                    "method",
                    JsonValue::str_val("identity.register_delegated_key"),
                ),
                ("epoch", JsonValue::Int(1)),
                ("delegator_key_id", JsonValue::str_val("k-login")),
                ("key_id", JsonValue::str_val("k-eve")),
                ("principal_id", JsonValue::str_val("agent/eve")),
                ("pubkey_fp", JsonValue::str_val("fp-eve")),
                (
                    "delegator_chain",
                    JsonValue::Array(vec![
                        JsonValue::str_val("human/admin"),
                        JsonValue::str_val("agent/eve"),
                    ]),
                ),
            ]),
        )
        .unwrap();
        let res = IdentityAuthority::try_open("h1", "ch1", w2);
        assert!(
            matches!(res, Err(IdentityError::AuthorityUnavailable(_))),
            "forged register_delegated_key written by wrong principal `eve` must be refused, got Ok"
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
