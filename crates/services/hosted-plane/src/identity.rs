//! `SEC.08 G2` (`fos-tlkc3`: `fos-nffg`, `fos-6165`, `fos-84jd`):
//! Authoritative identity & authentication anchored in Witness (never Atlas),
//! single-use first-authority enrollment, delegated session revocation fencing,
//! local-console-only recovery key enforcement, `FOS-INV-19` attribution-
//! completeness oracle, and mandatory epistemic tagging on declared model
//! identities (`§22.10`).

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
                    ("epistemic_tag", JsonValue::str_val("verified-local-artifact")),
                    ("sha256", JsonValue::str_val(dig)),
                ]),
            ));
        }
        JsonValue::obj(pairs)
    }
}

/// Independent contract check (`fos-tlkc3`): guarantees NO interface returns a
/// declared model identity without its explicit `"declared"` epistemic tag and
/// `verified_fact: false`.
pub fn assert_no_untagged_declared_model(doc: &JsonValue) -> Result<(), IdentityError> {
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
    {
        return Err(IdentityError::IncompleteAttribution(
            "missing core principal/key/epoch/witness anchor".into(),
        ));
    }
    if rec.kind == PrincipalKind::Agent {
        if rec.delegator_chain.is_empty() {
            return Err(IdentityError::IncompleteAttribution(
                "agent lacks delegator chain".into(),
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
    RecoveryEpochMismatch { expected: u64, observed: u64 },
    SelfApprovalForbidden,
    MissingModelIdentityField,
    UntaggedDeclaredModel(String),
    IncompleteAttribution(String),
    Witness(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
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
}

impl IdentityAuthority {
    pub fn open(host_id: &str, expected_challenge: &str, witness: HostedWitness) -> Self {
        Self {
            host_id: host_id.to_string(),
            expected_challenge: expected_challenge.to_string(),
            enrolled: false,
            consumed_enrollments: BTreeSet::new(),
            auth_epoch: 1,
            keys: BTreeMap::new(),
            sessions: BTreeMap::new(),
            witness,
            next_op_seq: 1,
        }
    }

    pub fn auth_epoch(&self) -> u64 {
        self.auth_epoch
    }

    fn append_audit(&mut self, actor: &str, method: &str, detail: &str) -> Result<String, IdentityError> {
        let op_id = format!("sec08-{}", self.next_op_seq);
        self.next_op_seq = self.next_op_seq.saturating_add(1);
        let rec = self
            .witness
            .append(
                &op_id,
                actor,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val(method)),
                    ("detail", JsonValue::str_val(detail)),
                    ("epoch", JsonValue::Int(self.auth_epoch as i64)),
                ]),
            )
            .map_err(|e| IdentityError::Witness(e.to_string()))?;
        Ok(rec.record_hash)
    }

    /// §22.10 *First authority*: single-use enrollment binding host challenge,
    /// measured image, and three distinct keys (login, approval, console recovery).
    pub fn enroll_first_authority(
        &mut self,
        manifest: &FirstAuthorityManifest,
    ) -> Result<String, IdentityError> {
        if self.enrolled || self.consumed_enrollments.contains(&manifest.enrollment_id) {
            return Err(IdentityError::EnrollmentAlreadyConsumed(
                manifest.enrollment_id.clone(),
            ));
        }
        if manifest.host_id != self.host_id || manifest.host_challenge != self.expected_challenge {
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
        if fps.iter().any(|f| f.is_empty()) || fps[0] == fps[1] || fps[0] == fps[2] || fps[1] == fps[2]
        {
            return Err(IdentityError::DistinctKeysRequired);
        }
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
                delegator_chain: vec!["human/admin".into()],
                revoked: false,
                auth_epoch: self.auth_epoch,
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
                delegator_chain: vec!["human/admin".into()],
                revoked: false,
                auth_epoch: self.auth_epoch,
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
                delegator_chain: vec!["human/recovery-console".into()],
                revoked: false,
                auth_epoch: self.auth_epoch,
            },
        );

        self.append_audit(
            "system/init",
            "identity.enroll_first_authority",
            &format!(
                "enrollment_id={}:image={}",
                manifest.enrollment_id, manifest.measured_image_digest
            ),
        )
    }

    /// §22.10: Login key may NEVER grant itself approval authority, and a revoked
    /// approval key MUST be refused authoritatively!
    pub fn attempt_grant_approval_with_key(&mut self, key_id: &str) -> Result<(), IdentityError> {
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| IdentityError::UnknownKey(key_id.to_string()))?
            .clone();
        if key.revoked {
            let _ = self.append_audit(
                &key.principal_id,
                "identity.approval_denied",
                &format!("revoked_authoritatively:key={key_id}"),
            );
            return Err(IdentityError::KeyRevokedAuthoritatively(key_id.to_string()));
        }
        if key.role != KeyRole::HumanApproval {
            let _ = self.append_audit(
                &key.principal_id,
                "identity.approval_denied",
                &format!("self_approval_forbidden:key={key_id}"),
            );
            return Err(IdentityError::SelfApprovalForbidden);
        }
        Ok(())
    }

    /// Register a delegated agent key under an active human principal.
    pub fn register_delegated_key(
        &mut self,
        delegator_key_id: &str,
        new_key_id: &str,
        agent_principal_id: &str,
        pubkey_fp: &str,
    ) -> Result<String, IdentityError> {
        let delegator = self
            .keys
            .get(delegator_key_id)
            .ok_or_else(|| IdentityError::UnknownKey(delegator_key_id.to_string()))?
            .clone();
        if delegator.revoked {
            return Err(IdentityError::KeyRevokedAuthoritatively(
                delegator_key_id.to_string(),
            ));
        }
        if let Some(existing) = self.keys.get(new_key_id) {
            return Err(if existing.revoked {
                IdentityError::KeyRevokedAuthoritatively(new_key_id.to_string())
            } else {
                IdentityError::DistinctKeysRequired
            });
        }
        let mut chain = delegator.delegator_chain;
        chain.push(agent_principal_id.to_string());
        self.keys.insert(
            new_key_id.to_string(),
            EnrolledKey {
                key_id: new_key_id.to_string(),
                principal_id: agent_principal_id.to_string(),
                kind: PrincipalKind::Agent,
                role: KeyRole::DelegatedAgent,
                pubkey_fingerprint: pubkey_fp.to_string(),
                delegator_chain: chain,
                revoked: false,
                auth_epoch: self.auth_epoch,
            },
        );
        self.append_audit(
            &delegator.principal_id,
            "identity.register_delegated_key",
            &format!("key={new_key_id}:agent={agent_principal_id}"),
        )
    }

    /// Authoritative revocation in Witness (advances `auth_epoch`). Stale Atlas
    /// projections are NOT updated automatically so callers can prove login
    /// ignores Atlas (`fos-nffg`).
    pub fn revoke_key(&mut self, actor: &str, key_id: &str) -> Result<String, IdentityError> {
        let key = self
            .keys
            .get_mut(key_id)
            .ok_or_else(|| IdentityError::UnknownKey(key_id.to_string()))?;
        key.revoked = true;
        self.auth_epoch = self.auth_epoch.saturating_add(1);
        self.append_audit(actor, "identity.revoke_key", &format!("revoked:{key_id}"))
    }

    /// Password login over network is categorically refused (`§22.10`).
    pub fn authenticate_password_remote(&mut self, username: &str) -> Result<(), IdentityError> {
        let _ = self.append_audit(
            username,
            "identity.login_denied",
            "remote_password_auth_forbidden",
        );
        Err(IdentityError::RemotePasswordAuthForbidden)
    }

    /// Authenticate a human or console-recovery key strictly against the
    /// Witness-backed authoritative store (ignoring any stale Atlas cache).
    pub fn authenticate_key(
        &mut self,
        key_id: &str,
        transport: LoginTransport,
        presented_epoch: Option<u64>,
        _stale_atlas_ignored: &StaleAtlasIdentityCache,
    ) -> Result<AttributionRecord, IdentityError> {
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| IdentityError::UnknownKey(key_id.to_string()))?
            .clone();
        if key.revoked {
            let _ = self.append_audit(
                &key.principal_id,
                "identity.login_denied",
                &format!("revoked_authoritatively:{key_id}"),
            );
            return Err(IdentityError::KeyRevokedAuthoritatively(key_id.to_string()));
        }
        if key.role == KeyRole::DelegatedAgent {
            let _ = self.append_audit(
                &key.principal_id,
                "identity.login_denied",
                &format!("delegated_agent_key_requires_session_bind:{key_id}"),
            );
            return Err(IdentityError::IncompleteAttribution(
                "delegated agent keys must authenticate via bind_delegated_session".into(),
            ));
        }
        if key.role == KeyRole::ConsoleRecovery {
            if transport != LoginTransport::LocalConsole {
                let _ = self.append_audit(
                    &key.principal_id,
                    "identity.login_denied",
                    &format!("console_recovery_remote_forbidden:{key_id}"),
                );
                return Err(IdentityError::ConsoleRecoveryKeyForbiddenRemotely);
            }
            let obs_epoch = presented_epoch.unwrap_or(0);
            if obs_epoch != self.auth_epoch {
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
        let anchor = self.append_audit(
            &key.principal_id,
            "identity.authenticate",
            &format!("session={session_id}:key={key_id}"),
        )?;
        let rec = AttributionRecord {
            session_id: session_id.clone(),
            principal_id: key.principal_id,
            kind: key.kind,
            delegator_chain: key.delegator_chain,
            key_id: key.key_id,
            auth_epoch: self.auth_epoch,
            witness_anchor: anchor,
            execution_manifest_digest: None,
            model_identity: None,
        };
        check_attribution_completeness(&rec)?;
        self.sessions.insert(session_id, rec.clone());
        Ok(rec)
    }

    /// Bind a delegated agent session (`fos-6165`): fails closed if the
    /// delegated key was revoked before binding, and binds execution manifest
    /// + tagged model identity (`FOS-INV-19`).
    pub fn bind_delegated_session(
        &mut self,
        delegated_key_id: &str,
        execution_manifest_digest: &str,
        model_identity: ModelIdentity,
    ) -> Result<AttributionRecord, IdentityError> {
        let key = self
            .keys
            .get(delegated_key_id)
            .ok_or_else(|| IdentityError::UnknownKey(delegated_key_id.to_string()))?
            .clone();
        if key.revoked {
            let _ = self.append_audit(
                &key.principal_id,
                "identity.delegated_bind_denied",
                &format!("delegated_key_revoked_before_bind:{delegated_key_id}"),
            );
            return Err(IdentityError::DelegatedKeyRevokedBeforeBind(
                delegated_key_id.to_string(),
            ));
        }
        if key.role != KeyRole::DelegatedAgent {
            let _ = self.append_audit(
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
        let wrapped_model = JsonValue::obj(vec![("model_identity", model_identity.to_tagged_json())]);
        assert_no_untagged_declared_model(&wrapped_model)?;
        if key.delegator_chain.is_empty() {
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
        let anchor = self.append_audit(
            &key.principal_id,
            "identity.bind_delegated_session",
            &format!(
                "session={session_id}:key={delegated_key_id}:declared_model={}",
                model_identity.declared_model
            ),
        )?;
        let rec = AttributionRecord {
            session_id: session_id.clone(),
            principal_id: key.principal_id,
            kind: PrincipalKind::Agent,
            delegator_chain: key.delegator_chain,
            key_id: key.key_id,
            auth_epoch: self.auth_epoch,
            witness_anchor: anchor,
            execution_manifest_digest: Some(execution_manifest_digest.to_string()),
            model_identity: Some(model_identity),
        };
        check_attribution_completeness(&rec)?;
        self.sessions.insert(session_id, rec.clone());
        Ok(rec)
    }

    pub fn describe_session_json(&self, session_id: &str) -> Result<JsonValue, IdentityError> {
        let rec = self
            .sessions
            .get(session_id)
            .ok_or_else(|| IdentityError::UnknownKey(session_id.to_string()))?;
        let mut fields = vec![
            ("session_id", JsonValue::str_val(&rec.session_id)),
            ("principal_id", JsonValue::str_val(&rec.principal_id)),
            ("kind", JsonValue::str_val(rec.kind.as_str())),
            ("key_id", JsonValue::str_val(&rec.key_id)),
            ("auth_epoch", JsonValue::Int(rec.auth_epoch as i64)),
            ("witness_anchor", JsonValue::str_val(&rec.witness_anchor)),
            (
                "delegator_chain",
                JsonValue::Array(
                    rec.delegator_chain
                        .iter()
                        .map(JsonValue::str_val)
                        .collect(),
                ),
            ),
        ];
        if let Some(m) = &rec.model_identity {
            fields.push(("model_identity", m.to_tagged_json()));
        }
        Ok(JsonValue::obj(fields))
    }
}

/// Run integrated `SEC.08 G2` suite (`fos-nffg`, `fos-6165`, `fos-84jd`).
pub fn run_sec08_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let witness = HostedWitness::open(&jail, "witness.log")?;
    let mut auth = IdentityAuthority::open("host-alpha", "chal-boot-001", witness);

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

    // Enrollment replay & login key self-approval MUST both fail!
    let replay_refused = matches!(
        auth.enroll_first_authority(&first_manifest),
        Err(IdentityError::EnrollmentAlreadyConsumed(_))
    );
    let self_approval_refused = matches!(
        auth.attempt_grant_approval_with_key("key-human-login"),
        Err(IdentityError::SelfApprovalForbidden)
    );
    let remote_pw_refused = matches!(
        auth.authenticate_password_remote("human/admin"),
        Err(IdentityError::RemotePasswordAuthForbidden)
    );

    // 1. `fos-nffg`: Revoke human login key while stale Atlas cache still shows it active!
    let mut stale_atlas = StaleAtlasIdentityCache::default();
    stale_atlas.mark_active("key-human-login");
    let pre_revoke_ok = auth
        .authenticate_key(
            "key-human-login",
            LoginTransport::RemoteNetwork,
            None,
            &stale_atlas,
        )
        .is_ok();
    auth.revoke_key("human/admin", "key-human-login")
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    // Atlas STILL shows key-human-login active, yet authoritative auth MUST refuse!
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

    // Register active delegated agent session and verify epistemic model tags + negative control!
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
                local_verified_artifact_digest: None,
            },
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let desc_json = auth
        .describe_session_json(&active_agent.session_id)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let tagged_model_ok = assert_no_untagged_declared_model(&desc_json).is_ok();
    // Negative control: an untagged declared model payload MUST be caught!
    let untagged_bad = JsonValue::obj(vec![(
        "model_identity",
        JsonValue::obj(vec![("declared", JsonValue::str_val("frontier-model-x"))]),
    )]);
    let untagged_caught = matches!(
        assert_no_untagged_declared_model(&untagged_bad),
        Err(IdentityError::UntaggedDeclaredModel(_))
    );
    let fos_nffg_ok = pre_revoke_ok
        && atlas_still_stale
        && revoked_refused_despite_atlas
        && remote_pw_refused
        && tagged_model_ok
        && untagged_caught;

    // 2. `fos-6165`: Revoke a delegated key BEFORE session binding + offer
    //    console recovery key remotely -> reject BOTH; admit console recovery
    //    ONLY over LocalConsole with matching epoch!
    auth.register_delegated_key(
        "key-human-approval",
        "key-agent-revoked-early",
        "agent/worker-2",
        "fp-agent-early",
    )
    .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    auth.revoke_key("human/admin", "key-agent-revoked-early")
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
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
    let local_console_recovery_ok = auth
        .authenticate_key(
            "key-console-recovery",
            LoginTransport::LocalConsole,
            Some(auth.auth_epoch()),
            &stale_atlas,
        )
        .is_ok();
    let attribution_ok = check_attribution_completeness(&active_agent).is_ok();
    let fos_6165_ok = replay_refused
        && self_approval_refused
        && revoked_delegated_refused
        && remote_recovery_refused
        && stale_epoch_console_refused
        && local_console_recovery_ok
        && attribution_ok;

    let all_passed = fos_nffg_ok && fos_6165_ok;
    Ok(JsonValue::obj(vec![
        ("suite", JsonValue::str_val("sec08")),
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt as i64)),
        ("evidence_class", JsonValue::str_val("Hosted")),
        ("fos_nffg", JsonValue::Bool(fos_nffg_ok)),
        ("fos_6165", JsonValue::Bool(fos_6165_ok)),
        ("final_auth_epoch", JsonValue::Int(auth.auth_epoch() as i64)),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
