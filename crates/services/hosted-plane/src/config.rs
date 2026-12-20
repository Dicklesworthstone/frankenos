//! `STA.07 G2` (`fos-qbvtt`: `fos-vezt`, `fos-ckj7`, `fos-a2p2`):
//! Configuration as transactions (`plan §21.4`, `§21.3`, `FOS-INV-14`, `FOS-INV-15`, `FOS-INV-29`).
//!
//! Provides schema-typed keys, exact-predecessor authority-head conditional commits,
//! append-only Witness-anchored history with authority-retaining rollback, one-way
//! generated Linux-zone views, shared early-boot freeze during image trials, and
//! config-only guarded trials that automatically revert when health is withheld.

use crate::json::JsonValue;
use crate::witness::{GENESIS_HASH, HostedWitness, PlaneError, ProfileJail, WitnessKind};
use depotd::blake3_hex;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigScope {
    System,
    Zone,
    Service,
    Principal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigValue {
    Text(String),
    Uint(u64),
    Bool(bool),
}

impl ConfigValue {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Text(_) => "text",
            Self::Uint(_) => "uint",
            Self::Bool(_) => "bool",
        }
    }

    pub fn canonical_repr(&self) -> String {
        match self {
            Self::Text(s) => format!("text:{s}"),
            Self::Uint(n) => format!("uint:{n}"),
            Self::Bool(b) => format!("bool:{b}"),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigKeySpec {
    pub key: String,
    pub scope: ConfigScope,
    pub owner_principal: String,
    pub default: ConfigValue,
    pub min_uint: Option<u64>,
    pub max_uint: Option<u64>,
    pub requires_restart: bool,
    pub guarded: bool,
    pub early_boot_shared: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchKind {
    Commit,
    Rollback,
    GuardedTrial,
    GuardedTrialRevert,
}

impl BatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Rollback => "rollback",
            Self::GuardedTrial => "guarded_trial",
            Self::GuardedTrialRevert => "guarded_trial_revert",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigRevision {
    pub revision: u64,
    pub prev_head: String,
    pub new_head: String,
    pub principal: String,
    pub kind: BatchKind,
    pub changes: BTreeMap<String, ConfigValue>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedZoneViews {
    pub authority_head: String,
    pub resolv_conf: String,
    pub hosts: String,
    pub passwd: String,
    pub views_digest: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialOutcome {
    Pending,
    Confirmed,
    Reverted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedTrial {
    pub trial_id: String,
    pub trial_revision: u64,
    pub trial_head: String,
    pub lkg_revision: u64,
    pub lkg_head: String,
    pub lkg_effective: BTreeMap<String, ConfigValue>,
    pub deadline_tick: u64,
    pub spent_authority_at_start: u64,
    pub outcome: TrialOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    UnknownKey(String),
    SchemaViolation(String),
    OwnerPermissionDenied {
        key: String,
        caller: String,
        owner: String,
    },
    AuthorityHeadMismatch {
        expected: String,
        current: String,
        intervening: Vec<ConfigRevision>,
    },
    SharedEarlyConfigFrozenDuringImageTrial(String),
    TrialAlreadyActive(String),
    NoActiveTrial,
    GeneratedViewReadOnly(String),
    UnknownRevision(u64),
    Plane(PlaneError),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ConfigError {}

/// Transactional configuration store with exact-predecessor authority-head CAS,
/// Witness-recorded append-only history, one-way generated zone views, and
/// guarded config-only trials (`STA.07`).
#[derive(Clone, Debug)]
pub struct ConfigTransactor {
    schema: BTreeMap<String, ConfigKeySpec>,
    effective: BTreeMap<String, ConfigValue>,
    authority_head: String,
    revision: u64,
    history: Vec<ConfigRevision>,
    image_trial_active: bool,
    active_trial: Option<GuardedTrial>,
    spent_authority_units: u64,
    generated_views: GeneratedZoneViews,
}

impl ConfigTransactor {
    pub fn new(specs: Vec<ConfigKeySpec>) -> Self {
        let mut schema = BTreeMap::new();
        let mut effective = BTreeMap::new();
        for spec in specs {
            effective.insert(spec.key.clone(), spec.default.clone());
            schema.insert(spec.key.clone(), spec);
        }
        let authority_head = GENESIS_HASH.to_string();
        let generated_views = render_views(&authority_head, &effective);
        Self {
            schema,
            effective,
            authority_head,
            revision: 0,
            history: Vec::new(),
            image_trial_active: false,
            active_trial: None,
            spent_authority_units: 0,
            generated_views,
        }
    }

    pub fn default_system_schema() -> Vec<ConfigKeySpec> {
        vec![
            ConfigKeySpec {
                key: "net.dns.nameserver".into(),
                scope: ConfigScope::Zone,
                owner_principal: "admin:net".into(),
                default: ConfigValue::Text("10.0.0.53".into()),
                min_uint: None,
                max_uint: None,
                requires_restart: false,
                guarded: true,
                early_boot_shared: false,
            },
            ConfigKeySpec {
                key: "zone.hostname".into(),
                scope: ConfigScope::Zone,
                owner_principal: "admin:net".into(),
                default: ConfigValue::Text("fos-zone-0".into()),
                min_uint: None,
                max_uint: None,
                requires_restart: false,
                guarded: false,
                early_boot_shared: false,
            },
            ConfigKeySpec {
                key: "zone.default_user".into(),
                scope: ConfigScope::Zone,
                owner_principal: "admin:sys".into(),
                default: ConfigValue::Text("agent".into()),
                min_uint: None,
                max_uint: None,
                requires_restart: false,
                guarded: false,
                early_boot_shared: false,
            },
            ConfigKeySpec {
                key: "service.ffsd.max_dirty_mb".into(),
                scope: ConfigScope::Service,
                owner_principal: "admin:sys".into(),
                default: ConfigValue::Uint(64),
                min_uint: Some(8),
                max_uint: Some(4096),
                requires_restart: true,
                guarded: true,
                early_boot_shared: false,
            },
            ConfigKeySpec {
                key: "boot.early.serial_baud".into(),
                scope: ConfigScope::System,
                owner_principal: "admin:sys".into(),
                default: ConfigValue::Uint(115_200),
                min_uint: Some(9_600),
                max_uint: Some(921_600),
                requires_restart: true,
                guarded: true,
                early_boot_shared: true,
            },
        ]
    }

    pub fn authority_head(&self) -> &str {
        &self.authority_head
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn history(&self) -> &[ConfigRevision] {
        &self.history
    }

    pub fn effective(&self, key: &str) -> Option<&ConfigValue> {
        self.effective.get(key)
    }

    pub fn effective_all(&self) -> &BTreeMap<String, ConfigValue> {
        &self.effective
    }

    pub fn schema(&self) -> &BTreeMap<String, ConfigKeySpec> {
        &self.schema
    }

    pub fn generated_views(&self) -> &GeneratedZoneViews {
        &self.generated_views
    }

    pub fn spent_authority_units(&self) -> u64 {
        self.spent_authority_units
    }

    pub fn active_trial(&self) -> Option<&GuardedTrial> {
        self.active_trial.as_ref()
    }

    pub fn set_image_trial_active(&mut self, active: bool) {
        self.image_trial_active = active;
    }

    /// Consume durable authority units (recorded in Witness; NEVER rewound by rollback or revert!).
    pub fn spend_authority(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        units: u64,
    ) -> Result<u64, ConfigError> {
        if principal.is_empty() || principal.contains('\0') {
            return Err(ConfigError::SchemaViolation(
                "principal must be non-empty and NUL-free".into(),
            ));
        }
        if units == 0 {
            return Err(ConfigError::SchemaViolation(
                "spend units must be > 0".into(),
            ));
        }
        let units_i64 = i64::try_from(units)
            .map_err(|_| ConfigError::SchemaViolation("spend units exceed i64::MAX".into()))?;
        let next_spent = self
            .spent_authority_units
            .checked_add(units)
            .filter(|v| i64::try_from(*v).is_ok())
            .ok_or_else(|| {
                ConfigError::SchemaViolation("spent authority units overflow".into())
            })?;
        witness
            .append(
                op_id,
                principal,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("config.authority_spend")),
                    ("units", JsonValue::Int(units_i64)),
                ]),
            )
            .map_err(ConfigError::Plane)?;
        self.spent_authority_units = next_spent;
        Ok(self.spent_authority_units)
    }

    fn validate_changes(
        &self,
        principal: &str,
        changes: &BTreeMap<String, ConfigValue>,
        check_owner: bool,
        allow_unchanged_early_boot: bool,
    ) -> Result<(), ConfigError> {
        if changes.is_empty() {
            return Err(ConfigError::SchemaViolation("empty config batch".into()));
        }
        for (k, val) in changes {
            let spec = self
                .schema
                .get(k)
                .ok_or_else(|| ConfigError::UnknownKey(k.clone()))?;
            if val.kind_name() != spec.default.kind_name() {
                return Err(ConfigError::SchemaViolation(format!(
                    "key `{k}` expected type {} got {}",
                    spec.default.kind_name(),
                    val.kind_name()
                )));
            }
            if check_owner && spec.owner_principal != "*" && spec.owner_principal != principal {
                return Err(ConfigError::OwnerPermissionDenied {
                    key: k.clone(),
                    caller: principal.to_string(),
                    owner: spec.owner_principal.clone(),
                });
            }
            if self.image_trial_active
                && spec.early_boot_shared
                && (!allow_unchanged_early_boot || self.effective.get(k) != Some(val))
            {
                return Err(ConfigError::SharedEarlyConfigFrozenDuringImageTrial(
                    k.clone(),
                ));
            }
            match val {
                ConfigValue::Text(s) => {
                    if s.is_empty() || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(ConfigError::SchemaViolation(format!(
                            "key `{k}` invalid text value"
                        )));
                    }
                    match k.as_str() {
                        "net.dns.nameserver" if s.parse::<IpAddr>().is_err() => {
                            return Err(ConfigError::SchemaViolation(format!(
                                "key `{k}` must be a valid IPv4 or IPv6 address"
                            )));
                        }
                        "zone.hostname" if !is_valid_hostname(s) => {
                            return Err(ConfigError::SchemaViolation(format!(
                                "key `{k}` must be a valid RFC-1123 hostname"
                            )));
                        }
                        "zone.default_user" if !is_valid_posix_username(s) => {
                            return Err(ConfigError::SchemaViolation(format!(
                                "key `{k}` must be a valid POSIX username"
                            )));
                        }
                        _ => {}
                    }
                }
                ConfigValue::Uint(n) => {
                    if let Some(min) = spec.min_uint
                        && *n < min
                    {
                        return Err(ConfigError::SchemaViolation(format!(
                            "key `{k}` value {n} below min {min}"
                        )));
                    }
                    if let Some(max) = spec.max_uint
                        && *n > max
                    {
                        return Err(ConfigError::SchemaViolation(format!(
                            "key `{k}` value {n} above max {max}"
                        )));
                    }
                }
                ConfigValue::Bool(_) => {}
            }
        }
        Ok(())
    }

    fn apply_validated_batch(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        kind: BatchKind,
        changes: BTreeMap<String, ConfigValue>,
    ) -> Result<ConfigRevision, ConfigError> {
        if principal.is_empty() || principal.contains('\0') {
            return Err(ConfigError::SchemaViolation(
                "principal must be non-empty and NUL-free".into(),
            ));
        }
        let next_rev = self
            .revision
            .checked_add(1)
            .ok_or_else(|| ConfigError::SchemaViolation("config revision overflow".into()))?;
        let next_rev_i64 = i64::try_from(next_rev)
            .map_err(|_| ConfigError::SchemaViolation("config revision exceeds i64::MAX".into()))?;
        let prev_head = self.authority_head.clone();
        let mut digest_input = format!(
            "FOS-CFG-V1\0{prev_head}\0{next_rev}\0{principal}\0{}\0",
            kind.as_str()
        );
        for (k, v) in &changes {
            digest_input.push_str(k);
            digest_input.push('=');
            digest_input.push_str(&v.canonical_repr());
            digest_input.push('\n');
        }
        let new_head = blake3_hex(digest_input.as_bytes());

        witness
            .append(
                op_id,
                principal,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("config.commit")),
                    ("batch_kind", JsonValue::str_val(kind.as_str())),
                    ("revision", JsonValue::Int(next_rev_i64)),
                    ("prev_head", JsonValue::str_val(&prev_head)),
                    ("new_head", JsonValue::str_val(&new_head)),
                ]),
            )
            .map_err(ConfigError::Plane)?;

        for (k, v) in &changes {
            self.effective.insert(k.clone(), v.clone());
        }
        self.revision = next_rev;
        self.authority_head = new_head.clone();
        self.generated_views = render_views(&self.authority_head, &self.effective);

        let rev = ConfigRevision {
            revision: next_rev,
            prev_head,
            new_head,
            principal: principal.to_string(),
            kind,
            changes,
        };
        self.history.push(rev.clone());
        Ok(rev)
    }

    fn intervening_since(&self, expected_head: &str) -> Vec<ConfigRevision> {
        if expected_head == GENESIS_HASH {
            return self.history.clone();
        }
        if let Some(pos) = self
            .history
            .iter()
            .position(|r| r.new_head == expected_head)
        {
            return self.history[pos + 1..].to_vec();
        }
        self.history.clone()
    }

    /// Exact-predecessor authority-head conditional commit (`fos-vezt`).
    /// Racing two valid batches with the same predecessor commits strictly one and
    /// returns `AuthorityHeadMismatch` (with intervening changes) without altering views!
    pub fn commit_batch(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        expected_head: &str,
        changes: BTreeMap<String, ConfigValue>,
    ) -> Result<ConfigRevision, ConfigError> {
        if let Some(ref active) = self.active_trial
            && active.outcome == TrialOutcome::Pending
        {
            return Err(ConfigError::TrialAlreadyActive(active.trial_id.clone()));
        }
        if expected_head != self.authority_head {
            return Err(ConfigError::AuthorityHeadMismatch {
                expected: expected_head.to_string(),
                current: self.authority_head.clone(),
                intervening: self.intervening_since(expected_head),
            });
        }
        self.validate_changes(principal, &changes, true, false)?;
        self.apply_validated_batch(witness, op_id, principal, BatchKind::Commit, changes)
    }

    /// Append a NEW rollback batch restoring the exact effective values at `target_revision`
    /// WITHOUT rewriting history or rewinding spent authority (`§21.4`, `FOS-INV-29`).
    pub fn rollback_to_revision(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        target_revision: u64,
    ) -> Result<ConfigRevision, ConfigError> {
        if let Some(ref active) = self.active_trial
            && active.outcome == TrialOutcome::Pending
        {
            return Err(ConfigError::TrialAlreadyActive(active.trial_id.clone()));
        }
        if target_revision > self.revision {
            return Err(ConfigError::UnknownRevision(target_revision));
        }
        let mut target_state: BTreeMap<String, ConfigValue> = self
            .schema
            .iter()
            .map(|(k, spec)| (k.clone(), spec.default.clone()))
            .collect();
        for rev in self.history.iter().take(target_revision as usize) {
            for (k, v) in &rev.changes {
                target_state.insert(k.clone(), v.clone());
            }
        }
        // Verify caller owns every key whose effective value actually changes (or is `admin:sys`).
        if principal != "admin:sys" {
            for (k, v) in &target_state {
                if self.effective.get(k) != Some(v)
                    && let Some(spec) = self.schema.get(k)
                    && spec.owner_principal != "*"
                    && spec.owner_principal != principal
                {
                    return Err(ConfigError::OwnerPermissionDenied {
                        key: k.clone(),
                        caller: principal.to_string(),
                        owner: spec.owner_principal.clone(),
                    });
                }
            }
        }
        // Validate every key being restored (freezing early-boot keys only if actually altered).
        self.validate_changes(principal, &target_state, false, true)?;
        self.apply_validated_batch(witness, op_id, principal, BatchKind::Rollback, target_state)
    }

    /// Start a guarded configuration-only trial (`fos-ckj7`, `§21.4`).
    pub fn start_config_trial(
        &mut self,
        witness: &mut HostedWitness,
        trial_id: &str,
        principal: &str,
        expected_head: &str,
        changes: BTreeMap<String, ConfigValue>,
        deadline_tick: u64,
    ) -> Result<GuardedTrial, ConfigError> {
        if let Some(ref active) = self.active_trial
            && active.outcome == TrialOutcome::Pending
        {
            return Err(ConfigError::TrialAlreadyActive(active.trial_id.clone()));
        }
        if expected_head != self.authority_head {
            return Err(ConfigError::AuthorityHeadMismatch {
                expected: expected_head.to_string(),
                current: self.authority_head.clone(),
                intervening: self.intervening_since(expected_head),
            });
        }
        self.validate_changes(principal, &changes, true, false)?;
        let lkg_revision = self.revision;
        let lkg_head = self.authority_head.clone();
        let lkg_effective = self.effective.clone();
        let spent_at_start = self.spent_authority_units;

        let op_id = format!("trial-start:{trial_id}");
        let rev = self.apply_validated_batch(
            witness,
            &op_id,
            principal,
            BatchKind::GuardedTrial,
            changes,
        )?;
        let trial = GuardedTrial {
            trial_id: trial_id.to_string(),
            trial_revision: rev.revision,
            trial_head: rev.new_head,
            lkg_revision,
            lkg_head,
            lkg_effective,
            deadline_tick,
            spent_authority_at_start: spent_at_start,
            outcome: TrialOutcome::Pending,
        };
        self.active_trial = Some(trial.clone());
        Ok(trial)
    }

    /// Evaluate the trial cut at `now_tick` with `health_credited` (`fos-ckj7`, `fos-a2p2`).
    /// - If `health_credited && now_tick <= deadline_tick`: confirms the trial!
    /// - If health is withheld (or deadline exceeded): appends a NEW `GuardedTrialRevert`
    ///   batch restoring LKG settings while strictly advancing history and retaining ALL
    ///   spent authority units (`FOS-INV-14`, `FOS-INV-29`)!
    pub fn evaluate_trial_cut(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        now_tick: u64,
        health_credited: bool,
    ) -> Result<TrialOutcome, ConfigError> {
        if principal.is_empty() || principal.contains('\0') {
            return Err(ConfigError::SchemaViolation(
                "principal must be non-empty and NUL-free".into(),
            ));
        }
        let trial = self
            .active_trial
            .clone()
            .filter(|t| t.outcome == TrialOutcome::Pending)
            .ok_or(ConfigError::NoActiveTrial)?;

        if health_credited && now_tick <= trial.deadline_tick {
            witness
                .append(
                    op_id,
                    principal,
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("config.trial_confirmed")),
                        ("trial_id", JsonValue::str_val(&trial.trial_id)),
                        ("revision", JsonValue::Int(trial.trial_revision as i64)),
                    ]),
                )
                .map_err(ConfigError::Plane)?;
            if let Some(ref mut active) = self.active_trial {
                active.outcome = TrialOutcome::Confirmed;
            }
            return Ok(TrialOutcome::Confirmed);
        }

        // Withheld health -> append revert batch restoring LKG settings while advancing history!
        let _rev = self.apply_validated_batch(
            witness,
            op_id,
            principal,
            BatchKind::GuardedTrialRevert,
            trial.lkg_effective.clone(),
        )?;
        if let Some(ref mut active) = self.active_trial {
            active.outcome = TrialOutcome::Reverted;
        }
        Ok(TrialOutcome::Reverted)
    }

    /// Generated Linux-zone files NEVER flow back into authoritative configuration (`§21.4`).
    pub fn attempt_reverse_import_generated_view(
        &self,
        view_name: &str,
        _tampered_contents: &str,
    ) -> Result<(), ConfigError> {
        Err(ConfigError::GeneratedViewReadOnly(format!(
            "generated view `{view_name}` is read-only derived output and cannot mutate config"
        )))
    }
}

fn is_valid_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_valid_posix_username(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    first_ok && rest_ok
}

fn render_views(
    authority_head: &str,
    effective: &BTreeMap<String, ConfigValue>,
) -> GeneratedZoneViews {
    let ns = effective
        .get("net.dns.nameserver")
        .and_then(ConfigValue::as_str)
        .unwrap_or("127.0.0.1");
    let host = effective
        .get("zone.hostname")
        .and_then(ConfigValue::as_str)
        .unwrap_or("fos-zone");
    let user = effective
        .get("zone.default_user")
        .and_then(ConfigValue::as_str)
        .unwrap_or("agent");

    let resolv_conf =
        format!("# generated from authority_head={authority_head}\nnameserver {ns}\n");
    let hosts =
        format!("# generated from authority_head={authority_head}\n127.0.0.1 localhost {host}\n");
    let passwd = format!("{user}:x:1000:1000:FrankenOS Zone User:/home/{user}:/bin/sh\n");
    let views_digest =
        blake3_hex(format!("FOS-VIEWS-V1\0{resolv_conf}\0{hosts}\0{passwd}").as_bytes());
    GeneratedZoneViews {
        authority_head: authority_head.to_string(),
        resolv_conf,
        hosts,
        passwd,
        views_digest,
    }
}

/// Integrated `STA.07` runner (`fos-vezt`, `fos-ckj7`, `fos-a2p2`).
pub fn run_sta07_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let dir = profile_root.join(format!("sta07-{run_id}-{attempt}"));
    let jail = ProfileJail::open(&dir)?;
    let mut witness = HostedWitness::open(&jail, "witness.jsonl")?;
    let mut tx = ConfigTransactor::new(ConfigTransactor::default_system_schema());

    // 1. `fos-vezt`: race two valid edits with the same predecessor hash -> strictly one commits,
    //    stale edit fails closed with intervening changes, generated views stay uncorrupted,
    //    and external generated-file edits never flow back!
    let base_head = tx.authority_head().to_string();
    let mut batch_a = BTreeMap::new();
    batch_a.insert(
        "net.dns.nameserver".into(),
        ConfigValue::Text("10.1.0.53".into()),
    );
    let mut batch_b = BTreeMap::new();
    batch_b.insert(
        "net.dns.nameserver".into(),
        ConfigValue::Text("10.2.0.53".into()),
    );

    let rev_a = tx
        .commit_batch(&mut witness, "op-cfg-a", "admin:net", &base_head, batch_a)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let views_after_a = tx.generated_views().clone();

    let race_b_refused = matches!(
        tx.commit_batch(&mut witness, "op-cfg-b", "admin:net", &base_head, batch_b),
        Err(ConfigError::AuthorityHeadMismatch { ref current, ref intervening, .. })
            if current == &rev_a.new_head && intervening.len() == 1
    );
    let views_unchanged = tx.generated_views() == &views_after_a
        && tx
            .generated_views()
            .resolv_conf
            .contains("nameserver 10.1.0.53");

    let mut bad_owner = BTreeMap::new();
    bad_owner.insert("service.ffsd.max_dirty_mb".into(), ConfigValue::Uint(128));
    let owner_enforced = matches!(
        tx.commit_batch(
            &mut witness,
            "op-bad-owner",
            "admin:net",
            &rev_a.new_head,
            bad_owner
        ),
        Err(ConfigError::OwnerPermissionDenied { .. })
    );
    let reverse_blocked = matches!(
        tx.attempt_reverse_import_generated_view("/etc/resolv.conf", "nameserver 9.9.9.9\n"),
        Err(ConfigError::GeneratedViewReadOnly(_))
    );
    let vezt_ok = race_b_refused && views_unchanged && owner_enforced && reverse_blocked;

    // 2. `fos-ckj7` + `fos-a2p2`: shared early config frozen during image trial; guarded
    //    config-only trial with withheld health restores LKG settings while advancing history
    //    and retaining spent authority; second trial WITH health credit confirms cleanly!
    tx.set_image_trial_active(true);
    let mut early_change = BTreeMap::new();
    early_change.insert("boot.early.serial_baud".into(), ConfigValue::Uint(230_400));
    let head_before_freeze = tx.authority_head().to_string();
    let early_frozen = matches!(
        tx.commit_batch(
            &mut witness,
            "op-early",
            "admin:sys",
            &head_before_freeze,
            early_change
        ),
        Err(ConfigError::SharedEarlyConfigFrozenDuringImageTrial(_))
    );
    tx.set_image_trial_active(false);

    // Spend authority before & during trial -> MUST NOT rewind on revert!
    tx.spend_authority(&mut witness, "op-auth-1", "admin:net", 3)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let mut trial_changes = BTreeMap::new();
    trial_changes.insert(
        "net.dns.nameserver".into(),
        ConfigValue::Text("10.99.0.53".into()),
    );
    let trial1 = tx
        .start_config_trial(
            &mut witness,
            "trial-withhold",
            "admin:net",
            &head_before_freeze,
            trial_changes,
            10,
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    tx.spend_authority(&mut witness, "op-auth-2", "admin:net", 2)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let rev_during_trial = tx.revision();
    let outcome1 = tx
        .evaluate_trial_cut(&mut witness, "op-trial-1-cut", "admin:net", 11, false)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let reverted_ok = outcome1 == TrialOutcome::Reverted
        && tx.effective("net.dns.nameserver") == Some(&ConfigValue::Text("10.1.0.53".into()))
        && tx.revision() == rev_during_trial + 1
        && tx.authority_head() != trial1.lkg_head
        && tx.spent_authority_units() == 5
        && tx
            .generated_views()
            .resolv_conf
            .contains("nameserver 10.1.0.53");

    // Second guarded trial WITH health credit before deadline -> commits & stays effective!
    let head_after_revert = tx.authority_head().to_string();
    let mut trial2_changes = BTreeMap::new();
    trial2_changes.insert(
        "net.dns.nameserver".into(),
        ConfigValue::Text("10.5.0.53".into()),
    );
    let _trial2 = tx
        .start_config_trial(
            &mut witness,
            "trial-healthy",
            "admin:net",
            &head_after_revert,
            trial2_changes,
            20,
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let outcome2 = tx
        .evaluate_trial_cut(&mut witness, "op-trial-2-cut", "admin:net", 15, true)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let confirmed_ok = outcome2 == TrialOutcome::Confirmed
        && tx.effective("net.dns.nameserver") == Some(&ConfigValue::Text("10.5.0.53".into()))
        && tx.spent_authority_units() == 5;

    let ckj7_ok = early_frozen && reverted_ok && confirmed_ok;
    let all_passed = vezt_ok && ckj7_ok;
    Ok(JsonValue::obj(vec![
        ("target", JsonValue::str_val("hosted-plane/sta07")),
        ("embedding", JsonValue::str_val("Hosted")),
        ("run_id", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt as i64)),
        ("fos_vezt", JsonValue::Bool(vezt_ok)),
        ("fos_ckj7", JsonValue::Bool(ckj7_ok)),
        ("final_revision", JsonValue::Int(tx.revision() as i64)),
        (
            "spent_authority_units",
            JsonValue::Int(tx.spent_authority_units() as i64),
        ),
        (
            "final_authority_head",
            JsonValue::str_val(tx.authority_head()),
        ),
        (
            "views_digest",
            JsonValue::str_val(&tx.generated_views().views_digest),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
