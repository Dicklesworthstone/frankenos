//! `STA.07 G2` (`fos-qbvtt`: `fos-vezt`, `fos-ckj7`, `fos-a2p2`):
//! Configuration as transactions (`plan §21.4`, `§21.3`, `FOS-INV-14`, `FOS-INV-15`, `FOS-INV-29`).
//!
//! Provides schema-typed keys, exact-predecessor authority-head conditional commits,
//! append-only Witness-anchored history with authority-retaining rollback, one-way
//! generated Linux-zone views, shared early-boot freeze during image trials, and
//! config-only guarded trials that automatically revert when health is withheld.

use crate::json::JsonValue;
use crate::witness::{
    GENESIS_HASH, HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord,
};
use depotd::blake3_hex;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

/// Maximum configurable `service.ffsd.max_dirty_mb` dirty-cache ceiling (in MiB, not a page size).
const MAX_FFSD_DIRTY_MB: u64 = 4096;

/// Prefix of dynamic build-slot pool capacity settings (`slots.<pool> = <size>`).
pub const SLOT_CONFIG_PREFIX: &str = "slots.";
/// Maximum allowed capacity for a configured build-slot pool (`0..=1024`).
pub const MAX_SLOT_POOL_SIZE: u64 = 1024;
/// Maximum byte length of a build-slot pool name (`<pool>` in `slots.<pool>`).
pub const MAX_SLOT_POOL_NAME_LEN: usize = 64;

/// Whether `pool` is a valid build-slot pool name: 1..=64 ASCII `[a-z0-9_-]`
/// starting with `[a-z0-9]`.
pub fn is_valid_slot_pool_name(pool: &str) -> bool {
    let bytes = pool.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_SLOT_POOL_NAME_LEN
        && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        && bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Whether `key` is a valid dynamic build-slot pool capacity key (`slots.<pool>`).
pub fn is_slot_pool_key(key: &str) -> bool {
    key.strip_prefix(SLOT_CONFIG_PREFIX)
        .is_some_and(is_valid_slot_pool_name)
}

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

    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Text(s) => JsonValue::str_val(s),
            Self::Uint(n) => JsonValue::from(*n),
            Self::Bool(b) => JsonValue::Bool(*b),
        }
    }

    fn from_json(value: &JsonValue) -> Option<Self> {
        match value {
            JsonValue::Str(s) => Some(Self::Text(s.clone())),
            JsonValue::Int(_) | JsonValue::Wide(_) => Some(Self::Uint(value.as_u64()?)),
            JsonValue::Bool(b) => Some(Self::Bool(*b)),
            _ => None,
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

    fn named(name: &str) -> Option<Self> {
        use BatchKind::{Commit, GuardedTrial, GuardedTrialRevert, Rollback};
        let kinds = [Commit, Rollback, GuardedTrial, GuardedTrialRevert];
        kinds.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// Minimum allowed guarded trial window (1 second).
pub const MIN_TRIAL_WINDOW_MS: u64 = 1_000;
/// Maximum allowed guarded trial window (24 hours).
pub const MAX_TRIAL_WINDOW_MS: u64 = 86_400_000;
/// Default guarded trial window when the caller omits `window_ms` (60 seconds).
pub const DEFAULT_TRIAL_WINDOW_MS: u64 = 60_000;
/// Principal recorded on automatic `guarded_trial_revert` batches.
pub const TRIAL_REVERT_PRINCIPAL: &str = "hosted-plane";

/// The operation that starts a trial. A trial id is used once in a profile.
pub fn trial_op_id(trial_id: &str) -> String {
    format!("trial-start:{trial_id}")
}

/// The operation that automatically reverts an expired trial.
pub fn trial_revert_op_id(trial_id: &str) -> String {
    format!("trial-revert:{trial_id}")
}

/// Check that a caller-supplied `window_ms` falls within `[MIN_TRIAL_WINDOW_MS, MAX_TRIAL_WINDOW_MS]`.
pub fn validate_trial_window_ms(window_ms: u64) -> Result<(), ConfigError> {
    if !(MIN_TRIAL_WINDOW_MS..=MAX_TRIAL_WINDOW_MS).contains(&window_ms) {
        return Err(ConfigError::SchemaViolation(format!(
            "`window_ms` must be between {MIN_TRIAL_WINDOW_MS} and {MAX_TRIAL_WINDOW_MS}, got {window_ms}"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigRevision {
    pub revision: u64,
    pub prev_head: String,
    pub new_head: String,
    pub principal: String,
    pub kind: BatchKind,
    /// `None` for a record from before `fos-zckc7.15`. It says that something
    /// changed, and not what.
    pub changes: Option<BTreeMap<String, ConfigValue>>,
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

/// When a guarded configuration trial expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialWindow {
    /// Server wall-clock window `[started_ms, deadline_ms]`.
    /// Ends when `now_ms > deadline_ms` or `now_ms < started_ms` (clock stepped back).
    WallClock { started_ms: u64, deadline_ms: u64 },
    /// Legacy tick-only record from older logs (`deadline_tick` only).
    /// Never expires on the clock; ends only via an explicit `config.trial.eval`.
    LegacyTick(u64),
}

impl TrialWindow {
    pub fn started_ms(self) -> Option<u64> {
        match self {
            Self::WallClock { started_ms, .. } => Some(started_ms),
            Self::LegacyTick(_) => None,
        }
    }

    pub fn deadline_ms(self) -> Option<u64> {
        match self {
            Self::WallClock { deadline_ms, .. } => Some(deadline_ms),
            Self::LegacyTick(_) => None,
        }
    }

    /// Whether this trial window has ended at server wall-clock time `now_ms`.
    /// A step backward (`now_ms < started_ms`) treats the trial as ended so a
    /// clock step can never lengthen a trial indefinitely. Legacy tick-only
    /// trials never expire on their own.
    pub fn is_ended(self, now_ms: u64) -> bool {
        match self {
            Self::WallClock {
                started_ms,
                deadline_ms,
            } => now_ms < started_ms || now_ms > deadline_ms,
            Self::LegacyTick(_) => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedTrial {
    pub trial_id: String,
    pub trial_revision: u64,
    pub trial_head: String,
    pub lkg_revision: u64,
    pub lkg_head: String,
    pub lkg_effective: BTreeMap<String, ConfigValue>,
    pub window: TrialWindow,
    pub spent_authority_at_start: u64,
    pub outcome: TrialOutcome,
}

impl GuardedTrial {
    pub fn started_ms(&self) -> Option<u64> {
        self.window.started_ms()
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        self.window.deadline_ms()
    }

    pub fn is_ended(&self, now_ms: u64) -> bool {
        self.window.is_ended(now_ms)
    }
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
    /// The log does not say what these keys were set to.
    ValuesNotRecorded(Vec<String>),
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
///
/// All of it comes from the log. A change is recorded first and then taken in
/// by `apply`, which is also what a new server does with every record
/// (`fos-zckc7.15`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigTransactor {
    schema: BTreeMap<String, ConfigKeySpec>,
    // Without the keys whose value the log does not say.
    effective: BTreeMap<String, ConfigValue>,
    authority_head: String,
    revision: u64,
    history: Vec<ConfigRevision>,
    image_trial_active: bool,
    active_trial: Option<GuardedTrial>,
    used_trial_ids: BTreeSet<String>,
    spent_authority_units: u64,
    /// Pending Witness `approval.spend` entries (`operation_id -> principal`) for `config.trial.eval`.
    approved_trial_eval: BTreeMap<String, String>,
    generated_views: GeneratedZoneViews,
    applied_seq: u64,
}

impl ConfigTransactor {
    pub fn try_new(specs: Vec<ConfigKeySpec>) -> Result<Self, ConfigError> {
        let mut schema = BTreeMap::new();
        let mut effective = BTreeMap::new();
        for spec in specs {
            validate_name("key", &spec.key)?;
            validate_name("owner_principal", &spec.owner_principal)?;
            if schema.contains_key(&spec.key) {
                return Err(ConfigError::SchemaViolation(format!(
                    "duplicate config schema key `{}`",
                    spec.key
                )));
            }
            effective.insert(spec.key.clone(), spec.default.clone());
            schema.insert(spec.key.clone(), spec);
        }
        let authority_head = GENESIS_HASH.to_string();
        let generated_views = render_views(&authority_head, &effective);
        Ok(Self {
            schema,
            effective,
            authority_head,
            revision: 0,
            history: Vec::new(),
            image_trial_active: false,
            active_trial: None,
            used_trial_ids: BTreeSet::new(),
            spent_authority_units: 0,
            approved_trial_eval: BTreeMap::new(),
            generated_views,
            applied_seq: 0,
        })
    }

    pub fn new(specs: Vec<ConfigKeySpec>) -> Self {
        Self::try_new(specs).expect("valid config schema without duplicate keys")
    }

    pub fn from_records(
        specs: Vec<ConfigKeySpec>,
        records: &[WitnessRecord],
    ) -> Result<Self, PlaneError> {
        let mut config =
            Self::try_new(specs).map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
        for rec in records {
            config.apply(rec)?;
        }
        Ok(config)
    }

    pub(crate) fn applied_seq(&self) -> u64 {
        self.applied_seq
    }

    /// Take in one record. One that this code would not have written is refused.
    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if self.applied_seq > 0 && rec.seq <= self.applied_seq {
            return Err(damaged(rec, "record seq is not after applied_seq"));
        }
        if rec.kind == WitnessKind::SessionEvent {
            match rec.payload.get("event").and_then(JsonValue::as_str) {
                Some("approval.spend")
                    if rec.payload.get("method").and_then(JsonValue::as_str)
                        == Some("config.trial.eval") =>
                {
                    if let Some(op) = rec.payload.get("operation_id").and_then(JsonValue::as_str) {
                        self.approved_trial_eval
                            .insert(op.to_owned(), rec.principal.clone());
                    }
                }
                Some("approval.return") => {
                    if let Some(op) = rec.payload.get("operation_id").and_then(JsonValue::as_str) {
                        self.approved_trial_eval.remove(op);
                    }
                }
                _ => {}
            }
        }
        if rec.kind == WitnessKind::OpCommit {
            let field = |key: &str| rec.payload.get(key);
            match field("method").and_then(JsonValue::as_str) {
                Some("config.commit" | "config.rollback") => drop(self.apply_batch(rec)?),
                Some("config.trial_confirmed") => self.apply_confirmation(rec)?,
                Some("config.image_trial") => {
                    if rec.principal != "admin:sys" && rec.principal != TRIAL_REVERT_PRINCIPAL {
                        return Err(damaged(
                            rec,
                            "unauthorized principal for `config.image_trial`",
                        ));
                    }
                    let active = field("active")
                        .and_then(JsonValue::as_bool)
                        .ok_or_else(|| damaged(rec, "no boolean `active`"))?;
                    self.image_trial_active = active;
                }
                Some("config.authority_spend") => {
                    let units = field("units")
                        .and_then(JsonValue::as_u64)
                        .filter(|&u| u > 0);
                    self.spent_authority_units = units
                        .and_then(|units| self.spent_authority_units.checked_add(units))
                        .ok_or_else(|| damaged(rec, "no usable `units`"))?;
                }
                _ => {}
            }
        }
        self.applied_seq = rec.seq;
        Ok(())
    }

    fn apply_batch(&mut self, rec: &WitnessRecord) -> Result<ConfigRevision, PlaneError> {
        let field = |key: &str| rec.payload.get(key);
        let text = |key: &str| {
            let value = field(key).and_then(JsonValue::as_str);
            value.ok_or_else(|| damaged(rec, &format!("no text `{key}`")))
        };
        let number = |key: &str| {
            let value = field(key).and_then(JsonValue::as_u64);
            value.ok_or_else(|| damaged(rec, &format!("no number `{key}`")))
        };
        let kind = BatchKind::named(text("batch_kind")?)
            .ok_or_else(|| damaged(rec, "unknown `batch_kind`"))?;
        let (prev_head, new_head) = (text("prev_head")?, text("new_head")?);
        let follows = prev_head == self.authority_head;
        let revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| damaged(rec, "revision overflow"))?;
        let pending = self.pending_trial().is_some();
        let trial = if let Some(changes) = field("changes") {
            let entry = |(key, value): (&String, &JsonValue)| {
                Some((key.clone(), ConfigValue::from_json(value)?))
            };
            let changes = changes
                .as_object()
                .map(|map| map.iter().map(entry).collect());
            let changes: BTreeMap<_, _> = changes
                .flatten()
                .ok_or_else(|| damaged(rec, "unusable `changes`"))?;
            let head = batch_head(prev_head, revision, &rec.principal, kind, &changes);
            if !follows || number("revision")? != revision || head != new_head {
                return Err(damaged(rec, "its values do not give its head"));
            }
            if pending != (kind == BatchKind::GuardedTrialRevert) {
                return Err(damaged(rec, "it does not fit the trial before it"));
            }
            let check_owner = matches!(kind, BatchKind::Commit | BatchKind::GuardedTrial);
            self.validate_changes(&rec.principal, &changes, check_owner, true)
                .map_err(|e| damaged(rec, &e.to_string()))?;
            if kind == BatchKind::Rollback && rec.principal != "admin:sys" {
                for (k, v) in &changes {
                    if self.effective.get(k) != Some(v)
                        && let Some(spec) = self.key_spec(k)
                        && spec.owner_principal != "*"
                        && spec.owner_principal != rec.principal
                    {
                        return Err(damaged(rec, &format!("unauthorized rollback of `{k}`")));
                    }
                }
                for k in self.effective.keys() {
                    if !self.schema.contains_key(k)
                        && !changes.contains_key(k)
                        && let Some(spec) = self.key_spec(k)
                        && spec.owner_principal != "*"
                        && spec.owner_principal != rec.principal
                    {
                        return Err(damaged(rec, &format!("unauthorized rollback of `{k}`")));
                    }
                }
            }
            if kind == BatchKind::GuardedTrialRevert {
                let is_schema_owner = self
                    .schema
                    .values()
                    .any(|spec| spec.owner_principal == rec.principal);
                let approved = self.consume_trial_eval_approval(&rec.principal);
                let authorized = rec.principal == TRIAL_REVERT_PRINCIPAL
                    || rec.principal == "admin:sys"
                    || self.trial_owner() == Some(rec.principal.as_str())
                    || is_schema_owner
                    || approved;
                if !authorized {
                    return Err(damaged(rec, "unauthorized guarded_trial_revert"));
                }
                if let Some(active) = self.pending_trial()
                    && changes != active.lkg_effective
                {
                    return Err(damaged(
                        rec,
                        "guarded_trial_revert changes do not match lkg_effective",
                    ));
                }
            }
            let trial = (kind == BatchKind::GuardedTrial).then(|| -> Result<_, PlaneError> {
                let trial_id = text("trial_id")?;
                if self.used_trial_ids.contains(trial_id) {
                    return Err(damaged(rec, "duplicate `trial_id`"));
                }
                let window = if field("started_ms").is_some() || field("deadline_ms").is_some() {
                    let started_ms = number("started_ms")?;
                    let deadline_ms = number("deadline_ms")?;
                    let span = deadline_ms
                        .checked_sub(started_ms)
                        .ok_or_else(|| damaged(rec, "`deadline_ms` before `started_ms`"))?;
                    validate_trial_window_ms(span).map_err(|e| damaged(rec, &e.to_string()))?;
                    TrialWindow::WallClock {
                        started_ms,
                        deadline_ms,
                    }
                } else if field("deadline_tick").is_some() {
                    TrialWindow::LegacyTick(number("deadline_tick")?)
                } else {
                    return Err(damaged(rec, "no trial window (`started_ms`/`deadline_ms`)"));
                };
                Ok(GuardedTrial {
                    trial_id: trial_id.to_owned(),
                    trial_revision: revision,
                    trial_head: new_head.to_owned(),
                    lkg_revision: self.revision,
                    lkg_head: self.authority_head.clone(),
                    lkg_effective: self.effective.clone(),
                    window,
                    spent_authority_at_start: self.spent_authority_units,
                    outcome: TrialOutcome::Pending,
                })
            });
            let trial = trial.transpose()?;
            if let Some(t) = &trial {
                self.used_trial_ids.insert(t.trial_id.clone());
            }
            if matches!(kind, BatchKind::Rollback | BatchKind::GuardedTrialRevert) {
                self.effective
                    .retain(|k, _| self.schema.contains_key(k) || changes.contains_key(k));
            }
            self.effective.extend(changes.clone());
            self.push_batch(rec, kind, new_head, Some(changes));
            trial
        } else {
            // Until `fos-zckc7.15` the values were not recorded, and every server
            // began again at the first revision. Its number here is its place.
            if !follows && prev_head != GENESIS_HASH {
                return Err(damaged(rec, "it does not follow the last head"));
            }
            self.effective.clear();
            self.push_batch(rec, kind, new_head, None);
            None
        };
        if let Some(trial) = trial {
            self.active_trial = Some(trial);
        } else if let Some(trial) = self.active_trial.as_mut().filter(|_| pending) {
            trial.outcome = TrialOutcome::Reverted;
        }
        let last = self.history.last().cloned();
        last.ok_or_else(|| damaged(rec, "no revision"))
    }

    fn push_batch(
        &mut self,
        rec: &WitnessRecord,
        kind: BatchKind,
        new_head: &str,
        changes: Option<BTreeMap<String, ConfigValue>>,
    ) {
        self.revision = self.revision.saturating_add(1);
        self.history.push(ConfigRevision {
            revision: self.revision,
            prev_head: std::mem::replace(&mut self.authority_head, new_head.to_owned()),
            new_head: new_head.to_owned(),
            principal: rec.principal.clone(),
            kind,
            changes,
        });
        self.generated_views = render_views(&self.authority_head, &self.effective);
    }

    fn has_trial_eval_approval(&self, principal: &str) -> bool {
        self.approved_trial_eval
            .values()
            .any(|approved| approved == principal)
    }

    fn check_trial_eval_authorized(
        &self,
        principal: &str,
        allow_revert_principal: bool,
    ) -> Result<(), ConfigError> {
        let is_schema_owner = self
            .schema
            .values()
            .any(|spec| spec.owner_principal == principal);
        let authorized = (allow_revert_principal && principal == TRIAL_REVERT_PRINCIPAL)
            || principal == "admin:sys"
            || self.trial_owner() == Some(principal)
            || is_schema_owner
            || self.has_trial_eval_approval(principal);
        if authorized {
            return Ok(());
        }
        Err(ConfigError::OwnerPermissionDenied {
            key: "config.trial.eval".into(),
            caller: principal.to_owned(),
            owner: self.trial_owner().unwrap_or("admin:sys").to_owned(),
        })
    }

    fn consume_trial_eval_approval(&mut self, principal: &str) -> bool {
        let matched = self
            .approved_trial_eval
            .iter()
            .find(|(_, p)| p.as_str() == principal)
            .map(|(op, _)| op.clone());
        match matched {
            Some(op) => {
                self.approved_trial_eval.remove(&op);
                true
            }
            None => false,
        }
    }

    fn apply_confirmation(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let id = rec.payload.get("trial_id").and_then(JsonValue::as_str);
        let revision = rec.payload.get("revision").and_then(JsonValue::as_u64);
        let owner = self.trial_owner().map(str::to_owned);
        let is_schema_owner = self
            .schema
            .values()
            .any(|spec| spec.owner_principal == rec.principal);
        let approved = self.consume_trial_eval_approval(&rec.principal);
        let pending = |t: &&mut GuardedTrial| t.outcome == TrialOutcome::Pending;
        if let Some(trial) = self.active_trial.as_mut().filter(pending) {
            let authorized = rec.principal == "admin:sys"
                || owner.as_deref() == Some(rec.principal.as_str())
                || is_schema_owner
                || approved;
            if !authorized {
                return Err(damaged(rec, "unauthorized principal confirming trial"));
            }
            if id == Some(&trial.trial_id) && revision == Some(trial.trial_revision) {
                trial.outcome = TrialOutcome::Confirmed;
                return Ok(());
            }
        } else if let Some(last) = self.history.last()
            && last.kind == BatchKind::GuardedTrial
            && last.changes.is_none()
        {
            if rec.principal != "admin:sys"
                && rec.principal != last.principal
                && !is_schema_owner
                && !approved
            {
                return Err(damaged(
                    rec,
                    "unauthorized principal confirming legacy trial",
                ));
            }
            return Ok(());
        }
        Err(damaged(rec, "it confirms no running trial"))
    }

    pub(crate) fn pending_trial(&self) -> Option<&GuardedTrial> {
        let trial = self.active_trial.as_ref();
        trial.filter(|t| t.outcome == TrialOutcome::Pending)
    }

    /// Who started the trial that runs now.
    pub(crate) fn trial_owner(&self) -> Option<&str> {
        let revision = self.pending_trial()?.trial_revision;
        let mut history = self.history.iter();
        let started = history.find(|rev| rev.revision == revision)?;
        Some(&started.principal)
    }

    /// The keys whose value the log does not say.
    pub fn values_not_recorded(&self) -> Vec<String> {
        let keys = self.schema.keys();
        keys.filter(|key| !self.effective.contains_key(*key))
            .cloned()
            .collect()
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
                max_uint: Some(MAX_FFSD_DIRTY_MB),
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

    /// Schema specification for a static config key or a dynamic `slots.<pool>` key.
    pub fn key_spec(&self, key: &str) -> Option<Cow<'_, ConfigKeySpec>> {
        if let Some(spec) = self.schema.get(key) {
            return Some(Cow::Borrowed(spec));
        }
        if is_slot_pool_key(key) {
            return Some(Cow::Owned(ConfigKeySpec {
                key: key.to_owned(),
                scope: ConfigScope::System,
                owner_principal: "admin:sys".into(),
                default: ConfigValue::Uint(0),
                min_uint: Some(0),
                max_uint: Some(MAX_SLOT_POOL_SIZE),
                requires_restart: false,
                guarded: false,
                early_boot_shared: false,
            }));
        }
        None
    }

    /// Committed capacity for build-slot pool `pool`, or `None` if `slots.<pool>` is unset.
    pub fn slot_pool_capacity(&self, pool: &str) -> Option<u64> {
        if !is_valid_slot_pool_name(pool) {
            return None;
        }
        let key = format!("{SLOT_CONFIG_PREFIX}{pool}");
        self.effective.get(&key).and_then(ConfigValue::as_u64)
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

    /// Persist an image-trial early-boot freeze transition to Witness so restarts
    /// preserve `image_trial_active` deterministically via replay (`§21.4`, `fos-ckj7`).
    pub fn set_image_trial_active(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        active: bool,
    ) -> Result<(), ConfigError> {
        validate_name("principal", principal)?;
        if principal != "admin:sys" && principal != TRIAL_REVERT_PRINCIPAL {
            return Err(ConfigError::OwnerPermissionDenied {
                key: "config.image_trial".into(),
                caller: principal.into(),
                owner: "admin:sys".into(),
            });
        }
        let rec = witness
            .append(
                op_id,
                principal,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("config.image_trial")),
                    ("active", JsonValue::Bool(active)),
                ]),
            )
            .map_err(ConfigError::Plane)?;
        self.apply(&rec).map_err(ConfigError::Plane)
    }

    /// Consume durable authority units (recorded in Witness; NEVER rewound by rollback or revert!).
    pub fn spend_authority(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        units: u64,
    ) -> Result<u64, ConfigError> {
        validate_name("principal", principal)?;
        if units == 0 {
            return Err(ConfigError::SchemaViolation(
                "spend units must be > 0".into(),
            ));
        }
        let units_i64 = i64::try_from(units)
            .map_err(|_| ConfigError::SchemaViolation("spend units exceed i64::MAX".into()))?;
        self.spent_authority_units
            .checked_add(units)
            .filter(|v| i64::try_from(*v).is_ok())
            .ok_or_else(|| ConfigError::SchemaViolation("spent authority units overflow".into()))?;
        let rec = witness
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
        self.apply(&rec).map_err(ConfigError::Plane)?;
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
                .key_spec(k)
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
                    if i64::try_from(*n).is_err() {
                        return Err(ConfigError::SchemaViolation(format!(
                            "key `{k}` value {n} cannot be recorded"
                        )));
                    }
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

    /// `trial` is `(trial_id, started_ms, deadline_ms)` for a trial that begins with this batch.
    fn record_batch(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        kind: BatchKind,
        changes: &BTreeMap<String, ConfigValue>,
        trial: Option<(&str, u64, u64)>,
    ) -> Result<ConfigRevision, ConfigError> {
        validate_name("principal", principal)?;
        let next_rev = self
            .revision
            .checked_add(1)
            .ok_or_else(|| ConfigError::SchemaViolation("config revision overflow".into()))?;
        let next_rev_i64 = i64::try_from(next_rev)
            .map_err(|_| ConfigError::SchemaViolation("config revision exceeds i64::MAX".into()))?;
        let prev_head = &self.authority_head;
        let new_head = batch_head(prev_head, next_rev, principal, kind, changes);
        let values = changes.iter().map(|(k, v)| (k.clone(), v.to_json()));
        // The log takes a request and its answer only under one method. In older logs
        // a rollback has the first of these.
        let method = match kind {
            BatchKind::Rollback => ("method", JsonValue::str_val("config.rollback")),
            _ => ("method", JsonValue::str_val("config.commit")),
        };
        let mut fields = vec![
            method,
            ("batch_kind", JsonValue::str_val(kind.as_str())),
            ("revision", JsonValue::Int(next_rev_i64)),
            ("prev_head", JsonValue::str_val(prev_head)),
            ("new_head", JsonValue::str_val(&new_head)),
            ("changes", JsonValue::Object(values.collect())),
        ];
        if let Some((trial_id, started_ms, deadline_ms)) = trial {
            fields.push(("trial_id", JsonValue::str_val(trial_id)));
            fields.push(("started_ms", JsonValue::from(started_ms)));
            fields.push(("deadline_ms", JsonValue::from(deadline_ms)));
        }
        let kind = WitnessKind::OpCommit;
        let rec = witness.append(op_id, principal, kind, JsonValue::obj(fields));
        let rec = rec.map_err(ConfigError::Plane)?;
        let rev = self.apply_batch(&rec).map_err(ConfigError::Plane)?;
        self.applied_seq = rec.seq;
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
        self.check_commit(principal, expected_head, &changes)?;
        self.record_batch(witness, op_id, principal, BatchKind::Commit, &changes, None)
    }

    /// Whether `commit_batch` would do this now.
    pub fn check_commit(
        &self,
        principal: &str,
        expected_head: &str,
        changes: &BTreeMap<String, ConfigValue>,
    ) -> Result<(), ConfigError> {
        if let Some(active) = self.pending_trial() {
            return Err(ConfigError::TrialAlreadyActive(active.trial_id.clone()));
        }
        if expected_head != self.authority_head {
            return Err(ConfigError::AuthorityHeadMismatch {
                expected: expected_head.to_string(),
                current: self.authority_head.clone(),
                intervening: self.intervening_since(expected_head),
            });
        }
        self.validate_changes(principal, changes, true, false)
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
        let target_state = self.check_rollback(principal, target_revision)?;
        let kind = BatchKind::Rollback;
        self.record_batch(witness, op_id, principal, kind, &target_state, None)
    }

    /// The settings that `rollback_to_revision` would restore, if it may now.
    pub fn check_rollback(
        &self,
        principal: &str,
        target_revision: u64,
    ) -> Result<BTreeMap<String, ConfigValue>, ConfigError> {
        if let Some(active) = self.pending_trial() {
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
            match &rev.changes {
                Some(changes) => {
                    if matches!(
                        rev.kind,
                        BatchKind::Rollback | BatchKind::GuardedTrialRevert
                    ) {
                        target_state
                            .retain(|k, _| self.schema.contains_key(k) || changes.contains_key(k));
                    }
                    target_state.extend(changes.clone());
                }
                None => target_state.clear(),
            }
        }
        let lost = self
            .schema
            .keys()
            .filter(|k| !target_state.contains_key(*k));
        let lost: Vec<String> = lost.cloned().collect();
        if !lost.is_empty() {
            return Err(ConfigError::ValuesNotRecorded(lost));
        }
        // Verify caller owns every key whose effective value actually changes (or is `admin:sys`).
        if principal != "admin:sys" {
            for (k, v) in &target_state {
                if self.effective.get(k) != Some(v)
                    && let Some(spec) = self.key_spec(k)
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
            for k in self.effective.keys() {
                if !self.schema.contains_key(k)
                    && !target_state.contains_key(k)
                    && let Some(spec) = self.key_spec(k)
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
        Ok(target_state)
    }

    /// Start a guarded configuration-only trial (`fos-ckj7`, `§21.4`) using server
    /// wall-clock time `started_ms` and caller `window_ms` (`1_000..=86_400_000`).
    #[allow(clippy::too_many_arguments)]
    pub fn start_config_trial(
        &mut self,
        witness: &mut HostedWitness,
        trial_id: &str,
        principal: &str,
        expected_head: &str,
        changes: BTreeMap<String, ConfigValue>,
        started_ms: u64,
        window_ms: u64,
    ) -> Result<GuardedTrial, ConfigError> {
        if let Some(active) = self.pending_trial() {
            return Err(ConfigError::TrialAlreadyActive(active.trial_id.clone()));
        }
        validate_name("trial_id", trial_id)?;
        if self.used_trial_ids.contains(trial_id) {
            return Err(ConfigError::SchemaViolation(format!(
                "trial_id `{trial_id}` was already used"
            )));
        }
        if expected_head != self.authority_head {
            return Err(ConfigError::AuthorityHeadMismatch {
                expected: expected_head.to_string(),
                current: self.authority_head.clone(),
                intervening: self.intervening_since(expected_head),
            });
        }
        validate_trial_window_ms(window_ms)?;
        let deadline_ms = started_ms
            .checked_add(window_ms)
            .ok_or_else(|| ConfigError::SchemaViolation("trial deadline overflow".into()))?;
        self.validate_changes(principal, &changes, true, false)?;
        // The way back has to be complete before a trial begins.
        let lost = self.values_not_recorded();
        if !lost.is_empty() {
            return Err(ConfigError::ValuesNotRecorded(lost));
        }
        self.record_batch(
            witness,
            &trial_op_id(trial_id),
            principal,
            BatchKind::GuardedTrial,
            &changes,
            Some((trial_id, started_ms, deadline_ms)),
        )?;
        self.pending_trial()
            .cloned()
            .ok_or(ConfigError::NoActiveTrial)
    }

    /// If a pending wall-clock trial has ended at server time `now_ms` (`now_ms > deadline_ms`
    /// or clock stepped back `now_ms < started_ms`), append a `guarded_trial_revert` batch as
    /// principal `hosted-plane` restoring LKG settings while advancing history and keeping
    /// spent authority intact (`fos-ckj7`, `FOS-INV-14`, `FOS-INV-29`).
    /// Legacy tick-only trials never expire automatically.
    pub fn revert_expired_trial(
        &mut self,
        witness: &mut HostedWitness,
        now_ms: u64,
    ) -> Result<bool, ConfigError> {
        let Some(trial) = self.pending_trial().cloned() else {
            return Ok(false);
        };
        if !trial.is_ended(now_ms) {
            return Ok(false);
        }
        let op_id = trial_revert_op_id(&trial.trial_id);
        self.validate_changes(TRIAL_REVERT_PRINCIPAL, &trial.lkg_effective, false, true)?;
        self.record_batch(
            witness,
            &op_id,
            TRIAL_REVERT_PRINCIPAL,
            BatchKind::GuardedTrialRevert,
            &trial.lkg_effective,
            None,
        )?;
        Ok(true)
    }

    /// Evaluate the trial cut at server wall-clock time `now_ms` with `health_credited`
    /// (`fos-ckj7`, `fos-a2p2`).
    /// - If a wall-clock trial has ended (`now_ms > deadline_ms` or `now_ms < started_ms`):
    ///   appends `GuardedTrialRevert` as principal `hosted-plane`; refuses confirmation
    ///   (`NoActiveTrial`) if `health_credited` is true, or returns `Reverted` if false.
    /// - While within the window (or for a legacy `deadline_tick` trial):
    ///   `health_credited == true` confirms; `health_credited == false` appends
    ///   `GuardedTrialRevert` restoring LKG settings while advancing history and
    ///   retaining ALL spent authority units (`FOS-INV-14`, `FOS-INV-29`).
    pub fn evaluate_trial_cut(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        now_ms: u64,
        health_credited: bool,
    ) -> Result<TrialOutcome, ConfigError> {
        validate_name("principal", principal)?;
        let trial = self.pending_trial().cloned();
        let trial = trial.ok_or(ConfigError::NoActiveTrial)?;

        if trial.is_ended(now_ms) {
            let revert_op = trial_revert_op_id(&trial.trial_id);
            self.validate_changes(TRIAL_REVERT_PRINCIPAL, &trial.lkg_effective, false, true)?;
            self.record_batch(
                witness,
                &revert_op,
                TRIAL_REVERT_PRINCIPAL,
                BatchKind::GuardedTrialRevert,
                &trial.lkg_effective,
                None,
            )?;
            return if health_credited {
                Err(ConfigError::NoActiveTrial)
            } else {
                Ok(TrialOutcome::Reverted)
            };
        }

        if health_credited {
            self.check_trial_eval_authorized(principal, false)?;
            let rec = witness
                .append(
                    op_id,
                    principal,
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("config.trial_confirmed")),
                        ("trial_id", JsonValue::str_val(&trial.trial_id)),
                        ("revision", JsonValue::from(trial.trial_revision)),
                    ]),
                )
                .map_err(ConfigError::Plane)?;
            self.apply(&rec).map_err(ConfigError::Plane)?;
            return Ok(TrialOutcome::Confirmed);
        }

        // Withheld health -> append revert batch restoring LKG settings while advancing history!
        self.check_trial_eval_authorized(principal, true)?;
        let (kind, back) = (BatchKind::GuardedTrialRevert, &trial.lkg_effective);
        self.validate_changes(principal, back, false, true)?;
        self.record_batch(witness, op_id, principal, kind, back, None)?;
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

fn validate_name(field: &str, s: &str) -> Result<(), ConfigError> {
    if s.is_empty() || s.trim() != s || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ConfigError::SchemaViolation(format!(
            "`{field}` must be non-empty, trimmed, and free of control characters"
        )));
    }
    Ok(())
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

fn damaged(rec: &WitnessRecord, why: &str) -> PlaneError {
    PlaneError::ChainTampered(format!("configuration record at seq {}: {why}", rec.seq))
}

/// The head that a batch gives. It covers every value.
fn batch_head(
    prev_head: &str,
    revision: u64,
    principal: &str,
    kind: BatchKind,
    changes: &BTreeMap<String, ConfigValue>,
) -> String {
    let kind = kind.as_str();
    let mut input = format!("FOS-CFG-V1\0{prev_head}\0{revision}\0{principal}\0{kind}\0");
    for (k, v) in changes {
        input.push_str(k);
        input.push('=');
        input.push_str(&v.canonical_repr());
        input.push('\n');
    }
    blake3_hex(input.as_bytes())
}

fn render_views(
    authority_head: &str,
    effective: &BTreeMap<String, ConfigValue>,
) -> GeneratedZoneViews {
    // `config.views` refuses to hand out views without these values.
    let value = |key| {
        effective
            .get(key)
            .and_then(ConfigValue::as_str)
            .unwrap_or("")
    };
    let ns = value("net.dns.nameserver");
    let host = value("zone.hostname");
    let user = value("zone.default_user");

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
    tx.set_image_trial_active(&mut witness, "op-img-trial-on", "admin:sys", true)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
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
    tx.set_image_trial_active(&mut witness, "op-img-trial-off", "admin:sys", false)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;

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
            10_000,
            10_000,
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    tx.spend_authority(&mut witness, "op-auth-2", "admin:net", 2)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let rev_during_trial = tx.revision();
    let outcome1 = tx
        .evaluate_trial_cut(&mut witness, "op-trial-1-cut", "admin:net", 20_001, false)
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
            30_000,
            10_000,
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let outcome2 = tx
        .evaluate_trial_cut(&mut witness, "op-trial-2-cut", "admin:net", 35_000, true)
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
        ("attempt", JsonValue::from(attempt)),
        ("fos_vezt", JsonValue::Bool(vezt_ok)),
        ("fos_ckj7", JsonValue::Bool(ckj7_ok)),
        ("final_revision", JsonValue::from(tx.revision())),
        (
            "spent_authority_units",
            JsonValue::from(tx.spent_authority_units()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::settle_tests::profile;
    use std::fs;

    const NET: &str = "admin:net";
    const DNS: &str = "net.dns.nameserver";

    fn config_from(records: &[WitnessRecord]) -> Result<ConfigTransactor, PlaneError> {
        ConfigTransactor::from_records(ConfigTransactor::default_system_schema(), records)
    }

    fn server(address: &str) -> BTreeMap<String, ConfigValue> {
        BTreeMap::from([(DNS.to_owned(), ConfigValue::Text(address.to_owned()))])
    }

    /// A record is used as it was written, or the log is refused.
    #[test]
    fn fos_zckc7_15_a_damaged_record_gives_no_settings() {
        let (root, jail) = profile("config-damaged");
        let mut log = HostedWitness::open(&jail, "w.log").unwrap();
        let mut config = config_from(&[]).unwrap();
        let head = |config: &ConfigTransactor| config.authority_head().to_owned();
        let now = head(&config);
        let done = config.commit_batch(&mut log, "one", NET, &now, server("10.0.0.1"));
        done.unwrap();
        config
            .rollback_to_revision(&mut log, "back", NET, 0)
            .unwrap();
        config.spend_authority(&mut log, "spend", NET, 3).unwrap();
        for (id, now_ms, expect_ok) in [("late", 15_001, false), ("good", 15_000, true)] {
            let now = head(&config);
            config
                .start_config_trial(&mut log, id, NET, &now, server("10.0.0.2"), 10_000, 5_000)
                .unwrap();
            let end = config.evaluate_trial_cut(&mut log, &format!("end-{id}"), NET, now_ms, true);
            if expect_ok {
                assert_eq!(end.unwrap(), TrialOutcome::Confirmed);
            } else {
                assert_eq!(end, Err(ConfigError::NoActiveTrial));
            }
        }
        let records = log.records();
        assert_eq!(records.len(), 7);
        assert!(config_from(records).unwrap() == config);

        let mut refused = 0;
        let mut refuse = |records: &[WitnessRecord], what: &str| {
            let result = config_from(records);
            assert!(
                matches!(result, Err(PlaneError::ChainTampered(_))),
                "{what}"
            );
            refused += 1;
        };
        for (at, rec) in records.iter().enumerate() {
            let JsonValue::Object(fields) = &rec.payload else {
                panic!("{rec:?}");
            };
            let batch = fields.contains_key("changes");
            for (key, value) in fields.iter().filter(|(key, _)| *key != "method") {
                let mut damaged = records.to_vec();
                let mut set = |value: Option<JsonValue>| {
                    let mut fields = fields.clone();
                    match value {
                        Some(value) => fields.insert(key.clone(), value),
                        None => fields.remove(key),
                    };
                    damaged[at].payload = JsonValue::Object(fields);
                    damaged.clone()
                };
                let what = format!("record {at} without `{key}`");
                let without = set(None);
                if key == "changes" {
                    // It looks like one from before the values were recorded. No
                    // setting may get a value that it does not have.
                    if let Ok(other) = config_from(&without) {
                        let known = other.effective.iter();
                        let mut wrong = known.filter(|(k, v)| config.effective(k) != Some(v));
                        assert_eq!(wrong.next(), None, "{what}");
                    }
                } else {
                    refuse(&without, &what);
                }
                // The other fields are covered by the chain of the log alone.
                if ![
                    "trial_id",
                    "started_ms",
                    "deadline_ms",
                    "deadline_tick",
                    "units",
                ]
                .contains(&key.as_str())
                    || !batch
                {
                    let other = match value {
                        JsonValue::Int(_) if key == "units" => JsonValue::Int(-1),
                        JsonValue::Int(n) => JsonValue::Int(n + 1),
                        JsonValue::Object(_) => {
                            JsonValue::obj(vec![(DNS, JsonValue::str_val("10.0.0.9"))])
                        }
                        _ => JsonValue::str_val("commit "),
                    };
                    refuse(&set(Some(other)), &format!("record {at}, other `{key}`"));
                }
            }
            if batch {
                let mut damaged = records.to_vec();
                damaged[at].principal = "admin:sys".into();
                refuse(&damaged, &format!("record {at}, other principal"));
                let mut damaged = records.to_vec();
                damaged.remove(at);
                if at + 1 < records.len() {
                    refuse(&damaged, &format!("no record {at}"));
                }
            }
        }
        println!("{refused} damaged logs refused");
        assert!(refused > 30, "{refused}");
        fs::remove_dir_all(&root).unwrap();
    }

    /// Before, no values were recorded, and each server began again at the first
    /// revision. Such a log opens, its revisions count, and nothing is made up.
    #[test]
    fn fos_zckc7_15_an_old_log_opens_without_its_values() {
        let (root, jail) = profile("config-old");
        let mut log = HostedWitness::open(&jail, "w.log").unwrap();
        fn old(log: &mut HostedWitness, op_id: &str, kind: &str, revision: i64, heads: [&str; 2]) {
            let fields = vec![
                ("method", JsonValue::str_val("config.commit")),
                ("batch_kind", JsonValue::str_val(kind)),
                ("revision", JsonValue::Int(revision)),
                ("prev_head", JsonValue::str_val(heads[0])),
                ("new_head", JsonValue::str_val(heads[1])),
            ];
            let (kind, fields) = (WitnessKind::OpCommit, JsonValue::obj(fields));
            log.append(op_id, NET, kind, fields).unwrap();
        }
        old(&mut log, "a", "commit", 1, [GENESIS_HASH, "h1"]);
        old(&mut log, "b", "rollback", 2, ["h1", "h2"]);
        old(&mut log, "c", "commit", 1, [GENESIS_HASH, "h3"]);
        old(&mut log, "trial-start:t", "guarded_trial", 2, ["h3", "h4"]);
        let confirmed = vec![
            ("method", JsonValue::str_val("config.trial_confirmed")),
            ("trial_id", JsonValue::str_val("t")),
            ("revision", JsonValue::Int(2)),
        ];
        let (kind, confirmed) = (WitnessKind::OpCommit, JsonValue::obj(confirmed));
        log.append("d", NET, kind, confirmed).unwrap();

        let mut config = config_from(log.records()).unwrap();
        assert_eq!((config.revision(), config.authority_head()), (4, "h4"));
        assert_eq!(config.values_not_recorded().len(), 5);
        let set = config.commit_batch(&mut log, "e", NET, "h4", server("10.0.0.1"));
        assert_eq!(set.unwrap().revision, 5);
        let lost = config.values_not_recorded();
        assert!(
            lost.len() == 4 && !lost.contains(&DNS.to_owned()),
            "{lost:?}"
        );

        let before = log.records().len();
        for target in [2, 5] {
            let back = config.rollback_to_revision(&mut log, "f", "admin:sys", target);
            assert!(matches!(back, Err(ConfigError::ValuesNotRecorded(_))));
        }
        let now = config.authority_head().to_owned();
        let trial =
            config.start_config_trial(&mut log, "u", NET, &now, server("10.0.0.2"), 10_000, 5_000);
        assert_eq!(trial, Err(ConfigError::ValuesNotRecorded(lost)));
        assert_eq!(log.records().len(), before);

        config
            .rollback_to_revision(&mut log, "f", "admin:sys", 0)
            .unwrap();
        assert_eq!(config.values_not_recorded(), Vec::<String>::new());
        assert_eq!(
            config.effective_all(),
            config_from(&[]).unwrap().effective_all()
        );
        assert!(config_from(log.records()).unwrap() == config);

        // A head that nothing led to is damage in an old record too.
        old(&mut log, "g", "commit", 7, ["h9", "h10"]);
        let result = config_from(log.records());
        assert!(matches!(result, Err(PlaneError::ChainTampered(_))));
        fs::remove_dir_all(&root).unwrap();
    }

    /// Part D CFG-1: catches `ConfigTransactor::from_records` / `new` silently letting
    /// a second `ConfigKeySpec` with the same key overwrite the first owner, bounds,
    /// `early_boot_shared` flag, and default without a trace.
    #[test]
    fn part_d_cfg_1_duplicate_schema_key_refused_not_silently_replaced() {
        let specs = vec![
            ConfigKeySpec {
                key: DNS.into(),
                scope: ConfigScope::Zone,
                owner_principal: "admin:sys".into(),
                default: ConfigValue::Text("10.0.0.53".into()),
                min_uint: None,
                max_uint: None,
                requires_restart: false,
                guarded: true,
                early_boot_shared: true,
            },
            ConfigKeySpec {
                key: DNS.into(),
                scope: ConfigScope::Zone,
                owner_principal: "admin:net".into(),
                default: ConfigValue::Text("10.9.9.9".into()),
                min_uint: None,
                max_uint: None,
                requires_restart: false,
                guarded: false,
                early_boot_shared: false,
            },
        ];
        assert!(
            ConfigTransactor::from_records(specs, &[]).is_err(),
            "duplicate schema key must be refused, not silently overwrite the first owner/default"
        );
    }

    /// Part D CFG-2: catches `image_trial_active` living only in memory so a restart
    /// silently unfreezes `early_boot_shared` keys mid-image-trial.
    #[test]
    fn part_d_cfg_2_image_trial_freeze_persists_across_restart() {
        let (root, jail) = profile("config-partd-imgtrial");
        let mut log = HostedWitness::open(&jail, "w.log").unwrap();
        let mut tx = config_from(&[]).unwrap();
        let head = tx.authority_head().to_owned();
        let early = BTreeMap::from([(
            "boot.early.serial_baud".to_owned(),
            ConfigValue::Uint(230_400),
        )]);

        tx.set_image_trial_active(&mut log, "op-img-on", "admin:sys", true)
            .unwrap();
        assert!(matches!(
            tx.commit_batch(&mut log, "op-frozen-1", "admin:sys", &head, early.clone()),
            Err(ConfigError::SharedEarlyConfigFrozenDuringImageTrial(_))
        ));

        let mut restarted = config_from(log.records()).unwrap();
        assert!(
            matches!(
                restarted.commit_batch(&mut log, "op-frozen-2", "admin:sys", &head, early),
                Err(ConfigError::SharedEarlyConfigFrozenDuringImageTrial(_))
            ),
            "early-boot freeze must survive restart via Witness replay"
        );
        // Damaged non-boolean `active` in `config.image_trial` must fail closed on replay.
        log.append(
            "op-img-bad",
            "admin:sys",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("config.image_trial")),
                ("active", JsonValue::str_val("yes")),
            ]),
        )
        .unwrap();
        assert!(matches!(
            config_from(log.records()),
            Err(PlaneError::ChainTampered(_))
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    /// Part D CFG-3: catches unnormalized `trial_id` / `principal` (empty, whitespace-padded,
    /// control chars) and reusing an already-used `trial_id` with the same principal directly
    /// on `ConfigTransactor::start_config_trial`.
    #[test]
    fn part_d_cfg_3_unnormalized_names_and_reused_trial_id_refused() {
        let (root, jail) = profile("config-partd-names");
        let mut log = HostedWitness::open(&jail, "w.log").unwrap();
        let mut tx = config_from(&[]).unwrap();
        let head = tx.authority_head().to_owned();

        for bad_id in ["", "   ", " t1", "t1 ", "t1\n"] {
            let res = tx.start_config_trial(
                &mut log,
                bad_id,
                NET,
                &head,
                server("10.0.0.2"),
                10_000,
                5_000,
            );
            assert!(
                matches!(res, Err(ConfigError::SchemaViolation(_))),
                "bad trial_id `{bad_id:?}` must be refused, got {res:?}"
            );
        }
        for bad_principal in ["   ", " admin:net", "admin:net ", "admin:net\n"] {
            let res = tx.spend_authority(&mut log, "op-bad-p", bad_principal, 1);
            assert!(
                matches!(res, Err(ConfigError::SchemaViolation(_))),
                "bad principal `{bad_principal:?}` must be refused, got {res:?}"
            );
        }

        // Start and confirm `trial-once`, then reusing `trial-once` must be refused.
        tx.start_config_trial(
            &mut log,
            "trial-once",
            NET,
            &head,
            server("10.0.0.2"),
            10_000,
            5_000,
        )
        .unwrap();
        assert_eq!(
            tx.evaluate_trial_cut(&mut log, "op-eval-once", NET, 12_000, true)
                .unwrap(),
            TrialOutcome::Confirmed
        );
        let head2 = tx.authority_head().to_owned();
        let reuse = tx.start_config_trial(
            &mut log,
            "trial-once",
            NET,
            &head2,
            server("10.0.0.3"),
            20_000,
            5_000,
        );
        assert!(
            matches!(reuse, Err(ConfigError::SchemaViolation(_))),
            "reusing an already-used trial_id must be refused, got {reuse:?}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// Part D CFG-4: catches `as i64` wrapping wide `u64` (`> i64::MAX`) negative in
    /// `ConfigValue::to_json` / `from_json` and `run_sta07_integrated`, and catches
    /// `config.authority_spend` replay accepting `units = 0`.
    #[test]
    fn part_d_cfg_4_wide_u64_never_wraps_negative_and_zero_spend_refused() {
        let wide = (i64::MAX as u64) + 1;
        let encoded = ConfigValue::Uint(wide).to_json();
        assert_eq!(
            encoded.as_u64(),
            Some(wide),
            "ConfigValue::to_json must not wrap wide u64 negative: {encoded:?}"
        );
        assert_eq!(
            ConfigValue::from_json(&encoded),
            Some(ConfigValue::Uint(wide))
        );

        let (root, jail) = profile("config-partd-wide");
        let report = run_sta07_integrated(&root, "wide-run", wide).unwrap();
        assert_eq!(
            report.get("attempt").and_then(JsonValue::as_u64),
            Some(wide),
            "run_sta07_integrated must not wrap wide attempt negative: {report:?}"
        );

        let mut log = HostedWitness::open(&jail, "zero-spend.log").unwrap();
        log.append(
            "op-zero",
            NET,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("config.authority_spend")),
                ("units", JsonValue::Int(0)),
            ]),
        )
        .unwrap();
        assert!(
            matches!(
                config_from(log.records()),
                Err(PlaneError::ChainTampered(_))
            ),
            "replay must refuse zero-unit config.authority_spend"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// Part D CFG-5: catches `apply_batch` skipping owner checks on replayed `Commit`
    /// records and skipping `lkg_effective` verification on replayed `GuardedTrialRevert`.
    #[test]
    fn part_d_cfg_5_replay_checks_commit_owner_and_trial_revert_lkg() {
        let (root, jail) = profile("config-partd-replay");

        // (a) Forged Commit by unauthorized principal `eve` on `admin:net`'s key with matching head.
        let mut log1 = HostedWitness::open(&jail, "unauth.log").unwrap();
        let changes = server("10.8.8.8");
        let forged_head = batch_head(GENESIS_HASH, 1, "eve", BatchKind::Commit, &changes);
        let values = changes
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        log1.append(
            "op-forged-owner",
            "eve",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("config.commit")),
                ("batch_kind", JsonValue::str_val("commit")),
                ("revision", JsonValue::Int(1)),
                ("prev_head", JsonValue::str_val(GENESIS_HASH)),
                ("new_head", JsonValue::str_val(&forged_head)),
                ("changes", JsonValue::Object(values)),
            ]),
        )
        .unwrap();
        assert!(
            matches!(
                config_from(log1.records()),
                Err(PlaneError::ChainTampered(_))
            ),
            "replay must refuse Commit written by a non-owner principal"
        );

        // (b) Forged GuardedTrialRevert that sets arbitrary DNS instead of restoring LKG.
        let mut log2 = HostedWitness::open(&jail, "bad-revert.log").unwrap();
        let mut tx = config_from(&[]).unwrap();
        let base_head = tx.authority_head().to_owned();
        tx.start_config_trial(
            &mut log2,
            "t-rev",
            NET,
            &base_head,
            server("10.2.0.53"),
            10_000,
            5_000,
        )
        .unwrap();
        let wrong_revert = server("10.99.99.99");
        let rev_head = batch_head(
            tx.authority_head(),
            2,
            TRIAL_REVERT_PRINCIPAL,
            BatchKind::GuardedTrialRevert,
            &wrong_revert,
        );
        let rev_vals = wrong_revert
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        log2.append(
            "trial-revert:t-rev",
            TRIAL_REVERT_PRINCIPAL,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("config.commit")),
                ("batch_kind", JsonValue::str_val("guarded_trial_revert")),
                ("revision", JsonValue::Int(2)),
                ("prev_head", JsonValue::str_val(tx.authority_head())),
                ("new_head", JsonValue::str_val(&rev_head)),
                ("changes", JsonValue::Object(rev_vals)),
            ]),
        )
        .unwrap();
        assert!(
            matches!(
                config_from(log2.records()),
                Err(PlaneError::ChainTampered(_))
            ),
            "replay must refuse GuardedTrialRevert whose values do not match lkg_effective"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// #58896 point 1: an old log containing a whitespace-padded `trial_id` written by
    /// older code must still replay cleanly, while a new `start_config_trial` refuses it.
    #[test]
    fn part_d_58896_1_legacy_padded_trial_id_replays_while_new_trial_refuses() {
        let (root, jail) = profile("cfg-58896-legacy");
        let mut log = HostedWitness::open(&jail, "w.log").unwrap();
        let base = config_from(&[]).unwrap();
        let base_head = base.authority_head().to_owned();
        let changes = server("10.5.0.53");
        let new_head = batch_head(&base_head, 1, NET, BatchKind::GuardedTrial, &changes);
        let vals = changes
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        log.append(
            "trial: old-trial ",
            NET,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("config.commit")),
                ("batch_kind", JsonValue::str_val("guarded_trial")),
                ("revision", JsonValue::Int(1)),
                ("prev_head", JsonValue::str_val(&base_head)),
                ("new_head", JsonValue::str_val(&new_head)),
                ("trial_id", JsonValue::str_val(" old-trial ")),
                ("started_ms", JsonValue::Int(10_000)),
                ("deadline_ms", JsonValue::Int(15_000)),
                ("changes", JsonValue::Object(vals)),
            ]),
        )
        .unwrap();

        let mut replayed = config_from(log.records())
            .expect("legacy log with whitespace-padded trial_id must still open");
        assert_eq!(
            replayed.pending_trial().map(|t| t.trial_id.as_str()),
            Some(" old-trial ")
        );
        assert_eq!(
            replayed
                .evaluate_trial_cut(&mut log, "op-eval-legacy", NET, 12_000, true)
                .unwrap(),
            TrialOutcome::Confirmed
        );
        let head2 = replayed.authority_head().to_owned();
        assert!(
            matches!(
                replayed.start_config_trial(
                    &mut log,
                    " new-padded ",
                    NET,
                    &head2,
                    server("10.5.0.54"),
                    20_000,
                    5_000,
                ),
                Err(ConfigError::SchemaViolation(_))
            ),
            "new start_config_trial must still refuse whitespace-padded trial_id"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// Stranger audit Part 3 (Finding 7): unauthorized Witness records must not toggle
    /// `config.image_trial`, confirm another owner's guarded trial, or revert it; and a
    /// backwards `rec.seq` must be refused instead of rewinding `applied_seq`.
    #[test]
    fn stranger_p3_unauthorized_image_trial_confirmation_revert_and_backwards_seq_refused() {
        let (root, jail) = profile("cfg-stranger-p3");

        // (a) Unprivileged `eve` unfreezing an active image trial via `config.image_trial`.
        let mut log1 = HostedWitness::open(&jail, "img-unauth.log").unwrap();
        let mut tx1 = config_from(&[]).unwrap();
        tx1.set_image_trial_active(&mut log1, "op-img-on", "admin:sys", true)
            .unwrap();
        log1.append(
            "op-img-eve-off",
            "eve",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("config.image_trial")),
                ("active", JsonValue::Bool(false)),
            ]),
        )
        .unwrap();
        assert!(
            matches!(
                config_from(log1.records()),
                Err(PlaneError::ChainTampered(_))
            ),
            "unauthorized principal `eve` must not toggle config.image_trial on replay"
        );

        // (b) Unprivileged `eve` confirming `admin:net`'s pending guarded trial.
        let mut log2 = HostedWitness::open(&jail, "confirm-unauth.log").unwrap();
        let mut tx2 = config_from(&[]).unwrap();
        let h2 = tx2.authority_head().to_owned();
        tx2.start_config_trial(
            &mut log2,
            "t-owned",
            NET,
            &h2,
            server("10.2.0.53"),
            10_000,
            5_000,
        )
        .unwrap();
        log2.append(
            "op-confirm-eve",
            "eve",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("config.trial_confirmed")),
                ("trial_id", JsonValue::str_val("t-owned")),
                ("revision", JsonValue::Int(1)),
            ]),
        )
        .unwrap();
        assert!(
            matches!(
                config_from(log2.records()),
                Err(PlaneError::ChainTampered(_))
            ),
            "unauthorized principal `eve` must not confirm admin:net's guarded trial"
        );

        // (c) Unprivileged `eve` reverting `admin:net`'s pending guarded trial.
        let mut log3 = HostedWitness::open(&jail, "revert-unauth.log").unwrap();
        let mut tx3 = config_from(&[]).unwrap();
        let h3 = tx3.authority_head().to_owned();
        let trial = tx3
            .start_config_trial(
                &mut log3,
                "t-rev-owned",
                NET,
                &h3,
                server("10.2.0.54"),
                10_000,
                5_000,
            )
            .unwrap();
        let rev_head = batch_head(
            tx3.authority_head(),
            2,
            "eve",
            BatchKind::GuardedTrialRevert,
            &trial.lkg_effective,
        );
        let rev_vals = trial
            .lkg_effective
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        log3.append(
            "op-revert-eve",
            "eve",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("config.commit")),
                ("batch_kind", JsonValue::str_val("guarded_trial_revert")),
                ("revision", JsonValue::Int(2)),
                ("prev_head", JsonValue::str_val(tx3.authority_head())),
                ("new_head", JsonValue::str_val(&rev_head)),
                ("changes", JsonValue::Object(rev_vals)),
            ]),
        )
        .unwrap();
        assert!(
            matches!(
                config_from(log3.records()),
                Err(PlaneError::ChainTampered(_))
            ),
            "unauthorized principal `eve` must not revert admin:net's guarded trial"
        );

        // (d) Backwards Witness `rec.seq` must be refused instead of rewinding `applied_seq`.
        let mut tx4 = config_from(&[]).unwrap();
        let r_hi = WitnessRecord {
            seq: 10,
            prev_hash: String::new(),
            op_id: "op-hi".into(),
            principal: NET.into(),
            kind: WitnessKind::OpCommit,
            payload: JsonValue::obj(vec![]),
            record_hash: String::new(),
        };
        let r_lo = WitnessRecord {
            seq: 3,
            prev_hash: String::new(),
            op_id: "op-lo".into(),
            principal: NET.into(),
            kind: WitnessKind::OpCommit,
            payload: JsonValue::obj(vec![]),
            record_hash: String::new(),
        };
        tx4.apply(&r_hi).unwrap();
        assert!(
            matches!(tx4.apply(&r_lo), Err(PlaneError::ChainTampered(_))),
            "backwards Witness seq must be refused (applied_seq={})",
            tx4.applied_seq()
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// #59286 missing behavioral test 3 (`config.rs:430`): a `config.rollback`
    /// record authored by a principal who is neither the changed key's owner nor
    /// `admin:sys` must be refused on replay, leaving settings unchanged.
    #[test]
    fn behavior_59286_3_unauthorized_non_owner_rollback_refused_on_replay() {
        let (root, jail) = profile("cfg-59286-rollback");
        let mut log = HostedWitness::open(&jail, "rollback-unauth.log").unwrap();
        let mut tx = config_from(&[]).unwrap();
        let h0 = tx.authority_head().to_owned();
        let dirty_key = "service.ffsd.max_dirty_mb";
        let changed = BTreeMap::from([(dirty_key.to_owned(), ConfigValue::Uint(15))]);
        tx.commit_batch(&mut log, "op-sys-commit", "admin:sys", &h0, changed)
            .unwrap();
        let expected_effective = tx.effective_all().clone();
        assert_eq!(
            expected_effective.get(dirty_key),
            Some(&ConfigValue::Uint(15))
        );

        // Craft a valid-head rollback record authored by `admin:net` (not owner `admin:sys`)
        // reverting `service.ffsd.max_dirty_mb` back to default 64.
        let revert_changes = BTreeMap::from([(dirty_key.to_owned(), ConfigValue::Uint(64))]);
        let rev2_head = batch_head(
            tx.authority_head(),
            2,
            NET,
            BatchKind::Rollback,
            &revert_changes,
        );
        let bad_rec = log
            .append(
                "op-net-rollback-sys-key",
                NET,
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("config.rollback")),
                    ("batch_kind", JsonValue::str_val("rollback")),
                    ("revision", JsonValue::Int(2)),
                    ("prev_head", JsonValue::str_val(tx.authority_head())),
                    ("new_head", JsonValue::str_val(&rev2_head)),
                    (
                        "changes",
                        JsonValue::obj(vec![(dirty_key, ConfigValue::Uint(64).to_json())]),
                    ),
                ]),
            )
            .unwrap();

        assert!(
            matches!(tx.apply(&bad_rec), Err(PlaneError::ChainTampered(_))),
            "unauthorized non-owner config.rollback must be refused on live apply"
        );
        assert_eq!(
            tx.effective_all(),
            &expected_effective,
            "settings must stay unchanged after refused rollback"
        );
        assert!(
            matches!(
                config_from(log.records()),
                Err(PlaneError::ChainTampered(_))
            ),
            "unauthorized non-owner config.rollback must be refused on full replay"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// `fos-lvb12` (`#59962`): catches a `ConfigTransactor` that rejects valid dynamic
    /// `slots.<pool>` keys (`0..=1024`), accepts invalid pool names or out-of-range sizes,
    /// allows a non-`admin:sys` caller to commit or roll back a `slots.*` key, leaves stale
    /// dynamic `slots.*` entries behind after `rollback_to_revision(0)`, or loses
    /// `slot_pool_capacity` on Witness replay.
    #[test]
    fn fos_lvb12_slot_pool_config_validation_ownership_and_rollback() {
        let (root, jail) = profile("cfg-lvb12-slots");
        let mut log = HostedWitness::open(&jail, "slots-cfg.log").unwrap();
        let mut tx = config_from(&[]).unwrap();
        let head = |tx: &ConfigTransactor| tx.authority_head().to_owned();

        assert_eq!(tx.slot_pool_capacity("build"), None);
        let max_name = "a".repeat(MAX_SLOT_POOL_NAME_LEN);
        let too_long_name = "a".repeat(MAX_SLOT_POOL_NAME_LEN + 1);
        assert!(is_valid_slot_pool_name("a"));
        assert!(is_valid_slot_pool_name("gpu_0-a"));
        assert!(is_valid_slot_pool_name(&max_name));
        for bad in [
            "",
            "Build",
            "a.b",
            "-bad",
            "_bad",
            "bad space",
            too_long_name.as_str(),
        ] {
            assert!(!is_valid_slot_pool_name(bad), "must reject `{bad}`");
            let key = format!("{SLOT_CONFIG_PREFIX}{bad}");
            assert!(!is_slot_pool_key(&key), "must reject key `{key}`");
            let err = tx
                .commit_batch(
                    &mut log,
                    "op-bad-name",
                    "admin:sys",
                    &head(&tx),
                    BTreeMap::from([(key, ConfigValue::Uint(1))]),
                )
                .unwrap_err();
            assert!(
                matches!(err, ConfigError::UnknownKey(_)),
                "invalid pool `{bad}` must fail with UnknownKey, got {err:?}"
            );
        }

        // Out-of-range (> 1024) and wrong-type values must be refused.
        let over_err = tx
            .commit_batch(
                &mut log,
                "op-over",
                "admin:sys",
                &head(&tx),
                BTreeMap::from([(
                    "slots.build".into(),
                    ConfigValue::Uint(MAX_SLOT_POOL_SIZE + 1),
                )]),
            )
            .unwrap_err();
        assert!(matches!(over_err, ConfigError::SchemaViolation(_)));

        let type_err = tx
            .commit_batch(
                &mut log,
                "op-bool",
                "admin:sys",
                &head(&tx),
                BTreeMap::from([("slots.build".into(), ConfigValue::Bool(true))]),
            )
            .unwrap_err();
        assert!(matches!(type_err, ConfigError::SchemaViolation(_)));

        // Non-`admin:sys` cannot commit a build-slot pool.
        let non_owner = tx
            .commit_batch(
                &mut log,
                "op-net-slot",
                NET,
                &head(&tx),
                BTreeMap::from([("slots.build".into(), ConfigValue::Uint(2))]),
            )
            .unwrap_err();
        assert!(matches!(
            non_owner,
            ConfigError::OwnerPermissionDenied { ref owner, .. } if owner == "admin:sys"
        ));

        // `admin:sys` commits boundary capacities (0, 2, 1024).
        let h0 = head(&tx);
        tx.commit_batch(
            &mut log,
            "op-sys-pools",
            "admin:sys",
            &h0,
            BTreeMap::from([
                ("slots.build".into(), ConfigValue::Uint(2)),
                ("slots.zero".into(), ConfigValue::Uint(0)),
                ("slots.max".into(), ConfigValue::Uint(MAX_SLOT_POOL_SIZE)),
            ]),
        )
        .unwrap();
        assert_eq!(tx.slot_pool_capacity("build"), Some(2));
        assert_eq!(tx.slot_pool_capacity("zero"), Some(0));
        assert_eq!(tx.slot_pool_capacity("max"), Some(MAX_SLOT_POOL_SIZE));
        assert_eq!(config_from(log.records()).unwrap(), tx);

        // `admin:net` cannot roll back across a revision that created `slots.*`.
        let net_rb = tx
            .rollback_to_revision(&mut log, "op-net-rb", NET, 0)
            .unwrap_err();
        assert!(matches!(
            net_rb,
            ConfigError::OwnerPermissionDenied { ref owner, .. } if owner == "admin:sys"
        ));
        assert_eq!(tx.slot_pool_capacity("build"), Some(2));

        // Even a forged `admin:net` rollback Witness record omitting `slots.*` must be
        // rejected on replay with `ChainTampered`.
        let base_only: BTreeMap<String, ConfigValue> = tx
            .schema()
            .iter()
            .map(|(k, s)| (k.clone(), s.default.clone()))
            .collect();
        let forged_head = batch_head(
            tx.authority_head(),
            tx.revision() + 1,
            NET,
            BatchKind::Rollback,
            &base_only,
        );
        let forged_changes = JsonValue::obj(
            base_only
                .iter()
                .map(|(k, v)| (k.as_str(), v.to_json()))
                .collect(),
        );
        let prev_hash = log.records().last().unwrap().record_hash.clone();
        let seq = (log.records().len() as u64) + 1;
        let payload = JsonValue::obj(vec![
            ("method", JsonValue::str_val("config.rollback")),
            ("batch_kind", JsonValue::str_val("rollback")),
            ("revision", JsonValue::from(tx.revision() + 1)),
            ("prev_head", JsonValue::str_val(tx.authority_head())),
            ("new_head", JsonValue::str_val(&forged_head)),
            ("changes", forged_changes),
        ]);
        let forged_rec = WitnessRecord {
            seq,
            prev_hash: prev_hash.clone(),
            op_id: "op-forged-net-rb".into(),
            principal: NET.into(),
            kind: WitnessKind::OpCommit,
            record_hash: WitnessRecord::compute_hash(
                seq,
                &prev_hash,
                "op-forged-net-rb",
                NET,
                WitnessKind::OpCommit,
                &payload,
            ),
            payload,
        };
        assert!(matches!(
            tx.clone().apply(&forged_rec),
            Err(PlaneError::ChainTampered(_))
        ));

        // Forged `config.commit` Witness records with out-of-range `slots.*`, invalid pool
        // names, wrong types, or non-`admin:sys` owner must also fail closed on replay, while
        // a valid `admin:sys` boundary commit replays cleanly.
        let forged_commit =
            |op_id: &str, principal: &str, changes: BTreeMap<String, ConfigValue>| {
                let commit_head = batch_head(
                    tx.authority_head(),
                    tx.revision() + 1,
                    principal,
                    BatchKind::Commit,
                    &changes,
                );
                let changes_json = JsonValue::obj(
                    changes
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.to_json()))
                        .collect(),
                );
                let commit_payload = JsonValue::obj(vec![
                    ("method", JsonValue::str_val("config.commit")),
                    ("batch_kind", JsonValue::str_val("commit")),
                    ("revision", JsonValue::from(tx.revision() + 1)),
                    ("prev_head", JsonValue::str_val(tx.authority_head())),
                    ("new_head", JsonValue::str_val(&commit_head)),
                    ("changes", changes_json),
                ]);
                WitnessRecord {
                    seq,
                    prev_hash: prev_hash.clone(),
                    op_id: op_id.into(),
                    principal: principal.into(),
                    kind: WitnessKind::OpCommit,
                    record_hash: WitnessRecord::compute_hash(
                        seq,
                        &prev_hash,
                        op_id,
                        principal,
                        WitnessKind::OpCommit,
                        &commit_payload,
                    ),
                    payload: commit_payload,
                }
            };
        for (label, op_id, principal, changes) in [
            (
                "forged admin:sys slots.build = 1025",
                "op-forged-sys-over",
                "admin:sys",
                BTreeMap::from([(
                    "slots.build".into(),
                    ConfigValue::Uint(MAX_SLOT_POOL_SIZE + 1),
                )]),
            ),
            (
                "forged admin:sys invalid pool name Bad.Pool",
                "op-forged-sys-bad-name",
                "admin:sys",
                BTreeMap::from([("slots.Bad.Pool".into(), ConfigValue::Uint(1))]),
            ),
            (
                "forged admin:sys empty pool name",
                "op-forged-sys-empty-name",
                "admin:sys",
                BTreeMap::from([("slots.".into(), ConfigValue::Uint(1))]),
            ),
            (
                "forged admin:sys leading-dash pool name",
                "op-forged-sys-dash-name",
                "admin:sys",
                BTreeMap::from([("slots.-bad".into(), ConfigValue::Uint(1))]),
            ),
            (
                "forged admin:sys bool slots.build",
                "op-forged-sys-bool",
                "admin:sys",
                BTreeMap::from([("slots.build".into(), ConfigValue::Bool(true))]),
            ),
            (
                "forged admin:net slots.build = 2",
                "op-forged-net-commit",
                NET,
                BTreeMap::from([("slots.build".into(), ConfigValue::Uint(2))]),
            ),
        ] {
            let bad_commit = forged_commit(op_id, principal, changes);
            assert!(
                matches!(
                    tx.clone().apply(&bad_commit),
                    Err(PlaneError::ChainTampered(_))
                ),
                "{label}: apply must fail closed with ChainTampered"
            );
            let mut bad_log = log.records().to_vec();
            bad_log.push(bad_commit);
            assert!(
                matches!(config_from(&bad_log), Err(PlaneError::ChainTampered(_))),
                "{label}: full replay must fail closed with ChainTampered"
            );
        }

        let valid_commit = forged_commit(
            "op-valid-sys-slot-replay",
            "admin:sys",
            BTreeMap::from([
                ("slots.build".into(), ConfigValue::Uint(MAX_SLOT_POOL_SIZE)),
                ("slots.ok_1".into(), ConfigValue::Uint(4)),
            ]),
        );
        let mut replay_ok = tx.clone();
        replay_ok
            .apply(&valid_commit)
            .expect("valid admin:sys slots commit must replay cleanly");
        assert_eq!(
            replay_ok.slot_pool_capacity("build"),
            Some(MAX_SLOT_POOL_SIZE)
        );
        assert_eq!(replay_ok.slot_pool_capacity("ok_1"), Some(4));
        let mut ok_log = log.records().to_vec();
        ok_log.push(valid_commit);
        assert_eq!(config_from(&ok_log).unwrap(), replay_ok);

        // `admin:sys` shrinks `slots.build` (`2 -> 1`), then rolls back to revision 0
        // which removes all dynamic `slots.*` keys cleanly in memory and on replay.
        let h1 = head(&tx);
        tx.commit_batch(
            &mut log,
            "op-sys-shrink",
            "admin:sys",
            &h1,
            BTreeMap::from([("slots.build".into(), ConfigValue::Uint(1))]),
        )
        .unwrap();
        assert_eq!(tx.slot_pool_capacity("build"), Some(1));

        tx.rollback_to_revision(&mut log, "op-sys-rb0", "admin:sys", 0)
            .unwrap();
        assert_eq!(tx.slot_pool_capacity("build"), None);
        assert_eq!(tx.slot_pool_capacity("zero"), None);
        assert_eq!(tx.slot_pool_capacity("max"), None);
        assert_eq!(tx.effective("slots.build"), None);
        assert_eq!(config_from(log.records()).unwrap(), tx);
        let rb0_rev = tx.revision();
        assert!(rb0_rev > 0);

        // Commit `slots.later = 5` AFTER the rollback, then roll back to `rb0_rev > 0`:
        // `check_rollback` must replay the earlier `Rollback` via `target_state.retain`
        // so neither `slots.build` nor `slots.later` leaks back.
        let h_rb0 = head(&tx);
        tx.commit_batch(
            &mut log,
            "op-sys-later",
            "admin:sys",
            &h_rb0,
            BTreeMap::from([("slots.later".into(), ConfigValue::Uint(5))]),
        )
        .unwrap();
        assert_eq!(tx.slot_pool_capacity("later"), Some(5));
        tx.rollback_to_revision(&mut log, "op-sys-rb-nonzero", "admin:sys", rb0_rev)
            .unwrap();
        assert_eq!(tx.slot_pool_capacity("later"), None);
        assert_eq!(tx.slot_pool_capacity("build"), None);
        assert_eq!(config_from(log.records()).unwrap(), tx);

        // A `GuardedTrial` that introduces `slots.trial = 4` followed by `GuardedTrialRevert`
        // must remove the trial-added `slots.trial` key both in memory and on Witness replay.
        let h_pre_trial = head(&tx);
        tx.start_config_trial(
            &mut log,
            "trial-slots-1",
            "admin:sys",
            &h_pre_trial,
            BTreeMap::from([("slots.trial".into(), ConfigValue::Uint(4))]),
            1_000_000,
            60_000,
        )
        .unwrap();
        assert_eq!(tx.slot_pool_capacity("trial"), Some(4));
        let outcome = tx
            .evaluate_trial_cut(&mut log, "op-trial-revert", "admin:sys", 1_005_000, false)
            .unwrap();
        assert_eq!(outcome, TrialOutcome::Reverted);
        assert_eq!(tx.slot_pool_capacity("trial"), None);
        assert_eq!(tx.effective("slots.trial"), None);
        assert_eq!(config_from(log.records()).unwrap(), tx);

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refused_trial_evaluation_and_expiry_write_no_record_and_preserve_replay() {
        let (root, jail) = profile("trial-check-before-write");
        let mut log = HostedWitness::open(&jail, "w.log").unwrap();
        let mut tx = config_from(&[]).unwrap();

        let h0 = tx.authority_head().to_owned();
        tx.start_config_trial(
            &mut log,
            "trial-auth",
            NET,
            &h0,
            server("10.0.0.99"),
            10_000,
            60_000,
        )
        .unwrap();
        let seq_after_start = log.head_seq();

        for (op_id, health_credited) in [("op-unauth-confirm", true), ("op-unauth-revert", false)] {
            let err = tx
                .evaluate_trial_cut(&mut log, op_id, "stranger", 15_000, health_credited)
                .expect_err("unauthorized caller must be refused before writing");
            assert!(
                matches!(err, ConfigError::OwnerPermissionDenied { .. }),
                "{op_id}: expected OwnerPermissionDenied, got {err:?}"
            );
            assert_eq!(log.head_seq(), seq_after_start, "{op_id} must not append");
            let on_disk = HostedWitness::verify_and_read_all(&jail, "w.log").unwrap();
            assert_eq!(config_from(&on_disk).unwrap(), tx);
        }

        // Confirm as owner, then start an early-boot trial and freeze early-boot keys.
        assert_eq!(
            tx.evaluate_trial_cut(&mut log, "op-owner-confirm", NET, 15_000, true)
                .unwrap(),
            TrialOutcome::Confirmed
        );
        let h1 = tx.authority_head().to_owned();
        tx.start_config_trial(
            &mut log,
            "trial-early",
            "admin:sys",
            &h1,
            BTreeMap::from([("boot.early.serial_baud".into(), ConfigValue::Uint(9_600))]),
            20_000,
            60_000,
        )
        .unwrap();
        tx.set_image_trial_active(&mut log, "op-img-on", "admin:sys", true)
            .unwrap();
        let seq_frozen = log.head_seq();

        // Manual revert, expired evaluate_trial_cut, and revert_expired_trial must all
        // fail closed before appending while early-boot config is frozen.
        for (label, res) in [
            (
                "manual revert",
                tx.evaluate_trial_cut(&mut log, "op-rev-frozen", "admin:sys", 25_000, false)
                    .map(|_| ()),
            ),
            (
                "expired confirm",
                tx.evaluate_trial_cut(&mut log, "op-exp-confirm", "admin:sys", 90_000, true)
                    .map(|_| ()),
            ),
            (
                "expired revert",
                tx.evaluate_trial_cut(&mut log, "op-exp-revert", "admin:sys", 90_000, false)
                    .map(|_| ()),
            ),
            (
                "revert_expired_trial",
                tx.revert_expired_trial(&mut log, 90_000).map(|_| ()),
            ),
        ] {
            let err = res.expect_err("frozen early-boot trial revert must refuse");
            assert!(
                matches!(
                    err,
                    ConfigError::SharedEarlyConfigFrozenDuringImageTrial(ref k)
                        if k == "boot.early.serial_baud"
                ),
                "{label}: expected SharedEarlyConfigFrozenDuringImageTrial, got {err:?}"
            );
            assert_eq!(log.head_seq(), seq_frozen, "{label} must not append");
            let on_disk = HostedWitness::verify_and_read_all(&jail, "w.log").unwrap();
            assert_eq!(config_from(&on_disk).unwrap(), tx);
        }

        // Once the image trial ends, the expired trial reverts cleanly and replays.
        tx.set_image_trial_active(&mut log, "op-img-off", "admin:sys", false)
            .unwrap();
        assert!(tx.revert_expired_trial(&mut log, 90_000).unwrap());
        assert_eq!(
            tx.effective("boot.early.serial_baud"),
            Some(&ConfigValue::Uint(115_200))
        );
        let on_disk = HostedWitness::verify_and_read_all(&jail, "w.log").unwrap();
        assert_eq!(config_from(&on_disk).unwrap(), tx);

        fs::remove_dir_all(&root).unwrap();
    }
}
