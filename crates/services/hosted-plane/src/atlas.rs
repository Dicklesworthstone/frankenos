//! Derived Atlas view rebuilt strictly from the verified Witness prefix
//! (`FOS-INV-15`, `FOS-INV-32`, `fos-b327`, `fos-go0s`).

use crate::json::JsonValue;
use crate::witness::{
    DiskStep, GENESIS_HASH, HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord,
    disk,
};
use depotd::blake3_hex;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::ops::Deref;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ATLAS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionProjection {
    pub session_id: String,
    pub principal: String,
    pub alias: String,
    pub zone_id: String,
    pub posture: String,
    pub event_seqs: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub path: String,
    pub lease_id: String,
    pub holder: String,
    pub fence_token: u64,
    pub reason: String,
    pub acquired_seq: u64,
    pub conflicts: u64,
}

/// The leases that are held now, and the highest numbers the log ever gave out.
/// Atlas and the workspace replay both keep it, from the same records, so
/// `lease.acquire` and `workspace.lease.acquire` see the same leases.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseTable {
    held: BTreeMap<String, Lease>,
    last_number: u64,
    last_token: u64,
}

/// Reading only. The table changes through [`LeaseTable::apply`] alone.
impl Deref for LeaseTable {
    type Target = BTreeMap<String, Lease>;

    fn deref(&self) -> &Self::Target {
        &self.held
    }
}

impl LeaseTable {
    /// Take in one record. A record about something else changes nothing.
    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let event = rec.payload.get("event").and_then(JsonValue::as_str);
        let release = rec.kind == WitnessKind::SessionEvent && event == Some("lease.release");
        let conflict = rec.kind == WitnessKind::LeaseConflict;
        if !release && !conflict && rec.kind != WitnessKind::LeaseAcquire {
            return Ok(());
        }
        // Older logs hold a path the way its caller wrote it.
        let path = req_str(&rec.payload, "path")?;
        let path = workspace_path(&path).unwrap_or(path);
        if release {
            self.held.remove(&path);
            return Ok(());
        }
        if conflict {
            if let Some(lease) = self.held.get_mut(&path) {
                lease.conflicts = lease.conflicts.saturating_add(1);
            }
            return Ok(());
        }
        let lease_id = req_str(&rec.payload, "lease_id")?;
        let fence_token = rec
            .payload
            .get("fence_token")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| PlaneError::ChainTampered("missing fence_token".into()))?;
        // Released leases count too: their numbers must never come back.
        self.last_token = self.last_token.max(fence_token);
        let number = lease_id
            .strip_prefix("lease")
            .and_then(|rest| rest.strip_prefix(['-', '_']))
            .and_then(|number| number.parse().ok());
        self.last_number = self.last_number.max(number.unwrap_or(0));
        let before = self.held.get(&path);
        if before.is_some_and(|l| {
            l.holder == rec.principal && l.lease_id == lease_id && l.fence_token == fence_token
        }) {
            // The holder asked again and still has the same lease.
            return Ok(());
        }
        let conflicts = before.map_or(0, |l| l.conflicts);
        let reason = rec.payload.get("reason").and_then(JsonValue::as_str);
        let lease = Lease {
            path: path.clone(),
            lease_id,
            holder: rec.principal.clone(),
            fence_token,
            reason: reason.unwrap_or("").to_owned(),
            acquired_seq: rec.seq,
            conflicts,
        };
        self.held.insert(path, lease);
        Ok(())
    }

    /// The id and the fence token of the next lease, above all earlier ones.
    pub fn next_numbers(&self) -> Result<(String, u64), PlaneError> {
        let after = |last: u64| last.checked_add(1).filter(|n| i64::try_from(*n).is_ok());
        match (after(self.last_number), after(self.last_token)) {
            (Some(number), Some(token)) => Ok((format!("lease-{number}"), token)),
            _ => Err(PlaneError::InvalidInput(
                "no lease number is left above those in the log".into(),
            )),
        }
    }
}

/// The one spelling of a path below the workspace root: `./a`, `a/` and `a` are
/// the same path. The error says why a path names nothing in the workspace.
pub fn workspace_path(path: &str) -> Result<String, &'static str> {
    if path.contains(['\0', '\\']) {
        return Err("invalid workspace path");
    }
    if path.starts_with('/') {
        return Err("absolute path refused inside workspace");
    }
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !matches!(*part, "" | "."))
        .collect();
    if parts.is_empty() {
        return Err("path names nothing inside the workspace");
    }
    if parts.contains(&"..") {
        return Err("workspace escape component refused");
    }
    if parts.iter().any(|part| part.starts_with(".fos-tmp-")) {
        return Err("reserved temporary staging prefix refused");
    }
    Ok(parts.join("/"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailProjection {
    pub message_id: String,
    pub sender: String,
    pub recipient: String,
    pub idempotency_key: String,
    pub subject: String,
    pub body_digest: String,
    pub delivered_count: u64,
    pub acked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepotRootProjection {
    pub domain: String,
    pub root_name: String,
    pub digest: String,
    pub generation: u64,
    pub owner: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpLifecycle {
    IntentOnly,
    Committed,
}

impl OpLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IntentOnly => "UnresolvedAfterDurableIntent",
            Self::Committed => "Committed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpProjection {
    pub op_id: String,
    pub principal: String,
    pub method: String,
    pub state: OpLifecycle,
    pub intent_seq: u64,
    pub commit_seq: Option<u64>,
    pub execution_count: u64,
    pub receipt: Option<JsonValue>,
}

/// Strictly derived read catalogue rebuilt from `witness.log`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedAtlas {
    pub applied_seq: u64,
    pub witness_head_hash: String,
    pub sessions: BTreeMap<String, SessionProjection>,
    pub leases: LeaseTable,
    pub mail: BTreeMap<String, MailProjection>,
    pub mail_by_idem: BTreeMap<(String, String), String>,
    pub depot_roots: BTreeMap<(String, String), DepotRootProjection>,
    pub operations: BTreeMap<String, OpProjection>,
    pub cut_digest: String,
}

impl HostedAtlas {
    pub fn empty() -> Self {
        let mut atlas = Self {
            applied_seq: 0,
            witness_head_hash: GENESIS_HASH.to_string(),
            sessions: BTreeMap::new(),
            leases: LeaseTable::default(),
            mail: BTreeMap::new(),
            mail_by_idem: BTreeMap::new(),
            depot_roots: BTreeMap::new(),
            operations: BTreeMap::new(),
            cut_digest: String::new(),
        };
        atlas.recompute_cut_digest();
        atlas
    }

    /// Rebuild an in-memory Atlas view strictly from a verified slice of Witness records.
    pub fn rebuild_from_records(records: &[WitnessRecord]) -> Result<Self, PlaneError> {
        let mut atlas = Self::empty();
        for rec in records {
            atlas.apply(rec)?;
        }
        Ok(atlas)
    }

    /// Rebuild a fresh Atlas view strictly from the verified Witness log inside `jail`
    /// and persist the canonical view snapshot atomically (`fos-b327`).
    pub fn rebuild_from_witness(
        jail: &ProfileJail,
        witness_file: &str,
        atlas_file: &str,
    ) -> Result<Self, PlaneError> {
        let records = HostedWitness::verify_and_read_all(jail, witness_file)?;
        let atlas = Self::rebuild_from_records(&records)?;
        atlas.persist(jail, atlas_file)?;
        Ok(atlas)
    }

    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        let expected_seq = self
            .applied_seq
            .checked_add(1)
            .ok_or_else(|| PlaneError::ChainTampered("atlas sequence overflow".into()))?;
        if rec.seq != expected_seq {
            return Err(PlaneError::ChainTampered(format!(
                "atlas sequence discontinuity: expected {expected_seq}, got {}",
                rec.seq
            )));
        }
        if rec.prev_hash != self.witness_head_hash {
            return Err(PlaneError::ChainTampered(format!(
                "atlas hash chain discontinuity at seq {}: expected prev_hash {}, got {}",
                rec.seq, self.witness_head_hash, rec.prev_hash
            )));
        }
        // Verify canonical record integrity & hash binding even when `apply` is invoked directly
        // without passing through `HostedWitness::verify_and_read_all`.
        let _ = WitnessRecord::from_json(&rec.to_json())?;
        match rec.kind {
            WitnessKind::SessionRegister => {
                let session_id = req_str(&rec.payload, "session_id")?;
                let alias = req_str(&rec.payload, "alias")?;
                let zone_id = req_str(&rec.payload, "zone_id")?;
                let posture = req_str(&rec.payload, "posture")?;
                self.sessions.insert(
                    session_id.clone(),
                    SessionProjection {
                        session_id,
                        principal: rec.principal.clone(),
                        alias,
                        zone_id,
                        posture,
                        event_seqs: vec![rec.seq],
                    },
                );
            }
            WitnessKind::DepotPublish => {
                let domain = req_str(&rec.payload, "domain")?;
                let root_name = req_str(&rec.payload, "root_name")?;
                let digest = req_str(&rec.payload, "digest")?;
                let generation = rec
                    .payload
                    .get("generation")
                    .and_then(JsonValue::as_u64)
                    .ok_or_else(|| PlaneError::ChainTampered("missing depot generation".into()))?;
                self.depot_roots.insert(
                    (domain.clone(), root_name.clone()),
                    DepotRootProjection {
                        domain,
                        root_name,
                        digest,
                        generation,
                        owner: rec.principal.clone(),
                    },
                );
            }
            WitnessKind::LeaseAcquire
            | WitnessKind::LeaseConflict
            | WitnessKind::MailIntent
            | WitnessKind::SessionEvent => {
                self.leases.apply(rec)?;
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::MailDeliver => {
                let message_id = req_str(&rec.payload, "message_id")?;
                let recipient = req_str(&rec.payload, "recipient")?;
                let idem = req_str(&rec.payload, "idempotency_key")?;
                let subject = req_str(&rec.payload, "subject")?;
                let body_digest = req_str(&rec.payload, "body_digest")?;
                let key = (rec.principal.clone(), idem.clone());
                if let Some(existing_id) = self.mail_by_idem.get(&key).cloned() {
                    if let Some(m) = self.mail.get_mut(&existing_id) {
                        m.delivered_count = m.delivered_count.saturating_add(1);
                    }
                } else {
                    self.mail_by_idem.insert(key, message_id.clone());
                    self.mail.insert(
                        message_id.clone(),
                        MailProjection {
                            message_id,
                            sender: rec.principal.clone(),
                            recipient,
                            idempotency_key: idem,
                            subject,
                            body_digest,
                            delivered_count: 1,
                            acked: false,
                        },
                    );
                }
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::MailAck => {
                let message_id = req_str(&rec.payload, "message_id")?;
                if let Some(m) = self.mail.get_mut(&message_id) {
                    m.acked = true;
                }
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::OpIntent => {
                let method = req_str(&rec.payload, "method")?;
                self.operations
                    .entry(rec.op_id.clone())
                    .or_insert_with(|| OpProjection {
                        op_id: rec.op_id.clone(),
                        principal: rec.principal.clone(),
                        method,
                        state: OpLifecycle::IntentOnly,
                        intent_seq: rec.seq,
                        commit_seq: None,
                        execution_count: 0,
                        receipt: None,
                    });
                self.record_session_seq(&rec.principal, rec.seq);
            }
            WitnessKind::OpCommit => {
                let method = req_str(&rec.payload, "method")?;
                let receipt = rec.payload.get("receipt").cloned();
                if let Some(existing) = self.operations.get(&rec.op_id)
                    && (existing.principal != rec.principal || existing.method != method)
                {
                    return Err(PlaneError::ChainTampered(format!(
                        "op_commit `{}` principal/method mismatch against op_intent",
                        rec.op_id
                    )));
                }
                let entry =
                    self.operations
                        .entry(rec.op_id.clone())
                        .or_insert_with(|| OpProjection {
                            op_id: rec.op_id.clone(),
                            principal: rec.principal.clone(),
                            method,
                            state: OpLifecycle::IntentOnly,
                            intent_seq: rec.seq,
                            commit_seq: None,
                            execution_count: 0,
                            receipt: None,
                        });
                entry.state = OpLifecycle::Committed;
                entry.commit_seq = Some(rec.seq);
                entry.execution_count = entry.execution_count.saturating_add(1);
                entry.receipt = receipt;
                self.record_session_seq(&rec.principal, rec.seq);
            }
        }
        self.applied_seq = rec.seq;
        self.witness_head_hash = rec.record_hash.clone();
        self.recompute_cut_digest();
        Ok(())
    }

    fn record_session_seq(&mut self, principal: &str, seq: u64) {
        for sess in self.sessions.values_mut() {
            if sess.principal == principal {
                sess.event_seqs.push(seq);
            }
        }
    }

    fn canonical_state_json(&self) -> JsonValue {
        let sessions: Vec<JsonValue> = self
            .sessions
            .values()
            .map(|s| {
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(&s.session_id)),
                    ("principal", JsonValue::str_val(&s.principal)),
                    ("alias", JsonValue::str_val(&s.alias)),
                    ("zone_id", JsonValue::str_val(&s.zone_id)),
                    ("posture", JsonValue::str_val(&s.posture)),
                    (
                        "event_seqs",
                        JsonValue::Array(
                            s.event_seqs
                                .iter()
                                .map(|n| JsonValue::Int(*n as i64))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let leases: Vec<JsonValue> = self
            .leases
            .values()
            .map(|l| {
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val(&l.path)),
                    ("lease_id", JsonValue::str_val(&l.lease_id)),
                    ("holder", JsonValue::str_val(&l.holder)),
                    ("fence_token", JsonValue::Int(l.fence_token as i64)),
                    ("conflicts", JsonValue::Int(l.conflicts as i64)),
                ])
            })
            .collect();
        let mail: Vec<JsonValue> = self
            .mail
            .values()
            .map(|m| {
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(&m.message_id)),
                    ("sender", JsonValue::str_val(&m.sender)),
                    ("recipient", JsonValue::str_val(&m.recipient)),
                    ("idempotency_key", JsonValue::str_val(&m.idempotency_key)),
                    ("subject", JsonValue::str_val(&m.subject)),
                    ("body_digest", JsonValue::str_val(&m.body_digest)),
                    ("delivered_count", JsonValue::Int(m.delivered_count as i64)),
                    ("acked", JsonValue::Bool(m.acked)),
                ])
            })
            .collect();
        let depot_roots: Vec<JsonValue> = self
            .depot_roots
            .values()
            .map(|r| {
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val(&r.domain)),
                    ("root_name", JsonValue::str_val(&r.root_name)),
                    ("digest", JsonValue::str_val(&r.digest)),
                    ("generation", JsonValue::Int(r.generation as i64)),
                    ("owner", JsonValue::str_val(&r.owner)),
                ])
            })
            .collect();
        let operations: Vec<JsonValue> = self
            .operations
            .values()
            .map(|o| {
                JsonValue::obj(vec![
                    ("op_id", JsonValue::str_val(&o.op_id)),
                    ("principal", JsonValue::str_val(&o.principal)),
                    ("method", JsonValue::str_val(&o.method)),
                    ("state", JsonValue::str_val(o.state.as_str())),
                    ("intent_seq", JsonValue::Int(o.intent_seq as i64)),
                    (
                        "commit_seq",
                        o.commit_seq
                            .map_or(JsonValue::Null, |n| JsonValue::Int(n as i64)),
                    ),
                    ("execution_count", JsonValue::Int(o.execution_count as i64)),
                ])
            })
            .collect();
        JsonValue::obj(vec![
            ("applied_seq", JsonValue::Int(self.applied_seq as i64)),
            (
                "witness_head_hash",
                JsonValue::str_val(&self.witness_head_hash),
            ),
            ("sessions", JsonValue::Array(sessions)),
            ("leases", JsonValue::Array(leases)),
            ("mail", JsonValue::Array(mail)),
            ("depot_roots", JsonValue::Array(depot_roots)),
            ("operations", JsonValue::Array(operations)),
        ])
    }

    pub fn to_query_json(&self) -> JsonValue {
        let mut state = match self.canonical_state_json() {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        state.insert("cut_digest".into(), JsonValue::str_val(&self.cut_digest));
        JsonValue::Object(state)
    }

    fn recompute_cut_digest(&mut self) {
        let canonical = self.canonical_state_json().to_canonical_string();
        self.cut_digest = blake3_hex(canonical.as_bytes());
    }

    pub fn persist(&self, jail: &ProfileJail, atlas_file: &str) -> Result<(), PlaneError> {
        let final_path = jail.resolve_rel(atlas_file)?;
        if fs::symlink_metadata(&final_path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(PlaneError::InvalidInput(format!(
                "refusing to overwrite symlink atlas target `{atlas_file}`"
            )));
        }
        let seq = NEXT_ATLAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("{atlas_file}.tmp.{}.{seq}", std::process::id());
        let tmp_path = jail.resolve_rel(&tmp_name)?;
        let mut encoded = self.to_query_json().to_canonical_string();
        encoded.push('\n');
        let write_res = (|| -> Result<(), PlaneError> {
            disk(DiskStep::View).map_err(|e| PlaneError::Io(e.to_string()))?;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| PlaneError::Io(e.to_string()))?;
            f.write_all(encoded.as_bytes())
                .map_err(|e| PlaneError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| PlaneError::Io(e.to_string()))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        if let Err(e) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(PlaneError::Io(e.to_string()));
        }
        if let Some(parent) = final_path.parent()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// Zero out `atlas.view` on disk to simulate starting with an empty Atlas view (`fos-b327`).
    pub fn reset_view_file(jail: &ProfileJail, atlas_file: &str) -> Result<(), PlaneError> {
        let path = jail.resolve_rel(atlas_file)?;
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(PlaneError::InvalidInput(format!(
                    "refusing to reset symlink atlas target `{atlas_file}`"
                )));
            }
            let f = File::create(&path).map_err(|e| PlaneError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| PlaneError::Io(e.to_string()))?;
        }
        Ok(())
    }
}

fn req_str(v: &JsonValue, key: &str) -> Result<String, PlaneError> {
    v.get(key)
        .and_then(JsonValue::as_str)
        .map(String::from)
        .ok_or_else(|| PlaneError::ChainTampered(format!("missing string field `{key}`")))
}
