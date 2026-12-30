//! `SEC.11 G3` (`fos-hvqp0`: `fos-apl0`, `fos-udx2`, `fos-9rk0`):
//! Audit receipts, Merkle inclusion + completeness verification, use & non-use
//! certificates across checkpoint/rebuild, delegated-handle tracking, and
//! anti-vacuity always-refuse negative control (`plan §21`, `§33`).
#![forbid(unsafe_code)]

use crate::durable;
use crate::json::JsonValue;
use crate::witness::{PlaneError, ProfileJail, WitnessKind, WitnessRecord};
use depotd::blake3_hex;
use fos_kernel_crypto::sha256::ct_eq;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEffectKind {
    ReadSubtree,
    WriteSubtree,
    SendNetwork,
    DelegateHandle,
    RetireHandle,
}

impl AuditEffectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadSubtree => "read_subtree",
            Self::WriteSubtree => "write_subtree",
            Self::SendNetwork => "send_network",
            Self::DelegateHandle => "delegate_handle",
            Self::RetireHandle => "retire_handle",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "read_subtree" => Some(Self::ReadSubtree),
            "write_subtree" => Some(Self::WriteSubtree),
            "send_network" => Some(Self::SendNetwork),
            "delegate_handle" => Some(Self::DelegateHandle),
            "retire_handle" => Some(Self::RetireHandle),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: u64,
    pub principal: String,
    pub delegated_from: Option<String>,
    pub handle_id: String,
    pub subtree: String,
    pub sink: Option<String>,
    pub kind: AuditEffectKind,
}

#[expect(clippy::let_underscore_must_use, reason = "a String takes every text")]
fn push_len_prefixed(buf: &mut String, s: &str) {
    use std::fmt::Write as _;
    let _ = write!(buf, "{}:{s};", s.len());
}

fn push_opt_len_prefixed(buf: &mut String, opt: Option<&str>) {
    match opt {
        None => buf.push_str("0;"),
        Some(s) => {
            buf.push_str("1:");
            push_len_prefixed(buf, s);
        }
    }
}

fn escape_audit_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            '\0' => out.push_str("%00"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_opt_audit_field(opt: Option<&str>) -> String {
    match opt {
        None => "-".to_string(),
        Some("-") => "%2D".to_string(),
        Some(s) => escape_audit_field(s),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unescape_audit_field(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent escape in audit field".into());
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or_else(|| "invalid percent escape in audit field".to_string())?;
            let lo = hex_val(bytes[i + 2])
                .ok_or_else(|| "invalid percent escape in audit field".to_string())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid utf-8 in audit field".into())
}

fn unescape_opt_audit_field(s: &str) -> Result<Option<String>, String> {
    if s == "-" {
        Ok(None)
    } else {
        unescape_audit_field(s).map(Some)
    }
}

impl AuditRecord {
    pub fn leaf_digest(&self) -> String {
        let mut preimage = format!("audit-leaf-v2:{};", self.seq);
        push_len_prefixed(&mut preimage, &self.principal);
        push_opt_len_prefixed(&mut preimage, self.delegated_from.as_deref());
        push_len_prefixed(&mut preimage, &self.handle_id);
        push_len_prefixed(&mut preimage, &self.subtree);
        push_opt_len_prefixed(&mut preimage, self.sink.as_deref());
        push_len_prefixed(&mut preimage, self.kind.as_str());
        blake3_hex(preimage.as_bytes())
    }

    pub fn to_line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.seq,
            escape_audit_field(&self.principal),
            escape_opt_audit_field(self.delegated_from.as_deref()),
            escape_audit_field(&self.handle_id),
            escape_audit_field(&self.subtree),
            escape_opt_audit_field(self.sink.as_deref()),
            self.kind.as_str(),
        )
    }

    pub fn from_line(line: &str) -> Result<Self, String> {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 7 {
            return Err("malformed audit line".into());
        }
        let seq = parts[0].parse::<u64>().map_err(|e| e.to_string())?;
        let kind = AuditEffectKind::parse(parts[6])
            .ok_or_else(|| format!("unknown audit kind {}", parts[6]))?;
        Ok(Self {
            seq,
            principal: unescape_audit_field(parts[1])?,
            delegated_from: unescape_opt_audit_field(parts[2])?,
            handle_id: unescape_audit_field(parts[3])?,
            subtree: unescape_audit_field(parts[4])?,
            sink: unescape_opt_audit_field(parts[5])?,
            kind,
        })
    }
}

/// Merkle inclusion proof step: `(sibling_is_left, sibling_hash)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleStep {
    pub sibling_is_left: bool,
    pub sibling_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedReceipt {
    pub record: AuditRecord,
    pub leaf_index: usize,
    pub proof: Vec<MerkleStep>,
}

/// What a set of audit records is complete for. A certificate says no more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCoverage {
    /// Every change at or below these is in the records.
    pub places: Vec<String>,
    /// Every network send is in the records.
    pub sends: bool,
}

/// Something may have been changed, and the records do not say whether it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditGap {
    /// Without a name, anyone may have done it.
    pub principal: Option<String>,
    pub subtree: String,
    pub why: String,
}

/// Authenticated Witness checkpoint committing the Merkle root, window bounds,
/// and per-principal scoped-effect count (covering both direct and delegated handles)
/// so omitting even one delegated receipt fails completeness (`fos-apl0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    pub start_seq: u64,
    pub end_seq: u64,
    pub merkle_root: String,
    pub scope_counts: BTreeMap<String, usize>,
    pub known_retired_handles: BTreeSet<String>,
    pub coverage: AuditCoverage,
    pub gaps: Vec<AuditGap>,
    pub checkpoint_digest: String,
}

impl AuditCheckpoint {
    /// Deterministic length-prefixed commitment over every checkpoint field,
    /// including all per-principal scope counts, every retired handle ID, and what
    /// the records do not cover.
    #[expect(clippy::let_underscore_must_use, reason = "a String takes every text")]
    pub fn compute_digest(&self) -> String {
        use std::fmt::Write as _;
        let mut preimage = format!(
            "ckpt-v3:{}:{}:{};scopes={};",
            self.start_seq,
            self.end_seq,
            self.merkle_root,
            self.scope_counts.len()
        );
        for (principal, count) in &self.scope_counts {
            push_len_prefixed(&mut preimage, principal);
            let _ = write!(&mut preimage, "{count};");
        }
        let _ = write!(
            &mut preimage,
            "retired={};",
            self.known_retired_handles.len()
        );
        for handle in &self.known_retired_handles {
            push_len_prefixed(&mut preimage, handle);
        }
        let _ = write!(
            &mut preimage,
            "sends={};places={};",
            self.coverage.sends,
            self.coverage.places.len()
        );
        for place in &self.coverage.places {
            push_len_prefixed(&mut preimage, place);
        }
        let _ = write!(&mut preimage, "gaps={};", self.gaps.len());
        for gap in &self.gaps {
            push_opt_len_prefixed(&mut preimage, gap.principal.as_deref());
            push_len_prefixed(&mut preimage, &gap.subtree);
            push_len_prefixed(&mut preimage, &gap.why);
        }
        blake3_hex(preimage.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseCertificate {
    pub root_principal: String,
    pub allowed_sinks: BTreeSet<String>,
    pub start_seq: u64,
    pub end_seq: u64,
    pub merkle_root: String,
    pub checkpoint_digest: String,
    pub receipts: Vec<ScopedReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonUseCertificate {
    pub root_principal: String,
    pub protected_subtree: String,
    pub start_seq: u64,
    pub end_seq: u64,
    pub merkle_root: String,
    pub checkpoint_digest: String,
    pub accounted_handles: BTreeSet<String>,
    pub retired_handles_included: BTreeSet<String>,
    pub observed_history_start: u64,
    pub receipts_in_scope: Vec<ScopedReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateVerdict {
    Verified,
    Refuted(String),
    Withheld(String),
}

/// The places of the hosted plane whose changes are all in its log. A record is
/// there before each of them begins, or the record is itself the change.
///
/// - `/workspace/<path>`: a file of the workspace, zones included.
/// - `/forks/<branch>/<path>`: a file of a branch.
/// - `/config/<key>`: a setting.
/// - `/mail/<recipient>`.
///
/// `/depot/<domain>/<name>` and `/services/<name>` are not here. A publication and
/// the end of a service are recorded after they happened, so a crash can hide one.
/// A record of them refutes a certificate, and without one it is withheld.
pub const PLACES: [&str; 4] = ["/workspace", "/forks", "/config", "/mail"];

const REPORT: &str = "audit.record";
const SWARM: &str = "workspace.swarm.run";

/// What one record of the log says about the places of the plane.
#[derive(Debug, PartialEq, Eq)]
enum Said {
    Nothing,
    /// These may change from now on, until a record tells how it ended.
    Begins(Vec<String>),
    Changed(Vec<String>),
}

/// A name as one part of a path.
fn part(name: &str) -> String {
    match name {
        "." => "%2E".into(),
        ".." => "%2E%2E".into(),
        _ => name
            .replace('/', "%2F")
            .replace('\\', "%5C")
            .replace('\0', "%00"),
    }
}

/// A field of a record, or of the receipt in it.
fn field<'a>(rec: &'a WitnessRecord, key: &str) -> Option<&'a JsonValue> {
    let receipt = || rec.payload.get("receipt")?.get(key);
    rec.payload.get(key).or_else(receipt)
}

fn text<'a>(rec: &'a WitnessRecord, key: &str) -> Option<&'a str> {
    let value = field(rec, key).and_then(JsonValue::as_str);
    value.filter(|value| !value.is_empty())
}

fn remap_gap_why(why: &mut String, mut map_seq: impl FnMut(u64) -> Option<u64>) {
    for prefix in ["no_recorded_outcome", "record_without_a_rule"] {
        let Some(rest) = why.strip_prefix(prefix) else {
            continue;
        };
        let Some(raw) = rest
            .strip_prefix(":witness_seq=")
            .and_then(|digits| digits.parse::<u64>().ok())
        else {
            continue;
        };
        *why = match map_seq(raw) {
            Some(pos) => format!("{prefix}:witness_seq={pos}"),
            None => prefix.to_owned(),
        };
        return;
    }
}

#[cfg(test)]
pub(crate) fn has_rule(rec: &WitnessRecord) -> bool {
    said(rec).is_some()
}

/// The rule for each kind of record. A record without one, or without the names
/// that its rule needs, gives `None`. After that nothing can be excluded.
fn said(rec: &WitnessRecord) -> Option<Said> {
    let below = |place: &str, path: &str| {
        let parts = path.split('/').map(part).collect::<Vec<_>>();
        format!("{place}/{}", parts.join("/"))
    };
    let named = |place: &str, key: &str| Some(format!("{place}/{}", part(text(rec, key)?)));
    let what = match rec.kind {
        WitnessKind::SessionRegister
        | WitnessKind::LeaseAcquire
        | WitnessKind::LeaseConflict
        | WitnessKind::MailDeliver
        | WitnessKind::MailAck => return Some(Said::Nothing),
        WitnessKind::MailIntent => {
            return Some(Said::Changed(vec![named("/mail", "recipient")?]));
        }
        WitnessKind::DepotPublish => {
            let domain = named("/depot", "domain")?;
            return Some(Said::Changed(vec![named(&domain, "root_name")?]));
        }
        WitnessKind::SessionEvent => text(rec, "event")?,
        WitnessKind::OpIntent | WitnessKind::OpCommit => text(rec, "method")?,
    };
    let places = match what {
        "workspace.edit" | "workspace.undo" => vec![below("/workspace", text(rec, "path")?)],
        "workspace.fork" | "workspace.discard" => vec![named("/forks", "branch")?],
        "workspace.fork.edit" => {
            vec![below(&named("/forks", "branch")?, text(rec, "path")?)]
        }
        "oci.materialize" => vec![named("/workspace/zones", "zone")?],
        "config.views" => vec![format!("{}/etc", named("/workspace/zones", "zone")?)],
        "service.start" | "service.restart" | "service.stop" | "service.fault" => {
            vec![named("/services", "service").or_else(|| named("/services", "name"))?]
        }
        // Until `fos-zckc7.15` the record did not say which settings changed.
        "config.commit" | "config.rollback" => match field(rec, "changes") {
            Some(changes) => {
                let keys = changes.as_object()?.keys();
                keys.map(|key| format!("/config/{}", part(key))).collect()
            }
            None => vec!["/config".into()],
        },
        // The record of the new root says that it changed.
        "depot.publish" | "oci.import" if rec.kind == WitnessKind::OpIntent => {
            let domain = named("/depot", "domain")?;
            vec![named(&domain, "root_name")?]
        }
        // The record of the mail itself says that there is mail.
        "mail.send" | "mail.reply" if rec.kind == WitnessKind::OpIntent => {
            vec![named("/mail", "recipient")?]
        }
        // The rest changes what the server knows, and none of the places. What a
        // caller reports about itself is taken in as it is. A swarm run and a
        // promotion consist of steps that have their own records.
        "mail.send"
        | "mail.reply"
        | "mail.ack"
        | "mail.mark_read"
        | "mail.contact.policy"
        | "mail.contact.request"
        | "mail.contact.respond"
        | REPORT
        | SWARM
        | "workspace.promote"
        | "allowance.settle"
        | "allowance.spend"
        | "anchor.capture"
        | "approval.challenge"
        | "approval.return"
        | "approval.spend"
        | "approval.vote"
        | "budget.carve"
        | "config.authority_spend"
        | "config.image_trial"
        | "config.trial_confirmed"
        | "crash.seal"
        | "crash.vault_closed"
        | "crash.vault_opened"
        | "depot.publish"
        | "edit.refused"
        | "exposure.cancel"
        | "exposure.grant"
        | "exposure.reconcile"
        | "exposure.reserve"
        | "lease.acquire"
        | "lease.expire"
        | "lease.release"
        | "lease.renew"
        | "lease.revoke"
        | "slot.acquire"
        | "slot.expire"
        | "slot.release"
        | "slot.renew"
        | "log.cut"
        | "log.gap"
        | "oci.import"
        | "request.done"
        | "session.end"
        | "session.renew"
        | "situation.read"
        | "transcript.import"
        | "workspace.epoch.advance"
        | "workspace.idem.compact"
        | "workspace.init" => return Some(Said::Nothing),
        _ => return None,
    };
    Some(if rec.kind == WitnessKind::OpIntent {
        Said::Begins(places)
    } else {
        Said::Changed(places)
    })
}

/// Append-only Audit Witness supporting Merkle inclusion proofs, checkpoints, and clean rebuild.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditWitness {
    records: Vec<AuditRecord>,
    retired_handles: BTreeSet<String>,
    coverage: AuditCoverage,
    /// Everyone in the log, also those who changed nothing.
    seen: BTreeSet<String>,
    /// What has begun and has no recorded end, by operation and method.
    open: BTreeMap<(String, String), Vec<AuditGap>>,
    /// Subtrees whose visibility is withheld from the caller viewing this witness.
    scope_gaps: Vec<AuditGap>,
    /// The first record that says nothing usable.
    unexplained: Option<AuditGap>,
    /// Who changed something in a branch that exists.
    branches: BTreeMap<String, BTreeSet<String>>,
    /// The digest of the token that a running service has.
    service_tokens: BTreeMap<String, String>,
    applied_seq: u64,
}

impl Default for AuditWitness {
    fn default() -> Self {
        Self {
            records: Vec::new(),
            retired_handles: BTreeSet::new(),
            coverage: AuditCoverage {
                places: vec!["/".into()],
                sends: true,
            },
            seen: BTreeSet::new(),
            open: BTreeMap::new(),
            scope_gaps: Vec::new(),
            unexplained: None,
            branches: BTreeMap::new(),
            service_tokens: BTreeMap::new(),
            applied_seq: 0,
        }
    }
}

impl AuditWitness {
    /// Records that are complete, because whoever makes them writes down everything.
    pub fn new() -> Self {
        Self::default()
    }

    /// What the log of a hosted plane says about [`PLACES`] (`fos-hvqp0.1`).
    pub fn from_records(records: &[WitnessRecord]) -> Self {
        Self::from_records_for(records, |_| true, Vec::new())
    }

    /// What the visible subset of a hosted plane log says about [`PLACES`].
    /// Records skipped by `visible` are omitted without creating a sequence gap,
    /// and `scope_gaps` records any subtree whose visibility is withheld so
    /// non-use is never inferred from redaction (plan §22.12). A skipped swarm run
    /// adds such a gap for its caller.
    pub fn from_records_for(
        records: &[WitnessRecord],
        mut visible: impl FnMut(&WitnessRecord) -> bool,
        scope_gaps: Vec<AuditGap>,
    ) -> Self {
        let mut audit = Self {
            coverage: AuditCoverage {
                places: PLACES.map(str::to_owned).to_vec(),
                // The plane does not see what its callers send elsewhere.
                sends: false,
            },
            scope_gaps,
            ..Self::default()
        };
        for rec in records {
            if visible(rec) {
                audit.apply(rec);
                continue;
            }
            // The agents of a hidden run change files under names of their own. Without
            // the run nobody can tell on whose behalf, so nothing is certified for its caller.
            if text(rec, "method") == Some(SWARM) {
                let gap = AuditGap {
                    principal: Some(rec.principal.clone()),
                    subtree: "/".into(),
                    why: "swarm_run_not_visible_to_this_caller".into(),
                };
                if !audit.scope_gaps.contains(&gap) {
                    audit.scope_gaps.push(gap);
                }
            }
            let follows = rec.seq == audit.applied_seq.saturating_add(1);
            audit.applied_seq = rec.seq;
            if follows && said(rec).is_none() {
                audit.unexplained.get_or_insert_with(|| AuditGap {
                    principal: None,
                    subtree: "/".into(),
                    why: "hidden_record_without_a_rule".into(),
                });
            }
            if !follows {
                audit.unexplained.get_or_insert_with(|| AuditGap {
                    principal: None,
                    subtree: "/".into(),
                    why: format!("record_without_a_rule:witness_seq={}", rec.seq),
                });
            }
        }
        audit
    }

    pub fn applied_seq(&self) -> u64 {
        self.applied_seq
    }

    /// Record an additional scope gap (for example an unsettled Witness log tail)
    /// without replaying the log.
    pub fn add_scope_gap(&mut self, gap: AuditGap) {
        if !self.scope_gaps.contains(&gap) {
            self.scope_gaps.push(gap);
        }
    }

    /// Replace raw Witness sequence numbers in gap reasons with caller-visible dense
    /// positions, or drop `:witness_seq=N` when the record is hidden (`map_seq` returns
    /// `None`). Call before building checkpoints or verifying certificates so
    /// `checkpoint_digest` and verdict reasons never count hidden records.
    pub fn remap_gap_seqs(&mut self, mut map_seq: impl FnMut(u64) -> Option<u64>) {
        if let Some(gap) = &mut self.unexplained {
            remap_gap_why(&mut gap.why, &mut map_seq);
        }
        for gaps in self.open.values_mut() {
            for gap in gaps {
                remap_gap_why(&mut gap.why, &mut map_seq);
            }
        }
        for gap in &mut self.scope_gaps {
            remap_gap_why(&mut gap.why, &mut map_seq);
        }
    }

    /// Take in the next record of the log. None is refused: one that cannot be
    /// understood is a gap, and then nothing is certified.
    pub fn apply(&mut self, rec: &WitnessRecord) {
        let follows = rec.seq == self.applied_seq + 1;
        self.applied_seq = rec.seq;
        self.seen.insert(rec.principal.clone());
        let method = text(rec, "method").unwrap_or_default();
        let operation = (rec.op_id.clone(), method.to_owned());
        if rec.kind == WitnessKind::OpCommit {
            self.open.remove(&operation);
        }
        let done = follows.then(|| said(rec)).flatten();
        let done = done.filter(|_| self.take_side_effects(rec, method));
        match done {
            Some(Said::Nothing) => {}
            Some(Said::Begins(places)) => {
                let mut gaps = Vec::new();
                for who in self.writers(rec) {
                    gaps.extend(places.iter().map(|place| AuditGap {
                        principal: Some(who.clone()),
                        subtree: place.clone(),
                        why: format!("no_recorded_outcome:witness_seq={}", rec.seq),
                    }));
                }
                self.open.entry(operation).or_default().extend(gaps);
            }
            Some(Said::Changed(places)) => {
                let handle = text(rec, "lease_id").unwrap_or(&rec.op_id);
                for who in self.writers(rec) {
                    for place in &places {
                        let kind = AuditEffectKind::WriteSubtree;
                        self.append(&who, None, handle, place, None, kind);
                    }
                }
            }
            None => {
                self.unexplained.get_or_insert_with(|| AuditGap {
                    principal: None,
                    subtree: "/".into(),
                    why: format!("record_without_a_rule:witness_seq={}", rec.seq),
                });
            }
        }
    }

    /// The caller, and for a change that comes from a branch everyone who worked
    /// on that branch.
    fn writers(&self, rec: &WitnessRecord) -> BTreeSet<String> {
        let branch = text(rec, "promoted_from_branch");
        let authors = branch.and_then(|branch| self.branches.get(branch));
        let authors = authors.into_iter().flatten().cloned();
        authors.chain([rec.principal.clone()]).collect()
    }

    /// Branches, the agents of a swarm, service tokens, and what callers report.
    /// It is false if the record lacks something that is needed here.
    fn take_side_effects(&mut self, rec: &WitnessRecord, method: &str) -> bool {
        use AuditEffectKind::{DelegateHandle, RetireHandle};
        match (method, rec.kind) {
            ("workspace.fork", WitnessKind::OpIntent) => {
                let Some(branch) = text(rec, "branch") else {
                    return false;
                };
                let authors = BTreeSet::from([rec.principal.clone()]);
                self.branches.insert(branch.to_owned(), authors);
            }
            ("workspace.fork.edit", WitnessKind::OpIntent) => {
                let Some(branch) = text(rec, "branch") else {
                    return false;
                };
                let authors = self.branches.entry(branch.to_owned()).or_default();
                authors.insert(rec.principal.clone());
            }
            (SWARM, WitnessKind::OpIntent) => {
                let request = field(rec, "request");
                let count = request.and_then(|request| request.get("agents"));
                let count = count.and_then(JsonValue::as_u64);
                let (Some(run), Some(count @ ..=64)) = (text(rec, "run_id"), count) else {
                    return false;
                };
                let handle = format!("swarm:{run}");
                let place = format!("/workspace/swarm/{}", part(run));
                for nth in 1..=count {
                    let agent = format!("{run}-agent-{nth}");
                    let caller = Some(rec.principal.as_str());
                    self.append(&agent, caller, &handle, &place, None, DelegateHandle);
                }
            }
            (
                "service.start" | "service.restart" | "service.stop" | "service.fault",
                WitnessKind::OpCommit,
            ) => {
                let Some(name) = text(rec, "name") else {
                    return false;
                };
                let (service, place) = (format!("svc:{name}"), format!("/services/{}", part(name)));
                let parent = Some("init.supervisor");
                if let Some(old) = self.service_tokens.remove(name) {
                    self.append(&service, parent, &old, &place, None, RetireHandle);
                }
                if matches!(method, "service.start" | "service.restart") {
                    let Some(token) = text(rec, "token_digest") else {
                        return false;
                    };
                    self.append(&service, parent, token, &place, None, DelegateHandle);
                    self.service_tokens
                        .insert(name.to_owned(), token.to_owned());
                }
            }
            // The end of the request holds the same receipt, and is no second report.
            (REPORT, WitnessKind::OpCommit) => {
                let kind = text(rec, "kind").and_then(AuditEffectKind::parse);
                let (Some(handle), Some(place), Some(kind)) =
                    (text(rec, "handle_id"), text(rec, "subtree"), kind)
                else {
                    return false;
                };
                let (parent, sink) = (text(rec, "delegated_from"), text(rec, "sink"));
                self.append(&rec.principal, parent, handle, place, sink, kind);
            }
            _ => {}
        }
        true
    }

    pub fn last(&self) -> Option<&AuditRecord> {
        self.records.last()
    }

    pub fn append(
        &mut self,
        principal: &str,
        delegated_from: Option<&str>,
        handle_id: &str,
        subtree: &str,
        sink: Option<&str>,
        kind: AuditEffectKind,
    ) -> AuditRecord {
        let seq = (self.records.len() as u64) + 1;
        if kind == AuditEffectKind::RetireHandle {
            self.retired_handles.insert(handle_id.to_string());
        }
        let rec = AuditRecord {
            seq,
            principal: principal.to_string(),
            delegated_from: delegated_from.map(str::to_string),
            handle_id: handle_id.to_string(),
            subtree: subtree.to_string(),
            sink: sink.map(str::to_string),
            kind,
        };
        self.records.push(rec.clone());
        rec
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), PlaneError> {
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(PlaneError::InvalidInput(format!(
                "refusing to overwrite symlink audit log `{}`",
                path.display()
            )));
        }
        let mut content = String::new();
        for rec in &self.records {
            content.push_str(&rec.to_line());
            content.push('\n');
        }
        Ok(durable::replace(path, content.as_bytes(), Some(0o600))?)
    }

    pub fn rebuild_from_file(path: &Path) -> Result<Self, PlaneError> {
        let raw = fs::read_to_string(path).map_err(|e| PlaneError::Io(e.to_string()))?;
        if raw.is_empty() {
            return Ok(Self::new());
        }
        if !raw.ends_with('\n') {
            return Err(PlaneError::InvalidInput(
                "unterminated trailing audit log line".into(),
            ));
        }
        let mut w = Self::new();
        for (line_idx, line) in raw[..raw.len() - 1].split('\n').enumerate() {
            if line.contains('\r') {
                return Err(PlaneError::InvalidInput(format!(
                    "carriage return refused in audit log at line {}",
                    line_idx + 1
                )));
            }
            if line.trim().is_empty() {
                return Err(PlaneError::InvalidInput(format!(
                    "blank line in audit log at line {}",
                    line_idx + 1
                )));
            }
            let rec = AuditRecord::from_line(line).map_err(PlaneError::InvalidInput)?;
            let expected_seq = (w.records.len() as u64) + 1;
            if rec.seq != expected_seq {
                return Err(PlaneError::InvalidInput(format!(
                    "non-contiguous audit sequence: expected {expected_seq}, got {}",
                    rec.seq
                )));
            }
            if rec.kind == AuditEffectKind::RetireHandle {
                w.retired_handles.insert(rec.handle_id.clone());
            }
            w.records.push(rec);
        }
        Ok(w)
    }

    fn leaf_hashes(&self) -> Vec<String> {
        self.records.iter().map(AuditRecord::leaf_digest).collect()
    }

    pub fn merkle_root(&self) -> String {
        compute_merkle_root(&self.leaf_hashes())
    }

    pub fn merkle_proof(&self, leaf_index: usize) -> Option<Vec<MerkleStep>> {
        let leaves = self.leaf_hashes();
        compute_merkle_proof(&leaves, leaf_index)
    }

    /// Who got something from whom.
    fn delegates(&self) -> BTreeMap<&str, BTreeSet<&str>> {
        let mut delegates: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for rec in &self.records {
            if let Some(parent) = &rec.delegated_from {
                let below = delegates.entry(parent).or_default();
                below.insert(&rec.principal);
            }
        }
        delegates
    }

    /// The receipts of these principals.
    fn receipts_of(&self, principals: &BTreeSet<String>) -> Vec<ScopedReceipt> {
        let levels = merkle_levels(self.leaf_hashes());
        let records = self.records.iter().enumerate();
        let theirs = records.filter(|(_, rec)| principals.contains(&rec.principal));
        let receipt = |(leaf_index, record): (usize, &AuditRecord)| ScopedReceipt {
            record: record.clone(),
            leaf_index,
            proof: proof_from(&levels, leaf_index),
        };
        theirs.map(receipt).collect()
    }

    /// Resolve all principals & handles owned by or transitively delegated from `root_principal`.
    pub fn principal_closure(&self, root_principal: &str) -> (BTreeSet<String>, BTreeSet<String>) {
        let principals = closure(root_principal, &self.delegates());
        let mut handles = BTreeSet::new();
        for rec in &self.records {
            if principals.contains(&rec.principal) {
                handles.insert(rec.handle_id.clone());
            }
        }
        (principals, handles)
    }

    pub fn create_checkpoint(&self) -> AuditCheckpoint {
        self.build_checkpoint(None)
    }

    /// Checkpoint scoped to `root_principal` and its delegation closure: `scope_counts`
    /// and `gaps` keep only principals in `root_principal`'s closure (plus unattributed
    /// `principal: None` gaps). Omitting foreign principals from `scope_counts` as well
    /// as `gaps` ensures this checkpoint never verifies a certificate for a principal
    /// whose gaps were omitted.
    pub fn create_checkpoint_for(&self, root_principal: &str) -> AuditCheckpoint {
        self.build_checkpoint(Some(root_principal))
    }

    fn build_checkpoint(&self, caller_principal: Option<&str>) -> AuditCheckpoint {
        let start_seq = self.records.first().map_or(0, |r| r.seq);
        let end_seq = self.records.last().map_or(0, |r| r.seq);
        let merkle_root = self.merkle_root();

        let mut own: BTreeMap<&str, usize> = BTreeMap::new();
        for rec in &self.records {
            *own.entry(&rec.principal).or_default() += 1;
        }
        let delegates = self.delegates();
        let allowed = caller_principal.map(|root| closure(root, &delegates));
        let roots = self.seen.iter().map(String::as_str);
        let roots = roots.chain(own.keys().copied());
        let roots: BTreeSet<&str> = roots.chain(delegates.keys().copied()).collect();
        let scope = |root: &str| {
            let principals = closure(root, &delegates);
            let counts = principals.iter().filter_map(|who| own.get(who.as_str()));
            (root.to_owned(), counts.sum::<usize>())
        };
        let scope_counts = roots
            .into_iter()
            .filter(|root| allowed.as_ref().is_none_or(|set| set.contains(*root)))
            .map(scope)
            .collect();
        let gaps = self
            .unexplained
            .iter()
            .chain(self.open.values().flatten())
            .chain(&self.scope_gaps)
            .filter(|gap| {
                allowed
                    .as_ref()
                    .is_none_or(|set| gap.principal.as_deref().is_none_or(|who| set.contains(who)))
            });

        let mut ckpt = AuditCheckpoint {
            start_seq,
            end_seq,
            merkle_root,
            scope_counts,
            known_retired_handles: self.retired_handles.clone(),
            coverage: self.coverage.clone(),
            gaps: gaps.cloned().collect(),
            checkpoint_digest: String::new(),
        };
        ckpt.checkpoint_digest = ckpt.compute_digest();
        ckpt
    }

    pub fn build_use_certificate(
        &self,
        root_principal: &str,
        allowed_sinks: BTreeSet<String>,
        checkpoint: &AuditCheckpoint,
    ) -> UseCertificate {
        let (principals, _) = self.principal_closure(root_principal);
        let receipts = self.receipts_of(&principals);
        UseCertificate {
            root_principal: root_principal.to_string(),
            allowed_sinks,
            start_seq: self.records.first().map_or(0, |r| r.seq),
            end_seq: self.records.last().map_or(0, |r| r.seq),
            merkle_root: self.merkle_root(),
            checkpoint_digest: checkpoint.checkpoint_digest.clone(),
            receipts,
        }
    }

    pub fn build_non_use_certificate(
        &self,
        root_principal: &str,
        protected_subtree: &str,
        checkpoint: &AuditCheckpoint,
    ) -> NonUseCertificate {
        let (principals, handles) = self.principal_closure(root_principal);
        let receipts = self.receipts_of(&principals);
        let retired_in_scope: BTreeSet<String> = self
            .retired_handles
            .iter()
            .filter(|h| handles.contains(*h))
            .cloned()
            .collect();
        NonUseCertificate {
            root_principal: root_principal.to_string(),
            protected_subtree: protected_subtree.to_string(),
            start_seq: self.records.first().map_or(0, |r| r.seq),
            end_seq: self.records.last().map_or(0, |r| r.seq),
            merkle_root: self.merkle_root(),
            checkpoint_digest: checkpoint.checkpoint_digest.clone(),
            accounted_handles: handles,
            retired_handles_included: retired_in_scope,
            observed_history_start: self.records.first().map_or(0, |r| r.seq),
            receipts_in_scope: receipts,
        }
    }
}

pub trait AuditVerifier {
    fn verify_use(&self, cert: &UseCertificate, checkpoint: &AuditCheckpoint)
    -> CertificateVerdict;

    fn verify_non_use(
        &self,
        cert: &NonUseCertificate,
        checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict;
}

/// Real verifier validating Merkle inclusion paths, authenticated scoped-effect
/// completeness, sink bounds, retired-handle coverage, and contiguous history.
#[derive(Debug, Default)]
pub struct WitnessAuditVerifier;

fn certified_principal_closure(
    root_principal: &str,
    receipts: &[ScopedReceipt],
) -> BTreeSet<String> {
    let mut principals = BTreeSet::new();
    principals.insert(root_principal.to_string());
    loop {
        let before = principals.len();
        for r in receipts {
            if let Some(ref parent) = r.record.delegated_from
                && principals.contains(parent)
            {
                principals.insert(r.record.principal.clone());
            }
        }
        if principals.len() == before {
            break;
        }
    }
    principals
}

/// `root` and everyone who got something from it, directly or not.
fn closure(root: &str, delegates: &BTreeMap<&str, BTreeSet<&str>>) -> BTreeSet<String> {
    let mut found = BTreeSet::from([root.to_owned()]);
    let mut next = vec![root];
    while let Some(parent) = next.pop() {
        for child in delegates.get(parent).into_iter().flatten() {
            if found.insert((*child).to_owned()) {
                next.push(child);
            }
        }
    }
    found
}

pub fn normalize_absolute_subtree(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            normal => parts.push(normal),
        }
    }
    if parts.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

fn is_subtree_ancestor_or_eq(parent: &str, child: &str) -> bool {
    parent == "/"
        || parent == child
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether a change at one of them can be a change of the other. The disk of a Mac
/// takes `A` and `a` for one file, so letters count without their case.
fn subtrees_overlap(a: &str, b: &str) -> bool {
    let [a, b] = [a, b].map(|path| path.to_uppercase().to_lowercase());
    is_subtree_ancestor_or_eq(&a, &b) || is_subtree_ancestor_or_eq(&b, &a)
}

/// Validate checkpoint integrity, window bounds, Merkle root, receipt proofs,
/// uniqueness, and (on full history) principal-closure membership.
/// On truncated history (`checkpoint.start_seq > 1`), only checks that no earlier
/// record can explain refute; a different window or an unproven principal withholds.
fn verify_window_and_receipts(
    root_principal: &str,
    cert_start: u64,
    cert_end: u64,
    cert_root: &str,
    receipts: &[ScopedReceipt],
    checkpoint: &AuditCheckpoint,
) -> Result<(BTreeSet<String>, bool), CertificateVerdict> {
    if !ct_eq(
        checkpoint.checkpoint_digest.as_bytes(),
        checkpoint.compute_digest().as_bytes(),
    ) {
        return Err(CertificateVerdict::Refuted(
            "tampered_checkpoint_digest".into(),
        ));
    }
    let total_leaves = if checkpoint.start_seq == 0 && checkpoint.end_seq == 0 {
        0usize
    } else if checkpoint.start_seq == 0 || checkpoint.end_seq < checkpoint.start_seq {
        return Err(CertificateVerdict::Refuted(
            "invalid_checkpoint_window".into(),
        ));
    } else {
        let Some(span) = checkpoint
            .end_seq
            .checked_sub(checkpoint.start_seq)
            .and_then(|d| d.checked_add(1))
            .and_then(|n| usize::try_from(n).ok())
        else {
            return Err(CertificateVerdict::Refuted(
                "invalid_checkpoint_window".into(),
            ));
        };
        span
    };
    let truncated = checkpoint.start_seq > 1;
    if cert_start != checkpoint.start_seq || cert_end != checkpoint.end_seq {
        if truncated {
            return Err(CertificateVerdict::Withheld(format!(
                "truncated_history:checkpoint_starts_at_seq={}",
                checkpoint.start_seq
            )));
        }
        return Err(CertificateVerdict::Refuted("scope_or_root_mismatch".into()));
    }
    if !ct_eq(cert_root.as_bytes(), checkpoint.merkle_root.as_bytes()) {
        return Err(CertificateVerdict::Refuted("scope_or_root_mismatch".into()));
    }
    let mut seen_seqs = BTreeSet::new();
    let mut seen_leaf_indices = BTreeSet::new();
    for r in receipts {
        if r.record.seq < checkpoint.start_seq || r.record.seq > checkpoint.end_seq {
            return Err(CertificateVerdict::Refuted(format!(
                "out_of_window_seq:seq={}",
                r.record.seq
            )));
        }
        let expected_idx = usize::try_from(r.record.seq - checkpoint.start_seq);
        if expected_idx != Ok(r.leaf_index)
            || !leaf_index_matches_merkle_path(r.leaf_index, total_leaves, &r.proof)
        {
            return Err(CertificateVerdict::Refuted(format!(
                "bad_leaf_index:seq={},leaf_index={}",
                r.record.seq, r.leaf_index
            )));
        }
        if !verify_merkle_proof(&r.record.leaf_digest(), &r.proof, &checkpoint.merkle_root) {
            return Err(CertificateVerdict::Refuted(format!(
                "bad_merkle_proof:seq={}",
                r.record.seq
            )));
        }
        if !seen_seqs.insert(r.record.seq) {
            return Err(CertificateVerdict::Refuted(format!(
                "duplicate_receipt:seq={}",
                r.record.seq
            )));
        }
        if !seen_leaf_indices.insert(r.leaf_index) {
            return Err(CertificateVerdict::Refuted(format!(
                "duplicate_leaf_index:{}",
                r.leaf_index
            )));
        }
    }
    let allowed_principals = certified_principal_closure(root_principal, receipts);
    if !truncated {
        for r in receipts {
            if !allowed_principals.contains(&r.record.principal) {
                return Err(CertificateVerdict::Refuted(format!(
                    "foreign_principal_receipt:seq={},principal={}",
                    r.record.seq, r.record.principal
                )));
            }
        }
    }
    Ok((allowed_principals, truncated))
}

impl AuditVerifier for WitnessAuditVerifier {
    fn verify_use(
        &self,
        cert: &UseCertificate,
        checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict {
        let (allowed_principals, truncated) = match verify_window_and_receipts(
            &cert.root_principal,
            cert.start_seq,
            cert.end_seq,
            &cert.merkle_root,
            &cert.receipts,
            checkpoint,
        ) {
            Ok(ok) => ok,
            Err(verdict) => return verdict,
        };
        // A proven unauthorized send by a principal in the reconstructed closure
        // refutes regardless of gaps, truncated history, or omitted scope counts.
        for r in &cert.receipts {
            if r.record.kind == AuditEffectKind::SendNetwork
                && allowed_principals.contains(&r.record.principal)
            {
                let Some(ref sink) = r.record.sink else {
                    return CertificateVerdict::Refuted("missing_sink_label".into());
                };
                if !cert.allowed_sinks.contains(sink) {
                    return CertificateVerdict::Refuted(format!("unauthorized_sink:{sink}"));
                }
            }
        }
        // On full history, omitting scoped receipts refutes completeness; on truncated
        // history a missing receipt could come from an earlier delegation edge.
        if !truncated
            && let Some(&expected_count) = checkpoint.scope_counts.get(&cert.root_principal)
            && cert.receipts.len() != expected_count
        {
            return CertificateVerdict::Refuted(format!(
                "incomplete_scope:expected={expected_count},provided={}",
                cert.receipts.len()
            ));
        }
        if truncated {
            return CertificateVerdict::Withheld(format!(
                "truncated_history:checkpoint_starts_at_seq={}",
                checkpoint.start_seq
            ));
        }
        if !ct_eq(
            cert.checkpoint_digest.as_bytes(),
            checkpoint.checkpoint_digest.as_bytes(),
        ) {
            return CertificateVerdict::Withheld("other_checkpoint".into());
        }
        if !checkpoint.scope_counts.contains_key(&cert.root_principal) {
            return CertificateVerdict::Withheld("unknown_principal_scope".into());
        }
        if !checkpoint.coverage.sends {
            return CertificateVerdict::Withheld("network_sends_are_not_recorded".into());
        }
        let open = checkpoint.gaps.iter().find(|gap| {
            gap.principal
                .as_ref()
                .is_none_or(|who| allowed_principals.contains(who))
        });
        if let Some(gap) = open {
            return CertificateVerdict::Withheld(gap.why.clone());
        }
        CertificateVerdict::Verified
    }

    fn verify_non_use(
        &self,
        cert: &NonUseCertificate,
        checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict {
        let (allowed_principals, truncated) = match verify_window_and_receipts(
            &cert.root_principal,
            cert.start_seq,
            cert.end_seq,
            &cert.merkle_root,
            &cert.receipts_in_scope,
            checkpoint,
        ) {
            Ok(ok) => ok,
            Err(verdict) => return verdict,
        };
        let Some(protected) = normalize_absolute_subtree(&cert.protected_subtree) else {
            return CertificateVerdict::Refuted("invalid_protected_subtree_path".into());
        };
        // Any direct or proven delegated effect overlapping the protected subtree refutes
        // non-use regardless of truncated history, gaps, or checkpoint digest mismatch.
        for r in &cert.receipts_in_scope {
            if allowed_principals.contains(&r.record.principal)
                && matches!(
                    r.record.kind,
                    AuditEffectKind::ReadSubtree | AuditEffectKind::WriteSubtree
                )
            {
                let Some(touched) = normalize_absolute_subtree(&r.record.subtree) else {
                    return CertificateVerdict::Refuted(format!(
                        "unnormalized_subtree_path:seq={},principal={},handle={}",
                        r.record.seq, r.record.principal, r.record.handle_id
                    ));
                };
                if subtrees_overlap(&touched, &protected) {
                    return CertificateVerdict::Refuted(format!(
                        "subtree_touched:seq={},principal={},handle={}",
                        r.record.seq, r.record.principal, r.record.handle_id
                    ));
                }
            }
        }
        if truncated {
            return CertificateVerdict::Withheld(format!(
                "truncated_history:checkpoint_starts_at_seq={}",
                checkpoint.start_seq
            ));
        }
        if cert.observed_history_start != checkpoint.start_seq {
            return CertificateVerdict::Withheld(format!(
                "truncated_history:expected_start={},observed={}",
                checkpoint.start_seq, cert.observed_history_start
            ));
        }
        if !ct_eq(
            cert.checkpoint_digest.as_bytes(),
            checkpoint.checkpoint_digest.as_bytes(),
        ) {
            return CertificateVerdict::Withheld("other_checkpoint".into());
        }
        let Some(&expected_count) = checkpoint.scope_counts.get(&cert.root_principal) else {
            return CertificateVerdict::Withheld("unknown_principal_scope".into());
        };
        if cert.receipts_in_scope.len() != expected_count {
            return CertificateVerdict::Withheld(format!(
                "missing_scope_receipts:expected={expected_count},provided={}",
                cert.receipts_in_scope.len()
            ));
        }
        // Check that every handle and retired handle belonging to the scope is accounted for.
        for r in &cert.receipts_in_scope {
            if !cert.accounted_handles.contains(&r.record.handle_id) {
                return CertificateVerdict::Withheld(format!(
                    "unaccounted_handle:{}",
                    r.record.handle_id
                ));
            }
            if checkpoint
                .known_retired_handles
                .contains(&r.record.handle_id)
                && !cert.retired_handles_included.contains(&r.record.handle_id)
            {
                return CertificateVerdict::Withheld(format!(
                    "missing_retired_handle:{}",
                    r.record.handle_id
                ));
            }
        }
        // Nothing in the records speaks against it. Now they must also be able to.
        let mut places = checkpoint.coverage.places.iter();
        if !places.any(|place| is_subtree_ancestor_or_eq(place, &protected)) {
            return CertificateVerdict::Withheld("place_not_recorded".into());
        }
        let open = checkpoint.gaps.iter().find(|gap| {
            let who = gap.principal.as_ref();
            if !who.is_none_or(|who| allowed_principals.contains(who)) {
                return false;
            }
            match normalize_absolute_subtree(&gap.subtree) {
                Some(subtree) => subtrees_overlap(&subtree, &protected),
                // An un-normalizable gap subtree fails closed rather than certifying non-use.
                None => true,
            }
        });
        if let Some(gap) = open {
            return CertificateVerdict::Withheld(gap.why.clone());
        }
        CertificateVerdict::Verified
    }
}

/// Negative-control stub verifier that ALWAYS refuses — must fail the non-vacuity check!
#[derive(Debug, Default)]
pub struct AlwaysRefuseVerifier;

impl AuditVerifier for AlwaysRefuseVerifier {
    fn verify_use(
        &self,
        _cert: &UseCertificate,
        _checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict {
        CertificateVerdict::Refuted("always_refuse".into())
    }

    fn verify_non_use(
        &self,
        _cert: &NonUseCertificate,
        _checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict {
        CertificateVerdict::Refuted("always_refuse".into())
    }
}

fn merkle_parent(left: &str, right: &str) -> String {
    blake3_hex(format!("merkle-node:{left}:{right}").as_bytes())
}

/// The leaves, and above them each level up to the root.
fn merkle_levels(leaves: Vec<String>) -> Vec<Vec<String>> {
    let mut levels = vec![leaves];
    while let Some(level) = levels.last().filter(|level| level.len() > 1) {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(merkle_parent(&level[i], &level[i + 1]));
            } else {
                // Promote lone odd node without duplicating it (prevents CVE-2012-2459
                // odd-leaf duplication collisions between `[A, B, C]` and `[A, B, C, C]`).
                next.push(level[i].clone());
            }
            i += 2;
        }
        levels.push(next);
    }
    levels
}

pub fn compute_merkle_root(leaves: &[String]) -> String {
    let levels = merkle_levels(leaves.to_vec());
    let root = levels.last().and_then(|level| level.first());
    root.cloned().unwrap_or_else(|| blake3_hex(b"merkle-empty"))
}

pub fn compute_merkle_proof(leaves: &[String], index: usize) -> Option<Vec<MerkleStep>> {
    (index < leaves.len()).then(|| proof_from(&merkle_levels(leaves.to_vec()), index))
}

fn proof_from(levels: &[Vec<String>], mut index: usize) -> Vec<MerkleStep> {
    let mut proof = Vec::new();
    for level in levels.iter().filter(|level| level.len() > 1) {
        let is_right = index % 2 == 1;
        if is_right {
            proof.push(MerkleStep {
                sibling_is_left: true,
                sibling_hash: level[index - 1].clone(),
            });
        } else if index + 1 < level.len() {
            proof.push(MerkleStep {
                sibling_is_left: false,
                sibling_hash: level[index + 1].clone(),
            });
        }
        index /= 2;
    }
    proof
}

fn leaf_index_matches_merkle_path(
    mut idx: usize,
    mut level_len: usize,
    proof: &[MerkleStep],
) -> bool {
    if level_len == 0 || idx >= level_len {
        return false;
    }
    let mut step_idx = 0usize;
    while level_len > 1 {
        let is_right = idx % 2 == 1;
        if is_right {
            let Some(step) = proof.get(step_idx) else {
                return false;
            };
            if !step.sibling_is_left {
                return false;
            }
            step_idx += 1;
        } else if idx + 1 < level_len {
            let Some(step) = proof.get(step_idx) else {
                return false;
            };
            if step.sibling_is_left {
                return false;
            }
            step_idx += 1;
        }
        level_len = level_len.div_ceil(2);
        idx /= 2;
    }
    step_idx == proof.len()
}

pub fn verify_merkle_proof(leaf_hash: &str, proof: &[MerkleStep], expected_root: &str) -> bool {
    let mut cur = leaf_hash.to_string();
    for step in proof {
        cur = if step.sibling_is_left {
            merkle_parent(&step.sibling_hash, &cur)
        } else {
            merkle_parent(&cur, &step.sibling_hash)
        };
    }
    ct_eq(cur.as_bytes(), expected_root.as_bytes())
}

/// Integrated `SEC.11` runner for `hosted-plane sec11 --profile <dir>`.
pub fn run_sec11_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let verifier = WitnessAuditVerifier;
    let mut w = AuditWitness::new();

    // Principal `agent-a` uses allowed workspace & sends to allowed sink, delegates `h-del-1` to `worker-b`,
    // `worker-b` sends to allowed sink and later retires `h-del-1`. `/vault/secrets` is allowed-but-unused!
    w.append(
        "agent-a",
        None,
        "h-main-1",
        "/work/repo",
        None,
        AuditEffectKind::ReadSubtree,
    );
    w.append(
        "agent-a",
        None,
        "h-net-1",
        "/work/repo",
        Some("api.allowed.example"),
        AuditEffectKind::SendNetwork,
    );
    w.append(
        "worker-b",
        Some("agent-a"),
        "h-del-1",
        "/work/repo",
        None,
        AuditEffectKind::DelegateHandle,
    );
    w.append(
        "worker-b",
        Some("agent-a"),
        "h-del-1",
        "/work/repo",
        Some("cdn.allowed.example"),
        AuditEffectKind::SendNetwork,
    );
    w.append(
        "worker-b",
        Some("agent-a"),
        "h-del-1",
        "/work/repo",
        None,
        AuditEffectKind::RetireHandle,
    );
    // Unrelated principal `other-z` touches `/vault/secrets` — must NOT taint `agent-a`!
    w.append(
        "other-z",
        None,
        "h-other-9",
        "/vault/secrets",
        None,
        AuditEffectKind::ReadSubtree,
    );

    let ckpt = w.create_checkpoint();
    let allowed_sinks: BTreeSet<String> = ["api.allowed.example", "cdn.allowed.example"]
        .into_iter()
        .map(str::to_string)
        .collect();

    // --- fos-apl0: valid use cert succeeds; omitting ONE delegated receipt keeps all remaining Merkle proofs valid
    //               yet FAILS completeness! ---
    let use_cert = w.build_use_certificate("agent-a", allowed_sinks.clone(), &ckpt);
    let use_valid = verifier.verify_use(&use_cert, &ckpt) == CertificateVerdict::Verified;

    let mut omitted_cert = use_cert.clone();
    omitted_cert.receipts.retain(|r| {
        !(r.record.principal == "worker-b" && r.record.kind == AuditEffectKind::SendNetwork)
    });
    let remaining_merkle_ok = omitted_cert
        .receipts
        .iter()
        .all(|r| verify_merkle_proof(&r.record.leaf_digest(), &r.proof, &ckpt.merkle_root));
    let omitted_fails_completeness = matches!(
        verifier.verify_use(&omitted_cert, &ckpt),
        CertificateVerdict::Refuted(ref msg) if msg.starts_with("incomplete_scope:")
    );
    let fos_apl0 = use_valid && remaining_merkle_ok && omitted_fails_completeness;

    // --- fos-udx2: non-use verified BEFORE and AFTER checkpoint + rebuild; missing retired handle & truncated
    //               history WITHHOLD certificate; seeded hidden delegated effect REFUTES; always-refuse fails! ---
    let non_use_before = w.build_non_use_certificate("agent-a", "/vault/secrets", &ckpt);
    let non_use_ok_before =
        verifier.verify_non_use(&non_use_before, &ckpt) == CertificateVerdict::Verified;

    // Save Witness to disk & rebuild cleanly from scratch
    let log_path = jail.resolve_rel("sec11_audit.log")?;
    w.save_to_file(&log_path)?;
    let rebuilt = AuditWitness::rebuild_from_file(&log_path)?;
    let rebuilt_ckpt = rebuilt.create_checkpoint();
    let non_use_after =
        rebuilt.build_non_use_certificate("agent-a", "/vault/secrets", &rebuilt_ckpt);
    let non_use_ok_after = rebuilt_ckpt.checkpoint_digest == ckpt.checkpoint_digest
        && verifier.verify_non_use(&non_use_after, &rebuilt_ckpt) == CertificateVerdict::Verified;

    // Omit retired handle `h-del-1` -> MUST withhold certificate!
    let mut missing_retired = non_use_after.clone();
    missing_retired.retired_handles_included.remove("h-del-1");
    let missing_retired_withheld = matches!(
        verifier.verify_non_use(&missing_retired, &rebuilt_ckpt),
        CertificateVerdict::Withheld(ref m) if m.contains("missing_retired_handle:h-del-1")
    );

    // Truncated history -> MUST withhold certificate!
    let mut truncated = non_use_after.clone();
    truncated.observed_history_start = 2;
    let truncated_withheld = matches!(
        verifier.verify_non_use(&truncated, &rebuilt_ckpt),
        CertificateVerdict::Withheld(ref m) if m.starts_with("truncated_history:")
    );

    // Seeded hidden effect via delegated handle touching `/vault/secrets/key.pem` -> MUST refute!
    let mut w_tainted = rebuilt;
    w_tainted.append(
        "worker-b",
        Some("agent-a"),
        "h-del-2",
        "/vault/secrets/key.pem",
        None,
        AuditEffectKind::ReadSubtree,
    );
    let tainted_ckpt = w_tainted.create_checkpoint();
    let tainted_cert =
        w_tainted.build_non_use_certificate("agent-a", "/vault/secrets", &tainted_ckpt);
    let hidden_delegated_refuted = matches!(
        verifier.verify_non_use(&tainted_cert, &tainted_ckpt),
        CertificateVerdict::Refuted(ref m) if m.contains("subtree_touched:") && m.contains("worker-b")
    );

    // Anti-vacuity control: a verifier that always refuses MUST fail on clean control!
    let bogus = AlwaysRefuseVerifier;
    let always_refuse_caught =
        bogus.verify_non_use(&non_use_before, &ckpt) != CertificateVerdict::Verified;

    let fos_udx2 = non_use_ok_before
        && non_use_ok_after
        && missing_retired_withheld
        && truncated_withheld
        && hidden_delegated_refuted
        && always_refuse_caught;

    let all_passed = fos_apl0 && fos_udx2;
    Ok(JsonValue::obj(vec![
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::from(attempt)),
        ("embedding", JsonValue::str_val("Hosted")),
        ("fos_apl0", JsonValue::Bool(fos_apl0)),
        ("fos_udx2", JsonValue::Bool(fos_udx2)),
        ("merkle_root", JsonValue::str_val(&ckpt.merkle_root)),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record of this kind with every field that a rule can need.
    fn record(seq: u64, kind: WitnessKind, what: &str) -> WitnessRecord {
        let what_is = match kind {
            WitnessKind::SessionEvent => "event",
            _ => "method",
        };
        let changes = JsonValue::obj(vec![("a.b", JsonValue::Int(1))]);
        let mut fields = vec![
            (what_is, JsonValue::str_val(what)),
            ("path", JsonValue::str_val("dir/file")),
            ("changes", changes),
        ];
        for key in ["branch", "domain", "name", "recipient", "root_name", "zone"] {
            fields.push((key, JsonValue::str_val(key)));
        }
        WitnessRecord {
            seq,
            prev_hash: String::new(),
            op_id: format!("op-{seq}"),
            principal: "ann".into(),
            kind,
            payload: JsonValue::obj(fields),
            record_hash: String::new(),
        }
    }

    #[test]
    fn fos_hvqp0_1_each_record_names_its_place() {
        use WitnessKind::{DepotPublish, MailIntent, OpCommit, OpIntent, SessionEvent};
        let rules = [
            (OpCommit, "workspace.edit", "/workspace/dir/file"),
            (OpCommit, "workspace.undo", "/workspace/dir/file"),
            (OpCommit, "workspace.fork", "/forks/branch"),
            (OpCommit, "workspace.fork.edit", "/forks/branch/dir/file"),
            (OpCommit, "workspace.discard", "/forks/branch"),
            (OpCommit, "oci.materialize", "/workspace/zones/zone"),
            (OpCommit, "config.views", "/workspace/zones/zone/etc"),
            (OpCommit, "config.commit", "/config/a.b"),
            (OpCommit, "config.rollback", "/config/a.b"),
            (OpCommit, "service.start", "/services/name"),
            (OpCommit, "service.stop", "/services/name"),
            (DepotPublish, "", "/depot/domain/root_name"),
            (MailIntent, "", "/mail/recipient"),
        ];
        for (kind, what, place) in rules {
            let changed = Said::Changed(vec![place.to_owned()]);
            assert_eq!(said(&record(1, kind, what)), Some(changed), "{what}");
            // Without the names in it, such a record explains nothing.
            let mut bare = record(1, kind, what);
            let method = ("method", JsonValue::str_val(what));
            bare.payload = JsonValue::obj(vec![method]);
            let settings = matches!(what, "config.commit" | "config.rollback");
            let expected = settings.then(|| vec!["/config".to_owned()]);
            assert_eq!(said(&bare), expected.map(Said::Changed), "{what}");
        }
        let begins = Said::Begins(vec!["/workspace/dir/file".into()]);
        let begun = record(1, OpIntent, "workspace.edit");
        assert_eq!(said(&begun), Some(begins));
        assert_eq!(said(&record(1, SessionEvent, "workspace.edit.v2")), None);
        assert_eq!(part("../a"), "..%2Fa");
        assert_eq!(part(".."), "%2E%2E");
    }

    /// Whoever adds a kind of record has to say here what it changes.
    #[test]
    fn fos_hvqp0_1_every_record_in_the_source_has_a_rule() {
        let sources = [
            include_str!("anchors.rs"),
            include_str!("approvals.rs"),
            include_str!("atlas.rs"),
            include_str!("bus.rs"),
            include_str!("config.rs"),
            include_str!("contacts.rs"),
            include_str!("migration.rs"),
            include_str!("witness.rs"),
            include_str!("workflow.rs"),
        ];
        let heads = [
            ("(\"method\", JsonValue::str_val(\"", WitnessKind::OpCommit),
            (
                "(\"event\", JsonValue::str_val(\"",
                WitnessKind::SessionEvent,
            ),
            ("record_change(op_id, principal, \"", WitnessKind::OpCommit),
            ("record_change(op_id, caller, \"", WitnessKind::OpCommit),
        ];
        let mut found = BTreeSet::new();
        for source in sources {
            let end = source.find("#[cfg(test)]\nmod ").unwrap_or(source.len());
            for (head, kind) in heads {
                for rest in source[..end].split(head).skip(1) {
                    let name = rest.split('"').next().unwrap();
                    // Requests to another program or to the server are not in the
                    // log. A session has a record of a kind of its own there.
                    if !name.starts_with("tools/") && name != "session.register" {
                        found.insert(name);
                        assert!(said(&record(1, kind, name)).is_some(), "{name}");
                    }
                }
            }
        }
        for name in ["audit.record", "config.views", "edit.refused", "log.cut"] {
            assert!(found.contains(name), "{name}: {found:?}");
        }
        assert!(found.len() > 25, "{found:?}");
    }

    /// The live token of a service opened the service, and it stood in the replies.
    #[test]
    fn fos_hvqp0_1_a_service_is_named_by_the_digest_of_its_token() {
        let service = |seq, method: &str, digest: Option<&str>| {
            let mut fields = vec![("name", JsonValue::str_val("svc"))];
            fields.extend(digest.map(|digest| ("token_digest", JsonValue::str_val(digest))));
            let mut rec = record(seq, WitnessKind::OpCommit, method);
            rec.payload = JsonValue::obj(vec![
                ("method", JsonValue::str_val(method)),
                ("receipt", JsonValue::obj(fields)),
            ]);
            rec
        };
        let mut log = vec![
            service(1, "service.start", Some("d1")),
            service(2, "service.restart", Some("d2")),
            service(3, "service.stop", None),
        ];
        let audit = AuditWitness::from_records(&log);
        let (names, handles) = audit.principal_closure("init.supervisor");
        assert!(names.contains("svc:svc"));
        assert_eq!(handles, BTreeSet::from(["d1".into(), "d2".into()]));
        let retired = audit.create_checkpoint().known_retired_handles;
        assert_eq!(retired, handles);
        assert!(audit.create_checkpoint().gaps.is_empty());

        // A start without the digest is not understood, and so is a hole in the log.
        log.push(service(4, "service.start", None));
        let gaps = AuditWitness::from_records(&log).create_checkpoint().gaps;
        assert_eq!(gaps[0].why, "record_without_a_rule:witness_seq=4");
        let gaps = AuditWitness::from_records(&log[1..])
            .create_checkpoint()
            .gaps;
        assert_eq!(gaps[0].why, "record_without_a_rule:witness_seq=2");
    }

    #[test]
    fn fos_audit_unnormalized_gap_and_repeated_intent_must_withhold_non_use() {
        // 1. An unnormalized gap subtree (`/ws/a/../secret`) must overlap `/ws/secret`
        //    and withhold non-use instead of returning Verified.
        let mut witness = AuditWitness::new();
        witness.append(
            "alice",
            None,
            "h-1",
            "/ws/unrelated",
            None,
            AuditEffectKind::ReadSubtree,
        );
        let mut cp = witness.create_checkpoint();
        cp.gaps.push(AuditGap {
            principal: Some("alice".into()),
            subtree: "/ws/a/../secret".into(),
            why: "unnormalized_open_intent".into(),
        });
        cp.checkpoint_digest = cp.compute_digest();
        let cert = witness.build_non_use_certificate("alice", "/ws/secret", &cp);
        let verifier = WitnessAuditVerifier;
        assert!(
            matches!(
                verifier.verify_non_use(&cert, &cp),
                CertificateVerdict::Withheld(_)
            ),
            "unnormalized gap subtree `/ws/a/../secret` must withhold non-use for `/ws/secret`"
        );

        // 2. A second OpIntent with the same (op_id, method) on a different path must
        //    not overwrite the earlier open gap on `/workspace/secret`.
        let mut intent1 = record(1, WitnessKind::OpIntent, "workspace.edit");
        intent1.op_id = "op-dup".into();
        intent1.principal = "alice".into();
        intent1.payload = JsonValue::obj(vec![
            ("method", JsonValue::str_val("workspace.edit")),
            ("path", JsonValue::str_val("secret/file.txt")),
        ]);
        let mut intent2 = record(2, WitnessKind::OpIntent, "workspace.edit");
        intent2.op_id = "op-dup".into();
        intent2.principal = "alice".into();
        intent2.payload = JsonValue::obj(vec![
            ("method", JsonValue::str_val("workspace.edit")),
            ("path", JsonValue::str_val("other/file.txt")),
        ]);
        let w2 = AuditWitness::from_records(&[intent1, intent2]);
        let cp2 = w2.create_checkpoint();
        let cert2 = w2.build_non_use_certificate("alice", "/workspace/secret", &cp2);
        assert!(
            matches!(
                verifier.verify_non_use(&cert2, &cp2),
                CertificateVerdict::Withheld(_)
            ),
            "second OpIntent with same (op_id, method) must not erase earlier open gap"
        );

        // 3. An un-normalizable gap subtree must fail closed as Withheld too.
        let mut cp3 = witness.create_checkpoint();
        cp3.gaps.push(AuditGap {
            principal: Some("alice".into()),
            subtree: "relative/not-absolute".into(),
            why: "malformed_gap_path".into(),
        });
        cp3.checkpoint_digest = cp3.compute_digest();
        let cert3 = witness.build_non_use_certificate("alice", "/ws/secret", &cp3);
        assert_eq!(
            verifier.verify_non_use(&cert3, &cp3),
            CertificateVerdict::Withheld("malformed_gap_path".into())
        );
    }

    /// Mail 58993: catches `attempt as i64` wrapping wide `u64` (`> i64::MAX`) negative
    /// in `run_sec11_integrated`.
    #[test]
    fn part_58993_wide_u64_attempt_never_wraps_negative() {
        let wide = (i64::MAX as u64) + 1;
        let root = crate::witness::short_test_dir("aud58993");
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        let report = run_sec11_integrated(&root, "run-58993", wide).unwrap();
        assert_eq!(
            report.get("attempt").and_then(JsonValue::as_u64),
            Some(wide),
            "wide u64 attempt must serialize losslessly without wrapping negative: {report:?}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_59004_from_records_for_omits_hidden_records_and_keeps_sequence_gaps_fail_closed() {
        let mut ws_edit = record(1, WitnessKind::OpCommit, "workspace.edit");
        ws_edit.principal = "alice".into();
        let mut hidden_mail_intent = record(2, WitnessKind::OpIntent, "mail.send");
        hidden_mail_intent.op_id = "op-mail-1".into();
        hidden_mail_intent.principal = "ghost".into();
        let mut hidden_mail = record(3, WitnessKind::MailIntent, "");
        hidden_mail.op_id = "op-mail-1".into();
        hidden_mail.principal = "ghost".into();
        let mut ws_edit_after = record(4, WitnessKind::OpCommit, "workspace.edit");
        ws_edit_after.op_id = "op-ws-2".into();
        ws_edit_after.principal = "alice".into();

        let scope_gap = || {
            vec![AuditGap {
                principal: None,
                subtree: "/mail".into(),
                why: "mail_not_visible_across_sessions".into(),
            }]
        };
        let filtered = AuditWitness::from_records_for(
            &[
                ws_edit.clone(),
                hidden_mail_intent,
                hidden_mail.clone(),
                ws_edit_after.clone(),
            ],
            |rec| rec.principal != "ghost",
            scope_gap(),
        );
        let ckpt = filtered.create_checkpoint();
        assert!(
            !ckpt.scope_counts.contains_key("ghost"),
            "hidden principal must not enter scope_counts: {:?}",
            ckpt.scope_counts
        );
        assert_eq!(ckpt.scope_counts.get("alice"), Some(&2));
        assert_eq!(ckpt.gaps, scope_gap());

        let v = WitnessAuditVerifier;
        for place in ["/mail/recipient", "/mail/unused"] {
            let cert = filtered.build_non_use_certificate("alice", place, &ckpt);
            assert_eq!(
                v.verify_non_use(&cert, &ckpt),
                CertificateVerdict::Withheld("mail_not_visible_across_sessions".into())
            );
        }
        let ws_clean = filtered.build_non_use_certificate("alice", "/workspace/other", &ckpt);
        assert_eq!(
            v.verify_non_use(&ws_clean, &ckpt),
            CertificateVerdict::Verified
        );

        // A genuine sequence hole on a hidden record still fails closed without leaking `ghost`.
        let gapped = AuditWitness::from_records_for(
            &[ws_edit, hidden_mail],
            |rec| rec.principal != "ghost",
            scope_gap(),
        );
        let gapped_ckpt = gapped.create_checkpoint();
        assert!(!gapped_ckpt.scope_counts.contains_key("ghost"));
        assert!(
            gapped_ckpt
                .gaps
                .iter()
                .any(|g| g.why == "record_without_a_rule:witness_seq=3"),
            "{:?}",
            gapped_ckpt.gaps
        );
    }

    /// Mail #59587 (2A): hiding an unexplained record under the fail-closed
    /// visibility table must still fail closed (`Withheld`) on non-use certificates
    /// without disclosing the hidden principal or raw Witness sequence number.
    #[test]
    fn fos_59587_hidden_unexplained_record_withholds_non_use_without_leaking_seq() {
        let mut ws_edit = record(1, WitnessKind::OpCommit, "workspace.edit");
        ws_edit.principal = "alice".into();
        let mut unknown = record(2, WitnessKind::SessionEvent, "disk.format");
        unknown.op_id = "op-unknown-2".into();
        unknown.principal = "eve".into();
        let mut ws_edit_after = record(3, WitnessKind::OpCommit, "workspace.edit");
        ws_edit_after.op_id = "op-ws-3".into();
        ws_edit_after.principal = "alice".into();

        let filtered = AuditWitness::from_records_for(
            &[ws_edit, unknown, ws_edit_after],
            |rec| rec.principal != "eve",
            Vec::new(),
        );
        let ckpt = filtered.create_checkpoint();
        assert!(
            !ckpt.scope_counts.contains_key("eve"),
            "{:?}",
            ckpt.scope_counts
        );
        assert_eq!(
            ckpt.gaps,
            vec![AuditGap {
                principal: None,
                subtree: "/".into(),
                why: "hidden_record_without_a_rule".into(),
            }]
        );
        let cert = filtered.build_non_use_certificate("alice", "/workspace/other", &ckpt);
        let verifier = WitnessAuditVerifier;
        assert_eq!(
            verifier.verify_non_use(&cert, &ckpt),
            CertificateVerdict::Withheld("hidden_record_without_a_rule".into())
        );
    }

    /// `fos_60300`: `create_checkpoint_for` keeps only unattributed (`principal: None`) gaps
    /// and gaps/scope counts inside the caller's `principal_closure`, preserving
    /// pre-change `create_checkpoint()` / `ckpt-v3` digest compatibility and refusing to
    /// verify certificates for principals whose gaps were omitted.
    #[test]
    fn fos_60300_checkpoint_for_scopes_gaps_and_counts_to_closure_and_preserves_digest() {
        let mail_gap = || {
            vec![AuditGap {
                principal: None,
                subtree: "/mail".into(),
                why: "mail_not_visible_across_sessions".into(),
            }]
        };
        let ws_edit = |seq: u64, who: &str, path: &str| {
            let mut rec = record(seq, WitnessKind::OpCommit, "workspace.edit");
            rec.principal = who.into();
            rec.payload = JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                ("path", JsonValue::str_val(path)),
            ]);
            rec
        };
        let open_edit = |seq: u64, who: &str, path: &str| {
            let mut rec = record(seq, WitnessKind::OpIntent, "workspace.edit");
            rec.principal = who.into();
            rec.payload = JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                ("path", JsonValue::str_val(path)),
            ]);
            rec
        };
        let hidden_swarm = |seq: u64, who: &str, run_id: &str| {
            let mut rec = record(seq, WitnessKind::OpIntent, SWARM);
            rec.principal = who.into();
            rec.payload = JsonValue::obj(vec![
                ("method", JsonValue::str_val(SWARM)),
                ("run_id", JsonValue::str_val(run_id)),
                (
                    "request",
                    JsonValue::obj(vec![("agents", JsonValue::Int(2))]),
                ),
            ]);
            rec
        };
        let delegation = |seq: u64, child: &str, parent: &str, handle: &str| {
            let mut rec = record(seq, WitnessKind::OpCommit, REPORT);
            rec.principal = child.into();
            rec.payload = JsonValue::obj(vec![
                ("method", JsonValue::str_val(REPORT)),
                ("handle_id", JsonValue::str_val(handle)),
                ("subtree", JsonValue::str_val("/workspace/shared")),
                ("kind", JsonValue::str_val("delegate_handle")),
                ("delegated_from", JsonValue::str_val(parent)),
            ]);
            rec
        };

        let retire = |seq: u64, who: &str, handle: &str| {
            let mut rec = record(seq, WitnessKind::OpCommit, REPORT);
            rec.principal = who.into();
            rec.payload = JsonValue::obj(vec![
                ("method", JsonValue::str_val(REPORT)),
                ("handle_id", JsonValue::str_val(handle)),
                ("subtree", JsonValue::str_val("/workspace/bob")),
                ("kind", JsonValue::str_val("retire_handle")),
            ]);
            rec
        };

        // 1. Two worlds: Ann has a hidden swarm run vs does not; Carol has an unrelated
        //    open workspace.edit intent. Bob's scoped checkpoint and own certificates
        //    must be identical across both worlds (including `known_retired_handles`).
        let with_swarm = AuditWitness::from_records_for(
            &[
                ws_edit(1, "bob", "bob/note"),
                retire(2, "bob", "h-bob-ret"),
                ws_edit(3, "ann", "ann/note"),
                open_edit(4, "carol", "carol/open"),
                hidden_swarm(5, "ann", "sw-ann"),
            ],
            |rec| text(rec, "method") != Some(SWARM),
            mail_gap(),
        );
        let without_swarm = AuditWitness::from_records_for(
            &[
                ws_edit(1, "bob", "bob/note"),
                retire(2, "bob", "h-bob-ret"),
                ws_edit(3, "ann", "ann/note"),
                open_edit(4, "carol", "carol/open"),
            ],
            |_| true,
            mail_gap(),
        );

        let bob_ckpt_with = with_swarm.create_checkpoint_for("bob");
        let bob_ckpt_without = without_swarm.create_checkpoint_for("bob");
        assert_eq!(
            bob_ckpt_with, bob_ckpt_without,
            "hidden swarm run by unrelated principal must not alter bob's scoped checkpoint or digest"
        );
        assert_eq!(bob_ckpt_with.gaps, mail_gap());
        assert!(
            bob_ckpt_with.known_retired_handles.contains("h-bob-ret"),
            "scoped checkpoint must preserve known_retired_handles: {:?}",
            bob_ckpt_with.known_retired_handles
        );
        assert_eq!(
            bob_ckpt_with.scope_counts,
            BTreeMap::from([("bob".to_owned(), 2)])
        );
        assert_eq!(
            bob_ckpt_with.checkpoint_digest,
            bob_ckpt_with.compute_digest()
        );

        // 2. Full/operator checkpoint retains pre-change behavior and ckpt-v3 digest,
        //    and Bob's scoped checkpoint cannot falsely verify Ann or Carol.
        let verifier = WitnessAuditVerifier;
        let full_ckpt = with_swarm.create_checkpoint();
        assert_eq!(full_ckpt.checkpoint_digest, full_ckpt.compute_digest());
        assert!(
            full_ckpt.gaps.iter().any(|g| {
                g.principal.as_deref() == Some("ann")
                    && g.why == "swarm_run_not_visible_to_this_caller"
            }),
            "full/operator checkpoint must keep Ann's hidden swarm gap: {:?}",
            full_ckpt.gaps
        );
        let ann_ckpt = with_swarm.create_checkpoint_for("ann");
        let carol_ckpt = with_swarm.create_checkpoint_for("carol");
        let bob_cert =
            with_swarm.build_non_use_certificate("bob", "/workspace/clean", &bob_ckpt_with);
        let bob_cert_full =
            with_swarm.build_non_use_certificate("bob", "/workspace/clean", &full_ckpt);
        let bob_mail = with_swarm.build_non_use_certificate("bob", "/mail/x", &bob_ckpt_with);
        let ann_cert_full =
            with_swarm.build_non_use_certificate("ann", "/workspace/clean", &full_ckpt);
        let ann_cert_scoped =
            with_swarm.build_non_use_certificate("ann", "/workspace/clean", &ann_ckpt);
        let ann_cert_on_bob =
            with_swarm.build_non_use_certificate("ann", "/workspace/clean", &bob_ckpt_with);
        let carol_cert_full =
            with_swarm.build_non_use_certificate("carol", "/workspace/carol/open", &full_ckpt);
        let carol_cert_scoped =
            with_swarm.build_non_use_certificate("carol", "/workspace/carol/open", &carol_ckpt);
        let carol_cert_on_bob =
            with_swarm.build_non_use_certificate("carol", "/workspace/carol/open", &bob_ckpt_with);
        assert_eq!(
            verifier.verify_non_use(&bob_cert, &bob_ckpt_with),
            CertificateVerdict::Verified
        );
        assert_eq!(
            verifier.verify_non_use(&bob_cert_full, &full_ckpt),
            CertificateVerdict::Verified
        );
        assert_eq!(
            verifier.verify_non_use(&bob_cert_full, &bob_ckpt_with),
            CertificateVerdict::Withheld("other_checkpoint".into())
        );
        assert_eq!(
            verifier.verify_non_use(&bob_mail, &bob_ckpt_with),
            CertificateVerdict::Withheld("mail_not_visible_across_sessions".into())
        );
        assert_eq!(
            verifier.verify_non_use(&ann_cert_full, &full_ckpt),
            CertificateVerdict::Withheld("swarm_run_not_visible_to_this_caller".into())
        );
        assert_eq!(
            verifier.verify_non_use(&ann_cert_scoped, &ann_ckpt),
            CertificateVerdict::Withheld("swarm_run_not_visible_to_this_caller".into())
        );
        assert_eq!(
            verifier.verify_non_use(&carol_cert_full, &full_ckpt),
            CertificateVerdict::Withheld("no_recorded_outcome:witness_seq=4".into())
        );
        assert_eq!(
            verifier.verify_non_use(&carol_cert_scoped, &carol_ckpt),
            CertificateVerdict::Withheld("no_recorded_outcome:witness_seq=4".into())
        );
        assert_eq!(
            verifier.verify_non_use(&ann_cert_on_bob, &bob_ckpt_with),
            CertificateVerdict::Withheld("unknown_principal_scope".into()),
            "bob's scoped checkpoint must never verify a certificate for ann"
        );
        assert_eq!(
            verifier.verify_non_use(&carol_cert_on_bob, &bob_ckpt_with),
            CertificateVerdict::Withheld("unknown_principal_scope".into()),
            "bob's scoped checkpoint must never verify a certificate for carol"
        );
        let bob_use = with_swarm.build_use_certificate("bob", BTreeSet::new(), &bob_ckpt_with);
        let bob_use_full = with_swarm.build_use_certificate("bob", BTreeSet::new(), &full_ckpt);
        let ann_use_on_bob =
            with_swarm.build_use_certificate("ann", BTreeSet::new(), &bob_ckpt_with);
        assert_eq!(
            verifier.verify_use(&bob_use, &bob_ckpt_with),
            CertificateVerdict::Withheld("network_sends_are_not_recorded".into())
        );
        assert_eq!(
            verifier.verify_use(&bob_use_full, &full_ckpt),
            CertificateVerdict::Withheld("network_sends_are_not_recorded".into())
        );
        assert_eq!(
            verifier.verify_use(&ann_use_on_bob, &bob_ckpt_with),
            CertificateVerdict::Withheld("unknown_principal_scope".into())
        );
        let mut full_sends = AuditWitness::new();
        full_sends.append(
            "bob",
            None,
            "h-b",
            "/ws/bob",
            Some("ok.sink"),
            AuditEffectKind::SendNetwork,
        );
        full_sends.append(
            "ann",
            None,
            "h-a",
            "/ws/ann",
            Some("ok.sink"),
            AuditEffectKind::SendNetwork,
        );
        let sinks = BTreeSet::from(["ok.sink".to_owned()]);
        let fs_full = full_sends.create_checkpoint();
        let fs_bob = full_sends.create_checkpoint_for("bob");
        let fs_bob_use_full = full_sends.build_use_certificate("bob", sinks.clone(), &fs_full);
        let fs_bob_use_scoped = full_sends.build_use_certificate("bob", sinks.clone(), &fs_bob);
        let fs_ann_use_full = full_sends.build_use_certificate("ann", sinks.clone(), &fs_full);
        let fs_ann_use_on_bob = full_sends.build_use_certificate("ann", sinks, &fs_bob);
        assert_eq!(
            verifier.verify_use(&fs_bob_use_full, &fs_full),
            CertificateVerdict::Verified
        );
        assert_eq!(
            verifier.verify_use(&fs_bob_use_scoped, &fs_bob),
            CertificateVerdict::Verified
        );
        assert_eq!(
            verifier.verify_use(&fs_ann_use_full, &fs_full),
            CertificateVerdict::Verified
        );
        assert_eq!(
            verifier.verify_use(&fs_ann_use_on_bob, &fs_bob),
            CertificateVerdict::Withheld("unknown_principal_scope".into())
        );
        let mut tampered = bob_ckpt_with.clone();
        tampered.gaps.clear();
        assert_eq!(
            verifier.verify_non_use(&bob_cert, &tampered),
            CertificateVerdict::Refuted("tampered_checkpoint_digest".into())
        );

        // 3. Delegation controls: direct `bob -> ann` and transitive `bob -> dave -> ann`
        //    keep Ann's hidden swarm gap and withhold Bob, and keep Ann's retired handle in
        //    `known_retired_handles` so omitting it withholds Bob; reverse `ann -> bob` omits
        //    Ann's gap and scope count.
        for (label, log, del_retire) in [
            (
                "direct",
                vec![
                    ws_edit(1, "bob", "bob/note"),
                    delegation(2, "ann", "bob", "h-direct"),
                    retire(3, "ann", "h-direct-ret"),
                    hidden_swarm(4, "ann", "sw-direct"),
                ],
                "h-direct-ret",
            ),
            (
                "transitive",
                vec![
                    ws_edit(1, "bob", "bob/note"),
                    delegation(2, "dave", "bob", "h-hop1"),
                    delegation(3, "ann", "dave", "h-hop2"),
                    retire(4, "ann", "h-trans-ret"),
                    hidden_swarm(5, "ann", "sw-trans"),
                ],
                "h-trans-ret",
            ),
        ] {
            let delegated = AuditWitness::from_records_for(
                &log,
                |rec| text(rec, "method") != Some(SWARM),
                mail_gap(),
            );
            let ckpt = delegated.create_checkpoint_for("bob");
            assert!(
                ckpt.gaps.iter().any(|g| {
                    g.principal.as_deref() == Some("ann")
                        && g.why == "swarm_run_not_visible_to_this_caller"
                }),
                "{label}: delegated principal's hidden swarm gap must stay in bob's checkpoint: {:?}",
                ckpt.gaps
            );
            assert!(
                ckpt.scope_counts.contains_key("ann"),
                "{label}: delegated principal must stay in scope_counts: {:?}",
                ckpt.scope_counts
            );
            assert!(
                ckpt.known_retired_handles.contains(del_retire),
                "{label}: delegate's retired handle `{del_retire}` must stay in bob's checkpoint: {:?}",
                ckpt.known_retired_handles
            );
            let cert = delegated.build_non_use_certificate("bob", "/workspace/clean", &ckpt);
            assert!(
                cert.retired_handles_included.contains(del_retire),
                "{label}: delegate's retired handle `{del_retire}` must be included in bob's cert: {:?}",
                cert.retired_handles_included
            );
            assert_eq!(
                verifier.verify_non_use(&cert, &ckpt),
                CertificateVerdict::Withheld("swarm_run_not_visible_to_this_caller".into()),
                "{label}: delegated hidden swarm must withhold bob's non-use certificate"
            );

            // Clean control (without the hidden swarm): bob verifies with the delegate's
            // retired handle included, and withholds with `missing_retired_handle` if it is omitted.
            let clean_log: Vec<WitnessRecord> = log
                .into_iter()
                .filter(|rec| text(rec, "method") != Some(SWARM))
                .collect();
            let clean_delegated = AuditWitness::from_records_for(&clean_log, |_| true, mail_gap());
            let clean_ckpt = clean_delegated.create_checkpoint_for("bob");
            assert!(
                clean_ckpt.known_retired_handles.contains(del_retire),
                "{label} clean: delegate's retired handle must stay in known_retired_handles: {:?}",
                clean_ckpt.known_retired_handles
            );
            let clean_cert =
                clean_delegated.build_non_use_certificate("bob", "/workspace/clean", &clean_ckpt);
            assert_eq!(
                verifier.verify_non_use(&clean_cert, &clean_ckpt),
                CertificateVerdict::Verified,
                "{label} clean: bob must verify when delegate's retired handle is accounted for"
            );
            let mut missing_retired = clean_cert;
            missing_retired.retired_handles_included.remove(del_retire);
            assert_eq!(
                verifier.verify_non_use(&missing_retired, &clean_ckpt),
                CertificateVerdict::Withheld(format!("missing_retired_handle:{del_retire}")),
                "{label} clean: omitting delegate's retired handle must withhold bob's cert"
            );
        }

        let reverse = AuditWitness::from_records_for(
            &[
                ws_edit(1, "bob", "bob/note"),
                delegation(2, "bob", "ann", "h-rev"),
                hidden_swarm(3, "ann", "sw-rev"),
            ],
            |rec| text(rec, "method") != Some(SWARM),
            mail_gap(),
        );
        let rev_ckpt = reverse.create_checkpoint_for("bob");
        assert_eq!(rev_ckpt.gaps, mail_gap());
        assert!(!rev_ckpt.scope_counts.contains_key("ann"));
        let rev_cert = reverse.build_non_use_certificate("bob", "/workspace/clean", &rev_ckpt);
        assert_eq!(
            verifier.verify_non_use(&rev_cert, &rev_ckpt),
            CertificateVerdict::Verified
        );

        // 4. Unattributed hidden unexplained record (`principal: None`) stays in Bob's
        //    scoped checkpoint and still withholds Bob's non-use certificate.
        let mut unknown = record(2, WitnessKind::SessionEvent, "disk.format");
        unknown.principal = "eve".into();
        let with_unknown = AuditWitness::from_records_for(
            &[ws_edit(1, "bob", "bob/note"), unknown],
            |rec| rec.principal != "eve",
            mail_gap(),
        );
        let unk_ckpt = with_unknown.create_checkpoint_for("bob");
        assert!(
            unk_ckpt
                .gaps
                .iter()
                .any(|g| g.principal.is_none() && g.why == "hidden_record_without_a_rule"),
            "{:?}",
            unk_ckpt.gaps
        );
        let unk_cert = with_unknown.build_non_use_certificate("bob", "/workspace/clean", &unk_ckpt);
        assert_eq!(
            verifier.verify_non_use(&unk_cert, &unk_ckpt),
            CertificateVerdict::Withheld("hidden_record_without_a_rule".into())
        );
    }

    /// `fos_60300`: `remap_gap_seqs` replaces raw Witness sequence numbers in gap reasons
    /// with caller-visible dense positions (or drops `:witness_seq=N` when the record is
    /// hidden) before `checkpoint_digest` is computed, while keeping operator witnesses raw.
    #[test]
    fn fos_60300_remap_gap_seqs_replaces_raw_positions_before_checkpoint_digest() {
        let ws_edit = |seq: u64, who: &str, path: &str| {
            let mut rec = record(seq, WitnessKind::OpCommit, "workspace.edit");
            rec.principal = who.into();
            rec.payload = JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                ("path", JsonValue::str_val(path)),
            ]);
            rec
        };
        let open_edit = |seq: u64, who: &str, path: &str| {
            let mut rec = record(seq, WitnessKind::OpIntent, "workspace.edit");
            rec.principal = who.into();
            rec.payload = JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                ("path", JsonValue::str_val(path)),
            ]);
            rec
        };
        let hidden_mail = |seq: u64| {
            let mut rec = record(seq, WitnessKind::MailIntent, "");
            rec.principal = "ann".into();
            rec
        };

        // 1. Visible open intent after two hidden letters: remapped checkpoint and digest
        //    match the no-hidden-mail control identically, while raw witness keeps raw seq.
        let mut with_hidden = AuditWitness::from_records_for(
            &[
                ws_edit(1, "bob", "bob/note"),
                hidden_mail(2),
                hidden_mail(3),
                open_edit(4, "bob", "bob/open"),
            ],
            |rec| rec.principal != "ann",
            Vec::new(),
        );
        let raw_ckpt = with_hidden.create_checkpoint_for("bob");
        assert_eq!(
            raw_ckpt.gaps[0].why, "no_recorded_outcome:witness_seq=4",
            "unremapped witness must retain raw seq: {:?}",
            raw_ckpt.gaps
        );
        with_hidden.remap_gap_seqs(|raw| match raw {
            1 => Some(1),
            4 => Some(2),
            _ => None,
        });
        let remapped_ckpt = with_hidden.create_checkpoint_for("bob");

        let mut without_hidden = AuditWitness::from_records_for(
            &[
                ws_edit(1, "bob", "bob/note"),
                open_edit(2, "bob", "bob/open"),
            ],
            |_| true,
            Vec::new(),
        );
        without_hidden.remap_gap_seqs(|raw| match raw {
            1 => Some(1),
            2 => Some(2),
            _ => None,
        });
        let control_ckpt = without_hidden.create_checkpoint_for("bob");
        assert_eq!(
            remapped_ckpt, control_ckpt,
            "remapped checkpoint and checkpoint_digest must match no-hidden control"
        );
        assert_eq!(
            remapped_ckpt.gaps[0].why,
            "no_recorded_outcome:witness_seq=2"
        );
        assert_ne!(
            remapped_ckpt.checkpoint_digest, raw_ckpt.checkpoint_digest,
            "remapping must occur before checkpoint_digest is computed"
        );
        let verifier = WitnessAuditVerifier;
        let cert =
            with_hidden.build_non_use_certificate("bob", "/workspace/bob/open", &remapped_ckpt);
        assert_eq!(
            verifier.verify_non_use(&cert, &remapped_ckpt),
            CertificateVerdict::Withheld("no_recorded_outcome:witness_seq=2".into())
        );

        // 2. Visible `record_without_a_rule` after hidden letters maps to dense position.
        let mut bad_visible = record(4, WitnessKind::OpCommit, "config.views");
        bad_visible.principal = "bob".into();
        bad_visible.payload = JsonValue::obj(vec![("method", JsonValue::str_val("config.views"))]);
        let mut vis_unexplained = AuditWitness::from_records_for(
            &[
                ws_edit(1, "bob", "bob/note"),
                hidden_mail(2),
                hidden_mail(3),
                bad_visible,
            ],
            |rec| rec.principal != "ann",
            Vec::new(),
        );
        vis_unexplained.remap_gap_seqs(|raw| match raw {
            1 => Some(1),
            4 => Some(2),
            _ => None,
        });
        let vis_ckpt = vis_unexplained.create_checkpoint_for("bob");
        assert_eq!(vis_ckpt.gaps[0].why, "record_without_a_rule:witness_seq=2");
        let vis_cert =
            vis_unexplained.build_non_use_certificate("bob", "/workspace/clean", &vis_ckpt);
        assert_eq!(
            verifier.verify_non_use(&vis_cert, &vis_ckpt),
            CertificateVerdict::Withheld("record_without_a_rule:witness_seq=2".into())
        );

        // 3. Hidden record sequence hole drops `:witness_seq=N` completely when hidden.
        let mut hidden_hole = AuditWitness::from_records_for(
            &[ws_edit(1, "bob", "bob/note"), hidden_mail(3)],
            |rec| rec.principal != "ann",
            Vec::new(),
        );
        let raw_hole_ckpt = hidden_hole.create_checkpoint();
        assert_eq!(
            raw_hole_ckpt.gaps[0].why,
            "record_without_a_rule:witness_seq=3"
        );
        hidden_hole.remap_gap_seqs(|raw| (raw == 1).then_some(1));
        let scoped_hole_ckpt = hidden_hole.create_checkpoint_for("bob");
        assert_eq!(scoped_hole_ckpt.gaps[0].why, "record_without_a_rule");
        let hole_cert =
            hidden_hole.build_non_use_certificate("bob", "/workspace/clean", &scoped_hole_ckpt);
        assert_eq!(
            verifier.verify_non_use(&hole_cert, &scoped_hole_ckpt),
            CertificateVerdict::Withheld("record_without_a_rule".into())
        );

        // 4. `scope_gaps` entries carrying raw `:witness_seq=N` are also remapped.
        let mut with_scope_gap = AuditWitness::from_records_for(
            &[ws_edit(1, "bob", "bob/note"), hidden_mail(2)],
            |rec| rec.principal != "ann",
            vec![AuditGap {
                principal: Some("bob".into()),
                subtree: "/workspace/scope".into(),
                why: "no_recorded_outcome:witness_seq=4".into(),
            }],
        );
        with_scope_gap.remap_gap_seqs(|raw| match raw {
            1 => Some(1),
            4 => Some(2),
            _ => None,
        });
        let scope_ckpt = with_scope_gap.create_checkpoint_for("bob");
        assert_eq!(
            scope_ckpt.gaps[0].why, "no_recorded_outcome:witness_seq=2",
            "remap_gap_seqs must also remap scope_gaps: {:?}",
            scope_ckpt.gaps
        );
    }

    /// `fos_60511`: catches a `WitnessAuditVerifier::verify_use`
    /// that returns `Verified` despite `checkpoint.start_seq > 1` (truncated history) or
    /// `checkpoint.gaps` affecting `root_principal` or its delegates.
    #[test]
    fn fos_60511_verify_use_withholds_on_gaps_and_truncated_history() {
        let verifier = WitnessAuditVerifier;
        let sinks = BTreeSet::from(["ok.sink".to_owned()]);

        let mut w = AuditWitness::new();
        w.append(
            "bob",
            None,
            "h-b1",
            "/ws/bob",
            Some("ok.sink"),
            AuditEffectKind::SendNetwork,
        );
        w.append(
            "ann",
            Some("bob"),
            "h-a1",
            "/ws/ann",
            None,
            AuditEffectKind::DelegateHandle,
        );
        // 2-hop transitive delegate (`bob` -> `ann` -> `dan`) so restricting gap checks
        // to direct 1-hop delegates fails.
        w.append(
            "dan",
            Some("ann"),
            "h-d1",
            "/ws/dan",
            None,
            AuditEffectKind::DelegateHandle,
        );
        w.append(
            "ann",
            Some("bob"),
            "h-a1",
            "/ws/ann",
            Some("ok.sink"),
            AuditEffectKind::SendNetwork,
        );

        let clean_ckpt = w.create_checkpoint();
        let bob_cert = w.build_use_certificate("bob", sinks.clone(), &clean_ckpt);
        assert_eq!(
            verifier.verify_use(&bob_cert, &clean_ckpt),
            CertificateVerdict::Verified
        );

        // 1. Delegate gap (`ann` inside `bob`'s closure) withholds `bob`'s use certificate.
        let mut delegate_gap_w = w.clone();
        delegate_gap_w.add_scope_gap(AuditGap {
            principal: Some("ann".into()),
            subtree: "/".into(),
            why: "swarm_run_not_visible_to_this_caller".into(),
        });
        let delegate_gap_ckpt = delegate_gap_w.create_checkpoint();
        let delegate_gap_cert =
            delegate_gap_w.build_use_certificate("bob", sinks.clone(), &delegate_gap_ckpt);
        assert_eq!(
            verifier.verify_use(&delegate_gap_cert, &delegate_gap_ckpt),
            CertificateVerdict::Withheld("swarm_run_not_visible_to_this_caller".into())
        );

        // 2. Unattributed gap (`principal: None`) such as `hidden_record_without_a_rule`
        //    or `log_end_unsettled` withholds `bob`'s use certificate.
        for why in ["hidden_record_without_a_rule", "log_end_unsettled"] {
            let mut unattr_w = w.clone();
            unattr_w.add_scope_gap(AuditGap {
                principal: None,
                subtree: "/".into(),
                why: why.into(),
            });
            let unattr_ckpt = unattr_w.create_checkpoint();
            let unattr_cert = unattr_w.build_use_certificate("bob", sinks.clone(), &unattr_ckpt);
            assert_eq!(
                verifier.verify_use(&unattr_cert, &unattr_ckpt),
                CertificateVerdict::Withheld(why.into()),
                "unattributed gap `{why}` must withhold verify_use"
            );
        }

        // 3. Unrelated principal gap (`eve` outside `bob`'s closure) does not withhold `bob`.
        let mut other_gap_w = w.clone();
        other_gap_w.add_scope_gap(AuditGap {
            principal: Some("eve".into()),
            subtree: "/".into(),
            why: "swarm_run_not_visible_to_this_caller".into(),
        });
        let other_gap_ckpt = other_gap_w.create_checkpoint();
        let other_gap_cert =
            other_gap_w.build_use_certificate("bob", sinks.clone(), &other_gap_ckpt);
        assert_eq!(
            verifier.verify_use(&other_gap_cert, &other_gap_ckpt),
            CertificateVerdict::Verified
        );

        // 4. Every gap without a principal or naming a principal in the closure withholds
        //    regardless of subtree, while a visible unauthorized send still refutes.
        let strict_cert = w.build_use_certificate("bob", BTreeSet::new(), &clean_ckpt);
        for (principal, subtree, why) in [
            (Some("ann"), "/", "swarm_run_not_visible_to_this_caller"),
            (Some("ann"), "/network", "egress_gap"),
            (Some("ann"), "/net/egress", "net_gap"),
            (Some("ann"), "relative/bad", "malformed_gap_subtree"),
            (None, "/mail", "mail_not_visible_across_sessions"),
            (
                Some("bob"),
                "/workspace/bob/draft.txt",
                "no_recorded_outcome:witness_seq=4",
            ),
            (None, "/workspace/zones", "zones_unsettled"),
            (None, "/crashes", "crashes_unsettled"),
            (Some("ann"), "/net-other", "unrelated_prefix"),
        ] {
            let mut gap_w = w.clone();
            gap_w.add_scope_gap(AuditGap {
                principal: principal.map(str::to_owned),
                subtree: subtree.into(),
                why: why.into(),
            });
            let gap_ckpt = gap_w.create_checkpoint();
            let gap_cert = gap_w.build_use_certificate("bob", sinks.clone(), &gap_ckpt);
            assert_eq!(
                verifier.verify_use(&gap_cert, &gap_ckpt),
                CertificateVerdict::Withheld(why.into()),
                "gap `{subtree}` ({why}) with allowed sends must withhold"
            );
            let gap_strict = gap_w.build_use_certificate("bob", BTreeSet::new(), &gap_ckpt);
            assert_eq!(
                verifier.verify_use(&gap_strict, &gap_ckpt),
                CertificateVerdict::Refuted("unauthorized_sink:ok.sink".into()),
                "gap `{subtree}` ({why}) with unauthorized send must refute"
            );
        }

        // 5. Truncated history (`checkpoint.start_seq > 1`):
        //    - allowed sends only -> Withheld("truncated_history:...")
        //    - valid Merkle-included receipt from principal outside truncated closure -> Withheld("truncated_history:...")
        //    - visible unauthorized send / missing sink label -> Refuted(...)
        //    - forged Merkle proof / same-window bad root -> Refuted(...)
        //    - missing receipt / principal with no visible records -> Withheld("truncated_history:...")
        let mut trunc_w = AuditWitness::new();
        trunc_w.records.push(AuditRecord {
            seq: 5,
            principal: "bob".into(),
            delegated_from: None,
            handle_id: "h-b5".into(),
            subtree: "/ws/bob".into(),
            sink: Some("ok.sink".into()),
            kind: AuditEffectKind::SendNetwork,
        });
        trunc_w.records.push(AuditRecord {
            seq: 6,
            principal: "ann".into(),
            delegated_from: None,
            handle_id: "h-a6".into(),
            subtree: "/ws/ann".into(),
            sink: Some("ok.sink".into()),
            kind: AuditEffectKind::SendNetwork,
        });
        let trunc_ckpt = trunc_w.create_checkpoint();
        assert_eq!(trunc_ckpt.start_seq, 5);
        let trunc_allowed = trunc_w.build_use_certificate("bob", sinks.clone(), &trunc_ckpt);
        assert_eq!(
            verifier.verify_use(&trunc_allowed, &trunc_ckpt),
            CertificateVerdict::Withheld("truncated_history:checkpoint_starts_at_seq=5".into())
        );
        let mut trunc_with_ann = trunc_allowed.clone();
        let ann_trunc = trunc_w.build_use_certificate("ann", sinks.clone(), &trunc_ckpt);
        trunc_with_ann.receipts.push(ann_trunc.receipts[0].clone());
        assert_eq!(
            verifier.verify_use(&trunc_with_ann, &trunc_ckpt),
            CertificateVerdict::Withheld("truncated_history:checkpoint_starts_at_seq=5".into()),
            "previously-delegated principal receipt on truncated history must withhold, not refute"
        );
        // An unproven principal's unauthorized send or missing sink label on truncated
        // history must still withhold rather than falsely refuting `bob`.
        for ann_sink in [Some("ann-only.sink"), None] {
            let mut trunc_unproven = trunc_w.clone();
            trunc_unproven.records[1].sink = ann_sink.map(str::to_owned);
            let unproven_ckpt = trunc_unproven.create_checkpoint();
            let mut bob_with_unproven =
                trunc_unproven.build_use_certificate("bob", sinks.clone(), &unproven_ckpt);
            let ann_unproven =
                trunc_unproven.build_use_certificate("ann", sinks.clone(), &unproven_ckpt);
            bob_with_unproven
                .receipts
                .push(ann_unproven.receipts[0].clone());
            assert_eq!(
                verifier.verify_use(&bob_with_unproven, &unproven_ckpt),
                CertificateVerdict::Withheld("truncated_history:checkpoint_starts_at_seq=5".into()),
                "unproven principal sink {ann_sink:?} on truncated history must withhold"
            );
        }
        let mut wrong_ckpt_digest = bob_cert;
        wrong_ckpt_digest.checkpoint_digest = "0".repeat(64);
        assert_eq!(
            verifier.verify_use(&wrong_ckpt_digest, &clean_ckpt),
            CertificateVerdict::Withheld("other_checkpoint".into())
        );
        let trunc_unauth = trunc_w.build_use_certificate("bob", BTreeSet::new(), &trunc_ckpt);
        assert_eq!(
            verifier.verify_use(&trunc_unauth, &trunc_ckpt),
            CertificateVerdict::Refuted("unauthorized_sink:ok.sink".into()),
            "visible unauthorized send must refute even on truncated history"
        );
        let mut trunc_bad_proof = trunc_allowed.clone();
        trunc_bad_proof.receipts[0].record.subtree = "/ws/tampered".into();
        assert_eq!(
            verifier.verify_use(&trunc_bad_proof, &trunc_ckpt),
            CertificateVerdict::Refuted("bad_merkle_proof:seq=5".into()),
            "forged Merkle proof must refute even on truncated history"
        );
        let mut trunc_bad_root = trunc_allowed.clone();
        trunc_bad_root.merkle_root = "0".repeat(64);
        assert_eq!(
            verifier.verify_use(&trunc_bad_root, &trunc_ckpt),
            CertificateVerdict::Refuted("scope_or_root_mismatch".into())
        );
        let mut trunc_incomplete = trunc_allowed;
        trunc_incomplete.receipts.clear();
        assert_eq!(
            verifier.verify_use(&trunc_incomplete, &trunc_ckpt),
            CertificateVerdict::Withheld("truncated_history:checkpoint_starts_at_seq=5".into())
        );
        let trunc_ghost = trunc_w.build_use_certificate("ghost", sinks.clone(), &trunc_ckpt);
        assert_eq!(
            verifier.verify_use(&trunc_ghost, &trunc_ckpt),
            CertificateVerdict::Withheld("truncated_history:checkpoint_starts_at_seq=5".into())
        );

        let mut trunc_nosink_w = AuditWitness::new();
        trunc_nosink_w.records.push(AuditRecord {
            seq: 5,
            principal: "bob".into(),
            delegated_from: None,
            handle_id: "h-b5".into(),
            subtree: "/ws/bob".into(),
            sink: None,
            kind: AuditEffectKind::SendNetwork,
        });
        let trunc_nosink_ckpt = trunc_nosink_w.create_checkpoint();
        let trunc_nosink_cert =
            trunc_nosink_w.build_use_certificate("bob", sinks.clone(), &trunc_nosink_ckpt);
        assert_eq!(
            verifier.verify_use(&trunc_nosink_cert, &trunc_nosink_ckpt),
            CertificateVerdict::Refuted("missing_sink_label".into()),
            "send without sink label must refute even on truncated history"
        );

        // 6. Even when a scoped checkpoint omits `bob` from `scope_counts`, a verified
        //    Merkle-included unauthorized send, missing sink label, or forged proof still refutes.
        let mut no_bob_scope = clean_ckpt;
        no_bob_scope.scope_counts.remove("bob");
        no_bob_scope.checkpoint_digest = no_bob_scope.compute_digest();
        assert_eq!(
            verifier.verify_use(&strict_cert, &no_bob_scope),
            CertificateVerdict::Refuted("unauthorized_sink:ok.sink".into())
        );
        let mut forged_no_scope = w.build_use_certificate("bob", sinks.clone(), &no_bob_scope);
        forged_no_scope.receipts[0].record.subtree = "/ws/tampered".into();
        assert_eq!(
            verifier.verify_use(&forged_no_scope, &no_bob_scope),
            CertificateVerdict::Refuted("bad_merkle_proof:seq=1".into())
        );
        let bob_cert_no_scope = w.build_use_certificate("bob", sinks.clone(), &no_bob_scope);
        assert_eq!(
            verifier.verify_use(&bob_cert_no_scope, &no_bob_scope),
            CertificateVerdict::Withheld("unknown_principal_scope".into())
        );
        let mut nosink_w = AuditWitness::new();
        nosink_w.append(
            "bob",
            None,
            "h-b1",
            "/ws/bob",
            None,
            AuditEffectKind::SendNetwork,
        );
        let mut nosink_no_scope = nosink_w.create_checkpoint();
        nosink_no_scope.scope_counts.remove("bob");
        nosink_no_scope.checkpoint_digest = nosink_no_scope.compute_digest();
        let nosink_cert = nosink_w.build_use_certificate("bob", sinks, &nosink_no_scope);
        assert_eq!(
            verifier.verify_use(&nosink_cert, &nosink_no_scope),
            CertificateVerdict::Refuted("missing_sink_label".into())
        );
    }

    #[test]
    fn use_certificate_withholds_on_any_matching_gap_subtree_not_named_other() {
        let verifier = WitnessAuditVerifier;
        let sinks = BTreeSet::from(["ok.sink".to_owned()]);
        let mut w = AuditWitness::new();
        w.append(
            "bob",
            None,
            "h-b1",
            "/ws/bob",
            Some("ok.sink"),
            AuditEffectKind::SendNetwork,
        );
        w.append(
            "ann",
            Some("bob"),
            "h-a1",
            "/ws/ann",
            None,
            AuditEffectKind::DelegateHandle,
        );
        // 2-hop transitive delegate (`bob` -> `ann` -> `dan`) so restricting gap checks
        // to direct 1-hop delegates fails.
        w.append(
            "dan",
            Some("ann"),
            "h-d1",
            "/ws/dan",
            None,
            AuditEffectKind::DelegateHandle,
        );
        // Active unrelated principal present in `scope_counts` so a verifier checking
        // `scope_counts.contains_key(who)` instead of `allowed_principals.contains(who)` fails.
        w.append(
            "eve",
            None,
            "h-e1",
            "/ws/eve",
            Some("ok.sink"),
            AuditEffectKind::SendNetwork,
        );

        // Positive control: clean witness verifies and includes `eve` in `scope_counts`.
        let clean_ckpt = w.create_checkpoint();
        assert!(clean_ckpt.scope_counts.contains_key("eve"));
        let clean_cert = w.build_use_certificate("bob", sinks.clone(), &clean_ckpt);
        assert_eq!(
            verifier.verify_use(&clean_cert, &clean_ckpt),
            CertificateVerdict::Verified
        );

        // Non-network subtrees with no principal or a principal in the closure withhold.
        for (principal, subtree, why) in [
            (None, "/mail", "mail_not_visible_across_sessions"),
            (
                Some("bob"),
                "/workspace/bob/draft.txt",
                "no_recorded_outcome:witness_seq=4",
            ),
            (None, "/workspace/zones", "zones_unsettled"),
            (None, "/crashes", "crashes_unsettled"),
            (Some("ann"), "/services/api", "service_gap"),
            (Some("dan"), "/services/transitive", "transitive_gap"),
        ] {
            let mut gapped = w.clone();
            gapped.add_scope_gap(AuditGap {
                principal: principal.map(str::to_owned),
                subtree: subtree.into(),
                why: why.into(),
            });
            let ckpt = gapped.create_checkpoint();
            let cert = gapped.build_use_certificate("bob", sinks.clone(), &ckpt);
            assert_eq!(
                verifier.verify_use(&cert, &ckpt),
                CertificateVerdict::Withheld(why.into()),
                "gap `{subtree}` ({why}) must withhold verify_use"
            );
            let strict = gapped.build_use_certificate("bob", BTreeSet::new(), &ckpt);
            assert_eq!(
                verifier.verify_use(&strict, &ckpt),
                CertificateVerdict::Refuted("unauthorized_sink:ok.sink".into()),
                "visible unauthorized send must still refute despite gap `{subtree}`"
            );
        }

        // Positive control: a gap belonging to a named unrelated principal does not withhold.
        for subtree in ["/", "/workspace/zones", "/mail"] {
            let mut other = w.clone();
            other.add_scope_gap(AuditGap {
                principal: Some("eve".into()),
                subtree: subtree.into(),
                why: "other_principal_gap".into(),
            });
            let ckpt = other.create_checkpoint();
            let cert = other.build_use_certificate("bob", sinks.clone(), &ckpt);
            assert_eq!(
                verifier.verify_use(&cert, &ckpt),
                CertificateVerdict::Verified,
                "named other principal gap on `{subtree}` must not withhold bob"
            );
        }

        // `coverage.sends == false` takes precedence over scope gaps in `verify_use`.
        let mut no_sends = w.clone();
        no_sends.add_scope_gap(AuditGap {
            principal: None,
            subtree: "/mail".into(),
            why: "mail_not_visible_across_sessions".into(),
        });
        let mut no_sends_ckpt = no_sends.create_checkpoint();
        no_sends_ckpt.coverage.sends = false;
        no_sends_ckpt.checkpoint_digest = no_sends_ckpt.compute_digest();
        let no_sends_cert = no_sends.build_use_certificate("bob", sinks, &no_sends_ckpt);
        assert_eq!(
            verifier.verify_use(&no_sends_cert, &no_sends_ckpt),
            CertificateVerdict::Withheld("network_sends_are_not_recorded".into())
        );
    }

    #[test]
    fn truncated_history_withholds_honest_certificates_and_refutes_proven_violations_in_both_verifiers()
     {
        let verifier = WitnessAuditVerifier;
        let sinks = BTreeSet::from(["ok.sink".to_owned()]);

        // Full history: seq 1 bob clean read, seq 2 bob -> ann delegation, seq 5 bob allowed send,
        // seq 6 ann sends to ok.sink (no inline delegated_from on seq 6, only via seq 2).
        let mut full = AuditWitness::new();
        full.records.push(AuditRecord {
            seq: 1,
            principal: "bob".into(),
            delegated_from: None,
            handle_id: "h-b1".into(),
            subtree: "/ws/bob".into(),
            sink: None,
            kind: AuditEffectKind::ReadSubtree,
        });
        full.records.push(AuditRecord {
            seq: 2,
            principal: "ann".into(),
            delegated_from: Some("bob".into()),
            handle_id: "h-a2".into(),
            subtree: "/ws/ann".into(),
            sink: None,
            kind: AuditEffectKind::DelegateHandle,
        });
        full.records.push(AuditRecord {
            seq: 3,
            principal: "eve".into(),
            delegated_from: None,
            handle_id: "h-e3".into(),
            subtree: "/ws/eve".into(),
            sink: None,
            kind: AuditEffectKind::ReadSubtree,
        });
        full.records.push(AuditRecord {
            seq: 4,
            principal: "eve".into(),
            delegated_from: None,
            handle_id: "h-e4".into(),
            subtree: "/ws/eve".into(),
            sink: None,
            kind: AuditEffectKind::ReadSubtree,
        });
        full.records.push(AuditRecord {
            seq: 5,
            principal: "bob".into(),
            delegated_from: None,
            handle_id: "h-b5".into(),
            subtree: "/ws/bob".into(),
            sink: Some("ok.sink".into()),
            kind: AuditEffectKind::SendNetwork,
        });
        full.records.push(AuditRecord {
            seq: 6,
            principal: "ann".into(),
            delegated_from: None,
            handle_id: "h-a6".into(),
            subtree: "/ws/ann".into(),
            sink: Some("ok.sink".into()),
            kind: AuditEffectKind::SendNetwork,
        });
        let full_ckpt = full.create_checkpoint();
        let full_use = full.build_use_certificate("bob", sinks.clone(), &full_ckpt);
        let full_nu = full.build_non_use_certificate("bob", "/vault/secrets", &full_ckpt);
        // Positive control on full history: both certificates verify cleanly.
        assert_eq!(
            verifier.verify_use(&full_use, &full_ckpt),
            CertificateVerdict::Verified
        );
        assert_eq!(
            verifier.verify_non_use(&full_nu, &full_ckpt),
            CertificateVerdict::Verified
        );

        // Truncated checkpoint covering only [5..=6] (delegation edge at seq 2 is gone).
        let mut trunc = AuditWitness::new();
        trunc.records = full.records[4..].to_vec();
        let trunc_ckpt = trunc.create_checkpoint();
        assert_eq!((trunc_ckpt.start_seq, trunc_ckpt.end_seq), (5, 6));
        let expected_trunc =
            CertificateVerdict::Withheld("truncated_history:checkpoint_starts_at_seq=5".into());

        // 1. Different window ([1..=6] cert verified against [5..=6] checkpoint) -> Withheld in both.
        assert_eq!(verifier.verify_use(&full_use, &trunc_ckpt), expected_trunc);
        assert_eq!(
            verifier.verify_non_use(&full_nu, &trunc_ckpt),
            expected_trunc
        );

        // 2. Principal outside truncated closure (ann's valid Merkle-included seq 6 receipt
        //    in bob's cert) -> Withheld in both verifiers, never foreign_principal_receipt,
        //    and an unallowed sink on that unproven principal does not falsely refute bob.
        let mut trunc_use_with_ann = trunc.build_use_certificate("bob", sinks.clone(), &trunc_ckpt);
        let ann_use_in_trunc = trunc.build_use_certificate("ann", sinks.clone(), &trunc_ckpt);
        trunc_use_with_ann
            .receipts
            .push(ann_use_in_trunc.receipts[0].clone());
        assert_eq!(
            verifier.verify_use(&trunc_use_with_ann, &trunc_ckpt),
            expected_trunc
        );
        for ann_sink in [Some("ann-only.sink"), None] {
            let mut trunc_ann_other_sink_w = trunc.clone();
            trunc_ann_other_sink_w.records[1].sink = ann_sink.map(str::to_owned);
            let trunc_ann_other_ckpt = trunc_ann_other_sink_w.create_checkpoint();
            let mut trunc_bob_with_ann_other = trunc_ann_other_sink_w.build_use_certificate(
                "bob",
                sinks.clone(),
                &trunc_ann_other_ckpt,
            );
            let trunc_ann_only = trunc_ann_other_sink_w.build_use_certificate(
                "ann",
                sinks.clone(),
                &trunc_ann_other_ckpt,
            );
            trunc_bob_with_ann_other
                .receipts
                .push(trunc_ann_only.receipts[0].clone());
            assert_eq!(
                verifier.verify_use(&trunc_bob_with_ann_other, &trunc_ann_other_ckpt),
                expected_trunc
            );
        }
        let mut trunc_nu_with_ann =
            trunc.build_non_use_certificate("bob", "/vault/secrets", &trunc_ckpt);
        let ann_nu_in_trunc = trunc.build_non_use_certificate("ann", "/vault/secrets", &trunc_ckpt);
        trunc_nu_with_ann
            .receipts_in_scope
            .push(ann_nu_in_trunc.receipts_in_scope[0].clone());
        assert_eq!(
            verifier.verify_non_use(&trunc_nu_with_ann, &trunc_ckpt),
            expected_trunc
        );
        // An unproven principal reading `/vault/secrets` on truncated history must still
        // withhold rather than falsely refuting `bob` (`allowed_principals.contains` guard).
        let mut trunc_ann_touch_w = trunc.clone();
        trunc_ann_touch_w.records[1].kind = AuditEffectKind::ReadSubtree;
        trunc_ann_touch_w.records[1].subtree = "/vault/secrets/key".into();
        trunc_ann_touch_w.records[1].sink = None;
        let trunc_ann_touch_ckpt = trunc_ann_touch_w.create_checkpoint();
        let mut trunc_bob_nu_ann_touch = trunc_ann_touch_w.build_non_use_certificate(
            "bob",
            "/vault/secrets",
            &trunc_ann_touch_ckpt,
        );
        let ann_touch_nu = trunc_ann_touch_w.build_non_use_certificate(
            "ann",
            "/vault/secrets",
            &trunc_ann_touch_ckpt,
        );
        trunc_bob_nu_ann_touch
            .receipts_in_scope
            .push(ann_touch_nu.receipts_in_scope[0].clone());
        assert_eq!(
            verifier.verify_non_use(&trunc_bob_nu_ann_touch, &trunc_ann_touch_ckpt),
            expected_trunc
        );

        // 3. Missing receipt on truncated checkpoint -> Withheld in both verifiers.
        let mut trunc_use_missing = trunc.build_use_certificate("bob", sinks.clone(), &trunc_ckpt);
        trunc_use_missing.receipts.clear();
        assert_eq!(
            verifier.verify_use(&trunc_use_missing, &trunc_ckpt),
            expected_trunc
        );
        let mut trunc_nu_missing =
            trunc.build_non_use_certificate("bob", "/vault/secrets", &trunc_ckpt);
        trunc_nu_missing.receipts_in_scope.clear();
        assert_eq!(
            verifier.verify_non_use(&trunc_nu_missing, &trunc_ckpt),
            expected_trunc
        );

        // Positive controls on truncated history: things no earlier record can explain still refute.
        let mut tampered_ckpt = trunc_ckpt.clone();
        tampered_ckpt.checkpoint_digest = "0".repeat(64);
        assert_eq!(
            verifier.verify_use(&full_use, &tampered_ckpt),
            CertificateVerdict::Refuted("tampered_checkpoint_digest".into())
        );
        assert_eq!(
            verifier.verify_non_use(&full_nu, &tampered_ckpt),
            CertificateVerdict::Refuted("tampered_checkpoint_digest".into())
        );

        let mut bad_root_use = trunc.build_use_certificate("bob", sinks.clone(), &trunc_ckpt);
        bad_root_use.merkle_root = "f".repeat(64);
        assert_eq!(
            verifier.verify_use(&bad_root_use, &trunc_ckpt),
            CertificateVerdict::Refuted("scope_or_root_mismatch".into())
        );
        let mut bad_root_nu = trunc.build_non_use_certificate("bob", "/vault/secrets", &trunc_ckpt);
        bad_root_nu.merkle_root = "f".repeat(64);
        assert_eq!(
            verifier.verify_non_use(&bad_root_nu, &trunc_ckpt),
            CertificateVerdict::Refuted("scope_or_root_mismatch".into())
        );

        let mut oow_use = trunc.build_use_certificate("bob", sinks.clone(), &trunc_ckpt);
        oow_use.receipts[0].record.seq = 4;
        assert_eq!(
            verifier.verify_use(&oow_use, &trunc_ckpt),
            CertificateVerdict::Refuted("out_of_window_seq:seq=4".into())
        );
        let mut oow_nu = trunc.build_non_use_certificate("bob", "/vault/secrets", &trunc_ckpt);
        oow_nu.receipts_in_scope[0].record.seq = 4;
        assert_eq!(
            verifier.verify_non_use(&oow_nu, &trunc_ckpt),
            CertificateVerdict::Refuted("out_of_window_seq:seq=4".into())
        );

        let mut bad_proof_use = trunc_use_with_ann;
        bad_proof_use.receipts[1].record.subtree = "/ws/forged".into();
        assert_eq!(
            verifier.verify_use(&bad_proof_use, &trunc_ckpt),
            CertificateVerdict::Refuted("bad_merkle_proof:seq=6".into())
        );
        let mut bad_proof_nu = trunc_nu_with_ann;
        bad_proof_nu.receipts_in_scope[1].record.subtree = "/ws/forged".into();
        assert_eq!(
            verifier.verify_non_use(&bad_proof_nu, &trunc_ckpt),
            CertificateVerdict::Refuted("bad_merkle_proof:seq=6".into())
        );

        let proven_bad_send = trunc.build_use_certificate("bob", BTreeSet::new(), &trunc_ckpt);
        assert_eq!(
            verifier.verify_use(&proven_bad_send, &trunc_ckpt),
            CertificateVerdict::Refuted("unauthorized_sink:ok.sink".into())
        );

        let mut trunc_touch = AuditWitness::new();
        trunc_touch.records.push(AuditRecord {
            seq: 5,
            principal: "bob".into(),
            delegated_from: None,
            handle_id: "h-b5".into(),
            subtree: "/vault/secrets/key".into(),
            sink: None,
            kind: AuditEffectKind::ReadSubtree,
        });
        let trunc_touch_ckpt = trunc_touch.create_checkpoint();
        let trunc_touch_nu =
            trunc_touch.build_non_use_certificate("bob", "/vault/secrets", &trunc_touch_ckpt);
        assert_eq!(
            verifier.verify_non_use(&trunc_touch_nu, &trunc_touch_ckpt),
            CertificateVerdict::Refuted("subtree_touched:seq=5,principal=bob,handle=h-b5".into())
        );

        // Within-window delegate (`bob` -> `carl` inside `[5..=8]`): `carl`'s unauthorized
        // send and protected-subtree touch must refute `bob` even on truncated history.
        let mut trunc_del = AuditWitness::new();
        trunc_del.records.push(AuditRecord {
            seq: 5,
            principal: "bob".into(),
            delegated_from: None,
            handle_id: "h-b5".into(),
            subtree: "/ws/bob".into(),
            sink: None,
            kind: AuditEffectKind::ReadSubtree,
        });
        trunc_del.records.push(AuditRecord {
            seq: 6,
            principal: "carl".into(),
            delegated_from: Some("bob".into()),
            handle_id: "h-c6".into(),
            subtree: "/ws/carl".into(),
            sink: None,
            kind: AuditEffectKind::DelegateHandle,
        });
        trunc_del.records.push(AuditRecord {
            seq: 7,
            principal: "carl".into(),
            delegated_from: None,
            handle_id: "h-c7".into(),
            subtree: "/ws/carl".into(),
            sink: Some("evil.sink".into()),
            kind: AuditEffectKind::SendNetwork,
        });
        trunc_del.records.push(AuditRecord {
            seq: 8,
            principal: "carl".into(),
            delegated_from: None,
            handle_id: "h-c8".into(),
            subtree: "/vault/secrets/key".into(),
            sink: None,
            kind: AuditEffectKind::ReadSubtree,
        });
        let trunc_del_ckpt = trunc_del.create_checkpoint();
        let trunc_del_use = trunc_del.build_use_certificate("bob", sinks.clone(), &trunc_del_ckpt);
        assert_eq!(
            verifier.verify_use(&trunc_del_use, &trunc_del_ckpt),
            CertificateVerdict::Refuted("unauthorized_sink:evil.sink".into())
        );
        let trunc_del_nu =
            trunc_del.build_non_use_certificate("bob", "/vault/secrets", &trunc_del_ckpt);
        assert_eq!(
            verifier.verify_non_use(&trunc_del_nu, &trunc_del_ckpt),
            CertificateVerdict::Refuted("subtree_touched:seq=8,principal=carl,handle=h-c8".into())
        );

        // Positive controls on full history (start_seq == 1): foreign principal and missing
        // receipt still fail as before.
        let mut full_foreign_use = full_use.clone();
        let eve_use = full.build_use_certificate("eve", sinks, &full_ckpt);
        full_foreign_use.receipts.push(eve_use.receipts[0].clone());
        assert_eq!(
            verifier.verify_use(&full_foreign_use, &full_ckpt),
            CertificateVerdict::Refuted("foreign_principal_receipt:seq=3,principal=eve".into())
        );
        let mut full_missing_use = full_use;
        full_missing_use.receipts.pop();
        assert!(matches!(
            verifier.verify_use(&full_missing_use, &full_ckpt),
            CertificateVerdict::Refuted(ref msg) if msg.starts_with("incomplete_scope:")
        ));
    }

    #[test]
    fn certificates_bind_to_their_checkpoint_digest_after_all_refutations() {
        let verifier = WitnessAuditVerifier;
        let sinks = BTreeSet::from(["ok.sink".to_owned()]);

        let mut w_before = AuditWitness::new();
        w_before.append(
            "bob",
            None,
            "h-b1",
            "/ws/bob",
            Some("ok.sink"),
            AuditEffectKind::SendNetwork,
        );
        let ckpt_before = w_before.create_checkpoint();
        let use_before = w_before.build_use_certificate("bob", sinks.clone(), &ckpt_before);
        let nu_before = w_before.build_non_use_certificate("bob", "/vault/secrets", &ckpt_before);

        // Later checkpoint with the exact same records/window/root, plus a newer gap.
        let mut w_after = w_before;
        w_after.add_scope_gap(AuditGap {
            principal: None,
            subtree: "/".into(),
            why: "log_end_unsettled".into(),
        });
        let ckpt_after = w_after.create_checkpoint();
        assert_eq!(ckpt_after.start_seq, ckpt_before.start_seq);
        assert_eq!(ckpt_after.end_seq, ckpt_before.end_seq);
        assert_eq!(ckpt_after.merkle_root, ckpt_before.merkle_root);
        assert_ne!(ckpt_after.checkpoint_digest, ckpt_before.checkpoint_digest);
        let use_after = w_after.build_use_certificate("bob", sinks, &ckpt_after);
        let nu_after = w_after.build_non_use_certificate("bob", "/vault/secrets", &ckpt_after);

        // Fresh certificates built against `ckpt_after` must not pass against older `ckpt_before`.
        assert_eq!(
            verifier.verify_use(&use_after, &ckpt_before),
            CertificateVerdict::Withheld("other_checkpoint".into())
        );
        assert_eq!(
            verifier.verify_non_use(&nu_after, &ckpt_before),
            CertificateVerdict::Withheld("other_checkpoint".into())
        );

        // Positive controls: matching pairs return each checkpoint's real verdict.
        assert_eq!(
            verifier.verify_use(&use_before, &ckpt_before),
            CertificateVerdict::Verified
        );
        assert_eq!(
            verifier.verify_non_use(&nu_before, &ckpt_before),
            CertificateVerdict::Verified
        );
        assert_eq!(
            verifier.verify_use(&use_after, &ckpt_after),
            CertificateVerdict::Withheld("log_end_unsettled".into())
        );
        assert_eq!(
            verifier.verify_non_use(&nu_after, &ckpt_after),
            CertificateVerdict::Withheld("log_end_unsettled".into())
        );

        // Everything that refutes still refutes even when `checkpoint_digest` differs.
        let use_after_unauth = w_after.build_use_certificate("bob", BTreeSet::new(), &ckpt_after);
        assert_eq!(
            verifier.verify_use(&use_after_unauth, &ckpt_before),
            CertificateVerdict::Refuted("unauthorized_sink:ok.sink".into())
        );
        let nu_after_touch = w_after.build_non_use_certificate("bob", "/ws/bob", &ckpt_after);
        let mut w_read_before = AuditWitness::new();
        w_read_before.append(
            "bob",
            None,
            "h-b1",
            "/ws/bob",
            None,
            AuditEffectKind::ReadSubtree,
        );
        let read_ckpt_before = w_read_before.create_checkpoint();
        let mut w_read_after = w_read_before;
        w_read_after.add_scope_gap(AuditGap {
            principal: None,
            subtree: "/".into(),
            why: "log_end_unsettled".into(),
        });
        let read_ckpt_after = w_read_after.create_checkpoint();
        let read_nu_after_touch =
            w_read_after.build_non_use_certificate("bob", "/ws/bob", &read_ckpt_after);
        assert_eq!(
            verifier.verify_non_use(&read_nu_after_touch, &read_ckpt_before),
            CertificateVerdict::Refuted("subtree_touched:seq=1,principal=bob,handle=h-b1".into())
        );
        assert_eq!(
            verifier.verify_non_use(&nu_after_touch, &ckpt_before),
            CertificateVerdict::Withheld("other_checkpoint".into())
        );
        // `incomplete_scope` refutes before `other_checkpoint` when `checkpoint_digest` differs.
        let mut use_after_incomplete = use_after.clone();
        use_after_incomplete.receipts.clear();
        assert_eq!(
            verifier.verify_use(&use_after_incomplete, &ckpt_before),
            CertificateVerdict::Refuted("incomplete_scope:expected=1,provided=0".into())
        );

        // `truncated_history` runs before `other_checkpoint` in both verifiers.
        let mut trunc_w = AuditWitness::new();
        trunc_w.records.push(AuditRecord {
            seq: 2,
            principal: "bob".into(),
            delegated_from: None,
            handle_id: "h-b2".into(),
            subtree: "/ws/bob".into(),
            sink: Some("ok.sink".into()),
            kind: AuditEffectKind::SendNetwork,
        });
        let trunc_ckpt = trunc_w.create_checkpoint();
        let mut trunc_use_other = trunc_w.build_use_certificate(
            "bob",
            BTreeSet::from(["ok.sink".to_owned()]),
            &trunc_ckpt,
        );
        trunc_use_other.checkpoint_digest = "0".repeat(64);
        assert_eq!(
            verifier.verify_use(&trunc_use_other, &trunc_ckpt),
            CertificateVerdict::Withheld("truncated_history:checkpoint_starts_at_seq=2".into())
        );
        let mut trunc_nu_other =
            trunc_w.build_non_use_certificate("bob", "/vault/secrets", &trunc_ckpt);
        trunc_nu_other.checkpoint_digest = "0".repeat(64);
        assert_eq!(
            verifier.verify_non_use(&trunc_nu_other, &trunc_ckpt),
            CertificateVerdict::Withheld("truncated_history:checkpoint_starts_at_seq=2".into())
        );

        // On non-truncated `ckpt_before` (`start_seq == 1`), `observed_history_start != start_seq`
        // must still run before `other_checkpoint` when `checkpoint_digest` also differs.
        let mut nu_obs_mismatch = nu_after.clone();
        nu_obs_mismatch.observed_history_start = 2;
        assert_eq!(
            verifier.verify_non_use(&nu_obs_mismatch, &ckpt_before),
            CertificateVerdict::Withheld("truncated_history:expected_start=1,observed=2".into())
        );

        let mut tampered_before = ckpt_before;
        tampered_before.gaps.push(AuditGap {
            principal: None,
            subtree: "/".into(),
            why: "tampered".into(),
        });
        assert_eq!(
            verifier.verify_use(&use_after, &tampered_before),
            CertificateVerdict::Refuted("tampered_checkpoint_digest".into())
        );
        assert_eq!(
            verifier.verify_non_use(&nu_after, &tampered_before),
            CertificateVerdict::Refuted("tampered_checkpoint_digest".into())
        );
    }
}
