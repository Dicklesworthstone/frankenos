//! `STA.10 G2` (`fos-63ctu`: `fos-kv9h`, `fos-ppr6`, `fos-2s7k`) and
//! `STA.11 G2` (`fos-c2qsh`: `fos-2abt`, `fos-c42v`, `fos-ntyj`):
//! Authenticated as-of queries, evidence anchors, deterministic checkpoint
//! export closures, and offline restore drills over `HostedWitness` + `HostedAtlas`.

use crate::atlas::HostedAtlas;
use crate::durable;
use crate::json::{JsonValue, parse_json};
use crate::witness::{
    GENESIS_HASH, HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord,
};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::hint::black_box;
use std::path::Path;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

fn u64_to_json_i64(val: u64, field: &str) -> Result<i64, PlaneError> {
    i64::try_from(val)
        .map_err(|_| PlaneError::InvalidInput(format!("{field} exceeds i64::MAX: {val}")))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnknownReason {
    HistoryTruncated {
        requested_seq: u64,
        retention_floor_seq: u64,
    },
    UncapturedLiveTable {
        table: String,
    },
    FutureCut {
        requested_seq: u64,
        head_seq: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AsOfOutcome {
    Verified {
        cut_seq: u64,
        cut_hash: String,
        result_hash: String,
        view_json: JsonValue,
    },
    Unknown {
        reason: UnknownReason,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceAnchor {
    pub cut_seq: u64,
    pub cut_hash: String,
    pub table: String,
    pub result_hash: String,
    pub anchor_digest: String,
}

fn verify_prefix_chain(records: &[WitnessRecord], cut_seq: u64) -> Result<String, PlaneError> {
    if cut_seq == 0 {
        return Ok(GENESIS_HASH.to_string());
    }
    let idx = usize::try_from(cut_seq)
        .map_err(|_| PlaneError::InvalidInput("cut_seq overflow".into()))?;
    if idx > records.len() {
        return Err(PlaneError::InvalidInput(format!(
            "cut_seq {cut_seq} exceeds log length {}",
            records.len()
        )));
    }
    let mut prev = GENESIS_HASH.to_string();
    for (i, rec) in records[..idx].iter().enumerate() {
        let expected_seq = (i as u64) + 1;
        if rec.seq != expected_seq || rec.prev_hash != prev {
            return Err(PlaneError::ChainTampered(format!(
                "broken link at seq {} (expected seq {expected_seq})",
                rec.seq
            )));
        }
        // Recompute record hash via round-trip WitnessRecord::from_json verification!
        let checked = WitnessRecord::from_json(&rec.to_json())?;
        prev = checked.record_hash;
    }
    Ok(prev)
}

/// Evaluate a query strictly at `cut_seq` against `witness` (`STA.10`, `fos-kv9h`, `fos-ppr6`).
/// Returns typed `Unknown` for truncated history, uncaptured live tables, or future cuts—
/// NEVER silently falling back to live state.
pub fn query_as_of(
    witness: &HostedWitness,
    retention_floor_seq: u64,
    cut_seq: u64,
    table: &str,
) -> Result<AsOfOutcome, PlaneError> {
    if table.is_empty() || table.contains('\0') {
        return Err(PlaneError::InvalidInput(
            "table name must be non-empty and NUL-free".into(),
        ));
    }
    if table.starts_with("live_") {
        return Ok(AsOfOutcome::Unknown {
            reason: UnknownReason::UncapturedLiveTable {
                table: table.to_string(),
            },
        });
    }
    if cut_seq > witness.head_seq() {
        return Ok(AsOfOutcome::Unknown {
            reason: UnknownReason::FutureCut {
                requested_seq: cut_seq,
                head_seq: witness.head_seq(),
            },
        });
    }
    if cut_seq < retention_floor_seq {
        return Ok(AsOfOutcome::Unknown {
            reason: UnknownReason::HistoryTruncated {
                requested_seq: cut_seq,
                retention_floor_seq,
            },
        });
    }

    let cut_hash = verify_prefix_chain(witness.records(), cut_seq)?;
    let prefix_len = cut_seq as usize;
    let atlas = HostedAtlas::rebuild_from_records(&witness.records()[..prefix_len])?;
    let view_json = atlas.to_query_json();
    let result_hash =
        blake3_hex(format!("FOS-ASOF-V1\0{table}\0{}", view_json.to_canonical_string()).as_bytes());
    Ok(AsOfOutcome::Verified {
        cut_seq,
        cut_hash,
        result_hash,
        view_json,
    })
}

/// Capture an authenticated `EvidenceAnchor` at `cut_seq` (`fos-kv9h`).
pub fn capture_anchor(
    witness: &HostedWitness,
    retention_floor_seq: u64,
    cut_seq: u64,
    table: &str,
) -> Result<EvidenceAnchor, PlaneError> {
    match query_as_of(witness, retention_floor_seq, cut_seq, table)? {
        AsOfOutcome::Verified {
            cut_seq,
            cut_hash,
            result_hash,
            ..
        } => {
            let anchor_digest = blake3_hex(
                format!("FOS-ANCHOR-V1\0{cut_seq}\0{cut_hash}\0{table}\0{result_hash}").as_bytes(),
            );
            Ok(EvidenceAnchor {
                cut_seq,
                cut_hash,
                table: table.to_string(),
                result_hash,
                anchor_digest,
            })
        }
        AsOfOutcome::Unknown { reason } => Err(PlaneError::InvalidInput(format!(
            "cannot anchor Unknown cut: {reason:?}"
        ))),
    }
}

/// Re-evaluate and verify a previously captured `EvidenceAnchor` (`fos-kv9h`).
/// Rejects a same-sequence divergent chain (`DivergentChainAtSequence`) and any result drift.
pub fn verify_anchor(
    witness: &HostedWitness,
    retention_floor_seq: u64,
    anchor: &EvidenceAnchor,
) -> Result<AsOfOutcome, PlaneError> {
    if anchor.table.is_empty()
        || anchor.cut_hash.is_empty()
        || anchor.result_hash.is_empty()
        || anchor.table.starts_with("live_")
        || anchor.table.contains('\0')
        || anchor.cut_hash.contains('\0')
        || anchor.result_hash.contains('\0')
    {
        return Err(PlaneError::ChainTampered(
            "invalid empty or NUL-containing anchor fields".into(),
        ));
    }
    let expected_anchor = blake3_hex(
        format!(
            "FOS-ANCHOR-V1\0{}\0{}\0{}\0{}",
            anchor.cut_seq, anchor.cut_hash, anchor.table, anchor.result_hash
        )
        .as_bytes(),
    );
    if !ct_eq(expected_anchor.as_bytes(), anchor.anchor_digest.as_bytes()) {
        return Err(PlaneError::ChainTampered("anchor_digest corrupted".into()));
    }
    let outcome = query_as_of(witness, retention_floor_seq, anchor.cut_seq, &anchor.table)?;
    match &outcome {
        AsOfOutcome::Verified {
            cut_seq,
            cut_hash,
            result_hash,
            ..
        } => {
            if !ct_eq(cut_hash.as_bytes(), anchor.cut_hash.as_bytes()) {
                return Err(PlaneError::ChainTampered(format!(
                    "DivergentChainAtSequence: seq {cut_seq} expected {} observed {cut_hash}",
                    anchor.cut_hash
                )));
            }
            if !ct_eq(result_hash.as_bytes(), anchor.result_hash.as_bytes()) {
                return Err(PlaneError::ChainTampered(format!(
                    "AnchorResultHashMismatch: seq {cut_seq} expected {} observed {result_hash}",
                    anchor.result_hash
                )));
            }
            Ok(outcome)
        }
        AsOfOutcome::Unknown { .. } => Ok(outcome),
    }
}

/// Deterministic allowance spend ledger replayed strictly from Witness `OpCommit` records (`fos-c42v`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowanceLedger {
    pub granted_units: u64,
    pub spent_units: u64,
    pub settled_ops: BTreeSet<String>,
    settled_details: BTreeMap<String, (String, u64)>,
    pending_intents: BTreeMap<String, (String, u64)>,
}

impl AllowanceLedger {
    pub fn replay_from_records(records: &[WitnessRecord], granted_units: u64) -> Self {
        let mut spent = 0u64;
        let mut settled = BTreeSet::new();
        let mut settled_details = BTreeMap::new();
        let mut pending_intents = BTreeMap::new();
        for rec in records {
            if rec.payload.get("method").and_then(JsonValue::as_str) != Some("allowance.spend") {
                continue;
            }
            let Some(units) = rec
                .payload
                .get("allowance_units")
                .and_then(JsonValue::as_u64)
            else {
                continue;
            };
            if units == 0 {
                continue;
            }
            match rec.kind {
                WitnessKind::OpIntent if !settled.contains(&rec.op_id) => {
                    pending_intents
                        .entry(rec.op_id.clone())
                        .or_insert_with(|| (rec.principal.clone(), units));
                }
                WitnessKind::OpCommit if settled.insert(rec.op_id.clone()) => {
                    spent = spent.saturating_add(units);
                    pending_intents.remove(&rec.op_id);
                    settled_details.insert(rec.op_id.clone(), (rec.principal.clone(), units));
                }
                _ => {}
            }
        }
        Self {
            granted_units,
            spent_units: spent,
            settled_ops: settled,
            settled_details,
            pending_intents,
        }
    }

    pub fn remaining(&self) -> u64 {
        self.granted_units.saturating_sub(self.spent_units)
    }

    pub fn spend(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        units: u64,
        drop_reply: bool,
    ) -> Result<Option<u64>, PlaneError> {
        if let Some((orig_principal, orig_units)) = self.settled_details.get(op_id) {
            if orig_principal != principal || *orig_units != units {
                return Err(PlaneError::InvalidInput(format!(
                    "AllowanceOpIdConflict: op_id `{op_id}` already settled with different principal or units"
                )));
            }
            return Ok(Some(self.remaining()));
        }
        if self.pending_intents.contains_key(op_id) {
            return Err(PlaneError::InvalidInput(format!(
                "AllowanceIntentUnresolved: op_id `{op_id}` has an uncommitted intent"
            )));
        }
        if units == 0 || units > self.remaining() {
            return Err(PlaneError::InvalidInput(format!(
                "AllowanceExhausted: requested {units}, remaining {}",
                self.remaining()
            )));
        }
        let units_i64 = u64_to_json_i64(units, "allowance_units")?;
        let next_spent = self
            .spent_units
            .checked_add(units)
            .ok_or_else(|| PlaneError::InvalidInput("spent_units overflow".into()))?;
        let _ = u64_to_json_i64(next_spent, "spent_units")?;
        witness.append(
            op_id,
            principal,
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("allowance.spend")),
                ("allowance_units", JsonValue::Int(units_i64)),
            ]),
        )?;
        self.pending_intents
            .insert(op_id.to_string(), (principal.to_string(), units));
        witness.append(
            op_id,
            principal,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("allowance.spend")),
                ("allowance_units", JsonValue::Int(units_i64)),
                ("effect_result", JsonValue::str_val("allowance_spent")),
            ]),
        )?;
        self.pending_intents.remove(op_id);
        self.spent_units = next_spent;
        self.settled_ops.insert(op_id.to_string());
        self.settled_details
            .insert(op_id.to_string(), (principal.to_string(), units));
        if drop_reply {
            Ok(None)
        } else {
            Ok(Some(self.remaining()))
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let ops: Vec<JsonValue> = self.settled_ops.iter().map(JsonValue::str_val).collect();
        JsonValue::obj(vec![
            ("granted_units", JsonValue::Int(self.granted_units as i64)),
            ("spent_units", JsonValue::Int(self.spent_units as i64)),
            ("remaining_units", JsonValue::Int(self.remaining() as i64)),
            ("settled_ops", JsonValue::Array(ops)),
        ])
    }
}

pub const EXPORT_REQUIRED_COMPONENTS: [&str; 3] =
    ["witness_segment", "atlas_checkpoint", "allowance_ledger"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedExportClosure {
    pub prefix_seq: u64,
    pub head_hash: String,
    pub granted_units: u64,
    pub atlas_digest: String,
    pub closure_digest: String,
    pub records: Vec<WitnessRecord>,
    pub allowance: AllowanceLedger,
    pub canonical_bytes: Vec<u8>,
}

/// Deterministically export a verified checkpoint closure for `1..=prefix_seq` (`fos-2abt`).
/// Calling twice on the same prefix yields byte-for-byte identical `canonical_bytes`.
pub fn export_checkpoint_closure(
    witness: &HostedWitness,
    prefix_seq: u64,
    granted_units: u64,
) -> Result<VerifiedExportClosure, PlaneError> {
    let head_hash = verify_prefix_chain(witness.records(), prefix_seq)?;
    let prefix = &witness.records()[..(prefix_seq as usize)];
    let atlas = HostedAtlas::rebuild_from_records(prefix)?;
    let allowance = AllowanceLedger::replay_from_records(prefix, granted_units);

    let witness_segment = JsonValue::Array(prefix.iter().map(WitnessRecord::to_json).collect());
    let atlas_checkpoint = atlas.to_query_json();
    let allowance_ledger = allowance.to_json();

    let ws_digest = blake3_hex(witness_segment.to_canonical_string().as_bytes());
    let ac_digest = blake3_hex(atlas_checkpoint.to_canonical_string().as_bytes());
    let al_digest = blake3_hex(allowance_ledger.to_canonical_string().as_bytes());

    let component_digests = JsonValue::obj(vec![
        ("allowance_ledger", JsonValue::str_val(&al_digest)),
        ("atlas_checkpoint", JsonValue::str_val(&ac_digest)),
        ("witness_segment", JsonValue::str_val(&ws_digest)),
    ]);
    let closure_digest = blake3_hex(
        format!(
            "FOS-EXPORT-CLOSURE-V1\0{prefix_seq}\0{head_hash}\0{granted_units}\0{}",
            component_digests.to_canonical_string()
        )
        .as_bytes(),
    );

    let prefix_seq_i64 = u64_to_json_i64(prefix_seq, "prefix_seq")?;
    let granted_units_i64 = u64_to_json_i64(granted_units, "granted_units")?;
    let _ = u64_to_json_i64(allowance.spent_units, "spent_units")?;
    let bundle_json = JsonValue::obj(vec![
        ("schema", JsonValue::Int(1)),
        ("prefix_seq", JsonValue::Int(prefix_seq_i64)),
        ("head_hash", JsonValue::str_val(&head_hash)),
        ("granted_units", JsonValue::Int(granted_units_i64)),
        ("component_digests", component_digests),
        ("closure_digest", JsonValue::str_val(&closure_digest)),
        (
            "components",
            JsonValue::obj(vec![
                ("allowance_ledger", allowance_ledger),
                ("atlas_checkpoint", atlas_checkpoint),
                ("witness_segment", witness_segment),
            ]),
        ),
    ]);
    let canonical_bytes = bundle_json.to_canonical_string().into_bytes();
    Ok(VerifiedExportClosure {
        prefix_seq,
        head_hash,
        granted_units,
        atlas_digest: ac_digest,
        closure_digest,
        records: prefix.to_vec(),
        allowance,
        canonical_bytes,
    })
}

/// Independently verify an exported checkpoint closure byte buffer (`fos-2abt`).
/// Fails closed if ANY referenced component is missing, altered, or inconsistent with replay.
pub fn verify_export_closure(raw_bytes: &[u8]) -> Result<VerifiedExportClosure, PlaneError> {
    const ALLOWED_TOP_KEYS: [&str; 7] = [
        "schema",
        "prefix_seq",
        "head_hash",
        "granted_units",
        "component_digests",
        "closure_digest",
        "components",
    ];
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| PlaneError::InvalidInput("export bundle is not valid utf-8".into()))?;
    let doc = parse_json(text).map_err(PlaneError::InvalidInput)?;
    let Some(top_map) = doc.as_object() else {
        return Err(PlaneError::InvalidInput(
            "export bundle must be a json object".into(),
        ));
    };
    for k in top_map.keys() {
        if !ALLOWED_TOP_KEYS.contains(&k.as_str()) {
            return Err(PlaneError::ChainTampered(format!(
                "UnexpectedExportTopLevelField: {k}"
            )));
        }
    }
    if raw_bytes != doc.to_canonical_string().as_bytes() {
        return Err(PlaneError::ChainTampered("NonCanonicalExportBundle".into()));
    }
    if doc.get("schema").and_then(|v| v.as_u64()) != Some(1) {
        return Err(PlaneError::InvalidInput(
            "unsupported export schema version".into(),
        ));
    }
    let prefix_seq = doc
        .get("prefix_seq")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| PlaneError::InvalidInput("missing prefix_seq".into()))?;
    let head_hash = doc
        .get("head_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| PlaneError::InvalidInput("missing head_hash".into()))?
        .to_string();
    let granted_units = doc
        .get("granted_units")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| PlaneError::InvalidInput("missing granted_units".into()))?;
    let declared_closure = doc
        .get("closure_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| PlaneError::InvalidInput("missing closure_digest".into()))?
        .to_string();
    let comp_digests = doc
        .get("component_digests")
        .ok_or_else(|| PlaneError::InvalidInput("missing component_digests".into()))?;
    let components = doc
        .get("components")
        .ok_or_else(|| PlaneError::InvalidInput("missing components".into()))?;
    if let JsonValue::Object(map) = comp_digests {
        for k in map.keys() {
            if !EXPORT_REQUIRED_COMPONENTS.contains(&k.as_str()) {
                return Err(PlaneError::ChainTampered(format!(
                    "UnexpectedCheckpointComponentDigest: {k}"
                )));
            }
        }
    } else {
        return Err(PlaneError::InvalidInput(
            "component_digests must be an object".into(),
        ));
    }
    if let JsonValue::Object(map) = components {
        for k in map.keys() {
            if !EXPORT_REQUIRED_COMPONENTS.contains(&k.as_str()) {
                return Err(PlaneError::ChainTampered(format!(
                    "UnexpectedCheckpointComponent: {k}"
                )));
            }
        }
    } else {
        return Err(PlaneError::InvalidInput(
            "components must be an object".into(),
        ));
    }

    // Check every required referenced component exists AND matches its digest!
    let mut verified_digests: BTreeMap<&str, String> = BTreeMap::new();
    for name in EXPORT_REQUIRED_COMPONENTS {
        let comp = components.get(name).ok_or_else(|| {
            PlaneError::ChainTampered(format!("MissingCheckpointComponent: {name}"))
        })?;
        let declared = comp_digests
            .get(name)
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                PlaneError::ChainTampered(format!("MissingCheckpointComponentDigest: {name}"))
            })?;
        let actual = blake3_hex(comp.to_canonical_string().as_bytes());
        if !ct_eq(actual.as_bytes(), declared.as_bytes()) {
            return Err(PlaneError::ChainTampered(format!(
                "ComponentDigestMismatch:{name}"
            )));
        }
        verified_digests.insert(name, actual);
    }

    let recomputed_comp_obj = JsonValue::obj(vec![
        (
            "allowance_ledger",
            JsonValue::str_val(&verified_digests["allowance_ledger"]),
        ),
        (
            "atlas_checkpoint",
            JsonValue::str_val(&verified_digests["atlas_checkpoint"]),
        ),
        (
            "witness_segment",
            JsonValue::str_val(&verified_digests["witness_segment"]),
        ),
    ]);
    let recomputed_closure = blake3_hex(
        format!(
            "FOS-EXPORT-CLOSURE-V1\0{prefix_seq}\0{head_hash}\0{granted_units}\0{}",
            recomputed_comp_obj.to_canonical_string()
        )
        .as_bytes(),
    );
    if !ct_eq(recomputed_closure.as_bytes(), declared_closure.as_bytes()) {
        return Err(PlaneError::ChainTampered("ClosureDigestMismatch".into()));
    }

    // Parse Witness segment and independently verify hash chain from GENESIS_HASH!
    let ws_arr = match components.get("witness_segment") {
        Some(JsonValue::Array(arr)) => arr,
        _ => {
            return Err(PlaneError::ChainTampered(
                "witness_segment not array".into(),
            ));
        }
    };
    if ws_arr.len() as u64 != prefix_seq {
        return Err(PlaneError::ChainTampered(format!(
            "witness_segment length {} != prefix_seq {prefix_seq}",
            ws_arr.len()
        )));
    }
    let mut records = Vec::with_capacity(ws_arr.len());
    for item in ws_arr {
        records.push(WitnessRecord::from_json(item)?);
    }
    let replayed_head = verify_prefix_chain(&records, prefix_seq)?;
    if !ct_eq(replayed_head.as_bytes(), head_hash.as_bytes()) {
        return Err(PlaneError::ChainTampered("ReplayedHeadHashMismatch".into()));
    }

    // Independently rebuild Atlas & AllowanceLedger from the verified Witness prefix!
    let replayed_atlas = HostedAtlas::rebuild_from_records(&records)?;
    let replayed_atlas_digest = blake3_hex(
        replayed_atlas
            .to_query_json()
            .to_canonical_string()
            .as_bytes(),
    );
    if !ct_eq(
        replayed_atlas_digest.as_bytes(),
        verified_digests["atlas_checkpoint"].as_bytes(),
    ) {
        return Err(PlaneError::ChainTampered(
            "AtlasCheckpointReplayMismatch".into(),
        ));
    }
    let replayed_allowance = AllowanceLedger::replay_from_records(&records, granted_units);
    if replayed_allowance.spent_units > granted_units
        || u64_to_json_i64(replayed_allowance.spent_units, "spent_units").is_err()
    {
        return Err(PlaneError::ChainTampered(
            "AllowanceLedgerOverspentOrOverflow".into(),
        ));
    }
    let replayed_al_digest = blake3_hex(
        replayed_allowance
            .to_json()
            .to_canonical_string()
            .as_bytes(),
    );
    if !ct_eq(
        replayed_al_digest.as_bytes(),
        verified_digests["allowance_ledger"].as_bytes(),
    ) {
        return Err(PlaneError::ChainTampered(
            "AllowanceLedgerReplayMismatch".into(),
        ));
    }

    Ok(VerifiedExportClosure {
        prefix_seq,
        head_hash,
        granted_units,
        atlas_digest: replayed_atlas_digest,
        closure_digest: declared_closure,
        records,
        allowance: replayed_allowance,
        canonical_bytes: raw_bytes.to_vec(),
    })
}

pub struct RestoredProfile {
    pub witness: HostedWitness,
    pub atlas: HostedAtlas,
    pub allowance: AllowanceLedger,
    pub atlas_digest: String,
}

/// Restore strictly from verified export bytes into a brand-new isolated profile (`fos-c42v`).
pub fn restore_into_fresh_profile(
    raw_bytes: &[u8],
    fresh_profile_root: &Path,
) -> Result<RestoredProfile, PlaneError> {
    let verified = verify_export_closure(raw_bytes)?;
    ProfileJail::validate_root_path(fresh_profile_root)?;
    // The log of a server has another name than the one that is written here, so
    // looking for one of them is not enough. This comes first, because opening a
    // profile changes the mode of its directory.
    match fs::read_dir(fresh_profile_root).map(|mut there| there.next().is_some()) {
        Ok(true) => {
            return Err(PlaneError::InvalidInput(
                "restore target profile must be completely empty".into(),
            ));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(PlaneError::Io(e.to_string()));
        }
        Ok(false) | Err(_) => {}
    }
    let jail = ProfileJail::open(fresh_profile_root)?;
    // All in one step. With a sync for each record, a client stops waiting before
    // a long log is restored (`fos-zckc7.23`). Opening it checks every line.
    let mut lines = String::new();
    for rec in &verified.records {
        lines.push_str(&rec.to_json().to_canonical_string());
        lines.push('\n');
    }
    durable::replace(
        &jail.resolve_rel("witness.jsonl")?,
        lines.as_bytes(),
        Some(0o600),
    )?;
    let witness = HostedWitness::open(&jail, "witness.jsonl")?;
    witness.require_settled()?;
    if witness.head_seq() != verified.prefix_seq || witness.head_hash() != verified.head_hash {
        return Err(PlaneError::ChainTampered(
            "restored Witness record hash diverged from export".into(),
        ));
    }
    let atlas = HostedAtlas::rebuild_from_records(witness.records())?;
    atlas.persist(&jail, "atlas.json")?;
    let allowance = AllowanceLedger::replay_from_records(witness.records(), verified.granted_units);
    let atlas_digest = blake3_hex(atlas.to_query_json().to_canonical_string().as_bytes());
    if atlas_digest != verified.atlas_digest {
        return Err(PlaneError::ChainTampered(
            "restored Atlas digest mismatch".into(),
        ));
    }
    Ok(RestoredProfile {
        witness,
        atlas,
        allowance,
        atlas_digest,
    })
}

/// Integrated `STA.10` + `STA.11` runner (`fos-kv9h`, `fos-ppr6`, `fos-2abt`, `fos-c42v`).
pub fn run_sta10_sta11_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let src_dir = profile_root.join(format!("src-{run_id}-{attempt}"));
    let restore_dir = profile_root.join(format!("restore-{run_id}-{attempt}"));
    let jail = ProfileJail::open(&src_dir)?;
    let mut witness = HostedWitness::open(&jail, "witness.jsonl")?;

    // Populate initial records and allowance spend.
    witness.append(
        "op-s1",
        "agent:alpha",
        WitnessKind::SessionRegister,
        JsonValue::obj(vec![
            ("session_id", JsonValue::str_val("sess-1")),
            ("alias", JsonValue::str_val("alpha")),
            ("zone_id", JsonValue::str_val("zone-hosted-1")),
            ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
        ]),
    )?;
    let mut ledger = AllowanceLedger::replay_from_records(witness.records(), 5);
    let rem1 = ledger.spend(&mut witness, "op-allow-1", "agent:alpha", 3, false)?;
    assert_eq!(rem1, Some(2));

    // Capture authenticated anchor at seq 3 (`fos-kv9h`), then append MORE writes!
    let anchor = capture_anchor(&witness, 1, witness.head_seq(), "atlas_state")?;
    // Spend the LAST remaining 2 units with a DROPPED reply (`fos-c42v`)!
    let lost = ledger.spend(&mut witness, "op-allow-last", "agent:alpha", 2, true)?;
    let lost_reply_ok = lost.is_none() && ledger.remaining() == 0;

    // 1. `fos-kv9h`: re-evaluate anchor at seq 3 after later writes -> identical result_hash;
    //    reject same-sequence divergent chain!
    let reeval_ok = matches!(
        verify_anchor(&witness, 1, &anchor)?,
        AsOfOutcome::Verified { ref result_hash, .. } if result_hash == &anchor.result_hash
    );
    let div_dir = profile_root.join(format!("div-{run_id}-{attempt}"));
    let div_jail = ProfileJail::open(&div_dir)?;
    let mut div_witness = HostedWitness::open(&div_jail, "witness.jsonl")?;
    for i in 1..=anchor.cut_seq {
        div_witness.append(
            &format!("div-op-{i}"),
            "agent:forger",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![("note", JsonValue::str_val("divergent"))]),
        )?;
    }
    let divergent_rejected = matches!(
        verify_anchor(&div_witness, 1, &anchor),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("DivergentChainAtSequence")
    );
    let kv9h_ok = reeval_ok && divergent_rejected;

    // 2. `fos-ppr6`: cut past retention floor -> Unknown(HistoryTruncated);
    //    uncaptured live table -> Unknown(UncapturedLiveTable)!
    let truncated_unknown = matches!(
        query_as_of(&witness, 3, 2, "atlas_state")?,
        AsOfOutcome::Unknown {
            reason: UnknownReason::HistoryTruncated {
                requested_seq: 2,
                retention_floor_seq: 3
            }
        }
    );
    let uncaptured_unknown = matches!(
        query_as_of(&witness, 1, witness.head_seq(), "live_kernel_threads")?,
        AsOfOutcome::Unknown {
            reason: UnknownReason::UncapturedLiveTable { ref table }
        } if table == "live_kernel_threads"
    );
    let ppr6_ok = truncated_unknown && uncaptured_unknown;

    // 3. `fos-2abt`: export fixed prefix twice -> identical bytes; omit 1 component -> verification fails!
    let exp1 = export_checkpoint_closure(&witness, witness.head_seq(), 5)?;
    let exp2 = export_checkpoint_closure(&witness, witness.head_seq(), 5)?;
    let deterministic_export = exp1.canonical_bytes == exp2.canonical_bytes;
    let mut parsed = parse_json(std::str::from_utf8(&exp1.canonical_bytes).unwrap_or(""))
        .map_err(PlaneError::InvalidInput)?;
    if let JsonValue::Object(ref mut top) = parsed
        && let Some(JsonValue::Object(comps)) = top.get_mut("components")
    {
        comps.remove("atlas_checkpoint");
    }
    let omitted_comp_rejected = matches!(
        verify_export_closure(parsed.to_canonical_string().as_bytes()),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("MissingCheckpointComponent")
    );
    let abt2_ok = deterministic_export && omitted_comp_rejected;

    // 4. `fos-c42v`: restore from exports alone into fresh profile -> matches genesis replay & prevents 2nd spend!
    let mut restored = restore_into_fresh_profile(&exp1.canonical_bytes, &restore_dir)?;
    let genesis_atlas = HostedAtlas::rebuild_from_records(witness.records())?;
    let genesis_digest = blake3_hex(
        genesis_atlas
            .to_query_json()
            .to_canonical_string()
            .as_bytes(),
    );
    let second_spend_blocked = matches!(
        restored.allowance.spend(&mut restored.witness, "op-allow-extra", "agent:alpha", 1, false),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceExhausted")
    );
    let c42v_ok = lost_reply_ok
        && restored.atlas_digest == genesis_digest
        && restored.allowance.remaining() == 0
        && second_spend_blocked;

    let attempt_i64 = u64_to_json_i64(attempt, "attempt")?;
    let all_passed = kv9h_ok && ppr6_ok && abt2_ok && c42v_ok;
    Ok(JsonValue::obj(vec![
        ("target", JsonValue::str_val("hosted-plane/sta10-sta11")),
        ("embedding", JsonValue::str_val("Hosted")),
        ("run_id", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt_i64)),
        ("fos_kv9h", JsonValue::Bool(kv9h_ok)),
        ("fos_ppr6", JsonValue::Bool(ppr6_ok)),
        ("fos_2abt", JsonValue::Bool(abt2_ok)),
        ("fos_c42v", JsonValue::Bool(c42v_ok)),
        (
            "export_closure_digest",
            JsonValue::str_val(&exp1.closure_digest),
        ),
        (
            "restored_atlas_digest",
            JsonValue::str_val(&restored.atlas_digest),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
