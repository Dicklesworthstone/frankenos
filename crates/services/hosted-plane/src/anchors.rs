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
    LogEndUnsettled,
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

pub(crate) fn verify_prefix_chain(
    records: &[WitnessRecord],
    cut_seq: u64,
) -> Result<String, PlaneError> {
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
/// Returns typed `Unknown` for uncaptured live tables, an unsettled Witness log tail,
/// future cuts, or truncated history—NEVER silently falling back to live state or
/// certifying a cut over an unsettled log end.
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
    if witness.unsettled().is_some() {
        return Ok(AsOfOutcome::Unknown {
            reason: UnknownReason::LogEndUnsettled,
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

/// Observed outcome of an unresolved allowance intent (`fos-c42v`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllowanceOutcome {
    /// Confirmed actual consumption (`0` releases the reservation when the
    /// effect did not run; `1..=intent_units` records partial or full spend).
    Settled { actual_units: u64 },
    /// Outcome could not be confirmed; reserved units stay counted as used.
    Unknown,
}

/// Who attests the observed outcome when settling an unresolved allowance intent (`fos-c42v`).
/// The spender itself may only confirm full consumption; reducing or releasing reserved
/// units requires an independent operator or effect broker principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllowanceSettler {
    /// The spending principal itself; may only settle for the full reserved units.
    Spender(String),
    /// An independent operator principal authorized to attest observed consumption.
    Operator(String),
    /// An independent broker that carried out (or observed non-execution of) the effect.
    Broker(String),
}

impl AllowanceSettler {
    pub fn principal(&self) -> &str {
        match self {
            Self::Spender(p) | Self::Operator(p) | Self::Broker(p) => p,
        }
    }

    pub fn role_str(&self) -> &'static str {
        match self {
            Self::Spender(_) => "spender",
            Self::Operator(_) => "operator",
            Self::Broker(_) => "broker",
        }
    }

    fn may_reduce_reservation(&self, intent_principal: &str) -> bool {
        match self {
            Self::Spender(_) => false,
            Self::Operator(p) | Self::Broker(p) => !p.is_empty() && p != intent_principal,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SettledRecord {
    intent_principal: String,
    settled_by: String,
    settled_by_role: String,
    units: u64,
}

/// Deterministic allowance spend ledger replayed strictly from Witness `OpIntent`/`OpCommit` records (`fos-c42v`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowanceLedger {
    pub granted_units: u64,
    pub spent_units: u64,
    pub settled_ops: BTreeSet<String>,
    settled_details: BTreeMap<String, SettledRecord>,
    pending_intents: BTreeMap<String, (String, u64)>,
}

impl AllowanceLedger {
    pub fn replay_from_records(records: &[WitnessRecord], granted_units: u64) -> Self {
        let mut spent = 0u64;
        let mut settled = BTreeSet::new();
        let mut settled_details = BTreeMap::new();
        let mut pending_intents: BTreeMap<String, (String, u64)> = BTreeMap::new();
        for rec in records {
            let Some(method) = rec.payload.get("method").and_then(JsonValue::as_str) else {
                continue;
            };
            let Some(units) = rec
                .payload
                .get("allowance_units")
                .and_then(JsonValue::as_u64)
            else {
                continue;
            };
            match (rec.kind, method) {
                (WitnessKind::OpIntent, "allowance.spend")
                    if units > 0 && !settled.contains(&rec.op_id) =>
                {
                    pending_intents
                        .entry(rec.op_id.clone())
                        .or_insert_with(|| (rec.principal.clone(), units));
                }
                (WitnessKind::OpCommit, "allowance.spend") if !settled.contains(&rec.op_id) => {
                    if let Some((intent_principal, intent_units)) =
                        pending_intents.get(&rec.op_id).cloned()
                    {
                        if intent_principal != rec.principal || units == 0 {
                            continue;
                        }
                        let charged = units.max(intent_units);
                        pending_intents.remove(&rec.op_id);
                        settled.insert(rec.op_id.clone());
                        spent = spent.saturating_add(charged);
                        settled_details.insert(
                            rec.op_id.clone(),
                            SettledRecord {
                                intent_principal,
                                settled_by: rec.principal.clone(),
                                settled_by_role: "spender".to_string(),
                                units: charged,
                            },
                        );
                    } else if units > 0
                        && rec.payload.get("settled").and_then(JsonValue::as_bool) != Some(true)
                    {
                        settled.insert(rec.op_id.clone());
                        spent = spent.saturating_add(units);
                        settled_details.insert(
                            rec.op_id.clone(),
                            SettledRecord {
                                intent_principal: rec.principal.clone(),
                                settled_by: rec.principal.clone(),
                                settled_by_role: "spender".to_string(),
                                units,
                            },
                        );
                    }
                }
                (WitnessKind::OpCommit, "allowance.settle") => {
                    if rec.payload.get("settled").and_then(JsonValue::as_bool) != Some(true) {
                        continue;
                    }
                    let Some(target_op_id) =
                        rec.payload.get("target_op_id").and_then(JsonValue::as_str)
                    else {
                        continue;
                    };
                    if settled.contains(target_op_id) {
                        continue;
                    }
                    let Some((intent_principal, intent_units)) =
                        pending_intents.get(target_op_id).cloned()
                    else {
                        continue;
                    };
                    let Some(settled_by) =
                        rec.payload.get("settled_by").and_then(JsonValue::as_str)
                    else {
                        continue;
                    };
                    let Some(role) = rec
                        .payload
                        .get("settled_by_role")
                        .and_then(JsonValue::as_str)
                    else {
                        continue;
                    };
                    let Some(rec_intent_principal) = rec
                        .payload
                        .get("intent_principal")
                        .and_then(JsonValue::as_str)
                    else {
                        continue;
                    };
                    if settled_by.is_empty()
                        || settled_by != rec.principal
                        || rec_intent_principal != intent_principal
                        || units > intent_units
                    {
                        continue;
                    }
                    let authorized = match role {
                        "spender" => rec.principal == intent_principal && units == intent_units,
                        "operator" | "broker" => rec.principal != intent_principal,
                        _ => false,
                    };
                    if !authorized {
                        continue;
                    }
                    pending_intents.remove(target_op_id);
                    settled.insert(target_op_id.to_string());
                    spent = spent.saturating_add(units);
                    settled_details.insert(
                        target_op_id.to_string(),
                        SettledRecord {
                            intent_principal,
                            settled_by: rec.principal.clone(),
                            settled_by_role: role.to_string(),
                            units,
                        },
                    );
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

    pub fn pending_units(&self) -> u64 {
        self.pending_intents
            .values()
            .fold(0u64, |acc, &(_, units)| acc.saturating_add(units))
    }

    pub fn remaining(&self) -> u64 {
        self.granted_units
            .saturating_sub(self.spent_units.saturating_add(self.pending_units()))
    }

    /// Settle an unresolved `allowance.spend` intent with its observed outcome.
    /// The spending principal (`AllowanceSettler::Spender`) may only settle for the
    /// full reserved units. Settling for fewer units (including `0` to release an
    /// unspent reservation) requires an independent `AllowanceSettler::Operator` or
    /// `AllowanceSettler::Broker`, recorded on the commit and checked identically on
    /// replay. `AllowanceOutcome::Unknown` leaves the reservation counted as used.
    pub fn settle(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        settler: &AllowanceSettler,
        outcome: AllowanceOutcome,
    ) -> Result<u64, PlaneError> {
        if settler.principal().is_empty() {
            return Err(PlaneError::InvalidInput(
                "AllowanceInvalidSettler: settler principal must be non-empty".into(),
            ));
        }
        if let Some(orig) = self.settled_details.get(op_id) {
            return match outcome {
                AllowanceOutcome::Settled { actual_units }
                    if orig.settled_by == settler.principal()
                        && orig.settled_by_role == settler.role_str()
                        && orig.units == actual_units =>
                {
                    Ok(self.remaining())
                }
                _ => Err(PlaneError::InvalidInput(format!(
                    "AllowanceOpIdConflict: op_id `{op_id}` already settled by `{}` ({}) for {} units",
                    orig.settled_by, orig.settled_by_role, orig.units
                ))),
            };
        }
        let Some((intent_principal, intent_units)) = self.pending_intents.get(op_id).cloned()
        else {
            return Err(PlaneError::InvalidInput(format!(
                "AllowanceUnknownIntent: no pending intent for op_id `{op_id}`"
            )));
        };
        match settler {
            AllowanceSettler::Spender(p) if p != &intent_principal => {
                return Err(PlaneError::InvalidInput(format!(
                    "AllowancePrincipalMismatch: pending intent `{op_id}` belongs to `{intent_principal}`, not `{p}`"
                )));
            }
            AllowanceSettler::Operator(p) | AllowanceSettler::Broker(p)
                if p == &intent_principal =>
            {
                return Err(PlaneError::InvalidInput(format!(
                    "AllowanceSelfReleaseForbidden: `{p}` cannot settle its own pending intent `{op_id}` as {}",
                    settler.role_str()
                )));
            }
            _ => {}
        }
        match outcome {
            AllowanceOutcome::Unknown => Ok(self.remaining()),
            AllowanceOutcome::Settled { actual_units } => {
                if actual_units > intent_units {
                    return Err(PlaneError::InvalidInput(format!(
                        "AllowanceSettlementExceedsIntent: op_id `{op_id}` actual_units {actual_units} exceeds reserved {intent_units}"
                    )));
                }
                if actual_units < intent_units && !settler.may_reduce_reservation(&intent_principal)
                {
                    return Err(PlaneError::InvalidInput(format!(
                        "AllowanceSelfReleaseForbidden: spender `{}` may only settle `{op_id}` for the full {intent_units} reserved units; settling for {actual_units} requires an independent operator or effect broker",
                        settler.principal()
                    )));
                }
                let units_i64 = u64_to_json_i64(actual_units, "allowance_units")?;
                let next_spent = self
                    .spent_units
                    .checked_add(actual_units)
                    .ok_or_else(|| PlaneError::InvalidInput("spent_units overflow".into()))?;
                let _ = u64_to_json_i64(next_spent, "spent_units")?;
                let effect_result = if actual_units == 0 {
                    "allowance_released"
                } else {
                    "allowance_spent"
                };
                let settle_op_id = format!("allowance.settle:{op_id}");
                witness.append(
                    &settle_op_id,
                    settler.principal(),
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("allowance.settle")),
                        ("target_op_id", JsonValue::str_val(op_id)),
                        ("allowance_units", JsonValue::Int(units_i64)),
                        ("intent_principal", JsonValue::str_val(&intent_principal)),
                        ("settled", JsonValue::Bool(true)),
                        ("settled_by", JsonValue::str_val(settler.principal())),
                        ("settled_by_role", JsonValue::str_val(settler.role_str())),
                        ("effect_result", JsonValue::str_val(effect_result)),
                    ]),
                )?;
                self.pending_intents.remove(op_id);
                self.spent_units = next_spent;
                self.settled_ops.insert(op_id.to_string());
                self.settled_details.insert(
                    op_id.to_string(),
                    SettledRecord {
                        intent_principal,
                        settled_by: settler.principal().to_string(),
                        settled_by_role: settler.role_str().to_string(),
                        units: actual_units,
                    },
                );
                Ok(self.remaining())
            }
        }
    }

    pub fn spend(
        &mut self,
        witness: &mut HostedWitness,
        op_id: &str,
        principal: &str,
        units: u64,
        drop_reply: bool,
    ) -> Result<Option<u64>, PlaneError> {
        if let Some(orig) = self.settled_details.get(op_id) {
            if orig.intent_principal != principal || orig.units != units {
                return Err(PlaneError::InvalidInput(format!(
                    "AllowanceOpIdConflict: op_id `{op_id}` already settled with different principal or units"
                )));
            }
            return Ok(Some(self.remaining()));
        }
        if let Some((pending_principal, pending_for_op)) = self.pending_intents.get(op_id) {
            if pending_principal != principal {
                return Err(PlaneError::InvalidInput(format!(
                    "AllowanceOpIdConflict: op_id `{op_id}` already pending for another principal"
                )));
            }
            return Err(PlaneError::InvalidInput(format!(
                "AllowanceIntentUnresolved: op_id `{op_id}` has an uncommitted intent holding {pending_for_op} pending_units; call settle with its observed outcome"
            )));
        }
        if units == 0 {
            return Err(PlaneError::InvalidInput(
                "AllowanceInvalidUnits: requested 0 units; spend must request at least 1 unit"
                    .into(),
            ));
        }
        if units > self.remaining() {
            let pending = self.pending_units();
            if pending > 0 {
                let mut own_ops = Vec::new();
                let mut other_count = 0usize;
                let mut other_units = 0u64;
                for (pending_op_id, (owner, held)) in &self.pending_intents {
                    if owner == principal {
                        own_ops.push(pending_op_id.as_str());
                    } else {
                        other_count += 1;
                        other_units = other_units.saturating_add(*held);
                    }
                }
                let detail = match (own_ops.is_empty(), other_count) {
                    (false, 0) => format!(
                        "held by pending_units={pending} in unresolved intent(s) [{}]",
                        own_ops.join(", ")
                    ),
                    (false, n) => format!(
                        "held by pending_units={pending} (own unresolved intent(s) [{}], plus {n} other pending operation(s) holding {other_units} units)",
                        own_ops.join(", ")
                    ),
                    (true, n) => format!(
                        "held by pending_units={pending} across {n} other pending operation(s)"
                    ),
                };
                return Err(PlaneError::InvalidInput(format!(
                    "AllowanceExhausted: requested {units}, remaining {}, {detail}",
                    self.remaining(),
                )));
            }
            return Err(PlaneError::InvalidInput(format!(
                "AllowanceExhausted: requested {units}, remaining {}",
                self.remaining()
            )));
        }
        let units_i64 = u64_to_json_i64(units, "allowance_units")?;
        let next_used = self
            .spent_units
            .checked_add(self.pending_units())
            .and_then(|used| used.checked_add(units))
            .ok_or_else(|| PlaneError::InvalidInput("spent_units overflow".into()))?;
        let _ = u64_to_json_i64(next_used, "spent_units")?;
        let next_spent = self
            .spent_units
            .checked_add(units)
            .ok_or_else(|| PlaneError::InvalidInput("spent_units overflow".into()))?;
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
        self.settled_details.insert(
            op_id.to_string(),
            SettledRecord {
                intent_principal: principal.to_string(),
                settled_by: principal.to_string(),
                settled_by_role: "spender".to_string(),
                units,
            },
        );
        if drop_reply {
            Ok(None)
        } else {
            Ok(Some(self.remaining()))
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let ops: Vec<JsonValue> = self.settled_ops.iter().map(JsonValue::str_val).collect();
        JsonValue::obj(vec![
            ("granted_units", JsonValue::from(self.granted_units)),
            ("spent_units", JsonValue::from(self.spent_units)),
            ("pending_units", JsonValue::from(self.pending_units())),
            ("remaining_units", JsonValue::from(self.remaining())),
            ("settled_ops", JsonValue::Array(ops)),
        ])
    }

    /// Pre-`pending_units` export layout so older verified exports still open cleanly.
    fn to_legacy_json(&self) -> JsonValue {
        let ops: Vec<JsonValue> = self.settled_ops.iter().map(JsonValue::str_val).collect();
        let legacy_remaining = self.granted_units.saturating_sub(self.spent_units);
        JsonValue::obj(vec![
            ("granted_units", JsonValue::from(self.granted_units)),
            ("spent_units", JsonValue::from(self.spent_units)),
            ("remaining_units", JsonValue::from(legacy_remaining)),
            ("settled_ops", JsonValue::Array(ops)),
        ])
    }
}

pub const EXPORT_REQUIRED_COMPONENTS: [&str; 3] =
    ["witness_segment", "atlas_checkpoint", "allowance_ledger"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedExportClosure {
    /// The log in it is a copy with only the records that one agent may read, so nobody can check on it
    /// whether the end of a foreign lease was approved.
    pub scoped: bool,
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
/// Refuses while `witness` has an unsettled tail.
pub fn export_checkpoint_closure(
    witness: &HostedWitness,
    prefix_seq: u64,
    granted_units: u64,
) -> Result<VerifiedExportClosure, PlaneError> {
    witness.require_settled()?;
    export_checkpoint_closure_records(witness.records(), prefix_seq, granted_units)
}

/// Same as [`export_checkpoint_closure`] over an in-memory verified record slice (`#59912`).
pub fn export_checkpoint_closure_records(
    records: &[WitnessRecord],
    prefix_seq: u64,
    granted_units: u64,
) -> Result<VerifiedExportClosure, PlaneError> {
    export_closure(records, prefix_seq, granted_units, false)
}

/// Export the copy of the log that one agent may read. The bundle says that it is one.
pub(crate) fn export_scoped_closure_records(
    records: &[WitnessRecord],
    prefix_seq: u64,
    granted_units: u64,
) -> Result<VerifiedExportClosure, PlaneError> {
    export_closure(records, prefix_seq, granted_units, true)
}

fn rebuild(records: &[WitnessRecord], scoped: bool) -> Result<HostedAtlas, PlaneError> {
    if scoped {
        HostedAtlas::rebuild_from_scoped_records(records)
    } else {
        HostedAtlas::rebuild_from_records(records)
    }
}

/// The digest over a bundle's head and components. A scoped bundle has a domain of its own, so taking its mark
/// away, or giving one to another bundle, breaks the digest.
fn closure_digest(
    scoped: bool,
    prefix_seq: u64,
    head_hash: &str,
    granted_units: u64,
    component_digests: &JsonValue,
) -> String {
    let domain = if scoped {
        "FOS-EXPORT-CLOSURE-SCOPED-V1"
    } else {
        "FOS-EXPORT-CLOSURE-V1"
    };
    let components = component_digests.to_canonical_string();
    blake3_hex(
        format!("{domain}\0{prefix_seq}\0{head_hash}\0{granted_units}\0{components}").as_bytes(),
    )
}

fn export_closure(
    records: &[WitnessRecord],
    prefix_seq: u64,
    granted_units: u64,
    scoped: bool,
) -> Result<VerifiedExportClosure, PlaneError> {
    let head_hash = verify_prefix_chain(records, prefix_seq)?;
    let prefix = &records[..(prefix_seq as usize)];
    let atlas = rebuild(prefix, scoped)?;
    let allowance = AllowanceLedger::replay_from_records(prefix, granted_units);

    let witness_segment = JsonValue::Array(prefix.iter().map(WitnessRecord::to_json).collect());
    let atlas_checkpoint = if scoped {
        atlas.to_scoped_checkpoint_json()
    } else {
        atlas.to_query_json()
    };
    let allowance_ledger = allowance.to_json();

    let ws_digest = blake3_hex(witness_segment.to_canonical_string().as_bytes());
    let ac_digest = blake3_hex(atlas_checkpoint.to_canonical_string().as_bytes());
    let al_digest = blake3_hex(allowance_ledger.to_canonical_string().as_bytes());

    let component_digests = JsonValue::obj(vec![
        ("allowance_ledger", JsonValue::str_val(&al_digest)),
        ("atlas_checkpoint", JsonValue::str_val(&ac_digest)),
        ("witness_segment", JsonValue::str_val(&ws_digest)),
    ]);
    let closure_digest = closure_digest(
        scoped,
        prefix_seq,
        &head_hash,
        granted_units,
        &component_digests,
    );

    let prefix_seq_i64 = u64_to_json_i64(prefix_seq, "prefix_seq")?;
    let granted_units_i64 = u64_to_json_i64(granted_units, "granted_units")?;
    let _ = u64_to_json_i64(allowance.spent_units, "spent_units")?;
    let mut bundle = vec![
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
    ];
    bundle.extend(scoped.then_some(("scoped", JsonValue::Bool(true))));
    let canonical_bytes = JsonValue::obj(bundle).to_canonical_string().into_bytes();
    Ok(VerifiedExportClosure {
        scoped,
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
    const ALLOWED_TOP_KEYS: [&str; 8] = [
        "schema",
        "scoped",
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
    let scoped = match doc.get("scoped") {
        None => false,
        Some(JsonValue::Bool(true)) => true,
        Some(_) => {
            return Err(PlaneError::ChainTampered(
                "`scoped` is `true` or it is not there".into(),
            ));
        }
    };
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
    let recomputed_closure = closure_digest(
        scoped,
        prefix_seq,
        &head_hash,
        granted_units,
        &recomputed_comp_obj,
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
    let replayed_atlas = rebuild(&records, scoped)?;
    let expected_atlas = if scoped {
        replayed_atlas.to_scoped_checkpoint_json()
    } else {
        replayed_atlas.to_query_json()
    };
    let replayed_atlas_digest = blake3_hex(expected_atlas.to_canonical_string().as_bytes());
    if !ct_eq(
        replayed_atlas_digest.as_bytes(),
        verified_digests["atlas_checkpoint"].as_bytes(),
    ) {
        return Err(PlaneError::ChainTampered(
            "AtlasCheckpointReplayMismatch".into(),
        ));
    }
    let replayed_allowance = AllowanceLedger::replay_from_records(&records, granted_units);
    let reserved_total = replayed_allowance
        .spent_units
        .checked_add(replayed_allowance.pending_units());
    if reserved_total.is_none_or(|used| used > granted_units)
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
    let legacy_al_ok = components
        .get("allowance_ledger")
        .and_then(JsonValue::as_object)
        .is_some_and(|obj| !obj.contains_key("pending_units"))
        && ct_eq(
            blake3_hex(
                replayed_allowance
                    .to_legacy_json()
                    .to_canonical_string()
                    .as_bytes(),
            )
            .as_bytes(),
            verified_digests["allowance_ledger"].as_bytes(),
        );
    if !ct_eq(
        replayed_al_digest.as_bytes(),
        verified_digests["allowance_ledger"].as_bytes(),
    ) && !legacy_al_ok
    {
        return Err(PlaneError::ChainTampered(
            "AllowanceLedgerReplayMismatch".into(),
        ));
    }

    Ok(VerifiedExportClosure {
        scoped,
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
    let atlas = rebuild(witness.records(), verified.scoped)?;
    let expected_atlas = if verified.scoped {
        atlas.persist_scoped(&jail, "atlas.json")?;
        atlas.to_scoped_checkpoint_json()
    } else {
        atlas.persist(&jail, "atlas.json")?;
        atlas.to_query_json()
    };
    let allowance = AllowanceLedger::replay_from_records(witness.records(), verified.granted_units);
    let atlas_digest = blake3_hex(expected_atlas.to_canonical_string().as_bytes());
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
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("situation.read")),
                ("note", JsonValue::str_val("divergent")),
            ]),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::{DiskStep, settle_tests};

    #[test]
    fn fos_c42v_crash_between_intent_and_commit_reserves_allowance_across_restore() {
        let root = crate::witness::short_test_dir("anc-crash");
        if root.exists() {
            fs::remove_dir_all(&root).expect("clean prior dir");
        }
        let src_dir = root.join("src");
        let restore_dir = root.join("restore");
        let jail = ProfileJail::open(&src_dir).expect("jail");
        let mut witness = HostedWitness::open(&jail, "witness.jsonl").expect("witness");
        let mut ledger = AllowanceLedger::replay_from_records(witness.records(), 5);

        // Fail the second write (OpCommit) after OpIntent is durably recorded on disk.
        settle_tests::fail_after(1, &[DiskStep::Write]);
        let crashed = ledger.spend(&mut witness, "op-crash", "agent:alpha", 5, false);
        assert!(crashed.is_err(), "simulated disk failure on OpCommit");
        assert!(settle_tests::all_failed());

        // 1. Live ledger must conservatively hold the 5 pending units so a second
        //    spend cannot double-spend past the 5-unit grant, and to_json reports why.
        assert_eq!(ledger.pending_units(), 5);
        assert_eq!(ledger.remaining(), 0, "pending intent must reserve units");
        assert_eq!(
            ledger
                .to_json()
                .get("pending_units")
                .and_then(JsonValue::as_u64),
            Some(5)
        );
        assert!(matches!(
            ledger.spend(&mut witness, "op-second", "agent:alpha", 1, false),
            Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceExhausted")
        ));

        // 2. Replaying from disk and restoring from export closure must preserve the
        //    same conservative reservation and refuse a second spend.
        let replayed = AllowanceLedger::replay_from_records(witness.records(), 5);
        assert_eq!(replayed.remaining(), 0);
        let exp = export_checkpoint_closure(&witness, witness.head_seq(), 5).expect("export");
        let mut restored = restore_into_fresh_profile(&exp.canonical_bytes, &restore_dir)
            .expect("restore with pending intent");
        assert_eq!(restored.allowance.remaining(), 0);
        assert!(matches!(
            restored
                .allowance
                .spend(&mut restored.witness, "op-after-restore", "agent:alpha", 1, false),
            Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceExhausted")
        ));

        // 3. An export whose committed + pending exposure exceeds granted_units must fail verify.
        let overspent = export_checkpoint_closure(&witness, witness.head_seq(), 4).expect("export");
        assert!(matches!(
            verify_export_closure(&overspent.canonical_bytes),
            Err(PlaneError::ChainTampered(ref m)) if m.contains("AllowanceLedgerOverspentOrOverflow")
        ));

        // 4. Older pre-`pending_units` export closures must still verify and open cleanly.
        let legacy_al = replayed.to_legacy_json();
        let legacy_al_digest = blake3_hex(legacy_al.to_canonical_string().as_bytes());
        let mut parsed =
            parse_json(std::str::from_utf8(&exp.canonical_bytes).expect("utf8")).expect("json");
        if let JsonValue::Object(ref mut map) = parsed {
            if let Some(JsonValue::Object(comps)) = map.get_mut("components") {
                comps.insert("allowance_ledger".into(), legacy_al);
            }
            if let Some(JsonValue::Object(digs)) = map.get_mut("component_digests") {
                digs.insert(
                    "allowance_ledger".into(),
                    JsonValue::str_val(&legacy_al_digest),
                );
            }
            let comp_obj = map.get("component_digests").unwrap().to_canonical_string();
            let new_closure = blake3_hex(
                format!(
                    "FOS-EXPORT-CLOSURE-V1\0{}\0{}\05\0{comp_obj}",
                    exp.prefix_seq, exp.head_hash
                )
                .as_bytes(),
            );
            map.insert("closure_digest".into(), JsonValue::str_val(new_closure));
        }
        let legacy_bytes = parsed.to_canonical_string().into_bytes();
        let verified_legacy =
            verify_export_closure(&legacy_bytes).expect("legacy export closure must still open");
        assert_eq!(verified_legacy.allowance.pending_units(), 5);
        assert_eq!(verified_legacy.allowance.remaining(), 0);

        fs::remove_dir_all(&root).expect("clean temp dir");
    }

    #[test]
    fn fos_c42v_unresolved_allowance_names_pending_op_and_settles_on_replay() {
        let root = crate::witness::short_test_dir("anc-stuck");
        if root.exists() {
            fs::remove_dir_all(&root).expect("clean prior dir");
        }
        let src_dir = root.join("src");
        let restore_dir = root.join("restore");
        let jail = ProfileJail::open(&src_dir).expect("jail");
        let mut witness = HostedWitness::open(&jail, "witness.jsonl").expect("witness");
        let mut ledger = AllowanceLedger::replay_from_records(witness.records(), 5);

        settle_tests::fail_after(1, &[DiskStep::Write]);
        assert!(
            ledger
                .spend(&mut witness, "op-stuck", "agent:alpha", 5, false)
                .is_err()
        );
        assert!(settle_tests::all_failed());

        // 1. `units == 0` must fail with AllowanceInvalidUnits and NOT blame pending intents.
        let zero_err = ledger
            .spend(&mut witness, "op-zero", "agent:alpha", 0, false)
            .unwrap_err()
            .to_string();
        assert!(
            zero_err.contains("AllowanceInvalidUnits")
                && !zero_err.contains("pending_units")
                && !zero_err.contains("op-stuck"),
            "units == 0 must not blame pending intents: `{zero_err}`"
        );

        // 2. Refusal names caller's own pending op_id, while another caller sees only the
        //    count of other pending operations and NEVER another principal's op_id.
        let own_err = ledger
            .spend(&mut witness, "op-next", "agent:alpha", 1, false)
            .unwrap_err()
            .to_string();
        assert!(
            own_err.contains("AllowanceExhausted")
                && own_err.contains("pending_units=5")
                && own_err.contains("op-stuck"),
            "own AllowanceExhausted error must name pending_units and own holding op_id: `{own_err}`"
        );
        let other_err = ledger
            .spend(&mut witness, "op-other", "agent:beta", 1, false)
            .unwrap_err()
            .to_string();
        assert!(
            other_err.contains("AllowanceExhausted")
                && other_err.contains("1 other pending operation")
                && !other_err.contains("op-stuck"),
            "foreign caller must see count only, never another principal's op_id: `{other_err}`"
        );

        let spender_alpha = AllowanceSettler::Spender("agent:alpha".into());
        let op_bob = AllowanceSettler::Operator("operator:bob".into());
        let broker_warden = AllowanceSettler::Broker("broker:warden".into());

        // 3. Settling with Unknown keeps the units counted as used live and on replay.
        assert_eq!(
            ledger
                .settle(
                    &mut witness,
                    "op-stuck",
                    &spender_alpha,
                    AllowanceOutcome::Unknown
                )
                .expect("unknown outcome"),
            0
        );
        assert_eq!(ledger.pending_units(), 5);
        assert_eq!(
            AllowanceLedger::replay_from_records(witness.records(), 5).remaining(),
            0
        );

        // 4. Spender MUST NOT reduce or release its own reservation (nor pose as operator/broker),
        //    and wrong spender or actual_units > intent_units must fail closed.
        assert!(matches!(
            ledger.settle(
                &mut witness,
                "op-stuck",
                &spender_alpha,
                AllowanceOutcome::Settled { actual_units: 0 }
            ),
            Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceSelfReleaseForbidden")
        ));
        assert!(matches!(
            ledger.settle(
                &mut witness,
                "op-stuck",
                &spender_alpha,
                AllowanceOutcome::Settled { actual_units: 4 }
            ),
            Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceSelfReleaseForbidden")
        ));
        assert!(matches!(
            ledger.settle(
                &mut witness,
                "op-stuck",
                &AllowanceSettler::Operator("agent:alpha".into()),
                AllowanceOutcome::Settled { actual_units: 0 }
            ),
            Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceSelfReleaseForbidden")
        ));
        assert!(matches!(
            ledger.settle(
                &mut witness,
                "op-stuck",
                &AllowanceSettler::Spender("agent:other".into()),
                AllowanceOutcome::Settled { actual_units: 5 }
            ),
            Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowancePrincipalMismatch")
        ));
        assert!(matches!(
            ledger.settle(
                &mut witness,
                "op-stuck",
                &op_bob,
                AllowanceOutcome::Settled { actual_units: 6 }
            ),
            Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceSettlementExceedsIntent")
        ));

        // 5. A forged self-release OpCommit in the Witness log MUST be ignored on replay
        //    so reserved units stay conservatively held.
        let mut forged_records = witness.records().to_vec();
        forged_records.push(WitnessRecord {
            seq: witness.head_seq() + 1,
            prev_hash: String::new(),
            op_id: "allowance.settle:op-stuck".into(),
            principal: "agent:alpha".into(),
            kind: WitnessKind::OpCommit,
            payload: JsonValue::obj(vec![
                ("method", JsonValue::str_val("allowance.settle")),
                ("target_op_id", JsonValue::str_val("op-stuck")),
                ("allowance_units", JsonValue::Int(0)),
                ("intent_principal", JsonValue::str_val("agent:alpha")),
                ("settled", JsonValue::Bool(true)),
                ("settled_by", JsonValue::str_val("agent:alpha")),
                ("settled_by_role", JsonValue::str_val("operator")),
            ]),
            record_hash: String::new(),
        });
        let forged_replay = AllowanceLedger::replay_from_records(&forged_records, 5);
        assert_eq!(forged_replay.pending_units(), 5);
        assert_eq!(forged_replay.remaining(), 0);

        // 6. An independent operator settling with 0 actual units releases the reservation
        //    both live and on replay.
        assert_eq!(
            ledger
                .settle(
                    &mut witness,
                    "op-stuck",
                    &op_bob,
                    AllowanceOutcome::Settled { actual_units: 0 }
                )
                .expect("independent operator releases unspent intent"),
            5
        );
        assert_eq!(ledger.pending_units(), 0);
        assert_eq!(ledger.spent_units, 0);
        assert_eq!(
            AllowanceLedger::replay_from_records(witness.records(), 5),
            ledger
        );
        // Reusing the released op_id for a fresh spend is refused as a conflict.
        assert!(matches!(
            ledger.spend(&mut witness, "op-stuck", "agent:alpha", 1, false),
            Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceOpIdConflict")
        ));

        // 7. Partial settlement by an independent effect broker (2 of 4 reserved units)
        //    matches on replay and restore, while the spender itself may settle full units.
        settle_tests::fail_after(1, &[DiskStep::Write]);
        assert!(
            ledger
                .spend(&mut witness, "op-partial", "agent:alpha", 4, false)
                .is_err()
        );
        assert!(settle_tests::all_failed());
        assert_eq!(ledger.remaining(), 1);
        assert_eq!(
            ledger
                .settle(
                    &mut witness,
                    "op-partial",
                    &broker_warden,
                    AllowanceOutcome::Settled { actual_units: 2 }
                )
                .expect("independent broker settles partial spend"),
            3
        );
        assert_eq!(ledger.pending_units(), 0);
        assert_eq!(ledger.spent_units, 2);

        // Spender settling its own pending op for FULL reserved units (1 of 1) succeeds.
        settle_tests::fail_after(1, &[DiskStep::Write]);
        assert!(
            ledger
                .spend(&mut witness, "op-full-self", "agent:alpha", 1, false)
                .is_err()
        );
        assert!(settle_tests::all_failed());
        assert_eq!(
            ledger
                .settle(
                    &mut witness,
                    "op-full-self",
                    &spender_alpha,
                    AllowanceOutcome::Settled { actual_units: 1 }
                )
                .expect("spender may confirm full reserved units"),
            2
        );
        assert_eq!(ledger.pending_units(), 0);
        assert_eq!(ledger.spent_units, 3);
        assert_eq!(
            AllowanceLedger::replay_from_records(witness.records(), 5),
            ledger
        );
        let exp = export_checkpoint_closure(&witness, witness.head_seq(), 5).expect("export");
        let restored = restore_into_fresh_profile(&exp.canonical_bytes, &restore_dir)
            .expect("restore settled allowance");
        assert_eq!(restored.allowance, ledger);
        assert_eq!(restored.allowance.remaining(), 2);

        fs::remove_dir_all(&root).expect("clean temp dir");
    }

    #[test]
    fn lane1_sixth_p2_allowance_ledger_to_json_preserves_wide_u64() {
        let wide = i64::MAX as u64 + 7;
        let ledger = AllowanceLedger::replay_from_records(&[], wide);
        let json = ledger.to_json();
        assert_eq!(
            json.get("granted_units"),
            Some(&JsonValue::Wide(wide)),
            "granted_units wrapped negative: {json:?}"
        );
        assert_eq!(
            json.get("remaining_units"),
            Some(&JsonValue::Wide(wide)),
            "remaining_units wrapped negative: {json:?}"
        );
    }

    /// Catches `query_as_of`, `capture_anchor`, `verify_anchor`, or `export_checkpoint_closure`
    /// certifying or issuing an anchor while `witness.unsettled()` holds.
    #[test]
    fn fos_60757_unsettled_witness_yields_unknown_anchor_outcomes() {
        let root = crate::witness::short_test_dir("anc-unsettled");
        if root.exists() {
            fs::remove_dir_all(&root).expect("clean prior dir");
        }
        fs::create_dir_all(&root).expect("create temp dir");
        let jail = ProfileJail::open(&root).expect("jail");
        let mut witness = HostedWitness::open(&jail, "witness.jsonl").expect("witness");
        for i in 1..=2u64 {
            witness
                .append(
                    &format!("op-ok-{i}"),
                    "agent:alpha",
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![
                        ("event", JsonValue::str_val("situation.read")),
                        ("note", JsonValue::str_val(format!("v{i}"))),
                    ]),
                )
                .expect("append settled record");
        }
        let anchor = capture_anchor(&witness, 1, 2, "atlas_state").expect("capture settled anchor");
        assert!(matches!(
            verify_anchor(&witness, 1, &anchor).expect("verify settled anchor"),
            AsOfOutcome::Verified { .. }
        ));

        // Fail sync repeatedly so the failed append leaves `witness` unsettled.
        settle_tests::fail(&[DiskStep::Sync; 64]);
        let err = witness
            .append(
                "op-unsettled",
                "agent:alpha",
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("situation.read")),
                    ("note", JsonValue::str_val("uncertain")),
                ]),
            )
            .expect_err("failed sync must not succeed");
        assert!(matches!(err, PlaneError::OutcomeUnknown(_)), "{err:?}");
        assert!(witness.unsettled().is_some());

        // While unsettled, as-of queries at earlier, head, and future cuts all return
        // `Unknown(LogEndUnsettled)`, while static input/live-table checks still fire.
        for cut in [1, 2, 99] {
            assert_eq!(
                query_as_of(&witness, 1, cut, "atlas_state").expect("query_as_of unsettled"),
                AsOfOutcome::Unknown {
                    reason: UnknownReason::LogEndUnsettled,
                },
                "cut {cut} must be Unknown(LogEndUnsettled) while unsettled"
            );
        }
        assert_eq!(
            query_as_of(&witness, 1, 2, "live_procs").expect("live table stays uncaptured"),
            AsOfOutcome::Unknown {
                reason: UnknownReason::UncapturedLiveTable {
                    table: "live_procs".into(),
                },
            }
        );
        assert!(matches!(
            query_as_of(&witness, 1, 2, ""),
            Err(PlaneError::InvalidInput(_))
        ));

        // No new anchor or verified export closure may be issued over an unsettled end.
        assert!(matches!(
            capture_anchor(&witness, 1, 2, "atlas_state"),
            Err(PlaneError::InvalidInput(ref msg)) if msg.contains("LogEndUnsettled")
        ));
        assert_eq!(
            verify_anchor(&witness, 1, &anchor).expect("verify_anchor unsettled"),
            AsOfOutcome::Unknown {
                reason: UnknownReason::LogEndUnsettled,
            }
        );
        let mut forged = anchor.clone();
        forged.anchor_digest = "0".repeat(64);
        assert!(
            matches!(
                verify_anchor(&witness, 1, &forged),
                Err(PlaneError::ChainTampered(_))
            ),
            "tampered anchor digest must still fail closed while unsettled"
        );
        assert!(matches!(
            export_checkpoint_closure(&witness, witness.head_seq(), 5),
            Err(PlaneError::ChangesRefused(_))
        ));

        // Once sync recovers and the log settles, anchor operations verify again.
        settle_tests::fail(&[]);
        witness.settle();
        assert!(witness.unsettled().is_none());
        assert!(matches!(
            verify_anchor(&witness, 1, &anchor).expect("verify after settle"),
            AsOfOutcome::Verified { ref result_hash, .. } if result_hash == &anchor.result_hash
        ));
        assert!(capture_anchor(&witness, 1, 2, "atlas_state").is_ok());
        assert!(export_checkpoint_closure(&witness, witness.head_seq(), 5).is_ok());

        fs::remove_dir_all(&root).expect("clean temp dir");
    }
}
