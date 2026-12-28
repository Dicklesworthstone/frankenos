//! `AGT.08 G2` (`fos-isw9w`: `fos-ocvk`, `fos-dbon`, `fos-ilfr`) and
//! `AGT.09 G2` (`fos-86dfk`: `fos-iqra`, `fos-gy2p`, `fos-6ybf`):
//! Conserved hierarchical budget grants with cleanup/final-turn protection,
//! unknown-usage cancellation reconciliation, clearance-scoped situation
//! capsules, and four strictly distinct epistemic states.

use crate::json::{JsonValue, parse_json};
use crate::witness::{GENESIS_HASH, HostedWitness, PlaneError, ProfileJail, WitnessKind};
use depotd::blake3_hex;
use std::collections::BTreeMap;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BudgetError {
    InsufficientAvailableBudget { requested: u64, available: u64 },
    InvalidReserveConfiguration,
    DuplicateChildId(String),
    DuplicateReservationId(String),
    ReservationNotFound(String),
    ReservationAlreadySettled(String),
    UsageExceedsMaxExposure { actual: u64, max_exposure: u64 },
    ConservationViolation(String),
}

impl std::fmt::Display for BudgetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for BudgetError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationState {
    Reserved,
    CancelledPendingReconcile,
    Settled { actual_spent: u64, refunded: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExposureReservation {
    pub res_id: String,
    pub max_exposure: u64,
    pub state: ReservationState,
}

/// Hierarchical conserved budget ledger (`plan §23.9`, `FOS-INV-07`).
/// Protects `cleanup_reserve` and `final_turn_reserve` from carving or spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetLedger {
    total_grant: u64,
    cleanup_reserve: u64,
    final_turn_reserve: u64,
    spent: u64,
    child_carves: BTreeMap<String, u64>,
    reservations: BTreeMap<String, ExposureReservation>,
}

impl BudgetLedger {
    pub fn new(
        total_grant: u64,
        cleanup_reserve: u64,
        final_turn_reserve: u64,
    ) -> Result<Self, BudgetError> {
        let protected = cleanup_reserve
            .checked_add(final_turn_reserve)
            .ok_or(BudgetError::InvalidReserveConfiguration)?;
        if protected > total_grant {
            return Err(BudgetError::InvalidReserveConfiguration);
        }
        Ok(Self {
            total_grant,
            cleanup_reserve,
            final_turn_reserve,
            spent: 0,
            child_carves: BTreeMap::new(),
            reservations: BTreeMap::new(),
        })
    }

    pub fn total_grant(&self) -> u64 {
        self.total_grant
    }

    pub fn cleanup_reserve(&self) -> u64 {
        self.cleanup_reserve
    }

    pub fn final_turn_reserve(&self) -> u64 {
        self.final_turn_reserve
    }

    pub fn spent(&self) -> u64 {
        self.spent
    }

    pub fn carved_total(&self) -> u64 {
        self.child_carves
            .values()
            .copied()
            .fold(0u64, u64::saturating_add)
    }

    pub fn unsettled_exposure_total(&self) -> u64 {
        self.reservations
            .values()
            .filter_map(|r| match r.state {
                ReservationState::Reserved | ReservationState::CancelledPendingReconcile => {
                    Some(r.max_exposure)
                }
                ReservationState::Settled { .. } => None,
            })
            .fold(0u64, u64::saturating_add)
    }

    /// Available spendable/carvable slice excluding protected cleanup & final-turn reserves.
    pub fn available(&self) -> u64 {
        let committed = self
            .cleanup_reserve
            .saturating_add(self.final_turn_reserve)
            .saturating_add(self.spent)
            .saturating_add(self.carved_total())
            .saturating_add(self.unsettled_exposure_total());
        self.total_grant.saturating_sub(committed)
    }

    /// Verify exact budget conservation (`FOS-INV-07`).
    pub fn verify_conservation(&self) -> Result<(), BudgetError> {
        let sum = self
            .available()
            .checked_add(self.cleanup_reserve)
            .and_then(|v| v.checked_add(self.final_turn_reserve))
            .and_then(|v| v.checked_add(self.spent))
            .and_then(|v| v.checked_add(self.carved_total()))
            .and_then(|v| v.checked_add(self.unsettled_exposure_total()))
            .ok_or_else(|| {
                BudgetError::ConservationViolation("budget arithmetic overflow".into())
            })?;
        if sum != self.total_grant {
            return Err(BudgetError::ConservationViolation(format!(
                "sum {sum} != total_grant {}",
                self.total_grant
            )));
        }
        Ok(())
    }

    /// Add owner-granted units to the total budget while preserving conservation
    /// (`fos-zckc7.17`, `FOS-INV-07`). Refuses arithmetic overflow without mutating state.
    pub fn add_grant(&mut self, amount: u64) -> Result<u64, BudgetError> {
        let next_total = self.total_grant.checked_add(amount).ok_or_else(|| {
            BudgetError::ConservationViolation("grant arithmetic overflow".into())
        })?;
        self.total_grant = next_total;
        self.verify_conservation()?;
        Ok(self.total_grant)
    }

    /// Carve a bounded child grant strictly from `available()` (`fos-ocvk`).
    /// Never touches `cleanup_reserve` or `final_turn_reserve`.
    pub fn carve_child(&mut self, child_id: &str, amount: u64) -> Result<u64, BudgetError> {
        if self.child_carves.contains_key(child_id) {
            return Err(BudgetError::DuplicateChildId(child_id.to_string()));
        }
        let avail = self.available();
        if amount > avail {
            return Err(BudgetError::InsufficientAvailableBudget {
                requested: amount,
                available: avail,
            });
        }
        self.child_carves.insert(child_id.to_string(), amount);
        self.verify_conservation()?;
        Ok(self.available())
    }

    /// Reserve maximum provider exposure before an external call (`fos-dbon`).
    pub fn reserve_max_exposure(
        &mut self,
        res_id: &str,
        max_exposure: u64,
    ) -> Result<u64, BudgetError> {
        if self.reservations.contains_key(res_id) {
            return Err(BudgetError::DuplicateReservationId(res_id.to_string()));
        }
        let avail = self.available();
        if max_exposure > avail {
            return Err(BudgetError::InsufficientAvailableBudget {
                requested: max_exposure,
                available: avail,
            });
        }
        self.reservations.insert(
            res_id.to_string(),
            ExposureReservation {
                res_id: res_id.to_string(),
                max_exposure,
                state: ReservationState::Reserved,
            },
        );
        self.verify_conservation()?;
        Ok(self.available())
    }

    /// Cancel an active reservation whose remote outcome is not yet known (`fos-dbon`).
    /// Retains `max_exposure` held conservatively until reconciliation!
    pub fn cancel_reservation(&mut self, res_id: &str) -> Result<(), BudgetError> {
        let res = self
            .reservations
            .get_mut(res_id)
            .ok_or_else(|| BudgetError::ReservationNotFound(res_id.to_string()))?;
        match res.state {
            ReservationState::Reserved => {
                res.state = ReservationState::CancelledPendingReconcile;
                self.verify_conservation()?;
                Ok(())
            }
            ReservationState::CancelledPendingReconcile => Ok(()),
            ReservationState::Settled { .. } => {
                Err(BudgetError::ReservationAlreadySettled(res_id.to_string()))
            }
        }
    }

    /// Reconcile a reserved or cancelled exposure (`fos-dbon`).
    /// - `observed_usage = None`: unknown remote outcome -> conservatively charges full `max_exposure` (`refunded = 0`).
    /// - `observed_usage = Some(actual)`: charges `actual` and refunds `max_exposure - actual`.
    /// - Re-reconciling an already-settled reservation fails closed (`ReservationAlreadySettled`) so it is NEVER released twice!
    pub fn reconcile_exposure(
        &mut self,
        res_id: &str,
        observed_usage: Option<u64>,
    ) -> Result<(u64, u64), BudgetError> {
        let res = self
            .reservations
            .get_mut(res_id)
            .ok_or_else(|| BudgetError::ReservationNotFound(res_id.to_string()))?;
        if matches!(res.state, ReservationState::Settled { .. }) {
            return Err(BudgetError::ReservationAlreadySettled(res_id.to_string()));
        }
        let actual = match observed_usage {
            Some(u) => {
                if u > res.max_exposure {
                    return Err(BudgetError::UsageExceedsMaxExposure {
                        actual: u,
                        max_exposure: res.max_exposure,
                    });
                }
                u
            }
            None => res.max_exposure, // Conservative charge on unknown usage!
        };
        let refunded = res.max_exposure - actual;
        res.state = ReservationState::Settled {
            actual_spent: actual,
            refunded,
        };
        self.spent = self.spent.saturating_add(actual);
        self.verify_conservation()?;
        Ok((actual, refunded))
    }

    pub fn spend_direct(&mut self, amount: u64) -> Result<u64, BudgetError> {
        let avail = self.available();
        if amount > avail {
            return Err(BudgetError::InsufficientAvailableBudget {
                requested: amount,
                available: avail,
            });
        }
        self.spent = self
            .spent
            .checked_add(amount)
            .ok_or_else(|| BudgetError::ConservationViolation("spent overflow".into()))?;
        self.verify_conservation()?;
        Ok(self.spent)
    }

    pub fn reservation(&self, res_id: &str) -> Option<&ExposureReservation> {
        self.reservations.get(res_id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Clearance {
    Public = 0,
    Internal = 1,
    Secret = 2,
}

/// The states of plan Appendix D.4 (`AGT.09`, `fos-gy2p`), each with exactly its own fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpistemicValue {
    Known(JsonValue),
    /// `how` is the command that asks for the value.
    Pending {
        how: String,
    },
    Unknown {
        reason: String,
    },
    /// Exists, but caller lacks clearance. NEVER discloses the value (`FOS-INV-38`).
    /// `how` says what authority would reveal it.
    Withheld {
        how: String,
    },
    Stale {
        value: JsonValue,
        as_of: String,
    },
    Absent,
}

/// A place in the log, as `Stale` names it.
fn log_place(seq: u64) -> String {
    format!("witness_seq:{seq}")
}

impl EpistemicValue {
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Known(_) => "Known",
            Self::Pending { .. } => "Pending",
            Self::Unknown { .. } => "Unknown",
            Self::Withheld { .. } => "Withheld",
            Self::Stale { .. } => "Stale",
            Self::Absent => "Absent",
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![("state", JsonValue::str_val(self.tag()))];
        match self {
            Self::Known(value) => fields.push(("value", value.clone())),
            Self::Pending { how } | Self::Withheld { how } => {
                fields.push(("how", JsonValue::str_val(how)));
            }
            Self::Unknown { reason } => fields.push(("reason", JsonValue::str_val(reason))),
            Self::Stale { value, as_of } => {
                fields.push(("value", value.clone()));
                fields.push(("as_of", JsonValue::str_val(as_of)));
            }
            Self::Absent => {}
        }
        JsonValue::obj(fields)
    }

    /// Reads what `to_json` writes and nothing else.
    pub fn from_json(json: &JsonValue) -> Option<Self> {
        let text = |field| json.get(field)?.as_str().map(String::from);
        let read = match json.get("state")?.as_str()? {
            "Known" => Self::Known(json.get("value")?.clone()),
            "Pending" => Self::Pending { how: text("how")? },
            "Unknown" => Self::Unknown {
                reason: text("reason")?,
            },
            "Withheld" => Self::Withheld { how: text("how")? },
            "Stale" => Self::Stale {
                value: json.get("value")?.clone(),
                as_of: text("as_of")?,
            },
            "Absent" => Self::Absent,
            _ => return None,
        };
        (read.to_json() == *json).then_some(read)
    }
}

#[derive(Clone, Debug)]
pub struct CapsuleFieldSpec {
    pub key: String,
    pub required_clearance: Clearance,
    pub present: bool,
    pub value: String,
    pub observed_cut: u64,
    pub capture_lost: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveBudgetCapture {
    pub capture_seq: u64,
    pub budget_spent: u64,
    pub budget_available: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SituationCapsuleReceipt {
    pub witness_seq: u64,
    pub witness_hash: String,
    pub live_capture_seq: u64,
    pub live_budget_spent: u64,
    pub fields: BTreeMap<String, EpistemicValue>,
    pub canonical_bytes: Vec<u8>,
    pub receipt_digest: String,
}

/// Assemble a clearance-scoped situation capsule over an already-resolved cut position
/// and cut hash (used by both whole-log `assemble_situation_capsule_at_cut` and caller-scoped
/// capsules on `nerve.sock` / `mcp.sock`, `#59697`).
pub(crate) fn assemble_situation_capsule_fields(
    current_cut: u64,
    witness_hash: String,
    caller_clearance: Clearance,
    live_state: &LiveBudgetCapture,
    expected_live_capture_seq: u64,
    specs: &[CapsuleFieldSpec],
) -> Result<SituationCapsuleReceipt, PlaneError> {
    if expected_live_capture_seq != live_state.capture_seq {
        return Err(PlaneError::InvalidInput(format!(
            "FreshLiveCaptureRequired: caller has live_capture_seq={expected_live_capture_seq}, current={}",
            live_state.capture_seq
        )));
    }
    let mut fields = BTreeMap::new();
    let mut json_fields = Vec::new();

    for spec in specs {
        if fields.contains_key(&spec.key) {
            return Err(PlaneError::InvalidInput(format!(
                "duplicate capsule field key `{}`",
                spec.key
            )));
        }
        let ev = if caller_clearance < spec.required_clearance {
            // Strictly omit secret value AND existence/staleness/cut oracle (`FOS-INV-38`).
            EpistemicValue::Withheld {
                how: "a higher clearance".into(),
            }
        } else if spec.capture_lost {
            EpistemicValue::Unknown {
                reason: "live_capture_lost".into(),
            }
        } else if spec.observed_cut > current_cut {
            EpistemicValue::Unknown {
                reason: "observed_cut_ahead_of_witness".into(),
            }
        } else if spec.observed_cut < current_cut {
            if !spec.present {
                EpistemicValue::Stale {
                    value: JsonValue::Null,
                    as_of: log_place(spec.observed_cut),
                }
            } else {
                EpistemicValue::Stale {
                    value: JsonValue::str_val(&spec.value),
                    as_of: log_place(spec.observed_cut),
                }
            }
        } else if !spec.present {
            EpistemicValue::Absent
        } else {
            EpistemicValue::Known(JsonValue::str_val(&spec.value))
        };
        json_fields.push((spec.key.as_str(), ev.to_json()));
        fields.insert(spec.key.clone(), ev);
    }

    let doc = JsonValue::obj(vec![
        ("schema", JsonValue::Int(2)),
        ("witness_seq", JsonValue::from(current_cut)),
        ("witness_hash", JsonValue::str_val(&witness_hash)),
        ("live_capture_seq", JsonValue::from(live_state.capture_seq)),
        (
            "live_budget_spent",
            JsonValue::from(live_state.budget_spent),
        ),
        (
            "live_budget_available",
            JsonValue::from(live_state.budget_available),
        ),
        ("fields", JsonValue::obj(json_fields)),
    ]);
    let canonical_bytes = doc.to_canonical_string().into_bytes();
    let receipt_digest = blake3_hex(&canonical_bytes);
    Ok(SituationCapsuleReceipt {
        witness_seq: current_cut,
        witness_hash,
        live_capture_seq: live_state.capture_seq,
        live_budget_spent: live_state.budget_spent,
        fields,
        canonical_bytes,
        receipt_digest,
    })
}

/// Assemble a clearance-scoped situation capsule at one verified Witness cut
/// (`cut_seq`) plus a fresh live capture (`fos-gy2p`, `fos-iqra`). Refuses stale
/// live captures after an off-Witness budget spend (`FreshLiveCaptureRequired`)
/// and refuses future cuts (`cut_seq > witness.head_seq()`).
///
/// Any field observed after `cut_seq` is never shown as current (`Unknown`).
/// Any field above `caller_clearance` emits a constant-size `Withheld` marker
/// independent of value, length, presence, or cut (`FOS-INV-38`).
pub fn assemble_situation_capsule_at_cut(
    witness: &HostedWitness,
    cut_seq: u64,
    caller_clearance: Clearance,
    live_state: &LiveBudgetCapture,
    expected_live_capture_seq: u64,
    specs: &[CapsuleFieldSpec],
) -> Result<SituationCapsuleReceipt, PlaneError> {
    if expected_live_capture_seq != live_state.capture_seq {
        return Err(PlaneError::InvalidInput(format!(
            "FreshLiveCaptureRequired: caller has live_capture_seq={expected_live_capture_seq}, current={}",
            live_state.capture_seq
        )));
    }
    let head_seq = witness.head_seq();
    if cut_seq > head_seq {
        return Err(PlaneError::InvalidInput(format!(
            "requested cut_seq={cut_seq} exceeds witness head_seq={head_seq}"
        )));
    }
    let witness_hash = if cut_seq == 0 {
        GENESIS_HASH.to_string()
    } else {
        let idx = usize::try_from(cut_seq - 1)
            .map_err(|_| PlaneError::InvalidInput(format!("cut_seq index overflow: {cut_seq}")))?;
        let rec = witness
            .records()
            .get(idx)
            .filter(|r| r.seq == cut_seq)
            .ok_or_else(|| {
                PlaneError::ChainTampered(format!("witness record missing at cut_seq={cut_seq}"))
            })?;
        rec.record_hash.clone()
    };
    assemble_situation_capsule_fields(
        cut_seq,
        witness_hash,
        caller_clearance,
        live_state,
        expected_live_capture_seq,
        specs,
    )
}

/// Assemble a clearance-scoped situation capsule at the current Witness head plus a
/// fresh live capture (`fos-gy2p`, `fos-iqra`).
pub fn assemble_situation_capsule(
    witness: &HostedWitness,
    caller_clearance: Clearance,
    live_state: &LiveBudgetCapture,
    expected_live_capture_seq: u64,
    specs: &[CapsuleFieldSpec],
) -> Result<SituationCapsuleReceipt, PlaneError> {
    assemble_situation_capsule_at_cut(
        witness,
        witness.head_seq(),
        caller_clearance,
        live_state,
        expected_live_capture_seq,
        specs,
    )
}

pub fn verify_capsule_receipt(receipt: &SituationCapsuleReceipt) -> bool {
    let actual = blake3_hex(&receipt.canonical_bytes);
    if !ct_eq(actual.as_bytes(), receipt.receipt_digest.as_bytes()) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&receipt.canonical_bytes) else {
        return false;
    };
    let Ok(doc) = parse_json(text) else {
        return false;
    };
    let Some(top) = doc.as_object() else {
        return false;
    };
    if top.len() != 7 || doc.to_canonical_string().as_bytes() != receipt.canonical_bytes.as_slice()
    {
        return false;
    }
    if doc.get("schema").and_then(JsonValue::as_u64) != Some(2)
        || doc.get("witness_seq").and_then(JsonValue::as_u64) != Some(receipt.witness_seq)
        || doc.get("witness_hash").and_then(JsonValue::as_str)
            != Some(receipt.witness_hash.as_str())
        || doc.get("live_capture_seq").and_then(JsonValue::as_u64) != Some(receipt.live_capture_seq)
        || doc.get("live_budget_spent").and_then(JsonValue::as_u64)
            != Some(receipt.live_budget_spent)
        || doc
            .get("live_budget_available")
            .and_then(JsonValue::as_u64)
            .is_none()
    {
        return false;
    }
    let Some(JsonValue::Object(encoded_fields)) = doc.get("fields") else {
        return false;
    };
    if encoded_fields.len() != receipt.fields.len() {
        return false;
    }
    for (k, ev) in &receipt.fields {
        let valid_ev = match ev {
            EpistemicValue::Known(_) | EpistemicValue::Absent => true,
            EpistemicValue::Withheld { how: said }
            | EpistemicValue::Pending { how: said }
            | EpistemicValue::Unknown { reason: said } => !said.is_empty(),
            // Behind the cut that the receipt names.
            EpistemicValue::Stale { as_of, .. } => as_of
                .strip_prefix("witness_seq:")
                .and_then(|seq| seq.parse().ok())
                .is_some_and(|seq| seq < receipt.witness_seq && *as_of == log_place(seq)),
        };
        if !valid_ev || encoded_fields.get(k) != Some(&ev.to_json()) {
            return false;
        }
    }
    true
}

/// Integrated `AGT.08` + `AGT.09` runner (`fos-ocvk`, `fos-dbon`, `fos-gy2p`, `fos-iqra`).
pub fn run_agt08_agt09_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    // 1. `fos-ocvk`: race two child grants against one remaining slice while protecting cleanup & final turn!
    let mut ledger =
        BudgetLedger::new(100, 20, 10).map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    // Available slice = 100 - 20 - 10 = 70. Race two 50-unit child carvings!
    let rem_after_c1 = ledger
        .carve_child("child-1", 50)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let c2_rejected = matches!(
        ledger.carve_child("child-2", 50),
        Err(BudgetError::InsufficientAvailableBudget {
            requested: 50,
            available: 20
        })
    );
    let ocvk_ok = rem_after_c1 == 20
        && c2_rejected
        && ledger.cleanup_reserve() == 20
        && ledger.final_turn_reserve() == 10
        && ledger.verify_conservation().is_ok();

    // 2. `fos-dbon`: reserve max provider exposure, cancel, reconcile unknown conservatively, block double release!
    ledger
        .reserve_max_exposure("provider-call-1", 20)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    ledger
        .cancel_reservation("provider-call-1")
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let still_held = ledger.available() == 0 && ledger.unsettled_exposure_total() == 20;
    let (actual_charged, refunded) = ledger
        .reconcile_exposure("provider-call-1", None)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let double_release_blocked = matches!(
        ledger.reconcile_exposure("provider-call-1", Some(0)),
        Err(BudgetError::ReservationAlreadySettled(_))
    );
    let dbon_ok = still_held
        && actual_charged == 20
        && refunded == 0
        && double_release_blocked
        && ledger.verify_conservation().is_ok();

    // 3. `fos-gy2p`: 4 strictly distinct epistemic states (Missing, Withheld w/ 0 secret leak, Stale, Unknown)!
    let dir = profile_root.join(format!("agt09-{run_id}-{attempt}"));
    let jail = ProfileJail::open(&dir)?;
    let mut witness = HostedWitness::open(&jail, "witness.jsonl")?;
    witness.append(
        "op-1",
        "agent:alpha",
        WitnessKind::SessionRegister,
        JsonValue::obj(vec![
            ("session_id", JsonValue::str_val("s1")),
            ("alias", JsonValue::str_val("alpha")),
            ("zone_id", JsonValue::str_val("zone-1")),
            ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
        ]),
    )?;
    witness.append(
        "op-2",
        "agent:alpha",
        WitnessKind::SessionEvent,
        JsonValue::obj(vec![("step", JsonValue::Int(2))]),
    )?;
    let secret_canary = "SUPER_SECRET_TOKEN_XYZ_999";
    let specs = vec![
        CapsuleFieldSpec {
            key: "absent_obj".into(),
            required_clearance: Clearance::Public,
            present: false,
            value: String::new(),
            observed_cut: 2,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "denied_secret".into(),
            required_clearance: Clearance::Secret,
            present: true,
            value: secret_canary.into(),
            observed_cut: 2,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "lagging_view".into(),
            required_clearance: Clearance::Public,
            present: true,
            value: "old_val".into(),
            observed_cut: 1,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "lost_capture".into(),
            required_clearance: Clearance::Public,
            present: true,
            value: "gone".into(),
            observed_cut: 2,
            capture_lost: true,
        },
    ];
    let live1 = LiveBudgetCapture {
        capture_seq: 1,
        budget_spent: 20,
        budget_available: 0,
    };
    let cap1 = assemble_situation_capsule(&witness, Clearance::Internal, &live1, 1, &specs)?;
    let cap1_text = std::str::from_utf8(&cap1.canonical_bytes).unwrap_or("");
    let gy2p_ok = cap1.fields.get("absent_obj").map(EpistemicValue::tag) == Some("Absent")
        && cap1.fields.get("denied_secret").map(EpistemicValue::tag) == Some("Withheld")
        && cap1.fields.get("lagging_view").map(EpistemicValue::tag) == Some("Stale")
        && cap1.fields.get("lost_capture").map(EpistemicValue::tag) == Some("Unknown")
        && !cap1_text.contains(secret_canary);

    // 4. `fos-iqra`: spend budget WITHOUT advancing Witness -> require fresh live capture while
    //    old receipt `cap1` still reproduces its exact original bytes!
    let mut cap_ledger =
        BudgetLedger::new(100, 10, 10).map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let _ = cap_ledger
        .spend_direct(35)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let live2 = LiveBudgetCapture {
        capture_seq: 2, // advanced live capture WITHOUT advancing Witness head_seq (still 2)!
        budget_spent: cap_ledger.spent(),
        budget_available: cap_ledger.available(),
    };
    let stale_capture_refused = matches!(
        assemble_situation_capsule(&witness, Clearance::Internal, &live2, 1, &specs),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("FreshLiveCaptureRequired")
    );
    let cap2 = assemble_situation_capsule(&witness, Clearance::Internal, &live2, 2, &specs)?;
    let iqra_ok = witness.head_seq() == cap1.witness_seq
        && stale_capture_refused
        && cap2.live_budget_spent == 35
        && cap2.receipt_digest != cap1.receipt_digest
        && verify_capsule_receipt(&cap1)
        && verify_capsule_receipt(&cap2);

    let all_passed = ocvk_ok && dbon_ok && gy2p_ok && iqra_ok;
    Ok(JsonValue::obj(vec![
        ("target", JsonValue::str_val("hosted-plane/agt08-agt09")),
        ("embedding", JsonValue::str_val("Hosted")),
        ("run_id", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::from(attempt)),
        ("fos_ocvk", JsonValue::Bool(ocvk_ok)),
        ("fos_dbon", JsonValue::Bool(dbon_ok)),
        ("fos_gy2p", JsonValue::Bool(gy2p_ok)),
        ("fos_iqra", JsonValue::Bool(iqra_ok)),
        ("cap1_digest", JsonValue::str_val(&cap1.receipt_digest)),
        ("cap2_digest", JsonValue::str_val(&cap2.receipt_digest)),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}

#[cfg(test)]
mod stranger_tests {
    use super::*;
    use std::fs;

    /// Stranger audit Part 4 (Finding 11): `BudgetLedger::add_grant` (exposed via
    /// `exposure.grant`) accepts wide `u64` totals above `i64::MAX`, so
    /// `assemble_situation_capsule_at_cut` must serialize wide budget counters
    /// losslessly instead of failing closed permanently.
    #[test]
    fn stranger_p4_wide_u64_budget_must_not_break_capsule_assembly() {
        let dir = crate::witness::short_test_dir("cap-wide");
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        let jail = ProfileJail::open(&dir).unwrap();
        let witness = HostedWitness::open(&jail, "witness.log").unwrap();

        let mut ledger = BudgetLedger::new(100, 10, 10).unwrap();
        let wide_grant = (i64::MAX as u64) + 1;
        ledger.add_grant(wide_grant).unwrap();
        let live = LiveBudgetCapture {
            capture_seq: 1,
            budget_spent: ledger.spent(),
            budget_available: ledger.available(),
        };
        let res = assemble_situation_capsule_at_cut(&witness, 0, Clearance::Public, &live, 1, &[]);
        drop(fs::remove_dir_all(&dir));
        assert!(
            res.is_ok(),
            "wide u64 budget from add_grant permanently broke capsule assembly: {res:?}"
        );
    }
}
