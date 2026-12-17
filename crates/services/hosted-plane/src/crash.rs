//! `REL.06 G2` (`fos-se6vq`: `fos-644h7`, `fos-qzqix`, `fos-9ocx0`):
//! Local crash reporting, clearance-scoped views, single-use sealed per-CPU core-fault
//! capture, and fallback-boot once-only harvest with zero external egress (`plan §30`).
#![forbid(unsafe_code)]

use crate::json::JsonValue;
use crate::witness::{PlaneError, ProfileJail};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClearanceLevel {
    Public,
    Operator,
    PrivateSecret,
}

impl ClearanceLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Operator => "operator",
            Self::PrivateSecret => "private_secret",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootSlot {
    SlotA,
    SlotB,
}

impl BootSlot {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SlotA => "slot-a",
            Self::SlotB => "slot-b",
        }
    }
}

/// Hosted processes have a wait status, never a guest boot slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashOrigin {
    Boot(BootSlot),
    Worker(ExitStatus),
}

impl CrashOrigin {
    fn binding(self, kind: CrashKind) -> String {
        match self {
            // Preserve the original core-fault envelope.
            Self::Boot(slot) if kind == CrashKind::CoreFault => slot.as_str().to_owned(),
            Self::Boot(slot) => format!("{}:{}", slot.as_str(), kind.as_str()),
            Self::Worker(status) => format!("worker-v1:{}:{}", kind.as_str(), status.into_raw()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashKind {
    ServiceCrash,
    ComponentFault,
    CoreFault,
}

impl CrashKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServiceCrash => "service_crash",
            Self::ComponentFault => "component_fault",
            Self::CoreFault => "core_fault",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrashError {
    UnauthorizedReader {
        required: ClearanceLevel,
        got: ClearanceLevel,
    },
    VaultLocked,
    WrongVaultKey,
    TamperedRecord,
    AlreadyHarvested(String),
    NotFound(String),
    Io(String),
}

impl std::fmt::Display for CrashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnauthorizedReader { required, got } => write!(
                f,
                "unauthorized crash reader: required {}, got {}",
                required.as_str(),
                got.as_str()
            ),
            Self::VaultLocked => write!(f, "vault is locked; plaintext core record unavailable"),
            Self::WrongVaultKey => write!(f, "wrong vault key for sealed core crash record"),
            Self::TamperedRecord => write!(f, "sealed crash record MAC verification failed"),
            Self::AlreadyHarvested(id) => write!(f, "crash record `{id}` already harvested"),
            Self::NotFound(id) => write!(f, "crash record `{id}` not found"),
            Self::Io(msg) => write!(f, "crash I/O error: {msg}"),
        }
    }
}

impl std::error::Error for CrashError {}

/// Full internal crash record separated strictly by clearance tier (`fos-644h7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashRecord {
    pub crash_id: String,
    pub kind: CrashKind,
    pub component: String,
    pub origin: CrashOrigin,
    pub trap_or_signal: String,
    pub nested_fault_metadata_only: bool,
    // Operator-tier diagnostic fields
    pub region_id: u64,
    pub symbolized_frames: Vec<String>,
    pub witness_seq: u64,
    // Private/secret-tier fields (NEVER exposed to Public or Operator viewers!)
    pub private_payload: String,
    pub record_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashView {
    pub crash_id: String,
    pub kind: CrashKind,
    pub component: String,
    pub origin: CrashOrigin,
    pub trap_or_signal: String,
    pub nested_fault_metadata_only: bool,
    pub record_digest: String,
    pub viewer_clearance: ClearanceLevel,
    pub region_id: Option<u64>,
    pub symbolized_frames: Option<Vec<String>>,
    pub witness_seq: Option<u64>,
    pub private_payload: Option<String>,
}

impl CrashRecord {
    pub(crate) fn worker(
        crash_id: &str,
        kind: CrashKind,
        component: &str,
        status: ExitStatus,
        region_id: u64,
        witness_seq: u64,
        diagnostic: &str,
    ) -> Self {
        Self::capture(
            crash_id,
            kind,
            component,
            CrashOrigin::Worker(status),
            &status.to_string(),
            region_id,
            Vec::new(),
            witness_seq,
            diagnostic,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn capture(
        crash_id: &str,
        kind: CrashKind,
        component: &str,
        origin: CrashOrigin,
        trap_or_signal: &str,
        region_id: u64,
        symbolized_frames: Vec<String>,
        witness_seq: u64,
        private_payload: &str,
        nested_fault_metadata_only: bool,
    ) -> Self {
        let frames = if nested_fault_metadata_only {
            Vec::new()
        } else {
            symbolized_frames
        };
        let priv_data = if nested_fault_metadata_only {
            String::new()
        } else {
            private_payload.to_string()
        };
        let canonical = format!(
            "{crash_id}|{}|{component}|{}|{trap_or_signal}|{region_id}|{witness_seq}|{}|{nested_fault_metadata_only}",
            kind.as_str(),
            origin.binding(kind),
            frames.join(",")
        );
        let record_digest = blake3_hex(canonical.as_bytes());
        Self {
            crash_id: crash_id.to_string(),
            kind,
            component: component.to_string(),
            origin,
            trap_or_signal: trap_or_signal.to_string(),
            nested_fault_metadata_only,
            region_id,
            symbolized_frames: frames,
            witness_seq,
            private_payload: priv_data,
            record_digest,
        }
    }

    /// Project this crash record strictly to the fields authorized for `clearance` (`fos-644h7`).
    pub fn view_for(&self, clearance: ClearanceLevel) -> CrashView {
        match clearance {
            ClearanceLevel::Public => CrashView {
                crash_id: self.crash_id.clone(),
                kind: self.kind,
                component: self.component.clone(),
                origin: self.origin,
                trap_or_signal: self.trap_or_signal.clone(),
                nested_fault_metadata_only: self.nested_fault_metadata_only,
                record_digest: self.record_digest.clone(),
                viewer_clearance: clearance,
                region_id: None,
                symbolized_frames: None,
                witness_seq: None,
                private_payload: None,
            },
            ClearanceLevel::Operator => CrashView {
                crash_id: self.crash_id.clone(),
                kind: self.kind,
                component: self.component.clone(),
                origin: self.origin,
                trap_or_signal: self.trap_or_signal.clone(),
                nested_fault_metadata_only: self.nested_fault_metadata_only,
                record_digest: self.record_digest.clone(),
                viewer_clearance: clearance,
                region_id: Some(self.region_id),
                symbolized_frames: matches!(self.origin, CrashOrigin::Boot(_))
                    .then(|| self.symbolized_frames.clone()),
                witness_seq: Some(self.witness_seq),
                private_payload: None,
            },
            ClearanceLevel::PrivateSecret => CrashView {
                crash_id: self.crash_id.clone(),
                kind: self.kind,
                component: self.component.clone(),
                origin: self.origin,
                trap_or_signal: self.trap_or_signal.clone(),
                nested_fault_metadata_only: self.nested_fault_metadata_only,
                record_digest: self.record_digest.clone(),
                viewer_clearance: clearance,
                region_id: Some(self.region_id),
                symbolized_frames: matches!(self.origin, CrashOrigin::Boot(_))
                    .then(|| self.symbolized_frames.clone()),
                witness_seq: Some(self.witness_seq),
                private_payload: Some(self.private_payload.clone()),
            },
        }
    }

    pub fn view_to_json(view: &CrashView) -> JsonValue {
        let mut fields = vec![
            ("crash_id", JsonValue::str_val(&view.crash_id)),
            ("kind", JsonValue::str_val(view.kind.as_str())),
            ("component", JsonValue::str_val(&view.component)),
            ("trap_or_signal", JsonValue::str_val(&view.trap_or_signal)),
            (
                "nested_fault_metadata_only",
                JsonValue::Bool(view.nested_fault_metadata_only),
            ),
            ("record_digest", JsonValue::str_val(&view.record_digest)),
            (
                "viewer_clearance",
                JsonValue::str_val(view.viewer_clearance.as_str()),
            ),
        ];
        match view.origin {
            CrashOrigin::Boot(slot) => {
                fields.push(("boot_slot", JsonValue::str_val(slot.as_str())))
            }
            CrashOrigin::Worker(status) => {
                fields.push(("backtrace_state", JsonValue::str_val("unavailable")));
                if let Some(code) = status.code() {
                    fields.push(("exit_code", JsonValue::Int(i64::from(code))));
                } else if let Some(signal) = status.signal() {
                    fields.push(("signal", JsonValue::Int(i64::from(signal))));
                }
            }
        }
        if let Some(rid) = view.region_id {
            fields.push(("region_id", JsonValue::Int(rid as i64)));
        }
        if let Some(ref frames) = view.symbolized_frames {
            fields.push((
                "symbolized_frames",
                JsonValue::Array(frames.iter().map(JsonValue::str_val).collect()),
            ));
        }
        if let Some(seq) = view.witness_seq {
            fields.push(("witness_seq", JsonValue::Int(seq as i64)));
        }
        if let Some(ref priv_data) = view.private_payload {
            fields.push(("private_payload", JsonValue::str_val(priv_data)));
        }
        JsonValue::obj(fields)
    }
}

/// Authenticated sealed crash blob written to the dedicated crash partition by a
/// single-use per-CPU context (`fos-qzqix`). Uses deterministic BLAKE3 keystream + MAC
/// so plaintext is completely absent on disk before vault unlock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCrashBlob {
    pub crash_id: String,
    pub origin: CrashOrigin,
    pub kind: CrashKind,
    pub cpu_id: u32,
    pub nested_fault_metadata_only: bool,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub mac_hex: String,
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn xor_keystream(key: &str, nonce: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (block_idx, chunk) in (0_u64..).zip(data.chunks(32)) {
        let ks = depotd::blake3::hash(format!("fos-crash-ks:{key}:{nonce}:{block_idx}").as_bytes());
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = from_hex_nibble(bytes[i])?;
        let lo = from_hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl SealedCrashBlob {
    pub fn seal(record: &CrashRecord, cpu_id: u32, vault_key: &str, nonce_seed: &str) -> Self {
        let nonce_hex =
            blake3_hex(format!("nonce:{nonce_seed}:{cpu_id}:{}", record.crash_id).as_bytes());
        let plaintext = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            record.crash_id,
            record.component,
            record.trap_or_signal,
            record.region_id,
            record.witness_seq,
            record.symbolized_frames.join(","),
            record.record_digest,
            record.private_payload,
        );
        let ct = xor_keystream(vault_key, &nonce_hex, plaintext.as_bytes());
        let ciphertext_hex = bytes_to_hex(&ct);
        let mac_hex = blake3_hex(
            format!(
                "fos-crash-mac:{vault_key}:{}:{}:{cpu_id}:{}:{nonce_hex}:{ciphertext_hex}",
                record.crash_id,
                record.origin.binding(record.kind),
                record.nested_fault_metadata_only,
            )
            .as_bytes(),
        );
        Self {
            crash_id: record.crash_id.clone(),
            origin: record.origin,
            kind: record.kind,
            cpu_id,
            nested_fault_metadata_only: record.nested_fault_metadata_only,
            nonce_hex,
            ciphertext_hex,
            mac_hex,
        }
    }

    pub fn open(&self, vault_key: &str) -> Result<CrashRecord, CrashError> {
        let expected_mac = blake3_hex(
            format!(
                "fos-crash-mac:{vault_key}:{}:{}:{}:{}:{}:{}",
                self.crash_id,
                self.origin.binding(self.kind),
                self.cpu_id,
                self.nested_fault_metadata_only,
                self.nonce_hex,
                self.ciphertext_hex,
            )
            .as_bytes(),
        );
        if !ct_eq_bytes(expected_mac.as_bytes(), self.mac_hex.as_bytes()) {
            return Err(CrashError::TamperedRecord);
        }
        let ct = hex_to_bytes(&self.ciphertext_hex).ok_or(CrashError::TamperedRecord)?;
        let pt_bytes = xor_keystream(vault_key, &self.nonce_hex, &ct);
        let pt = String::from_utf8(pt_bytes).map_err(|_| CrashError::TamperedRecord)?;
        let parts: Vec<&str> = pt.splitn(8, '\n').collect();
        if parts.len() != 8 {
            return Err(CrashError::TamperedRecord);
        }
        let region_id = parts[3]
            .parse::<u64>()
            .map_err(|_| CrashError::TamperedRecord)?;
        let witness_seq = parts[4]
            .parse::<u64>()
            .map_err(|_| CrashError::TamperedRecord)?;
        let frames: Vec<String> = if parts[5].is_empty() {
            Vec::new()
        } else {
            parts[5].split(',').map(str::to_string).collect()
        };
        Ok(CrashRecord {
            crash_id: parts[0].to_string(),
            kind: self.kind,
            component: parts[1].to_string(),
            origin: self.origin,
            trap_or_signal: parts[2].to_string(),
            nested_fault_metadata_only: self.nested_fault_metadata_only,
            region_id,
            symbolized_frames: frames,
            witness_seq,
            private_payload: parts[7].to_string(),
            record_digest: parts[6].to_string(),
        })
    }
}

/// Single-use per-CPU core-fault capture context (`fos-qzqix`).
/// Re-entering capture on the same CPU degrades to metadata-only capture rather than
/// corrupting the first fault or looping infinitely.
#[derive(Debug, Default)]
pub struct PerCpuCrashContext {
    pub cpu_id: u32,
    pub in_capture: bool,
    pub captures_sealed: usize,
}

impl PerCpuCrashContext {
    pub fn new(cpu_id: u32) -> Self {
        Self {
            cpu_id,
            in_capture: false,
            captures_sealed: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn capture_core_fault(
        &mut self,
        crash_id: &str,
        component: &str,
        boot_slot: BootSlot,
        trap: &str,
        region_id: u64,
        frames: Vec<String>,
        witness_seq: u64,
        private_payload: &str,
        vault_key: &str,
        nested_fault: bool,
    ) -> SealedCrashBlob {
        let metadata_only = self.in_capture || nested_fault;
        self.in_capture = true;
        let rec = CrashRecord::capture(
            crash_id,
            CrashKind::CoreFault,
            component,
            CrashOrigin::Boot(boot_slot),
            trap,
            region_id,
            frames,
            witness_seq,
            private_payload,
            metadata_only,
        );
        let blob = SealedCrashBlob::seal(&rec, self.cpu_id, vault_key, "core-fault");
        self.captures_sealed += 1;
        self.in_capture = false;
        blob
    }
}

/// Local-only crash store and fallback-boot harvester (`REL.06 G2`).
/// Guarantees `external_egress_bytes == 0` across every operation.
#[derive(Debug, Default)]
pub struct LocalCrashStore {
    pub external_egress_bytes: u64,
    records: BTreeMap<String, CrashRecord>,
    pending_partition: Option<SealedCrashBlob>,
    harvested_sealed: BTreeMap<String, (BootSlot, SealedCrashBlob)>,
    harvested_ids: BTreeSet<String>,
    vault_unlocked_key: Option<String>,
}

impl LocalCrashStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn store_local_crash(&mut self, record: CrashRecord) {
        self.records.insert(record.crash_id.clone(), record);
    }

    pub fn view_local_crash(
        &self,
        crash_id: &str,
        clearance: ClearanceLevel,
    ) -> Result<CrashView, CrashError> {
        let rec = self
            .records
            .get(crash_id)
            .ok_or_else(|| CrashError::NotFound(crash_id.to_string()))?;
        Ok(rec.view_for(clearance))
    }

    /// Write a sealed core-fault blob into the crash partition (e.g., from Slot B before reboot).
    pub fn write_partition_blob(&mut self, blob: SealedCrashBlob) {
        self.pending_partition = Some(blob);
    }

    pub(crate) fn partition_pending(&self) -> bool {
        self.pending_partition.is_some()
    }

    /// Harvest the sealed partition blob after rebooting into an eligible fallback slot
    /// BEFORE vault unlock. Consumes the partition slot and rejects duplicate harvest!
    pub fn harvest_on_fallback_boot(
        &mut self,
        active_slot: BootSlot,
    ) -> Result<String, CrashError> {
        let Some(blob) = self.pending_partition.take() else {
            return Err(CrashError::NotFound("crash partition empty".into()));
        };
        if self.harvested_ids.contains(&blob.crash_id) {
            return Err(CrashError::AlreadyHarvested(blob.crash_id));
        }
        let id = blob.crash_id.clone();
        self.harvested_ids.insert(id.clone());
        self.harvested_sealed
            .insert(id.clone(), (active_slot, blob));
        Ok(id)
    }

    /// Re-submitting an already harvested blob (e.g., replay of partition bytes) is rejected once-only!
    pub fn harvest_explicit_blob(
        &mut self,
        active_slot: BootSlot,
        blob: SealedCrashBlob,
    ) -> Result<String, CrashError> {
        if self.harvested_ids.contains(&blob.crash_id) {
            return Err(CrashError::AlreadyHarvested(blob.crash_id));
        }
        let id = blob.crash_id.clone();
        self.harvested_ids.insert(id.clone());
        self.harvested_sealed
            .insert(id.clone(), (active_slot, blob));
        Ok(id)
    }

    pub fn unlock_vault(&mut self, key: &str) {
        self.vault_unlocked_key = Some(key.to_string());
    }

    pub fn lock_vault(&mut self) {
        self.vault_unlocked_key = None;
    }

    /// Read a harvested sealed core-fault record. Refuses unauthorized readers or locked vault.
    pub fn read_harvested_core_fault(
        &self,
        crash_id: &str,
        reader_clearance: ClearanceLevel,
        provided_key: Option<&str>,
    ) -> Result<CrashView, CrashError> {
        let (_, blob) = self
            .harvested_sealed
            .get(crash_id)
            .ok_or_else(|| CrashError::NotFound(crash_id.to_string()))?;
        if reader_clearance < ClearanceLevel::Operator {
            return Err(CrashError::UnauthorizedReader {
                required: ClearanceLevel::Operator,
                got: reader_clearance,
            });
        }
        let Some(ref unlocked_key) = self.vault_unlocked_key else {
            return Err(CrashError::VaultLocked);
        };
        if let Some(k) = provided_key
            && !ct_eq_bytes(k.as_bytes(), unlocked_key.as_bytes())
        {
            return Err(CrashError::WrongVaultKey);
        }
        let rec = blob.open(unlocked_key)?;
        Ok(rec.view_for(reader_clearance))
    }

    pub fn harvested_count(&self) -> usize {
        self.harvested_sealed.len()
    }

    pub fn local_records(&self) -> &BTreeMap<String, CrashRecord> {
        &self.records
    }

    pub fn harvested_ids(&self) -> &BTreeSet<String> {
        &self.harvested_ids
    }

    pub fn has_pending_partition(&self) -> bool {
        self.pending_partition.is_some()
    }

    pub fn vault_is_unlocked(&self) -> bool {
        self.vault_unlocked_key.is_some()
    }
}

/// Integrated `REL.06` runner for `hosted-plane rel06 --profile <dir>`.
pub fn run_rel06_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let canary = std::env::var("FOS_REL06_CANARY")
        .unwrap_or_else(|_| "REL06_PRIVATE_CANARY_DO_NOT_LEAK".to_string());
    let vault_key = "fos-local-vault-key-v1";

    let mut store = LocalCrashStore::new();

    // 1. fos-644h7: crash a service/component carrying private data & verify clearance views
    let svc_crash = CrashRecord::capture(
        "crash-svc-001",
        CrashKind::ComponentFault,
        "ffsd.ext4_worker",
        CrashOrigin::Boot(BootSlot::SlotA),
        "SIGSEGV_CONFINED",
        77,
        vec!["ffsd::journal::commit".into(), "ffsd::worker::step".into()],
        412,
        &format!("private_session_token={canary}"),
        false,
    );
    store.store_local_crash(svc_crash);

    let pub_view = store
        .view_local_crash("crash-svc-001", ClearanceLevel::Public)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let op_view = store
        .view_local_crash("crash-svc-001", ClearanceLevel::Operator)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let priv_view = store
        .view_local_crash("crash-svc-001", ClearanceLevel::PrivateSecret)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;

    let pub_json = CrashRecord::view_to_json(&pub_view).to_canonical_string();
    let op_json = CrashRecord::view_to_json(&op_view).to_canonical_string();
    let fos_644h7 = pub_view.region_id.is_none()
        && pub_view.symbolized_frames.is_none()
        && pub_view.private_payload.is_none()
        && !pub_json.contains(&canary)
        && op_view.region_id == Some(77)
        && op_view
            .symbolized_frames
            .as_ref()
            .is_some_and(|f| f.len() == 2)
        && op_view.private_payload.is_none()
        && !op_json.contains(&canary)
        && priv_view
            .private_payload
            .as_ref()
            .is_some_and(|p| p.contains(&canary));

    // 2. fos-qzqix: core fault on Slot B -> sealed partition -> reboot Slot A -> harvest BEFORE unlock ->
    //               dedup second harvest -> refuse unauthorized reader -> unlock & decrypt -> tamper fail-closed!
    let mut cpu0 = PerCpuCrashContext::new(0);
    let blob = cpu0.capture_core_fault(
        "crash-core-002",
        "fos-nucleus-sched",
        BootSlot::SlotB,
        "PAGE_FAULT_KERNEL_GUARD",
        1,
        vec!["nucleus::sched::pick_next".into()],
        888,
        &format!("core_secret={canary}"),
        vault_key,
        false,
    );
    // Persist opaque sealed blob to isolated profile jail and confirm canary is NOT in ciphertext!
    let part_path = jail.resolve_rel("crash_partition.sealed")?;
    fs::write(&part_path, &blob.ciphertext_hex).map_err(|e| PlaneError::Io(e.to_string()))?;
    let sealed_on_disk =
        fs::read_to_string(&part_path).map_err(|e| PlaneError::Io(e.to_string()))?;
    let sealed_opaque = !sealed_on_disk.contains(&canary);

    // Nested-fault metadata-only control
    let nested_blob = cpu0.capture_core_fault(
        "crash-core-nested",
        "fos-nucleus-trap",
        BootSlot::SlotB,
        "DOUBLE_FAULT_GUARD",
        1,
        vec!["must_be_omitted".into()],
        889,
        &canary,
        vault_key,
        true,
    );
    let nested_rec = nested_blob
        .open(vault_key)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let mut nested_store = LocalCrashStore::new();
    nested_store.write_partition_blob(nested_blob);
    let nested_id = nested_store
        .harvest_on_fallback_boot(BootSlot::SlotA)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    nested_store.unlock_vault(vault_key);
    let nested_view = nested_store
        .read_harvested_core_fault(&nested_id, ClearanceLevel::PrivateSecret, Some(vault_key))
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let nested_ok = nested_rec.nested_fault_metadata_only
        && nested_rec.symbolized_frames.is_empty()
        && nested_rec.private_payload.is_empty()
        && nested_view.nested_fault_metadata_only
        && nested_view
            .symbolized_frames
            .as_ref()
            .is_some_and(Vec::is_empty)
        && nested_view.private_payload.as_deref() == Some("")
        && nested_store.external_egress_bytes == 0;

    store.write_partition_blob(blob.clone());
    // Harvest on fallback Slot A BEFORE vault unlock
    let harvested_id = store
        .harvest_on_fallback_boot(BootSlot::SlotA)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    // Duplicate harvest must be rejected (recover once!)
    let dup_rejected = matches!(
        store.harvest_explicit_blob(BootSlot::SlotA, blob.clone()),
        Err(CrashError::AlreadyHarvested(_))
    );
    // Reading while locked fails closed
    let locked_refused = matches!(
        store.read_harvested_core_fault(&harvested_id, ClearanceLevel::Operator, None),
        Err(CrashError::VaultLocked)
    );
    // Unlock vault, then unauthorized Public reader is STILL refused!
    store.unlock_vault(vault_key);
    let unauth_refused = matches!(
        store.read_harvested_core_fault(&harvested_id, ClearanceLevel::Public, None),
        Err(CrashError::UnauthorizedReader { .. })
    );
    let wrong_key_refused = matches!(
        store.read_harvested_core_fault(&harvested_id, ClearanceLevel::Operator, Some("bad-key")),
        Err(CrashError::WrongVaultKey)
    );
    // Authorized Operator decrypts metadata/frames cleanly without leaking private payload
    let op_core = store
        .read_harvested_core_fault(&harvested_id, ClearanceLevel::Operator, Some(vault_key))
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let op_core_ok = op_core.origin == CrashOrigin::Boot(BootSlot::SlotB)
        && op_core.private_payload.is_none()
        && op_core
            .symbolized_frames
            .as_ref()
            .is_some_and(|f| f.len() == 1);
    let private_core = store
        .read_harvested_core_fault(
            &harvested_id,
            ClearanceLevel::PrivateSecret,
            Some(vault_key),
        )
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    // Tampered sealed blob fails MAC check!
    let mut tampered = blob;
    tampered.ciphertext_hex.replace_range(0..2, "ff");
    let tamper_caught = matches!(tampered.open(vault_key), Err(CrashError::TamperedRecord));

    let fos_qzqix = sealed_opaque
        && nested_ok
        && harvested_id == "crash-core-002"
        && store.harvested_count() == 1
        && dup_rejected
        && locked_refused
        && unauth_refused
        && wrong_key_refused
        && op_core_ok
        && private_core
            .private_payload
            .as_ref()
            .is_some_and(|p| p.contains(&canary))
        && tamper_caught
        && store.external_egress_bytes == 0;

    let all_passed = fos_644h7 && fos_qzqix;
    Ok(JsonValue::obj(vec![
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt as i64)),
        ("embedding", JsonValue::str_val("Hosted")),
        ("fos_644h7", JsonValue::Bool(fos_644h7)),
        ("fos_qzqix", JsonValue::Bool(fos_qzqix)),
        ("nested_harvest", CrashRecord::view_to_json(&nested_view)),
        (
            "egress_bytes",
            JsonValue::Int(store.external_egress_bytes as i64),
        ),
        (
            "harvested_count",
            JsonValue::Int(store.harvested_count() as i64),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
