//! `REL.06 G2` (`fos-se6vq`: `fos-644h7`, `fos-qzqix`, `fos-9ocx0`):
//! Local crash reporting, clearance-scoped views, single-use sealed per-CPU core-fault
//! capture, and fallback-boot once-only harvest with zero external egress (`plan §30`).
#![forbid(unsafe_code)]

use crate::durable;
use crate::json::{JsonValue, parse_json};
use crate::witness::{PlaneError, ProfileJail};
use depotd::blake3_hex;
use fos_kernel_crypto::blake3 as kblake3;
use fos_kernel_crypto::crash_seal::{
    self, COMPLETION_MARKER, CRASH_ENVELOPE_SCHEMA, CrashEnvelopeHeader, HEADER_LEN, MARKER_LEN,
    MAX_CRASH_PAYLOAD, OUTER_MAC_LEN, PrearmedCrashSlot, PrearmedCrashSpec,
};
use fos_kernel_crypto::hpke::{N_ENC, N_PK, N_SK, N_T};
use fos_kernel_crypto::sha256::{ct_eq, wipe_bytes};
use fos_kernel_crypto::x25519;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

pub const CRASH_PARTITION_FILE: &str = "crash_partition.sealed";
pub const CRASH_STORE_FILE: &str = "crash_store.json";
pub const MAX_RETAINED_CRASH_RECORDS: usize = 256;

const CRASH_PERSIST_SCHEMA: i64 = 1;
const CRASH_PARTITION_DOMAIN: &str = "fos-crash-partition-v1";
const CRASH_STORE_DOMAIN: &str = "fos-crash-store-v1";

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

    fn from_str_strict(s: &str) -> Result<Self, CrashError> {
        match s {
            "slot-a" => Ok(Self::SlotA),
            "slot-b" => Ok(Self::SlotB),
            _ => Err(CrashError::TamperedRecord),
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

    fn to_json(self) -> JsonValue {
        match self {
            Self::Boot(slot) => JsonValue::obj(vec![
                ("type", JsonValue::str_val("boot")),
                ("slot", JsonValue::str_val(slot.as_str())),
            ]),
            Self::Worker(status) => JsonValue::obj(vec![
                ("type", JsonValue::str_val("worker")),
                ("raw_status", JsonValue::Int(i64::from(status.into_raw()))),
            ]),
        }
    }

    fn from_json(v: &JsonValue) -> Result<Self, CrashError> {
        let map = v.as_object().ok_or(CrashError::TamperedRecord)?;
        let kind = map
            .get("type")
            .and_then(JsonValue::as_str)
            .ok_or(CrashError::TamperedRecord)?;
        match kind {
            "boot" if map.len() == 2 => {
                let slot = map
                    .get("slot")
                    .and_then(JsonValue::as_str)
                    .ok_or(CrashError::TamperedRecord)?;
                Ok(Self::Boot(BootSlot::from_str_strict(slot)?))
            }
            "worker" if map.len() == 2 => {
                let raw = map
                    .get("raw_status")
                    .and_then(JsonValue::as_i64)
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or(CrashError::TamperedRecord)?;
                Ok(Self::Worker(ExitStatus::from_raw(raw)))
            }
            _ => Err(CrashError::TamperedRecord),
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

    fn from_str_strict(s: &str) -> Result<Self, CrashError> {
        match s {
            "service_crash" => Ok(Self::ServiceCrash),
            "component_fault" => Ok(Self::ComponentFault),
            "core_fault" => Ok(Self::CoreFault),
            _ => Err(CrashError::TamperedRecord),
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
    PrivatePayloadNotKept(String),
    LegacyPartitionUnopenable,
    HarvestHistoryFull(String),
    OutcomeUnknown(String),
    Io(String),
}

impl CrashError {
    fn from_durable(failure: durable::Failure) -> Self {
        match failure {
            durable::Failure::Unchanged(err) => Self::Io(err.to_string()),
            durable::Failure::Unsettled(_) => Self::OutcomeUnknown(failure.to_string()),
        }
    }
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
            Self::PrivatePayloadNotKept(id) => write!(
                f,
                "private payload for crash `{id}` was not kept across restart; seal and harvest with a vault key before restart to retain private data"
            ),
            Self::LegacyPartitionUnopenable => write!(
                f,
                "crash_partition.sealed holds a core from an earlier version that can no longer be opened"
            ),
            Self::HarvestHistoryFull(msg) => write!(f, "crash harvest history is full: {msg}"),
            Self::OutcomeUnknown(msg) => write!(f, "crash persistence outcome unknown: {msg}"),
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
        let record_digest = Self::compute_record_digest(
            crash_id,
            kind,
            component,
            origin,
            trap_or_signal,
            region_id,
            witness_seq,
            &frames,
            nested_fault_metadata_only,
        );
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

    #[allow(clippy::too_many_arguments)]
    fn compute_record_digest(
        crash_id: &str,
        kind: CrashKind,
        component: &str,
        origin: CrashOrigin,
        trap_or_signal: &str,
        region_id: u64,
        witness_seq: u64,
        frames: &[String],
        nested_fault_metadata_only: bool,
    ) -> String {
        let mut buf = Vec::new();
        push_lp_str(&mut buf, "fos-crash-rec-v2");
        push_lp_str(&mut buf, crash_id);
        push_lp_str(&mut buf, kind.as_str());
        push_lp_str(&mut buf, component);
        push_lp_str(&mut buf, &origin.binding(kind));
        push_lp_str(&mut buf, trap_or_signal);
        push_lp_u64(&mut buf, region_id);
        push_lp_u64(&mut buf, witness_seq);
        push_lp_u64(&mut buf, frames.len() as u64);
        for frame in frames {
            push_lp_str(&mut buf, frame);
        }
        buf.push(u8::from(nested_fault_metadata_only));
        blake3_hex(&buf)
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
            fields.push(("region_id", JsonValue::from(rid)));
        }
        if let Some(ref frames) = view.symbolized_frames {
            fields.push((
                "symbolized_frames",
                JsonValue::Array(frames.iter().map(JsonValue::str_val).collect()),
            ));
        }
        if let Some(seq) = view.witness_seq {
            fields.push(("witness_seq", JsonValue::from(seq)));
        }
        if let Some(ref priv_data) = view.private_payload {
            fields.push(("private_payload", JsonValue::str_val(priv_data)));
        }
        JsonValue::obj(fields)
    }

    /// Serialize non-private crash metadata for `crash_store.json`.
    /// `private_payload` is intentionally omitted so private data never reaches
    /// disk in the clear (`docs/spec/crash-reporting.md`, `fos-644h7`).
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("crash_id", JsonValue::str_val(&self.crash_id)),
            ("kind", JsonValue::str_val(self.kind.as_str())),
            ("component", JsonValue::str_val(&self.component)),
            ("origin", self.origin.to_json()),
            ("trap_or_signal", JsonValue::str_val(&self.trap_or_signal)),
            (
                "nested_fault_metadata_only",
                JsonValue::Bool(self.nested_fault_metadata_only),
            ),
            ("region_id", JsonValue::from(self.region_id)),
            (
                "symbolized_frames",
                JsonValue::Array(
                    self.symbolized_frames
                        .iter()
                        .map(JsonValue::str_val)
                        .collect(),
                ),
            ),
            ("witness_seq", JsonValue::from(self.witness_seq)),
            ("record_digest", JsonValue::str_val(&self.record_digest)),
        ])
    }

    fn from_json(v: &JsonValue) -> Result<Self, CrashError> {
        let map = v.as_object().ok_or(CrashError::TamperedRecord)?;
        if map.len() != 10 {
            return Err(CrashError::TamperedRecord);
        }
        let req_str = |key: &str| {
            map.get(key)
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
                .ok_or(CrashError::TamperedRecord)
        };
        let crash_id = req_str("crash_id")?;
        if crash_id.is_empty() {
            return Err(CrashError::TamperedRecord);
        }
        let kind = CrashKind::from_str_strict(&req_str("kind")?)?;
        let component = req_str("component")?;
        let origin = CrashOrigin::from_json(map.get("origin").ok_or(CrashError::TamperedRecord)?)?;
        let trap_or_signal = req_str("trap_or_signal")?;
        let nested_fault_metadata_only = map
            .get("nested_fault_metadata_only")
            .and_then(JsonValue::as_bool)
            .ok_or(CrashError::TamperedRecord)?;
        let region_id = map
            .get("region_id")
            .and_then(JsonValue::as_u64)
            .ok_or(CrashError::TamperedRecord)?;
        let raw_frames = map
            .get("symbolized_frames")
            .and_then(JsonValue::as_array)
            .ok_or(CrashError::TamperedRecord)?;
        let mut symbolized_frames = Vec::with_capacity(raw_frames.len());
        for frame in raw_frames {
            let text = frame.as_str().ok_or(CrashError::TamperedRecord)?;
            symbolized_frames.push(text.to_owned());
        }
        let witness_seq = map
            .get("witness_seq")
            .and_then(JsonValue::as_u64)
            .ok_or(CrashError::TamperedRecord)?;
        let record_digest = req_str("record_digest")?;
        if nested_fault_metadata_only && !symbolized_frames.is_empty() {
            return Err(CrashError::TamperedRecord);
        }
        let expected_digest = Self::compute_record_digest(
            &crash_id,
            kind,
            &component,
            origin,
            &trap_or_signal,
            region_id,
            witness_seq,
            &symbolized_frames,
            nested_fault_metadata_only,
        );
        if !ct_eq(expected_digest.as_bytes(), record_digest.as_bytes()) {
            return Err(CrashError::TamperedRecord);
        }
        Ok(Self {
            crash_id,
            kind,
            component,
            origin,
            trap_or_signal,
            nested_fault_metadata_only,
            region_id,
            symbolized_frames,
            witness_seq,
            private_payload: String::new(),
            record_digest,
        })
    }
}

/// Authenticated sealed crash blob written to the dedicated crash partition by a
/// single-use per-CPU context (`fos-qzqix`, Plan §31.5). Backed by
/// `fos_kernel_crypto::crash_seal::PrearmedCrashSlot` (RFC 9180 HPKE Base
/// X25519/HKDF-SHA256/ChaCha20-Poly1305 + independent outer HMAC-SHA256) so
/// sealing requires only the recipient public key and plaintext is absent on
/// disk before vault unlock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCrashBlob {
    pub crash_id: String,
    pub origin: CrashOrigin,
    pub kind: CrashKind,
    pub cpu_id: u32,
    pub nested_fault_metadata_only: bool,
    /// Hex-encoded 32-byte RFC 9180 HPKE ephemeral encapsulation (`enc`).
    pub nonce_hex: String,
    /// Hex-encoded ChaCha20-Poly1305 ciphertext concatenated with its 16-byte inner tag.
    pub ciphertext_hex: String,
    /// Hex-encoded 32-byte independent outer HMAC-SHA256 authenticator.
    pub mac_hex: String,
}

const CRASH_HPKE_SK_CONTEXT: &str = "fos-hosted-crash-hpke-sk-v3";
const CRASH_OUTER_MAC_CONTEXT: &str = "fos-hosted-crash-outer-mac-v3";
const CRASH_PLAINTEXT_MAGIC: &str = "fos-crash-pt-v3";

fn zeroize_string(s: String) {
    let mut bytes = s.into_bytes();
    wipe_bytes(&mut bytes);
}

fn push_lp_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    push_lp_u64(buf, s.len() as u64);
    buf.extend_from_slice(s.as_bytes());
}

fn take_lp_u64(input: &mut &[u8]) -> Option<u64> {
    if input.len() < 8 {
        return None;
    }
    let (head, rest) = input.split_at(8);
    *input = rest;
    let arr: [u8; 8] = head.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn take_lp_str(input: &mut &[u8]) -> Option<String> {
    let len = usize::try_from(take_lp_u64(input)?).ok()?;
    if input.len() < len {
        return None;
    }
    let (head, rest) = input.split_at(len);
    *input = rest;
    String::from_utf8(head.to_vec()).ok()
}

fn derive_recipient_sk(vault_key: &str) -> [u8; N_SK] {
    kblake3::derive_key(CRASH_HPKE_SK_CONTEXT, vault_key.as_bytes())
}

fn derive_outer_mac_key(vault_key: &str) -> [u8; OUTER_MAC_LEN] {
    let mut key = kblake3::derive_key(CRASH_OUTER_MAC_CONTEXT, vault_key.as_bytes());
    if key.iter().all(|&b| b == 0) {
        key[0] = 1;
    }
    key
}

fn build_crash_spec(
    crash_id: &str,
    origin: CrashOrigin,
    kind: CrashKind,
    cpu_id: u32,
    nested_fault_metadata_only: bool,
) -> PrearmedCrashSpec {
    let mut id_input = Vec::with_capacity(32 + crash_id.len());
    push_lp_str(&mut id_input, "fos-hosted-crash-id-v3");
    push_lp_str(&mut id_input, crash_id);
    let build_digest = kblake3::hash(&id_input);
    let raw_id = u64::from_le_bytes(build_digest[..8].try_into().expect("8-byte prefix"));
    let record_id = if raw_id == 0 { 1 } else { raw_id };

    let binding = origin.binding(kind);
    let mut label_input = Vec::with_capacity(48 + binding.len() + kind.as_str().len());
    push_lp_str(&mut label_input, "fos-hosted-crash-label-v3");
    push_lp_str(&mut label_input, &binding);
    push_lp_str(&mut label_input, kind.as_str());
    label_input.push(u8::from(nested_fault_metadata_only));
    let label_join = kblake3::hash(&label_input);

    PrearmedCrashSpec {
        boot_incarnation: 1,
        cpu_id,
        recipient_gen: 1,
        record_id,
        build_digest,
        label_join,
        flags: u32::from(nested_fault_metadata_only),
    }
}

fn encode_crash_header(spec: &PrearmedCrashSpec, payload_len: u32) -> [u8; HEADER_LEN] {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..4].copy_from_slice(&CRASH_ENVELOPE_SCHEMA.to_le_bytes());
    hdr[4..8].copy_from_slice(&spec.flags.to_le_bytes());
    hdr[8..16].copy_from_slice(&spec.boot_incarnation.to_le_bytes());
    hdr[16..20].copy_from_slice(&spec.cpu_id.to_le_bytes());
    hdr[20..24].copy_from_slice(&spec.recipient_gen.to_le_bytes());
    hdr[24..32].copy_from_slice(&spec.record_id.to_le_bytes());
    hdr[32..64].copy_from_slice(&spec.build_digest);
    hdr[64..96].copy_from_slice(&spec.label_join);
    hdr[96..100].copy_from_slice(&payload_len.to_le_bytes());
    hdr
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
    /// Derive the offline X25519 recipient public key from a vault secret,
    /// wiping the intermediate private scalar before returning.
    pub fn derive_recipient_pk(vault_key: &str) -> [u8; N_PK] {
        let mut sk = derive_recipient_sk(vault_key);
        let pk = x25519::public_key(&sk);
        wipe_bytes(&mut sk);
        pk
    }

    /// Derive the independent outer-envelope HMAC-SHA256 verification key from
    /// a vault secret (used for pre-unlock integrity verification).
    pub fn derive_outer_mac_key(vault_key: &str) -> [u8; OUTER_MAC_LEN] {
        derive_outer_mac_key(vault_key)
    }

    /// Seal a crash record using a prearmed single-use `PrearmedCrashSlot`
    /// (Plan §31.5). Requires only the recipient public key and outer MAC key —
    /// the recipient private key is never present on the sealing path.
    pub fn try_seal_with_public_key(
        record: &CrashRecord,
        cpu_id: u32,
        recipient_pk: &[u8; N_PK],
        outer_mac_key: [u8; OUTER_MAC_LEN],
        nonce_seed: &str,
    ) -> Result<Self, CrashError> {
        let mut plaintext = Vec::new();
        push_lp_str(&mut plaintext, CRASH_PLAINTEXT_MAGIC);
        push_lp_str(&mut plaintext, &record.crash_id);
        push_lp_str(&mut plaintext, &record.component);
        push_lp_str(&mut plaintext, &record.trap_or_signal);
        push_lp_u64(&mut plaintext, record.region_id);
        push_lp_u64(&mut plaintext, record.witness_seq);
        push_lp_u64(&mut plaintext, record.symbolized_frames.len() as u64);
        for frame in &record.symbolized_frames {
            push_lp_str(&mut plaintext, frame);
        }
        push_lp_str(&mut plaintext, &record.record_digest);
        push_lp_str(&mut plaintext, &record.private_payload);

        let Some(env_size) = crash_seal::envelope_len(plaintext.len()) else {
            let len = plaintext.len();
            wipe_bytes(&mut plaintext);
            return Err(CrashError::Io(format!(
                "crash record payload {len} bytes exceeds MAX_CRASH_PAYLOAD ({MAX_CRASH_PAYLOAD})"
            )));
        };

        let spec = build_crash_spec(
            &record.crash_id,
            record.origin,
            record.kind,
            cpu_id,
            record.nested_fault_metadata_only,
        );

        let mut ikm_input = Vec::new();
        push_lp_str(&mut ikm_input, "fos-hosted-crash-ikm-v3");
        push_lp_str(&mut ikm_input, nonce_seed);
        push_lp_u64(&mut ikm_input, u64::from(cpu_id));
        push_lp_str(&mut ikm_input, &record.crash_id);
        push_lp_str(&mut ikm_input, &record.origin.binding(record.kind));
        push_lp_str(&mut ikm_input, &record.record_digest);
        let mut ephemeral_ikm = kblake3::hash(&ikm_input);
        wipe_bytes(&mut ikm_input);
        if ephemeral_ikm.iter().all(|&b| b == 0) {
            ephemeral_ikm[0] = 1;
        }

        let slot_res = PrearmedCrashSlot::arm(recipient_pk, spec, outer_mac_key, &ephemeral_ikm);
        wipe_bytes(&mut ephemeral_ikm);
        let mut slot = match slot_res {
            Ok(slot) => slot,
            Err(err) => {
                wipe_bytes(&mut plaintext);
                return Err(CrashError::Io(format!("arm crash slot: {err}")));
            }
        };

        let mut envelope = vec![0u8; env_size];
        let seal_res = slot.seal_into(&plaintext, &mut envelope);
        wipe_bytes(&mut plaintext);
        let written = seal_res.map_err(|err| CrashError::Io(format!("seal crash slot: {err}")))?;
        if written != env_size || !slot.is_wiped() {
            return Err(CrashError::Io(
                "crash slot failed single-use completion invariant".into(),
            ));
        }

        let enc_start = MARKER_LEN + HEADER_LEN;
        let ct_start = enc_start + N_ENC;
        let mac_start = written - OUTER_MAC_LEN;
        Ok(Self {
            crash_id: record.crash_id.clone(),
            origin: record.origin,
            kind: record.kind,
            cpu_id,
            nested_fault_metadata_only: record.nested_fault_metadata_only,
            nonce_hex: bytes_to_hex(&envelope[enc_start..ct_start]),
            ciphertext_hex: bytes_to_hex(&envelope[ct_start..mac_start]),
            mac_hex: bytes_to_hex(&envelope[mac_start..written]),
        })
    }

    /// Fallible vault-key sealing helper that derives only the public key and
    /// outer MAC key before invoking [`Self::try_seal_with_public_key`].
    pub fn try_seal(
        record: &CrashRecord,
        cpu_id: u32,
        vault_key: &str,
        nonce_seed: &str,
    ) -> Result<Self, CrashError> {
        let recipient_pk = Self::derive_recipient_pk(vault_key);
        let outer_mac_key = derive_outer_mac_key(vault_key);
        Self::try_seal_with_public_key(record, cpu_id, &recipient_pk, outer_mac_key, nonce_seed)
    }

    pub fn seal(record: &CrashRecord, cpu_id: u32, vault_key: &str, nonce_seed: &str) -> Self {
        Self::try_seal(record, cpu_id, vault_key, nonce_seed)
            .expect("hosted crash record must fit within MAX_CRASH_PAYLOAD")
    }

    fn reassemble_envelope(&self) -> Result<(Vec<u8>, usize), CrashError> {
        let enc = hex_to_bytes(&self.nonce_hex).ok_or(CrashError::TamperedRecord)?;
        if enc.len() != N_ENC {
            return Err(CrashError::TamperedRecord);
        }
        let ct_and_tag = hex_to_bytes(&self.ciphertext_hex).ok_or(CrashError::TamperedRecord)?;
        if ct_and_tag.len() < N_T {
            return Err(CrashError::TamperedRecord);
        }
        let payload_len = ct_and_tag.len() - N_T;
        if payload_len > MAX_CRASH_PAYLOAD {
            return Err(CrashError::TamperedRecord);
        }
        let outer_mac = hex_to_bytes(&self.mac_hex).ok_or(CrashError::TamperedRecord)?;
        if outer_mac.len() != OUTER_MAC_LEN {
            return Err(CrashError::TamperedRecord);
        }

        let spec = build_crash_spec(
            &self.crash_id,
            self.origin,
            self.kind,
            self.cpu_id,
            self.nested_fault_metadata_only,
        );
        let header = encode_crash_header(&spec, payload_len as u32);
        let mut envelope =
            Vec::with_capacity(MARKER_LEN + HEADER_LEN + N_ENC + ct_and_tag.len() + OUTER_MAC_LEN);
        envelope.extend_from_slice(&COMPLETION_MARKER);
        envelope.extend_from_slice(&header);
        envelope.extend_from_slice(&enc);
        envelope.extend_from_slice(&ct_and_tag);
        envelope.extend_from_slice(&outer_mac);
        Ok((envelope, payload_len))
    }

    /// Pre-unlock outer verification (Plan §31.5): verifies completion marker,
    /// header framing, and outer HMAC-SHA256 using only `outer_mac_key`
    /// (never requires the offline recipient private key).
    pub fn verify_outer_with_key(
        &self,
        outer_mac_key: &[u8; OUTER_MAC_LEN],
    ) -> Result<CrashEnvelopeHeader, CrashError> {
        let (envelope, _) = self.reassemble_envelope()?;
        crash_seal::verify_outer_envelope(&envelope, outer_mac_key)
            .map_err(|_| CrashError::TamperedRecord)
    }

    /// Pre-unlock outer verification deriving only the outer HMAC key from
    /// `vault_key`.
    pub fn verify_outer(&self, vault_key: &str) -> Result<CrashEnvelopeHeader, CrashError> {
        let mut outer_mac_key = derive_outer_mac_key(vault_key);
        let res = self.verify_outer_with_key(&outer_mac_key);
        wipe_bytes(&mut outer_mac_key);
        res
    }

    /// Offline recovery using explicit recipient private key and outer MAC key.
    pub fn open_with_keys(
        &self,
        recipient_sk: &[u8; N_SK],
        outer_mac_key: &[u8; OUTER_MAC_LEN],
    ) -> Result<CrashRecord, CrashError> {
        let (envelope, payload_len) = self.reassemble_envelope()?;
        let mut pt_bytes = vec![0u8; payload_len];
        let opened =
            crash_seal::open_envelope(&envelope, recipient_sk, outer_mac_key, &mut pt_bytes);
        let Ok((_, written_len)) = opened else {
            wipe_bytes(&mut pt_bytes);
            return Err(CrashError::TamperedRecord);
        };
        let parsed = (|| -> Option<CrashRecord> {
            let mut cur = &pt_bytes[..written_len];
            let magic = take_lp_str(&mut cur)?;
            if magic != CRASH_PLAINTEXT_MAGIC {
                return None;
            }
            let crash_id = take_lp_str(&mut cur)?;
            if crash_id != self.crash_id {
                return None;
            }
            let component = take_lp_str(&mut cur)?;
            let trap_or_signal = take_lp_str(&mut cur)?;
            let region_id = take_lp_u64(&mut cur)?;
            let witness_seq = take_lp_u64(&mut cur)?;
            let frame_count = usize::try_from(take_lp_u64(&mut cur)?).ok()?;
            if frame_count > cur.len() / 8 {
                return None;
            }
            let mut frames = Vec::with_capacity(frame_count);
            for _ in 0..frame_count {
                frames.push(take_lp_str(&mut cur)?);
            }
            let record_digest = take_lp_str(&mut cur)?;
            let private_payload = take_lp_str(&mut cur)?;
            if !cur.is_empty() {
                return None;
            }
            if self.nested_fault_metadata_only
                && (!frames.is_empty() || !private_payload.is_empty())
            {
                return None;
            }
            let expected_digest = CrashRecord::compute_record_digest(
                &crash_id,
                self.kind,
                &component,
                self.origin,
                &trap_or_signal,
                region_id,
                witness_seq,
                &frames,
                self.nested_fault_metadata_only,
            );
            if !ct_eq(expected_digest.as_bytes(), record_digest.as_bytes()) {
                return None;
            }
            Some(CrashRecord {
                crash_id,
                kind: self.kind,
                component,
                origin: self.origin,
                trap_or_signal,
                nested_fault_metadata_only: self.nested_fault_metadata_only,
                region_id,
                symbolized_frames: frames,
                witness_seq,
                private_payload,
                record_digest,
            })
        })();
        wipe_bytes(&mut pt_bytes);
        parsed.ok_or(CrashError::TamperedRecord)
    }

    pub fn open(&self, vault_key: &str) -> Result<CrashRecord, CrashError> {
        let mut recipient_sk = derive_recipient_sk(vault_key);
        let mut outer_mac_key = derive_outer_mac_key(vault_key);
        let res = self.open_with_keys(&recipient_sk, &outer_mac_key);
        wipe_bytes(&mut recipient_sk);
        wipe_bytes(&mut outer_mac_key);
        res
    }

    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("crash_id", JsonValue::str_val(&self.crash_id)),
            ("origin", self.origin.to_json()),
            ("kind", JsonValue::str_val(self.kind.as_str())),
            ("cpu_id", JsonValue::from(u64::from(self.cpu_id))),
            (
                "nested_fault_metadata_only",
                JsonValue::Bool(self.nested_fault_metadata_only),
            ),
            ("nonce_hex", JsonValue::str_val(&self.nonce_hex)),
            ("ciphertext_hex", JsonValue::str_val(&self.ciphertext_hex)),
            ("mac_hex", JsonValue::str_val(&self.mac_hex)),
        ])
    }

    fn from_json(v: &JsonValue) -> Result<Self, CrashError> {
        let map = v.as_object().ok_or(CrashError::TamperedRecord)?;
        if map.len() != 8 {
            return Err(CrashError::TamperedRecord);
        }
        let req_str = |key: &str| {
            map.get(key)
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
                .ok_or(CrashError::TamperedRecord)
        };
        let crash_id = req_str("crash_id")?;
        if crash_id.is_empty() {
            return Err(CrashError::TamperedRecord);
        }
        let origin = CrashOrigin::from_json(map.get("origin").ok_or(CrashError::TamperedRecord)?)?;
        let kind = CrashKind::from_str_strict(&req_str("kind")?)?;
        let cpu_id = map
            .get("cpu_id")
            .and_then(JsonValue::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(CrashError::TamperedRecord)?;
        let nested_fault_metadata_only = map
            .get("nested_fault_metadata_only")
            .and_then(JsonValue::as_bool)
            .ok_or(CrashError::TamperedRecord)?;
        let nonce_hex = req_str("nonce_hex")?;
        let ciphertext_hex = req_str("ciphertext_hex")?;
        let mac_hex = req_str("mac_hex")?;
        let blob = Self {
            crash_id,
            origin,
            kind,
            cpu_id,
            nested_fault_metadata_only,
            nonce_hex,
            ciphertext_hex,
            mac_hex,
        };
        // Validate hex framing, envelope lengths, and payload bounds before accepting.
        let _ = blob.reassemble_envelope()?;
        Ok(blob)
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
        let seed = format!("core-fault:{}", self.captures_sealed);
        let blob = SealedCrashBlob::seal(&rec, self.cpu_id, vault_key, &seed);
        self.captures_sealed += 1;
        self.in_capture = false;
        blob
    }
}

fn framed_digest(domain: &str, payload_canonical: &str) -> String {
    let mut buf = Vec::with_capacity(domain.len() + 1 + payload_canonical.len());
    buf.extend_from_slice(domain.as_bytes());
    buf.push(0);
    buf.extend_from_slice(payload_canonical.as_bytes());
    blake3_hex(&buf)
}

fn encode_framed_json(domain: &str, payload_key: &str, payload: JsonValue) -> Vec<u8> {
    let canonical = payload.to_canonical_string();
    let digest = framed_digest(domain, &canonical);
    let mut line = JsonValue::obj(vec![
        ("schema", JsonValue::Int(CRASH_PERSIST_SCHEMA)),
        (payload_key, payload),
        ("digest", JsonValue::str_val(digest)),
    ])
    .to_canonical_string();
    line.push('\n');
    line.into_bytes()
}

fn decode_framed_json(
    bytes: &[u8],
    domain: &str,
    payload_key: &str,
) -> Result<JsonValue, CrashError> {
    let text = std::str::from_utf8(bytes).map_err(|_| CrashError::TamperedRecord)?;
    let line = text.strip_suffix('\n').ok_or(CrashError::TamperedRecord)?;
    if line.is_empty() || line.ends_with('\r') || line.contains('\n') {
        return Err(CrashError::TamperedRecord);
    }
    let root = parse_json(line).map_err(|_| CrashError::TamperedRecord)?;
    if root.to_canonical_string() != line {
        return Err(CrashError::TamperedRecord);
    }
    let map = root.as_object().ok_or(CrashError::TamperedRecord)?;
    if map.len() != 3 {
        return Err(CrashError::TamperedRecord);
    }
    if map.get("schema").and_then(JsonValue::as_i64) != Some(CRASH_PERSIST_SCHEMA) {
        return Err(CrashError::TamperedRecord);
    }
    let stored_digest = map
        .get("digest")
        .and_then(JsonValue::as_str)
        .ok_or(CrashError::TamperedRecord)?;
    let payload = map.get(payload_key).ok_or(CrashError::TamperedRecord)?;
    let expected = framed_digest(domain, &payload.to_canonical_string());
    if !ct_eq(expected.as_bytes(), stored_digest.as_bytes()) {
        return Err(CrashError::TamperedRecord);
    }
    Ok(payload.clone())
}

fn resolve_crash_path(jail: &ProfileJail, rel: &str) -> Result<PathBuf, CrashError> {
    jail.resolve_rel(rel).map_err(|e| match e {
        PlaneError::LivePathForbidden(_) => CrashError::TamperedRecord,
        other => CrashError::Io(other.to_string()),
    })
}

fn read_regular_file(path: &Path) -> Result<Option<Vec<u8>>, CrashError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CrashError::Io(e.to_string())),
        Ok(meta) => {
            if !meta.is_file() {
                return Err(CrashError::TamperedRecord);
            }
            fs::read(path)
                .map(Some)
                .map_err(|e| CrashError::Io(e.to_string()))
        }
    }
}

struct StoreSnapshot<'a> {
    records: &'a BTreeMap<String, CrashRecord>,
    record_order: &'a VecDeque<String>,
    harvested_sealed: &'a BTreeMap<String, (BootSlot, SealedCrashBlob)>,
    harvested_order: &'a VecDeque<String>,
    harvested_ids: &'a BTreeSet<String>,
    last_sealed_blob: Option<&'a SealedCrashBlob>,
    evicted_records: u64,
    evicted_harvested: u64,
    evicted_harvest_floors: &'a BTreeMap<String, Vec<(u64, u64)>>,
    max_seen_seq: u64,
}

fn encode_store_state(snap: &StoreSnapshot<'_>) -> Vec<u8> {
    let records_json = JsonValue::Array(
        snap.record_order
            .iter()
            .filter_map(|id| snap.records.get(id).map(CrashRecord::to_json))
            .collect(),
    );
    let harvested_json = JsonValue::Array(
        snap.harvested_order
            .iter()
            .filter_map(|id| {
                snap.harvested_sealed.get(id).map(|(slot, blob)| {
                    JsonValue::obj(vec![
                        ("active_slot", JsonValue::str_val(slot.as_str())),
                        ("blob", blob.to_json()),
                    ])
                })
            })
            .collect(),
    );
    let harvested_ids_json =
        JsonValue::Array(snap.harvested_ids.iter().map(JsonValue::str_val).collect());
    let last_json = snap
        .last_sealed_blob
        .map_or(JsonValue::Null, SealedCrashBlob::to_json);
    let floors_json = JsonValue::Object(
        snap.evicted_harvest_floors
            .iter()
            .map(|(prefix, ranges)| {
                let encoded = JsonValue::Array(
                    ranges
                        .iter()
                        .map(|&(lo, hi)| {
                            JsonValue::Array(vec![JsonValue::from(lo), JsonValue::from(hi)])
                        })
                        .collect(),
                );
                (prefix.clone(), encoded)
            })
            .collect(),
    );
    let state = JsonValue::obj(vec![
        ("records", records_json),
        ("harvested", harvested_json),
        ("harvested_ids", harvested_ids_json),
        ("last_sealed_blob", last_json),
        ("evicted_records", JsonValue::from(snap.evicted_records)),
        ("evicted_harvested", JsonValue::from(snap.evicted_harvested)),
        ("evicted_harvest_floors", floors_json),
        ("max_seen_seq", JsonValue::from(snap.max_seen_seq)),
    ]);
    encode_framed_json(CRASH_STORE_DOMAIN, "state", state)
}

fn persist_store_bytes(jail: &ProfileJail, bytes: &[u8]) -> Result<(), CrashError> {
    let path = resolve_crash_path(jail, CRASH_STORE_FILE)?;
    durable::replace(&path, bytes, Some(0o600)).map_err(CrashError::from_durable)
}

const MAX_EVICTED_INTERVALS_PER_PREFIX: usize = 4096;
const MAX_EVICTED_UNNUMBERED_IDS: usize = 4096;

fn harvest_history_full_err(what: &str) -> CrashError {
    CrashError::HarvestHistoryFull(format!(
        "{what}; refusing to approximate harvested IDs. Existing sealed crashes stay intact and `crash.seal-core` stays available; inspect or export crashes with `crash.list` / `crash.open-harvest` and rotate to a fresh profile to reset evicted harvest history"
    ))
}

fn evicted_floor_counts(floors: &BTreeMap<String, Vec<(u64, u64)>>) -> (usize, usize) {
    let mut numbered = 0usize;
    let mut unnumbered = 0usize;
    for key in floors.keys() {
        if key.starts_with("n:") {
            numbered += 1;
        } else if key.starts_with("u:") {
            unnumbered += 1;
        }
    }
    (numbered, unnumbered)
}

enum EvictedHarvestKey {
    /// Numbered ID `<prefix>-<digits>` with width disambiguation so `crash-svc-0001`
    /// and `crash-svc-1` never alias.
    Numbered { key: String, seq: u64 },
    /// Unnumbered ID tracked by exact literal key.
    Literal { key: String },
}

impl EvictedHarvestKey {
    fn key(&self) -> &str {
        match self {
            Self::Numbered { key, .. } | Self::Literal { key } => key,
        }
    }
}

fn crash_id_prefix_and_seq(id: &str) -> Option<(&str, u64)> {
    let (prefix, suffix) = id.rsplit_once('-')?;
    if prefix.is_empty() || suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((prefix, suffix.parse::<u64>().ok()?))
}

fn crash_id_seq(id: &str) -> Option<u64> {
    crash_id_prefix_and_seq(id).map(|(_, seq)| seq)
}

fn evicted_harvest_key(id: &str) -> EvictedHarvestKey {
    if let Some((prefix, suffix)) = id.rsplit_once('-')
        && !prefix.is_empty()
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
        && let Ok(seq) = suffix.parse::<u64>()
    {
        let width = if suffix.starts_with('0') && suffix.len() > 1 {
            suffix.len()
        } else {
            0
        };
        return EvictedHarvestKey::Numbered {
            key: format!("n:{prefix}#{width}"),
            seq,
        };
    }
    EvictedHarvestKey::Literal {
        key: format!("u:{id}"),
    }
}

fn ranges_contain(ranges: &[(u64, u64)], seq: u64) -> bool {
    let idx = ranges.partition_point(|&(_, hi)| hi < seq);
    ranges
        .get(idx)
        .is_some_and(|&(lo, hi)| lo <= seq && seq <= hi)
}

fn ranges_insert(ranges: &mut Vec<(u64, u64)>, seq: u64) -> Result<(), CrashError> {
    let idx = ranges.partition_point(|&(_, hi)| hi.checked_add(1).is_some_and(|next| next < seq));
    if let Some(&(lo, hi)) = ranges.get(idx) {
        if lo <= seq && seq <= hi {
            return Ok(());
        }
        if hi.checked_add(1) == Some(seq) {
            ranges[idx].1 = seq;
            if ranges
                .get(idx + 1)
                .is_some_and(|&(next_lo, _)| seq.checked_add(1) == Some(next_lo))
            {
                let next_hi = ranges[idx + 1].1;
                ranges[idx].1 = next_hi;
                ranges.remove(idx + 1);
            }
            return Ok(());
        }
        if seq.checked_add(1) == Some(lo) {
            ranges[idx].0 = seq;
            return Ok(());
        }
    }
    if ranges.len() >= MAX_EVICTED_INTERVALS_PER_PREFIX {
        return Err(harvest_history_full_err(
            "evicted crash ID interval table reached 4096 disjoint intervals for this prefix",
        ));
    }
    ranges.insert(idx, (seq, seq));
    Ok(())
}

/// Exact format `main` wrote to `crash_partition.sealed` (`blob.ciphertext_hex`
/// with no framing, no newline, and no metadata).
fn is_legacy_raw_hex_partition(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len().is_multiple_of(2)
        && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn push_bounded_local(
    records: &mut BTreeMap<String, CrashRecord>,
    record_order: &mut VecDeque<String>,
    private_payload_not_kept: &mut BTreeSet<String>,
    evicted_records: &mut u64,
    max_seen_seq: &mut u64,
    record: CrashRecord,
) {
    let id = record.crash_id.clone();
    if let Some(seq) = crash_id_seq(&id) {
        *max_seen_seq = (*max_seen_seq).max(seq);
    }
    let existed = records.insert(id.clone(), record).is_some();
    private_payload_not_kept.remove(&id);
    if existed {
        record_order.retain(|existing| existing != &id);
    }
    record_order.push_back(id);
    while record_order.len() > MAX_RETAINED_CRASH_RECORDS {
        if let Some(oldest) = record_order.pop_front() {
            records.remove(&oldest);
            private_payload_not_kept.remove(&oldest);
            *evicted_records = evicted_records.saturating_add(1);
        }
    }
}

fn is_already_harvested(
    harvested_ids: &BTreeSet<String>,
    evicted_harvest_floors: &BTreeMap<String, Vec<(u64, u64)>>,
    crash_id: &str,
) -> bool {
    if harvested_ids.contains(crash_id) {
        return true;
    }
    match evicted_harvest_key(crash_id) {
        EvictedHarvestKey::Numbered { key, seq } => evicted_harvest_floors
            .get(&key)
            .is_some_and(|ranges| ranges_contain(ranges, seq)),
        EvictedHarvestKey::Literal { key } => evicted_harvest_floors.contains_key(&key),
    }
}

fn check_evicted_floor_capacity(
    floors: &BTreeMap<String, Vec<(u64, u64)>>,
    key: &EvictedHarvestKey,
) -> Result<(), CrashError> {
    if floors.contains_key(key.key()) {
        return Ok(());
    }
    let (numbered, unnumbered) = evicted_floor_counts(floors);
    match key {
        EvictedHarvestKey::Numbered { .. } if numbered >= MAX_RETAINED_CRASH_RECORDS => Err(
            harvest_history_full_err("evicted crash ID numbered prefix table reached 256 prefixes"),
        ),
        EvictedHarvestKey::Literal { .. } if unnumbered >= MAX_EVICTED_UNNUMBERED_IDS => Err(
            harvest_history_full_err("evicted unnumbered crash ID table reached 4096 entries"),
        ),
        _ => Ok(()),
    }
}

/// The table of harvested records as the harvest of one more would leave it.
struct AfterHarvest {
    order: VecDeque<String>,
    floors: BTreeMap<String, Vec<(u64, u64)>>,
    /// The oldest ones, for which there is no more room.
    dropped: Vec<String>,
}

fn after_harvest(
    order: &VecDeque<String>,
    floors: &BTreeMap<String, Vec<(u64, u64)>>,
    id: &str,
) -> Result<AfterHarvest, CrashError> {
    check_evicted_floor_capacity(floors, &evicted_harvest_key(id))?;
    let mut order = order.clone();
    order.retain(|existing| existing != id);
    order.push_back(id.to_owned());
    let mut floors = floors.clone();
    let mut dropped = Vec::new();
    while order.len() > MAX_RETAINED_CRASH_RECORDS {
        if let Some(oldest) = order.pop_front() {
            let key = evicted_harvest_key(&oldest);
            check_evicted_floor_capacity(&floors, &key)?;
            match key {
                EvictedHarvestKey::Numbered { key, seq } => {
                    ranges_insert(floors.entry(key).or_default(), seq)?;
                }
                EvictedHarvestKey::Literal { key } => {
                    floors.entry(key).or_default();
                }
            }
            dropped.push(oldest);
        }
    }
    Ok(AfterHarvest {
        order,
        floors,
        dropped,
    })
}

fn push_bounded_harvest(
    harvested_sealed: &mut BTreeMap<String, (BootSlot, SealedCrashBlob)>,
    harvested_order: &mut VecDeque<String>,
    harvested_ids: &mut BTreeSet<String>,
    evicted_harvested: &mut u64,
    evicted_harvest_floors: &mut BTreeMap<String, Vec<(u64, u64)>>,
    active_slot: BootSlot,
    blob: SealedCrashBlob,
) -> Result<(), CrashError> {
    let id = blob.crash_id.clone();
    let after = after_harvest(harvested_order, evicted_harvest_floors, &id)?;
    for oldest in after.dropped {
        harvested_sealed.remove(&oldest);
        harvested_ids.remove(&oldest);
        *evicted_harvested = evicted_harvested.saturating_add(1);
    }
    harvested_ids.insert(id.clone());
    harvested_sealed.insert(id, (active_slot, blob));
    *harvested_order = after.order;
    *evicted_harvest_floors = after.floors;
    Ok(())
}

struct LoadedCrashState {
    records: BTreeMap<String, CrashRecord>,
    record_order: VecDeque<String>,
    private_payload_not_kept: BTreeSet<String>,
    pending_partition: Option<SealedCrashBlob>,
    legacy_unopenable_partition: bool,
    harvested_sealed: BTreeMap<String, (BootSlot, SealedCrashBlob)>,
    harvested_order: VecDeque<String>,
    harvested_ids: BTreeSet<String>,
    last_sealed_blob: Option<SealedCrashBlob>,
    evicted_records: u64,
    evicted_harvested: u64,
    evicted_harvest_floors: BTreeMap<String, Vec<(u64, u64)>>,
    max_seen_seq: u64,
}

/// Verified crash-store counts and partition posture decoded without filesystem I/O.
pub(crate) struct CrashStoreSummary {
    pub records: usize,
    pub harvested: usize,
    pub has_pending_partition: bool,
    pub legacy_unopenable_partition: bool,
    pub leftover_harvested_partition: bool,
}

/// Validate `crash_store.json` and `crash_partition.sealed` bytes without filesystem I/O.
pub(crate) fn verify_crash_store_bytes(
    store_bytes: Option<&[u8]>,
    part_bytes: Option<&[u8]>,
) -> Result<CrashStoreSummary, CrashError> {
    let (loaded, leftover_harvested_partition) = parse_crash_bytes(store_bytes, part_bytes)?;
    Ok(CrashStoreSummary {
        records: loaded.records.len(),
        harvested: loaded.harvested_ids.len(),
        has_pending_partition: loaded.pending_partition.is_some(),
        legacy_unopenable_partition: loaded.legacy_unopenable_partition,
        leftover_harvested_partition,
    })
}

fn parse_crash_bytes(
    store_bytes: Option<&[u8]>,
    part_bytes: Option<&[u8]>,
) -> Result<(LoadedCrashState, bool), CrashError> {
    let mut records = BTreeMap::new();
    let mut record_order = VecDeque::new();
    let mut private_payload_not_kept = BTreeSet::new();
    let mut harvested_sealed = BTreeMap::new();
    let mut harvested_order = VecDeque::new();
    let mut harvested_ids = BTreeSet::new();
    let mut last_sealed_blob = None;
    let mut evicted_records = 0u64;
    let mut evicted_harvested = 0u64;
    let mut evicted_harvest_floors = BTreeMap::new();
    let mut max_seen_seq = 0u64;

    if let Some(bytes) = store_bytes {
        let state_val = decode_framed_json(bytes, CRASH_STORE_DOMAIN, "state")?;
        let map = state_val.as_object().ok_or(CrashError::TamperedRecord)?;
        if map.len() != 8 {
            return Err(CrashError::TamperedRecord);
        }
        evicted_records = map
            .get("evicted_records")
            .and_then(JsonValue::as_u64)
            .ok_or(CrashError::TamperedRecord)?;
        evicted_harvested = map
            .get("evicted_harvested")
            .and_then(JsonValue::as_u64)
            .ok_or(CrashError::TamperedRecord)?;
        let raw_floors = map
            .get("evicted_harvest_floors")
            .and_then(JsonValue::as_object)
            .ok_or(CrashError::TamperedRecord)?;
        let mut numbered_floors = 0usize;
        let mut unnumbered_floors = 0usize;
        for (key, val) in raw_floors {
            let arr = val.as_array().ok_or(CrashError::TamperedRecord)?;
            if let Some(rest) = key.strip_prefix("n:") {
                numbered_floors += 1;
                if numbered_floors > MAX_RETAINED_CRASH_RECORDS {
                    return Err(CrashError::TamperedRecord);
                }
                let (prefix, width_str) =
                    rest.rsplit_once('#').ok_or(CrashError::TamperedRecord)?;
                let width = width_str
                    .parse::<usize>()
                    .map_err(|_| CrashError::TamperedRecord)?;
                if prefix.is_empty()
                    || width == 1
                    || width_str != width.to_string()
                    || arr.is_empty()
                    || arr.len() > MAX_EVICTED_INTERVALS_PER_PREFIX
                {
                    return Err(CrashError::TamperedRecord);
                }
                let mut ranges = Vec::with_capacity(arr.len());
                let mut prev_hi: Option<u64> = None;
                for pair in arr {
                    let pair = pair.as_array().ok_or(CrashError::TamperedRecord)?;
                    if pair.len() != 2 {
                        return Err(CrashError::TamperedRecord);
                    }
                    let lo = pair[0].as_u64().ok_or(CrashError::TamperedRecord)?;
                    let hi = pair[1].as_u64().ok_or(CrashError::TamperedRecord)?;
                    if lo > hi {
                        return Err(CrashError::TamperedRecord);
                    }
                    if let Some(prev) = prev_hi
                        && !prev.checked_add(1).is_some_and(|next| next < lo)
                    {
                        return Err(CrashError::TamperedRecord);
                    }
                    prev_hi = Some(hi);
                    max_seen_seq = max_seen_seq.max(hi);
                    ranges.push((lo, hi));
                }
                evicted_harvest_floors.insert(key.clone(), ranges);
            } else if let Some(lit) = key.strip_prefix("u:") {
                unnumbered_floors += 1;
                if unnumbered_floors > MAX_EVICTED_UNNUMBERED_IDS
                    || lit.is_empty()
                    || !arr.is_empty()
                {
                    return Err(CrashError::TamperedRecord);
                }
                evicted_harvest_floors.insert(key.clone(), Vec::new());
            } else {
                return Err(CrashError::TamperedRecord);
            }
        }
        max_seen_seq = max_seen_seq.max(
            map.get("max_seen_seq")
                .and_then(JsonValue::as_u64)
                .ok_or(CrashError::TamperedRecord)?,
        );

        let raw_records = map
            .get("records")
            .and_then(JsonValue::as_array)
            .ok_or(CrashError::TamperedRecord)?;
        if raw_records.len() > MAX_RETAINED_CRASH_RECORDS {
            return Err(CrashError::TamperedRecord);
        }
        for item in raw_records {
            let rec = CrashRecord::from_json(item)?;
            let id = rec.crash_id.clone();
            if let Some(seq) = crash_id_seq(&id) {
                max_seen_seq = max_seen_seq.max(seq);
            }
            if !rec.nested_fault_metadata_only {
                private_payload_not_kept.insert(id.clone());
            }
            if records.insert(id.clone(), rec).is_some() {
                return Err(CrashError::TamperedRecord);
            }
            record_order.push_back(id);
        }
        let raw_harvested = map
            .get("harvested")
            .and_then(JsonValue::as_array)
            .ok_or(CrashError::TamperedRecord)?;
        if raw_harvested.len() > MAX_RETAINED_CRASH_RECORDS {
            return Err(CrashError::TamperedRecord);
        }
        for item in raw_harvested {
            let entry = item.as_object().ok_or(CrashError::TamperedRecord)?;
            if entry.len() != 2 {
                return Err(CrashError::TamperedRecord);
            }
            let slot_s = entry
                .get("active_slot")
                .and_then(JsonValue::as_str)
                .ok_or(CrashError::TamperedRecord)?;
            let slot = BootSlot::from_str_strict(slot_s)?;
            let blob =
                SealedCrashBlob::from_json(entry.get("blob").ok_or(CrashError::TamperedRecord)?)?;
            let id = blob.crash_id.clone();
            if let Some(seq) = crash_id_seq(&id) {
                max_seen_seq = max_seen_seq.max(seq);
            }
            if harvested_sealed.insert(id.clone(), (slot, blob)).is_some() {
                return Err(CrashError::TamperedRecord);
            }
            harvested_order.push_back(id);
        }
        let raw_ids = map
            .get("harvested_ids")
            .and_then(JsonValue::as_array)
            .ok_or(CrashError::TamperedRecord)?;
        if raw_ids.len() > MAX_RETAINED_CRASH_RECORDS {
            return Err(CrashError::TamperedRecord);
        }
        for item in raw_ids {
            let id = item.as_str().ok_or(CrashError::TamperedRecord)?;
            if id.is_empty() || !harvested_ids.insert(id.to_owned()) {
                return Err(CrashError::TamperedRecord);
            }
            if let Some(seq) = crash_id_seq(id) {
                max_seen_seq = max_seen_seq.max(seq);
            }
        }
        for id in harvested_sealed.keys() {
            if !harvested_ids.contains(id) {
                return Err(CrashError::TamperedRecord);
            }
        }
        let raw_last = map
            .get("last_sealed_blob")
            .ok_or(CrashError::TamperedRecord)?;
        if !matches!(raw_last, JsonValue::Null) {
            let blob = SealedCrashBlob::from_json(raw_last)?;
            if let Some(seq) = crash_id_seq(&blob.crash_id) {
                max_seen_seq = max_seen_seq.max(seq);
            }
            last_sealed_blob = Some(blob);
        }
    }

    let mut pending_partition = None;
    let mut legacy_unopenable_partition = false;
    let mut leftover_harvested_partition = false;
    if let Some(bytes) = part_bytes {
        match decode_framed_json(bytes, CRASH_PARTITION_DOMAIN, "blob") {
            Ok(blob_val) => {
                let blob = SealedCrashBlob::from_json(&blob_val)?;
                if let Some(seq) = crash_id_seq(&blob.crash_id) {
                    max_seen_seq = max_seen_seq.max(seq);
                }
                if is_already_harvested(&harvested_ids, &evicted_harvest_floors, &blob.crash_id) {
                    // Crash between persisting `crash_store.json` and removing
                    // `crash_partition.sealed`: keep harvest once-only and mark the
                    // stale partition file for removal on writable open.
                    if last_sealed_blob.is_none() {
                        last_sealed_blob = Some(blob);
                    }
                    leftover_harvested_partition = true;
                } else {
                    last_sealed_blob = Some(blob.clone());
                    pending_partition = Some(blob);
                }
            }
            Err(CrashError::TamperedRecord) if is_legacy_raw_hex_partition(bytes) => {
                // Leave legacy `main` raw-hex `crash_partition.sealed` untouched on disk
                // and report it as an unopenable earlier-version core instead of damage.
                legacy_unopenable_partition = true;
            }
            Err(err) => return Err(err),
        }
    }

    Ok((
        LoadedCrashState {
            records,
            record_order,
            private_payload_not_kept,
            pending_partition,
            legacy_unopenable_partition,
            harvested_sealed,
            harvested_order,
            harvested_ids,
            last_sealed_blob,
            evicted_records,
            evicted_harvested,
            evicted_harvest_floors,
            max_seen_seq,
        },
        leftover_harvested_partition,
    ))
}

fn load_from_jail(jail: &ProfileJail) -> Result<LoadedCrashState, CrashError> {
    let store_path = resolve_crash_path(jail, CRASH_STORE_FILE)?;
    let part_path = resolve_crash_path(jail, CRASH_PARTITION_FILE)?;
    let store_bytes = read_regular_file(&store_path)?;
    let part_bytes = read_regular_file(&part_path)?;
    let (loaded, remove_leftover_part) =
        parse_crash_bytes(store_bytes.as_deref(), part_bytes.as_deref())?;
    if remove_leftover_part && let Err(failure) = durable::remove(&part_path) {
        return Err(CrashError::OutcomeUnknown(format!(
            "leftover already-harvested crash partition could not be removed: {failure}"
        )));
    }
    Ok(loaded)
}

/// Local-only crash store and fallback-boot harvester (`REL.06 G2`).
/// Guarantees `external_egress_bytes == 0` across every operation, retains at
/// most `MAX_RETAINED_CRASH_RECORDS` newest records on disk, and never writes
/// unsealed `private_payload` text to `crash_store.json`.
///
/// Once-only harvest promise: the newest `MAX_RETAINED_CRASH_RECORDS` (256)
/// harvested `crash_id`s are tracked directly in `harvested_ids`. Once older
/// harvests are evicted past 256, `evicted_harvest_floors` records the exact
/// harvested IDs as sorted, coalesced inclusive sequence intervals per
/// `(prefix, width)` key (and exact literal keys for unnumbered IDs), so an
/// unharvested crash is never falsely marked `AlreadyHarvested` while every
/// harvested crash stays rejected once-only across restarts.
#[derive(Debug, Default)]
pub struct LocalCrashStore {
    pub external_egress_bytes: u64,
    records: BTreeMap<String, CrashRecord>,
    record_order: VecDeque<String>,
    private_payload_not_kept: BTreeSet<String>,
    pending_partition: Option<SealedCrashBlob>,
    legacy_unopenable_partition: bool,
    last_seal_replaced_legacy: bool,
    harvested_sealed: BTreeMap<String, (BootSlot, SealedCrashBlob)>,
    harvested_order: VecDeque<String>,
    harvested_ids: BTreeSet<String>,
    last_sealed_blob: Option<SealedCrashBlob>,
    evicted_records: u64,
    evicted_harvested: u64,
    evicted_harvest_floors: BTreeMap<String, Vec<(u64, u64)>>,
    max_seen_seq: u64,
    vault_unlocked_key: Option<String>,
    jail: Option<ProfileJail>,
    dirty_local: bool,
    integrity_error: Option<CrashError>,
    integrity_text: Option<String>,
    partition_unsettled: Option<String>,
}

impl LocalCrashStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a durable local crash store inside `jail`, loading persisted crash
    /// records and any unharvested sealed partition blob (`fos-644h7`).
    /// The vault always starts locked after restart, and cut or tampered files
    /// fail closed with `CrashError::TamperedRecord`.
    pub fn open(jail: &ProfileJail) -> Result<Self, CrashError> {
        let loaded = load_from_jail(jail)?;
        Ok(Self {
            external_egress_bytes: 0,
            records: loaded.records,
            record_order: loaded.record_order,
            private_payload_not_kept: loaded.private_payload_not_kept,
            pending_partition: loaded.pending_partition,
            legacy_unopenable_partition: loaded.legacy_unopenable_partition,
            last_seal_replaced_legacy: false,
            harvested_sealed: loaded.harvested_sealed,
            harvested_order: loaded.harvested_order,
            harvested_ids: loaded.harvested_ids,
            last_sealed_blob: loaded.last_sealed_blob,
            evicted_records: loaded.evicted_records,
            evicted_harvested: loaded.evicted_harvested,
            evicted_harvest_floors: loaded.evicted_harvest_floors,
            max_seen_seq: loaded.max_seen_seq,
            vault_unlocked_key: None,
            jail: Some(jail.clone()),
            dirty_local: false,
            integrity_error: None,
            integrity_text: None,
            partition_unsettled: None,
        })
    }

    pub fn encode_partition_blob(blob: &SealedCrashBlob) -> Vec<u8> {
        encode_framed_json(CRASH_PARTITION_DOMAIN, "blob", blob.to_json())
    }

    pub(crate) fn is_attached(&self) -> bool {
        self.jail.is_some()
    }

    pub(crate) fn attach_jail(&mut self, jail: &ProfileJail) {
        self.jail = Some(jail.clone());
        self.lock_vault();
        self.last_seal_replaced_legacy = false;
        match load_from_jail(jail) {
            Ok(loaded) => {
                self.records = loaded.records;
                self.record_order = loaded.record_order;
                self.private_payload_not_kept = loaded.private_payload_not_kept;
                self.pending_partition = loaded.pending_partition;
                self.legacy_unopenable_partition = loaded.legacy_unopenable_partition;
                self.harvested_sealed = loaded.harvested_sealed;
                self.harvested_order = loaded.harvested_order;
                self.harvested_ids = loaded.harvested_ids;
                self.last_sealed_blob = loaded.last_sealed_blob;
                self.evicted_records = loaded.evicted_records;
                self.evicted_harvested = loaded.evicted_harvested;
                self.evicted_harvest_floors = loaded.evicted_harvest_floors;
                self.max_seen_seq = loaded.max_seen_seq;
                self.dirty_local = false;
                self.integrity_error = None;
                self.integrity_text = None;
                self.partition_unsettled = None;
            }
            Err(err) => {
                self.records.clear();
                self.record_order.clear();
                self.private_payload_not_kept.clear();
                self.pending_partition = None;
                self.legacy_unopenable_partition = false;
                self.harvested_sealed.clear();
                self.harvested_order.clear();
                self.harvested_ids.clear();
                self.last_sealed_blob = None;
                self.evicted_records = 0;
                self.evicted_harvested = 0;
                self.evicted_harvest_floors.clear();
                self.max_seen_seq = 0;
                self.dirty_local = false;
                self.integrity_text = Some(err.to_string());
                self.integrity_error = Some(err);
                self.partition_unsettled = None;
            }
        }
    }

    pub fn has_legacy_unopenable_partition(&self) -> bool {
        self.legacy_unopenable_partition
    }

    pub fn last_seal_replaced_legacy(&self) -> bool {
        self.last_seal_replaced_legacy
    }

    pub fn is_harvested(&self, crash_id: &str) -> bool {
        is_already_harvested(&self.harvested_ids, &self.evicted_harvest_floors, crash_id)
    }

    pub(crate) fn check_healthy(&self) -> Result<(), CrashError> {
        if let Some(ref err) = self.integrity_error {
            return Err(err.clone());
        }
        Ok(())
    }

    /// Why the crash store takes no change now or has an unsettled write on disk.
    pub(crate) fn unsettled(&self) -> Option<&str> {
        if self.integrity_error.is_some() {
            return Some(
                self.integrity_text
                    .as_deref()
                    .unwrap_or("crash store failed integrity check"),
            );
        }
        if let Some(ref why) = self.partition_unsettled {
            return Some(why.as_str());
        }
        if self.dirty_local {
            return Some("local crash metadata has not been saved to disk");
        }
        None
    }

    pub(crate) fn next_crash_seq(&self) -> u64 {
        let mut next = self.max_seen_seq.saturating_add(1).max(1);
        for id in self
            .records
            .keys()
            .map(String::as_str)
            .chain(self.harvested_ids.iter().map(String::as_str))
            .chain(self.harvested_sealed.keys().map(String::as_str))
            .chain(self.pending_partition.as_ref().map(|b| b.crash_id.as_str()))
            .chain(self.last_sealed_blob.as_ref().map(|b| b.crash_id.as_str()))
        {
            if let Some(seq) = crash_id_seq(id) {
                next = next.max(seq.saturating_add(1));
            }
        }
        next
    }

    pub fn last_sealed_blob(&self) -> Option<&SealedCrashBlob> {
        self.last_sealed_blob.as_ref()
    }

    pub fn evicted_record_count(&self) -> u64 {
        self.evicted_records
    }

    pub fn evicted_harvested_count(&self) -> u64 {
        self.evicted_harvested
    }

    pub fn is_private_payload_not_kept(&self, crash_id: &str) -> bool {
        self.private_payload_not_kept.contains(crash_id)
    }

    pub fn persist(&mut self) -> Result<(), CrashError> {
        self.check_healthy()?;
        let Some(ref jail) = self.jail else {
            return Ok(());
        };
        let bytes = encode_store_state(&StoreSnapshot {
            records: &self.records,
            record_order: &self.record_order,
            harvested_sealed: &self.harvested_sealed,
            harvested_order: &self.harvested_order,
            harvested_ids: &self.harvested_ids,
            last_sealed_blob: self.last_sealed_blob.as_ref(),
            evicted_records: self.evicted_records,
            evicted_harvested: self.evicted_harvested,
            evicted_harvest_floors: &self.evicted_harvest_floors,
            max_seen_seq: self.max_seen_seq,
        });
        persist_store_bytes(jail, &bytes)?;
        self.dirty_local = false;
        Ok(())
    }

    pub(crate) fn is_dirty_local(&self) -> bool {
        self.dirty_local
    }

    pub(crate) fn flush_if_dirty(&mut self) -> Result<(), CrashError> {
        self.check_healthy()?;
        if self.dirty_local {
            self.persist()?;
        }
        Ok(())
    }

    /// Retry persisting unsaved crash metadata and settling `crash_partition.sealed`
    /// (syncing a pending seal's directory, or removing and syncing a harvested partition).
    /// Never clears `integrity_error` or clears `partition_unsettled` until disk is durable.
    pub(crate) fn settle(&mut self) -> Result<(), CrashError> {
        self.check_healthy()?;
        if self.dirty_local {
            self.persist()?;
        }
        if self.partition_unsettled.is_none() {
            return Ok(());
        }
        let Some(jail) = self.jail.clone() else {
            return Ok(());
        };
        let part_path = resolve_crash_path(&jail, CRASH_PARTITION_FILE)?;
        if self.pending_partition.is_some() {
            match fs::symlink_metadata(&part_path) {
                Ok(meta) if meta.is_file() => {
                    if let Err(e) = durable::sync_dir_of(&part_path) {
                        let msg = format!("sealed crash partition directory sync failed: {e}");
                        self.partition_unsettled = Some(msg.clone());
                        return Err(CrashError::OutcomeUnknown(msg));
                    }
                }
                Ok(_) => {
                    let msg = "sealed partition path is not a regular file".to_string();
                    self.partition_unsettled = Some(msg.clone());
                    return Err(CrashError::OutcomeUnknown(msg));
                }
                Err(e) => {
                    let msg = format!("checking sealed partition failed: {e}");
                    self.partition_unsettled = Some(msg.clone());
                    return Err(CrashError::OutcomeUnknown(msg));
                }
            }
            self.partition_unsettled = None;
            return Ok(());
        }
        match fs::symlink_metadata(&part_path) {
            Ok(meta) if meta.is_file() => {
                if let Err(failure) = durable::remove(&part_path) {
                    let msg = format!("removing sealed partition did not settle: {failure}");
                    self.partition_unsettled = Some(msg.clone());
                    return Err(CrashError::OutcomeUnknown(msg));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(e) = durable::sync_dir_of(&part_path) {
                    let msg = format!("syncing sealed partition removal did not settle: {e}");
                    self.partition_unsettled = Some(msg.clone());
                    return Err(CrashError::OutcomeUnknown(msg));
                }
            }
            Ok(_) => {
                let msg = "sealed partition path is not a regular file".to_string();
                self.partition_unsettled = Some(msg.clone());
                return Err(CrashError::OutcomeUnknown(msg));
            }
            Err(e) => {
                let msg = format!("checking sealed partition failed: {e}");
                self.partition_unsettled = Some(msg.clone());
                return Err(CrashError::OutcomeUnknown(msg));
            }
        }
        self.partition_unsettled = None;
        Ok(())
    }

    pub fn store_local_crash(&mut self, record: CrashRecord) {
        if self.integrity_error.is_some() {
            return;
        }
        push_bounded_local(
            &mut self.records,
            &mut self.record_order,
            &mut self.private_payload_not_kept,
            &mut self.evicted_records,
            &mut self.max_seen_seq,
            record,
        );
        self.dirty_local = true;
    }

    pub fn store_local_crash_durable(&mut self, record: CrashRecord) -> Result<(), CrashError> {
        self.check_healthy()?;
        let mut next_records = self.records.clone();
        let mut next_order = self.record_order.clone();
        let mut next_not_kept = self.private_payload_not_kept.clone();
        let mut next_evicted = self.evicted_records;
        let mut next_max_seq = self.max_seen_seq;
        push_bounded_local(
            &mut next_records,
            &mut next_order,
            &mut next_not_kept,
            &mut next_evicted,
            &mut next_max_seq,
            record,
        );
        let persist_res = if let Some(ref jail) = self.jail {
            let bytes = encode_store_state(&StoreSnapshot {
                records: &next_records,
                record_order: &next_order,
                harvested_sealed: &self.harvested_sealed,
                harvested_order: &self.harvested_order,
                harvested_ids: &self.harvested_ids,
                last_sealed_blob: self.last_sealed_blob.as_ref(),
                evicted_records: next_evicted,
                evicted_harvested: self.evicted_harvested,
                evicted_harvest_floors: &self.evicted_harvest_floors,
                max_seen_seq: next_max_seq,
            });
            persist_store_bytes(jail, &bytes)
        } else {
            Ok(())
        };
        match persist_res {
            Ok(()) => {
                self.records = next_records;
                self.record_order = next_order;
                self.private_payload_not_kept = next_not_kept;
                self.evicted_records = next_evicted;
                self.max_seen_seq = next_max_seq;
                self.dirty_local = false;
                Ok(())
            }
            Err(CrashError::OutcomeUnknown(msg)) => {
                // `rename` already placed the new file on disk; only `sync_dir`
                // failed. Keep memory aligned with disk and report unsettled.
                self.records = next_records;
                self.record_order = next_order;
                self.private_payload_not_kept = next_not_kept;
                self.evicted_records = next_evicted;
                self.max_seen_seq = next_max_seq;
                self.dirty_local = true;
                Err(CrashError::OutcomeUnknown(msg))
            }
            Err(err) => Err(err),
        }
    }

    pub fn view_local_crash(
        &self,
        crash_id: &str,
        clearance: ClearanceLevel,
    ) -> Result<CrashView, CrashError> {
        self.check_healthy()?;
        let rec = self
            .records
            .get(crash_id)
            .ok_or_else(|| CrashError::NotFound(crash_id.to_string()))?;
        if clearance == ClearanceLevel::PrivateSecret
            && self.private_payload_not_kept.contains(crash_id)
        {
            return Err(CrashError::PrivatePayloadNotKept(crash_id.to_string()));
        }
        Ok(rec.view_for(clearance))
    }

    /// Write a sealed core-fault blob into the crash partition (e.g., from Slot B before reboot).
    pub fn write_partition_blob(&mut self, blob: SealedCrashBlob) {
        if self.integrity_error.is_some() {
            return;
        }
        if let Some(seq) = crash_id_seq(&blob.crash_id) {
            self.max_seen_seq = self.max_seen_seq.max(seq);
        }
        self.last_sealed_blob = Some(blob.clone());
        self.pending_partition = Some(blob);
    }

    /// Durably persist any unsaved local records and write a framed sealed blob
    /// to `crash_partition.sealed` via `durable::replace` (`0o600`).
    pub fn write_partition_blob_durable(
        &mut self,
        blob: SealedCrashBlob,
    ) -> Result<PathBuf, CrashError> {
        self.check_healthy()?;
        let Some(jail) = self.jail.clone() else {
            return Err(CrashError::Io(
                "crash store has no profile jail attached".into(),
            ));
        };
        if self.dirty_local {
            // The sealed record is not touched yet, so nobody has to ask what became of it.
            self.persist().map_err(|e| match e {
                CrashError::OutcomeUnknown(why) => CrashError::Io(why),
                e => e,
            })?;
        }
        let part_path = resolve_crash_path(&jail, CRASH_PARTITION_FILE)?;
        let encoded = Self::encode_partition_blob(&blob);
        let replacing_legacy = self.legacy_unopenable_partition;
        match durable::replace(&part_path, &encoded, Some(0o600)).map_err(CrashError::from_durable)
        {
            Ok(()) => {
                if let Some(seq) = crash_id_seq(&blob.crash_id) {
                    self.max_seen_seq = self.max_seen_seq.max(seq);
                }
                self.last_sealed_blob = Some(blob.clone());
                self.pending_partition = Some(blob);
                self.legacy_unopenable_partition = false;
                self.last_seal_replaced_legacy = replacing_legacy;
                self.partition_unsettled = None;
                Ok(part_path)
            }
            Err(CrashError::OutcomeUnknown(msg)) => {
                // `rename` already placed `crash_partition.sealed` on disk; only
                // `sync_dir` failed. Update memory to match disk and report unsettled.
                if let Some(seq) = crash_id_seq(&blob.crash_id) {
                    self.max_seen_seq = self.max_seen_seq.max(seq);
                }
                self.last_sealed_blob = Some(blob.clone());
                self.pending_partition = Some(blob);
                self.legacy_unopenable_partition = false;
                self.last_seal_replaced_legacy = replacing_legacy;
                self.partition_unsettled = Some(msg.clone());
                Err(CrashError::OutcomeUnknown(msg))
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) fn partition_pending(&self) -> bool {
        self.pending_partition.is_some()
    }

    /// The harvested record that the harvest of this one would drop, because no more are kept.
    pub(crate) fn harvest_would_drop(&self, crash_id: &str) -> Option<String> {
        let floors = &self.evicted_harvest_floors;
        let after = after_harvest(&self.harvested_order, floors, crash_id).ok()?;
        after.dropped.into_iter().next()
    }

    /// Returns the crash ID in `crash_partition.sealed` if harvesting it would fail
    /// because the evicted harvest history table is full. Used so a full harvest
    /// history table never permanently blocks `crash.seal-core`.
    pub(crate) fn pending_partition_blocked_by_full_history(&self) -> Option<&str> {
        let blob = self.pending_partition.as_ref()?;
        if is_already_harvested(
            &self.harvested_ids,
            &self.evicted_harvest_floors,
            &blob.crash_id,
        ) {
            return None;
        }
        let floors = &self.evicted_harvest_floors;
        match after_harvest(&self.harvested_order, floors, &blob.crash_id) {
            Err(CrashError::HarvestHistoryFull(_)) => Some(&blob.crash_id),
            _ => None,
        }
    }

    /// Harvest the sealed partition blob after rebooting into an eligible fallback slot
    /// BEFORE vault unlock. Consumes the partition slot and rejects duplicate harvest!
    pub fn harvest_on_fallback_boot(
        &mut self,
        active_slot: BootSlot,
    ) -> Result<String, CrashError> {
        self.check_healthy()?;
        let Some(blob) = self.pending_partition.clone() else {
            if self.legacy_unopenable_partition {
                return Err(CrashError::LegacyPartitionUnopenable);
            }
            return Err(CrashError::NotFound("crash partition empty".into()));
        };
        if is_already_harvested(
            &self.harvested_ids,
            &self.evicted_harvest_floors,
            &blob.crash_id,
        ) {
            return Err(CrashError::AlreadyHarvested(blob.crash_id));
        }
        let id = blob.crash_id.clone();
        let mut next_ids = self.harvested_ids.clone();
        let mut next_sealed = self.harvested_sealed.clone();
        let mut next_order = self.harvested_order.clone();
        let mut next_evicted = self.evicted_harvested;
        let mut next_floors = self.evicted_harvest_floors.clone();
        let next_max_seq =
            crash_id_seq(&id).map_or(self.max_seen_seq, |seq| self.max_seen_seq.max(seq));
        push_bounded_harvest(
            &mut next_sealed,
            &mut next_order,
            &mut next_ids,
            &mut next_evicted,
            &mut next_floors,
            active_slot,
            blob.clone(),
        )?;
        if let Some(jail) = self.jail.clone() {
            let bytes = encode_store_state(&StoreSnapshot {
                records: &self.records,
                record_order: &self.record_order,
                harvested_sealed: &next_sealed,
                harvested_order: &next_order,
                harvested_ids: &next_ids,
                last_sealed_blob: Some(&blob),
                evicted_records: self.evicted_records,
                evicted_harvested: next_evicted,
                evicted_harvest_floors: &next_floors,
                max_seen_seq: next_max_seq,
            });
            match persist_store_bytes(&jail, &bytes) {
                Ok(()) => {
                    self.pending_partition = None;
                    self.harvested_ids = next_ids;
                    self.harvested_sealed = next_sealed;
                    self.harvested_order = next_order;
                    self.evicted_harvested = next_evicted;
                    self.evicted_harvest_floors = next_floors;
                    self.max_seen_seq = next_max_seq;
                    self.last_sealed_blob = Some(blob);
                    self.dirty_local = false;
                }
                Err(CrashError::OutcomeUnknown(msg)) => {
                    // `rename` already updated `crash_store.json`; sync memory to
                    // prevent a second harvest, keep the partition file until
                    // settled or reopened, and report unsettled to the caller.
                    self.pending_partition = None;
                    self.harvested_ids = next_ids;
                    self.harvested_sealed = next_sealed;
                    self.harvested_order = next_order;
                    self.evicted_harvested = next_evicted;
                    self.evicted_harvest_floors = next_floors;
                    self.max_seen_seq = next_max_seq;
                    self.last_sealed_blob = Some(blob);
                    self.dirty_local = true;
                    self.partition_unsettled = Some(msg.clone());
                    return Err(CrashError::OutcomeUnknown(msg));
                }
                Err(err) => return Err(err),
            }

            let part_path = resolve_crash_path(&jail, CRASH_PARTITION_FILE)?;
            match fs::symlink_metadata(&part_path) {
                Ok(meta) if meta.is_file() => {
                    if let Err(failure) = durable::remove(&part_path) {
                        let msg = format!(
                            "harvest `{id}` was saved, but removing sealed partition did not settle: {failure}"
                        );
                        self.partition_unsettled = Some(msg.clone());
                        return Err(CrashError::OutcomeUnknown(msg));
                    }
                }
                Ok(_) => {
                    let msg = format!(
                        "harvest `{id}` was saved, but sealed partition path is not a regular file"
                    );
                    self.partition_unsettled = Some(msg.clone());
                    return Err(CrashError::OutcomeUnknown(msg));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    let msg = format!(
                        "harvest `{id}` was saved, but checking sealed partition failed: {e}"
                    );
                    self.partition_unsettled = Some(msg.clone());
                    return Err(CrashError::OutcomeUnknown(msg));
                }
            }
            self.partition_unsettled = None;
            Ok(id)
        } else {
            self.pending_partition = None;
            self.harvested_ids = next_ids;
            self.harvested_sealed = next_sealed;
            self.harvested_order = next_order;
            self.evicted_harvested = next_evicted;
            self.evicted_harvest_floors = next_floors;
            self.max_seen_seq = next_max_seq;
            self.last_sealed_blob = Some(blob);
            Ok(id)
        }
    }

    /// Re-submitting an already harvested blob (e.g., replay of partition bytes) is rejected
    /// once-only for all retained IDs and for every evicted ID recorded in
    /// `evicted_harvest_floors`.
    pub fn harvest_explicit_blob(
        &mut self,
        active_slot: BootSlot,
        blob: SealedCrashBlob,
    ) -> Result<String, CrashError> {
        self.check_healthy()?;
        if is_already_harvested(
            &self.harvested_ids,
            &self.evicted_harvest_floors,
            &blob.crash_id,
        ) {
            return Err(CrashError::AlreadyHarvested(blob.crash_id));
        }
        let id = blob.crash_id.clone();
        let mut next_ids = self.harvested_ids.clone();
        let mut next_sealed = self.harvested_sealed.clone();
        let mut next_order = self.harvested_order.clone();
        let mut next_evicted = self.evicted_harvested;
        let mut next_floors = self.evicted_harvest_floors.clone();
        let next_max_seq =
            crash_id_seq(&id).map_or(self.max_seen_seq, |seq| self.max_seen_seq.max(seq));
        push_bounded_harvest(
            &mut next_sealed,
            &mut next_order,
            &mut next_ids,
            &mut next_evicted,
            &mut next_floors,
            active_slot,
            blob.clone(),
        )?;
        if let Some(jail) = self.jail.clone() {
            let bytes = encode_store_state(&StoreSnapshot {
                records: &self.records,
                record_order: &self.record_order,
                harvested_sealed: &next_sealed,
                harvested_order: &next_order,
                harvested_ids: &next_ids,
                last_sealed_blob: Some(&blob),
                evicted_records: self.evicted_records,
                evicted_harvested: next_evicted,
                evicted_harvest_floors: &next_floors,
                max_seen_seq: next_max_seq,
            });
            let matched_pending = self
                .pending_partition
                .as_ref()
                .is_some_and(|pending| pending.crash_id == id);
            match persist_store_bytes(&jail, &bytes) {
                Ok(()) => {
                    if matched_pending {
                        self.pending_partition = None;
                    }
                    self.harvested_ids = next_ids;
                    self.harvested_sealed = next_sealed;
                    self.harvested_order = next_order;
                    self.evicted_harvested = next_evicted;
                    self.evicted_harvest_floors = next_floors;
                    self.max_seen_seq = next_max_seq;
                    self.last_sealed_blob = Some(blob);
                    self.dirty_local = false;
                }
                Err(CrashError::OutcomeUnknown(msg)) => {
                    if matched_pending {
                        self.pending_partition = None;
                    }
                    self.harvested_ids = next_ids;
                    self.harvested_sealed = next_sealed;
                    self.harvested_order = next_order;
                    self.evicted_harvested = next_evicted;
                    self.evicted_harvest_floors = next_floors;
                    self.max_seen_seq = next_max_seq;
                    self.last_sealed_blob = Some(blob);
                    self.dirty_local = true;
                    if matched_pending {
                        self.partition_unsettled = Some(msg.clone());
                    }
                    return Err(CrashError::OutcomeUnknown(msg));
                }
                Err(err) => return Err(err),
            }

            if matched_pending {
                let part_path = resolve_crash_path(&jail, CRASH_PARTITION_FILE)?;
                match fs::symlink_metadata(&part_path) {
                    Ok(meta) if meta.is_file() => {
                        if let Err(failure) = durable::remove(&part_path) {
                            let msg = format!(
                                "harvest `{id}` was saved, but removing sealed partition did not settle: {failure}"
                            );
                            self.partition_unsettled = Some(msg.clone());
                            return Err(CrashError::OutcomeUnknown(msg));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Ok(_) | Err(_) => {
                        let msg = format!(
                            "harvest `{id}` was saved, but sealed partition cleanup did not settle"
                        );
                        self.partition_unsettled = Some(msg.clone());
                        return Err(CrashError::OutcomeUnknown(msg));
                    }
                }
                self.partition_unsettled = None;
            }
            Ok(id)
        } else {
            if self
                .pending_partition
                .as_ref()
                .is_some_and(|pending| pending.crash_id == id)
            {
                self.pending_partition = None;
            }
            self.harvested_ids = next_ids;
            self.harvested_sealed = next_sealed;
            self.harvested_order = next_order;
            self.evicted_harvested = next_evicted;
            self.evicted_harvest_floors = next_floors;
            self.max_seen_seq = next_max_seq;
            self.last_sealed_blob = Some(blob);
            Ok(id)
        }
    }

    pub fn unlock_vault(&mut self, key: &str) {
        if let Some(prev) = self.vault_unlocked_key.replace(key.to_string()) {
            zeroize_string(prev);
        }
    }

    pub fn lock_vault(&mut self) {
        if let Some(prev) = self.vault_unlocked_key.take() {
            zeroize_string(prev);
        }
    }

    /// Read a harvested sealed core-fault record. Refuses unauthorized readers or locked vault.
    pub fn read_harvested_core_fault(
        &self,
        crash_id: &str,
        reader_clearance: ClearanceLevel,
        provided_key: Option<&str>,
    ) -> Result<CrashView, CrashError> {
        if reader_clearance < ClearanceLevel::Operator {
            return Err(CrashError::UnauthorizedReader {
                required: ClearanceLevel::Operator,
                got: reader_clearance,
            });
        }
        self.check_healthy()?;
        let (_, blob) = self
            .harvested_sealed
            .get(crash_id)
            .ok_or_else(|| CrashError::NotFound(crash_id.to_string()))?;
        let Some(ref unlocked_key) = self.vault_unlocked_key else {
            return Err(CrashError::VaultLocked);
        };
        if let Some(k) = provided_key
            && !ct_eq(k.as_bytes(), unlocked_key.as_bytes())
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

impl Drop for LocalCrashStore {
    fn drop(&mut self) {
        self.lock_vault();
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
    store.jail = Some(jail.clone());

    // 1. fos-644h7: crash a service/component carrying private data & verify clearance views
    //    survive a restart via durable storage.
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
    store
        .store_local_crash_durable(svc_crash)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;

    // Check live PrivateSecret access BEFORE restart, and confirm `crash_store.json`
    // kept ZERO plaintext canary on disk!
    let live_priv_view = store
        .view_local_crash("crash-svc-001", ClearanceLevel::PrivateSecret)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let store_path = jail.resolve_rel(CRASH_STORE_FILE)?;
    let store_on_disk =
        fs::read_to_string(&store_path).map_err(|e| PlaneError::Io(e.to_string()))?;
    let store_opaque = !store_on_disk.contains(&canary);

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
    // Persist opaque sealed blob to isolated profile jail with 0o600 mode
    // and confirm canary is NOT in the on-disk partition file!
    let part_path = store
        .write_partition_blob_durable(blob.clone())
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let sealed_on_disk =
        fs::read_to_string(&part_path).map_err(|e| PlaneError::Io(e.to_string()))?;
    let sealed_opaque = !sealed_on_disk.contains(&canary);
    // Plan §31.5: verify outer envelope integrity BEFORE vault unlock using only the outer MAC key.
    let outer_verified_pre_unlock = blob
        .verify_outer(vault_key)
        .is_ok_and(|hdr| hdr.cpu_id == 0 && hdr.flags == 0);

    // Simulate restart into fallback Slot A by reopening from disk.
    let mut store =
        LocalCrashStore::open(&jail).map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let pub_view = store
        .view_local_crash("crash-svc-001", ClearanceLevel::Public)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let op_view = store
        .view_local_crash("crash-svc-001", ClearanceLevel::Operator)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    let priv_not_kept_after_restart = matches!(
        store.view_local_crash("crash-svc-001", ClearanceLevel::PrivateSecret),
        Err(CrashError::PrivatePayloadNotKept(_))
    );

    let pub_json = CrashRecord::view_to_json(&pub_view).to_canonical_string();
    let op_json = CrashRecord::view_to_json(&op_view).to_canonical_string();
    let fos_644h7 = store_opaque
        && pub_view.region_id.is_none()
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
        && live_priv_view
            .private_payload
            .as_ref()
            .is_some_and(|p| p.contains(&canary))
        && priv_not_kept_after_restart;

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

    // Harvest on fallback Slot A BEFORE vault unlock using the persisted partition blob.
    let harvested_id = store
        .harvest_on_fallback_boot(BootSlot::SlotA)
        .map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
    // Reopen once more after harvest to confirm durable harvested state and locked vault.
    let mut store =
        LocalCrashStore::open(&jail).map_err(|e| PlaneError::InvalidInput(e.to_string()))?;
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
    // Tampered sealed blob fails both pre-unlock outer verification and inner HPKE AEAD!
    let mut tampered = blob;
    let flip = if tampered.ciphertext_hex.starts_with("ff") {
        "00"
    } else {
        "ff"
    };
    tampered.ciphertext_hex.replace_range(0..2, flip);
    let tamper_caught = matches!(
        tampered.verify_outer(vault_key),
        Err(CrashError::TamperedRecord)
    ) && matches!(tampered.open(vault_key), Err(CrashError::TamperedRecord));

    let fos_qzqix = sealed_opaque
        && outer_verified_pre_unlock
        && nested_ok
        && harvested_id == "crash-core-002"
        && store.harvested_count() == 1
        && !store.has_pending_partition()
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
        ("attempt", JsonValue::from(attempt)),
        ("embedding", JsonValue::str_val("Hosted")),
        ("fos_644h7", JsonValue::Bool(fos_644h7)),
        ("fos_qzqix", JsonValue::Bool(fos_qzqix)),
        ("nested_harvest", CrashRecord::view_to_json(&nested_view)),
        ("egress_bytes", JsonValue::from(store.external_egress_bytes)),
        (
            "harvested_count",
            JsonValue::from(store.harvested_count() as u64),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}

#[cfg(test)]
mod unsettled_sync_tests {
    use super::*;
    use crate::witness::DiskStep;
    use crate::witness::settle_tests::fail;

    fn scratch_jail(tag: &str) -> (PathBuf, ProfileJail) {
        let dir = crate::witness::short_test_dir(tag);
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(&dir).unwrap();
        let jail = ProfileJail::open(&dir).unwrap();
        (dir, jail)
    }

    fn sample_rec(id: &str, region: u64) -> CrashRecord {
        CrashRecord::capture(
            id,
            CrashKind::ComponentFault,
            "service.alpha",
            CrashOrigin::Boot(BootSlot::SlotA),
            "SIGSEGV",
            region,
            vec![],
            region,
            "secret-payload",
            false,
        )
    }

    #[test]
    fn unsettled_sync_dir_must_not_desync_memory_from_disk() {
        // 1. write_partition_blob_durable: file is on disk, memory claims partition is empty.
        let (dir1, jail1) = scratch_jail("part");
        let rec1 = sample_rec("crash-sync-0001", 1);
        let blob1 = SealedCrashBlob::seal(&rec1, 0, "vault-key-1", "seed-1");
        let mut store1 = LocalCrashStore::open(&jail1).unwrap();
        fail(&[DiskStep::SyncDir]);
        let res = store1.write_partition_blob_durable(blob1.clone());
        fail(&[]);
        assert!(matches!(res, Err(CrashError::OutcomeUnknown(_))));
        assert!(jail1.resolve_rel(CRASH_PARTITION_FILE).unwrap().exists());
        assert!(
            LocalCrashStore::open(&jail1)
                .unwrap()
                .has_pending_partition()
        );
        assert!(
            store1.has_pending_partition(),
            "in-memory store claims partition is empty while crash_partition.sealed is on disk"
        );
        fs::remove_dir_all(&dir1).unwrap();

        // 2. store_local_crash_durable: later write erases already-renamed rec1 from disk.
        let (dir2, jail2) = scratch_jail("store");
        let mut store2 = LocalCrashStore::open(&jail2).unwrap();
        fail(&[DiskStep::SyncDir]);
        let res = store2.store_local_crash_durable(sample_rec("crash-sync-0001", 1));
        fail(&[]);
        assert!(matches!(res, Err(CrashError::OutcomeUnknown(_))));
        assert!(
            LocalCrashStore::open(&jail2)
                .unwrap()
                .local_records()
                .contains_key("crash-sync-0001")
        );
        store2
            .store_local_crash_durable(sample_rec("crash-sync-0002", 2))
            .unwrap();
        let reopened2 = LocalCrashStore::open(&jail2).unwrap();
        assert!(
            reopened2.local_records().contains_key("crash-sync-0001"),
            "already-renamed crash-sync-0001 was overwritten and lost by next store write"
        );
        fs::remove_dir_all(&dir2).unwrap();

        // 3. harvest_on_fallback_boot: already-persisted harvest succeeds a second time.
        let (dir3, jail3) = scratch_jail("harvest");
        let mut store3 = LocalCrashStore::open(&jail3).unwrap();
        store3.write_partition_blob_durable(blob1).unwrap();
        fail(&[DiskStep::SyncDir]);
        let res = store3.harvest_on_fallback_boot(BootSlot::SlotA);
        fail(&[]);
        assert!(matches!(res, Err(CrashError::OutcomeUnknown(_))));
        assert!(
            LocalCrashStore::open(&jail3)
                .unwrap()
                .harvested_ids()
                .contains("crash-sync-0001")
        );
        let second = store3.harvest_on_fallback_boot(BootSlot::SlotA);
        assert!(
            second.is_err(),
            "harvest succeeded a second time after already persisting to crash_store.json: {second:?}"
        );
        fs::remove_dir_all(&dir3).unwrap();
    }

    #[test]
    fn fos_644h7_out_of_order_257_harvests_keep_exact_harvested_set() {
        let (dir, jail) = scratch_jail("out-of-order-257");
        let mut store = LocalCrashStore::open(&jail).unwrap();

        // Two local service crashes exist; crash-svc-0001 is NOT harvested yet.
        let rec1 = sample_rec("crash-svc-0001", 1);
        let rec2 = sample_rec("crash-svc-0002", 2);
        store.store_local_crash_durable(rec1.clone()).unwrap();
        store.store_local_crash_durable(rec2.clone()).unwrap();

        // Operator seals and harvests crash-svc-0002 FIRST, plus an unnumbered custom ID.
        let blob2 = SealedCrashBlob::seal(&rec2, 0, "vault-key-1", "seed-2");
        store.write_partition_blob_durable(blob2.clone()).unwrap();
        store.harvest_on_fallback_boot(BootSlot::SlotA).unwrap();
        let rec_custom = sample_rec("custom-unnumbered", 3);
        let blob_custom = SealedCrashBlob::seal(&rec_custom, 0, "vault-key-1", "seed-custom");
        store
            .harvest_explicit_blob(BootSlot::SlotA, blob_custom.clone())
            .unwrap();

        // 257 core-fault harvests rotate both crash-svc-0002 and custom-unnumbered out of
        // the 256-entry hot window into `evicted_harvest_floors`.
        for i in 1..=(MAX_RETAINED_CRASH_RECORDS + 1) {
            let id = format!("crash-core-{i:04}");
            let rec = sample_rec(&id, (i as u64) + 10);
            let blob = SealedCrashBlob::seal(&rec, 0, "vault-key-1", &format!("seed-core-{i}"));
            store.harvest_explicit_blob(BootSlot::SlotA, blob).unwrap();
        }

        // crash-svc-0001 is STILL in local_records and was NEVER harvested.
        assert!(store.local_records().contains_key("crash-svc-0001"));
        assert!(
            !store.is_harvested("crash-svc-0001"),
            "evicting crash-svc-0002 falsely marked unharvested crash-svc-0001 as AlreadyHarvested!"
        );
        // Meanwhile crash-svc-0002 and custom-unnumbered MUST stay rejected once-only
        // both live and after a restart!
        assert!(store.is_harvested("crash-svc-0002"));
        assert_eq!(
            store.harvest_explicit_blob(BootSlot::SlotA, blob2.clone()),
            Err(CrashError::AlreadyHarvested("crash-svc-0002".into()))
        );
        assert_eq!(
            store.harvest_explicit_blob(BootSlot::SlotA, blob_custom.clone()),
            Err(CrashError::AlreadyHarvested("custom-unnumbered".into()))
        );

        let mut reopened = LocalCrashStore::open(&jail).unwrap();
        assert!(!reopened.is_harvested("crash-svc-0001"));
        assert!(reopened.is_harvested("crash-svc-0002"));
        assert_eq!(
            reopened.harvest_explicit_blob(BootSlot::SlotA, blob2),
            Err(CrashError::AlreadyHarvested("crash-svc-0002".into()))
        );
        assert_eq!(
            reopened.harvest_explicit_blob(BootSlot::SlotA, blob_custom),
            Err(CrashError::AlreadyHarvested("custom-unnumbered".into()))
        );

        let blob1 = SealedCrashBlob::seal(&rec1, 0, "vault-key-1", "seed-1");
        let res = reopened.harvest_explicit_blob(BootSlot::SlotA, blob1);
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            res.is_ok(),
            "unharvested crash-svc-0001 must still be harvestable, got {res:?}"
        );
    }

    #[test]
    fn fos_644h7_unnumbered_evictions_do_not_starve_numbered_prefixes_and_full_table_uses_dedicated_error()
     {
        let (dir, jail) = scratch_jail("separate-caps");
        let mut store = LocalCrashStore::open(&jail).unwrap();

        // 260 unnumbered harvests followed by 256 crash-svc harvests evict all 260
        // unnumbered IDs under `u:` keys without consuming any of the 256 `n:` slots.
        for i in 0..260usize {
            let id = format!("custom-unnumbered-{i}-x");
            let rec = sample_rec(&id, (i as u64) + 1);
            let blob = SealedCrashBlob::seal(&rec, 0, "vault-key-1", &format!("seed-u-{i}"));
            store.harvest_explicit_blob(BootSlot::SlotA, blob).unwrap();
        }
        for i in 1..=MAX_RETAINED_CRASH_RECORDS {
            let id = format!("crash-svc-{i:04}");
            let rec = sample_rec(&id, (i as u64) + 1000);
            let blob = SealedCrashBlob::seal(&rec, 0, "vault-key-1", &format!("seed-s-{i}"));
            store.harvest_explicit_blob(BootSlot::SlotA, blob).unwrap();
        }
        // Width rollover from 4-digit `crash-svc-0999` to 4+-digit `crash-svc-1000` works!
        for n in [999u64, 1000u64] {
            let id = format!("crash-svc-{n:04}");
            let rec = sample_rec(&id, n + 2000);
            let blob = SealedCrashBlob::seal(&rec, 0, "vault-key-1", &format!("seed-roll-{n}"));
            store
                .harvest_explicit_blob(BootSlot::SlotA, blob)
                .expect("unnumbered evictions must not starve numbered prefixes or rollover");
        }
        let reopened = LocalCrashStore::open(&jail).expect("reopen with >256 u: + n: entries");
        assert!(reopened.is_harvested("custom-unnumbered-0-x"));
        assert!(reopened.is_harvested("crash-svc-1000"));
        fs::remove_dir_all(&dir).unwrap();

        // Hitting the 256 numbered-prefix cap returns HarvestHistoryFull with recovery steps.
        let (dir2, jail2) = scratch_jail("full-err");
        let mut store2 = LocalCrashStore::open(&jail2).unwrap();
        for i in 0..MAX_RETAINED_CRASH_RECORDS {
            let id = format!("p{i:03}-0001");
            let rec = sample_rec(&id, (i as u64) + 1);
            let blob = SealedCrashBlob::seal(&rec, 0, "vault-key-1", &format!("seed-p-{i}"));
            store2.harvest_explicit_blob(BootSlot::SlotA, blob).unwrap();
        }
        for i in 1..=MAX_RETAINED_CRASH_RECORDS {
            let id = format!("crash-svc-{i:04}");
            let rec = sample_rec(&id, (i as u64) + 1000);
            let blob = SealedCrashBlob::seal(&rec, 0, "vault-key-1", &format!("seed-e-{i}"));
            store2.harvest_explicit_blob(BootSlot::SlotA, blob).unwrap();
        }
        let rec_over = sample_rec("crash-svc-0257", 5000);
        let blob_over = SealedCrashBlob::seal(&rec_over, 0, "vault-key-1", "seed-over");
        let err = store2
            .harvest_explicit_blob(BootSlot::SlotA, blob_over)
            .unwrap_err();
        assert!(
            matches!(err, CrashError::HarvestHistoryFull(ref msg) if msg.contains("fresh profile")),
            "full prefix table must return HarvestHistoryFull with recovery steps, got {err:?}"
        );
        fs::remove_dir_all(&dir2).unwrap();
    }

    /// Stranger audit Part 4 (Finding 13): wide `u64` `region_id` / `witness_seq` (`> i64::MAX`)
    /// must not wrap negative via `as i64` in `CrashRecord::view_to_json`.
    #[test]
    fn stranger_p4_wide_u64_region_and_seq_must_not_wrap_negative_in_crash_view() {
        let wide_rid = (i64::MAX as u64) + 5;
        let rec = sample_rec("crash-wide-0001", wide_rid);
        let view = rec.view_for(ClearanceLevel::Operator);
        let json = CrashRecord::view_to_json(&view);
        assert_eq!(
            json.get("region_id").and_then(JsonValue::as_u64),
            Some(wide_rid),
            "CrashRecord::view_to_json wrapped wide u64 region_id negative: {json:?}"
        );
        assert_eq!(
            json.get("witness_seq").and_then(JsonValue::as_u64),
            Some(wide_rid),
            "CrashRecord::view_to_json wrapped wide u64 witness_seq negative: {json:?}"
        );
    }

    /// #59286 missing behavioral test 2 (`crash.rs:1265`): after eviction,
    /// `crash-svc-0001` and `crash-svc-1` must remain distinct names rather than
    /// aliasing under the same evicted-harvest range key.
    #[test]
    fn behavior_59286_2_evicted_padded_and_unpadded_crash_ids_stay_distinct() {
        let (dir, jail) = scratch_jail("59286-width");
        let mut store = LocalCrashStore::open(&jail).unwrap();

        let padded = sample_rec("crash-svc-0001", 1);
        let unpadded = sample_rec("crash-svc-1", 2);
        let blob_padded = SealedCrashBlob::seal(&padded, 0, "vault-key-1", "seed-pad");
        store
            .harvest_explicit_blob(BootSlot::SlotA, blob_padded.clone())
            .unwrap();

        // Evict `crash-svc-0001` out of the 256-entry hot window into evicted ranges.
        for i in 1..=(MAX_RETAINED_CRASH_RECORDS + 1) {
            let id = format!("crash-core-{i:04}");
            let rec = sample_rec(&id, (i as u64) + 10);
            let blob = SealedCrashBlob::seal(&rec, 0, "vault-key-1", &format!("seed-c-{i}"));
            store.harvest_explicit_blob(BootSlot::SlotA, blob).unwrap();
        }

        assert!(store.is_harvested("crash-svc-0001"));
        assert!(
            !store.is_harvested("crash-svc-1"),
            "evicted crash-svc-0001 aliased unharvested crash-svc-1"
        );
        let blob_unpadded = SealedCrashBlob::seal(&unpadded, 0, "vault-key-1", "seed-unpad");
        let res = store.harvest_explicit_blob(BootSlot::SlotA, blob_unpadded.clone());
        assert!(
            res.is_ok(),
            "crash-svc-1 must still harvest after crash-svc-0001 was evicted: {res:?}"
        );
        assert_eq!(
            store.harvest_explicit_blob(BootSlot::SlotA, blob_padded),
            Err(CrashError::AlreadyHarvested("crash-svc-0001".into()))
        );
        assert_eq!(
            store.harvest_explicit_blob(BootSlot::SlotA, blob_unpadded),
            Err(CrashError::AlreadyHarvested("crash-svc-1".into()))
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
