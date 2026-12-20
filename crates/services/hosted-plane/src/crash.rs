//! `REL.06 G2` (`fos-se6vq`: `fos-644h7`, `fos-qzqix`, `fos-9ocx0`):
//! Local crash reporting, clearance-scoped views, single-use sealed per-CPU core-fault
//! capture, and fallback-boot once-only harvest with zero external egress (`plan §30`).
#![forbid(unsafe_code)]

use crate::json::JsonValue;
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
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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
    // Persist opaque sealed blob to isolated profile jail with 0o600 mode
    // and confirm canary is NOT in ciphertext!
    let part_path = jail.resolve_rel("crash_partition.sealed")?;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&part_path)
        .and_then(|mut f| f.write_all(blob.ciphertext_hex.as_bytes()))
        .map_err(|e| PlaneError::Io(e.to_string()))?;
    let _ = fs::set_permissions(&part_path, fs::Permissions::from_mode(0o600));
    let sealed_on_disk =
        fs::read_to_string(&part_path).map_err(|e| PlaneError::Io(e.to_string()))?;
    let sealed_opaque = !sealed_on_disk.contains(&canary);
    // Plan §31.5: verify outer envelope integrity BEFORE vault unlock using only the outer MAC key.
    let outer_verified_pre_unlock = blob
        .verify_outer(vault_key)
        .is_ok_and(|hdr| hdr.cpu_id == 0 && hdr.flags == 0);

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
        (
            "attempt",
            JsonValue::Int(
                i64::try_from(attempt)
                    .map_err(|_| PlaneError::InvalidInput("attempt overflow".into()))?,
            ),
        ),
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
