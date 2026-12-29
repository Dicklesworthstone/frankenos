//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation prearmed
//! single-use CPU crash-record sealing (Plan §31.5 `REL.06`, §32.5).
//!
//! Lifecycle:
//! 1. Pre-fault (`PrearmedCrashSlot::arm`): computes RFC 9180 HPKE Base sender
//!    context and encapsulation outside the failure path using caller-supplied
//!    ephemeral entropy and an independent outer-envelope HMAC-SHA256 key.
//! 2. Fault-time (`PrearmedCrashSlot::seal_into`): zero RNG, zero heap
//!    allocation, zero blocking locks. Atomically claims the armed slot once,
//!    encrypts one bounded sanitized payload into a caller-provided preallocated
//!    buffer, computes the independent outer MAC over header + encapsulation +
//!    ciphertext + inner tag, writes the 8-byte completion marker LAST after a
//!    Release fence, and wipes all slot secrets. A nested second fault or
//!    unarmed slot fails closed and never reuses a nonce.
//! 3. Early import (`verify_outer_envelope`): verifies completion marker, header
//!    framing, and outer MAC before vault unlock without the recipient private
//!    key. Distinguishes incomplete (`[0; 8]`), corrupt marker, truncated, and
//!    unverifiable records.
//! 4. Authorized recovery (`open_envelope`): verifies outer envelope, decapsulates
//!    HPKE with the offline recipient private key, and verifies the inner AEAD
//!    tag before releasing plaintext.

use core::fmt;
use core::sync::atomic::{AtomicU8, Ordering, fence};

use crate::hpke::{self, HpkeSenderContext, N_ENC, N_PK, N_SK, N_T};
use crate::sha256::{DIGEST_LEN, HmacSha256, ct_eq, ct_is_zero, wipe_bytes};

pub const CRASH_ENVELOPE_SCHEMA: u32 = 1;
pub const COMPLETION_MARKER: [u8; 8] = *b"FOSCRSH1";
pub const MAX_CRASH_PAYLOAD: usize = 65_536;

pub const MARKER_LEN: usize = 8;
pub const HEADER_LEN: usize = 104;
pub const OUTER_MAC_LEN: usize = DIGEST_LEN;
pub const ENVELOPE_OVERHEAD: usize = MARKER_LEN + HEADER_LEN + N_ENC + N_T + OUTER_MAC_LEN;

const HPKE_INFO_DOMAIN: &[u8; 22] = b"FOS-CRASH-HPKE-INFO-v1";
const HPKE_INFO_LEN: usize = 22 + 4 + 4 + 8 + 4 + 4 + 8 + 32 + 32; // 118 bytes
const INNER_AAD_DOMAIN: &[u8] = b"FOS-CRASH-INNER-AAD-v1";
const OUTER_MAC_DOMAIN: &[u8] = b"FOS-CRASH-OUTER-MAC-v1";

const STATE_EMPTY: u8 = 0;
const STATE_ARMED: u8 = 1;
const STATE_SEALING: u8 = 2;
const STATE_CONSUMED: u8 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotState {
    Empty,
    Armed,
    Sealing,
    Consumed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrashSealError {
    InvalidSpec,
    InvalidKeyMaterial,
    LowOrderRecipientKey,
    SlotUnarmed,
    SlotAlreadyConsumed,
    PayloadTooLarge,
    OutputBufferTooSmall,
    TruncatedEnvelope,
    IncompleteRecord,
    CorruptCompletionMarker,
    UnsupportedSchema,
    LengthMismatch,
    OuterMacMismatch,
    InnerAuthenticationFailed,
}

impl fmt::Display for CrashSealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSpec => "CrashInvalidSpec",
            Self::InvalidKeyMaterial => "CrashInvalidKeyMaterial",
            Self::LowOrderRecipientKey => "CrashLowOrderRecipientKey",
            Self::SlotUnarmed => "CrashSlotUnarmed",
            Self::SlotAlreadyConsumed => "CrashSlotAlreadyConsumed",
            Self::PayloadTooLarge => "CrashPayloadTooLarge",
            Self::OutputBufferTooSmall => "CrashOutputBufferTooSmall",
            Self::TruncatedEnvelope => "CrashTruncatedEnvelope",
            Self::IncompleteRecord => "CrashIncompleteRecord",
            Self::CorruptCompletionMarker => "CrashCorruptCompletionMarker",
            Self::UnsupportedSchema => "CrashUnsupportedSchema",
            Self::LengthMismatch => "CrashLengthMismatch",
            Self::OuterMacMismatch => "CrashOuterMacMismatch",
            Self::InnerAuthenticationFailed => "CrashInnerAuthenticationFailed",
        })
    }
}

/// Binding context provisioned per CPU before admission (Plan §31.5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrearmedCrashSpec {
    pub boot_incarnation: u64,
    pub cpu_id: u32,
    pub recipient_gen: u32,
    pub record_id: u64,
    pub build_digest: [u8; 32],
    pub label_join: [u8; 32],
    pub flags: u32,
}

/// Authenticated outer envelope header recovered at early import or decryption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrashEnvelopeHeader {
    pub schema: u32,
    pub flags: u32,
    pub boot_incarnation: u64,
    pub cpu_id: u32,
    pub recipient_gen: u32,
    pub record_id: u64,
    pub build_digest: [u8; 32],
    pub label_join: [u8; 32],
    pub payload_len: u32,
}

pub const fn envelope_len(payload_len: usize) -> Option<usize> {
    if payload_len > MAX_CRASH_PAYLOAD {
        None
    } else {
        Some(ENVELOPE_OVERHEAD + payload_len)
    }
}

fn encode_hpke_info(spec: &PrearmedCrashSpec) -> [u8; HPKE_INFO_LEN] {
    let mut info = [0u8; HPKE_INFO_LEN];
    info[0..22].copy_from_slice(HPKE_INFO_DOMAIN);
    info[22..26].copy_from_slice(&CRASH_ENVELOPE_SCHEMA.to_le_bytes());
    info[26..30].copy_from_slice(&spec.flags.to_le_bytes());
    info[30..38].copy_from_slice(&spec.boot_incarnation.to_le_bytes());
    info[38..42].copy_from_slice(&spec.cpu_id.to_le_bytes());
    info[42..46].copy_from_slice(&spec.recipient_gen.to_le_bytes());
    info[46..54].copy_from_slice(&spec.record_id.to_le_bytes());
    info[54..86].copy_from_slice(&spec.build_digest);
    info[86..118].copy_from_slice(&spec.label_join);
    info
}

fn encode_header(spec: &PrearmedCrashSpec, payload_len: u32) -> [u8; HEADER_LEN] {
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
    // hdr[100..104] reserved = 0
    hdr
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

fn decode_header(hdr: &[u8; HEADER_LEN]) -> Result<CrashEnvelopeHeader, CrashSealError> {
    let schema = read_u32_le(hdr, 0);
    if schema != CRASH_ENVELOPE_SCHEMA {
        return Err(CrashSealError::UnsupportedSchema);
    }
    let flags = read_u32_le(hdr, 4);
    let boot_incarnation = read_u64_le(hdr, 8);
    let cpu_id = read_u32_le(hdr, 16);
    let recipient_gen = read_u32_le(hdr, 20);
    let record_id = read_u64_le(hdr, 24);
    let mut build_digest = [0u8; 32];
    build_digest.copy_from_slice(&hdr[32..64]);
    let mut label_join = [0u8; 32];
    label_join.copy_from_slice(&hdr[64..96]);
    let payload_len = read_u32_le(hdr, 96);
    let reserved = read_u32_le(hdr, 100);
    if reserved != 0 || boot_incarnation == 0 || record_id == 0 {
        return Err(CrashSealError::UnsupportedSchema);
    }
    if (payload_len as usize) > MAX_CRASH_PAYLOAD {
        return Err(CrashSealError::PayloadTooLarge);
    }
    Ok(CrashEnvelopeHeader {
        schema,
        flags,
        boot_incarnation,
        cpu_id,
        recipient_gen,
        record_id,
        build_digest,
        label_join,
        payload_len,
    })
}

fn compute_outer_mac(outer_mac_key: &[u8; 32], body: &[u8]) -> [u8; OUTER_MAC_LEN] {
    let mut mac = HmacSha256::new(outer_mac_key);
    mac.update(OUTER_MAC_DOMAIN);
    mac.update(body);
    mac.finalize()
}

/// Single-use per-CPU prearmed crash sealing slot (Plan §31.5).
pub struct PrearmedCrashSlot {
    state: AtomicU8,
    spec: PrearmedCrashSpec,
    enc: [u8; N_ENC],
    sender: Option<HpkeSenderContext>,
    outer_mac_key: [u8; 32],
}

impl PrearmedCrashSlot {
    /// Construct an empty, unarmed slot (faults fail closed with `SlotUnarmed`).
    pub fn empty() -> Self {
        Self {
            state: AtomicU8::new(STATE_EMPTY),
            spec: PrearmedCrashSpec {
                boot_incarnation: 0,
                cpu_id: 0,
                recipient_gen: 0,
                record_id: 0,
                build_digest: [0u8; 32],
                label_join: [0u8; 32],
                flags: 0,
            },
            enc: [0u8; N_ENC],
            sender: None,
            outer_mac_key: [0u8; 32],
        }
    }

    /// Precompute the single-use HPKE sender context and outer envelope
    /// authenticator outside the failure path (before admitting the CPU).
    pub fn arm(
        recipient_pk: &[u8; N_PK],
        spec: PrearmedCrashSpec,
        mut outer_mac_key: [u8; 32],
        ephemeral_ikm: &[u8; 32],
    ) -> Result<Self, CrashSealError> {
        if spec.boot_incarnation == 0 || spec.record_id == 0 {
            wipe_bytes(&mut outer_mac_key);
            return Err(CrashSealError::InvalidSpec);
        }
        if ct_is_zero(&outer_mac_key) || ct_is_zero(ephemeral_ikm) {
            wipe_bytes(&mut outer_mac_key);
            return Err(CrashSealError::InvalidKeyMaterial);
        }

        let hpke_info = encode_hpke_info(&spec);
        let (enc, sender) =
            match hpke::setup_base_sender_deterministic(recipient_pk, &hpke_info, ephemeral_ikm) {
                Ok(v) => v,
                Err(_) => {
                    wipe_bytes(&mut outer_mac_key);
                    return Err(CrashSealError::LowOrderRecipientKey);
                }
            };

        Ok(Self {
            state: AtomicU8::new(STATE_ARMED),
            spec,
            enc,
            sender: Some(sender),
            outer_mac_key,
        })
    }

    pub fn state(&self) -> SlotState {
        match self.state.load(Ordering::Acquire) {
            STATE_EMPTY => SlotState::Empty,
            STATE_ARMED => SlotState::Armed,
            STATE_SEALING => SlotState::Sealing,
            _ => SlotState::Consumed,
        }
    }

    /// Atomically claim the armed slot (`Armed -> Sealing`) from a shared
    /// reference so nested faults / NMIs observe contention immediately.
    pub fn try_claim_atomic(&self) -> Result<(), CrashSealError> {
        match self.state.compare_exchange(
            STATE_ARMED,
            STATE_SEALING,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(STATE_EMPTY) => Err(CrashSealError::SlotUnarmed),
            Err(_) => Err(CrashSealError::SlotAlreadyConsumed),
        }
    }

    /// Fault-time sealing entry point: zero RNG, zero heap allocation, zero
    /// blocking locks. Atomically claims the slot, seals `payload` into `out`,
    /// writes the completion marker LAST, and erases all slot secrets.
    pub fn seal_into(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CrashSealError> {
        self.try_claim_atomic()?;
        self.seal_claimed_into(payload, out)
    }

    /// Complete sealing after a successful [`Self::try_claim_atomic`] claim.
    pub fn seal_claimed_into(
        &mut self,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CrashSealError> {
        if self.state.load(Ordering::Acquire) != STATE_SEALING {
            return Err(CrashSealError::SlotAlreadyConsumed);
        }

        let result = self.seal_inner(payload, out);
        self.wipe_secrets();
        self.state.store(STATE_CONSUMED, Ordering::Release);
        result
    }

    fn seal_inner(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CrashSealError> {
        // Step 1: clear any stale completion marker immediately before validating sizes,
        // so a failed fault-time seal into a reused crash buffer never leaves `FOSCRSH1`.
        let marker_clear = out.len().min(MARKER_LEN);
        out[..marker_clear].fill(0);

        let Some(total_len) = envelope_len(payload.len()) else {
            return Err(CrashSealError::PayloadTooLarge);
        };
        if out.len() < total_len {
            return Err(CrashSealError::OutputBufferTooSmall);
        }
        let Some(sender) = self.sender.as_mut() else {
            return Err(CrashSealError::SlotUnarmed);
        };

        // Step 2: encode canonical header and HPKE encapsulation.
        let header = encode_header(&self.spec, payload.len() as u32);
        let hdr_start = MARKER_LEN;
        let hdr_end = hdr_start + HEADER_LEN;
        let enc_end = hdr_end + N_ENC;
        let ct_end = enc_end + payload.len();
        let tag_end = ct_end + N_T;
        let mac_end = tag_end + OUTER_MAC_LEN;

        out[hdr_start..hdr_end].copy_from_slice(&header);
        out[hdr_end..enc_end].copy_from_slice(&self.enc);
        out[enc_end..ct_end].copy_from_slice(payload);

        // Step 3: seal payload in place using precomputed HPKE sender context (seq=0, zero RNG).
        let inner_tag =
            match sender.seal_in_place(&[INNER_AAD_DOMAIN, &header], &mut out[enc_end..ct_end]) {
                Ok(tag) => tag,
                Err(_) => {
                    // Never leave raw plaintext or partial envelope bytes in `out` on error.
                    wipe_bytes(&mut out[..mac_end]);
                    return Err(CrashSealError::SlotAlreadyConsumed);
                }
            };
        out[ct_end..tag_end].copy_from_slice(&inner_tag);

        // Step 4: authenticate outer header + enc + ciphertext + inner tag with separate key.
        let outer_mac = compute_outer_mac(&self.outer_mac_key, &out[hdr_start..tag_end]);
        out[tag_end..mac_end].copy_from_slice(&outer_mac);

        // Step 5: publish completion marker LAST after a Release fence.
        fence(Ordering::Release);
        out[..MARKER_LEN].copy_from_slice(&COMPLETION_MARKER);

        Ok(total_len)
    }

    fn wipe_secrets(&mut self) {
        if let Some(mut sender) = self.sender.take() {
            sender.wipe();
        }
        wipe_bytes(&mut self.outer_mac_key);
        wipe_bytes(&mut self.enc);
    }

    /// Erase unused secrets before memory reuse (Plan §31.5).
    pub fn erase_unused(&mut self) {
        self.wipe_secrets();
        self.state.store(STATE_CONSUMED, Ordering::Release);
    }

    pub fn is_wiped(&self) -> bool {
        self.sender.is_none() && ct_is_zero(&self.outer_mac_key) && ct_is_zero(&self.enc)
    }
}

impl Drop for PrearmedCrashSlot {
    fn drop(&mut self) {
        self.erase_unused();
    }
}

/// Early-import outer verification (Plan §31.5): runs BEFORE vault unlock using
/// only the separate outer verification key (no recipient private key).
pub fn verify_outer_envelope(
    envelope: &[u8],
    outer_mac_key: &[u8; 32],
) -> Result<CrashEnvelopeHeader, CrashSealError> {
    if ct_is_zero(outer_mac_key) {
        return Err(CrashSealError::InvalidKeyMaterial);
    }
    if envelope.len() < ENVELOPE_OVERHEAD {
        return Err(CrashSealError::TruncatedEnvelope);
    }

    let marker = &envelope[..MARKER_LEN];
    if marker.iter().all(|&b| b == 0) {
        return Err(CrashSealError::IncompleteRecord);
    }
    if marker != COMPLETION_MARKER {
        return Err(CrashSealError::CorruptCompletionMarker);
    }

    let mut hdr_bytes = [0u8; HEADER_LEN];
    hdr_bytes.copy_from_slice(&envelope[MARKER_LEN..MARKER_LEN + HEADER_LEN]);
    let header = decode_header(&hdr_bytes)?;

    let expected_len = ENVELOPE_OVERHEAD + (header.payload_len as usize);
    if envelope.len() != expected_len {
        return Err(CrashSealError::LengthMismatch);
    }

    let mac_offset = expected_len - OUTER_MAC_LEN;
    let computed_mac = compute_outer_mac(outer_mac_key, &envelope[MARKER_LEN..mac_offset]);
    if !ct_eq(&computed_mac, &envelope[mac_offset..expected_len]) {
        return Err(CrashSealError::OuterMacMismatch);
    }

    Ok(header)
}

/// Authorized offline recovery (`fos crash show` / export): verifies the outer
/// envelope first, then decapsulates HPKE and authenticates the inner AEAD tag.
/// On any verification or authentication failure, `out_plain` is wiped and no
/// unverified plaintext is released.
pub fn open_envelope(
    envelope: &[u8],
    recipient_sk: &[u8; N_SK],
    outer_mac_key: &[u8; 32],
    out_plain: &mut [u8],
) -> Result<(CrashEnvelopeHeader, usize), CrashSealError> {
    let header = match verify_outer_envelope(envelope, outer_mac_key) {
        Ok(h) => h,
        Err(err) => {
            wipe_bytes(out_plain);
            return Err(err);
        }
    };
    let payload_len = header.payload_len as usize;
    if out_plain.len() < payload_len {
        wipe_bytes(out_plain);
        return Err(CrashSealError::OutputBufferTooSmall);
    }

    let spec = PrearmedCrashSpec {
        boot_incarnation: header.boot_incarnation,
        cpu_id: header.cpu_id,
        recipient_gen: header.recipient_gen,
        record_id: header.record_id,
        build_digest: header.build_digest,
        label_join: header.label_join,
        flags: header.flags,
    };
    let hpke_info = encode_hpke_info(&spec);

    let hdr_start = MARKER_LEN;
    let hdr_end = hdr_start + HEADER_LEN;
    let enc_end = hdr_end + N_ENC;
    let ct_end = enc_end + payload_len;
    let tag_end = ct_end + N_T;

    let mut enc = [0u8; N_ENC];
    enc.copy_from_slice(&envelope[hdr_end..enc_end]);
    let mut inner_tag = [0u8; N_T];
    inner_tag.copy_from_slice(&envelope[ct_end..tag_end]);

    let mut receiver = match hpke::setup_base_receiver(&enc, recipient_sk, &hpke_info) {
        Ok(r) => r,
        Err(_) => {
            wipe_bytes(out_plain);
            return Err(CrashSealError::InnerAuthenticationFailed);
        }
    };

    out_plain[..payload_len].copy_from_slice(&envelope[enc_end..ct_end]);
    if receiver
        .open_in_place(
            &[INNER_AAD_DOMAIN, &envelope[hdr_start..hdr_end]],
            &mut out_plain[..payload_len],
            &inner_tag,
        )
        .is_err()
    {
        wipe_bytes(out_plain);
        return Err(CrashSealError::InnerAuthenticationFailed);
    }

    Ok((header, payload_len))
}
