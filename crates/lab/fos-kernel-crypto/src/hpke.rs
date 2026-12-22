//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation RFC 9180 HPKE
//! Base Mode (`mode_base = 0x00`) for suite:
//! - KEM: `DHKEM(X25519, HKDF-SHA256)` (`0x0020`)
//! - KDF: `HKDF-SHA256` (`0x0001`)
//! - AEAD: `ChaCha20Poly1305` (`0x0003`)
//!
//! Used by prearmed CPU crash sealing (Plan §31.5, §32.5). Zero RNG and zero
//! heap allocation: ephemeral key material `ikm_e` is supplied by the caller
//! outside the fault path.

use core::fmt;

use crate::chacha20poly1305::{self, AeadError, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::sha256::{self, DIGEST_LEN, HkdfError, wipe_bytes};
use crate::x25519::{self, X25519Error};

pub const MODE_BASE: u8 = 0x00;
pub const KEM_ID_X25519_HKDF_SHA256: u16 = 0x0020;
pub const KDF_ID_HKDF_SHA256: u16 = 0x0001;
pub const AEAD_ID_CHACHA20_POLY1305: u16 = 0x0003;

pub const N_ENC: usize = 32;
pub const N_PK: usize = 32;
pub const N_SK: usize = 32;
pub const N_SECRET: usize = 32;
pub const N_K: usize = KEY_LEN;
pub const N_N: usize = NONCE_LEN;
pub const N_T: usize = TAG_LEN;

const VERSION_LABEL: &[u8] = b"HPKE-v1";
const KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];
const HPKE_SUITE_ID: [u8; 10] = [b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x03];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HpkeError {
    LowOrderPeerKey,
    InsufficientKeyMaterial,
    MessageLimitReached,
    MessageTooLong,
    AuthenticationFailed,
    ExportLengthTooLong,
    ContextWiped,
}

impl fmt::Display for HpkeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LowOrderPeerKey => "HpkeLowOrderPeerKey",
            Self::InsufficientKeyMaterial => "HpkeInsufficientKeyMaterial",
            Self::MessageLimitReached => "HpkeMessageLimitReached",
            Self::MessageTooLong => "HpkeMessageTooLong",
            Self::AuthenticationFailed => "HpkeAuthenticationFailed",
            Self::ExportLengthTooLong => "HpkeExportLengthTooLong",
            Self::ContextWiped => "HpkeContextWiped",
        })
    }
}

impl From<X25519Error> for HpkeError {
    fn from(_: X25519Error) -> Self {
        Self::LowOrderPeerKey
    }
}

impl From<HkdfError> for HpkeError {
    fn from(_: HkdfError) -> Self {
        Self::ExportLengthTooLong
    }
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; DIGEST_LEN] {
    sha256::hkdf_extract_slices(salt, &[VERSION_LABEL, suite_id, label, ikm])
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; DIGEST_LEN],
    label: &[u8],
    info_slices: &[&[u8]],
    out: &mut [u8],
) -> Result<(), HpkeError> {
    if out.len() > u16::MAX as usize {
        return Err(HpkeError::ExportLengthTooLong);
    }
    let len_be = (out.len() as u16).to_be_bytes();
    // Max 2 info slices used across all RFC 9180 calls.
    match info_slices {
        [] => sha256::hkdf_expand_slices(prk, &[&len_be, VERSION_LABEL, suite_id, label], out)?,
        [a] => sha256::hkdf_expand_slices(prk, &[&len_be, VERSION_LABEL, suite_id, label, a], out)?,
        [a, b] => {
            sha256::hkdf_expand_slices(prk, &[&len_be, VERSION_LABEL, suite_id, label, a, b], out)?
        }
        _ => return Err(HpkeError::ExportLengthTooLong),
    }
    Ok(())
}

/// RFC 9180 §7.1.3 `DeriveKeyPair(ikm)` for `DHKEM(X25519, HKDF-SHA256)`.
/// Requires `ikm.len() >= N_SK` (32 bytes) per RFC 9180 §7.1.3 and returns `(sk, pk)`.
pub fn derive_key_pair(ikm: &[u8]) -> Result<([u8; N_SK], [u8; N_PK]), HpkeError> {
    if ikm.len() < N_SK {
        return Err(HpkeError::InsufficientKeyMaterial);
    }
    let mut dkp_prk = labeled_extract(&KEM_SUITE_ID, b"", b"dkp_prk", ikm);
    let mut sk = [0u8; N_SK];
    labeled_expand(&KEM_SUITE_ID, &dkp_prk, b"sk", &[], &mut sk)
        .expect("RFC 9180 N_SK fits within HKDF-SHA256 output bound");
    wipe_bytes(&mut dkp_prk);
    let pk = x25519::public_key(&sk);
    Ok((sk, pk))
}

fn extract_and_expand(dh: &[u8; 32], enc: &[u8; N_ENC], pk_r: &[u8; N_PK]) -> [u8; N_SECRET] {
    let mut eae_prk = labeled_extract(&KEM_SUITE_ID, b"", b"eae_prk", dh);
    let mut shared_secret = [0u8; N_SECRET];
    labeled_expand(
        &KEM_SUITE_ID,
        &eae_prk,
        b"shared_secret",
        &[enc, pk_r],
        &mut shared_secret,
    )
    .expect("RFC 9180 N_SECRET fits within HKDF-SHA256 output bound");
    wipe_bytes(&mut eae_prk);
    shared_secret
}

struct KeyScheduleOutput {
    key: [u8; N_K],
    base_nonce: [u8; N_N],
    exporter_secret: [u8; N_SECRET],
}

fn key_schedule_base(shared_secret: &[u8; N_SECRET], info: &[u8]) -> KeyScheduleOutput {
    let psk_id_hash = labeled_extract(&HPKE_SUITE_ID, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&HPKE_SUITE_ID, b"", b"info_hash", info);

    let mut ks_ctx = [0u8; 1 + DIGEST_LEN + DIGEST_LEN];
    ks_ctx[0] = MODE_BASE;
    ks_ctx[1..1 + DIGEST_LEN].copy_from_slice(&psk_id_hash);
    ks_ctx[1 + DIGEST_LEN..].copy_from_slice(&info_hash);

    let mut secret = labeled_extract(&HPKE_SUITE_ID, shared_secret, b"secret", b"");

    let mut key = [0u8; N_K];
    labeled_expand(&HPKE_SUITE_ID, &secret, b"key", &[&ks_ctx], &mut key)
        .expect("RFC 9180 N_K fits within HKDF-SHA256 output bound");
    let mut base_nonce = [0u8; N_N];
    labeled_expand(
        &HPKE_SUITE_ID,
        &secret,
        b"base_nonce",
        &[&ks_ctx],
        &mut base_nonce,
    )
    .expect("RFC 9180 N_N fits within HKDF-SHA256 output bound");
    let mut exporter_secret = [0u8; N_SECRET];
    labeled_expand(
        &HPKE_SUITE_ID,
        &secret,
        b"exp",
        &[&ks_ctx],
        &mut exporter_secret,
    )
    .expect("RFC 9180 N_SECRET fits within HKDF-SHA256 output bound");

    wipe_bytes(&mut secret);
    wipe_bytes(&mut ks_ctx);

    KeyScheduleOutput {
        key,
        base_nonce,
        exporter_secret,
    }
}

fn compute_nonce(base_nonce: &[u8; N_N], seq: u64) -> Result<[u8; N_N], HpkeError> {
    if seq == u64::MAX {
        return Err(HpkeError::MessageLimitReached);
    }
    let mut nonce = *base_nonce;
    let seq_be = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_be[i];
    }
    Ok(nonce)
}

pub struct HpkeSenderContext {
    key: [u8; N_K],
    base_nonce: [u8; N_N],
    exporter_secret: [u8; N_SECRET],
    seq: u64,
    wiped: bool,
}

impl HpkeSenderContext {
    /// RFC 9180 §5.2 `ContextS.Seal(aad, pt)` in-place with multi-slice AAD.
    ///
    /// Performs zero RNG and zero allocation; suitable for fault-time sealing
    /// of a prearmed context.
    pub fn seal_in_place(
        &mut self,
        aad_slices: &[&[u8]],
        buffer: &mut [u8],
    ) -> Result<[u8; N_T], HpkeError> {
        if self.wiped {
            return Err(HpkeError::ContextWiped);
        }
        let mut nonce = compute_nonce(&self.base_nonce, self.seq)?;
        let tag_res = chacha20poly1305::seal_in_place(&self.key, &nonce, aad_slices, buffer)
            .map_err(|e| match e {
                AeadError::MessageTooLong => HpkeError::MessageTooLong,
                AeadError::AuthenticationFailed => HpkeError::AuthenticationFailed,
            });
        wipe_bytes(&mut nonce);
        let tag = tag_res?;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(HpkeError::MessageLimitReached)?;
        Ok(tag)
    }

    /// RFC 9180 §5.3 `Context.Export(exporter_context, L)`.
    pub fn export_into(&self, exporter_context: &[u8], out: &mut [u8]) -> Result<(), HpkeError> {
        if self.wiped {
            return Err(HpkeError::ContextWiped);
        }
        labeled_expand(
            &HPKE_SUITE_ID,
            &self.exporter_secret,
            b"sec",
            &[exporter_context],
            out,
        )
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn wipe(&mut self) {
        wipe_bytes(&mut self.key);
        wipe_bytes(&mut self.base_nonce);
        wipe_bytes(&mut self.exporter_secret);
        self.seq = u64::MAX;
        self.wiped = true;
    }

    pub fn is_wiped(&self) -> bool {
        self.wiped
            && self.key.iter().all(|&b| b == 0)
            && self.base_nonce.iter().all(|&b| b == 0)
            && self.exporter_secret.iter().all(|&b| b == 0)
    }
}

impl Drop for HpkeSenderContext {
    fn drop(&mut self) {
        self.wipe();
    }
}

pub struct HpkeReceiverContext {
    key: [u8; N_K],
    base_nonce: [u8; N_N],
    exporter_secret: [u8; N_SECRET],
    seq: u64,
    wiped: bool,
}

impl HpkeReceiverContext {
    /// RFC 9180 §5.2 `ContextR.Open(aad, ct)` in-place with multi-slice AAD.
    ///
    /// Does not advance `seq` on authentication failure; wipes `buffer` on error.
    pub fn open_in_place(
        &mut self,
        aad_slices: &[&[u8]],
        buffer: &mut [u8],
        tag: &[u8; N_T],
    ) -> Result<(), HpkeError> {
        if self.wiped {
            wipe_bytes(buffer);
            return Err(HpkeError::ContextWiped);
        }
        let mut nonce = match compute_nonce(&self.base_nonce, self.seq) {
            Ok(n) => n,
            Err(err) => {
                wipe_bytes(buffer);
                return Err(err);
            }
        };
        let open_res = chacha20poly1305::open_in_place(&self.key, &nonce, aad_slices, buffer, tag)
            .map_err(|e| match e {
                AeadError::MessageTooLong => HpkeError::MessageTooLong,
                AeadError::AuthenticationFailed => HpkeError::AuthenticationFailed,
            });
        wipe_bytes(&mut nonce);
        open_res?;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(HpkeError::MessageLimitReached)?;
        Ok(())
    }

    /// RFC 9180 §5.3 `Context.Export(exporter_context, L)`.
    pub fn export_into(&self, exporter_context: &[u8], out: &mut [u8]) -> Result<(), HpkeError> {
        if self.wiped {
            return Err(HpkeError::ContextWiped);
        }
        labeled_expand(
            &HPKE_SUITE_ID,
            &self.exporter_secret,
            b"sec",
            &[exporter_context],
            out,
        )
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn wipe(&mut self) {
        wipe_bytes(&mut self.key);
        wipe_bytes(&mut self.base_nonce);
        wipe_bytes(&mut self.exporter_secret);
        self.seq = u64::MAX;
        self.wiped = true;
    }

    pub fn is_wiped(&self) -> bool {
        self.wiped
            && self.key.iter().all(|&b| b == 0)
            && self.base_nonce.iter().all(|&b| b == 0)
            && self.exporter_secret.iter().all(|&b| b == 0)
    }
}

impl Drop for HpkeReceiverContext {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// RFC 9180 §5.1.1 `SetupBaseS(pkR, info)` driven by caller-supplied ephemeral
/// `ikm_e` (deterministic for KAT verification and pre-fault arming).
pub fn setup_base_sender_deterministic(
    pk_r: &[u8; N_PK],
    info: &[u8],
    ikm_e: &[u8],
) -> Result<([u8; N_ENC], HpkeSenderContext), HpkeError> {
    let (mut sk_e, enc) = derive_key_pair(ikm_e)?;
    let dh_res = x25519::diffie_hellman(&sk_e, pk_r);
    wipe_bytes(&mut sk_e);
    let mut dh = dh_res?;
    let mut shared_secret = extract_and_expand(&dh, &enc, pk_r);
    wipe_bytes(&mut dh);
    let ks = key_schedule_base(&shared_secret, info);
    wipe_bytes(&mut shared_secret);
    Ok((
        enc,
        HpkeSenderContext {
            key: ks.key,
            base_nonce: ks.base_nonce,
            exporter_secret: ks.exporter_secret,
            seq: 0,
            wiped: false,
        },
    ))
}

/// RFC 9180 §5.1.1 `SetupBaseR(enc, skR, info)`.
pub fn setup_base_receiver(
    enc: &[u8; N_ENC],
    sk_r: &[u8; N_SK],
    info: &[u8],
) -> Result<HpkeReceiverContext, HpkeError> {
    let pk_r = x25519::public_key(sk_r);
    let mut dh = x25519::diffie_hellman(sk_r, enc)?;
    let mut shared_secret = extract_and_expand(&dh, enc, &pk_r);
    wipe_bytes(&mut dh);
    let ks = key_schedule_base(&shared_secret, info);
    wipe_bytes(&mut shared_secret);
    Ok(HpkeReceiverContext {
        key: ks.key,
        base_nonce: ks.base_nonce,
        exporter_secret: ks.exporter_secret,
        seq: 0,
        wiped: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9180_appendix_a21_internal_key_schedule_matches() {
        let ikm_e: [u8; 32] = [
            0x90, 0x9a, 0x9b, 0x35, 0xd3, 0xdc, 0x47, 0x13, 0xa5, 0xe7, 0x2a, 0x4d, 0xa2, 0x74,
            0xb5, 0x5d, 0x3d, 0x38, 0x21, 0xa3, 0x7e, 0x5d, 0x09, 0x9e, 0x74, 0xa6, 0x47, 0xdb,
            0x58, 0x3a, 0x90, 0x4b,
        ];
        let pk_r: [u8; 32] = [
            0x43, 0x10, 0xee, 0x97, 0xd8, 0x8c, 0xc1, 0xf0, 0x88, 0xa5, 0x57, 0x6c, 0x77, 0xab,
            0x0c, 0xf5, 0xc3, 0xac, 0x79, 0x7f, 0x3d, 0x95, 0x13, 0x9c, 0x6c, 0x84, 0xb5, 0x42,
            0x9c, 0x59, 0x66, 0x2a,
        ];
        let info = b"Ode on a Grecian Urn";
        let (enc, mut sender) = setup_base_sender_deterministic(&pk_r, info, &ikm_e).unwrap();
        assert_eq!(
            enc,
            [
                0x1a, 0xfa, 0x08, 0xd3, 0xde, 0xc0, 0x47, 0xa6, 0x43, 0x88, 0x51, 0x63, 0xf1, 0x18,
                0x04, 0x76, 0xfa, 0x7d, 0xdb, 0x54, 0xc6, 0xa8, 0x02, 0x9e, 0xa3, 0x3f, 0x95, 0x79,
                0x6b, 0xf2, 0xac, 0x4a,
            ]
        );
        assert_eq!(
            sender.key,
            [
                0xad, 0x27, 0x44, 0xde, 0x8e, 0x17, 0xf4, 0xeb, 0xba, 0x57, 0x5b, 0x3f, 0x5f, 0x5a,
                0x8f, 0xa1, 0xf6, 0x9c, 0x2a, 0x07, 0xf6, 0xe7, 0x50, 0x0b, 0xc6, 0x0c, 0xa6, 0xe3,
                0xe3, 0xec, 0x1c, 0x91,
            ]
        );
        assert_eq!(
            sender.base_nonce,
            [
                0x5c, 0x4d, 0x98, 0x15, 0x06, 0x61, 0xb8, 0x48, 0x85, 0x3b, 0x54, 0x7f
            ]
        );
        assert_eq!(
            sender.exporter_secret,
            [
                0xa3, 0xb0, 0x10, 0xd4, 0x99, 0x48, 0x90, 0xe2, 0xc6, 0x96, 0x8a, 0x36, 0xf6, 0x44,
                0x70, 0xd3, 0xc8, 0x24, 0xc8, 0xf5, 0x02, 0x99, 0x42, 0xfe, 0xb1, 0x1e, 0x7a, 0x74,
                0xb2, 0x92, 0x19, 0x22,
            ]
        );
        sender.wipe();
        assert!(sender.is_wiped());
    }
}
