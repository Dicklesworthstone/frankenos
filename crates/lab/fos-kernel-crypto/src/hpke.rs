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
use crate::sha256::{self, DIGEST_LEN, HkdfError, ct_is_zero, wipe_bytes};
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
            && ct_is_zero(&self.key)
            && ct_is_zero(&self.base_nonce)
            && ct_is_zero(&self.exporter_secret)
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
            && ct_is_zero(&self.key)
            && ct_is_zero(&self.base_nonce)
            && ct_is_zero(&self.exporter_secret)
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
        verify_ct_helpers_and_hashes();
        verify_chacha_and_x25519();
        verify_csprng_swap_and_crash_seal();
    }

    fn verify_ct_helpers_and_hashes() {
        assert!(sha256::ct_is_zero(&[]));
        assert!(sha256::ct_is_zero(&[0u8; 32]));
        for idx in [0usize, 15, 31] {
            let mut nonzero = [0u8; 32];
            nonzero[idx] = 0x01;
            assert!(!sha256::ct_is_zero(&nonzero));
        }

        assert!(sha256::ct_eq(b"franken", b"franken"));
        assert!(!sha256::ct_eq(b"franken", b"franke"));
        assert!(!sha256::ct_eq(b"franken", b"Franken"));
        assert!(!sha256::ct_eq(b"franken", b"frankem"));

        // SHA-256 streaming parity across 64-byte block boundaries + planted-negative flip.
        let mut msg256 = [0u8; 137];
        for (i, b) in msg256.iter_mut().enumerate() {
            *b = ((i * 37) ^ 0x5a) as u8;
        }
        let oneshot256 = sha256::sha256(&msg256);
        let mut h256 = sha256::Sha256::new();
        h256.update(&msg256[..13]);
        h256.update(&msg256[13..77]);
        h256.update(&msg256[77..136]);
        h256.update(&msg256[136..]);
        assert_eq!(h256.finalize(), oneshot256);
        msg256[136] ^= 0x01;
        assert_ne!(sha256::sha256(&msg256), oneshot256);

        // HMAC-SHA256 long-key (> 64 bytes) streaming parity + planted-negative key flip.
        let mut long_key = [0x3cu8; 80];
        let mac_oneshot = sha256::hmac_sha256(&long_key, b"long-key-audit");
        let mut hmac = sha256::HmacSha256::new(&long_key);
        hmac.update(b"long-key-");
        hmac.update(b"audit");
        assert_eq!(hmac.finalize(), mac_oneshot);
        long_key[79] ^= 0x80;
        assert_ne!(
            sha256::hmac_sha256(&long_key, b"long-key-audit"),
            mac_oneshot
        );

        // SHA-512 streaming parity across 128-byte block boundaries + planted-negative flip.
        let mut msg512 = [0u8; 273];
        for (i, b) in msg512.iter_mut().enumerate() {
            *b = ((i * 53) ^ 0xa5) as u8;
        }
        let oneshot512 = crate::sha512::sha512(&msg512);
        let mut h512 = crate::sha512::Sha512::new();
        h512.update(&msg512[..17]);
        h512.update(&msg512[17..145]);
        h512.update(&msg512[145..272]);
        h512.update(&msg512[272..]);
        assert_eq!(h512.finalize(), oneshot512);
        msg512[0] ^= 0x01;
        assert_ne!(crate::sha512::sha512(&msg512), oneshot512);

        // BLAKE3 streaming parity across 1024-byte chunk boundaries, keyed & derive_key modes.
        let mut msg_b3 = [0u8; 2100];
        for (i, b) in msg_b3.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let oneshot_b3 = crate::blake3::hash(&msg_b3);
        let mut hb3 = crate::blake3::Hasher::new();
        hb3.update(&msg_b3[..33]);
        hb3.update(&msg_b3[33..1057]);
        hb3.update(&msg_b3[1057..2057]);
        hb3.update(&msg_b3[2057..]);
        assert_eq!(hb3.finalize(), oneshot_b3);

        let mut b3_key = [0x77u8; 32];
        let keyed_one = crate::blake3::keyed_hash(&b3_key, &msg_b3[..1200]);
        let mut hkey = crate::blake3::Hasher::new_keyed(&b3_key);
        hkey.update(&msg_b3[..1024]);
        hkey.update(&msg_b3[1024..1200]);
        assert_eq!(hkey.finalize(), keyed_one);
        b3_key[31] ^= 0x01;
        assert_ne!(
            crate::blake3::keyed_hash(&b3_key, &msg_b3[..1200]),
            keyed_one
        );

        let derived_one = crate::blake3::derive_key("fos.wave9.ctx.v1", b"ikm-material");
        let mut hder = crate::blake3::Hasher::new_derive_key("fos.wave9.ctx.v1");
        hder.update(b"ikm-");
        hder.update(b"material");
        assert_eq!(hder.finalize(), derived_one);
        assert_ne!(
            crate::blake3::derive_key("fos.wave9.ctx.v2", b"ikm-material"),
            derived_one
        );
    }

    fn verify_chacha_and_x25519() {
        let key = [0x24u8; KEY_LEN];
        let nonce = [0x13u8; NONCE_LEN];

        // Positive: 64 bytes at initial_counter = u32::MAX fits in 1 block without wrap.
        let mut exact_block = [0x5au8; 64];
        assert!(chacha20poly1305::chacha20_xor(&key, u32::MAX, &nonce, &mut exact_block).is_ok());
        assert_ne!(exact_block, [0x5au8; 64]);
        assert!(chacha20poly1305::chacha20_xor(&key, u32::MAX, &nonce, &mut exact_block).is_ok());
        assert_eq!(exact_block, [0x5au8; 64]);

        // Planted-negative: 65 bytes at u32::MAX wraps counter -> MessageTooLong, buffer untouched.
        let mut overflow_block = [0x99u8; 65];
        assert_eq!(
            chacha20poly1305::chacha20_xor(&key, u32::MAX, &nonce, &mut overflow_block),
            Err(AeadError::MessageTooLong)
        );
        assert_eq!(overflow_block, [0x99u8; 65]);

        // Multi-slice AAD crossing Poly1305 16-byte block boundary matches concatenated AAD.
        let mut pt_split = *b"poly1305-boundary-test-payload!";
        let mut pt_flat = pt_split;
        let tag_split = chacha20poly1305::seal_in_place(
            &key,
            &nonce,
            &[b"short", b"longer-aad-past-16-bytes"],
            &mut pt_split,
        )
        .expect("split aad seal");
        let tag_flat = chacha20poly1305::seal_in_place(
            &key,
            &nonce,
            &[b"shortlonger-aad-past-16-bytes"],
            &mut pt_flat,
        )
        .expect("flat aad seal");
        assert_eq!(pt_split, pt_flat);
        assert_eq!(tag_split, tag_flat);

        // Planted-negative: tampered tag fails and wipes buffer.
        let mut bad_tag = tag_split;
        bad_tag[15] ^= 0x01;
        assert_eq!(
            chacha20poly1305::open_in_place(
                &key,
                &nonce,
                &[b"short", b"longer-aad-past-16-bytes"],
                &mut pt_split,
                &bad_tag,
            ),
            Err(AeadError::AuthenticationFailed)
        );
        assert!(sha256::ct_is_zero(&pt_split));

        // X25519 non-canonical u = p + 9 (with and without bit 255 set) equals u = 9.
        let sk = [0x42u8; 32];
        let pk = x25519::public_key(&sk);
        let mut non_canon_u = [0xffu8; 32];
        non_canon_u[0] = 0xf6; // 2^255 - 10 == p + 9
        non_canon_u[31] = 0x7f;
        assert_eq!(x25519::diffie_hellman(&sk, &non_canon_u), Ok(pk));
        non_canon_u[31] = 0xff; // MSB ignored per RFC 7748
        assert_eq!(x25519::diffie_hellman(&sk, &non_canon_u), Ok(pk));

        // Planted-negative: low-order point rejected.
        assert_eq!(
            x25519::diffie_hellman(&sk, &[0u8; 32]),
            Err(X25519Error::LowOrderPoint)
        );
    }

    fn verify_csprng_swap_and_crash_seal() {
        use crate::crash_seal::{
            self, COMPLETION_MARKER, CrashSealError, ENVELOPE_OVERHEAD, MARKER_LEN,
            PrearmedCrashSlot, PrearmedCrashSpec, SlotState,
        };
        use crate::csprng::{BootCsprng, CsprngError, take_handoff_seed};
        use crate::swap_aead::{SwapBootKey, SwapDescriptor, SwapError};

        // CSPRNG planted-negative: all-zero boot seed rejected everywhere and slot cleared.
        assert_eq!(
            BootCsprng::from_boot_seed(Some([0u8; 32])).err(),
            Some(CsprngError::NoEntropySeed)
        );
        let mut zero_slot = Some([0u8; 32]);
        assert_eq!(
            take_handoff_seed(&mut zero_slot),
            Err(CsprngError::NoEntropySeed)
        );
        assert!(zero_slot.is_none());
        let mut zero_slot2 = Some([0u8; 32]);
        assert_eq!(
            BootCsprng::from_handoff(&mut zero_slot2).err(),
            Some(CsprngError::NoEntropySeed)
        );
        assert!(zero_slot2.is_none());

        // CSPRNG positive: non-zero handoff seed succeeds, clears slot, and ratchets.
        let mut good_slot = Some([0x1du8; 32]);
        let mut boot_rng = BootCsprng::from_handoff(&mut good_slot).expect("valid boot seed");
        assert!(good_slot.is_none());
        let mut prng = boot_rng.spawn_process_rng(7, b"wave9");
        let mut out = [0u8; 48];
        prng.fill_bytes(&mut out).expect("fill bytes");
        assert!(!sha256::ct_is_zero(&out));
        assert_eq!(prng.ratchet_count(), 1);

        // Swap AEAD planted-negative: all-zero key, inverted range, zero write_gen wipe.
        assert_eq!(
            SwapBootKey::new([0u8; 32], 1).err(),
            Some(SwapError::InvalidBootKey)
        );
        assert_eq!(
            SwapBootKey::with_generation_range([0x11u8; 32], 1, 9, 8).err(),
            Some(SwapError::InvalidGenerationRange)
        );
        let mut swap_key = SwapBootKey::new([0x22u8; 32], 3).expect("valid swap key");
        let desc = SwapDescriptor {
            slot_id: 1,
            vmo_id: 2,
            vmo_incarnation: 3,
            page_offset: 4096,
            label_epoch: 4,
            codec: 0,
            raw_len: 16,
            encoded_len: 16,
        };
        let mut page = *b"swap-page-bytes!";
        let mut rec = swap_key.seal_in_place(&desc, &mut page).expect("seal swap");
        let mut zero_gen_rec = rec;
        zero_gen_rec.write_gen = [0u8; NONCE_LEN];
        let mut bad_buf = page;
        assert_eq!(
            swap_key.open_in_place(&zero_gen_rec, &mut bad_buf),
            Err(SwapError::InvalidGeneration)
        );
        assert!(sha256::ct_is_zero(&bad_buf));
        swap_key.open_in_place(&rec, &mut page).expect("open swap");
        assert_eq!(&page, b"swap-page-bytes!");
        rec.slot_id += 1;
        assert_eq!(
            swap_key.open_in_place(&rec, &mut page),
            Err(SwapError::IntegrityFault)
        );
        assert!(sha256::ct_is_zero(&page));
        swap_key.wipe();
        assert!(swap_key.is_wiped());

        // Crash seal planted-negative: zero keys / low-order pk / stale marker / open wipe.
        let recipient_sk = [0x61u8; 32];
        let recipient_pk = x25519::public_key(&recipient_sk);
        let mac_key = [0x5bu8; 32];
        let ikm = [0x33u8; 32];
        let spec = PrearmedCrashSpec {
            boot_incarnation: 9,
            cpu_id: 1,
            recipient_gen: 1,
            record_id: 42,
            build_digest: [0x11u8; 32],
            label_join: [0x22u8; 32],
            flags: 0,
        };
        assert_eq!(
            PrearmedCrashSlot::arm(&recipient_pk, spec, [0u8; 32], &ikm).err(),
            Some(CrashSealError::InvalidKeyMaterial)
        );
        assert_eq!(
            PrearmedCrashSlot::arm(&recipient_pk, spec, mac_key, &[0u8; 32]).err(),
            Some(CrashSealError::InvalidKeyMaterial)
        );
        assert_eq!(
            PrearmedCrashSlot::arm(&[0u8; 32], spec, mac_key, &ikm).err(),
            Some(CrashSealError::LowOrderRecipientKey)
        );

        let mut short_slot =
            PrearmedCrashSlot::arm(&recipient_pk, spec, mac_key, &ikm).expect("arm short slot");
        let mut reused_short = [0xeeu8; 16];
        reused_short[..MARKER_LEN].copy_from_slice(&COMPLETION_MARKER);
        assert_eq!(
            short_slot.seal_into(b"panic", &mut reused_short),
            Err(CrashSealError::OutputBufferTooSmall)
        );
        assert_eq!(&reused_short[..MARKER_LEN], &[0u8; MARKER_LEN]);
        assert!(short_slot.is_wiped());
        assert_eq!(short_slot.state(), SlotState::Consumed);

        let payload = *b"fault-payload";
        let mut slot = PrearmedCrashSlot::arm(&recipient_pk, spec, mac_key, &ikm).expect("arm");
        let mut env = [0u8; ENVELOPE_OVERHEAD + 13];
        let written = slot.seal_into(&payload, &mut env).expect("seal crash");
        assert_eq!(written, env.len());
        assert!(slot.is_wiped());

        let mut wrong_mac = mac_key;
        wrong_mac[0] ^= 0x01;
        let mut out_plain = [0xaau8; 13];
        assert_eq!(
            crash_seal::open_envelope(&env, &recipient_sk, &wrong_mac, &mut out_plain),
            Err(CrashSealError::OuterMacMismatch)
        );
        assert!(sha256::ct_is_zero(&out_plain));

        let mut tiny_plain = [0xbbu8; 4];
        assert_eq!(
            crash_seal::open_envelope(&env, &recipient_sk, &mac_key, &mut tiny_plain),
            Err(CrashSealError::OutputBufferTooSmall)
        );
        assert!(sha256::ct_is_zero(&tiny_plain));

        let (hdr, n) =
            crash_seal::open_envelope(&env, &recipient_sk, &mac_key, &mut out_plain).expect("open");
        assert_eq!(hdr.record_id, 42);
        assert_eq!(n, payload.len());
        assert_eq!(out_plain, payload);
    }
}
