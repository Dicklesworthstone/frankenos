//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation boot-scoped
//! swap AEAD (Plan §19.6 `STO.13`, §32.5).
//!
//! Each swap write uses a fresh boot-only 256-bit key, a strictly monotonic
//! non-wrapping 96-bit write generation as the RFC 8439 nonce (allocated across
//! all slots and CPUs per key, never reused across retries or clones), and
//! canonical associated data binding `boot_incarnation`, `slot_id`, `write_gen`,
//! `vmo_id`, `vmo_incarnation`, `page_offset`, `label_epoch`, `codec`, `raw_len`,
//! and `encoded_len`.

use core::fmt;

use crate::chacha20poly1305::{self, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::sha256::{ct_is_zero, wipe_bytes};

const SWAP_AAD_DOMAIN: [u8; 16] = *b"FOS-SWAP-AEAD-v1";
const SWAP_AAD_LEN: usize = 86;

/// Maximum 96-bit non-zero write generation (`2^96 - 1`).
pub const MAX_WRITE_GEN: u128 = (1u128 << 96) - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SwapError {
    InvalidBootKey,
    InvalidGenerationRange,
    GenerationExhausted,
    InvalidLength,
    KeyWiped,
    BootIncarnationMismatch,
    InvalidGeneration,
    IntegrityFault,
}

impl fmt::Display for SwapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidBootKey => "SwapInvalidBootKey",
            Self::InvalidGenerationRange => "SwapInvalidGenerationRange",
            Self::GenerationExhausted => "SwapGenerationExhausted",
            Self::InvalidLength => "SwapInvalidLength",
            Self::KeyWiped => "SwapKeyWiped",
            Self::BootIncarnationMismatch => "SwapBootIncarnationMismatch",
            Self::InvalidGeneration => "SwapInvalidGeneration",
            Self::IntegrityFault => "SwapIntegrityFault",
        })
    }
}

/// Swap payload metadata supplied by Nucleus when sealing a page/compressed slab.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwapDescriptor {
    pub slot_id: u64,
    pub vmo_id: u64,
    pub vmo_incarnation: u64,
    pub page_offset: u64,
    pub label_epoch: u64,
    pub codec: u16,
    pub raw_len: u32,
    pub encoded_len: u32,
}

/// Resident protected Nucleus metadata retained for an encrypted swap slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwapRecordRef {
    pub boot_incarnation: u64,
    pub slot_id: u64,
    pub write_gen: [u8; NONCE_LEN],
    pub vmo_id: u64,
    pub vmo_incarnation: u64,
    pub page_offset: u64,
    pub label_epoch: u64,
    pub codec: u16,
    pub raw_len: u32,
    pub encoded_len: u32,
    pub tag: [u8; TAG_LEN],
}

fn encode_write_gen(write_gen_num: u128) -> [u8; NONCE_LEN] {
    let le = write_gen_num.to_le_bytes();
    let mut out = [0u8; NONCE_LEN];
    out.copy_from_slice(&le[..NONCE_LEN]);
    out
}

fn encode_swap_aad(
    boot_incarnation: u64,
    write_gen: &[u8; NONCE_LEN],
    desc: &SwapDescriptor,
) -> [u8; SWAP_AAD_LEN] {
    let mut aad = [0u8; SWAP_AAD_LEN];
    aad[0..16].copy_from_slice(&SWAP_AAD_DOMAIN);
    aad[16..24].copy_from_slice(&boot_incarnation.to_le_bytes());
    aad[24..32].copy_from_slice(&desc.slot_id.to_le_bytes());
    aad[32..44].copy_from_slice(write_gen);
    aad[44..52].copy_from_slice(&desc.vmo_id.to_le_bytes());
    aad[52..60].copy_from_slice(&desc.vmo_incarnation.to_le_bytes());
    aad[60..68].copy_from_slice(&desc.page_offset.to_le_bytes());
    aad[68..76].copy_from_slice(&desc.label_epoch.to_le_bytes());
    aad[76..78].copy_from_slice(&desc.codec.to_le_bytes());
    aad[78..82].copy_from_slice(&desc.raw_len.to_le_bytes());
    aad[82..86].copy_from_slice(&desc.encoded_len.to_le_bytes());
    aad
}

/// Fresh boot-only swap encryption key with strictly monotonic, non-wrapping
/// 96-bit write generation allocation (Plan §19.6).
pub struct SwapBootKey {
    key: [u8; KEY_LEN],
    boot_incarnation: u64,
    next_gen: u128,
    max_gen: u128,
    wiped: bool,
}

impl SwapBootKey {
    /// Construct a boot-scoped swap key with full 96-bit write-generation space (`1..=2^96-1`).
    pub fn new(boot_key: [u8; KEY_LEN], boot_incarnation: u64) -> Result<Self, SwapError> {
        Self::with_generation_range(boot_key, boot_incarnation, 1, MAX_WRITE_GEN)
    }

    /// Construct a boot-scoped swap key over a caller-partitioned inclusive
    /// 96-bit write-generation subrange `[start_gen, max_gen]` (e.g., per-CPU
    /// disjoint nonce ranges without a global lock).
    pub fn with_generation_range(
        mut boot_key: [u8; KEY_LEN],
        boot_incarnation: u64,
        start_gen: u128,
        max_gen: u128,
    ) -> Result<Self, SwapError> {
        if boot_incarnation == 0 || ct_is_zero(&boot_key) {
            wipe_bytes(&mut boot_key);
            return Err(SwapError::InvalidBootKey);
        }
        if start_gen == 0 || max_gen > MAX_WRITE_GEN || start_gen > max_gen {
            wipe_bytes(&mut boot_key);
            return Err(SwapError::InvalidGenerationRange);
        }
        Ok(Self {
            key: boot_key,
            boot_incarnation,
            next_gen: start_gen,
            max_gen,
            wiped: false,
        })
    }

    pub fn boot_incarnation(&self) -> u64 {
        self.boot_incarnation
    }

    /// Encrypt and authenticate `scratch` in place, allocating a fresh unique
    /// 96-bit write generation before encryption and stopping before wrap.
    pub fn seal_in_place(
        &mut self,
        desc: &SwapDescriptor,
        scratch: &mut [u8],
    ) -> Result<SwapRecordRef, SwapError> {
        if self.wiped {
            return Err(SwapError::KeyWiped);
        }
        if desc.raw_len == 0 || desc.encoded_len == 0 || scratch.len() != desc.encoded_len as usize
        {
            return Err(SwapError::InvalidLength);
        }
        if self.next_gen > self.max_gen {
            return Err(SwapError::GenerationExhausted);
        }

        let write_gen_num = self.next_gen;
        self.next_gen += 1;
        let write_gen = encode_write_gen(write_gen_num);
        let aad = encode_swap_aad(self.boot_incarnation, &write_gen, desc);
        let tag = chacha20poly1305::seal_in_place(&self.key, &write_gen, &[&aad], scratch)
            .map_err(|_| SwapError::InvalidLength)?;

        Ok(SwapRecordRef {
            boot_incarnation: self.boot_incarnation,
            slot_id: desc.slot_id,
            write_gen,
            vmo_id: desc.vmo_id,
            vmo_incarnation: desc.vmo_incarnation,
            page_offset: desc.page_offset,
            label_epoch: desc.label_epoch,
            codec: desc.codec,
            raw_len: desc.raw_len,
            encoded_len: desc.encoded_len,
            tag,
        })
    }

    /// Authenticate and decrypt `scratch` in place against protected resident
    /// metadata `expected`. Any stale boot incarnation, swapped slot/VMO/offset/
    /// generation/label/codec/length, or tampered ciphertext/tag wipes `scratch`
    /// and returns a typed error without releasing unverified bytes.
    pub fn open_in_place(
        &self,
        expected: &SwapRecordRef,
        scratch: &mut [u8],
    ) -> Result<(), SwapError> {
        if self.wiped {
            wipe_bytes(scratch);
            return Err(SwapError::KeyWiped);
        }
        if expected.boot_incarnation != self.boot_incarnation {
            wipe_bytes(scratch);
            return Err(SwapError::BootIncarnationMismatch);
        }
        if ct_is_zero(&expected.write_gen) {
            wipe_bytes(scratch);
            return Err(SwapError::InvalidGeneration);
        }
        if expected.raw_len == 0
            || expected.encoded_len == 0
            || scratch.len() != expected.encoded_len as usize
        {
            wipe_bytes(scratch);
            return Err(SwapError::InvalidLength);
        }

        let desc = SwapDescriptor {
            slot_id: expected.slot_id,
            vmo_id: expected.vmo_id,
            vmo_incarnation: expected.vmo_incarnation,
            page_offset: expected.page_offset,
            label_epoch: expected.label_epoch,
            codec: expected.codec,
            raw_len: expected.raw_len,
            encoded_len: expected.encoded_len,
        };
        let aad = encode_swap_aad(expected.boot_incarnation, &expected.write_gen, &desc);
        chacha20poly1305::open_in_place(
            &self.key,
            &expected.write_gen,
            &[&aad],
            scratch,
            &expected.tag,
        )
        .map_err(|_| SwapError::IntegrityFault)
    }

    pub fn wipe(&mut self) {
        wipe_bytes(&mut self.key);
        self.next_gen = MAX_WRITE_GEN + 1;
        self.wiped = true;
    }

    pub fn is_wiped(&self) -> bool {
        self.wiped && ct_is_zero(&self.key)
    }
}

impl Drop for SwapBootKey {
    fn drop(&mut self) {
        self.wipe();
    }
}
