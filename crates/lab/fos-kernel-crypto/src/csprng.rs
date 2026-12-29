//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation fast-key-erasure
//! ChaCha20 CSPRNG for boot-seeded kernel entropy, `AT_RANDOM`, and `getrandom(2)`
//! (`fos-4954o`, Plan §6.10, §15.3, §32.5).
//!
//! Design properties:
//! - Domain-separated boot seed derivation from Frame's conditioned boot entropy.
//! - Explicit handoff consumption that immediately wipes the handoff buffer.
//! - Per-process instance keying so distinct processes (and even repeated PIDs
//!   within one boot) receive cryptographically independent 256-bit keys.
//! - Fast-key-erasure (D. J. Bernstein) on every `fill_bytes` call: block 0's
//!   first 32 bytes immediately overwrite `self.key` and the ephemeral call key
//!   is wiped before return, preventing backtracking to prior outputs.
//! - Fail-closed when no boot seed is available (`CsprngError::NoEntropySeed`):
//!   never falls back to a constant or predictable PRNG stream.

use core::fmt;

use crate::blake3;
use crate::chacha20poly1305::{KEY_LEN, NONCE_LEN, chacha20_block};
use crate::sha256::{ct_is_zero, wipe_bytes};

pub const SEED_LEN: usize = 32;
pub const AT_RANDOM_LEN: usize = 16;
pub const MAX_SINGLE_CALL_BYTES: usize = 64 * 1024 * 1024;

pub const BOOT_CSPRNG_CONTEXT: &str = "frankenos.kernel.csprng.boot-seed.v1";
pub const PROCESS_CSPRNG_CONTEXT: &str = "frankenos.kernel.csprng.process-instance.v1";
pub const PROCESS_DERIVED_CSPRNG_CONTEXT: &str = "frankenos.kernel.csprng.process-derived.v1";

const ZERO_NONCE: [u8; NONCE_LEN] = [0u8; NONCE_LEN];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CsprngError {
    /// Boot entropy seed was absent or already consumed; no fallback stream is allowed.
    NoEntropySeed,
    /// Single-call request exceeded `MAX_SINGLE_CALL_BYTES`.
    RequestTooLarge,
}

impl fmt::Display for CsprngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoEntropySeed => "CsprngNoEntropySeed",
            Self::RequestTooLarge => "CsprngRequestTooLarge",
        })
    }
}

/// Derive a purpose-separated 32-byte CSPRNG seed from Frame's conditioned boot entropy,
/// failing closed with `CsprngError::NoEntropySeed` if `conditioned_entropy` is all-zero.
pub fn try_derive_boot_csprng_seed(
    conditioned_entropy: &[u8; SEED_LEN],
    purpose_tag: &[u8],
) -> Result<[u8; SEED_LEN], CsprngError> {
    if ct_is_zero(conditioned_entropy) {
        return Err(CsprngError::NoEntropySeed);
    }
    let mut hasher = blake3::Hasher::new_derive_key(BOOT_CSPRNG_CONTEXT);
    hasher.update(&(purpose_tag.len() as u64).to_le_bytes());
    hasher.update(purpose_tag);
    hasher.update(conditioned_entropy);
    Ok(hasher.finalize())
}

/// Derive a purpose-separated 32-byte CSPRNG seed from Frame's conditioned boot entropy.
/// Returns all-zero (`[0; SEED_LEN]`) if `conditioned_entropy` is all-zero so downstream
/// `take_handoff_seed` / `BootCsprng::from_boot_seed` fail closed rather than accepting a
/// laundered fixed digest.
pub fn derive_boot_csprng_seed(
    conditioned_entropy: &[u8; SEED_LEN],
    purpose_tag: &[u8],
) -> [u8; SEED_LEN] {
    try_derive_boot_csprng_seed(conditioned_entropy, purpose_tag).unwrap_or([0u8; SEED_LEN])
}

/// Consume a boot seed from a handoff slot and immediately wipe the handoff bytes.
/// Fails closed with `CsprngError::NoEntropySeed` if the slot is empty or all-zero.
pub fn take_handoff_seed(slot: &mut Option<[u8; SEED_LEN]>) -> Result<[u8; SEED_LEN], CsprngError> {
    match slot.as_mut() {
        Some(secret) => {
            let mut copied = *secret;
            wipe_bytes(secret);
            *slot = None;
            if ct_is_zero(&copied) {
                wipe_bytes(&mut copied);
                return Err(CsprngError::NoEntropySeed);
            }
            Ok(copied)
        }
        None => Err(CsprngError::NoEntropySeed),
    }
}

/// Per-boot root CSPRNG held by Nucleus.
///
/// Intentionally does not implement `Clone` or `Copy` to prevent accidental stream reuse.
pub struct BootCsprng {
    root_key: [u8; KEY_LEN],
    next_instance: u64,
}

impl BootCsprng {
    /// Construct from an explicit boot seed (production handoff or fixed simulator/test seed).
    /// Returns `Err(CsprngError::NoEntropySeed)` when `seed` is `None` or all-zero.
    pub fn from_boot_seed(seed: Option<[u8; SEED_LEN]>) -> Result<Self, CsprngError> {
        let mut raw = seed.ok_or(CsprngError::NoEntropySeed)?;
        if ct_is_zero(&raw) {
            wipe_bytes(&mut raw);
            return Err(CsprngError::NoEntropySeed);
        }
        let root_key = blake3::derive_key(BOOT_CSPRNG_CONTEXT, &raw);
        wipe_bytes(&mut raw);
        Ok(Self {
            root_key,
            next_instance: 0,
        })
    }

    /// Consume a secret boot seed directly from Frame's handoff slot, wiping the handoff in place.
    pub fn from_handoff(slot: &mut Option<[u8; SEED_LEN]>) -> Result<Self, CsprngError> {
        let mut seed = take_handoff_seed(slot)?;
        let res = Self::from_boot_seed(Some(seed));
        wipe_bytes(&mut seed);
        res
    }

    fn derive_with_context(
        &self,
        context: &str,
        instance_id: u64,
        pid: u64,
        purpose: &[u8],
    ) -> ProcessCsprng {
        let mut hasher = blake3::Hasher::new_keyed(&self.root_key);
        hasher.update(&(context.len() as u64).to_le_bytes());
        hasher.update(context.as_bytes());
        hasher.update(&instance_id.to_le_bytes());
        hasher.update(&pid.to_le_bytes());
        hasher.update(&(purpose.len() as u64).to_le_bytes());
        hasher.update(purpose);
        let key = hasher.finalize();
        ProcessCsprng {
            key,
            ratchet_count: 0,
        }
    }

    /// Derive a deterministic per-process CSPRNG keyed by `(boot_root_key, instance_id, pid, purpose)`
    /// under a distinct domain context so it can never collide with ratcheted `spawn_process_rng`.
    pub fn derive_process_rng(&self, instance_id: u64, pid: u64, purpose: &[u8]) -> ProcessCsprng {
        self.derive_with_context(PROCESS_DERIVED_CSPRNG_CONTEXT, instance_id, pid, purpose)
    }

    /// Allocate a fresh monotonic instance ID, derive an independent per-process CSPRNG,
    /// and ratchet `self.root_key` forward so later compromise of `BootCsprng` cannot
    /// recover earlier process seeds (forward secrecy across process spawns).
    pub fn spawn_process_rng(&mut self, pid: u64, purpose: &[u8]) -> ProcessCsprng {
        let instance_id = self.next_instance;
        self.next_instance = self.next_instance.wrapping_add(1);
        let child = self.derive_with_context(PROCESS_CSPRNG_CONTEXT, instance_id, pid, purpose);
        let mut next_root =
            blake3::keyed_hash(&self.root_key, b"frankenos.kernel.csprng.root-ratchet.v1");
        wipe_bytes(&mut self.root_key);
        self.root_key.copy_from_slice(&next_root);
        wipe_bytes(&mut next_root);
        child
    }
}

impl Drop for BootCsprng {
    fn drop(&mut self) {
        wipe_bytes(&mut self.root_key);
    }
}

/// Per-process fast-key-erasure ChaCha20 CSPRNG.
///
/// Intentionally does not implement `Clone` or `Copy`.
pub struct ProcessCsprng {
    key: [u8; KEY_LEN],
    ratchet_count: u64,
}

impl ProcessCsprng {
    /// Fill `out` with cryptographically strong bytes using RFC 8439 ChaCha20
    /// fast-key-erasure. Immediately ratchets and wipes the generating key on
    /// every call so post-call state cannot reveal earlier output.
    pub fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CsprngError> {
        if out.len() > MAX_SINGLE_CALL_BYTES {
            return Err(CsprngError::RequestTooLarge);
        }
        if out.is_empty() {
            return Ok(());
        }
        let mut call_key = self.key;
        let mut block0 = chacha20_block(&call_key, 0, &ZERO_NONCE);

        // Fast key erasure: replace persistent key before exposing any output bytes.
        self.key.copy_from_slice(&block0[..KEY_LEN]);
        self.ratchet_count = self.ratchet_count.saturating_add(1);

        let first = out.len().min(32);
        out[..first].copy_from_slice(&block0[KEY_LEN..KEY_LEN + first]);
        wipe_bytes(&mut block0);

        let mut off = first;
        let mut counter: u32 = 1;
        while off < out.len() {
            let mut ks = chacha20_block(&call_key, counter, &ZERO_NONCE);
            let take = (out.len() - off).min(64);
            out[off..off + take].copy_from_slice(&ks[..take]);
            wipe_bytes(&mut ks);
            off += take;
            counter = counter.wrapping_add(1);
        }

        wipe_bytes(&mut call_key);
        Ok(())
    }

    /// Generate 16 bytes for ELF `AT_RANDOM` from the per-process CSPRNG.
    pub fn fill_at_random(&mut self) -> [u8; AT_RANDOM_LEN] {
        let mut out = [0u8; AT_RANDOM_LEN];
        self.fill_bytes(&mut out)
            .expect("AT_RANDOM_LEN fits within single CSPRNG request");
        out
    }

    /// Number of completed key-erasure ratchets for diagnostics/testing.
    pub fn ratchet_count(&self) -> u64 {
        self.ratchet_count
    }
}

impl Drop for ProcessCsprng {
    fn drop(&mut self) {
        wipe_bytes(&mut self.key);
    }
}

/// Fail-closed `getrandom` entrypoint: requires a seeded `ProcessCsprng` and
/// refuses with `CsprngError::NoEntropySeed` (zeroing `out`) if no seed exists.
pub fn getrandom_checked(
    rng: Option<&mut ProcessCsprng>,
    out: &mut [u8],
) -> Result<usize, CsprngError> {
    let Some(prng) = rng else {
        wipe_bytes(out);
        return Err(CsprngError::NoEntropySeed);
    };
    prng.fill_bytes(out)?;
    Ok(out.len())
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn zero_entropy_fails_closed_and_derive_does_not_collide_with_spawn() {
        assert_eq!(
            try_derive_boot_csprng_seed(&[0u8; SEED_LEN], b"nucleus.getrandom"),
            Err(CsprngError::NoEntropySeed)
        );
        let laundered = derive_boot_csprng_seed(&[0u8; SEED_LEN], b"nucleus.getrandom");
        assert_eq!(
            BootCsprng::from_boot_seed(Some(laundered)).err(),
            Some(CsprngError::NoEntropySeed)
        );

        let mut boot = BootCsprng::from_boot_seed(Some([0x5Au8; SEED_LEN])).unwrap();
        let mut derived = boot.derive_process_rng(0, 42, b"linux");
        let mut spawned = boot.spawn_process_rng(42, b"linux");
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        derived.fill_bytes(&mut a).unwrap();
        spawned.fill_bytes(&mut b).unwrap();
        assert_ne!(
            a, b,
            "derive_process_rng must not collide with spawn_process_rng"
        );
    }
}
