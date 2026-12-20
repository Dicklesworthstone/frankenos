//! First-boot entropy conditioning and fail-closed source qualification (plan §6.8).
//!
//! No constant-seed fallback is permitted: if neither firmware RNG nor hardware
//! `RDRAND`/`RDSEED` supplies non-zero entropy, boot MUST refuse by marker and stop.
//! Seed bytes are never formatted or logged.

/// Explicit refusal when no qualifying entropy source is available (§6.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropyError {
    NoQualifyingSource,
    DegenerateInput,
}

/// Summary of which non-constant sources contributed to the boot seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntropyProvenance {
    pub firmware_rng: bool,
    pub hw_rdrand: bool,
    pub hw_rdseed: bool,
}

impl EntropyProvenance {
    pub const fn source_count(self) -> usize {
        (self.firmware_rng as usize) + (self.hw_rdrand as usize) + (self.hw_rdseed as usize)
    }
}

/// Opaque conditioned boot seed (intentionally does NOT implement `Debug` or `Display`
/// so secret bytes can never leak into logs or markers).
pub struct ConditionedSeed {
    state: [u64; 4],
    provenance: EntropyProvenance,
}

impl ConditionedSeed {
    pub const fn provenance(&self) -> EntropyProvenance {
        self.provenance
    }

    /// Mix one SplitMix64 step out of the conditioned state for kernel consumers.
    pub fn next_u64(&mut self) -> u64 {
        let idx = (self.state[0] & 3) as usize;
        self.state[idx] = self.state[idx].wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state[idx] ^ self.state[(idx + 1) & 3];
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let out = z ^ (z >> 31);
        self.state[(idx + 2) & 3] ^= out.rotate_left(17);
        out
    }

    /// Derive a 32-byte secret seed separated by `purpose` from any other draw,
    /// advancing `self.state` and scrubbing temporary state before returning.
    pub fn derive_purpose_seed(&mut self, purpose: &[u8]) -> [u8; 32] {
        let mut child = self.state;
        mix_word(&mut child, 0, purpose.len() as u64);
        for (i, chunk) in purpose.chunks(8).enumerate() {
            let mut word = 0u64;
            for (j, &b) in chunk.iter().enumerate() {
                word |= u64::from(b) << (j * 8);
            }
            mix_word(&mut child, (i + 1) & 3, word);
        }
        for round in 0..4 {
            let prev = child[(round + 3) & 3];
            mix_word(&mut child, round, prev);
        }
        let mut derived = ConditionedSeed {
            state: child,
            provenance: self.provenance,
        };
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&derived.next_u64().to_le_bytes());
        }
        derived.zeroize();
        child.fill(0);
        core::hint::black_box(&mut child);
        mix_word(
            &mut self.state,
            0,
            (purpose.len() as u64) ^ 0xa5a5_5a5a_f0f0_0f0f,
        );
        for round in 0..4 {
            let prev = self.state[(round + 3) & 3];
            mix_word(&mut self.state, round, prev);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        out
    }

    /// Explicitly scrub conditioned state bytes in place.
    pub fn zeroize(&mut self) {
        self.state.fill(0);
        core::hint::black_box(&mut self.state);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for ConditionedSeed {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn is_all_zero_bytes(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn is_all_same_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let first = bytes[0];
    let mut diff = 0u8;
    for &b in bytes {
        diff |= b ^ first;
    }
    diff == 0
}

fn mix_word(state: &mut [u64; 4], lane: usize, value: u64) {
    let mut z = state[lane] ^ value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    state[lane] = z ^ (z >> 31);
    state[(lane + 1) & 3] ^= state[lane].rotate_left(23);
}

/// Condition first-boot entropy from firmware RNG and/or hardware `RDRAND`/`RDSEED`.
/// Fails closed with `NoQualifyingSource` if no valid non-degenerate source is present.
pub fn condition_boot_entropy(
    firmware_seed: Option<[u8; 32]>,
    rdrand_words: Option<[u64; 4]>,
    rdseed_words: Option<[u64; 4]>,
) -> Result<ConditionedSeed, EntropyError> {
    let mut state = [0u64; 4];
    let mut prov = EntropyProvenance {
        firmware_rng: false,
        hw_rdrand: false,
        hw_rdseed: false,
    };

    if let Some(fw) = firmware_seed {
        if is_all_zero_bytes(&fw) || is_all_same_bytes(&fw) {
            return Err(EntropyError::DegenerateInput);
        }
        for i in 0..4 {
            let chunk = u64::from_le_bytes([
                fw[i * 8],
                fw[i * 8 + 1],
                fw[i * 8 + 2],
                fw[i * 8 + 3],
                fw[i * 8 + 4],
                fw[i * 8 + 5],
                fw[i * 8 + 6],
                fw[i * 8 + 7],
            ]);
            mix_word(&mut state, i, chunk);
        }
        prov.firmware_rng = true;
    }

    if let Some(words) = rdrand_words {
        if words.iter().all(|&w| w == 0) || words.iter().all(|&w| w == words[0]) {
            return Err(EntropyError::DegenerateInput);
        }
        for (i, &w) in words.iter().enumerate() {
            mix_word(&mut state, i, w);
        }
        prov.hw_rdrand = true;
    }

    if let Some(words) = rdseed_words {
        if words.iter().all(|&w| w == 0) || words.iter().all(|&w| w == words[0]) {
            return Err(EntropyError::DegenerateInput);
        }
        for (i, &w) in words.iter().enumerate() {
            mix_word(&mut state, i, w);
        }
        prov.hw_rdseed = true;
    }

    if prov.source_count() == 0 {
        return Err(EntropyError::NoQualifyingSource);
    }

    // Final diffusion pass.
    for round in 0..4 {
        let prev = state[(round + 3) & 3];
        mix_word(&mut state, round, prev);
    }

    Ok(ConditionedSeed {
        state,
        provenance: prov,
    })
}

/// Scrub a loader transfer secret buffer in place using safe slice writes + compiler fence.
pub fn scrub_transfer_buffer(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(buf);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
