//! Allocation-free `FOSJRNL1` cold-selector recovery (`UCR-20`, `fos-8anmv`,
//! `docs/spec/boot.md` §Cold selector recovery).
//!
//! The selector `(generation, expected_digest)` always comes from outside the
//! mutable journal partition. Neither a torn spare nor a newer spare sector
//! supersedes the published selector; losing the selected sector fails closed
//! even when an older sector still authenticates.
#![forbid(unsafe_code)]

use fos_kernel_crypto::sha256::{HmacSha256, ct_eq, sha256};

pub const SEGMENT_BYTES: usize = 512;
pub const SEG0_OFFSET: usize = 0;
pub const SEG1_OFFSET: usize = 8192;
pub const PARTITION_MIN_BYTES: usize = SEG1_OFFSET + SEGMENT_BYTES;
pub const MAGIC: &[u8; 8] = b"FOSJRNL1";
pub const MAC_DOMAIN: &[u8] = b"FOS-COLD-JOURNAL-V1\0";
const DEFAULT_TRIAL_ATTEMPTS: u8 = 3;

fn read_u64(sector: &[u8; SEGMENT_BYTES], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&sector[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

fn verify_mac(sector: &[u8; SEGMENT_BYTES], journal_key: &[u8; 32]) -> bool {
    if &sector[0..8] != MAGIC {
        return false;
    }
    let mut mac = HmacSha256::new(journal_key);
    mac.update(MAC_DOMAIN);
    mac.update(&sector[..480]);
    ct_eq(&mac.finalize(), &sector[480..512])
}

fn sector_at(partition: &[u8], offset: usize) -> Option<&[u8; SEGMENT_BYTES]> {
    partition
        .get(offset..offset + SEGMENT_BYTES)
        .and_then(|s| s.try_into().ok())
}

/// Recover the externally selected 512-byte `FOSJRNL1` sector from `partition`.
///
/// Even generations live at offset `0`; odd generations live at offset `8192`.
/// Validates framing, domain-separated HMAC-SHA256, exact 512-byte sector
/// SHA-256 digest, generation match, anti-rollback floor, trial-state bounds,
/// and absence of a conflicting authenticated same-generation spare sector.
pub fn recover<'a>(
    partition: &'a [u8],
    journal_key: &[u8; 32],
    generation: u64,
    expected_digest: [u8; 32],
    known_min_floor: u64,
) -> Result<&'a [u8; SEGMENT_BYTES], &'static str> {
    if generation == 0 {
        return Err("reason=journal_generation");
    }
    if partition.len() < PARTITION_MIN_BYTES {
        return Err("reason=journal_framing");
    }

    let selected_off = if generation.is_multiple_of(2) {
        SEG0_OFFSET
    } else {
        SEG1_OFFSET
    };
    let spare_off = SEG1_OFFSET - selected_off;

    let selected = sector_at(partition, selected_off).ok_or("reason=journal_framing")?;
    let spare = sector_at(partition, spare_off).ok_or("reason=journal_framing")?;

    if !verify_mac(selected, journal_key) {
        return Err("reason=journal_mac");
    }
    if !ct_eq(&sha256(selected), &expected_digest) {
        return Err("reason=journal_selector");
    }

    let rec_generation = read_u64(selected, 8);
    if rec_generation != generation {
        return Err("reason=journal_generation");
    }
    let anti_rollback_floor = read_u64(selected, 16);
    if anti_rollback_floor < known_min_floor {
        return Err("reason=journal_floor");
    }

    let committed_slot = selected[24];
    let state = selected[25];
    let candidate_slot = selected[26];
    let previous_slot = selected[27];
    let required_healthy_boots = selected[28];
    let remaining_attempts = selected[29];
    let healthy_credits = selected[30];
    let outstanding_boot = selected[31];

    if !matches!(committed_slot, 1 | 2)
        || !matches!(state, 0..=2)
        || !matches!(candidate_slot, 1 | 2)
        || !matches!(previous_slot, 1 | 2)
        || !matches!(outstanding_boot, 0 | 1)
        || selected[184..480].iter().any(|&b| b != 0)
    {
        return Err("reason=journal_framing");
    }

    let candidate_rollback = read_u64(selected, 104);
    if state == 2 {
        if !(1..=3).contains(&required_healthy_boots)
            || remaining_attempts > DEFAULT_TRIAL_ATTEMPTS
            || healthy_credits >= required_healthy_boots
            || candidate_slot == committed_slot
            || previous_slot != committed_slot
            || candidate_rollback < anti_rollback_floor
        {
            return Err("reason=journal_state");
        }
    } else if remaining_attempts != 0 || healthy_credits != 0 || outstanding_boot != 0 {
        return Err("reason=journal_state");
    }

    // A different authenticated body at the same generation in the spare is a conflict.
    if verify_mac(spare, journal_key) && read_u64(spare, 8) == generation && !ct_eq(spare, selected)
    {
        return Err("reason=journal_conflict");
    }

    Ok(selected)
}
