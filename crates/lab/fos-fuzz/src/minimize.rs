//! Deterministic delta-debugging defect minimizer, seed router, and seeded PRNG
//! campaign runner (`fos-2ii`, `fos-4rf`, plan §§29.8, 29.10).

use crate::boot_info::{
    BOOT_INFO_MAGIC, BootInfoCoverage, EXTENT_LEN, HEADER_FIXED_LEN, parse_boot_info,
    seeded_overflowing_extent_bytes, valid_boot_info,
};
use crate::handle_ops::{
    HANDLE_HEADER_LEN, HANDLE_OP_LEN, HANDLE_OPS_MAGIC, HandleOpsCoverage,
    parse_and_replay_handle_ops, seeded_stale_generation_bytes, valid_handle_ops_stream,
};
use crate::sha256::sha256_hex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    BootInfo,
    HandleOps,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BootInfo => "boot_info",
            Self::HandleOps => "handle_ops",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureClassification {
    pub target: TargetKind,
    pub error_code: String,
    pub semantic_witness: String,
    pub replay_digest: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinimizationResult {
    pub original_len: usize,
    pub minimized_len: usize,
    pub original_sha256: String,
    pub minimized_sha256: String,
    pub classification: FailureClassification,
    pub minimized_bytes: Vec<u8>,
}

/// Route a seed byte slice to its intended parser by its versioned magic prefix (`fos-4rf`).
pub fn route_target(bytes: &[u8]) -> Option<TargetKind> {
    if bytes.starts_with(&BOOT_INFO_MAGIC) {
        Some(TargetKind::BootInfo)
    } else if bytes.starts_with(&HANDLE_OPS_MAGIC) {
        Some(TargetKind::HandleOps)
    } else {
        None
    }
}

/// Evaluate `bytes` on its routed parser and return `Some(FailureClassification)` on defect.
pub fn classify_failure(target: TargetKind, bytes: &[u8]) -> Option<FailureClassification> {
    match target {
        TargetKind::BootInfo => {
            let mut cov = BootInfoCoverage::default();
            match parse_boot_info(bytes, &mut cov) {
                Ok(_) => None,
                Err(fail) => Some(FailureClassification {
                    target,
                    error_code: fail.code.to_string(),
                    semantic_witness: fail.semantic_witness.clone(),
                    replay_digest: fail.replay_digest(),
                    message: fail.message,
                }),
            }
        }
        TargetKind::HandleOps => {
            let mut cov = HandleOpsCoverage::default();
            match parse_and_replay_handle_ops(bytes, &mut cov) {
                Ok(_) => None,
                Err(fail) => Some(FailureClassification {
                    target,
                    error_code: fail.code.to_string(),
                    semantic_witness: fail.semantic_witness.clone(),
                    replay_digest: fail.replay_digest(),
                    message: fail.message,
                }),
            }
        }
    }
}

fn same_signature(a: &FailureClassification, b: &FailureClassification) -> bool {
    a.target == b.target && a.error_code == b.error_code && a.replay_digest == b.replay_digest
}

/// Deterministically minimize a failing seed while preserving its exact
/// independent failure classification and replay digest (`fos-2ii`).
pub fn minimize_failure(target: TargetKind, original: &[u8]) -> Result<MinimizationResult, String> {
    let orig_class = classify_failure(target, original).ok_or_else(|| {
        "input does not trigger a parser failure; nothing to minimize".to_string()
    })?;
    let mut current = original.to_vec();

    // Pass 1: Strip any trailing padding bytes while keeping exact failure signature
    // and preserving the 8-byte target magic prefix when the original seed was routable.
    let preserve_route = route_target(original) == Some(target);
    let min_len = if preserve_route { 8 } else { 1 };
    let mut step = current.len() / 2;
    while step > 0 {
        while current.len() > step && current.len() - step >= min_len {
            let candidate = &current[..current.len() - step];
            if (!preserve_route || route_target(candidate) == Some(target))
                && let Some(cls) = classify_failure(target, candidate)
                && same_signature(&orig_class, &cls)
            {
                current.truncate(current.len() - step);
            } else {
                break;
            }
        }
        step /= 2;
    }

    // Pass 2: Structured reduction by grammar target.
    match target {
        TargetKind::BootInfo => {
            // 2a: Strip cmdline bytes if failure doesn't depend on cmdline.
            if current.len() >= HEADER_FIXED_LEN {
                let ext_count = u16::from_le_bytes([current[10], current[11]]) as usize;
                let cmd_len =
                    u32::from_le_bytes([current[60], current[61], current[62], current[63]])
                        as usize;
                let ext_end = ext_count
                    .checked_mul(EXTENT_LEN)
                    .and_then(|n| HEADER_FIXED_LEN.checked_add(n));
                if let Some(ext_end) = ext_end
                    && cmd_len > 0
                    && let Some(total_needed) = ext_end.checked_add(cmd_len)
                    && current.len() >= total_needed
                {
                    let mut cand = current[..ext_end].to_vec();
                    cand[60..64].copy_from_slice(&0u32.to_le_bytes());
                    if let Some(cls) = classify_failure(target, &cand)
                        && same_signature(&orig_class, &cls)
                    {
                        current = cand;
                    }
                }
            }
            // 2b: Drop irrelevant memory extents one-by-one while preserving exact signature.
            loop {
                if current.len() < HEADER_FIXED_LEN {
                    break;
                }
                let ext_count = u16::from_le_bytes([current[10], current[11]]) as usize;
                let Some(min_needed) = ext_count
                    .checked_mul(EXTENT_LEN)
                    .and_then(|n| HEADER_FIXED_LEN.checked_add(n))
                else {
                    break;
                };
                if ext_count <= 1 || current.len() < min_needed {
                    break;
                }
                let mut shrank = false;
                for drop_idx in 0..ext_count {
                    let mut cand = Vec::with_capacity(current.len() - EXTENT_LEN);
                    let drop_start = HEADER_FIXED_LEN + drop_idx * EXTENT_LEN;
                    let drop_end = drop_start + EXTENT_LEN;
                    cand.extend_from_slice(&current[..drop_start]);
                    cand.extend_from_slice(&current[drop_end..]);
                    let new_count = (ext_count - 1) as u16;
                    cand[10..12].copy_from_slice(&new_count.to_le_bytes());
                    if let Some(cls) = classify_failure(target, &cand)
                        && same_signature(&orig_class, &cls)
                    {
                        current = cand;
                        shrank = true;
                        break;
                    }
                }
                if !shrank {
                    break;
                }
            }
        }
        TargetKind::HandleOps => {
            // Drop irrelevant capability operations one-by-one while preserving exact signature.
            loop {
                if current.len() < HANDLE_HEADER_LEN {
                    break;
                }
                let op_count = u16::from_le_bytes([current[10], current[11]]) as usize;
                let Some(min_needed) = op_count
                    .checked_mul(HANDLE_OP_LEN)
                    .and_then(|n| HANDLE_HEADER_LEN.checked_add(n))
                else {
                    break;
                };
                if op_count <= 1 || current.len() < min_needed {
                    break;
                }
                let mut shrank = false;
                for drop_idx in 0..op_count {
                    let mut cand = Vec::with_capacity(current.len() - HANDLE_OP_LEN);
                    let drop_start = HANDLE_HEADER_LEN + drop_idx * HANDLE_OP_LEN;
                    let drop_end = drop_start + HANDLE_OP_LEN;
                    cand.extend_from_slice(&current[..drop_start]);
                    cand.extend_from_slice(&current[drop_end..]);
                    let new_count = (op_count - 1) as u16;
                    cand[10..12].copy_from_slice(&new_count.to_le_bytes());
                    if let Some(cls) = classify_failure(target, &cand)
                        && same_signature(&orig_class, &cls)
                    {
                        current = cand;
                        shrank = true;
                        break;
                    }
                }
                if !shrank {
                    break;
                }
            }
        }
    }

    let final_class = classify_failure(target, &current)
        .ok_or_else(|| "minimizer internal error: failure disappeared".to_string())?;
    if !same_signature(&orig_class, &final_class) {
        return Err("minimizer internal error: failure classification drifted".to_string());
    }

    Ok(MinimizationResult {
        original_len: original.len(),
        minimized_len: current.len(),
        original_sha256: sha256_hex(original),
        minimized_sha256: sha256_hex(&current),
        classification: final_class,
        minimized_bytes: current,
    })
}

/// Deterministic xorshift64* PRNG (zero wall clock, zero host entropy).
#[derive(Clone, Debug)]
pub struct DetRng(u64);

impl DetRng {
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn mutate_bytes(&mut self, base: &[u8]) -> Vec<u8> {
        let mut out = base.to_vec();
        if out.is_empty() {
            return out;
        }
        let mode = self.next_u64() % 5;
        match mode {
            0 => {
                // Flip a byte inside header/body.
                let idx = (self.next_u64() as usize) % out.len();
                out[idx] ^= (self.next_u64() as u8) | 1;
            }
            1 => {
                // Truncate tail.
                let keep = (self.next_u64() as usize) % out.len();
                out.truncate(keep);
            }
            2 => {
                // Append trailing garbage bytes.
                let extra = 1 + ((self.next_u64() as usize) % 16);
                for _ in 0..extra {
                    out.push(self.next_u64() as u8);
                }
            }
            3 => {
                // Boundary u64 overwrite at an 8-byte aligned offset if available.
                if out.len() >= 24 {
                    let off = 8 + (((self.next_u64() as usize) % ((out.len() - 16) / 8)) * 8);
                    let boundary = match self.next_u64() % 3 {
                        0 => u64::MAX,
                        1 => u64::MAX - 4095,
                        _ => 0,
                    };
                    if let Some(slot) = out.get_mut(off..off + 8) {
                        slot.copy_from_slice(&boundary.to_le_bytes());
                    }
                }
            }
            _ => {
                // Flip magic or version byte.
                let idx = (self.next_u64() as usize) % 10.min(out.len());
                out[idx] = out[idx].wrapping_add(1);
            }
        }
        out
    }
}

/// Frozen baseline G0 corpus containing valid 4 KiB / 16 KiB `BootInfo`, valid `HandleOp`,
/// and the distinct `fos-4rf` boundary defect seeds.
pub fn frozen_g0_corpus() -> Vec<(&'static str, TargetKind, Vec<u8>, bool)> {
    use crate::boot_info::encode_boot_info;
    use crate::handle_ops::encode_handle_ops;
    vec![
        (
            "boot_info_valid_4k",
            TargetKind::BootInfo,
            encode_boot_info(&valid_boot_info(4096)),
            true,
        ),
        (
            "boot_info_valid_16k",
            TargetKind::BootInfo,
            encode_boot_info(&valid_boot_info(16384)),
            true,
        ),
        (
            "boot_info_overflowing_extent",
            TargetKind::BootInfo,
            seeded_overflowing_extent_bytes(),
            false,
        ),
        (
            "handle_ops_valid",
            TargetKind::HandleOps,
            encode_handle_ops(&valid_handle_ops_stream()),
            true,
        ),
        (
            "handle_ops_stale_generation",
            TargetKind::HandleOps,
            seeded_stale_generation_bytes(),
            false,
        ),
    ]
}
