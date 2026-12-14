//! Versioned capability `HandleOp` v1 binary grammar, independent evaluator,
//! and branch-coverage accounting (`fos-4rf`, plan §29.8).

use crate::sha256::sha256_hex;
use std::collections::BTreeMap;

pub const HANDLE_OPS_MAGIC: [u8; 8] = *b"FOSHOPS1";
pub const HANDLE_OPS_VERSION: u16 = 1;
pub const HANDLE_HEADER_LEN: usize = 20;
pub const HANDLE_OP_LEN: usize = 28;
pub const MAX_OPS: usize = 256;
pub const HANDLE_OPS_BRANCH_TOTAL: u32 = 12;

pub const RIGHT_READ: u32 = 1 << 0;
pub const RIGHT_WRITE: u32 = 1 << 1;
pub const RIGHT_DUPLICATE: u32 = 1 << 2;
pub const RIGHT_TRANSFER: u32 = 1 << 3;
pub const RIGHT_REVOKE: u32 = 1 << 4;
pub const RIGHTS_ALL: u32 =
    RIGHT_READ | RIGHT_WRITE | RIGHT_DUPLICATE | RIGHT_TRANSFER | RIGHT_REVOKE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpCode {
    Create = 1,
    Duplicate = 2,
    Read = 3,
    Write = 4,
    Revoke = 5,
    Release = 6,
    Spend = 7,
}

impl OpCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Create),
            2 => Some(Self::Duplicate),
            3 => Some(Self::Read),
            4 => Some(Self::Write),
            5 => Some(Self::Revoke),
            6 => Some(Self::Release),
            7 => Some(Self::Spend),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleOp {
    pub opcode: OpCode,
    pub slot: u32,
    pub generation: u64,
    pub rights: u32,
    pub value: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleOpStream {
    pub version: u16,
    pub initial_budget: u64,
    pub ops: Vec<HandleOp>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleReplaySummary {
    pub ops_executed: usize,
    pub remaining_budget: u64,
    pub live_handles: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleOpFailure {
    pub code: &'static str,
    pub step_index: usize,
    pub semantic_witness: String,
    pub message: String,
}

impl HandleOpFailure {
    pub fn replay_digest(&self) -> String {
        sha256_hex(format!("handle_ops|{}|{}", self.code, self.semantic_witness).as_bytes())
    }
}

#[derive(Clone, Debug, Default)]
pub struct HandleOpsCoverage {
    pub branch_mask: u32,
    pub inputs_run: u64,
}

impl HandleOpsCoverage {
    pub fn hit(&mut self, bit: u32) {
        if bit < 32 {
            self.branch_mask |= 1u32 << bit;
        }
    }

    pub fn branches_hit(&self) -> u32 {
        self.branch_mask.count_ones()
    }
}

pub fn encode_handle_ops(stream: &HandleOpStream) -> Vec<u8> {
    let mut out = Vec::with_capacity(HANDLE_HEADER_LEN + stream.ops.len() * HANDLE_OP_LEN);
    out.extend_from_slice(&HANDLE_OPS_MAGIC); // 0..8
    out.extend_from_slice(&stream.version.to_le_bytes()); // 8..10
    out.extend_from_slice(&(stream.ops.len() as u16).to_le_bytes()); // 10..12
    out.extend_from_slice(&stream.initial_budget.to_le_bytes()); // 12..20
    for op in &stream.ops {
        out.push(op.opcode as u8);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&op.slot.to_le_bytes());
        out.extend_from_slice(&op.rights.to_le_bytes());
        out.extend_from_slice(&op.generation.to_le_bytes());
        out.extend_from_slice(&op.value.to_le_bytes());
    }
    out
}

fn read_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let s: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(s))
}

fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let s: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(s))
}

fn read_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let s: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(s))
}

#[derive(Clone, Copy, Debug)]
struct SlotEntry {
    generation: u64,
    rights: u32,
    revoked: bool,
    live: bool,
}

/// Strictly parse and replay a versioned `HandleOp` v1 capability stream.
pub fn parse_and_replay_handle_ops(
    bytes: &[u8],
    cov: &mut HandleOpsCoverage,
) -> Result<HandleReplaySummary, HandleOpFailure> {
    cov.inputs_run += 1;
    if bytes.len() < HANDLE_HEADER_LEN {
        cov.hit(0);
        return Err(HandleOpFailure {
            code: "TruncatedHeader",
            step_index: 0,
            semantic_witness: format!("len<{}", HANDLE_HEADER_LEN),
            message: format!(
                "HandleOp header truncated: {} < {HANDLE_HEADER_LEN}",
                bytes.len()
            ),
        });
    }
    if bytes.get(0..8) != Some(&HANDLE_OPS_MAGIC) {
        cov.hit(1);
        return Err(HandleOpFailure {
            code: "BadMagic",
            step_index: 0,
            semantic_witness: "bad-magic".to_string(),
            message: "HandleOp magic mismatch (expected FOSHOPS1)".to_string(),
        });
    }
    let version = read_u16(bytes, 8).unwrap_or(0);
    if version != HANDLE_OPS_VERSION {
        cov.hit(2);
        return Err(HandleOpFailure {
            code: "UnsupportedVersion",
            step_index: 0,
            semantic_witness: format!("ver={version}"),
            message: format!("unsupported HandleOp version {version}"),
        });
    }
    let op_count = usize::from(read_u16(bytes, 10).unwrap_or(0));
    if op_count > MAX_OPS {
        cov.hit(3);
        return Err(HandleOpFailure {
            code: "TooManyOps",
            step_index: 0,
            semantic_witness: format!("ops={op_count}"),
            message: format!("HandleOp count {op_count} exceeds max {MAX_OPS}"),
        });
    }
    let expected_len = HANDLE_HEADER_LEN + op_count * HANDLE_OP_LEN;
    if bytes.len() < expected_len {
        cov.hit(3);
        return Err(HandleOpFailure {
            code: "TruncatedOp",
            step_index: (bytes.len() - HANDLE_HEADER_LEN) / HANDLE_OP_LEN,
            semantic_witness: format!("need={expected_len}"),
            message: format!(
                "HandleOp stream truncated: {} < {expected_len}",
                bytes.len()
            ),
        });
    }

    let mut budget = read_u64(bytes, 12).unwrap_or(0);
    let mut slots: BTreeMap<u32, SlotEntry> = BTreeMap::new();
    let mut high_gen: BTreeMap<u32, u64> = BTreeMap::new();

    for idx in 0..op_count {
        let off = HANDLE_HEADER_LEN + idx * HANDLE_OP_LEN;
        let op_raw = bytes.get(off).copied().unwrap_or(0);
        let Some(opcode) = OpCode::from_u8(op_raw) else {
            cov.hit(4);
            return Err(HandleOpFailure {
                code: "UnknownOpcode",
                step_index: idx,
                semantic_witness: format!("opcode={op_raw}"),
                message: format!("unknown capability opcode {op_raw} at step {idx}"),
            });
        };
        let slot = read_u32(bytes, off + 4).unwrap_or(0);
        let rights = read_u32(bytes, off + 8).unwrap_or(0);
        let generation = read_u64(bytes, off + 12).unwrap_or(0);
        let value = read_u64(bytes, off + 20).unwrap_or(0);

        if rights & !RIGHTS_ALL != 0 {
            cov.hit(5);
            return Err(HandleOpFailure {
                code: "InvalidRightsMask",
                step_index: idx,
                semantic_witness: format!("rights={rights:#x}"),
                message: format!("invalid rights mask {rights:#x} at step {idx}"),
            });
        }

        match opcode {
            OpCode::Create => {
                if let Some(existing) = slots.get(&slot)
                    && existing.live
                {
                    cov.hit(7);
                    return Err(HandleOpFailure {
                        code: "SlotAlreadyLive",
                        step_index: idx,
                        semantic_witness: format!("slot={slot}:already-live"),
                        message: format!("create attempted to overwrite live slot {slot}"),
                    });
                }
                cov.hit(6);
                let next_gen = high_gen.get(&slot).copied().unwrap_or(0) + 1;
                high_gen.insert(slot, next_gen);
                // Fail closed: preserve exact requested rights (never silently upgrade 0 to RIGHTS_ALL).
                slots.insert(
                    slot,
                    SlotEntry {
                        generation: next_gen,
                        rights,
                        revoked: false,
                        live: true,
                    },
                );
            }
            OpCode::Duplicate => {
                let Some(entry) = slots.get(&slot).copied() else {
                    cov.hit(7);
                    return Err(HandleOpFailure {
                        code: "StaleHandleGeneration",
                        step_index: idx,
                        semantic_witness: format!("slot={slot}:gen={generation}:unallocated"),
                        message: format!("duplicate referenced unallocated slot {slot}"),
                    });
                };
                if !entry.live || entry.generation != generation {
                    cov.hit(7);
                    return Err(HandleOpFailure {
                        code: "StaleHandleGeneration",
                        step_index: idx,
                        semantic_witness: format!(
                            "slot={slot}:gen={generation}!=cur={}",
                            entry.generation
                        ),
                        message: format!(
                            "stale handle generation {generation} on slot {slot} (current {})",
                            entry.generation
                        ),
                    });
                }
                if entry.revoked {
                    cov.hit(8);
                    return Err(HandleOpFailure {
                        code: "RevokedHandleAccess",
                        step_index: idx,
                        semantic_witness: format!("slot={slot}:revoked"),
                        message: format!("duplicate attempted on revoked slot {slot}"),
                    });
                }
                if (entry.rights & RIGHT_DUPLICATE) == 0 || (rights & !entry.rights) != 0 {
                    cov.hit(9);
                    return Err(HandleOpFailure {
                        code: "RightsEscalation",
                        step_index: idx,
                        semantic_witness: format!(
                            "slot={slot}:req={rights:#x}:held={:#x}",
                            entry.rights
                        ),
                        message: format!("duplicate attempted rights escalation on slot {slot}"),
                    });
                }
                let Ok(target_slot) = u32::try_from(value) else {
                    cov.hit(5);
                    return Err(HandleOpFailure {
                        code: "InvalidTargetSlot",
                        step_index: idx,
                        semantic_witness: format!("target_slot={value}"),
                        message: format!("duplicate target slot {value} exceeds u32::MAX"),
                    });
                };
                if let Some(existing) = slots.get(&target_slot)
                    && existing.live
                {
                    cov.hit(7);
                    return Err(HandleOpFailure {
                        code: "SlotAlreadyLive",
                        step_index: idx,
                        semantic_witness: format!("slot={target_slot}:already-live"),
                        message: format!(
                            "duplicate attempted to overwrite live target slot {target_slot}"
                        ),
                    });
                }
                let next_gen = high_gen.get(&target_slot).copied().unwrap_or(0) + 1;
                high_gen.insert(target_slot, next_gen);
                slots.insert(
                    target_slot,
                    SlotEntry {
                        generation: next_gen,
                        rights: rights & entry.rights,
                        revoked: false,
                        live: true,
                    },
                );
            }
            OpCode::Read | OpCode::Write | OpCode::Revoke => {
                let Some(entry) = slots.get_mut(&slot) else {
                    cov.hit(7);
                    return Err(HandleOpFailure {
                        code: "StaleHandleGeneration",
                        step_index: idx,
                        semantic_witness: format!("slot={slot}:gen={generation}:unallocated"),
                        message: format!("operation referenced unallocated slot {slot}"),
                    });
                };
                if !entry.live || entry.generation != generation {
                    cov.hit(7);
                    return Err(HandleOpFailure {
                        code: "StaleHandleGeneration",
                        step_index: idx,
                        semantic_witness: format!(
                            "slot={slot}:gen={generation}!=cur={}",
                            entry.generation
                        ),
                        message: format!(
                            "stale handle generation {generation} on slot {slot} (current {})",
                            entry.generation
                        ),
                    });
                }
                if entry.revoked {
                    cov.hit(8);
                    return Err(HandleOpFailure {
                        code: "RevokedHandleAccess",
                        step_index: idx,
                        semantic_witness: format!("slot={slot}:revoked"),
                        message: format!("access attempted on revoked slot {slot}"),
                    });
                }
                let needed = match opcode {
                    OpCode::Read => RIGHT_READ,
                    OpCode::Write => RIGHT_WRITE,
                    OpCode::Revoke => RIGHT_REVOKE,
                    _ => 0,
                };
                if (entry.rights & needed) == 0 {
                    cov.hit(9);
                    return Err(HandleOpFailure {
                        code: "RightsEscalation",
                        step_index: idx,
                        semantic_witness: format!(
                            "slot={slot}:need={needed:#x}:held={:#x}",
                            entry.rights
                        ),
                        message: format!("missing required right {needed:#x} on slot {slot}"),
                    });
                }
                if opcode == OpCode::Revoke {
                    entry.revoked = true;
                }
            }
            OpCode::Release => {
                let Some(entry) = slots.get_mut(&slot) else {
                    cov.hit(7);
                    return Err(HandleOpFailure {
                        code: "StaleHandleGeneration",
                        step_index: idx,
                        semantic_witness: format!("slot={slot}:gen={generation}:unallocated"),
                        message: format!("release referenced unallocated slot {slot}"),
                    });
                };
                if !entry.live || entry.generation != generation {
                    cov.hit(7);
                    return Err(HandleOpFailure {
                        code: "StaleHandleGeneration",
                        step_index: idx,
                        semantic_witness: format!(
                            "slot={slot}:gen={generation}!=cur={}",
                            entry.generation
                        ),
                        message: format!(
                            "release used stale generation {generation} on slot {slot}"
                        ),
                    });
                }
                entry.live = false;
            }
            OpCode::Spend => {
                if let Some(rem) = budget.checked_sub(value) {
                    budget = rem;
                } else {
                    cov.hit(10);
                    return Err(HandleOpFailure {
                        code: "BudgetExhausted",
                        step_index: idx,
                        semantic_witness: format!("spend={value}:rem={budget}"),
                        message: format!("spend {value} exceeds remaining budget {budget}"),
                    });
                }
            }
        }
    }

    if bytes.len() > expected_len {
        cov.hit(11);
        return Err(HandleOpFailure {
            code: "TrailingBytes",
            step_index: op_count,
            semantic_witness: format!("trailing={}", bytes.len() - expected_len),
            message: format!(
                "HandleOp stream carries {} unexpected trailing byte(s)",
                bytes.len() - expected_len
            ),
        });
    }

    let live_handles = slots.values().filter(|s| s.live).count();
    Ok(HandleReplaySummary {
        ops_executed: op_count,
        remaining_budget: budget,
        live_handles,
    })
}

/// Canonical valid `HandleOp` v1 sequence.
pub fn valid_handle_ops_stream() -> HandleOpStream {
    HandleOpStream {
        version: HANDLE_OPS_VERSION,
        initial_budget: 12,
        ops: vec![
            HandleOp {
                opcode: OpCode::Create,
                slot: 0,
                generation: 1,
                rights: RIGHTS_ALL,
                value: 0,
            },
            HandleOp {
                opcode: OpCode::Duplicate,
                slot: 0,
                generation: 1,
                rights: RIGHT_READ,
                value: 1,
            },
            HandleOp {
                opcode: OpCode::Read,
                slot: 1,
                generation: 1,
                rights: 0,
                value: 0,
            },
            HandleOp {
                opcode: OpCode::Spend,
                slot: 0,
                generation: 0,
                rights: 0,
                value: 2,
            },
            HandleOp {
                opcode: OpCode::Release,
                slot: 1,
                generation: 1,
                rights: 0,
                value: 0,
            },
        ],
    }
}

/// Canonical `fos-4rf` seeded defect: stale handle generation after release + slot reuse.
pub fn seeded_stale_generation_bytes() -> Vec<u8> {
    let stream = HandleOpStream {
        version: HANDLE_OPS_VERSION,
        initial_budget: 12,
        ops: vec![
            HandleOp {
                opcode: OpCode::Create,
                slot: 0,
                generation: 1,
                rights: RIGHTS_ALL,
                value: 0,
            },
            HandleOp {
                opcode: OpCode::Release,
                slot: 0,
                generation: 1,
                rights: 0,
                value: 0,
            },
            HandleOp {
                opcode: OpCode::Create,
                slot: 0,
                generation: 2,
                rights: RIGHTS_ALL,
                value: 0,
            },
            // Attempt read using stale generation 1 instead of current generation 2!
            HandleOp {
                opcode: OpCode::Read,
                slot: 0,
                generation: 1,
                rights: 0,
                value: 0,
            },
        ],
    };
    encode_handle_ops(&stream)
}
