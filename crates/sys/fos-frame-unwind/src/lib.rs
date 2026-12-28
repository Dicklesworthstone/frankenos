//! Compact user-frame unwinding for FRM.16. The caller captures frames
//! and dispatches destructor IDs. This code never follows a raw pointer.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub const UNWIND_TABLE_MAGIC: u32 = 0x554E_5731;
pub const MAX_UNWIND_ENTRIES: usize = 32;
pub const UNWIND_ENTRY_BYTES: usize = 24;
pub const UNWIND_HEADER_BYTES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindFrameKind {
    User = 0,
    ProtectedBoundary = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwindEntry {
    pub pc_start: u64,
    pub pc_end: u64,
    pub cfa_offset: u32,
    pub destructor_id: u16,
    pub kind: UnwindFrameKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindError {
    CorruptTableMagic,
    CorruptTableLength,
    CorruptEntryOrderOrOverlap,
    CorruptFrameKind,
    CorruptCfaOffset,
    UnmappedPc(u64),
    CyclicOrTooDeepChain,
    PrivilegedUnwindForbidden,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestructorResult {
    Completed,
    Panicked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindOutcome {
    StoppedAtProtectedBoundary {
        unwound_frames: usize,
        destructors_run: usize,
        boundary_pc: u64,
    },
    StoppedAtRoot {
        unwound_frames: usize,
        destructors_run: usize,
    },
    AbortedDoublePanic {
        unwound_frames: usize,
        destructors_run: usize,
        panicking_destructor_id: u16,
    },
}

/// Pure safe `#![no_std]` user-only compact unwind table parser (`fos-c288`).
///
/// Binary layout (little-endian):
/// - Header (8 bytes): `magic: u32` (`UNWIND_TABLE_MAGIC`), `count: u32` (`<= MAX_UNWIND_ENTRIES`).
/// - Entries (`count * 24` bytes): `pc_start: u64`, `pc_end: u64`, `cfa_offset: u32`,
///   `destructor_id: u16`, `kind: u8` (`0=User`, `1=ProtectedBoundary`), `reserved: u8` (`0`).
pub struct UserUnwindTable {
    count: usize,
    entries: [Option<UnwindEntry>; MAX_UNWIND_ENTRIES],
}

impl UserUnwindTable {
    /// Encode validated entries into a deterministic compact table buffer (for tests & tooling).
    pub fn encode(entries: &[UnwindEntry], out: &mut [u8]) -> Result<usize, UnwindError> {
        if entries.len() > MAX_UNWIND_ENTRIES {
            return Err(UnwindError::CorruptTableLength);
        }
        let total = UNWIND_HEADER_BYTES + entries.len() * UNWIND_ENTRY_BYTES;
        if out.len() < total {
            return Err(UnwindError::CorruptTableLength);
        }
        out[0..4].copy_from_slice(&UNWIND_TABLE_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        for (i, e) in entries.iter().enumerate() {
            let off = UNWIND_HEADER_BYTES + i * UNWIND_ENTRY_BYTES;
            out[off..off + 8].copy_from_slice(&e.pc_start.to_le_bytes());
            out[off + 8..off + 16].copy_from_slice(&e.pc_end.to_le_bytes());
            out[off + 16..off + 20].copy_from_slice(&e.cfa_offset.to_le_bytes());
            out[off + 20..off + 22].copy_from_slice(&e.destructor_id.to_le_bytes());
            out[off + 22] = e.kind as u8;
            out[off + 23] = 0;
        }
        Ok(total)
    }

    /// Parse and validate an untrusted user unwind table fail-closed before any unwind step.
    pub fn parse(bytes: &[u8]) -> Result<Self, UnwindError> {
        if bytes.len() < UNWIND_HEADER_BYTES {
            return Err(UnwindError::CorruptTableLength);
        }
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != UNWIND_TABLE_MAGIC {
            return Err(UnwindError::CorruptTableMagic);
        }
        let raw_count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let count = usize::try_from(raw_count).map_err(|_| UnwindError::CorruptTableLength)?;
        if count == 0 || count > MAX_UNWIND_ENTRIES {
            return Err(UnwindError::CorruptTableLength);
        }
        let expected_len = count
            .checked_mul(UNWIND_ENTRY_BYTES)
            .and_then(|n| n.checked_add(UNWIND_HEADER_BYTES))
            .ok_or(UnwindError::CorruptTableLength)?;
        if bytes.len() != expected_len {
            return Err(UnwindError::CorruptTableLength);
        }

        let mut entries = [None; MAX_UNWIND_ENTRIES];
        let mut prev_end = 0u64;
        for (i, slot) in entries.iter_mut().take(count).enumerate() {
            let off = UNWIND_HEADER_BYTES + i * UNWIND_ENTRY_BYTES;
            let pc_start = u64::from_le_bytes(
                bytes[off..off + 8]
                    .try_into()
                    .map_err(|_| UnwindError::CorruptTableLength)?,
            );
            let pc_end = u64::from_le_bytes(
                bytes[off + 8..off + 16]
                    .try_into()
                    .map_err(|_| UnwindError::CorruptTableLength)?,
            );
            let cfa_offset = u32::from_le_bytes(
                bytes[off + 16..off + 20]
                    .try_into()
                    .map_err(|_| UnwindError::CorruptTableLength)?,
            );
            let destructor_id = u16::from_le_bytes(
                bytes[off + 20..off + 22]
                    .try_into()
                    .map_err(|_| UnwindError::CorruptTableLength)?,
            );
            let kind_byte = bytes[off + 22];
            let reserved = bytes[off + 23];

            if reserved != 0 {
                return Err(UnwindError::CorruptFrameKind);
            }
            if pc_start >= pc_end || pc_start < prev_end {
                return Err(UnwindError::CorruptEntryOrderOrOverlap);
            }
            if cfa_offset == 0 || !cfa_offset.is_multiple_of(8) {
                return Err(UnwindError::CorruptCfaOffset);
            }
            let kind = match kind_byte {
                0 => UnwindFrameKind::User,
                1 => UnwindFrameKind::ProtectedBoundary,
                _ => return Err(UnwindError::CorruptFrameKind),
            };
            prev_end = pc_end;
            *slot = Some(UnwindEntry {
                pc_start,
                pc_end,
                cfa_offset,
                destructor_id,
                kind,
            });
        }
        Ok(Self { count, entries })
    }

    pub fn lookup(&self, pc: u64) -> Option<UnwindEntry> {
        for entry in self.entries.iter().take(self.count).flatten() {
            if pc >= entry.pc_start && pc < entry.pc_end {
                return Some(*entry);
            }
        }
        None
    }
}

/// One concrete user stack frame supplied to [`UserUnwinder::unwind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserStackFrame {
    pub pc: u64,
    pub sp: u64,
}

/// User-only unwinder that refuses privileged execution, runs exact user destructors,
/// stops cleanly at a [`UnwindFrameKind::ProtectedBoundary`], and aborts on double panic (`fos-c288`).
pub struct UserUnwinder;

impl UserUnwinder {
    pub fn unwind<F>(
        table: &UserUnwindTable,
        frames: &[UserStackFrame],
        privileged_mode: bool,
        mut run_destructor: F,
    ) -> Result<UnwindOutcome, UnwindError>
    where
        F: FnMut(u16) -> DestructorResult,
    {
        if privileged_mode {
            return Err(UnwindError::PrivilegedUnwindForbidden);
        }
        if frames.len() > MAX_UNWIND_ENTRIES {
            return Err(UnwindError::CyclicOrTooDeepChain);
        }

        // A later refusal cannot undo a destructor. Resolve the whole user
        // prefix into private storage before allowing the first callback.
        let mut ids = [0; MAX_UNWIND_ENTRIES];
        let mut depth = 0;
        let mut boundary = None;
        for (i, frame) in frames.iter().enumerate() {
            if frame.sp == 0 || !frame.sp.is_multiple_of(8) {
                return Err(UnwindError::CorruptCfaOffset);
            }
            let entry = table
                .lookup(frame.pc)
                .ok_or(UnwindError::UnmappedPc(frame.pc))?;
            if entry.kind == UnwindFrameKind::ProtectedBoundary {
                boundary = Some(frame.pc);
                break;
            }
            let cfa = frame
                .sp
                .checked_add(u64::from(entry.cfa_offset))
                .ok_or(UnwindError::CorruptCfaOffset)?;
            if let Some(caller) = frames.get(i + 1) {
                if caller.sp <= frame.sp {
                    return Err(UnwindError::CyclicOrTooDeepChain);
                }
                if caller.sp != cfa {
                    return Err(UnwindError::CorruptCfaOffset);
                }
            }
            ids[i] = entry.destructor_id;
            depth += 1;
        }

        let mut destructors_run = 0;
        for (i, &id) in ids[..depth].iter().enumerate() {
            if id == 0 {
                continue;
            }
            destructors_run += 1;
            if run_destructor(id) == DestructorResult::Panicked {
                return Ok(UnwindOutcome::AbortedDoublePanic {
                    unwound_frames: i + 1,
                    destructors_run,
                    panicking_destructor_id: id,
                });
            }
        }
        Ok(match boundary {
            Some(boundary_pc) => UnwindOutcome::StoppedAtProtectedBoundary {
                unwound_frames: depth,
                destructors_run,
                boundary_pc,
            },
            None => UnwindOutcome::StoppedAtRoot {
                unwound_frames: depth,
                destructors_run,
            },
        })
    }
}
