//! Single-write subset and 7-inner-sector tear crash-state builder over real block traces
//! (`STO.10 G1`, `fos-3uj6m.1`, plan §18.12), plus a non-ext4 small journaled control.
#![forbid(unsafe_code)]

use crate::device::{BLOCK_SIZE, FfsdError};
use crate::recovery_binding::{BlockTraceEvent, TraceEventKind};
use depotd::blake3_hex;
use std::collections::BTreeSet;

/// Physical sector size used for intra-block tear boundaries (512 B inside a 4 KiB block).
pub const SECTOR_SIZE: usize = 512;
/// Number of 512 B sectors per 4 KiB block.
pub const SECTORS_PER_BLOCK: usize = BLOCK_SIZE / SECTOR_SIZE;
/// Inner sector boundaries for a torn 4 KiB write: keep the first `1..=7` sectors.
pub const INNER_SECTOR_BOUNDARIES: usize = SECTORS_PER_BLOCK - 1;
/// Exhaustively enumerate all `2^m` subsets up to this many pending writes per flush group.
pub const EXHAUSTIVE_WRITE_LIMIT: usize = 12;
/// Default deterministic sample size when a flush group has more than `EXHAUSTIVE_WRITE_LIMIT` writes.
pub const DEFAULT_SAMPLE_SIZE: usize = 256;

/// One pending block write observed inside a flush group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWrite {
    pub seq: usize,
    pub lba: u64,
    pub block: [u8; BLOCK_SIZE],
}

/// Classification of one generated crash state inside a flush group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrashStateKind {
    /// Whole-block subset of the flush group's pending writes, applied in trace order.
    Subset {
        /// Bitmask for `m <= 64` (0 for sampled groups with `m > 64`).
        mask: u64,
        write_indices: Vec<usize>,
    },
    /// Torn single pending write keeping its first `1..=7` 512-byte sectors, either with
    /// none of the other pending writes present (`others_present = false`) or with all of
    /// the other pending writes present (`others_present = true`).
    TornSector {
        write_index: usize,
        lba: u64,
        sectors_kept: usize,
        others_present: bool,
    },
}

/// One materialized power-cut image state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashState {
    pub group_index: usize,
    pub kind: CrashStateKind,
    pub bytes: Vec<u8>,
    pub image_digest: String,
}

/// All subset and torn-sector crash states built for one flush group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlushGroupStates {
    pub group_index: usize,
    pub start_seq: usize,
    pub end_seq: usize,
    pub flush_seq: Option<usize>,
    pub pending_write_count: usize,
    pub sampled: bool,
    pub sample_seed: Option<u64>,
    pub sample_size: Option<usize>,
    pub subset_states: Vec<CrashState>,
    pub torn_states: Vec<CrashState>,
}

/// Complete crash-state matrix built from a recorded block trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceCrashStates {
    pub groups: Vec<FlushGroupStates>,
    pub total_subset_states: usize,
    pub total_torn_states: usize,
    pub any_sampled: bool,
    pub sample_seed: u64,
    pub sample_size: usize,
}

#[inline]
fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn apply_write(img: &mut [u8], w: &PendingWrite) -> Result<(), FfsdError> {
    let start = usize::try_from(w.lba)
        .ok()
        .and_then(|lba| lba.checked_mul(BLOCK_SIZE))
        .ok_or(FfsdError::OutOfBounds(w.lba))?;
    let end = start
        .checked_add(BLOCK_SIZE)
        .ok_or(FfsdError::OutOfBounds(w.lba))?;
    if end > img.len() {
        return Err(FfsdError::OutOfBounds(w.lba));
    }
    img[start..end].copy_from_slice(&w.block);
    Ok(())
}

fn apply_torn_write(
    img: &mut [u8],
    w: &PendingWrite,
    sectors_kept: usize,
) -> Result<(), FfsdError> {
    if !(1..=INNER_SECTOR_BOUNDARIES).contains(&sectors_kept) {
        return Err(FfsdError::Io(format!(
            "invalid torn sector boundary {sectors_kept} (expected 1..={INNER_SECTOR_BOUNDARIES})"
        )));
    }
    let start = usize::try_from(w.lba)
        .ok()
        .and_then(|lba| lba.checked_mul(BLOCK_SIZE))
        .ok_or(FfsdError::OutOfBounds(w.lba))?;
    let end = start
        .checked_add(BLOCK_SIZE)
        .ok_or(FfsdError::OutOfBounds(w.lba))?;
    if end > img.len() {
        return Err(FfsdError::OutOfBounds(w.lba));
    }
    let keep_bytes = sectors_kept * SECTOR_SIZE;
    img[start..start + keep_bytes].copy_from_slice(&w.block[..keep_bytes]);
    Ok(())
}

#[derive(Clone, Copy)]
struct GroupMeta {
    group_index: usize,
    start_seq: usize,
    end_seq: usize,
    flush_seq: Option<usize>,
}

fn build_group_states(
    meta: GroupMeta,
    base_durable: &[u8],
    pending: &[PendingWrite],
    sample_seed: u64,
    sample_size: usize,
) -> Result<FlushGroupStates, FfsdError> {
    let group_index = meta.group_index;
    let start_seq = meta.start_seq;
    let end_seq = meta.end_seq;
    let flush_seq = meta.flush_seq;
    let m = pending.len();
    let mut subset_states = Vec::new();
    let mut sampled = false;
    let mut group_seed = None;
    let mut group_sample_size = None;

    if m <= EXHAUSTIVE_WRITE_LIMIT {
        let total_masks = 1u64 << m;
        subset_states.reserve(total_masks as usize);
        for mask in 0..total_masks {
            let mut img = base_durable.to_vec();
            let mut indices = Vec::new();
            for (i, w) in pending.iter().enumerate() {
                if ((mask >> i) & 1) != 0 {
                    apply_write(&mut img, w)?;
                    indices.push(i);
                }
            }
            let digest = blake3_hex(&img);
            subset_states.push(CrashState {
                group_index,
                kind: CrashStateKind::Subset {
                    mask,
                    write_indices: indices,
                },
                bytes: img,
                image_digest: digest,
            });
        }
    } else {
        sampled = true;
        let target_n = sample_size.max(2);
        group_seed = Some(sample_seed);
        let mut chosen: BTreeSet<Vec<usize>> = BTreeSet::new();
        // Always include empty subset and full subset so every durable-replay state is reached!
        chosen.insert(Vec::new());
        chosen.insert((0..m).collect());
        let mut rng = sample_seed ^ ((group_index as u64).wrapping_mul(0xD1B5_4A32_D192_ED03));
        let mut attempts = 0usize;
        let max_attempts = target_n.saturating_mul(16).max(64);
        while chosen.len() < target_n && attempts < max_attempts {
            attempts += 1;
            let mut picked = Vec::new();
            let mut word = 0u64;
            for i in 0..m {
                if (i & 63) == 0 {
                    word = splitmix64_next(&mut rng);
                }
                if ((word >> (i & 63)) & 1) != 0 {
                    picked.push(i);
                }
            }
            chosen.insert(picked);
        }
        group_sample_size = Some(chosen.len());
        subset_states.reserve(chosen.len());
        for indices in chosen {
            let mut img = base_durable.to_vec();
            let mut mask = 0u64;
            for &i in &indices {
                apply_write(&mut img, &pending[i])?;
                if m <= 64 {
                    mask |= 1u64 << i;
                }
            }
            let digest = blake3_hex(&img);
            subset_states.push(CrashState {
                group_index,
                kind: CrashStateKind::Subset {
                    mask,
                    write_indices: indices,
                },
                bytes: img,
                image_digest: digest,
            });
        }
    }

    // Tear each pending write across all 7 inner 512-byte sector boundaries:
    // once with none of the other pending writes present, and once with all others present.
    let mut torn_states = Vec::with_capacity(m * INNER_SECTOR_BOUNDARIES * 2);
    for (i, w) in pending.iter().enumerate() {
        for others_present in [false, true] {
            let mut ctx_base = base_durable.to_vec();
            if others_present {
                for (j, other) in pending.iter().enumerate() {
                    if j != i {
                        apply_write(&mut ctx_base, other)?;
                    }
                }
            }
            for sectors in 1..=INNER_SECTOR_BOUNDARIES {
                let mut img = ctx_base.clone();
                apply_torn_write(&mut img, w, sectors)?;
                let digest = blake3_hex(&img);
                torn_states.push(CrashState {
                    group_index,
                    kind: CrashStateKind::TornSector {
                        write_index: i,
                        lba: w.lba,
                        sectors_kept: sectors,
                        others_present,
                    },
                    bytes: img,
                    image_digest: digest,
                });
            }
        }
    }

    Ok(FlushGroupStates {
        group_index,
        start_seq,
        end_seq,
        flush_seq,
        pending_write_count: m,
        sampled,
        sample_seed: group_seed,
        sample_size: group_sample_size,
        subset_states,
        torn_states,
    })
}

/// Build all power-cut subset states (exhaustive up to 12 pending writes per flush group;
/// deterministic seeded sample above) and 7-inner-sector torn-write states from a recorded trace.
pub fn build_crash_states_from_trace(
    base_image_bytes: &[u8],
    events: &[BlockTraceEvent],
    sample_seed: u64,
    sample_size: usize,
) -> Result<TraceCrashStates, FfsdError> {
    if base_image_bytes.is_empty() || !base_image_bytes.len().is_multiple_of(BLOCK_SIZE) {
        return Err(FfsdError::Io(format!(
            "base image length {} must be a positive multiple of {BLOCK_SIZE}",
            base_image_bytes.len()
        )));
    }

    let mut groups = Vec::new();
    let mut base_durable = base_image_bytes.to_vec();
    let mut pending: Vec<PendingWrite> = Vec::new();
    let mut group_start_seq: Option<usize> = None;
    let mut prev_seq: Option<usize> = None;

    for ev in events {
        if let Some(prev) = prev_seq
            && ev.seq <= prev
        {
            return Err(FfsdError::Io(format!(
                "non-monotonic trace event seq {} after {prev}",
                ev.seq
            )));
        }
        prev_seq = Some(ev.seq);
        match ev.kind {
            TraceEventKind::WriteBlock => {
                if ev.byte_len != BLOCK_SIZE {
                    return Err(FfsdError::Io(format!(
                        "write_block seq {} invalid byte_len {} (expected {BLOCK_SIZE})",
                        ev.seq, ev.byte_len
                    )));
                }
                let lba = ev
                    .lba
                    .ok_or_else(|| FfsdError::Io("write_block missing lba".into()))?;
                let post_vec = ev
                    .post_block_bytes
                    .as_ref()
                    .ok_or_else(|| FfsdError::Io("write_block missing post_block_bytes".into()))?;
                if post_vec.len() != BLOCK_SIZE {
                    return Err(FfsdError::Io(format!(
                        "write_block invalid length {}",
                        post_vec.len()
                    )));
                }
                let mut post = [0u8; BLOCK_SIZE];
                post.copy_from_slice(post_vec);
                if let Some(expected_digest) = ev.post_block_digest.as_deref() {
                    let observed_digest = blake3_hex(&post);
                    if observed_digest != expected_digest {
                        return Err(FfsdError::Io(format!(
                            "write_block seq {} post_block_digest mismatch: expected {expected_digest}, got {observed_digest}",
                            ev.seq
                        )));
                    }
                }
                if group_start_seq.is_none() {
                    group_start_seq = Some(ev.seq);
                }
                pending.push(PendingWrite {
                    seq: ev.seq,
                    lba,
                    block: post,
                });
            }
            TraceEventKind::Flush => {
                if ev.flushed_durably {
                    let g_idx = groups.len();
                    let start_seq = group_start_seq.unwrap_or(ev.seq);
                    let group = build_group_states(
                        GroupMeta {
                            group_index: g_idx,
                            start_seq,
                            end_seq: ev.seq,
                            flush_seq: Some(ev.seq),
                        },
                        &base_durable,
                        &pending,
                        sample_seed,
                        sample_size,
                    )?;
                    for w in &pending {
                        apply_write(&mut base_durable, w)?;
                    }
                    pending.clear();
                    group_start_seq = None;
                    groups.push(group);
                }
            }
        }
    }

    if !pending.is_empty() || groups.is_empty() {
        let g_idx = groups.len();
        let start_seq = group_start_seq.unwrap_or(0);
        let end_seq = pending.last().map_or(0, |w| w.seq);
        let group = build_group_states(
            GroupMeta {
                group_index: g_idx,
                start_seq,
                end_seq,
                flush_seq: None,
            },
            &base_durable,
            &pending,
            sample_seed,
            sample_size,
        )?;
        groups.push(group);
    }

    let total_subset_states = groups.iter().map(|g| g.subset_states.len()).sum();
    let total_torn_states = groups.iter().map(|g| g.torn_states.len()).sum();
    let any_sampled = groups.iter().any(|g| g.sampled);
    let effective_sample_size = if any_sampled {
        sample_size.max(2)
    } else {
        sample_size
    };

    Ok(TraceCrashStates {
        groups,
        total_subset_states,
        total_torn_states,
        any_sampled,
        sample_seed,
        sample_size: effective_sample_size,
    })
}

// ============================================================================
// Small non-ext4 journaled control (`fos-3uj6m.1` AC #4)
// ============================================================================

const TINY_HOME_LBA: u64 = 0;
const TINY_JDAT_LBA: u64 = 1;
const TINY_JCMT_LBA: u64 = 2;
const TINY_BLOCKS: usize = 4;
const TINY_MAX_VALUE_LEN: usize = BLOCK_SIZE - 64 - 20;

fn encode_home_block(seq: u64, value: &[u8]) -> [u8; BLOCK_SIZE] {
    assert!(
        value.len() <= TINY_MAX_VALUE_LEN,
        "tiny home payload {} exceeds max {TINY_MAX_VALUE_LEN}",
        value.len()
    );
    let mut blk = [0u8; BLOCK_SIZE];
    blk[0..8].copy_from_slice(b"TINYHOME");
    blk[8..16].copy_from_slice(&seq.to_le_bytes());
    blk[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    blk[20..20 + value.len()].copy_from_slice(value);
    // Whole-block BLAKE3 hex (64 ASCII bytes) anchored in sector 7 so ANY 1..=7 tear fails check!
    let digest = blake3_hex(&blk[..BLOCK_SIZE - 64]);
    let raw_hex = digest.strip_prefix("blake3:").unwrap_or(&digest).as_bytes();
    blk[BLOCK_SIZE - 64..BLOCK_SIZE].copy_from_slice(&raw_hex[..64]);
    blk
}

fn decode_home_block(blk: &[u8]) -> Option<(u64, Vec<u8>)> {
    if blk.len() != BLOCK_SIZE || &blk[0..8] != b"TINYHOME" {
        return None;
    }
    let expected = blake3_hex(&blk[..BLOCK_SIZE - 64]);
    let expected_hex = expected
        .strip_prefix("blake3:")
        .unwrap_or(&expected)
        .as_bytes();
    if blk[BLOCK_SIZE - 64..BLOCK_SIZE] != expected_hex[..64] {
        return None;
    }
    let seq = u64::from_le_bytes(blk[8..16].try_into().ok()?);
    let len = u32::from_le_bytes(blk[16..20].try_into().ok()?) as usize;
    if len > TINY_MAX_VALUE_LEN {
        return None;
    }
    Some((seq, blk[20..20 + len].to_vec()))
}

fn encode_jdat_block(seq: u64, value: &[u8]) -> [u8; BLOCK_SIZE] {
    assert!(
        value.len() <= TINY_MAX_VALUE_LEN,
        "tiny journal payload {} exceeds max {TINY_MAX_VALUE_LEN}",
        value.len()
    );
    let mut blk = [0u8; BLOCK_SIZE];
    blk[0..8].copy_from_slice(b"TINYJDAT");
    blk[8..16].copy_from_slice(&seq.to_le_bytes());
    blk[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    blk[20..20 + value.len()].copy_from_slice(value);
    blk
}

fn encode_jcmt_block(seq: u64, committed: bool, jdat_block: &[u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
    let mut blk = [0u8; BLOCK_SIZE];
    blk[0..8].copy_from_slice(b"TINYJCMT");
    blk[8..16].copy_from_slice(&seq.to_le_bytes());
    blk[16] = u8::from(committed);
    let data_dig = blake3_hex(jdat_block);
    let data_hex = data_dig
        .strip_prefix("blake3:")
        .unwrap_or(&data_dig)
        .as_bytes();
    blk[24..88].copy_from_slice(&data_hex[..64]);
    // Whole-block commit digest anchored in sector 7 so ANY torn commit sector 1..=7 is rejected!
    let cmt_dig = blake3_hex(&blk[..BLOCK_SIZE - 64]);
    let cmt_hex = cmt_dig
        .strip_prefix("blake3:")
        .unwrap_or(&cmt_dig)
        .as_bytes();
    blk[BLOCK_SIZE - 64..BLOCK_SIZE].copy_from_slice(&cmt_hex[..64]);
    blk
}

fn parse_committed_tiny_journal<'a>(jdat: &'a [u8], jcmt: &[u8]) -> Option<(u64, &'a [u8])> {
    if jdat.len() != BLOCK_SIZE || jcmt.len() != BLOCK_SIZE {
        return None;
    }
    if &jcmt[0..8] != b"TINYJCMT" || jcmt[16] != 1 || &jdat[0..8] != b"TINYJDAT" {
        return None;
    }
    let exp_cmt = blake3_hex(&jcmt[..BLOCK_SIZE - 64]);
    let exp_cmt_hex = exp_cmt
        .strip_prefix("blake3:")
        .unwrap_or(&exp_cmt)
        .as_bytes();
    if jcmt[BLOCK_SIZE - 64..BLOCK_SIZE] != exp_cmt_hex[..64] {
        return None;
    }
    let obs_data = blake3_hex(jdat);
    let obs_data_hex = obs_data
        .strip_prefix("blake3:")
        .unwrap_or(&obs_data)
        .as_bytes();
    if jcmt[24..88] != obs_data_hex[..64] {
        return None;
    }
    let jcmt_seq = u64::from_le_bytes(jcmt[8..16].try_into().ok()?);
    let jdat_seq = u64::from_le_bytes(jdat[8..16].try_into().ok()?);
    if jcmt_seq == 0 || jcmt_seq != jdat_seq {
        return None;
    }
    let jlen = u32::from_le_bytes(jdat[16..20].try_into().ok()?) as usize;
    if jlen > TINY_MAX_VALUE_LEN {
        return None;
    }
    Some((jdat_seq, &jdat[20..20 + jlen]))
}

/// Recover a copy of the small non-ext4 journaled image: replay a valid committed journal
/// block into the home block (never regressing a newer intact home block), then verify the
/// recovered home block checksum and value.
pub fn recover_tiny_journaled_copy(state_bytes: &[u8]) -> Result<(u64, Vec<u8>), String> {
    if state_bytes.len() != TINY_BLOCKS * BLOCK_SIZE {
        return Err("invalid tiny journaled image length".into());
    }
    let mut copy = state_bytes.to_vec();
    let existing_home = decode_home_block(&copy[0..BLOCK_SIZE]);
    let jdat = &state_bytes[BLOCK_SIZE..2 * BLOCK_SIZE];
    let jcmt = &state_bytes[2 * BLOCK_SIZE..3 * BLOCK_SIZE];

    if let Some((jseq, jval)) = parse_committed_tiny_journal(jdat, jcmt)
        && existing_home.as_ref().is_none_or(|(hseq, _)| jseq >= *hseq)
    {
        let replayed_home = encode_home_block(jseq, jval);
        copy[0..BLOCK_SIZE].copy_from_slice(&replayed_home);
    }

    decode_home_block(&copy[0..BLOCK_SIZE])
        .ok_or_else(|| "corrupt or torn home block after journal recovery".into())
}

/// Result of running the small non-ext4 journaled control through the exact same state builder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TinyJournalControlReport {
    pub flush_removed: bool,
    pub subset_states_checked: usize,
    pub torn_states_checked: usize,
    pub failed_subset_states: usize,
    pub failed_torn_states: usize,
}

/// Run the small non-ext4 journaled control:
/// - `remove_commit_flush = false`: proper 4-flush write-ahead protocol passes EVERY subset & torn state.
/// - `remove_commit_flush = true`: removing the flush between journal commit and home overwrite fails
///   because a crash can tear the home block while the journal commit is absent!
pub fn run_tiny_journaled_control(
    remove_commit_flush: bool,
) -> Result<TinyJournalControlReport, FfsdError> {
    let mut base = vec![0u8; TINY_BLOCKS * BLOCK_SIZE];
    let old_val = b"OLD-VALUE-V1";
    let new_val = b"NEW-VALUE-V2-UPDATED";
    let home_v1 = encode_home_block(1, old_val);
    base[0..BLOCK_SIZE].copy_from_slice(&home_v1);
    let zero_blk = [0u8; BLOCK_SIZE];
    let empty_cmt = encode_jcmt_block(0, false, &zero_blk);
    base[2 * BLOCK_SIZE..3 * BLOCK_SIZE].copy_from_slice(&empty_cmt);

    let jdat_v2 = encode_jdat_block(2, new_val);
    let jcmt_v2 = encode_jcmt_block(2, true, &jdat_v2);
    let home_v2 = encode_home_block(2, new_val);
    let jcmt_clear = encode_jcmt_block(2, false, &jdat_v2);

    let make_write = |seq: usize, lba: u64, blk: [u8; BLOCK_SIZE]| BlockTraceEvent {
        seq,
        kind: TraceEventKind::WriteBlock,
        lba: Some(lba),
        byte_len: BLOCK_SIZE,
        pre_block_digest: None,
        post_block_digest: Some(blake3_hex(&blk)),
        post_block_bytes: Some(blk.to_vec()),
        flushed_durably: false,
        sync_debt: 1,
        op_id: "tx-2".into(),
        client_id: "ctrl".into(),
        op_name: "write".into(),
        mount_gen: 1,
        owner_pid: 1,
        block_owner_device_id: "tiny-jrnl-control".into(),
        durable_prefix_digest: String::new(),
    };
    let make_flush = |seq: usize| BlockTraceEvent {
        seq,
        kind: TraceEventKind::Flush,
        lba: None,
        byte_len: 0,
        pre_block_digest: None,
        post_block_digest: None,
        post_block_bytes: None,
        flushed_durably: true,
        sync_debt: 0,
        op_id: "tx-2".into(),
        client_id: "ctrl".into(),
        op_name: "fsync".into(),
        mount_gen: 1,
        owner_pid: 1,
        block_owner_device_id: "tiny-jrnl-control".into(),
        durable_prefix_digest: String::new(),
    };

    let mut events = Vec::new();
    let mut seq = 0usize;
    // Step 1: Write journal payload + flush.
    seq += 1;
    events.push(make_write(seq, TINY_JDAT_LBA, jdat_v2));
    seq += 1;
    events.push(make_flush(seq));
    // Step 2: Write journal commit (+ flush unless mutated!).
    seq += 1;
    events.push(make_write(seq, TINY_JCMT_LBA, jcmt_v2));
    if !remove_commit_flush {
        seq += 1;
        events.push(make_flush(seq));
    }
    // Step 3: Overwrite home block + flush.
    seq += 1;
    events.push(make_write(seq, TINY_HOME_LBA, home_v2));
    seq += 1;
    events.push(make_flush(seq));
    // Step 4: Clear journal commit + flush.
    seq += 1;
    events.push(make_write(seq, TINY_JCMT_LBA, jcmt_clear));
    seq += 1;
    events.push(make_flush(seq));

    let matrix = build_crash_states_from_trace(&base, &events, 0x5701_0001, DEFAULT_SAMPLE_SIZE)?;
    let mut failed_subset_states = 0usize;
    let mut failed_torn_states = 0usize;

    let valid_outcome = |res: Result<(u64, Vec<u8>), String>| -> bool {
        matches!(res, Ok((1, ref v)) if v == old_val)
            || matches!(res, Ok((2, ref v)) if v == new_val)
    };

    for g in &matrix.groups {
        for s in &g.subset_states {
            if !valid_outcome(recover_tiny_journaled_copy(&s.bytes)) {
                failed_subset_states += 1;
            }
        }
        for t in &g.torn_states {
            if !valid_outcome(recover_tiny_journaled_copy(&t.bytes)) {
                failed_torn_states += 1;
            }
        }
    }

    Ok(TinyJournalControlReport {
        flush_removed: remove_commit_flush,
        subset_states_checked: matrix.total_subset_states,
        torn_states_checked: matrix.total_torn_states,
        failed_subset_states,
        failed_torn_states,
    })
}
