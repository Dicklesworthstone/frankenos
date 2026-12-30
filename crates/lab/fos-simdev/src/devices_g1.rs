//! `LAB.03` G1 (`fos-mmz`, `fos-uwx`, `fos-pci`, plan §§29.2, 11.11):
//! Deterministic storage crash/tear/reorder/lost-completion/bit-flip/disappearance
//! and network reorder/drop/duplicate/corrupt/delayed-IRQ/link-flap replay models,
//! with canonical text fault-plan round-tripping and independent durable-prefix /
//! peer-observation oracles.
//!
//! All observations emitted here are strictly `Simulated` (Doctrine C4 & C5).
#![forbid(unsafe_code)]

use crate::sha256::sha256_hex;
use std::collections::BTreeMap;

const FRAME_HEADER_LEN: usize = 28;
const FRAME_MAGIC: [u8; 4] = *b"FOSB";

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageScenarioPlan {
    pub schema: u32,
    pub seed: u64,
    pub sector_count: usize,
    pub block_size: usize,
    pub tear_last_unflushed_at: Option<usize>,
    pub reorder_unflushed_writes: bool,
    pub drop_next_flush_completion: bool,
    pub bit_flip: Option<(usize, usize, u8)>,
    pub disappear_after_writes: Option<usize>,
    pub seed_bad_recovery: bool,
}

impl StorageScenarioPlan {
    pub fn default_g1() -> Self {
        Self {
            schema: 1,
            seed: 0x004C_4142_3301,
            sector_count: 4,
            block_size: 128,
            tear_last_unflushed_at: Some(40),
            reorder_unflushed_writes: true,
            drop_next_flush_completion: true,
            bit_flip: Some((0, 32, 0x01)),
            disappear_after_writes: None,
            seed_bad_recovery: false,
        }
    }

    pub fn to_canonical_text(&self) -> String {
        let tear = match self.tear_last_unflushed_at {
            Some(v) => v.to_string(),
            None => "none".to_string(),
        };
        let flip = match self.bit_flip {
            Some((lba, off, mask)) => format!("{lba},{off},{mask}"),
            None => "none".to_string(),
        };
        let dis = match self.disappear_after_writes {
            Some(v) => v.to_string(),
            None => "none".to_string(),
        };
        format!(
            "kind=storage-g1\nschema={}\nseed={}\nsector_count={}\nblock_size={}\ntear_last_unflushed_at={}\nreorder_unflushed_writes={}\ndrop_next_flush_completion={}\nbit_flip={}\ndisappear_after_writes={}\nseed_bad_recovery={}\n",
            self.schema,
            self.seed,
            self.sector_count,
            self.block_size,
            tear,
            self.reorder_unflushed_writes,
            self.drop_next_flush_completion,
            flip,
            dis,
            self.seed_bad_recovery,
        )
    }

    pub fn from_canonical_text(text: &str) -> Result<Self, String> {
        let mut kv = BTreeMap::new();
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("line {}: expected key=value", idx + 1))?;
            if kv.insert(k.to_string(), v.to_string()).is_some() {
                return Err(format!("line {}: duplicate key `{k}`", idx + 1));
            }
            if !matches!(
                k,
                "kind"
                    | "schema"
                    | "seed"
                    | "sector_count"
                    | "block_size"
                    | "tear_last_unflushed_at"
                    | "reorder_unflushed_writes"
                    | "drop_next_flush_completion"
                    | "bit_flip"
                    | "disappear_after_writes"
                    | "seed_bad_recovery"
            ) {
                return Err(format!("line {}: unknown key `{k}`", idx + 1));
            }
        }
        if kv.get("kind").map(String::as_str) != Some("storage-g1") {
            return Err("expected kind=storage-g1".to_string());
        }
        let get = |k: &str| -> Result<&str, String> {
            kv.get(k)
                .map(String::as_str)
                .ok_or_else(|| format!("missing key `{k}`"))
        };
        let schema: u32 = get("schema")?
            .parse()
            .map_err(|_| "invalid schema".to_string())?;
        if schema != 1 {
            return Err(format!("unsupported schema {schema}"));
        }
        let seed: u64 = get("seed")?
            .parse()
            .map_err(|_| "invalid seed".to_string())?;
        let sector_count: usize = get("sector_count")?
            .parse()
            .map_err(|_| "invalid sector_count".to_string())?;
        let block_size: usize = get("block_size")?
            .parse()
            .map_err(|_| "invalid block_size".to_string())?;
        if !(3..=4096).contains(&sector_count) || !(64..=65536).contains(&block_size) {
            return Err(
                "sector_count must be in 3..=4096 and block_size in 64..=65536".to_string(),
            );
        }
        let tear_last_unflushed_at = match get("tear_last_unflushed_at")? {
            "none" => None,
            s => Some(
                s.parse()
                    .map_err(|_| "invalid tear_last_unflushed_at".to_string())?,
            ),
        };
        let reorder_unflushed_writes: bool = get("reorder_unflushed_writes")?
            .parse()
            .map_err(|_| "invalid reorder_unflushed_writes".to_string())?;
        let drop_next_flush_completion: bool = get("drop_next_flush_completion")?
            .parse()
            .map_err(|_| "invalid drop_next_flush_completion".to_string())?;
        let bit_flip = match get("bit_flip")? {
            "none" => None,
            s => {
                let parts: Vec<&str> = s.split(',').collect();
                if parts.len() != 3 {
                    return Err("bit_flip must be lba,off,mask or none".to_string());
                }
                Some((
                    parts[0].parse().map_err(|_| "invalid bit_flip lba")?,
                    parts[1].parse().map_err(|_| "invalid bit_flip off")?,
                    parts[2].parse().map_err(|_| "invalid bit_flip mask")?,
                ))
            }
        };
        let disappear_after_writes = match get("disappear_after_writes")? {
            "none" => None,
            s => Some(
                s.parse()
                    .map_err(|_| "invalid disappear_after_writes".to_string())?,
            ),
        };
        let seed_bad_recovery: bool = get("seed_bad_recovery")?
            .parse()
            .map_err(|_| "invalid seed_bad_recovery".to_string())?;

        Ok(Self {
            schema,
            seed,
            sector_count,
            block_size,
            tear_last_unflushed_at,
            reorder_unflushed_writes,
            drop_next_flush_completion,
            bit_flip,
            disappear_after_writes,
            seed_bad_recovery,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageScenarioReport {
    pub status: &'static str,
    pub plan_sha256: String,
    pub trace_sha256: String,
    pub recovered_sha256: String,
    pub expected_durable_sha256: String,
    pub committed_epoch: u64,
    pub device_disappeared: bool,
    pub torn_lbas: Vec<usize>,
    pub raw_corrupted_lbas: Vec<usize>,
    pub dropped_write_completions: Vec<u64>,
    pub dropped_flush_epochs: Vec<u64>,
    pub oracle_match: bool,
    pub first_mismatch: Option<String>,
    pub events: Vec<String>,
}

fn encode_frame(block_size: usize, epoch: u64, seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(block_size);
    buf.extend_from_slice(&FRAME_MAGIC);
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    let mut crc_in = Vec::with_capacity(16 + payload.len());
    crc_in.extend_from_slice(&epoch.to_le_bytes());
    crc_in.extend_from_slice(&seq.to_le_bytes());
    crc_in.extend_from_slice(payload);
    let crc = fnv1a64(&crc_in);
    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn decode_frame(raw: &[u8]) -> Option<(u64, u64, &[u8])> {
    if raw.len() < FRAME_HEADER_LEN || raw[..4] != FRAME_MAGIC {
        return None;
    }
    let epoch = u64::from_le_bytes(raw[4..12].try_into().ok()?);
    let seq = u64::from_le_bytes(raw[12..20].try_into().ok()?);
    let stored = u64::from_le_bytes(raw[20..28].try_into().ok()?);
    let payload = &raw[FRAME_HEADER_LEN..];
    let mut crc_in = Vec::with_capacity(16 + payload.len());
    crc_in.extend_from_slice(&epoch.to_le_bytes());
    crc_in.extend_from_slice(&seq.to_le_bytes());
    crc_in.extend_from_slice(payload);
    if fnv1a64(&crc_in) != stored {
        return None;
    }
    Some((epoch, seq, payload))
}

fn digest_block_map(map: &BTreeMap<usize, Vec<u8>>) -> String {
    let mut raw = Vec::new();
    for (&lba, bytes) in map {
        raw.extend_from_slice(&(lba as u64).to_le_bytes());
        raw.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        raw.extend_from_slice(bytes);
    }
    sha256_hex(&raw)
}

pub fn run_storage_scenario(plan: &StorageScenarioPlan) -> Result<StorageScenarioReport, String> {
    if !(3..=4096).contains(&plan.sector_count) || !(64..=65536).contains(&plan.block_size) {
        return Err("invalid storage geometry".to_string());
    }
    if let Some(split) = plan.tear_last_unflushed_at
        && (split == 0 || split >= plan.block_size)
    {
        return Err("tear_last_unflushed_at must be strictly inside (0, block_size)".to_string());
    }
    if let Some((lba, off, mask)) = plan.bit_flip
        && (lba >= plan.sector_count || off >= plan.block_size || mask == 0)
    {
        return Err("bit_flip must target an in-bounds byte with non-zero mask".to_string());
    }
    let canonical = plan.to_canonical_text();
    let plan_sha256 = sha256_hex(canonical.as_bytes());
    let cap = plan.block_size - FRAME_HEADER_LEN;
    let empty = vec![0u8; plan.block_size];
    let mut media = vec![empty.clone(); plan.sector_count];
    let mut last_flushed_media = vec![empty; plan.sector_count];
    let mut staged: Vec<(u64, u64, usize, Vec<u8>)> = Vec::new();
    let mut oracle_pending: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut oracle_durable: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

    let mut events = vec![format!(
        "storage:start:seed={}:sectors={}:block_size={}",
        plan.seed, plan.sector_count, plan.block_size
    )];
    let mut next_seq: u64 = 1;
    let mut committed_epoch: u64 = 0;
    let mut total_writes: usize = 0;
    let mut disappeared = false;
    let mut dropped_write_completions = Vec::new();
    let mut dropped_flush_epochs = Vec::new();

    let b0_v1 = vec![0x11u8; cap];
    let b1_v1 = vec![0x22u8; cap];
    let b1_v2 = vec![0xAAu8; cap];
    let b2_v2 = vec![0xBBu8; cap];

    let try_write = |lba: usize,
                     payload: &[u8],
                     stage_oracle: bool,
                     committed_epoch: u64,
                     disappeared: &mut bool,
                     total_writes: &mut usize,
                     next_seq: &mut u64,
                     events: &mut Vec<String>,
                     staged: &mut Vec<(u64, u64, usize, Vec<u8>)>,
                     oracle_pending: &mut BTreeMap<usize, Vec<u8>>|
     -> bool {
        if *disappeared {
            events.push(format!("storage:refused:DeviceDisappeared:lba={lba}"));
            return false;
        }
        if let Some(limit) = plan.disappear_after_writes
            && *total_writes >= limit
        {
            *disappeared = true;
            events.push(format!("storage:fault:DeviceDisappeared:lba={lba}"));
            return false;
        }
        let seq = *next_seq;
        *next_seq += 1;
        let epoch = committed_epoch + 1;
        let frame = encode_frame(plan.block_size, epoch, seq, payload);
        staged.push((seq, epoch, lba, frame));
        if stage_oracle {
            oracle_pending.insert(lba, payload.to_vec());
        }
        *total_writes += 1;
        events.push(format!("storage:stage:seq={seq}:epoch={epoch}:lba={lba}"));
        true
    };

    // Epoch 1: durable prefix (LBAs 0 & 1).
    let w0_ok = try_write(
        0,
        &b0_v1,
        true,
        committed_epoch,
        &mut disappeared,
        &mut total_writes,
        &mut next_seq,
        &mut events,
        &mut staged,
        &mut oracle_pending,
    );
    let w1_ok = try_write(
        1,
        &b1_v1,
        true,
        committed_epoch,
        &mut disappeared,
        &mut total_writes,
        &mut next_seq,
        &mut events,
        &mut staged,
        &mut oracle_pending,
    );

    if !disappeared && w0_ok && w1_ok {
        for (_, _, lba, frame) in staged.drain(..) {
            media[lba] = frame;
        }
        last_flushed_media = media.clone();
        committed_epoch = 1;
        for (lba, data) in std::mem::take(&mut oracle_pending) {
            oracle_durable.insert(lba, data);
        }
        events.push("storage:flush:committed:epoch=1".to_string());
    } else if disappeared {
        events.push("storage:flush:refused:DeviceDisappeared".to_string());
    }

    // Epoch 2: unflushed writes that undergo lost flush completion, reordering, and tear on power cut.
    if !disappeared {
        try_write(
            1,
            &b1_v2,
            false,
            committed_epoch,
            &mut disappeared,
            &mut total_writes,
            &mut next_seq,
            &mut events,
            &mut staged,
            &mut oracle_pending,
        );
        try_write(
            2,
            &b2_v2,
            false,
            committed_epoch,
            &mut disappeared,
            &mut total_writes,
            &mut next_seq,
            &mut events,
            &mut staged,
            &mut oracle_pending,
        );
        if disappeared {
            events.push("storage:flush:refused:DeviceDisappeared".to_string());
        } else if plan.drop_next_flush_completion {
            let attempted = committed_epoch + 1;
            dropped_flush_epochs.push(attempted);
            events.push(format!("storage:flush:completion_lost:epoch={attempted}"));
        }
    }

    // Power loss injection.
    let mut torn_lbas = Vec::new();
    if let Some((seq, _epoch, lba, frame)) = staged.pop() {
        dropped_write_completions.push(seq);
        if let Some(split) = plan.tear_last_unflushed_at {
            let cut = split.min(plan.block_size);
            let mut torn = media[lba].clone();
            torn[..cut].copy_from_slice(&frame[..cut]);
            media[lba] = torn;
            torn_lbas.push(lba);
            events.push(format!(
                "storage:power_loss:torn:seq={seq}:lba={lba}:cut={cut}"
            ));
        }
    }
    if plan.reorder_unflushed_writes
        && let Some((seq, epoch, lba, frame)) = staged.pop()
    {
        dropped_write_completions.push(seq);
        media[lba] = frame;
        events.push(format!(
            "storage:power_loss:reordered_uncommitted:seq={seq}:epoch={epoch}:lba={lba}"
        ));
    }
    for (seq, _, _, _) in staged.drain(..) {
        dropped_write_completions.push(seq);
    }
    if let Some((lba, off, mask)) = plan.bit_flip
        && lba < plan.sector_count
        && off < plan.block_size
    {
        media[lba][off] ^= mask;
        if !torn_lbas.contains(&lba) {
            torn_lbas.push(lba);
        }
        events.push(format!(
            "storage:power_loss:bit_flip:lba={lba}:off={off}:mask={mask}"
        ));
    }

    // Raw verified scan before recovery.
    let mut raw_corrupted_lbas = Vec::new();
    for (lba, raw) in media.iter().enumerate() {
        if raw.iter().any(|&b| b != 0) && decode_frame(raw).is_none() {
            raw_corrupted_lbas.push(lba);
            events.push(format!("storage:raw_scan:CorruptedBlockChecksum:lba={lba}"));
        }
    }

    // Recovery to durable prefix.
    let mut recovered: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    for lba in 0..plan.sector_count {
        if let Some((epoch, _, payload)) = decode_frame(&media[lba])
            && epoch <= committed_epoch
        {
            recovered.insert(lba, payload.to_vec());
        } else if let Some((epoch, _, payload)) = decode_frame(&last_flushed_media[lba])
            && epoch <= committed_epoch
        {
            recovered.insert(lba, payload.to_vec());
        }
    }
    if plan.seed_bad_recovery {
        recovered.insert(2, b2_v2);
        events.push("storage:seeded_fault:exposed_uncommitted_lba=2".to_string());
    }

    // Independent durable-prefix comparison.
    let mut first_mismatch = None;
    if recovered.len() != oracle_durable.len() {
        first_mismatch = Some(format!(
            "durable_prefix_length_mismatch:expected={},observed={}",
            oracle_durable.len(),
            recovered.len()
        ));
    } else {
        for (&lba, expected) in &oracle_durable {
            match recovered.get(&lba) {
                Some(obs) if obs == expected => {}
                Some(_) => {
                    first_mismatch = Some(format!("durable_prefix_payload_mismatch:lba={lba}"));
                    break;
                }
                None => {
                    first_mismatch = Some(format!("durable_prefix_missing_block:lba={lba}"));
                    break;
                }
            }
        }
    }

    let oracle_match = first_mismatch.is_none();
    events.push(format!(
        "storage:recover:oracle_match={oracle_match}:blocks={}",
        recovered.len()
    ));

    let recovered_sha256 = digest_block_map(&recovered);
    let expected_durable_sha256 = digest_block_map(&oracle_durable);
    let trace_sha256 = sha256_hex(events.join("\n").as_bytes());
    let status = if oracle_match && !disappeared {
        "passed"
    } else {
        "faulted"
    };

    Ok(StorageScenarioReport {
        status,
        plan_sha256,
        trace_sha256,
        recovered_sha256,
        expected_durable_sha256,
        committed_epoch,
        device_disappeared: disappeared,
        torn_lbas,
        raw_corrupted_lbas,
        dropped_write_completions,
        dropped_flush_epochs,
        oracle_match,
        first_mismatch,
        events,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetScenarioPlan {
    pub schema: u32,
    pub seed: u64,
    pub drop_seq: Option<u64>,
    pub duplicate_seq: Option<u64>,
    pub reorder_pair: Option<(u64, u64)>,
    pub corrupt_seq: Option<(u64, usize, u8)>,
    pub delay_irq_for_seq: Option<(u64, u64)>,
    pub link_flap_window: Option<(u64, u64)>,
    pub perturb_swap: bool,
}

impl NetScenarioPlan {
    pub fn default_g1() -> Self {
        Self {
            schema: 1,
            seed: 0x5EED_1031,
            drop_seq: Some(3),
            duplicate_seq: Some(4),
            reorder_pair: Some((1, 2)),
            corrupt_seq: Some((5, 0, 0xFF)),
            delay_irq_for_seq: Some((2, 6)),
            link_flap_window: Some((20, 25)),
            perturb_swap: false,
        }
    }

    pub fn to_canonical_text(&self) -> String {
        let opt_u64 = |v: Option<u64>| match v {
            Some(x) => x.to_string(),
            None => "none".to_string(),
        };
        let opt_pair = |v: Option<(u64, u64)>| match v {
            Some((a, b)) => format!("{a},{b}"),
            None => "none".to_string(),
        };
        let corrupt = match self.corrupt_seq {
            Some((s, o, m)) => format!("{s},{o},{m}"),
            None => "none".to_string(),
        };
        format!(
            "kind=net-g1\nschema={}\nseed={}\ndrop_seq={}\nduplicate_seq={}\nreorder_pair={}\ncorrupt_seq={}\ndelay_irq_for_seq={}\nlink_flap_window={}\nperturb_swap={}\n",
            self.schema,
            self.seed,
            opt_u64(self.drop_seq),
            opt_u64(self.duplicate_seq),
            opt_pair(self.reorder_pair),
            corrupt,
            opt_pair(self.delay_irq_for_seq),
            opt_pair(self.link_flap_window),
            self.perturb_swap,
        )
    }

    pub fn from_canonical_text(text: &str) -> Result<Self, String> {
        let mut kv = BTreeMap::new();
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("line {}: expected key=value", idx + 1))?;
            if kv.insert(k.to_string(), v.to_string()).is_some() {
                return Err(format!("line {}: duplicate key `{k}`", idx + 1));
            }
            if !matches!(
                k,
                "kind"
                    | "schema"
                    | "seed"
                    | "drop_seq"
                    | "duplicate_seq"
                    | "reorder_pair"
                    | "corrupt_seq"
                    | "delay_irq_for_seq"
                    | "link_flap_window"
                    | "perturb_swap"
            ) {
                return Err(format!("line {}: unknown key `{k}`", idx + 1));
            }
        }
        if kv.get("kind").map(String::as_str) != Some("net-g1") {
            return Err("expected kind=net-g1".to_string());
        }
        let get = |k: &str| -> Result<&str, String> {
            kv.get(k)
                .map(String::as_str)
                .ok_or_else(|| format!("missing key `{k}`"))
        };
        let schema: u32 = get("schema")?.parse().map_err(|_| "invalid schema")?;
        if schema != 1 {
            return Err(format!("unsupported schema {schema}"));
        }
        let seed: u64 = get("seed")?.parse().map_err(|_| "invalid seed")?;
        let parse_opt_u64 = |k: &str| -> Result<Option<u64>, String> {
            match get(k)? {
                "none" => Ok(None),
                s => Ok(Some(s.parse().map_err(|_| format!("invalid {k}"))?)),
            }
        };
        let parse_opt_pair = |k: &str| -> Result<Option<(u64, u64)>, String> {
            match get(k)? {
                "none" => Ok(None),
                s => {
                    let (a, b) = s
                        .split_once(',')
                        .ok_or_else(|| format!("invalid pair for {k}"))?;
                    Ok(Some((
                        a.parse().map_err(|_| format!("invalid first in {k}"))?,
                        b.parse().map_err(|_| format!("invalid second in {k}"))?,
                    )))
                }
            }
        };
        let corrupt_seq = match get("corrupt_seq")? {
            "none" => None,
            s => {
                let p: Vec<&str> = s.split(',').collect();
                if p.len() != 3 {
                    return Err("corrupt_seq must be seq,off,mask or none".to_string());
                }
                Some((
                    p[0].parse().map_err(|_| "invalid corrupt seq")?,
                    p[1].parse().map_err(|_| "invalid corrupt off")?,
                    p[2].parse().map_err(|_| "invalid corrupt mask")?,
                ))
            }
        };
        let perturb_swap: bool = get("perturb_swap")?
            .parse()
            .map_err(|_| "invalid perturb_swap")?;
        Ok(Self {
            schema,
            seed,
            drop_seq: parse_opt_u64("drop_seq")?,
            duplicate_seq: parse_opt_u64("duplicate_seq")?,
            reorder_pair: parse_opt_pair("reorder_pair")?,
            corrupt_seq,
            delay_irq_for_seq: parse_opt_pair("delay_irq_for_seq")?,
            link_flap_window: parse_opt_pair("link_flap_window")?,
            perturb_swap,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetObservationRow {
    pub delivery_order: usize,
    pub seq: u64,
    pub deliver_tick: u64,
    pub irq_tick: u64,
    pub accepted: bool,
    pub payload_crc: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetScenarioReport {
    pub status: &'static str,
    pub plan_sha256: String,
    pub observations_sha256: String,
    pub delivery_order_seqs: Vec<u64>,
    pub flap_refused_seqs: Vec<u64>,
    pub wire_reordered: bool,
    pub irq_delay_shifted_order: bool,
    pub observations: Vec<NetObservationRow>,
}

pub fn run_net_scenario(plan: &NetScenarioPlan) -> Result<NetScenarioReport, String> {
    if plan.schema != 1 {
        return Err(format!("unsupported net schema {}", plan.schema));
    }
    let packets: &[(u64, u64, &[u8])] = &[
        (1, 10, b"pkt-one"),
        (2, 10, b"pkt-two"),
        (3, 11, b"pkt-dropped"),
        (4, 12, b"pkt-dup"),
        (5, 13, b"pkt-corrupt"),
        (6, 22, b"during-flap"),
    ];
    let packet_len = |seq: u64| -> Option<usize> {
        packets
            .iter()
            .find(|&&(s, _, _)| s == seq)
            .map(|&(_, _, body)| body.len())
    };
    if let Some((down, up)) = plan.link_flap_window
        && down >= up
    {
        return Err(format!(
            "invalid link_flap_window ({down},{up}): start must be < end"
        ));
    }
    if let Some(seq) = plan.drop_seq
        && packet_len(seq).is_none()
    {
        return Err(format!("unknown drop_seq {seq}"));
    }
    if let Some(seq) = plan.duplicate_seq
        && packet_len(seq).is_none()
    {
        return Err(format!("unknown duplicate_seq {seq}"));
    }
    if let Some((first, second)) = plan.reorder_pair
        && (first == second || packet_len(first).is_none() || packet_len(second).is_none())
    {
        return Err(format!(
            "invalid reorder_pair ({first},{second}): requires two distinct scenario packets"
        ));
    }
    if let Some((cseq, off, mask)) = plan.corrupt_seq {
        let Some(len) = packet_len(cseq) else {
            return Err(format!("unknown corrupt_seq {cseq}"));
        };
        if off >= len || mask == 0 {
            return Err(format!(
                "invalid corrupt_seq ({cseq},{off},{mask}): offset must be < {len} and mask non-zero"
            ));
        }
    }
    if let Some((dseq, _)) = plan.delay_irq_for_seq
        && packet_len(dseq).is_none()
    {
        return Err(format!("unknown delay_irq_for_seq {dseq}"));
    }
    let canonical = plan.to_canonical_text();
    let plan_sha256 = sha256_hex(canonical.as_bytes());

    let mut in_flight: Vec<(u64, u64, u64, Vec<u8>, u64)> = Vec::new();
    let mut flap_refused_seqs = Vec::new();

    for &(seq, sent_tick, body) in packets {
        if let Some((down, up)) = plan.link_flap_window
            && sent_tick >= down
            && sent_tick < up
        {
            flap_refused_seqs.push(seq);
            continue;
        }
        if plan.drop_seq == Some(seq) {
            continue;
        }
        let checksum = fnv1a64(body);
        let mut payload = body.to_vec();
        if let Some((cseq, off, mask)) = plan.corrupt_seq
            && cseq == seq
            && off < payload.len()
        {
            payload[off] ^= mask;
        }
        let mut deliver_tick = sent_tick.saturating_add(1);
        let irq_delay = match plan.delay_irq_for_seq {
            Some((dseq, extra)) if dseq == seq => extra,
            _ => 0,
        };
        if let Some((first, second)) = plan.reorder_pair {
            if seq == first {
                deliver_tick = sent_tick.saturating_add(4);
            } else if seq == second {
                deliver_tick = sent_tick.saturating_add(1);
                let mut dup_offset = 0u64;
                for (f_dt, f_it, f_seq, _, _) in &mut in_flight {
                    if *f_seq == first && *f_dt <= deliver_tick {
                        let f_delta = f_it.saturating_sub(*f_dt);
                        *f_dt = deliver_tick.saturating_add(2).saturating_add(dup_offset);
                        *f_it = f_dt.saturating_add(f_delta);
                        dup_offset = dup_offset.saturating_add(1);
                    }
                }
            }
        }
        let irq_tick = deliver_tick.saturating_add(irq_delay);
        in_flight.push((deliver_tick, irq_tick, seq, payload.clone(), checksum));
        if plan.duplicate_seq == Some(seq) {
            in_flight.push((
                deliver_tick.saturating_add(1),
                irq_tick.saturating_add(1),
                seq,
                payload,
                checksum,
            ));
        }
    }

    in_flight.sort_by_key(|(dt, it, seq, _, _)| (*it, *dt, *seq));
    let mut observations: Vec<NetObservationRow> = in_flight
        .into_iter()
        .enumerate()
        .map(
            |(order, (deliver_tick, irq_tick, seq, payload, expected_crc))| {
                let actual_crc = fnv1a64(&payload);
                NetObservationRow {
                    delivery_order: order,
                    seq,
                    deliver_tick,
                    irq_tick,
                    accepted: actual_crc == expected_crc,
                    payload_crc: actual_crc,
                }
            },
        )
        .collect();

    let format_obs = |rows: &[NetObservationRow]| -> Vec<String> {
        rows.iter()
            .map(|o| {
                format!(
                    "{}:{}:{}:{}:{}:{:016x}",
                    o.delivery_order, o.seq, o.deliver_tick, o.irq_tick, o.accepted, o.payload_crc
                )
            })
            .collect()
    };

    if plan.perturb_swap && observations.len() >= 2 {
        observations.swap(0, 1);
    }

    let delivery_order_seqs: Vec<u64> = observations.iter().map(|o| o.seq).collect();
    let (wire_reordered, irq_delay_shifted_order) =
        if let Some((first, second)) = plan.reorder_pair {
            match (
                observations.iter().find(|o| o.seq == first),
                observations.iter().find(|o| o.seq == second),
            ) {
                (Some(a), Some(b)) => (b.deliver_tick < a.deliver_tick, b.irq_tick > a.irq_tick),
                _ => (false, false),
            }
        } else {
            (false, false)
        };

    // Independent delivery-order, multiplicity, and checksum oracle (no self-comparison).
    let order_monotonic = observations.iter().enumerate().all(|(idx, row)| {
        row.delivery_order == idx
            && (idx == 0
                || (observations[idx - 1].irq_tick,
                    observations[idx - 1].deliver_tick,
                    observations[idx - 1].seq)
                    <= (row.irq_tick, row.deliver_tick, row.seq))
    });
    let packets_accounted = packets.iter().all(|&(seq, sent_tick, body)| {
        let flapped = plan
            .link_flap_window
            .is_some_and(|(down, up)| sent_tick >= down && sent_tick < up);
        let dropped = plan.drop_seq == Some(seq);
        let expected_count = if flapped || dropped {
            0
        } else if plan.duplicate_seq == Some(seq) {
            2
        } else {
            1
        };
        let matching: Vec<&NetObservationRow> =
            observations.iter().filter(|o| o.seq == seq).collect();
        let expected_crc = fnv1a64(body);
        let is_corrupted = plan.corrupt_seq.is_some_and(|(cseq, _, _)| cseq == seq);
        matching.len() == expected_count
            && matching.iter().all(|o| {
                if is_corrupted {
                    !o.accepted && o.payload_crc != expected_crc
                } else {
                    o.accepted && o.payload_crc == expected_crc
                }
            })
    });

    let obs_lines = format_obs(&observations);
    let observations_sha256 = sha256_hex(obs_lines.join("\n").as_bytes());
    let parity_ok = order_monotonic && packets_accounted;
    let reorder_ok = plan.reorder_pair.is_none() || wire_reordered;
    let corrupt_ok = plan
        .corrupt_seq
        .is_none_or(|(cseq, _, _)| observations.iter().any(|o| o.seq == cseq && !o.accepted));
    let status = if parity_ok && reorder_ok && corrupt_ok {
        "passed"
    } else {
        "faulted"
    };

    Ok(NetScenarioReport {
        status,
        plan_sha256,
        observations_sha256,
        delivery_order_seqs,
        flap_refused_seqs,
        wire_reordered,
        irq_delay_shifted_order,
        observations,
    })
}
