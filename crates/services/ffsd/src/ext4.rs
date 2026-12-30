//! `STO.05 G1` (`fos-7tr81`): ext4 4 KiB block volume, BLAKE3-authenticated full-data
//! journal, independent offline recovery, `UCR-37` private prepare/publish/abort staging,
//! per-client mount activation accounting, dirty-page write-back ticket settlement,
//! pre-cutoff `fsync` error propagation, and zero-allocation dirty-RAM drain.

use crate::device::{
    BLOCK_SIZE, BlockRegion, ByteDevice, FfsdError, ReservedDrainPool, SimByteDevice, TOTAL_BLOCKS,
};
use depotd::blake3_hex;
use std::collections::BTreeMap;

pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;
pub const EXT4_MAGIC_OFFSET: usize = 1024 + 56;
pub const JOURNAL_START_LBA: u64 = 1;
pub const JOURNAL_SLOTS: usize = 32;
pub const HOME_NS_LBA: u64 = 33;
pub const HOME_DATA_START_LBA: u64 = 34;
pub const MAX_FILE_BYTES: usize = TOTAL_BLOCKS * BLOCK_SIZE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalOp {
    CreateWrite {
        name: String,
        content: Vec<u8>,
        synced: bool,
    },
    Rename {
        old_name: String,
        new_name: String,
    },
    Unlink {
        name: String,
    },
    Truncate {
        name: String,
        new_len: usize,
    },
}

impl JournalOp {
    fn encode(&self) -> String {
        match self {
            Self::CreateWrite {
                name,
                content,
                synced,
            } => format!(
                "CW\t{name}\t{}\t{}",
                if *synced { "1" } else { "0" },
                hex_encode(content)
            ),
            Self::Rename { old_name, new_name } => format!("RN\t{old_name}\t{new_name}"),
            Self::Unlink { name } => format!("UL\t{name}"),
            Self::Truncate { name, new_len } => format!("TR\t{name}\t{new_len}"),
        }
    }

    fn decode(line: &str) -> Result<Self, FfsdError> {
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.first().copied() {
            Some("CW") if parts.len() == 4 => {
                let synced = match parts[2] {
                    "1" => true,
                    "0" => false,
                    _ => return Err(FfsdError::CorruptJournal("invalid synced flag".into())),
                };
                Ok(Self::CreateWrite {
                    name: parts[1].to_string(),
                    synced,
                    content: hex_decode(parts[3])?,
                })
            }
            Some("RN") if parts.len() == 3 => Ok(Self::Rename {
                old_name: parts[1].to_string(),
                new_name: parts[2].to_string(),
            }),
            Some("UL") if parts.len() == 2 => Ok(Self::Unlink {
                name: parts[1].to_string(),
            }),
            Some("TR") if parts.len() == 3 => {
                let new_len = parts[2]
                    .parse::<usize>()
                    .map_err(|_| FfsdError::CorruptJournal("bad truncate len".into()))?;
                if new_len > MAX_FILE_BYTES {
                    return Err(FfsdError::CorruptJournal(format!(
                        "truncate len {new_len} exceeds volume bound {MAX_FILE_BYTES}"
                    )));
                }
                Ok(Self::Truncate {
                    name: parts[1].to_string(),
                    new_len,
                })
            }
            _ => Err(FfsdError::CorruptJournal(format!("unknown op `{line}`"))),
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, FfsdError> {
    if !s.len().is_multiple_of(2) {
        return Err(FfsdError::CorruptJournal("odd hex length".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_hexdigit() || !b[i + 1].is_ascii_hexdigit() {
            return Err(FfsdError::CorruptJournal("invalid hex byte".into()));
        }
        let pair = std::str::from_utf8(&b[i..i + 2])
            .map_err(|_| FfsdError::CorruptJournal("non-utf8 hex".into()))?;
        let val = u8::from_str_radix(pair, 16)
            .map_err(|_| FfsdError::CorruptJournal("invalid hex byte".into()))?;
        out.push(val);
        i += 2;
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredState {
    pub superblock_magic_valid: bool,
    pub mount_gen: u64,
    pub watermark_lsn: u64,
    pub committed_ops: Vec<(u64, String, JournalOp)>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub namespace_digest: String,
}

impl RecoveredState {
    pub fn apply_op(files: &mut BTreeMap<String, Vec<u8>>, op: &JournalOp) {
        match op {
            JournalOp::CreateWrite { name, content, .. } => {
                files.insert(name.clone(), content.clone());
            }
            JournalOp::Rename { old_name, new_name } => {
                if let Some(data) = files.remove(old_name) {
                    files.insert(new_name.clone(), data);
                }
            }
            JournalOp::Unlink { name } => {
                files.remove(name);
            }
            JournalOp::Truncate { name, new_len } => {
                if let Some(data) = files.get_mut(name) {
                    data.resize(*new_len, 0);
                }
            }
        }
    }

    pub fn compute_namespace_digest(files: &BTreeMap<String, Vec<u8>>) -> String {
        let mut buf = String::new();
        for (name, bytes) in files {
            buf.push_str(&name.len().to_string());
            buf.push(':');
            buf.push_str(name);
            buf.push('=');
            buf.push_str(&blake3_hex(bytes));
            buf.push('\n');
        }
        blake3_hex(buf.as_bytes())
    }
}

/// Format block 0 with a real 4 KiB ext4 superblock magic (`0xEF53` at byte `1024+56`)
/// and mount generation header, scrubbing all journal slots and syncing durably to `dev`.
pub fn format_ext4_root<D: ByteDevice>(dev: &mut D, mount_gen: u64) -> Result<(), FfsdError> {
    let zero_slot = [0u8; BLOCK_SIZE];
    for slot in 0..JOURNAL_SLOTS {
        dev.write_block(
            JOURNAL_START_LBA + (slot as u64),
            BlockRegion::JournalData,
            &zero_slot,
        )?;
    }
    let mut sb = [0u8; BLOCK_SIZE];
    sb[0..8].copy_from_slice(b"FRNKEXT4");
    sb[8..16].copy_from_slice(&mount_gen.to_le_bytes());
    sb[16..20].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
    sb[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
    let mac = blake3_hex(&sb[..2048]);
    sb[2048..2048 + mac.len()].copy_from_slice(mac.as_bytes());
    dev.write_block(0, BlockRegion::Superblock, &sb)?;
    dev.sync()?;
    Ok(())
}

const COMMIT_TRAILER_OFFSET: usize = BLOCK_SIZE - 80;

fn validate_record_token(label: &str, val: &str) -> Result<(), FfsdError> {
    if val.is_empty() || val.contains(['\t', '\n', '\r', '\0']) {
        return Err(FfsdError::CorruptJournal(format!(
            "invalid {label}: contains forbidden delimiter or is empty"
        )));
    }
    Ok(())
}

fn validate_journal_op(op: &JournalOp) -> Result<(), FfsdError> {
    match op {
        JournalOp::CreateWrite { name, .. } | JournalOp::Unlink { name } => {
            validate_record_token("path", name)
        }
        JournalOp::Truncate { name, new_len } => {
            validate_record_token("path", name)?;
            if *new_len > MAX_FILE_BYTES {
                return Err(FfsdError::CorruptJournal(format!(
                    "truncate len {new_len} exceeds volume bound {MAX_FILE_BYTES}"
                )));
            }
            Ok(())
        }
        JournalOp::Rename { old_name, new_name } => {
            validate_record_token("old_name", old_name)?;
            validate_record_token("new_name", new_name)
        }
    }
}

fn encode_journal_block(
    mount_gen: u64,
    lsn: u64,
    op_id: &str,
    op: &JournalOp,
    committed: bool,
) -> Result<[u8; BLOCK_SIZE], FfsdError> {
    validate_record_token("op_id", op_id)?;
    validate_journal_op(op)?;
    let mut blk = [0u8; BLOCK_SIZE];
    let body = format!("JREC\t{mount_gen}\t{lsn}\t{op_id}\t{}", op.encode());
    let body_hash = blake3_hex(body.as_bytes());
    let commit_tag = if committed {
        blake3_hex(format!("COMMIT\t{mount_gen}\t{lsn}\t{body_hash}").as_bytes())
    } else {
        "PENDING".to_string()
    };
    let head = format!("{body}\n{body_hash}\n");
    let raw = head.as_bytes();
    if raw.len() > COMMIT_TRAILER_OFFSET - 4 {
        return Err(FfsdError::CorruptJournal(format!(
            "journal record `{op_id}` exceeds 4 KiB slot capacity ({} > {})",
            raw.len(),
            COMMIT_TRAILER_OFFSET - 4
        )));
    }
    let len = raw.len();
    blk[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    blk[4..4 + len].copy_from_slice(raw);
    // Place commit trailer at the END of the 4 KiB block so any torn 512-byte sector write fails auth!
    let tag_bytes = commit_tag.as_bytes();
    let tlen = tag_bytes.len().min(BLOCK_SIZE - COMMIT_TRAILER_OFFSET);
    blk[COMMIT_TRAILER_OFFSET..COMMIT_TRAILER_OFFSET + tlen].copy_from_slice(&tag_bytes[..tlen]);
    Ok(blk)
}

fn decode_journal_block(
    blk: &[u8; BLOCK_SIZE],
    expected_mount_gen: u64,
) -> Option<(u64, String, JournalOp, bool)> {
    let len = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]) as usize;
    if len == 0 || len > COMMIT_TRAILER_OFFSET - 4 {
        return None;
    }
    let text = std::str::from_utf8(&blk[4..4 + len]).ok()?;
    if text.contains('\r') {
        return None;
    }
    let mut lines = text.lines();
    let body = lines.next()?;
    let body_hash = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    if blake3_hex(body.as_bytes()) != body_hash {
        return None;
    }
    let rest = body.strip_prefix("JREC\t")?;
    let (mg_s, rest1) = rest.split_once('\t')?;
    let rec_mount_gen = mg_s.parse::<u64>().ok()?;
    if rec_mount_gen != expected_mount_gen {
        return None;
    }
    let (lsn_s, rest2) = rest1.split_once('\t')?;
    let (op_id, op_enc) = rest2.split_once('\t')?;
    validate_record_token("op_id", op_id).ok()?;
    let lsn = lsn_s.parse::<u64>().ok()?;
    let op = JournalOp::decode(op_enc).ok()?;
    validate_journal_op(&op).ok()?;
    let expected_commit =
        blake3_hex(format!("COMMIT\t{rec_mount_gen}\t{lsn}\t{body_hash}").as_bytes());
    let tlen = expected_commit.len();
    let trailer =
        std::str::from_utf8(&blk[COMMIT_TRAILER_OFFSET..COMMIT_TRAILER_OFFSET + tlen]).ok()?;
    let committed = trailer == expected_commit;
    Some((lsn, op_id.to_string(), op, committed))
}

/// Independent pure-Rust offline ext4 structural & journal prefix recovery oracle
/// (`fos-ea7s`, `fos-mhng`, `STO.10` `FOS-INV-17`).
pub fn recover_ext4_image(image_bytes: &[u8]) -> Result<RecoveredState, FfsdError> {
    if image_bytes.len() < BLOCK_SIZE * (JOURNAL_START_LBA as usize + JOURNAL_SLOTS) {
        return Err(FfsdError::CorruptSuperblock("truncated ext4 image".into()));
    }
    let sb = &image_bytes[0..BLOCK_SIZE];
    if &sb[0..8] != b"FRNKEXT4" {
        return Err(FfsdError::CorruptSuperblock(
            "missing FRNKEXT4 header".into(),
        ));
    }
    let magic = u16::from_le_bytes([sb[EXT4_MAGIC_OFFSET], sb[EXT4_MAGIC_OFFSET + 1]]);
    if magic != EXT4_SUPER_MAGIC {
        return Err(FfsdError::CorruptSuperblock(format!(
            "invalid ext4 magic 0x{magic:04x}"
        )));
    }
    let expected_mac = blake3_hex(&sb[..2048]);
    let stored_mac = std::str::from_utf8(&sb[2048..2048 + expected_mac.len()])
        .map_err(|_| FfsdError::CorruptSuperblock("corrupt superblock mac".into()))?;
    if stored_mac != expected_mac {
        return Err(FfsdError::CorruptSuperblock(
            "superblock MAC mismatch".into(),
        ));
    }
    let mount_gen = u64::from_le_bytes(
        sb[8..16]
            .try_into()
            .map_err(|_| FfsdError::CorruptSuperblock("bad mount_gen".into()))?,
    );

    // Scan journal slots strictly in contiguous committed LSN order 1, 2, 3, ... (`FOS-INV-50`!).
    let mut by_lsn: BTreeMap<u64, (String, JournalOp)> = BTreeMap::new();
    for slot in 0..JOURNAL_SLOTS {
        let lba = JOURNAL_START_LBA as usize + slot;
        let start = lba * BLOCK_SIZE;
        let mut blk = [0u8; BLOCK_SIZE];
        blk.copy_from_slice(&image_bytes[start..start + BLOCK_SIZE]);
        if let Some((lsn, op_id, op, committed)) = decode_journal_block(&blk, mount_gen)
            && committed
        {
            if lsn == 0 {
                return Err(FfsdError::CorruptJournal(
                    "zero LSN in committed journal slot".into(),
                ));
            }
            if lsn != (slot as u64) + 1 {
                return Err(FfsdError::CorruptJournal(format!(
                    "misplaced committed journal LSN {lsn} in slot {slot}"
                )));
            }
            if let Some(prev) = by_lsn.insert(lsn, (op_id.clone(), op.clone()))
                && prev != (op_id, op)
            {
                return Err(FfsdError::CorruptJournal(format!(
                    "conflicting duplicate committed LSN {lsn}"
                )));
            }
        }
    }

    let mut files = BTreeMap::new();
    let mut committed_ops = Vec::new();
    let mut watermark_lsn = 0u64;
    let mut expected_lsn = 1u64;
    while let Some((op_id, op)) = by_lsn.remove(&expected_lsn) {
        RecoveredState::apply_op(&mut files, &op);
        committed_ops.push((expected_lsn, op_id, op));
        watermark_lsn = expected_lsn;
        expected_lsn += 1;
    }

    let namespace_digest = RecoveredState::compute_namespace_digest(&files);
    Ok(RecoveredState {
        superblock_magic_valid: true,
        mount_gen,
        watermark_lsn,
        committed_ops,
        files,
        namespace_digest,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountActivation {
    pub client_id: String,
    pub mount_gen: u64,
    pub cancelled: bool,
    pub poll_count: u64,
    pub charged_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionSlot {
    Pending,
    Published,
    Aborted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateStagingTx {
    pub op_id: String,
    pub client_id: String,
    pub mount_gen: u64,
    pub op: JournalOp,
    pub reserved_slots: usize,
    pub decision: DecisionSlot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirtyPage {
    pub file_name: String,
    pub page_idx: u64,
    pub lba: u64,
    pub version: u64,
    pub bytes: Vec<u8>,
    pub dirty: bool,
    pub in_flight_version: Option<u64>,
    pub failed_pre_cutoff_version: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WritebackTicket {
    pub ticket_id: u64,
    pub file_name: String,
    pub page_idx: u64,
    pub lba: u64,
    pub covered_version: u64,
    pub settled: bool,
}

/// Isolated `ffsd` mount server implementing all `STO.05` G1 work units.
pub struct FfsdServer<D: ByteDevice> {
    dev: D,
    mount_gen: u64,
    next_lsn: u64,
    durable_lsn: u64,
    files: BTreeMap<String, Vec<u8>>,
    activations: BTreeMap<String, MountActivation>,
    staged: BTreeMap<String, PrivateStagingTx>,
    dirty_journal_slots: BTreeMap<String, u64>,
    staged_reservations: usize,
    pages: BTreeMap<(String, u64), DirtyPage>,
    next_data_lba: u64,
    tickets: BTreeMap<u64, WritebackTicket>,
    next_ticket_id: u64,
    drain_pool: ReservedDrainPool,
    uncovered_errors: Vec<(u64, u64)>,
}

impl<D: ByteDevice> FfsdServer<D> {
    pub fn format_and_mount(
        mut dev: D,
        mount_gen: u64,
        drain_slots: usize,
    ) -> Result<Self, FfsdError> {
        format_ext4_root(&mut dev, mount_gen)?;
        Ok(Self {
            dev,
            mount_gen,
            next_lsn: 1,
            durable_lsn: 0,
            files: BTreeMap::new(),
            activations: BTreeMap::new(),
            staged: BTreeMap::new(),
            dirty_journal_slots: BTreeMap::new(),
            staged_reservations: 0,
            pages: BTreeMap::new(),
            next_data_lba: HOME_DATA_START_LBA,
            tickets: BTreeMap::new(),
            next_ticket_id: 1,
            drain_pool: ReservedDrainPool::preallocate(drain_slots),
            uncovered_errors: Vec::new(),
        })
    }

    pub fn remount_from_device(mut dev: D, drain_slots: usize) -> Result<Self, FfsdError> {
        let image = dev.snapshot_durable_bytes()?;
        let recovered = recover_ext4_image(&image)?;
        // Scrub any non-zero journal slot (on durable snapshot OR live volatile cache) outside
        // the contiguous recovered prefix `1..=watermark_lsn` so orphaned or unsynced records
        // can never resurrect on the next `sync()` (`FOS-INV-50`).
        let mut scrubbed = false;
        let zero = [0u8; BLOCK_SIZE];
        for slot in 0..JOURNAL_SLOTS {
            let lba = JOURNAL_START_LBA as usize + slot;
            let start = lba * BLOCK_SIZE;
            let slice = &image[start..start + BLOCK_SIZE];
            let mut live_blk = [0u8; BLOCK_SIZE];
            dev.read_block(lba as u64, &mut live_blk)?;
            let durable_nonzero = slice.iter().any(|&b| b != 0);
            let live_nonzero = live_blk.iter().any(|&b| b != 0);
            if !durable_nonzero && !live_nonzero {
                continue;
            }
            let mut blk = [0u8; BLOCK_SIZE];
            blk.copy_from_slice(slice);
            let expected_lsn = (slot as u64) + 1;
            let keep = durable_nonzero
                && matches!(
                    decode_journal_block(&blk, recovered.mount_gen),
                    Some((lsn, _, _, true))
                        if lsn == expected_lsn && lsn <= recovered.watermark_lsn
                );
            if !keep {
                dev.write_block(lba as u64, BlockRegion::JournalData, &zero)?;
                scrubbed = true;
            } else if live_blk != slice {
                dev.write_block(lba as u64, BlockRegion::JournalData, slice)?;
                scrubbed = true;
            }
        }
        if scrubbed {
            dev.sync()?;
        }
        let mut staged = BTreeMap::new();
        for (_lsn, op_id, op) in recovered.committed_ops {
            staged.insert(
                op_id.clone(),
                PrivateStagingTx {
                    op_id,
                    client_id: String::new(),
                    mount_gen: recovered.mount_gen,
                    op,
                    reserved_slots: 0,
                    decision: DecisionSlot::Published,
                },
            );
        }
        Ok(Self {
            dev,
            mount_gen: recovered.mount_gen,
            next_lsn: recovered.watermark_lsn + 1,
            durable_lsn: recovered.watermark_lsn,
            files: recovered.files,
            activations: BTreeMap::new(),
            staged,
            dirty_journal_slots: BTreeMap::new(),
            staged_reservations: 0,
            pages: BTreeMap::new(),
            next_data_lba: HOME_DATA_START_LBA,
            tickets: BTreeMap::new(),
            next_ticket_id: 1,
            drain_pool: ReservedDrainPool::preallocate(drain_slots),
            uncovered_errors: Vec::new(),
        })
    }

    pub fn device(&self) -> &D {
        &self.dev
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    pub fn durable_lsn(&self) -> u64 {
        self.durable_lsn
    }

    pub fn files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }

    pub fn staged_reservations(&self) -> usize {
        self.staged_reservations
    }

    pub fn tx_decision(&self, op_id: &str) -> Option<DecisionSlot> {
        self.staged.get(op_id).map(|tx| tx.decision)
    }

    pub fn open_activation(&mut self, client_id: &str) -> MountActivation {
        let mount_gen = self.mount_gen;
        self.activations
            .entry(client_id.to_string())
            .or_insert_with(|| MountActivation {
                client_id: client_id.to_string(),
                mount_gen,
                cancelled: false,
                poll_count: 0,
                charged_bytes: 0,
            })
            .clone()
    }

    pub fn cancel_activation(&mut self, client_id: &str) {
        let mount_gen = self.mount_gen;
        self.activations
            .entry(client_id.to_string())
            .and_modify(|act| act.cancelled = true)
            .or_insert_with(|| MountActivation {
                client_id: client_id.to_string(),
                mount_gen,
                cancelled: true,
                poll_count: 0,
                charged_bytes: 0,
            });
    }

    pub fn activation(&self, client_id: &str) -> Option<&MountActivation> {
        self.activations.get(client_id)
    }

    /// `fos-by1f`: Attribute each poll and downstream byte charge strictly to `client_id`.
    pub fn poll_activation(&mut self, client_id: &str, bytes_delta: u64) -> Result<(), FfsdError> {
        let act = self
            .activations
            .get_mut(client_id)
            .ok_or_else(|| FfsdError::ActivationCancelled(client_id.to_string()))?;
        if act.cancelled {
            return Err(FfsdError::ActivationCancelled(client_id.to_string()));
        }
        act.poll_count += 1;
        act.charged_bytes = act.charged_bytes.saturating_add(bytes_delta);
        Ok(())
    }

    /// `UCR-37` (`fos-x7yw`, `FOS-INV-50`): Prepare a private mutation without altering visible namespace.
    pub fn prepare_private(
        &mut self,
        client_id: &str,
        mount_gen: u64,
        op_id: &str,
        op: JournalOp,
    ) -> Result<(), FfsdError> {
        if mount_gen != self.mount_gen {
            return Err(FfsdError::StaleMountGeneration {
                expected: self.mount_gen,
                observed: mount_gen,
            });
        }
        if self.staged.contains_key(op_id) {
            return Err(FfsdError::TxAlreadyPublished(op_id.to_string()));
        }
        validate_record_token("op_id", op_id)?;
        validate_journal_op(&op)?;
        self.poll_activation(client_id, 64)?;
        let tx = PrivateStagingTx {
            op_id: op_id.to_string(),
            client_id: client_id.to_string(),
            mount_gen,
            op,
            reserved_slots: 1,
            decision: DecisionSlot::Pending,
        };
        self.staged.insert(op_id.to_string(), tx);
        self.staged_reservations += 1;
        Ok(())
    }

    /// `fos-x7yw` / `M20` / `FOS-INV-50`: Mount-generation-fenced abort ensuring a stale
    /// generation can NEVER spend or abort the replacement generation's decision slot.
    pub fn abort_private_fenced(&mut self, mount_gen: u64, op_id: &str) -> Result<(), FfsdError> {
        if mount_gen != self.mount_gen {
            return Err(FfsdError::StaleMountGeneration {
                expected: self.mount_gen,
                observed: mount_gen,
            });
        }
        self.abort_private(op_id)
    }

    /// `fos-x7yw` / `M20` / `FOS-INV-50`: Mount-generation-fenced publication ensuring a stale
    /// generation can NEVER spend the replacement generation's decision slot.
    pub fn publish_private_fenced(
        &mut self,
        mount_gen: u64,
        op_id: &str,
        sync_immediately: bool,
    ) -> Result<u64, FfsdError> {
        if mount_gen != self.mount_gen {
            return Err(FfsdError::StaleMountGeneration {
                expected: self.mount_gen,
                observed: mount_gen,
            });
        }
        self.publish_private(op_id, sync_immediately)
    }

    fn prune_committed_dirty_slots(&mut self) {
        let next_uncommitted_lba = JOURNAL_START_LBA + (self.next_lsn.saturating_sub(1));
        self.dirty_journal_slots
            .retain(|_, &mut lba| lba >= next_uncommitted_lba);
    }

    fn scrub_uncommitted_journal_slots(&mut self) -> Result<(), FfsdError> {
        self.prune_committed_dirty_slots();
        if self.dirty_journal_slots.is_empty() {
            return Ok(());
        }
        let zero = [0u8; BLOCK_SIZE];
        for &lba in self.dirty_journal_slots.values() {
            self.dev.write_block(lba, BlockRegion::JournalData, &zero)?;
        }
        Ok(())
    }

    /// `fos-x7yw`: Abort a privately prepared mutation, releasing all staged reservations
    /// and leaving visible namespace completely untouched even if the preparer later resumes!
    pub fn abort_private(&mut self, op_id: &str) -> Result<(), FfsdError> {
        // Drop any stale slot marker that was already overwritten by a later committed LSN,
        // and scrub only uncommitted slots before allowing abort so a failed publish can
        // neither resurrect nor erase a later committed transaction in the same slot.
        self.prune_committed_dirty_slots();
        if let Some(slot_lba) = self.dirty_journal_slots.get(op_id).copied() {
            let zero = [0u8; BLOCK_SIZE];
            self.dev
                .write_block(slot_lba, BlockRegion::JournalData, &zero)?;
            self.dev.sync()?;
            self.dirty_journal_slots
                .retain(|_, &mut lba| lba != slot_lba);
        }
        let tx = self
            .staged
            .get_mut(op_id)
            .ok_or_else(|| FfsdError::TxNotFound(op_id.to_string()))?;
        if tx.decision == DecisionSlot::Published {
            return Err(FfsdError::TxAlreadyPublished(op_id.to_string()));
        }
        if tx.decision == DecisionSlot::Pending {
            tx.decision = DecisionSlot::Aborted;
            self.staged_reservations = self.staged_reservations.saturating_sub(tx.reserved_slots);
            tx.reserved_slots = 0;
        }
        Ok(())
    }

    /// Publish a prepared `UCR-37` transaction into the full-data ext4 journal and home sector!
    /// Rejects stale mount generations, cancelled activations, or aborted slots (`FOS-INV-50`).
    pub fn publish_private(
        &mut self,
        op_id: &str,
        sync_immediately: bool,
    ) -> Result<u64, FfsdError> {
        let tx = self
            .staged
            .get(op_id)
            .cloned()
            .ok_or_else(|| FfsdError::TxNotFound(op_id.to_string()))?;
        if tx.mount_gen != self.mount_gen {
            return Err(FfsdError::StaleMountGeneration {
                expected: self.mount_gen,
                observed: tx.mount_gen,
            });
        }
        match tx.decision {
            DecisionSlot::Aborted => return Err(FfsdError::TxAborted(op_id.to_string())),
            DecisionSlot::Published => {
                return Err(FfsdError::TxAlreadyPublished(op_id.to_string()));
            }
            DecisionSlot::Pending => {}
        }
        self.poll_activation(&tx.client_id, BLOCK_SIZE as u64)?;

        let lsn = self.next_lsn;
        if lsn > JOURNAL_SLOTS as u64 {
            return Err(FfsdError::CorruptJournal(
                "journal ring full; checkpoint required before further publication".into(),
            ));
        }
        let slot_lba = JOURNAL_START_LBA + (lsn - 1);

        // Pre-validate and encode both journal frames before touching the device so an
        // oversized payload fails closed cleanly without leaving partial writes behind.
        let pending_blk = encode_journal_block(self.mount_gen, lsn, &tx.op_id, &tx.op, false)?;
        let commit_blk = encode_journal_block(self.mount_gen, lsn, &tx.op_id, &tx.op, true)?;

        // Scrub any earlier failed uncommitted journal slots before syncing new commits so
        // an older failed publish in another slot cannot ride along onto durable storage.
        self.scrub_uncommitted_journal_slots()?;

        // Step 1: Write uncommitted journal data block (full-data mode).
        self.dev
            .write_block(slot_lba, BlockRegion::JournalData, &pending_blk)?;

        // Step 2: Write authenticated journal commit marker block.
        self.dev
            .write_block(slot_lba, BlockRegion::JournalCommitMarker, &commit_blk)?;

        // Step 3: Flush journal commit barrier BEFORE updating home sector!
        if sync_immediately {
            if let Err(err) = self.dev.sync() {
                // Scrub the unconfirmed commit block so a later abort/fsync/remount cannot
                // resurrect this transaction; if the scrub cannot be persisted yet, track
                // `slot_lba` so later syncs or abort scrub it before flushing.
                let zero = [0u8; BLOCK_SIZE];
                let scrub_ok = self
                    .dev
                    .write_block(slot_lba, BlockRegion::JournalData, &zero)
                    .and_then(|()| self.dev.sync())
                    .is_ok();
                if scrub_ok {
                    self.dirty_journal_slots
                        .retain(|_, &mut lba| lba != slot_lba);
                } else {
                    self.dirty_journal_slots.insert(op_id.to_string(), slot_lba);
                }
                return Err(err);
            }
            self.dirty_journal_slots.clear();
            self.durable_lsn = lsn;
        } else {
            self.dirty_journal_slots
                .retain(|_, &mut lba| lba != slot_lba);
        }

        // Settle transaction state & live namespace right after commit barrier so a subsequent
        // home-sector write error never leaves a durably committed transaction stuck Pending.
        if let Some(tm) = self.staged.get_mut(op_id) {
            tm.decision = DecisionSlot::Published;
            self.staged_reservations = self.staged_reservations.saturating_sub(tm.reserved_slots);
            tm.reserved_slots = 0;
        }
        self.next_lsn += 1;
        RecoveredState::apply_op(&mut self.files, &tx.op);

        // Step 4: Write home-sector snapshot block. Journal commit is already settled above;
        // if the checkpoint write/sync fails, latch it for `fsync_root` instead of returning an
        // error that contradicts an already-committed journal record.
        let ns_digest = RecoveredState::compute_namespace_digest(&self.files);
        let mut home_blk = [0u8; BLOCK_SIZE];
        let home_wire = format!("HOME\t{lsn}\t{ns_digest}\n");
        let hbytes = home_wire.as_bytes();
        home_blk[..hbytes.len().min(BLOCK_SIZE)]
            .copy_from_slice(&hbytes[..hbytes.len().min(BLOCK_SIZE)]);
        let home_res = self
            .dev
            .write_block(HOME_NS_LBA, BlockRegion::HomeSector, &home_blk)
            .and_then(|()| {
                if sync_immediately {
                    self.dev.sync()
                } else {
                    Ok(())
                }
            });
        if home_res.is_err() {
            self.uncovered_errors.push((HOME_NS_LBA, lsn));
        }
        Ok(lsn)
    }

    /// `fos-cn1w` / `fos-h3x2`: Dirty a page (bumping monotonic version).
    /// Fails closed with `OutOfBounds` once all data slots are occupied rather than
    /// aliasing a distinct page onto an already-allocated LBA.
    pub fn dirty_page(
        &mut self,
        file_name: &str,
        page_idx: u64,
        bytes: &[u8],
    ) -> Result<u64, FfsdError> {
        let key = (file_name.to_string(), page_idx);
        if !self.pages.contains_key(&key) {
            let data_slots = TOTAL_BLOCKS.saturating_sub(HOME_DATA_START_LBA as usize);
            if self.pages.len() >= data_slots {
                return Err(FfsdError::OutOfBounds(page_idx));
            }
            let lba = self.next_data_lba;
            self.next_data_lba = self.next_data_lba.saturating_add(1);
            self.pages.insert(
                key.clone(),
                DirtyPage {
                    file_name: file_name.to_string(),
                    page_idx,
                    lba,
                    version: 0,
                    bytes: Vec::new(),
                    dirty: false,
                    in_flight_version: None,
                    failed_pre_cutoff_version: None,
                },
            );
        }
        let entry = self
            .pages
            .get_mut(&key)
            .ok_or(FfsdError::OutOfBounds(page_idx))?;
        entry.version += 1;
        entry.bytes = bytes.to_vec();
        entry.dirty = true;
        Ok(entry.version)
    }

    /// Start writeback for a dirty page and issue a version-bound `WritebackTicket` (`fos-cn1w`).
    pub fn submit_page_writeback(
        &mut self,
        file_name: &str,
        page_idx: u64,
    ) -> Result<WritebackTicket, FfsdError> {
        let key = (file_name.to_string(), page_idx);
        let page = self
            .pages
            .get_mut(&key)
            .ok_or(FfsdError::OutOfBounds(page_idx))?;
        let ver = page.version;
        let lba = page.lba;
        let mut blk = [0u8; BLOCK_SIZE];
        let n = page.bytes.len().min(BLOCK_SIZE);
        blk[..n].copy_from_slice(&page.bytes[..n]);
        match self.dev.write_block(lba, BlockRegion::HomeSector, &blk) {
            Ok(()) => {
                page.in_flight_version = Some(ver);
                let tid = self.next_ticket_id;
                self.next_ticket_id += 1;
                let ticket = WritebackTicket {
                    ticket_id: tid,
                    file_name: file_name.to_string(),
                    page_idx,
                    lba,
                    covered_version: ver,
                    settled: false,
                };
                self.tickets.insert(tid, ticket.clone());
                Ok(ticket)
            }
            Err(FfsdError::InjectedWriteError { lba, .. }) => {
                // Latch uncovered pre-cutoff write error for `fsync` (`fos-h3x2`)!
                page.failed_pre_cutoff_version = Some(ver);
                self.uncovered_errors.push((lba, ver));
                Err(FfsdError::InjectedWriteError {
                    lba,
                    page_version: ver,
                })
            }
            Err(e) => {
                // Latch ALL real or injected pre-cutoff write errors for `fsync_root` (`FOS-INV-16`).
                page.failed_pre_cutoff_version = Some(ver);
                self.uncovered_errors.push((lba, ver));
                Err(e)
            }
        }
    }

    /// `fos-cn1w`: Complete an older writeback ticket. Settles ONLY the covered ticket;
    /// if the page was redirtied to a newer version in the meantime, preserves `dirty == true`!
    pub fn complete_writeback_ticket(&mut self, ticket_id: u64) -> Result<bool, FfsdError> {
        let ticket = self
            .tickets
            .get_mut(&ticket_id)
            .ok_or(FfsdError::OutOfBounds(ticket_id))?;
        ticket.settled = true;
        let key = (ticket.file_name.clone(), ticket.page_idx);
        let covered_ver = ticket.covered_version;
        if let Some(page) = self.pages.get_mut(&key) {
            if page.in_flight_version == Some(covered_ver) {
                page.in_flight_version = None;
            }
            if page.version == covered_ver {
                page.dirty = false;
                return Ok(true); // Page fully clean
            }
            // Newer dirty version exists -> MUST keep dirty = true!
            return Ok(false);
        }
        Ok(false)
    }

    pub fn page(&self, file_name: &str, page_idx: u64) -> Option<&DirtyPage> {
        self.pages.get(&(file_name.to_string(), page_idx))
    }

    pub fn ticket(&self, ticket_id: u64) -> Option<&WritebackTicket> {
        self.tickets.get(&ticket_id)
    }

    /// `fos-h3x2`: `fsync` flushes the device AND fails closed if ANY pre-cutoff page write
    /// failed without being recovered, even if later writes succeeded!
    pub fn fsync_root(&mut self) -> Result<u64, FfsdError> {
        self.scrub_uncommitted_journal_slots()?;
        self.dev.sync()?;
        self.dirty_journal_slots.clear();
        self.durable_lsn = self.durable_lsn.max(self.next_lsn.saturating_sub(1));
        if let Some((lba, page_version)) = self.uncovered_errors.first().copied() {
            return Err(FfsdError::UncoveredWriteError { lba, page_version });
        }
        Ok(self.durable_lsn)
    }

    /// `fos-gknz`: Drain all dirty pages under zero reclaimable RAM strictly through
    /// `ReservedDrainPool` with ZERO heap allocations and ZERO recursive reclaim!
    pub fn drain_dirty_zero_alloc(&mut self) -> Result<(usize, u64, u64), FfsdError> {
        self.scrub_uncommitted_journal_slots()?;
        self.drain_pool.begin_drain()?;
        let mut drained = 0usize;
        let mut slot_idx = 0usize;
        let mut outcome: Result<(), FfsdError> = Ok(());
        for page in self.pages.values_mut() {
            if !page.dirty {
                continue;
            }
            let buf = self.drain_pool.slot_mut(slot_idx);
            buf.fill(0);
            let n = page.bytes.len().min(BLOCK_SIZE);
            buf[..n].copy_from_slice(&page.bytes[..n]);
            match self.dev.write_block(page.lba, BlockRegion::HomeSector, buf) {
                Ok(()) => {
                    drained += 1;
                    slot_idx += 1;
                }
                Err(FfsdError::InjectedWriteError { lba, .. }) => {
                    page.failed_pre_cutoff_version = Some(page.version);
                    self.uncovered_errors.push((lba, page.version));
                    outcome = Err(FfsdError::InjectedWriteError {
                        lba,
                        page_version: page.version,
                    });
                    break;
                }
                Err(e) => {
                    page.failed_pre_cutoff_version = Some(page.version);
                    self.uncovered_errors.push((page.lba, page.version));
                    outcome = Err(e);
                    break;
                }
            }
        }
        if outcome.is_ok() {
            outcome = self.dev.sync();
        }
        // Only mark pages clean AFTER every write and the device sync barrier succeed
        // (zero heap allocations).
        if outcome.is_ok() {
            self.dirty_journal_slots.clear();
            for page in self.pages.values_mut() {
                page.dirty = false;
            }
        }
        let (allocs, depth) = self.drain_pool.end_drain();
        outcome?;
        Ok((drained, allocs, depth))
    }
}

/// Convenience helper for `SimByteDevice` journal crash cut (`fos-ea7s`).
pub fn cut_and_recover_sim(
    dev: &SimByteDevice,
    cut_seq: usize,
) -> Result<RecoveredState, FfsdError> {
    let empty = vec![0u8; crate::device::TOTAL_BLOCKS * BLOCK_SIZE];
    let img =
        SimByteDevice::materialize_cut(&empty, dev.history(), cut_seq, true, true, true, false)?;
    recover_ext4_image(&img)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wrapper around `SimByteDevice` that can inject transient `sync()` and `write_block()`
    /// failures (modeling full-disk / transient I/O errors between writes and barriers).
    struct FaultyDevice {
        inner: SimByteDevice,
        fail_next_syncs: usize,
        fail_writes_on: Option<(u64, usize)>,
    }

    impl FaultyDevice {
        fn new(id: &str) -> Self {
            Self {
                inner: SimByteDevice::new(id),
                fail_next_syncs: 0,
                fail_writes_on: None,
            }
        }
    }

    impl ByteDevice for FaultyDevice {
        fn device_id(&self) -> &str {
            self.inner.device_id()
        }

        fn block_count(&self) -> u64 {
            self.inner.block_count()
        }

        fn read_block(&self, lba: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FfsdError> {
            self.inner.read_block(lba, out)
        }

        fn write_block(
            &mut self,
            lba: u64,
            region: BlockRegion,
            data: &[u8; BLOCK_SIZE],
        ) -> Result<(), FfsdError> {
            if let Some((target, ref mut rem)) = self.fail_writes_on
                && target == lba
                && *rem > 0
            {
                *rem -= 1;
                return Err(FfsdError::Io(format!(
                    "injected write failure on lba {lba}"
                )));
            }
            self.inner.write_block(lba, region, data)
        }

        fn sync(&mut self) -> Result<(), FfsdError> {
            if self.fail_next_syncs > 0 {
                self.fail_next_syncs -= 1;
                return Err(FfsdError::Io("injected transient sync failure".into()));
            }
            self.inner.sync()
        }

        fn snapshot_durable_bytes(&self) -> Result<Vec<u8>, FfsdError> {
            self.inner.snapshot_durable_bytes()
        }
    }

    #[test]
    fn aborting_earlier_failed_tx_must_not_erase_later_committed_tx_in_same_slot() {
        let mut srv = FfsdServer::format_and_mount(FaultyDevice::new("f-slot"), 1, 4).unwrap();
        srv.open_activation("c1");
        srv.prepare_private(
            "c1",
            1,
            "op1",
            JournalOp::CreateWrite {
                name: "aborted.txt".into(),
                content: b"SHOULD-ABORT".to_vec(),
                synced: true,
            },
        )
        .unwrap();
        srv.prepare_private(
            "c1",
            1,
            "op2",
            JournalOp::CreateWrite {
                name: "keep.txt".into(),
                content: b"DURABLE-OP2".to_vec(),
                synced: true,
            },
        )
        .unwrap();

        // Fail both the commit sync and the scrub sync for `op1`, leaving `op1` Pending with
        // `slot_lba = 1` recorded in `dirty_journal_slots`.
        srv.device_mut().fail_next_syncs = 2;
        assert!(srv.publish_private("op1", true).is_err());
        assert_eq!(srv.tx_decision("op1"), Some(DecisionSlot::Pending));

        // Transient error clears; `op2` commits durably to LSN 1 (slot 1).
        let lsn2 = srv.publish_private("op2", true).expect("op2 commits");
        assert_eq!(lsn2, 1);

        // Aborting earlier failed `op1` MUST NOT scrub slot 1 and erase committed `op2`!
        srv.abort_private("op1").expect("abort op1");
        let durable = srv.device().snapshot_durable_bytes().unwrap();
        let recovered = recover_ext4_image(&durable).expect("recover after abort");
        assert_eq!(
            recovered.files.get("keep.txt").map(Vec::as_slice),
            Some(b"DURABLE-OP2".as_slice()),
            "aborting earlier failed op1 erased durably committed op2 from disk"
        );
        assert!(!recovered.files.contains_key("aborted.txt"));
    }

    #[test]
    fn fsync_root_must_not_resurrect_unscrubbed_failed_publish_from_volatile_journal() {
        struct FailThirdSlotWrite {
            inner: SimByteDevice,
            slot1_writes: usize,
            fail_third_slot1_write: bool,
            fail_next_syncs: usize,
        }
        impl ByteDevice for FailThirdSlotWrite {
            fn device_id(&self) -> &str {
                self.inner.device_id()
            }
            fn block_count(&self) -> u64 {
                self.inner.block_count()
            }
            fn read_block(&self, lba: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FfsdError> {
                self.inner.read_block(lba, out)
            }
            fn write_block(
                &mut self,
                lba: u64,
                region: BlockRegion,
                data: &[u8; BLOCK_SIZE],
            ) -> Result<(), FfsdError> {
                if lba == JOURNAL_START_LBA {
                    self.slot1_writes += 1;
                    if self.fail_third_slot1_write && self.slot1_writes == 3 {
                        return Err(FfsdError::Io("injected scrub write failure".into()));
                    }
                }
                self.inner.write_block(lba, region, data)
            }
            fn sync(&mut self) -> Result<(), FfsdError> {
                if self.fail_next_syncs > 0 {
                    self.fail_next_syncs -= 1;
                    return Err(FfsdError::Io("injected commit sync failure".into()));
                }
                self.inner.sync()
            }
            fn snapshot_durable_bytes(&self) -> Result<Vec<u8>, FfsdError> {
                self.inner.snapshot_durable_bytes()
            }
        }

        let dev = FailThirdSlotWrite {
            inner: SimByteDevice::new("f-ghost"),
            slot1_writes: 0,
            fail_third_slot1_write: false,
            fail_next_syncs: 0,
        };
        let mut srv2 = FfsdServer::format_and_mount(dev, 1, 4).unwrap();
        srv2.open_activation("c1");
        srv2.prepare_private(
            "c1",
            1,
            "op1",
            JournalOp::CreateWrite {
                name: "phantom.txt".into(),
                content: b"NEVER-COMMITTED".to_vec(),
                synced: true,
            },
        )
        .unwrap();

        // Reset slot1 write counter after format_ext4_root; arm failures for Step 3 sync + scrub write.
        srv2.device_mut().slot1_writes = 0;
        srv2.device_mut().fail_next_syncs = 1;
        srv2.device_mut().fail_third_slot1_write = true;

        assert!(srv2.publish_private("op1", true).is_err());
        assert_eq!(srv2.tx_decision("op1"), Some(DecisionSlot::Pending));
        assert!(!srv2.files().contains_key("phantom.txt"));

        // Transient error clears; caller runs fsync_root().
        srv2.device_mut().fail_third_slot1_write = false;
        let _ = srv2.fsync_root().expect("fsync_root after recovery");

        let durable = srv2.device().snapshot_durable_bytes().unwrap();
        let recovered = recover_ext4_image(&durable).expect("recover after fsync");
        assert!(
            !recovered.files.contains_key("phantom.txt"),
            "fsync_root resurrected a failed Pending publish onto durable disk"
        );
    }

    #[test]
    fn publish_private_must_not_report_error_after_journal_commit_is_durable() {
        let mut srv = FfsdServer::format_and_mount(FaultyDevice::new("f-home"), 1, 4).unwrap();
        srv.open_activation("c1");
        srv.prepare_private(
            "c1",
            1,
            "op1",
            JournalOp::CreateWrite {
                name: "committed.txt".into(),
                content: b"IN-JOURNAL".to_vec(),
                synced: true,
            },
        )
        .unwrap();

        // Fail ONLY the post-commit home-sector checkpoint write (`HOME_NS_LBA`).
        srv.device_mut().fail_writes_on = Some((HOME_NS_LBA, 1));
        let res = srv.publish_private("op1", true);

        // `op1` IS durably committed in the journal on disk and recovered on remount;
        // returning Err would tell the client "failed" after durably committing!
        let durable = srv.device().snapshot_durable_bytes().unwrap();
        let recovered = recover_ext4_image(&durable).expect("recover");
        assert_eq!(
            recovered.files.get("committed.txt").map(Vec::as_slice),
            Some(b"IN-JOURNAL".as_slice())
        );
        assert_eq!(
            res,
            Ok(1),
            "publish_private must report Ok(lsn) once journal commit barrier succeeded durably"
        );
        // The uncovered home-sector write error is still latched for fsync_root().
        assert!(matches!(
            srv.fsync_root(),
            Err(FfsdError::UncoveredWriteError {
                lba: HOME_NS_LBA,
                ..
            })
        ));

        // Regression: decode_journal_block must reject trailing lines inside `len`,
        // carriage returns, empty op_id, and empty file names even with valid hashes.
        let good_blk = encode_journal_block(
            1,
            1,
            "op1",
            &JournalOp::CreateWrite {
                name: "ok.txt".into(),
                content: b"x".to_vec(),
                synced: true,
            },
            true,
        )
        .expect("encode good block");
        assert!(decode_journal_block(&good_blk, 1).is_some());

        let mut trailing_blk = good_blk;
        let orig_len = u32::from_le_bytes(trailing_blk[0..4].try_into().unwrap()) as usize;
        trailing_blk[4 + orig_len..4 + orig_len + 6].copy_from_slice(b"extra\n");
        trailing_blk[0..4].copy_from_slice(&((orig_len + 6) as u32).to_le_bytes());
        assert!(
            decode_journal_block(&trailing_blk, 1).is_none(),
            "trailing line inside journal block len must be refused"
        );

        let craft_block = |body: &str| -> [u8; BLOCK_SIZE] {
            let mut blk = [0u8; BLOCK_SIZE];
            let body_hash = blake3_hex(body.as_bytes());
            let commit_tag = blake3_hex(format!("COMMIT\t1\t1\t{body_hash}").as_bytes());
            let head = format!("{body}\n{body_hash}\n");
            blk[0..4].copy_from_slice(&(head.len() as u32).to_le_bytes());
            blk[4..4 + head.len()].copy_from_slice(head.as_bytes());
            let tb = commit_tag.as_bytes();
            blk[COMMIT_TRAILER_OFFSET..COMMIT_TRAILER_OFFSET + tb.len()].copy_from_slice(tb);
            blk
        };
        assert!(
            decode_journal_block(&craft_block("JREC\t1\t1\t\tUL\ta.txt"), 1).is_none(),
            "empty op_id must be refused on decode"
        );
        assert!(
            decode_journal_block(&craft_block("JREC\t1\t1\top1\tCW\t\t1\t61"), 1).is_none(),
            "empty filename must be refused on decode"
        );
    }
}
