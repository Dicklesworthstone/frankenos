//! `STO.15 G3` (`fos-0ch0f`: `fos-peeo`, `fos-k44g`, `fos-50o0`):
//! FAT system-volume policy + dual-ESP crash matrix (`§21.3`), and strictly
//! read-only secondary formats (`NTFS`, `Btrfs`, `Zfs`) with fail-closed
//! malformed-media validation and zero-write authority tracing (`§18.11`).

#![forbid(unsafe_code)]

use crate::device::FfsdError;
use depotd::blake3_hex;
use std::fmt;

pub const FAT_SECTOR_BYTES: usize = 512;
pub const ESP_SIZE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspSlot {
    EspA,
    EspB,
}

impl EspSlot {
    pub fn other(self) -> Self {
        match self {
            Self::EspA => Self::EspB,
            Self::EspB => Self::EspA,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::EspA => "ESP-A",
            Self::EspB => "ESP-B",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatWriteAuthority {
    RoutineReleaseUpdater,
    OrdinaryService,
    DesignatedFirmwareUpdate { target_esp: EspSlot },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityTraceEntry {
    pub op: String,
    pub target: String,
    pub authorized: bool,
    pub bytes_written: usize,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormatError {
    UnauthorizedFatWriter(String),
    ActiveEspWriteForbidden(EspSlot),
    EspWriteInterrupted {
        written_chunks: usize,
        total_chunks: usize,
    },
    InvalidFatVolume(String),
    SecondaryWriteModeForbidden(SecondaryFormat),
    MalformedVolume {
        format: SecondaryFormat,
        reason: String,
    },
    ReadOnlyMountWriteForbidden(SecondaryFormat),
    OutOfBoundsRead {
        offset: usize,
        len: usize,
        total: usize,
    },
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Format a minimal valid FAT32 boot sector / ESP image in memory (`§18.11`).
pub fn make_valid_fat32_esp(label: &[u8; 11], stub_payload: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; ESP_SIZE_BYTES];
    let total_sectors = (ESP_SIZE_BYTES / FAT_SECTOR_BYTES) as u32;
    img[0] = 0xEB;
    img[1] = 0x58;
    img[2] = 0x90;
    img[3..11].copy_from_slice(b"FOSFAT32");
    img[11..13].copy_from_slice(&(FAT_SECTOR_BYTES as u16).to_le_bytes());
    img[13] = 1; // sectors per cluster
    img[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved sectors (fits in 8-sector ESP)
    img[16] = 2; // FAT copies
    img[32..36].copy_from_slice(&total_sectors.to_le_bytes()); // BPB_TotSec32
    img[36..40].copy_from_slice(&1u32.to_le_bytes()); // BPB_FATSz32
    img[44..48].copy_from_slice(&2u32.to_le_bytes()); // BPB_RootClus (>= 2)
    img[71..82].copy_from_slice(label);
    img[82..90].copy_from_slice(b"FAT32   ");
    img[510] = 0x55;
    img[511] = 0xAA;
    let max_copy = stub_payload.len().min(ESP_SIZE_BYTES - FAT_SECTOR_BYTES);
    img[FAT_SECTOR_BYTES..FAT_SECTOR_BYTES + max_copy].copy_from_slice(&stub_payload[..max_copy]);
    img
}

pub fn validate_fat32_esp(img: &[u8]) -> Result<(), FormatError> {
    if img.len() < FAT_SECTOR_BYTES * 2 {
        return Err(FormatError::InvalidFatVolume("truncated ESP".into()));
    }
    if img[510] != 0x55 || img[511] != 0xAA {
        return Err(FormatError::InvalidFatVolume(
            "missing 0x55AA boot signature".into(),
        ));
    }
    let bps = u16::from_le_bytes([img[11], img[12]]);
    let spc = img[13];
    let reserved_sectors = u16::from_le_bytes([img[14], img[15]]);
    let fat_copies = img[16];
    let root_entries = u16::from_le_bytes([img[17], img[18]]);
    let tot_sec_16 = u16::from_le_bytes([img[19], img[20]]);
    let fat_size_16 = u16::from_le_bytes([img[22], img[23]]);
    let tot_sec_32 = u32::from_le_bytes([img[32], img[33], img[34], img[35]]);
    let fat_size_32 = u32::from_le_bytes([img[36], img[37], img[38], img[39]]);
    let root_clus = u32::from_le_bytes([img[44], img[45], img[46], img[47]]);
    let img_sectors = (img.len() / FAT_SECTOR_BYTES) as u64;
    let meta_sectors = u64::from(fat_copies)
        .checked_mul(u64::from(fat_size_32))
        .and_then(|fats| u64::from(reserved_sectors).checked_add(fats));
    let cluster_ok = meta_sectors.is_some_and(|meta| {
        let tot = u64::from(tot_sec_32);
        if meta >= tot || tot > img_sectors {
            return false;
        }
        let data_sectors = tot - meta;
        let clusters = data_sectors / u64::from(spc);
        clusters > 0 && root_clus >= 2 && u64::from(root_clus) < 2u64.saturating_add(clusters)
    });
    if !matches!(img[0], 0xEB | 0xE9)
        || bps != 512
        || spc == 0
        || !spc.is_power_of_two()
        || reserved_sectors == 0
        || fat_copies == 0
        || root_entries != 0
        || tot_sec_16 != 0
        || fat_size_16 != 0
        || tot_sec_32 == 0
        || fat_size_32 == 0
        || !cluster_ok
    {
        return Err(FormatError::InvalidFatVolume(
            "invalid FAT BPB geometry".into(),
        ));
    }
    if &img[82..90] != b"FAT32   " {
        return Err(FormatError::InvalidFatVolume(
            "missing FAT32 filesystem tag".into(),
        ));
    }
    Ok(())
}

pub struct DualEspController {
    esp_a: Vec<u8>,
    esp_b: Vec<u8>,
    active_esp: EspSlot,
    persistent_boot_order: [EspSlot; 2],
    boot_next_trial: Option<EspSlot>,
    esp_write_count: u64,
    trace: Vec<AuthorityTraceEntry>,
}

impl DualEspController {
    pub fn new() -> Self {
        let esp_a = make_valid_fat32_esp(b"FOS-ESP-A  ", b"STAGE0-STUB-V1-A");
        let esp_b = make_valid_fat32_esp(b"FOS-ESP-B  ", b"STAGE0-STUB-V1-B");
        Self {
            esp_a,
            esp_b,
            active_esp: EspSlot::EspA,
            persistent_boot_order: [EspSlot::EspA, EspSlot::EspB],
            boot_next_trial: None,
            esp_write_count: 0,
            trace: Vec::new(),
        }
    }

    pub fn active_esp(&self) -> EspSlot {
        self.active_esp
    }

    pub fn persistent_boot_order(&self) -> [EspSlot; 2] {
        self.persistent_boot_order
    }

    pub fn esp_write_count(&self) -> u64 {
        self.esp_write_count
    }

    pub fn trace(&self) -> &[AuthorityTraceEntry] {
        &self.trace
    }

    pub fn esp_bytes(&self, slot: EspSlot) -> &[u8] {
        match slot {
            EspSlot::EspA => &self.esp_a,
            EspSlot::EspB => &self.esp_b,
        }
    }

    fn esp_bytes_mut(&mut self, slot: EspSlot) -> &mut Vec<u8> {
        match slot {
            EspSlot::EspA => &mut self.esp_a,
            EspSlot::EspB => &mut self.esp_b,
        }
    }

    /// Trace a routine OS release across both ESPs (`fos-peeo`): verifies both
    /// ESPs read-only and guarantees ZERO FAT writes!
    pub fn trace_routine_release(&mut self) -> Result<(String, String), FormatError> {
        validate_fat32_esp(&self.esp_a)?;
        validate_fat32_esp(&self.esp_b)?;
        let da = blake3_hex(&self.esp_a);
        let db = blake3_hex(&self.esp_b);
        self.trace.push(AuthorityTraceEntry {
            op: "routine_release_verify".into(),
            target: "ESP-A,ESP-B".into(),
            authorized: true,
            bytes_written: 0,
            reason: "routine OS release issues zero FAT writes".into(),
        });
        Ok((da, db))
    }

    /// Attempt to write a FAT ESP (`fos-peeo`). Rejects any writer lacking
    /// `DesignatedFirmwareUpdate` or targeting the active ESP!
    pub fn write_inactive_esp_stub(
        &mut self,
        authority: FatWriteAuthority,
        target: EspSlot,
        new_esp_image: &[u8],
        chunks: usize,
        interrupt_at_chunk: Option<usize>,
    ) -> Result<(), FormatError> {
        match authority {
            FatWriteAuthority::DesignatedFirmwareUpdate { target_esp } if target_esp == target => {}
            other => {
                self.trace.push(AuthorityTraceEntry {
                    op: "fat_write".into(),
                    target: target.name().into(),
                    authorized: false,
                    bytes_written: 0,
                    reason: format!("denied authority {other:?}"),
                });
                return Err(FormatError::UnauthorizedFatWriter(format!("{other:?}")));
            }
        }
        if target == self.active_esp {
            self.trace.push(AuthorityTraceEntry {
                op: "fat_write".into(),
                target: target.name().into(),
                authorized: false,
                bytes_written: 0,
                reason: "cannot overwrite active ESP".into(),
            });
            return Err(FormatError::ActiveEspWriteForbidden(target));
        }
        validate_fat32_esp(new_esp_image)?;

        let total = chunks.max(1);
        let chunk_len = new_esp_image.len().div_ceil(total).max(1);
        let mut staged = self.esp_bytes(target).to_vec();
        staged.resize(new_esp_image.len(), 0);

        for idx in 0..total {
            if let Some(cut) = interrupt_at_chunk
                && idx >= cut
            {
                // Cut before chunk 0 wrote zero bytes: leave inactive ESP and write count intact.
                // After >=1 partial chunks, simulate torn FAT header on the inactive ESP only and
                // clear any stale BootNext trial for `target` so a torn ESP is never left armed.
                if idx > 0 {
                    staged[..512].fill(0x00);
                    *self.esp_bytes_mut(target) = staged;
                    if self.boot_next_trial == Some(target) {
                        self.boot_next_trial = None;
                    }
                    self.esp_write_count = self.esp_write_count.saturating_add(1);
                }
                self.trace.push(AuthorityTraceEntry {
                    op: "fat_write_cut".into(),
                    target: target.name().into(),
                    authorized: true,
                    bytes_written: idx.saturating_mul(chunk_len).min(new_esp_image.len()),
                    reason: format!("power cut at chunk {idx}/{total}"),
                });
                return Err(FormatError::EspWriteInterrupted {
                    written_chunks: idx,
                    total_chunks: total,
                });
            }
            let start = idx.saturating_mul(chunk_len);
            let end = idx
                .saturating_add(1)
                .saturating_mul(chunk_len)
                .min(new_esp_image.len());
            if start < end {
                staged[start..end].copy_from_slice(&new_esp_image[start..end]);
            }
        }
        *self.esp_bytes_mut(target) = staged;
        self.esp_write_count = self.esp_write_count.saturating_add(1);
        self.boot_next_trial = Some(target);
        self.trace.push(AuthorityTraceEntry {
            op: "fat_write_complete".into(),
            target: target.name().into(),
            authorized: true,
            bytes_written: new_esp_image.len(),
            reason: "inactive ESP updated; BootNext armed".into(),
        });
        Ok(())
    }

    /// Confirm health after one-shot `BootNext` trial before switching persistent order.
    pub fn confirm_esp_trial_health(&mut self) -> Result<EspSlot, FormatError> {
        let Some(trial) = self.boot_next_trial.take() else {
            return Ok(self.active_esp);
        };
        validate_fat32_esp(self.esp_bytes(trial))?;
        let old = self.active_esp;
        self.active_esp = trial;
        self.persistent_boot_order = [trial, old];
        Ok(trial)
    }
}

impl Default for DualEspController {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondaryFormat {
    Ntfs,
    Btrfs,
    Zfs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountMode {
    ReadOnly,
    ReadWrite,
}

/// Strictly read-only isolated mount for permitted secondary formats (`fos-k44g`).
pub struct SecondaryVolumeMount {
    format: SecondaryFormat,
    backing: Vec<u8>,
    reads: u64,
    writes: u64,
}

impl SecondaryVolumeMount {
    pub fn mount(
        format: SecondaryFormat,
        mode: MountMode,
        backing: Vec<u8>,
    ) -> Result<Self, FormatError> {
        if mode != MountMode::ReadOnly {
            return Err(FormatError::SecondaryWriteModeForbidden(format));
        }
        validate_secondary_header(format, &backing)?;
        Ok(Self {
            format,
            backing,
            reads: 0,
            writes: 0,
        })
    }

    /// Validate and mount from a borrowed device slice without mutating the caller's buffer.
    pub fn mount_borrowed(
        format: SecondaryFormat,
        mode: MountMode,
        backing: &[u8],
    ) -> Result<Self, FormatError> {
        if mode != MountMode::ReadOnly {
            return Err(FormatError::SecondaryWriteModeForbidden(format));
        }
        validate_secondary_header(format, backing)?;
        Ok(Self {
            format,
            backing: backing.to_vec(),
            reads: 0,
            writes: 0,
        })
    }

    pub fn format(&self) -> SecondaryFormat {
        self.format
    }

    pub fn writes(&self) -> u64 {
        self.writes
    }

    pub fn reads(&self) -> u64 {
        self.reads
    }

    pub fn digest(&self) -> String {
        blake3_hex(&self.backing)
    }

    pub fn read_slice(&mut self, offset: usize, len: usize) -> Result<&[u8], FormatError> {
        let end = offset
            .checked_add(len)
            .ok_or(FormatError::OutOfBoundsRead {
                offset,
                len,
                total: self.backing.len(),
            })?;
        if end > self.backing.len() {
            return Err(FormatError::OutOfBoundsRead {
                offset,
                len,
                total: self.backing.len(),
            });
        }
        self.reads = self.reads.saturating_add(1);
        Ok(&self.backing[offset..end])
    }

    /// Every write request on a read-only secondary mount MUST fail closed with
    /// ZERO device mutations (`fos-k44g`, `FOS-INV-20`).
    pub fn write_slice(&mut self, _offset: usize, _data: &[u8]) -> Result<(), FormatError> {
        Err(FormatError::ReadOnlyMountWriteForbidden(self.format))
    }
}

pub fn validate_secondary_header(format: SecondaryFormat, bytes: &[u8]) -> Result<(), FormatError> {
    match format {
        SecondaryFormat::Ntfs => {
            if bytes.len() < 512 {
                return Err(FormatError::MalformedVolume {
                    format,
                    reason: "truncated NTFS boot sector".into(),
                });
            }
            if &bytes[3..11] != b"NTFS    " {
                return Err(FormatError::MalformedVolume {
                    format,
                    reason: "missing NTFS OEM signature".into(),
                });
            }
            let bps = u16::from_le_bytes([bytes[11], bytes[12]]);
            let spc = bytes[13];
            let reserved_sectors = u16::from_le_bytes([bytes[14], bytes[15]]);
            let fat_copies = bytes[16];
            let root_entries = u16::from_le_bytes([bytes[17], bytes[18]]);
            let tot_sec_16 = u16::from_le_bytes([bytes[19], bytes[20]]);
            let fat_size_16 = u16::from_le_bytes([bytes[22], bytes[23]]);
            if !matches!(bps, 512 | 1024 | 2048 | NTFS_MAX_SECTOR_BYTES)
                || spc == 0
                || !spc.is_power_of_two()
                || reserved_sectors != 0
                || fat_copies != 0
                || root_entries != 0
                || tot_sec_16 != 0
                || fat_size_16 != 0
            {
                return Err(FormatError::MalformedVolume {
                    format,
                    reason: "invalid NTFS sector/cluster geometry".into(),
                });
            }
            if bytes[510] != 0x55 || bytes[511] != 0xAA {
                return Err(FormatError::MalformedVolume {
                    format,
                    reason: "missing NTFS 0x55AA signature".into(),
                });
            }
            Ok(())
        }
        SecondaryFormat::Btrfs => {
            if bytes.len() < BTRFS_SUPERBLOCK_MIN_BYTES {
                return Err(FormatError::MalformedVolume {
                    format,
                    reason: "truncated btrfs superblock".into(),
                });
            }
            // Superblock magic `_BHRfS_M` at offset 0x40 of superblock slice
            if &bytes[0x40..0x48] != b"_BHRfS_M" {
                return Err(FormatError::MalformedVolume {
                    format,
                    reason: "missing btrfs magic _BHRfS_M".into(),
                });
            }
            let sectorsize =
                u32::from_le_bytes([bytes[0x90], bytes[0x91], bytes[0x92], bytes[0x93]]);
            let nodesize = u32::from_le_bytes([bytes[0x94], bytes[0x95], bytes[0x96], bytes[0x97]]);
            if !matches!(sectorsize, BTRFS_SECTOR_4K_BYTES | 16384)
                || !nodesize.is_power_of_two()
                || nodesize < sectorsize
                || nodesize > BTRFS_MAX_NODE_BYTES
            {
                return Err(FormatError::MalformedVolume {
                    format,
                    reason: "invalid btrfs sector/node size".into(),
                });
            }
            Ok(())
        }
        SecondaryFormat::Zfs => {
            if bytes.len() < 1024 {
                return Err(FormatError::MalformedVolume {
                    format,
                    reason: "truncated ZFS uberblock".into(),
                });
            }
            let magic = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            let version = u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]);
            let txg = u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]);
            if magic != 0x00ba_b10c || version == 0 || version > 5000 || txg == 0 {
                return Err(FormatError::MalformedVolume {
                    format,
                    reason: "invalid ZFS uberblock magic/version/txg".into(),
                });
            }
            Ok(())
        }
    }
}

/// Maximum NTFS logical sector size (bytes per sector, filesystem on-disk geometry).
const NTFS_MAX_SECTOR_BYTES: u16 = 4096;
/// Minimum Btrfs primary superblock buffer size in bytes (filesystem on-disk geometry).
const BTRFS_SUPERBLOCK_MIN_BYTES: usize = 4096;
/// Standard 4 KiB Btrfs on-disk sector size in bytes.
const BTRFS_SECTOR_4K_BYTES: u32 = 4096;
/// Maximum valid Btrfs on-disk node size (64 KiB).
const BTRFS_MAX_NODE_BYTES: u32 = 65_536;
/// Fixed byte size of synthetic secondary-filesystem fixture images.
const SECONDARY_FIXTURE_IMAGE_BYTES: usize = 4096;

pub fn make_valid_ntfs_image() -> Vec<u8> {
    let mut b = vec![0u8; SECONDARY_FIXTURE_IMAGE_BYTES];
    b[3..11].copy_from_slice(b"NTFS    ");
    b[11..13].copy_from_slice(&512u16.to_le_bytes());
    b[13] = 8;
    b[510] = 0x55;
    b[511] = 0xAA;
    b[1024..1040].copy_from_slice(b"NTFS-IMPORT-DATA");
    b
}

pub fn make_valid_btrfs_image() -> Vec<u8> {
    let mut b = vec![0u8; SECONDARY_FIXTURE_IMAGE_BYTES];
    b[0x40..0x48].copy_from_slice(b"_BHRfS_M");
    b[0x90..0x94].copy_from_slice(&BTRFS_SECTOR_4K_BYTES.to_le_bytes());
    b[0x94..0x98].copy_from_slice(&16384u32.to_le_bytes());
    b[1024..1041].copy_from_slice(b"BTRFS-IMPORT-DATA");
    b
}

pub fn make_valid_zfs_image() -> Vec<u8> {
    let mut b = vec![0u8; SECONDARY_FIXTURE_IMAGE_BYTES];
    b[0..8].copy_from_slice(&0x00ba_b10cu64.to_le_bytes());
    b[8..16].copy_from_slice(&5000u64.to_le_bytes());
    b[16..24].copy_from_slice(&42u64.to_le_bytes());
    b[1024..1039].copy_from_slice(b"ZFS-IMPORT-DATA");
    b
}

/// Run integrated `STO.15 G3` suite (`fos-peeo`, `fos-k44g`, `fos-50o0`).
pub fn run_sto15_integrated() -> Result<String, FfsdError> {
    // 1. `fos-peeo`: Routine release issues ZERO FAT writes; unauthorized and
    //    active-ESP writers refused; dual-ESP crash matrix passes across every cut!
    let mut esp = DualEspController::new();
    let (da0, db0) = esp
        .trace_routine_release()
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let routine_zero_writes = esp.esp_write_count() == 0;

    let new_stub_b = make_valid_fat32_esp(b"FOS-ESP-B  ", b"STAGE0-STUB-V2-B");
    let unauth_routine_refused = matches!(
        esp.write_inactive_esp_stub(
            FatWriteAuthority::RoutineReleaseUpdater,
            EspSlot::EspB,
            &new_stub_b,
            4,
            None,
        ),
        Err(FormatError::UnauthorizedFatWriter(_))
    );
    let unauth_svc_refused = matches!(
        esp.write_inactive_esp_stub(
            FatWriteAuthority::OrdinaryService,
            EspSlot::EspB,
            &new_stub_b,
            4,
            None,
        ),
        Err(FormatError::UnauthorizedFatWriter(_))
    );
    let active_esp_refused = matches!(
        esp.write_inactive_esp_stub(
            FatWriteAuthority::DesignatedFirmwareUpdate {
                target_esp: EspSlot::EspA
            },
            EspSlot::EspA,
            &new_stub_b,
            4,
            None,
        ),
        Err(FormatError::ActiveEspWriteForbidden(EspSlot::EspA))
    );
    let still_zero_after_refusals = esp.esp_write_count() == 0
        && blake3_hex(esp.esp_bytes(EspSlot::EspA)) == da0
        && blake3_hex(esp.esp_bytes(EspSlot::EspB)) == db0;

    // Dual-ESP crash matrix: cut authorized inactive-ESP write at every chunk 0..4!
    let mut esp_cuts_ok = true;
    for cut in 0..4usize {
        let mut c = DualEspController::new();
        let active_before = blake3_hex(c.esp_bytes(EspSlot::EspA));
        let cut_res = c.write_inactive_esp_stub(
            FatWriteAuthority::DesignatedFirmwareUpdate {
                target_esp: EspSlot::EspB,
            },
            EspSlot::EspB,
            &new_stub_b,
            4,
            Some(cut),
        );
        if !matches!(cut_res, Err(FormatError::EspWriteInterrupted { .. }))
            || blake3_hex(c.esp_bytes(EspSlot::EspA)) != active_before
            || validate_fat32_esp(c.esp_bytes(EspSlot::EspA)).is_err()
            || c.persistent_boot_order() != [EspSlot::EspA, EspSlot::EspB]
        {
            esp_cuts_ok = false;
        }
    }
    // Authorized full inactive-ESP update + confirmed health switches persistent order!
    esp.write_inactive_esp_stub(
        FatWriteAuthority::DesignatedFirmwareUpdate {
            target_esp: EspSlot::EspB,
        },
        EspSlot::EspB,
        &new_stub_b,
        4,
        None,
    )
    .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let order_unchanged_before_health =
        esp.persistent_boot_order() == [EspSlot::EspA, EspSlot::EspB];
    let switched = esp
        .confirm_esp_trial_health()
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let order_switched_after_health =
        switched == EspSlot::EspB && esp.persistent_boot_order() == [EspSlot::EspB, EspSlot::EspA];
    let fos_peeo_ok = routine_zero_writes
        && unauth_routine_refused
        && unauth_svc_refused
        && active_esp_refused
        && still_zero_after_refusals
        && esp_cuts_ok
        && order_unchanged_before_health
        && order_switched_after_health;

    // 2. `fos-k44g`: Malformed NTFS/btrfs/ZFS rejected with 0 mutations;
    //    ReadWrite mounts refused; valid ReadOnly mounts allow reads and
    //    strictly refuse writes with 0 device mutations!
    let mut k44g_all_ok = true;
    for (fmt, good_img, expected_payload) in [
        (
            SecondaryFormat::Ntfs,
            make_valid_ntfs_image(),
            &b"NTFS-IMPORT-DAT"[..],
        ),
        (
            SecondaryFormat::Btrfs,
            make_valid_btrfs_image(),
            &b"BTRFS-IMPORT-DA"[..],
        ),
        (
            SecondaryFormat::Zfs,
            make_valid_zfs_image(),
            &b"ZFS-IMPORT-DATA"[..],
        ),
    ] {
        // Malformed media (bad magic) refused cleanly on the borrowed slice without mutating it!
        let mut bad_img = good_img.clone();
        bad_img[0..128].fill(0xFE);
        let bad_digest_before = blake3_hex(&bad_img);
        let malformed_refused = matches!(
            SecondaryVolumeMount::mount_borrowed(fmt, MountMode::ReadOnly, &bad_img),
            Err(FormatError::MalformedVolume { format, .. }) if format == fmt
        );
        let bad_digest_after = blake3_hex(&bad_img);

        // ReadWrite mode refused on the borrowed slice without mutating it!
        let rw_refused = matches!(
            SecondaryVolumeMount::mount_borrowed(fmt, MountMode::ReadWrite, &good_img),
            Err(FormatError::SecondaryWriteModeForbidden(f)) if f == fmt
        );

        // Valid ReadOnly mount succeeds for reads, returns exact fixture bytes, and refuses
        // writes with 0 device mutations!
        let mut mnt = SecondaryVolumeMount::mount_borrowed(fmt, MountMode::ReadOnly, &good_img)
            .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
        let pre_dig = mnt.digest();
        let read_ok = matches!(mnt.read_slice(1024, 15), Ok(slice) if slice == expected_payload)
            && mnt.reads() == 1;
        let write_refused = matches!(
            mnt.write_slice(1024, b"ILLEGAL-WRITE"),
            Err(FormatError::ReadOnlyMountWriteForbidden(f)) if f == fmt
        );
        let post_dig = mnt.digest();
        if !malformed_refused
            || bad_digest_before != bad_digest_after
            || !rw_refused
            || !read_ok
            || !write_refused
            || mnt.writes() != 0
            || pre_dig != post_dig
        {
            k44g_all_ok = false;
        }
    }

    let all_passed = fos_peeo_ok && k44g_all_ok;
    Ok(format!(
        "{{\"suite\":\"sto15\",\"fos_peeo\":{fos_peeo_ok},\"fos_k44g\":{k44g_all_ok},\"esp_crash_cuts\":4,\"secondary_formats_verified\":3,\"all_passed\":{all_passed}}}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esp_cut_at_chunk_zero_must_not_corrupt_inactive_esp_or_bump_write_count() {
        let mut ctrl = DualEspController::new();
        let before_b = ctrl.esp_bytes(EspSlot::EspB).to_vec();
        let new_b = make_valid_fat32_esp(b"FOS-ESP-B  ", b"STAGE0-STUB-V2-B");
        let err = ctrl
            .write_inactive_esp_stub(
                FatWriteAuthority::DesignatedFirmwareUpdate {
                    target_esp: EspSlot::EspB,
                },
                EspSlot::EspB,
                &new_b,
                4,
                Some(0),
            )
            .expect_err("cut at chunk 0 must return EspWriteInterrupted");
        assert_eq!(
            err,
            FormatError::EspWriteInterrupted {
                written_chunks: 0,
                total_chunks: 4,
            }
        );
        assert_eq!(
            ctrl.trace().last().expect("trace entry").bytes_written,
            0,
            "trace reports 0 bytes written"
        );
        assert_eq!(
            ctrl.esp_write_count(),
            0,
            "cut before chunk 0 must not increment esp_write_count when 0 bytes were written"
        );
        assert_eq!(
            ctrl.esp_bytes(EspSlot::EspB),
            before_b.as_slice(),
            "cut before chunk 0 corrupted inactive ESP despite reporting 0 bytes written"
        );
        assert!(validate_fat32_esp(ctrl.esp_bytes(EspSlot::EspB)).is_ok());
    }

    #[test]
    fn validate_fat32_esp_and_btrfs_reject_hostile_geometry_fields() {
        let base_fat = make_valid_fat32_esp(b"FOS-ESP-A  ", b"STUB");
        assert!(validate_fat32_esp(&base_fat).is_ok());

        // Hostile FAT32 with reserved_sectors = 0.
        let mut zero_resv = base_fat.clone();
        zero_resv[14..16].copy_from_slice(&0u16.to_le_bytes());
        assert!(
            validate_fat32_esp(&zero_resv).is_err(),
            "FAT32 with reserved_sectors=0 must be rejected"
        );

        // Hostile FAT32 with fat_copies = 0.
        let mut zero_fats = base_fat.clone();
        zero_fats[16] = 0;
        assert!(
            validate_fat32_esp(&zero_fats).is_err(),
            "FAT32 with fat_copies=0 must be rejected"
        );

        // Hostile FAT32 with non-zero root_entries or fat_size_16 (invalid for FAT32).
        let mut nonzero_root = base_fat.clone();
        nonzero_root[17..19].copy_from_slice(&512u16.to_le_bytes());
        assert!(
            validate_fat32_esp(&nonzero_root).is_err(),
            "FAT32 with non-zero root_entries must be rejected"
        );
        let mut nonzero_fat16 = base_fat.clone();
        nonzero_fat16[22..24].copy_from_slice(&32u16.to_le_bytes());
        assert!(
            validate_fat32_esp(&nonzero_fat16).is_err(),
            "FAT32 with non-zero fat_size_16 must be rejected"
        );
        let mut bad_jmp = base_fat.clone();
        bad_jmp[0] = 0x00;
        assert!(
            validate_fat32_esp(&bad_jmp).is_err(),
            "FAT32 with invalid boot jump opcode must be rejected"
        );
        let mut nonzero_tot16 = base_fat.clone();
        nonzero_tot16[19..21].copy_from_slice(&1024u16.to_le_bytes());
        assert!(
            validate_fat32_esp(&nonzero_tot16).is_err(),
            "FAT32 with non-zero tot_sec_16 must be rejected"
        );
        let mut zero_tot32 = base_fat.clone();
        zero_tot32[32..36].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            validate_fat32_esp(&zero_tot32).is_err(),
            "FAT32 with tot_sec_32=0 must be rejected"
        );
        let mut zero_fatsz32 = base_fat.clone();
        zero_fatsz32[36..40].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            validate_fat32_esp(&zero_fatsz32).is_err(),
            "FAT32 with fat_size_32=0 must be rejected"
        );
        let mut bad_root_clus = base_fat.clone();
        bad_root_clus[44..48].copy_from_slice(&1u32.to_le_bytes());
        assert!(
            validate_fat32_esp(&bad_root_clus).is_err(),
            "FAT32 with root_clus < 2 must be rejected"
        );
        let mut huge_tot32 = base_fat;
        huge_tot32[32..36].copy_from_slice(&999u32.to_le_bytes());
        assert!(
            validate_fat32_esp(&huge_tot32).is_err(),
            "FAT32 with tot_sec_32 exceeding image length must be rejected"
        );

        // Hostile NTFS with FAT32 BPB fields (reserved_sectors/fat_copies) must be rejected.
        let mut disguised_ntfs = make_valid_ntfs_image();
        disguised_ntfs[14..16].copy_from_slice(&32u16.to_le_bytes());
        assert!(
            validate_secondary_header(SecondaryFormat::Ntfs, &disguised_ntfs).is_err(),
            "NTFS with non-zero reserved_sectors must be rejected"
        );
        let mut disguised_ntfs_fats = make_valid_ntfs_image();
        disguised_ntfs_fats[16] = 2;
        assert!(
            validate_secondary_header(SecondaryFormat::Ntfs, &disguised_ntfs_fats).is_err(),
            "NTFS with non-zero fat_copies must be rejected"
        );

        // Hostile ZFS with out-of-spec uberblock version (> 5000) must be rejected.
        let mut bad_zfs_ver = make_valid_zfs_image();
        bad_zfs_ver[8..16].copy_from_slice(&5001u64.to_le_bytes());
        assert!(
            validate_secondary_header(SecondaryFormat::Zfs, &bad_zfs_ver).is_err(),
            "ZFS uberblock with version > 5000 must be rejected"
        );

        // Hostile Btrfs with 2 GiB nodesize (power of two > 64 KiB spec cap).
        let mut huge_btrfs = make_valid_btrfs_image();
        huge_btrfs[0x94..0x98].copy_from_slice(&(1u32 << 31).to_le_bytes());
        assert!(
            validate_secondary_header(SecondaryFormat::Btrfs, &huge_btrfs).is_err(),
            "Btrfs with nodesize > 64 KiB must be rejected"
        );
    }
}
