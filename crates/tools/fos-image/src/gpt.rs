//! Deterministic UEFI GPT disposable loop disk image builder and strict layout
//! validator for all ten §21.3 raw areas (`REL.01`: `fos-4877`, `fos-m521`).

use fos_kernel_crypto::sha256::Sha256;

pub const SECTOR_SIZE: usize = 512;
pub const GPT_ENTRY_SIZE: usize = 128;
pub const GPT_NUM_ENTRIES: usize = 128;
pub const GPT_ARRAY_SECTORS: u64 = ((GPT_ENTRY_SIZE * GPT_NUM_ENTRIES) / SECTOR_SIZE) as u64; // 32
pub const DEFAULT_IMAGE_SECTORS: u64 = 1024; // 512 KiB disposable loop image
/// 8 MiB, as `scripts/check_lab06.py` formats it.
pub const QEMU_ESP_BYTES: usize = 16384 * SECTOR_SIZE;
pub const ESP_FAT_SECTORS: usize = 64;
pub const ESP_ROOT_SECTORS: usize = 32;
pub const ESP_DATA_START_SECTOR: usize = 1 + 2 * ESP_FAT_SECTORS + ESP_ROOT_SECTORS; // 161
pub const ESP_DATA_SECTORS: usize = (QEMU_ESP_BYTES / SECTOR_SIZE) - ESP_DATA_START_SECTOR; // 16223
/// Maximum EFI binary size that fits beside the `\EFI` and `\EFI\BOOT` directory clusters.
pub const MAX_RELEASE_EFI_BYTES: usize = (ESP_DATA_SECTORS - 2) * SECTOR_SIZE;
/// 26 MiB. DATA takes what the other areas leave, 8.6 MiB, so its volume
/// holds the largest program the guest loads.
pub const QEMU_IMAGE_SECTORS: u64 = 53248;

/// All ten normative §21.3 disk partitions required before operational boot.
pub const REQUIRED_PARTITIONS: [&str; 10] = [
    "ESP-A",
    "ESP-B",
    "SLOT-A",
    "SLOT-B",
    "COLD-JOURNAL",
    "WARM-JOURNAL",
    "WITNESS",
    "PRE-ROOT-VAULT",
    "RECOVERY-LOG",
    "DATA",
];

// Deterministic type GUIDs (EFI System Partition standard GUID for ESP-A/ESP-B;
// FrankenOS vendor-scoped type GUIDs for the remaining §21.3 raw areas).
const TYPE_GUID_ESP: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
const TYPE_GUID_SLOT: [u8; 16] = [
    0x01, 0x4f, 0x53, 0x46, 0x10, 0x21, 0x40, 0x01, 0x80, 0x01, 0x46, 0x52, 0x41, 0x4e, 0x4b, 0x01,
];
const TYPE_GUID_COLD_JOURNAL: [u8; 16] = [
    0x02, 0x4f, 0x53, 0x46, 0x10, 0x21, 0x40, 0x02, 0x80, 0x02, 0x46, 0x52, 0x41, 0x4e, 0x4b, 0x02,
];
const TYPE_GUID_WARM_JOURNAL: [u8; 16] = [
    0x03, 0x4f, 0x53, 0x46, 0x10, 0x21, 0x40, 0x03, 0x80, 0x03, 0x46, 0x52, 0x41, 0x4e, 0x4b, 0x03,
];
const TYPE_GUID_WITNESS: [u8; 16] = [
    0x04, 0x4f, 0x53, 0x46, 0x10, 0x21, 0x40, 0x04, 0x80, 0x04, 0x46, 0x52, 0x41, 0x4e, 0x4b, 0x04,
];
const TYPE_GUID_VAULT: [u8; 16] = [
    0x05, 0x4f, 0x53, 0x46, 0x10, 0x21, 0x40, 0x05, 0x80, 0x05, 0x46, 0x52, 0x41, 0x4e, 0x4b, 0x05,
];
const TYPE_GUID_RECOVERY: [u8; 16] = [
    0x06, 0x4f, 0x53, 0x46, 0x10, 0x21, 0x40, 0x06, 0x80, 0x06, 0x46, 0x52, 0x41, 0x4e, 0x4b, 0x06,
];
const TYPE_GUID_DATA: [u8; 16] = [
    0x07, 0x4f, 0x53, 0x46, 0x10, 0x21, 0x40, 0x07, 0x80, 0x07, 0x46, 0x52, 0x41, 0x4e, 0x4b, 0x07,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionSpec {
    pub name: String,
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
}

impl PartitionSpec {
    pub fn byte_offset(&self) -> usize {
        usize::try_from(self.first_lba)
            .unwrap_or(usize::MAX)
            .saturating_mul(SECTOR_SIZE)
    }

    pub fn byte_len(&self) -> usize {
        if self.last_lba < self.first_lba {
            return 0;
        }
        usize::try_from(
            self.last_lba
                .saturating_sub(self.first_lba)
                .saturating_add(1),
        )
        .unwrap_or(usize::MAX)
        .saturating_mul(SECTOR_SIZE)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedGpt {
    pub total_sectors: u64,
    pub disk_guid: [u8; 16],
    pub partitions: Vec<PartitionSpec>,
    pub layout_identity: [u8; 32],
}

impl ValidatedGpt {
    pub fn partition(&self, name: &str) -> Option<&PartitionSpec> {
        self.partitions.iter().find(|p| p.name == name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LayoutError {
    ImageTooSmall(usize),
    NotSectorAligned(usize),
    InvalidProtectiveMbr,
    BadGptSignature {
        backup: bool,
    },
    BadGptRevision {
        backup: bool,
    },
    BadHeaderSize {
        backup: bool,
    },
    BadHeaderCrc {
        backup: bool,
    },
    BadEntryArrayCrc {
        backup: bool,
    },
    BadHeaderGeometry {
        backup: bool,
    },
    BackupMismatch(&'static str),
    ZeroUniqueGuid(String),
    DuplicateUniqueGuid(String),
    DuplicatePartitionName(String),
    InvalidPartitionBounds {
        name: String,
        first_lba: u64,
        last_lba: u64,
    },
    OverlappingExtents {
        first_name: String,
        second_name: String,
        overlap_start_lba: u64,
        overlap_end_lba: u64,
    },
    MissingRequiredPartition(&'static str),
    InvalidEspFatHeader(&'static str),
    TooManyPartitions(usize),
}

impl std::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ImageTooSmall(n) => write!(f, "image too small ({n} bytes)"),
            Self::NotSectorAligned(n) => write!(f, "image length {n} not a multiple of 512"),
            Self::InvalidProtectiveMbr => write!(f, "missing or invalid protective MBR"),
            Self::BadGptSignature { backup } => {
                write!(
                    f,
                    "bad {} GPT signature",
                    if *backup { "backup" } else { "primary" }
                )
            }
            Self::BadGptRevision { backup } => {
                write!(
                    f,
                    "bad {} GPT revision",
                    if *backup { "backup" } else { "primary" }
                )
            }
            Self::BadHeaderSize { backup } => {
                write!(
                    f,
                    "bad {} GPT header size",
                    if *backup { "backup" } else { "primary" }
                )
            }
            Self::BadHeaderCrc { backup } => {
                write!(
                    f,
                    "bad {} GPT header CRC32",
                    if *backup { "backup" } else { "primary" }
                )
            }
            Self::BadEntryArrayCrc { backup } => {
                write!(
                    f,
                    "bad {} GPT entry array CRC32",
                    if *backup { "backup" } else { "primary" }
                )
            }
            Self::BadHeaderGeometry { backup } => {
                write!(
                    f,
                    "invalid {} GPT LBA geometry",
                    if *backup { "backup" } else { "primary" }
                )
            }
            Self::BackupMismatch(field) => write!(f, "primary/backup GPT mismatch on {field}"),
            Self::ZeroUniqueGuid(n) => write!(f, "partition {n} has zero unique GUID"),
            Self::DuplicateUniqueGuid(n) => write!(f, "duplicate unique GUID on {n}"),
            Self::DuplicatePartitionName(n) => write!(f, "duplicate partition name {n}"),
            Self::InvalidPartitionBounds {
                name,
                first_lba,
                last_lba,
            } => {
                write!(
                    f,
                    "partition {name} has out-of-range bounds {first_lba}..={last_lba}"
                )
            }
            Self::OverlappingExtents {
                first_name,
                second_name,
                overlap_start_lba,
                overlap_end_lba,
            } => write!(
                f,
                "overlapping partition extents between {first_name} and {second_name} at LBAs {overlap_start_lba}..={overlap_end_lba}"
            ),
            Self::MissingRequiredPartition(n) => write!(f, "missing required §21.3 partition {n}"),
            Self::InvalidEspFatHeader(n) => write!(f, "invalid FAT boot sector signature on {n}"),
            Self::TooManyPartitions(n) => {
                write!(f, "too many partitions ({n} > {GPT_NUM_ENTRIES})")
            }
        }
    }
}

/// IEEE 802.3 CRC32 (reflected polynomial `0xEDB8_8320`), used by UEFI GPT headers.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    !crc
}

fn deterministic_unique_guid(disk_guid: &[u8; 16], index: u8) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"FOS-GPT-PART-GUID-V1\0");
    h.update(disk_guid);
    h.update(&[index]);
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 & variant bits so GUID is never zero.
    out[6] = (out[6] & 0x0f) | 0x50;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

/// Return the default §21.3 10-partition layout fitting inside `DEFAULT_IMAGE_SECTORS` (1024 LBAs).
pub fn default_partition_specs(disk_guid: [u8; 16]) -> Vec<PartitionSpec> {
    let raw: [(&str, [u8; 16], u64, u64); 10] = [
        ("ESP-A", TYPE_GUID_ESP, 34, 97),
        ("ESP-B", TYPE_GUID_ESP, 98, 161),
        ("SLOT-A", TYPE_GUID_SLOT, 162, 417),
        ("SLOT-B", TYPE_GUID_SLOT, 418, 673),
        ("COLD-JOURNAL", TYPE_GUID_COLD_JOURNAL, 674, 705),
        ("WARM-JOURNAL", TYPE_GUID_WARM_JOURNAL, 706, 737),
        ("WITNESS", TYPE_GUID_WITNESS, 738, 801),
        ("PRE-ROOT-VAULT", TYPE_GUID_VAULT, 802, 833),
        ("RECOVERY-LOG", TYPE_GUID_RECOVERY, 834, 865),
        ("DATA", TYPE_GUID_DATA, 866, 989),
    ];
    raw.iter()
        .enumerate()
        .map(
            |(idx, (name, type_guid, first_lba, last_lba))| PartitionSpec {
                name: (*name).to_string(),
                type_guid: *type_guid,
                unique_guid: deterministic_unique_guid(&disk_guid, (idx + 1) as u8),
                first_lba: *first_lba,
                last_lba: *last_lba,
                attributes: 0,
            },
        )
        .collect()
}

/// Preserve the raw partition capacities and IDs. Both prepared ESPs start on
/// MiB boundaries. The remaining usable space belongs to DATA.
pub(crate) fn qemu_partition_specs(disk_guid: [u8; 16]) -> Vec<PartitionSpec> {
    let mut parts = default_partition_specs(disk_guid);
    let mut next = 2048;
    for part in &mut parts {
        let sectors = match part.name.as_str() {
            "ESP-A" | "ESP-B" => (QEMU_ESP_BYTES / SECTOR_SIZE) as u64,
            "DATA" => QEMU_IMAGE_SECTORS - GPT_ARRAY_SECTORS - 1 - next,
            _ => part.last_lba - part.first_lba + 1,
        };
        part.first_lba = next;
        next += sectors;
        part.last_lba = next - 1;
    }
    parts
}

/// Inspect only the FRM validation formatter's FAT16 subset. Directories
/// occupy one cluster, files use contiguous chains, and each entry has a
/// short name. Reject aliasing, truncated files and divergent FAT copies.
pub(crate) fn qemu_loader<'a>(esp: &'a [u8], name: &[u8; 11]) -> Option<&'a [u8]> {
    const FAT_END: usize = 65 * SECTOR_SIZE;
    const ROOT: usize = 129 * SECTOR_SIZE;
    const DATA: usize = ROOT + 32 * SECTOR_SIZE;
    if esp.len() != QEMU_ESP_BYTES
        || esp[11..24] != [0, 2, 1, 1, 0, 2, 0, 2, 0, 64, 0xf8, 64, 0]
        || esp[28..32] != 2048u32.to_le_bytes()
        || esp[32..36] != [0; 4]
        || &esp[54..62] != b"FAT16   "
        || esp[510..512] != [0x55, 0xaa]
    {
        return None;
    }
    let fat = &esp[SECTOR_SIZE..FAT_END];
    if fat[..4] != [0xf8, 0xff, 0xff, 0xff] || fat != &esp[FAT_END..ROOT] {
        return None;
    }
    let check_dir = |directory: &[u8], allowed: &[&[u8; 11]]| -> Option<()> {
        let (records, []) = directory.as_chunks::<32>() else {
            return None;
        };
        let mut ended = false;
        for entry in records {
            if entry[0] == 0 {
                ended = true;
                continue;
            }
            // Reject entries after the end-of-directory marker, deleted entries, LFN entries,
            // and any unexpected extra directory entries that could shadow a loader under UEFI.
            if ended
                || entry[0] == 0xe5
                || (entry[11] & 0x0f) == 0x0f
                || !allowed.iter().any(|ok| &entry[..11] == *ok)
            {
                return None;
            }
        }
        Some(())
    };
    let mut used = [false; (QEMU_ESP_BYTES - DATA) / SECTOR_SIZE];
    let mut lookup = |directory: &[u8], path: &[u8; 11], is_dir: bool| {
        let (records, []) = directory.as_chunks::<32>() else {
            return None;
        };
        let mut entries = records
            .iter()
            .take_while(|entry| entry[0] != 0)
            .filter(|entry| &entry[..11] == path);
        let entry = entries.next()?;
        if entries.next().is_some()
            || entry[11] != if is_dir { 0x10 } else { 0x20 }
            || entry[20..22] != [0; 2]
        {
            return None;
        }
        let first = u16::from_le_bytes(entry[26..28].try_into().ok()?) as usize;
        let size = u32::from_le_bytes(entry[28..32].try_into().ok()?) as usize;
        if is_dir != (size == 0) {
            return None;
        }
        let bytes = if is_dir { SECTOR_SIZE } else { size };
        let count = bytes.div_ceil(SECTOR_SIZE);
        let start = first.checked_sub(2)?;
        let clusters = used.get_mut(start..start + count)?;
        for (idx, seen) in clusters.iter_mut().enumerate() {
            let c = first + idx;
            let next = u16::from_le_bytes([fat[c * 2], fat[c * 2 + 1]]);
            let expected = if idx + 1 == count {
                0xffff
            } else {
                (c + 1) as u16
            };
            if *seen || next != expected {
                return None;
            }
            *seen = true;
        }
        let offset = DATA + start * SECTOR_SIZE;
        esp.get(offset..offset + bytes)
    };
    check_dir(&esp[ROOT..DATA], &[b"EFI        "])?;
    let efi = lookup(&esp[ROOT..DATA], b"EFI        ", true)?;
    check_dir(
        efi,
        &[
            b".          ",
            b"..         ",
            b"BOOT       ",
            b"FOS        ",
        ],
    )?;
    let boot = lookup(efi, b"BOOT       ", true)?;
    check_dir(boot, &[b".          ", b"..         ", name])?;
    let fos = lookup(efi, b"FOS        ", true)?;
    check_dir(
        fos,
        &[
            b".          ",
            b"..         ",
            b"BOOT    CFG",
            b"BOOTINFOBIN",
            b"BOOTFS  BIN",
            b"KERNEL  ELF",
            b"BOOT    SIG",
            b"COLD    BIN",
        ],
    )?;
    for file in [
        b"BOOT    CFG",
        b"BOOTINFOBIN",
        b"KERNEL  ELF",
        b"BOOTFS  BIN",
        b"BOOT    SIG",
        b"COLD    BIN",
    ] {
        lookup(fos, file, false)?;
    }
    lookup(boot, name, false)
}

/// Format an 8 MiB deterministic FAT16 ESP volume holding only `\EFI\BOOT\<name>`.
/// Zero timestamps keep identical inputs byte-for-byte reproducible across hosts.
pub fn format_release_esp(
    esp_slice: &mut [u8],
    first_lba: u32,
    loader_name_83: &[u8; 11],
    efi_bytes: &[u8],
) -> Result<(), LayoutError> {
    if esp_slice.len() != QEMU_ESP_BYTES {
        return Err(LayoutError::ImageTooSmall(esp_slice.len()));
    }
    if efi_bytes.is_empty() || efi_bytes.len() > MAX_RELEASE_EFI_BYTES {
        return Err(LayoutError::InvalidEspFatHeader("ESP"));
    }
    if loader_name_83 != b"BOOTX64 EFI" && loader_name_83 != b"BOOTAA64EFI" {
        return Err(LayoutError::InvalidEspFatHeader("ESP"));
    }

    esp_slice.fill(0);

    // 1. FAT16 BIOS Parameter Block (exact 8 MiB geometry accepted by UEFI & `read_release_esp_loader`).
    esp_slice[0..3].copy_from_slice(&[0xeb, 0x3c, 0x90]);
    esp_slice[3..11].copy_from_slice(b"FRANKEN ");
    esp_slice[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
    esp_slice[13] = 1; // sectors per cluster
    esp_slice[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved sectors
    esp_slice[16] = 2; // FAT copies
    esp_slice[17..19].copy_from_slice(&512u16.to_le_bytes()); // root directory entries
    esp_slice[19..21].copy_from_slice(&((QEMU_ESP_BYTES / SECTOR_SIZE) as u16).to_le_bytes());
    esp_slice[21] = 0xf8; // fixed disk media descriptor
    esp_slice[22..24].copy_from_slice(&(ESP_FAT_SECTORS as u16).to_le_bytes());
    esp_slice[24..26].copy_from_slice(&63u16.to_le_bytes()); // sectors per track
    esp_slice[26..28].copy_from_slice(&255u16.to_le_bytes()); // heads
    esp_slice[28..32].copy_from_slice(&first_lba.to_le_bytes()); // hidden sectors
    esp_slice[32..36].copy_from_slice(&0u32.to_le_bytes()); // tot32 = 0
    esp_slice[36] = 0x80; // drive number
    esp_slice[38] = 0x29; // extended boot signature
    esp_slice[39..43].copy_from_slice(&0x464f_5301u32.to_le_bytes()); // deterministic serial
    esp_slice[43..54].copy_from_slice(b"FRANKENOS  ");
    esp_slice[54..62].copy_from_slice(b"FAT16   ");
    esp_slice[510] = 0x55;
    esp_slice[511] = 0xaa;

    // 2. FAT16 table: cluster 2 = \EFI, cluster 3 = \EFI\BOOT, clusters 4.. = loader file.
    let efi_clusters = efi_bytes.len().div_ceil(SECTOR_SIZE);
    let mut fat = vec![0u16; (ESP_FAT_SECTORS * SECTOR_SIZE) / 2];
    fat[0] = 0xfff8;
    fat[1] = 0xffff;
    fat[2] = 0xffff; // \EFI
    fat[3] = 0xffff; // \EFI\BOOT
    let efi_first_cluster = 4usize;
    for idx in 0..efi_clusters {
        let c = efi_first_cluster + idx;
        fat[c] = if idx + 1 == efi_clusters {
            0xffff
        } else {
            (c + 1) as u16
        };
    }

    let mut fat_bytes = vec![0u8; ESP_FAT_SECTORS * SECTOR_SIZE];
    for (idx, &entry) in fat.iter().enumerate() {
        fat_bytes[idx * 2..idx * 2 + 2].copy_from_slice(&entry.to_le_bytes());
    }
    let fat1_off = SECTOR_SIZE;
    let fat2_off = (1 + ESP_FAT_SECTORS) * SECTOR_SIZE;
    esp_slice[fat1_off..fat1_off + fat_bytes.len()].copy_from_slice(&fat_bytes);
    esp_slice[fat2_off..fat2_off + fat_bytes.len()].copy_from_slice(&fat_bytes);

    let dir_entry = |name83: &[u8; 11], attr: u8, first_cluster: u16, size: u32| -> [u8; 32] {
        let mut entry = [0u8; 32];
        entry[0..11].copy_from_slice(name83);
        entry[11] = attr;
        entry[26..28].copy_from_slice(&first_cluster.to_le_bytes());
        entry[28..32].copy_from_slice(&size.to_le_bytes());
        entry
    };

    // 3. Root directory: only `EFI`.
    let root_off = (1 + 2 * ESP_FAT_SECTORS) * SECTOR_SIZE;
    esp_slice[root_off..root_off + 32].copy_from_slice(&dir_entry(b"EFI        ", 0x10, 2, 0));

    // 4. Cluster 2 (`\EFI`): `.`, `..`, `BOOT`.
    let data_off = ESP_DATA_START_SECTOR * SECTOR_SIZE;
    let efi_dir_off = data_off;
    esp_slice[efi_dir_off..efi_dir_off + 32].copy_from_slice(&dir_entry(
        b".          ",
        0x10,
        2,
        0,
    ));
    esp_slice[efi_dir_off + 32..efi_dir_off + 64].copy_from_slice(&dir_entry(
        b"..         ",
        0x10,
        0,
        0,
    ));
    esp_slice[efi_dir_off + 64..efi_dir_off + 96].copy_from_slice(&dir_entry(
        b"BOOT       ",
        0x10,
        3,
        0,
    ));

    // 5. Cluster 3 (`\EFI\BOOT`): `.`, `..`, `BOOT{X64,AA64}.EFI`.
    let boot_dir_off = data_off + SECTOR_SIZE;
    esp_slice[boot_dir_off..boot_dir_off + 32].copy_from_slice(&dir_entry(
        b".          ",
        0x10,
        3,
        0,
    ));
    esp_slice[boot_dir_off + 32..boot_dir_off + 64].copy_from_slice(&dir_entry(
        b"..         ",
        0x10,
        2,
        0,
    ));
    esp_slice[boot_dir_off + 64..boot_dir_off + 96].copy_from_slice(&dir_entry(
        loader_name_83,
        0x20,
        efi_first_cluster as u16,
        efi_bytes.len() as u32,
    ));

    // 6. Clusters 4..: contiguous EFI file payload.
    let file_off = data_off + (efi_first_cluster - 2) * SECTOR_SIZE;
    esp_slice[file_off..file_off + efi_bytes.len()].copy_from_slice(efi_bytes);
    Ok(())
}

/// Strictly parse a release FAT16 ESP volume and return the exact bytes of `\EFI\BOOT\<name>`.
/// Rejects unexpected files/directories, LFN or deleted entries, divergent FAT copies,
/// non-contiguous or aliased chains, and wrong hidden-sector geometry.
pub fn read_release_esp_loader<'a>(
    esp: &'a [u8],
    expected_first_lba: u32,
    name: &[u8; 11],
) -> Option<&'a [u8]> {
    const FAT_END: usize = (1 + ESP_FAT_SECTORS) * SECTOR_SIZE;
    const ROOT: usize = (1 + 2 * ESP_FAT_SECTORS) * SECTOR_SIZE;
    const DATA: usize = ESP_DATA_START_SECTOR * SECTOR_SIZE;
    if esp.len() != QEMU_ESP_BYTES
        || esp[11..24] != [0, 2, 1, 1, 0, 2, 0, 2, 0, 64, 0xf8, 64, 0]
        || esp[28..32] != expected_first_lba.to_le_bytes()
        || esp[32..36] != [0; 4]
        || &esp[54..62] != b"FAT16   "
        || esp[510..512] != [0x55, 0xaa]
    {
        return None;
    }
    let fat = &esp[SECTOR_SIZE..FAT_END];
    if fat[..4] != [0xf8, 0xff, 0xff, 0xff] || fat != &esp[FAT_END..ROOT] {
        return None;
    }
    let check_dir = |directory: &[u8],
                     allowed: &[&[u8; 11]],
                     expected_dots: Option<(u16, u16)>|
     -> Option<()> {
        let (records, []) = directory.as_chunks::<32>() else {
            return None;
        };
        let mut ended = false;
        let mut saw_dot = false;
        let mut saw_dotdot = false;
        for entry in records {
            if entry[0] == 0 {
                if *entry != [0u8; 32] {
                    return None;
                }
                ended = true;
                continue;
            }
            if ended
                || entry[0] == 0xe5
                || (entry[11] & 0x0f) == 0x0f
                || !allowed.iter().any(|ok| &entry[..11] == *ok)
            {
                return None;
            }
            if let Some((self_cluster, parent_cluster)) = expected_dots {
                if &entry[..11] == b".          " {
                    if saw_dot
                        || entry[11] != 0x10
                        || entry[20..22] != [0; 2]
                        || u16::from_le_bytes(entry[26..28].try_into().ok()?) != self_cluster
                        || entry[28..32] != [0; 4]
                    {
                        return None;
                    }
                    saw_dot = true;
                } else if &entry[..11] == b"..         " {
                    if saw_dotdot
                        || entry[11] != 0x10
                        || entry[20..22] != [0; 2]
                        || u16::from_le_bytes(entry[26..28].try_into().ok()?) != parent_cluster
                        || entry[28..32] != [0; 4]
                    {
                        return None;
                    }
                    saw_dotdot = true;
                }
            }
        }
        if expected_dots.is_some() && (!saw_dot || !saw_dotdot) {
            return None;
        }
        Some(())
    };
    let mut used = [false; ESP_DATA_SECTORS];
    let mut lookup = |directory: &[u8], path: &[u8; 11], is_dir: bool| -> Option<(&'a [u8], u16)> {
        let (records, []) = directory.as_chunks::<32>() else {
            return None;
        };
        let mut entries = records
            .iter()
            .take_while(|entry| entry[0] != 0)
            .filter(|entry| &entry[..11] == path);
        let entry = entries.next()?;
        if entries.next().is_some()
            || entry[11] != if is_dir { 0x10 } else { 0x20 }
            || entry[20..22] != [0; 2]
        {
            return None;
        }
        let first_u16 = u16::from_le_bytes(entry[26..28].try_into().ok()?);
        let first = first_u16 as usize;
        let size = u32::from_le_bytes(entry[28..32].try_into().ok()?) as usize;
        if is_dir != (size == 0) {
            return None;
        }
        let bytes = if is_dir { SECTOR_SIZE } else { size };
        let count = bytes.div_ceil(SECTOR_SIZE);
        let start = first.checked_sub(2)?;
        let clusters = used.get_mut(start..start + count)?;
        for (idx, seen) in clusters.iter_mut().enumerate() {
            let c = first + idx;
            let next = u16::from_le_bytes([fat[c * 2], fat[c * 2 + 1]]);
            let expected = if idx + 1 == count {
                0xffff
            } else {
                (c + 1) as u16
            };
            if *seen || next != expected {
                return None;
            }
            *seen = true;
        }
        let offset = DATA + start * SECTOR_SIZE;
        let padded_end = offset + count * SECTOR_SIZE;
        if !is_dir && esp.get(offset + bytes..padded_end)?.iter().any(|&b| b != 0) {
            return None;
        }
        esp.get(offset..offset + bytes)
            .map(|slice| (slice, first_u16))
    };
    check_dir(&esp[ROOT..DATA], &[b"EFI        "], None)?;
    let (efi, efi_cluster) = lookup(&esp[ROOT..DATA], b"EFI        ", true)?;
    check_dir(
        efi,
        &[b".          ", b"..         ", b"BOOT       "],
        Some((efi_cluster, 0)),
    )?;
    let (boot, boot_cluster) = lookup(efi, b"BOOT       ", true)?;
    check_dir(
        boot,
        &[b".          ", b"..         ", name],
        Some((boot_cluster, efi_cluster)),
    )?;
    let (loader, _) = lookup(boot, name, false)?;
    let (fat_entries, []) = fat.as_chunks::<2>() else {
        return None;
    };
    for (idx, entry) in fat_entries.iter().enumerate().skip(2) {
        let is_used = used.get(idx - 2).copied().unwrap_or(false);
        if !is_used && *entry != [0, 0] {
            return None;
        }
    }
    Some(loader)
}

/// Write a minimal deterministic FAT16/FAT32 boot sector (with `0x55AA` signature
/// and Stage-0 stub marker) to an ESP partition extent.
pub fn format_minimal_esp(esp_slice: &mut [u8], label: &str) {
    if esp_slice.len() < SECTOR_SIZE {
        return;
    }
    esp_slice[..SECTOR_SIZE].fill(0);
    // Standard x86 jump + NOP boot sector prologue + OEM ID.
    esp_slice[0] = 0xeb;
    esp_slice[1] = 0x3c;
    esp_slice[2] = 0x90;
    esp_slice[3..11].copy_from_slice(b"FRANKENF");
    // Bytes per sector = 512, sectors per cluster = 1, reserved sectors = 1, FATs = 2.
    esp_slice[11..13].copy_from_slice(&512u16.to_le_bytes());
    esp_slice[13] = 1;
    esp_slice[14..16].copy_from_slice(&1u16.to_le_bytes());
    esp_slice[16] = 2;
    let total_sectors = esp_slice.len() / SECTOR_SIZE;
    if let Ok(tot16) = u16::try_from(total_sectors) {
        esp_slice[19..21].copy_from_slice(&tot16.to_le_bytes());
    } else {
        let tot32 = u32::try_from(total_sectors).unwrap_or(u32::MAX);
        esp_slice[32..36].copy_from_slice(&tot32.to_le_bytes());
    }
    esp_slice[21] = 0xf8;
    // Volume label (11 bytes padded with spaces) and FAT16 FS type tag.
    let mut vol = [b' '; 11];
    let lb = label.as_bytes();
    let n = lb.len().min(11);
    vol[..n].copy_from_slice(&lb[..n]);
    esp_slice[43..54].copy_from_slice(&vol);
    esp_slice[54..62].copy_from_slice(b"FAT16   ");
    esp_slice[510] = 0x55;
    esp_slice[511] = 0xaa;
}

fn encode_utf16le_name(name: &str) -> [u8; 72] {
    let mut out = [0u8; 72];
    for (idx, unit) in name.encode_utf16().take(36).enumerate() {
        out[idx * 2..idx * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    out
}

fn decode_utf16le_name(raw: &[u8]) -> Result<String, LayoutError> {
    let mut units = Vec::new();
    let mut ended = false;
    for &[lo, hi] in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([lo, hi]);
        if ended {
            if u != 0 {
                return Err(LayoutError::BadHeaderGeometry { backup: false });
            }
            continue;
        }
        if u == 0 {
            ended = true;
            continue;
        }
        units.push(u);
    }
    String::from_utf16(&units).map_err(|_| LayoutError::BadHeaderGeometry { backup: false })
}

/// Write Protective MBR, Primary GPT Header + Array, and Backup Array + GPT Header.
/// Deliberately permits callers (including `fos-4877` negative-control tests) to
/// serialize any `specs` with valid CRCs so `validate_gpt_image` is independently
/// exercised on overlapping or malformed extents.
pub fn write_gpt_tables(
    image: &mut [u8],
    disk_guid: [u8; 16],
    specs: &[PartitionSpec],
) -> Result<(), LayoutError> {
    if !image.len().is_multiple_of(SECTOR_SIZE) {
        return Err(LayoutError::NotSectorAligned(image.len()));
    }
    let total_sectors = (image.len() / SECTOR_SIZE) as u64;
    let min_sectors = 2 + GPT_ARRAY_SECTORS * 2 + 2;
    if total_sectors < min_sectors {
        return Err(LayoutError::ImageTooSmall(image.len()));
    }
    if specs.len() > GPT_NUM_ENTRIES {
        return Err(LayoutError::TooManyPartitions(specs.len()));
    }

    // 1. Protective MBR at LBA 0.
    image[..SECTOR_SIZE].fill(0);
    let p0 = 446usize;
    image[p0 + 4] = 0xee; // GPT Protective partition type
    image[p0 + 8..p0 + 12].copy_from_slice(&1u32.to_le_bytes()); // starting LBA = 1
    let size_lba = (total_sectors - 1).min(u32::MAX as u64) as u32;
    image[p0 + 12..p0 + 16].copy_from_slice(&size_lba.to_le_bytes());
    image[510] = 0x55;
    image[511] = 0xaa;

    // 2. Partition Entry Array (128 * 128 bytes = 16384 bytes = 32 sectors).
    let mut array = vec![0u8; GPT_NUM_ENTRIES * GPT_ENTRY_SIZE];
    for (idx, p) in specs.iter().enumerate() {
        let off = idx * GPT_ENTRY_SIZE;
        array[off..off + 16].copy_from_slice(&p.type_guid);
        array[off + 16..off + 32].copy_from_slice(&p.unique_guid);
        array[off + 32..off + 40].copy_from_slice(&p.first_lba.to_le_bytes());
        array[off + 40..off + 48].copy_from_slice(&p.last_lba.to_le_bytes());
        array[off + 48..off + 56].copy_from_slice(&p.attributes.to_le_bytes());
        let name_bytes = encode_utf16le_name(&p.name);
        array[off + 56..off + 128].copy_from_slice(&name_bytes);
    }
    let array_crc = crc32(&array);

    let primary_array_lba = 2u64;
    let first_usable_lba = 2 + GPT_ARRAY_SECTORS; // 34
    let backup_header_lba = total_sectors - 1;
    let backup_array_lba = backup_header_lba - GPT_ARRAY_SECTORS;
    let last_usable_lba = backup_array_lba - 1;

    // Write Primary Entry Array at LBA 2..34 and Backup Entry Array at backup_array_lba..backup_header_lba.
    let p_arr_off = (primary_array_lba as usize) * SECTOR_SIZE;
    image[p_arr_off..p_arr_off + array.len()].copy_from_slice(&array);
    let b_arr_off = (backup_array_lba as usize) * SECTOR_SIZE;
    image[b_arr_off..b_arr_off + array.len()].copy_from_slice(&array);

    // 3. Primary & Backup GPT Headers.
    let write_header = |buf: &mut [u8], my_lba: u64, alt_lba: u64, entries_lba: u64| {
        buf[..SECTOR_SIZE].fill(0);
        buf[0..8].copy_from_slice(b"EFI PART");
        buf[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        buf[12..16].copy_from_slice(&92u32.to_le_bytes());
        // Header CRC32 at 16..20 computed after filling all fields.
        buf[24..32].copy_from_slice(&my_lba.to_le_bytes());
        buf[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        buf[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
        buf[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
        buf[56..72].copy_from_slice(&disk_guid);
        buf[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        buf[80..84].copy_from_slice(&(GPT_NUM_ENTRIES as u32).to_le_bytes());
        buf[84..88].copy_from_slice(&(GPT_ENTRY_SIZE as u32).to_le_bytes());
        buf[88..92].copy_from_slice(&array_crc.to_le_bytes());
        let hdr_crc = crc32(&buf[..92]);
        buf[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    };

    write_header(
        &mut image[SECTOR_SIZE..SECTOR_SIZE * 2],
        1,
        backup_header_lba,
        primary_array_lba,
    );
    let b_hdr_off = (backup_header_lba as usize) * SECTOR_SIZE;
    write_header(
        &mut image[b_hdr_off..b_hdr_off + SECTOR_SIZE],
        backup_header_lba,
        1,
        backup_array_lba,
    );
    Ok(())
}

struct ParsedHeader {
    my_lba: u64,
    alt_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    entries_lba: u64,
    num_entries: u32,
    entry_size: u32,
    array_crc: u32,
}

fn parse_gpt_header(sector: &[u8], backup: bool) -> Result<ParsedHeader, LayoutError> {
    if &sector[0..8] != b"EFI PART" {
        return Err(LayoutError::BadGptSignature { backup });
    }
    let rev = u32::from_le_bytes([sector[8], sector[9], sector[10], sector[11]]);
    if rev != 0x0001_0000 {
        return Err(LayoutError::BadGptRevision { backup });
    }
    let hdr_size = u32::from_le_bytes([sector[12], sector[13], sector[14], sector[15]]);
    if hdr_size != 92 {
        return Err(LayoutError::BadHeaderSize { backup });
    }
    let stored_crc = u32::from_le_bytes([sector[16], sector[17], sector[18], sector[19]]);
    let mut tmp = [0u8; 92];
    tmp.copy_from_slice(&sector[..92]);
    tmp[16..20].fill(0);
    if crc32(&tmp) != stored_crc {
        return Err(LayoutError::BadHeaderCrc { backup });
    }
    // UEFI GPT spec: reserved field at bytes 20..24 and trailing sector bytes 92..512 MUST be zero.
    if sector[20..24] != [0; 4] || sector[92..SECTOR_SIZE].iter().any(|&b| b != 0) {
        return Err(LayoutError::BadHeaderGeometry { backup });
    }
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&sector[56..72]);
    Ok(ParsedHeader {
        my_lba: u64::from_le_bytes(sector[24..32].try_into().unwrap_or([0; 8])),
        alt_lba: u64::from_le_bytes(sector[32..40].try_into().unwrap_or([0; 8])),
        first_usable_lba: u64::from_le_bytes(sector[40..48].try_into().unwrap_or([0; 8])),
        last_usable_lba: u64::from_le_bytes(sector[48..56].try_into().unwrap_or([0; 8])),
        disk_guid,
        entries_lba: u64::from_le_bytes(sector[72..80].try_into().unwrap_or([0; 8])),
        num_entries: u32::from_le_bytes([sector[80], sector[81], sector[82], sector[83]]),
        entry_size: u32::from_le_bytes([sector[84], sector[85], sector[86], sector[87]]),
        array_crc: u32::from_le_bytes([sector[88], sector[89], sector[90], sector[91]]),
    })
}

pub fn compute_layout_identity(
    total_sectors: u64,
    disk_guid: &[u8; 16],
    partitions: &[PartitionSpec],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"FOS-LAYOUT-ID-V2\0");
    h.update(&total_sectors.to_le_bytes());
    h.update(disk_guid);
    h.update(&(partitions.len() as u32).to_le_bytes());
    for p in partitions {
        h.update(&(p.name.len() as u16).to_le_bytes());
        h.update(p.name.as_bytes());
        h.update(&p.type_guid);
        h.update(&p.unique_guid);
        h.update(&p.first_lba.to_le_bytes());
        h.update(&p.last_lba.to_le_bytes());
        h.update(&p.attributes.to_le_bytes());
    }
    h.finalize()
}

/// Strictly validate a disposable loop disk image's Protective MBR, Primary and
/// Backup GPT tables, non-overlapping partition extents (`fos-4877`), required
/// §21.3 raw areas, and ESP FAT boot signatures.
pub fn validate_gpt_image(image: &[u8]) -> Result<ValidatedGpt, LayoutError> {
    if !image.len().is_multiple_of(SECTOR_SIZE) {
        return Err(LayoutError::NotSectorAligned(image.len()));
    }
    let total_sectors = (image.len() / SECTOR_SIZE) as u64;
    let min_sectors = 2 + GPT_ARRAY_SECTORS * 2 + 2;
    if total_sectors < min_sectors {
        return Err(LayoutError::ImageTooSmall(image.len()));
    }

    // 1. Protective MBR check (strict UEFI protective MBR; reject boot code, CHS slack,
    //    and hybrid MBR entries 2..4 so LBA 0 carries zero unsigned bytes).
    let mbr_start = u32::from_le_bytes([image[454], image[455], image[456], image[457]]);
    let mbr_size = u32::from_le_bytes([image[458], image[459], image[460], image[461]]);
    let expected_mbr_size = (total_sectors - 1).min(u32::MAX as u64) as u32;
    if image[510] != 0x55
        || image[511] != 0xaa
        || image[..446].iter().any(|&b| b != 0)
        || image[446] != 0x00
        || image[447..450].iter().any(|&b| b != 0)
        || image[446 + 4] != 0xee
        || image[451..454].iter().any(|&b| b != 0)
        || mbr_start != 1
        || mbr_size != expected_mbr_size
        || image[462..510].iter().any(|&b| b != 0)
    {
        return Err(LayoutError::InvalidProtectiveMbr);
    }

    // 2. Primary and Backup GPT headers.
    let last_lba = total_sectors - 1;
    let primary = parse_gpt_header(&image[SECTOR_SIZE..SECTOR_SIZE * 2], false)?;
    let backup_off = (last_lba as usize) * SECTOR_SIZE;
    let backup = parse_gpt_header(&image[backup_off..backup_off + SECTOR_SIZE], true)?;

    if primary.my_lba != 1
        || primary.alt_lba != last_lba
        || primary.entries_lba != 2
        || primary.num_entries != GPT_NUM_ENTRIES as u32
        || primary.entry_size != GPT_ENTRY_SIZE as u32
    {
        return Err(LayoutError::BadHeaderGeometry { backup: false });
    }
    let expected_backup_arr = last_lba - GPT_ARRAY_SECTORS;
    if backup.my_lba != last_lba
        || backup.alt_lba != 1
        || backup.entries_lba != expected_backup_arr
        || backup.num_entries != GPT_NUM_ENTRIES as u32
        || backup.entry_size != GPT_ENTRY_SIZE as u32
    {
        return Err(LayoutError::BadHeaderGeometry { backup: true });
    }
    if primary.disk_guid != backup.disk_guid {
        return Err(LayoutError::BackupMismatch("disk_guid"));
    }
    if primary.first_usable_lba != backup.first_usable_lba
        || primary.last_usable_lba != backup.last_usable_lba
    {
        return Err(LayoutError::BackupMismatch("usable_lba"));
    }
    let expected_first_usable = 2 + GPT_ARRAY_SECTORS;
    let expected_last_usable = expected_backup_arr - 1;
    if primary.first_usable_lba < expected_first_usable
        || primary.last_usable_lba > expected_last_usable
        || primary.first_usable_lba > primary.last_usable_lba
    {
        return Err(LayoutError::BadHeaderGeometry { backup: false });
    }

    // 3. Entry arrays + CRCs + Primary↔Backup byte equality.
    let arr_len = GPT_NUM_ENTRIES * GPT_ENTRY_SIZE;
    let p_arr_off = (primary.entries_lba as usize) * SECTOR_SIZE;
    let b_arr_off = (backup.entries_lba as usize) * SECTOR_SIZE;
    let p_arr = &image[p_arr_off..p_arr_off + arr_len];
    let b_arr = &image[b_arr_off..b_arr_off + arr_len];
    if crc32(p_arr) != primary.array_crc {
        return Err(LayoutError::BadEntryArrayCrc { backup: false });
    }
    if crc32(b_arr) != backup.array_crc {
        return Err(LayoutError::BadEntryArrayCrc { backup: true });
    }
    if p_arr != b_arr {
        return Err(LayoutError::BackupMismatch("partition_entries"));
    }

    // 4. Parse active partitions contiguously from slot 0 and enforce bounds,
    //    uniqueness, zeroed unused entries, strict UTF-16LE names, and non-overlap (`fos-4877`).
    let mut partitions = Vec::new();
    let mut saw_empty = false;
    for idx in 0..GPT_NUM_ENTRIES {
        let off = idx * GPT_ENTRY_SIZE;
        let entry = &p_arr[off..off + GPT_ENTRY_SIZE];
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&entry[0..16]);
        if type_guid == [0u8; 16] {
            if entry.iter().any(|&b| b != 0) {
                return Err(LayoutError::BadHeaderGeometry { backup: false });
            }
            saw_empty = true;
            continue;
        }
        if saw_empty {
            return Err(LayoutError::BadHeaderGeometry { backup: false });
        }
        let mut unique_guid = [0u8; 16];
        unique_guid.copy_from_slice(&entry[16..32]);
        let first_lba = u64::from_le_bytes(entry[32..40].try_into().unwrap_or([0; 8]));
        let last_lba = u64::from_le_bytes(entry[40..48].try_into().unwrap_or([0; 8]));
        let attributes = u64::from_le_bytes(entry[48..56].try_into().unwrap_or([0; 8]));
        let name = decode_utf16le_name(&entry[56..128])?;
        if unique_guid == [0u8; 16] {
            return Err(LayoutError::ZeroUniqueGuid(name));
        }
        if first_lba > last_lba
            || first_lba < primary.first_usable_lba
            || last_lba > primary.last_usable_lba
        {
            return Err(LayoutError::InvalidPartitionBounds {
                name,
                first_lba,
                last_lba,
            });
        }
        if partitions
            .iter()
            .any(|p: &PartitionSpec| p.unique_guid == unique_guid)
        {
            return Err(LayoutError::DuplicateUniqueGuid(name));
        }
        if partitions.iter().any(|p: &PartitionSpec| p.name == name) {
            return Err(LayoutError::DuplicatePartitionName(name));
        }
        partitions.push(PartitionSpec {
            name,
            type_guid,
            unique_guid,
            first_lba,
            last_lba,
            attributes,
        });
    }

    let mut by_start: Vec<&PartitionSpec> = partitions.iter().collect();
    by_start.sort_by_key(|p| (p.first_lba, p.last_lba));
    for pair in by_start.windows(2) {
        let a = pair[0];
        let b = pair[1];
        if a.last_lba >= b.first_lba {
            return Err(LayoutError::OverlappingExtents {
                first_name: a.name.clone(),
                second_name: b.name.clone(),
                overlap_start_lba: b.first_lba,
                overlap_end_lba: a.last_lba.min(b.last_lba),
            });
        }
    }

    // 5. All ten §21.3 raw areas must be present with their normative type GUIDs, no non-ESP
    //    partition may carry the EFI System Partition GUID, and ESP-A/ESP-B must carry valid FAT signatures.
    let expected_type_guids: [(&str, [u8; 16]); 10] = [
        ("ESP-A", TYPE_GUID_ESP),
        ("ESP-B", TYPE_GUID_ESP),
        ("SLOT-A", TYPE_GUID_SLOT),
        ("SLOT-B", TYPE_GUID_SLOT),
        ("COLD-JOURNAL", TYPE_GUID_COLD_JOURNAL),
        ("WARM-JOURNAL", TYPE_GUID_WARM_JOURNAL),
        ("WITNESS", TYPE_GUID_WITNESS),
        ("PRE-ROOT-VAULT", TYPE_GUID_VAULT),
        ("RECOVERY-LOG", TYPE_GUID_RECOVERY),
        ("DATA", TYPE_GUID_DATA),
    ];
    for (req, expected_guid) in expected_type_guids {
        let part = partitions
            .iter()
            .find(|p| p.name == req)
            .ok_or(LayoutError::MissingRequiredPartition(req))?;
        if part.type_guid != expected_guid {
            return Err(LayoutError::MissingRequiredPartition(req));
        }
    }
    if partitions
        .iter()
        .any(|p| p.type_guid == TYPE_GUID_ESP && p.name != "ESP-A" && p.name != "ESP-B")
    {
        return Err(LayoutError::BadHeaderGeometry { backup: false });
    }
    for esp in ["ESP-A", "ESP-B"] {
        let p = partitions
            .iter()
            .find(|p| p.name == esp)
            .ok_or(LayoutError::MissingRequiredPartition(esp))?;
        let off = p.byte_offset();
        if image[off + 510] != 0x55
            || image[off + 511] != 0xaa
            || &image[off + 54..off + 62] != b"FAT16   "
        {
            return Err(LayoutError::InvalidEspFatHeader(esp));
        }
    }

    let layout_identity = compute_layout_identity(total_sectors, &primary.disk_guid, &partitions);
    Ok(ValidatedGpt {
        total_sectors,
        disk_guid: primary.disk_guid,
        partitions,
        layout_identity,
    })
}
