//! Versioned `BootInfo` v1 binary grammar, strict parser, and branch-coverage
//! accounting (`fos-4rf`, plan §§6.4, 29.8).

use crate::sha256::sha256_hex;

pub const BOOT_INFO_MAGIC: [u8; 8] = *b"FOSBOOT1";
pub const BOOT_INFO_VERSION: u16 = 1;
pub const HEADER_FIXED_LEN: usize = 96;
pub const EXTENT_LEN: usize = 24;
pub const MAX_EXTENTS: usize = 64;
pub const MAX_CMDLINE_LEN: usize = 1024;
pub const BOOT_INFO_BRANCH_TOTAL: u32 = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentKind {
    UsableRam = 1,
    Reserved = 2,
    KernelImage = 3,
    BootFs = 4,
    AcpiReclaim = 5,
    Mmio = 6,
}

impl ExtentKind {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::UsableRam),
            2 => Some(Self::Reserved),
            3 => Some(Self::KernelImage),
            4 => Some(Self::BootFs),
            5 => Some(Self::AcpiReclaim),
            6 => Some(Self::Mmio),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryExtent {
    pub base: u64,
    pub len: u64,
    pub kind: ExtentKind,
    pub flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootInfo {
    pub version: u16,
    pub granule: u32,
    pub kernel_base: u64,
    pub kernel_size: u64,
    pub bootfs_base: u64,
    pub bootfs_size: u64,
    pub journal_gen: u64,
    pub trial_counter: u32,
    pub entropy_seed: [u8; 32],
    pub extents: Vec<MemoryExtent>,
    pub cmdline: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootInfoFailure {
    pub code: &'static str,
    pub byte_offset: usize,
    pub semantic_witness: String,
    pub message: String,
}

impl BootInfoFailure {
    pub fn replay_digest(&self) -> String {
        sha256_hex(format!("boot_info|{}|{}", self.code, self.semantic_witness).as_bytes())
    }
}

#[derive(Clone, Debug, Default)]
pub struct BootInfoCoverage {
    pub branch_mask: u32,
    pub inputs_run: u64,
}

impl BootInfoCoverage {
    pub fn hit(&mut self, bit: u32) {
        if bit < 32 {
            self.branch_mask |= 1u32 << bit;
        }
    }

    pub fn branches_hit(&self) -> u32 {
        self.branch_mask.count_ones()
    }
}

pub fn encode_boot_info(info: &BootInfo) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(HEADER_FIXED_LEN + info.extents.len() * EXTENT_LEN + info.cmdline.len());
    out.extend_from_slice(&BOOT_INFO_MAGIC); // 0..8
    out.extend_from_slice(&info.version.to_le_bytes()); // 8..10
    out.extend_from_slice(&(info.extents.len() as u16).to_le_bytes()); // 10..12
    out.extend_from_slice(&info.granule.to_le_bytes()); // 12..16
    out.extend_from_slice(&info.kernel_base.to_le_bytes()); // 16..24
    out.extend_from_slice(&info.kernel_size.to_le_bytes()); // 24..32
    out.extend_from_slice(&info.bootfs_base.to_le_bytes()); // 32..40
    out.extend_from_slice(&info.bootfs_size.to_le_bytes()); // 40..48
    out.extend_from_slice(&info.journal_gen.to_le_bytes()); // 48..56
    out.extend_from_slice(&info.trial_counter.to_le_bytes()); // 56..60
    out.extend_from_slice(&(info.cmdline.len() as u32).to_le_bytes()); // 60..64
    out.extend_from_slice(&info.entropy_seed); // 64..96
    for ext in &info.extents {
        out.extend_from_slice(&ext.base.to_le_bytes());
        out.extend_from_slice(&ext.len.to_le_bytes());
        out.extend_from_slice(&(ext.kind as u32).to_le_bytes());
        out.extend_from_slice(&ext.flags.to_le_bytes());
    }
    out.extend_from_slice(info.cmdline.as_bytes());
    out
}

fn read_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

/// Strictly parse a versioned `BootInfo` v1 byte payload.
/// Records branch coverage in `cov` and fails closed with exact semantic witnesses.
pub fn parse_boot_info(
    bytes: &[u8],
    cov: &mut BootInfoCoverage,
) -> Result<BootInfo, BootInfoFailure> {
    cov.inputs_run += 1;
    if bytes.len() < HEADER_FIXED_LEN {
        cov.hit(0);
        return Err(BootInfoFailure {
            code: "TruncatedHeader",
            byte_offset: bytes.len(),
            semantic_witness: format!("len<{}", HEADER_FIXED_LEN),
            message: format!(
                "BootInfo header truncated: {} bytes < {HEADER_FIXED_LEN}",
                bytes.len()
            ),
        });
    }
    if bytes.get(0..8) != Some(&BOOT_INFO_MAGIC) {
        cov.hit(1);
        return Err(BootInfoFailure {
            code: "BadMagic",
            byte_offset: 0,
            semantic_witness: "bad-magic".to_string(),
            message: "BootInfo magic mismatch (expected FOSBOOT1)".to_string(),
        });
    }
    let version = read_u16(bytes, 8).unwrap_or(0);
    if version != BOOT_INFO_VERSION {
        cov.hit(2);
        return Err(BootInfoFailure {
            code: "UnsupportedVersion",
            byte_offset: 8,
            semantic_witness: format!("ver={version}"),
            message: format!("unsupported BootInfo version {version}"),
        });
    }
    let extent_count = usize::from(read_u16(bytes, 10).unwrap_or(0));
    if extent_count == 0 || extent_count > MAX_EXTENTS {
        cov.hit(3);
        return Err(BootInfoFailure {
            code: "InvalidExtentCount",
            byte_offset: 10,
            semantic_witness: format!("extents={extent_count}"),
            message: format!("invalid extent count {extent_count} (allowed 1..={MAX_EXTENTS})"),
        });
    }
    let granule = read_u32(bytes, 12).unwrap_or(0);
    if granule != 4096 && granule != 16384 {
        cov.hit(4);
        return Err(BootInfoFailure {
            code: "InvalidGranule",
            byte_offset: 12,
            semantic_witness: format!("granule={granule}"),
            message: format!("unsupported page granule {granule} (expected 4096 or 16384)"),
        });
    }
    if granule == 4096 {
        cov.hit(5);
    } else {
        cov.hit(6);
    }

    let kernel_base = read_u64(bytes, 16).unwrap_or(0);
    let kernel_size = read_u64(bytes, 24).unwrap_or(0);
    let bootfs_base = read_u64(bytes, 32).unwrap_or(0);
    let bootfs_size = read_u64(bytes, 40).unwrap_or(0);
    let journal_gen = read_u64(bytes, 48).unwrap_or(0);
    let trial_counter = read_u32(bytes, 56).unwrap_or(0);
    let cmdline_len = read_u32(bytes, 60).unwrap_or(0) as usize;
    let entropy_seed: [u8; 32] = bytes
        .get(64..96)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0u8; 32]);

    let Some(kernel_end) = kernel_base.checked_add(kernel_size) else {
        cov.hit(7);
        return Err(BootInfoFailure {
            code: "ExtentOverflow",
            byte_offset: 16,
            semantic_witness: format!("kernel:{kernel_base:#x}+{kernel_size:#x}"),
            message: "kernel image range overflows u64 address space".to_string(),
        });
    };
    if kernel_size == 0 {
        cov.hit(7);
        return Err(BootInfoFailure {
            code: "ExtentOverflow",
            byte_offset: 16,
            semantic_witness: format!("kernel:{kernel_base:#x}+0x0"),
            message: "kernel image range is empty".to_string(),
        });
    }
    let Some(bootfs_end) = bootfs_base.checked_add(bootfs_size) else {
        cov.hit(7);
        return Err(BootInfoFailure {
            code: "ExtentOverflow",
            byte_offset: 32,
            semantic_witness: format!("bootfs:{bootfs_base:#x}+{bootfs_size:#x}"),
            message: "bootfs range overflows u64 address space".to_string(),
        });
    };
    if bootfs_size == 0 {
        cov.hit(7);
        return Err(BootInfoFailure {
            code: "ExtentOverflow",
            byte_offset: 32,
            semantic_witness: format!("bootfs:{bootfs_base:#x}+0x0"),
            message: "bootfs range is empty".to_string(),
        });
    }
    let g = u64::from(granule);
    if !kernel_base.is_multiple_of(g)
        || !kernel_size.is_multiple_of(g)
        || !bootfs_base.is_multiple_of(g)
        || !bootfs_size.is_multiple_of(g)
    {
        cov.hit(9);
        return Err(BootInfoFailure {
            code: "UnalignedKernelOrBootFs",
            byte_offset: 16,
            semantic_witness: format!("unaligned-kb:g={granule}"),
            message: format!("kernel or bootfs range is not aligned to granule {granule}"),
        });
    }
    if kernel_base < bootfs_end && bootfs_base < kernel_end {
        cov.hit(10);
        return Err(BootInfoFailure {
            code: "KernelBootFsOverlap",
            byte_offset: 16,
            semantic_witness: format!("kb-overlap:{kernel_base:#x}..{kernel_end:#x}"),
            message: "kernel image and bootfs physical ranges overlap".to_string(),
        });
    }
    if cmdline_len > MAX_CMDLINE_LEN {
        cov.hit(8);
        return Err(BootInfoFailure {
            code: "CmdlineTooLong",
            byte_offset: 60,
            semantic_witness: format!("cmdline_len={cmdline_len}"),
            message: format!("cmdline length {cmdline_len} exceeds limit {MAX_CMDLINE_LEN}"),
        });
    }

    let extents_bytes = extent_count * EXTENT_LEN;
    let expected_total = HEADER_FIXED_LEN + extents_bytes + cmdline_len;
    if bytes.len() < expected_total {
        cov.hit(8);
        return Err(BootInfoFailure {
            code: "TruncatedPayload",
            byte_offset: bytes.len(),
            semantic_witness: format!("need={expected_total}"),
            message: format!(
                "BootInfo payload truncated: {} < {expected_total}",
                bytes.len()
            ),
        });
    }

    let mut extents = Vec::with_capacity(extent_count);
    let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(extent_count);
    for idx in 0..extent_count {
        let off = HEADER_FIXED_LEN + idx * EXTENT_LEN;
        let base = read_u64(bytes, off).unwrap_or(0);
        let len = read_u64(bytes, off + 8).unwrap_or(0);
        let kind_raw = read_u32(bytes, off + 16).unwrap_or(0);
        let flags = read_u32(bytes, off + 20).unwrap_or(0);

        let Some(kind) = ExtentKind::from_u32(kind_raw) else {
            cov.hit(9);
            return Err(BootInfoFailure {
                code: "InvalidExtentKind",
                byte_offset: off + 16,
                semantic_witness: format!("kind={kind_raw}"),
                message: format!("unknown memory extent kind {kind_raw} at extent {idx}"),
            });
        };
        let Some(end) = base.checked_add(len) else {
            cov.hit(7);
            return Err(BootInfoFailure {
                code: "ExtentOverflow",
                byte_offset: off,
                semantic_witness: format!("extent:{base:#x}+{len:#x}"),
                message: format!("loader memory extent {idx} overflows u64 ({base:#x} + {len:#x})"),
            });
        };
        if len == 0
            || !base.is_multiple_of(u64::from(granule))
            || !len.is_multiple_of(u64::from(granule))
        {
            cov.hit(9);
            return Err(BootInfoFailure {
                code: "UnalignedOrEmptyExtent",
                byte_offset: off,
                semantic_witness: format!("unaligned:{base:#x}+{len:#x}:g={granule}"),
                message: format!("extent {idx} is empty or not aligned to granule {granule}"),
            });
        }
        for &(prev_base, prev_end) in &ranges {
            if base < prev_end && prev_base < end {
                cov.hit(10);
                return Err(BootInfoFailure {
                    code: "OverlappingExtents",
                    byte_offset: off,
                    semantic_witness: format!("overlap:{base:#x}..{end:#x}"),
                    message: format!("extent {idx} overlaps a previous memory extent"),
                });
            }
        }
        ranges.push((base, end));
        extents.push(MemoryExtent {
            base,
            len,
            kind,
            flags,
        });
    }

    let cmd_start = HEADER_FIXED_LEN + extents_bytes;
    let cmd_slice = bytes.get(cmd_start..expected_total).unwrap_or(&[]);
    let cmdline = match std::str::from_utf8(cmd_slice) {
        Ok(s) => s.to_string(),
        Err(_) => {
            cov.hit(10);
            return Err(BootInfoFailure {
                code: "InvalidCmdlineUtf8",
                byte_offset: cmd_start,
                semantic_witness: "non-utf8-cmdline".to_string(),
                message: "BootInfo command line contains invalid UTF-8".to_string(),
            });
        }
    };

    if bytes.len() > expected_total {
        cov.hit(11);
        return Err(BootInfoFailure {
            code: "TrailingBytes",
            byte_offset: expected_total,
            semantic_witness: format!("trailing={}", bytes.len() - expected_total),
            message: format!(
                "BootInfo carries {} unexpected trailing byte(s)",
                bytes.len() - expected_total
            ),
        });
    }

    Ok(BootInfo {
        version,
        granule,
        kernel_base,
        kernel_size,
        bootfs_base,
        bootfs_size,
        journal_gen,
        trial_counter,
        entropy_seed,
        extents,
        cmdline,
    })
}

/// Construct a canonical valid `BootInfo` v1 fixture for either 4 KiB or 16 KiB granule.
pub fn valid_boot_info(granule: u32) -> BootInfo {
    let g = u64::from(granule);
    BootInfo {
        version: BOOT_INFO_VERSION,
        granule,
        kernel_base: 0x0020_0000,
        kernel_size: g * 64,
        bootfs_base: 0x0100_0000,
        bootfs_size: g * 128,
        journal_gen: 1,
        trial_counter: 0,
        entropy_seed: [0x5au8; 32],
        extents: vec![
            MemoryExtent {
                base: 0x0010_0000,
                len: g * 16,
                kind: ExtentKind::UsableRam,
                flags: 0,
            },
            MemoryExtent {
                base: 0x0020_0000,
                len: g * 64,
                kind: ExtentKind::KernelImage,
                flags: 1,
            },
            MemoryExtent {
                base: 0x0100_0000,
                len: g * 128,
                kind: ExtentKind::BootFs,
                flags: 1,
            },
        ],
        cmdline: "console=serial0 log=info".to_string(),
    }
}

/// Canonical `fos-4rf` seeded defect: overflowing loader extent (`u64::MAX - 4095 + 8192`).
pub fn seeded_overflowing_extent_bytes() -> Vec<u8> {
    let mut info = valid_boot_info(4096);
    info.extents.push(MemoryExtent {
        base: u64::MAX - 4095,
        len: 8192,
        kind: ExtentKind::UsableRam,
        flags: 0,
    });
    encode_boot_info(&info)
}
