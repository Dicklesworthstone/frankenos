//! Pure-safe, strictly read-only PCIe NVMe (`class = 0x010802`) bring-up probe.
//!
//! Operates exclusively through [`LentNvme`] (`Loan` + `Device`): every MMIO
//! register access is bounds-checked inside the claimed BAR0 and kept clear of
//! MSI-X structures, every DMA buffer access stays inside the five lent 4 KiB
//! pages, and only read-only Identify + Create I/O Queue + NVM Read (LBA 0)
//! opcodes exist in this module. On every return path (success or error), the
//! controller undergoes normal shutdown (`CC.SHN = 1` -> `CSTS.SHST == 2`) and
//! disable (`CC.EN = 0` -> `CSTS.RDY == 0`), poisoning the loan if disable fails
//! before the caller closes the loan (which confirms `BUS_MASTER = 0` on the
//! endpoint and any verified upstream PCIe bridges).
#![forbid(unsafe_code)]

use crate::{Claim, Device, Function, LentNvme, NVME_CLASS, Port, fnv1a64, valid_attempt};
use core::fmt;

/// Five 4 KiB DMA pages lent to the NVMe probe:
/// - `0`: Admin Submission Queue (ASQ)
/// - `1`: Admin Completion Queue (ACQ)
/// - `2`: I/O Submission Queue 1 (IOSQ1)
/// - `3`: I/O Completion Queue 1 (IOCQ1)
/// - `4`: 4 KiB PRP1 data buffer (Identify Controller, Identify Namespace 1, LBA 0)
pub const NVME_PAGES: usize = 5;

/// Requested entries per submission/completion queue (clamped to `CAP.MQES + 1`).
pub const QUEUE_DEPTH: u16 = 16;

/// Default bounded poll limit for real hardware and QEMU MMIO/CQE waits.
pub const DEFAULT_POLL_LIMIT: u32 = 4_000_000;

/// Maximum upstream PCI-to-PCI bridges tracked between an NVMe endpoint and
/// its ECAM root bus so their bus-master bits can be temporarily enabled during
/// DMA and restored to 0 on [`LentNvme::close`].
pub const MAX_BRIDGES: usize = 4;

// NVMe Controller Registers (NVM Express Base Specification §3.1).
const REG_CAP_LO: u64 = 0x00;
const REG_CAP_HI: u64 = 0x04;
const REG_VS: u64 = 0x08;
const REG_INTMS: u64 = 0x0C;
const REG_CC: u64 = 0x14;
const REG_CSTS: u64 = 0x1C;
const REG_AQA: u64 = 0x24;
const REG_ASQ_LO: u64 = 0x28;
const REG_ASQ_HI: u64 = 0x2C;
const REG_ACQ_LO: u64 = 0x30;
const REG_ACQ_HI: u64 = 0x34;
const REG_DBL_BASE: u64 = 0x1000;

/// Minimum BAR0 size required to cover controller registers + QID 0/1 doorbells.
const MIN_BAR0_LEN: u64 = 0x2000;

// CC bit fields.
const CC_EN: u32 = 1 << 0;
const CC_SHN_NORMAL: u32 = 1 << 14;
/// `IOSQES = 6` (64-byte SQE), `IOCQES = 4` (16-byte CQE), `MPS = 0` (4 KiB),
/// `CSS = 0` (NVM Command Set), `AMS = 0` (Round Robin).
const CC_BASE_CONFIG: u32 = (4 << 20) | (6 << 16);

// CSTS bit fields.
const CSTS_RDY: u32 = 1 << 0;
const CSTS_CFS: u32 = 1 << 1;
const CSTS_SHST_MASK: u32 = 0b11 << 2;
const CSTS_SHST_COMPLETE: u32 = 0b10 << 2;

// Strictly read-only / queue-setup opcodes (NO write/flush/deallocate/format opcodes exist).
const ADMIN_CREATE_IOSQ: u8 = 0x01;
const ADMIN_CREATE_IOCQ: u8 = 0x05;
const ADMIN_IDENTIFY: u8 = 0x06;
const ADMIN_SET_FEATURES: u8 = 0x09;
const FEAT_NUM_QUEUES: u32 = 0x07;
const NVM_READ: u8 = 0x02;

/// Maximum sanitized ASCII model bytes emitted on the `FOS_NVME:probe` marker line.
pub const MAX_MODEL_LEN: usize = 24;

/// Maximum GPT partition entries scanned in the bounded bring-up probe.
const MAX_GPT_ENTRIES: u32 = 1024;

/// Maximum sanitized ASCII `ID=` bytes emitted on the `FOS_NVME:fs` marker line.
pub const MAX_OS_ID_LEN: usize = 24;

/// Upper bound on file bytes read during bring-up filesystem verification (`BOOT.CFG` / `/etc/os-release`).
const MAX_NVME_FILE_READ: u32 = 65_536;

/// Hard step cap when following FAT cluster chains (prevents cycles/hangs).
const MAX_FAT_CHAIN_STEPS: usize = 256;

/// Hard cap on ext4 directory blocks scanned per directory lookup (32 * 4 KiB = 128 KiB).
const MAX_EXT4_DIR_BLOCKS: u32 = 32;

/// Maximum symlink hops resolved when following `/etc/os-release`.
const MAX_EXT4_SYMLINK_HOPS: usize = 2;

const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_ROOT_INO: u32 = 2;
const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
const EXT4_FEATURE_INCOMPAT_FLEX_BG: u32 = 0x0200;
const EXT4_FEATURE_INCOMPAT_CSUM_SEED: u32 = 0x2000;
const EXT4_FEATURE_INCOMPAT_SUPPORTED: u32 = EXT4_FEATURE_INCOMPAT_FILETYPE
    | EXT4_FEATURE_INCOMPAT_EXTENTS
    | EXT4_FEATURE_INCOMPAT_64BIT
    | EXT4_FEATURE_INCOMPAT_FLEX_BG
    | EXT4_FEATURE_INCOMPAT_CSUM_SEED;
const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const EXT4_S_IFMT: u16 = 0xF000;
const EXT4_S_IFDIR: u16 = 0x4000;
const EXT4_S_IFREG: u16 = 0x8000;
const EXT4_S_IFLNK: u16 = 0xA000;

// GPT partition type GUIDs in UEFI mixed-endian byte layout (`uuid.bytes_le`).
/// EFI System Partition (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const GPT_TYPE_ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];
/// Linux Filesystem Data (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
pub const GPT_TYPE_LINUX_FS: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];
/// systemd Discoverable Partition Spec Linux Root x86-64 (`4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709`).
pub const GPT_TYPE_LINUX_ROOT_X64: [u8; 16] = [
    0xE3, 0xBC, 0x68, 0x4F, 0xCD, 0xE8, 0xB1, 0x4D, 0x96, 0xE7, 0xFB, 0xCA, 0xF9, 0x84, 0xB7, 0x09,
];
/// systemd Discoverable Partition Spec Linux Root ARM64 (`B921B045-1DF0-41C3-AF44-4C6F280D3FAE`).
pub const GPT_TYPE_LINUX_ROOT_ARM64: [u8; 16] = [
    0x45, 0xB0, 0x21, 0xB9, 0xF0, 0x1D, 0xC3, 0x41, 0xAF, 0x44, 0x4C, 0x6F, 0x28, 0x0D, 0x3F, 0xAE,
];
/// FrankenOS data partition type GUID (matches `fos-image` / `test_frm02_e2e.py`).
pub const GPT_TYPE_FOS_DATA: [u8; 16] = [
    0x07, 0x4F, 0x53, 0x46, 0x10, 0x21, 0x40, 0x07, 0x80, 0x07, 0x46, 0x52, 0x41, 0x4E, 0x4B, 0x07,
];

/// Verified GPT partition-table and filesystem superblock summary discovered via
/// strictly read-only multi-LBA NVMe reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeGptSummary {
    pub parts: u16,
    pub esp: Option<(u64, u64)>,
    pub esp_boot_sig: bool,
    pub esp_digest: Option<u64>,
    pub data: Option<(u64, u64)>,
    pub linux: Option<(u64, u64)>,
    pub ext4_magic: bool,
    pub ext4_block_size: u32,
}

/// Verified read-only FAT16/FAT32 ESP and multi-group ext2/3/4 file inspection
/// summary discovered directly through PCIe NVMe I/O Read queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeFsSummary {
    /// Detected FAT width on the ESP (`0` = absent/invalid, `12`, `16`, or `32`).
    pub fat_bits: u8,
    /// Size in bytes of `/EFI/FOS/BOOT.CFG` (or `/EFI/BOOT/BOOT.CFG` fallback).
    pub cfg_bytes: Option<u32>,
    /// FNV-1a-64 digest of `BOOT.CFG` (capped at `MAX_NVME_FILE_READ`).
    pub cfg_digest: Option<u64>,
    /// Size in bytes of `/EFI/FOS/FOS-BOOT.EFI`, `/EFI/BOOT/BOOTX64.EFI`, or `/EFI/BOOT/BOOTAA64.EFI`.
    pub efi_bytes: Option<u32>,
    /// Resolved regular-file inode number of `/etc/os-release` (or `/usr/lib/os-release`).
    pub ext4_ino: Option<u32>,
    /// Size in bytes of `/etc/os-release`.
    pub osrel_bytes: Option<u32>,
    /// FNV-1a-64 digest of `/etc/os-release` (capped at `MAX_NVME_FILE_READ`).
    pub osrel_digest: Option<u64>,
    /// Sanitized ASCII `ID=` value extracted from `/etc/os-release`.
    pub os_id: [u8; MAX_OS_ID_LEN],
    pub os_id_len: u8,
    /// First non-fatal filesystem validation failure (`fat_*` or `ext4_*`), if any.
    pub error: Option<&'static str>,
}

impl NvmeFsSummary {
    /// Empty initial summary.
    pub const EMPTY: Self = Self {
        fat_bits: 0,
        cfg_bytes: None,
        cfg_digest: None,
        efi_bytes: None,
        ext4_ino: None,
        osrel_bytes: None,
        osrel_digest: None,
        os_id: [0; MAX_OS_ID_LEN],
        os_id_len: 0,
        error: None,
    };

    /// Sanitized single-token ASCII `ID=` value (or `"none"` if absent).
    pub fn os_id_str(&self) -> &str {
        let len = usize::from(self.os_id_len).min(MAX_OS_ID_LEN);
        match core::str::from_utf8(&self.os_id[..len]) {
            Ok(s) if !s.is_empty() => s,
            _ => "none",
        }
    }
}

/// Summary returned by [`probe_readonly`] after completing Identify Controller,
/// Identify Namespace 1, I/O queue setup, a strictly read-only LBA 0 read,
/// CRC32-verified GPT / ESP / Linux ext4 superblock inspection, and read-only
/// FAT16/FAT32 + ext2/3/4 file inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeProbe {
    pub ver_major: u16,
    pub ver_minor: u8,
    pub model: [u8; MAX_MODEL_LEN],
    pub model_len: u8,
    pub namespaces: u32,
    pub sectors: u64,
    pub lba_bytes: u32,
    pub mbr_sig: bool,
    pub sector0_digest: u64,
    pub gpt: Result<Option<NvmeGptSummary>, &'static str>,
    pub fs: Option<NvmeFsSummary>,
}

impl NvmeProbe {
    /// Sanitized single-token ASCII model name (never empty; `"unknown"` fallback).
    pub fn model_str(&self) -> &str {
        let len = usize::from(self.model_len).min(MAX_MODEL_LEN);
        match core::str::from_utf8(&self.model[..len]) {
            Ok(s) if !s.is_empty() => s,
            _ => "unknown",
        }
    }
}

/// Records kept inside [`LentNvme`]: the verified upstream PCIe bridge chain
/// (leaf-to-root, cleared back to `BUS_MASTER = 0` on [`LentNvme::close`]) and
/// the probe result.
#[derive(Clone, Copy, Debug, Default)]
pub struct NvmeRecords {
    pub(crate) bridges: [Option<Function>; MAX_BRIDGES],
    pub(crate) probe: Option<Result<NvmeProbe, &'static str>>,
}

struct QueuePair {
    sq_pa: u64,
    cq_pa: u64,
    qid: u16,
    depth: u16,
    sq_tail: u16,
    cq_head: u16,
    phase: u16,
    next_cid: u16,
}

impl QueuePair {
    const fn new(sq_pa: u64, cq_pa: u64, qid: u16, depth: u16) -> Self {
        Self {
            sq_pa,
            cq_pa,
            qid,
            depth,
            sq_tail: 0,
            cq_head: 0,
            phase: 1,
            next_cid: 1,
        }
    }

    fn sq_doorbell(&self, bar0: u64, stride: u64) -> u64 {
        bar0 + REG_DBL_BASE + (2 * u64::from(self.qid)) * stride
    }

    fn cq_doorbell(&self, bar0: u64, stride: u64) -> u64 {
        bar0 + REG_DBL_BASE + (2 * u64::from(self.qid) + 1) * stride
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_and_wait<P: Port>(
        &mut self,
        loan: &mut LentNvme<P>,
        bar0: u64,
        stride: u64,
        poll_limit: u32,
        opcode: u8,
        nsid: u32,
        prp1: u64,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
    ) -> Result<(), &'static str> {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);

        let mut sqe = [0u8; 64];
        let cdw0 = u32::from(opcode) | (u32::from(cid) << 16);
        sqe[0..4].copy_from_slice(&cdw0.to_le_bytes());
        sqe[4..8].copy_from_slice(&nsid.to_le_bytes());
        sqe[24..32].copy_from_slice(&prp1.to_le_bytes());
        sqe[40..44].copy_from_slice(&cdw10.to_le_bytes());
        sqe[44..48].copy_from_slice(&cdw11.to_le_bytes());
        sqe[48..52].copy_from_slice(&cdw12.to_le_bytes());

        let sqe_pa = self.sq_pa + u64::from(self.sq_tail) * 64;
        loan.page_write(sqe_pa, &sqe).ok_or("nvme_dma_write")?;
        // Release fence before ringing the SQ tail doorbell so the full 64-byte SQE
        // is visible to DMA across weakly ordered architectures as well as x86_64.
        loan.store_u16_release(sqe_pa + 2, cid)
            .ok_or("nvme_dma_write")?;

        self.sq_tail = (self.sq_tail + 1) % self.depth;
        loan.write(self.sq_doorbell(bar0, stride), 4, u32::from(self.sq_tail))
            .ok_or("nvme_doorbell")?;

        let cqe_pa = self.cq_pa + u64::from(self.cq_head) * 16;
        for iter in 0..poll_limit {
            let status_phase = loan.load_u16_acquire(cqe_pa + 14).ok_or("nvme_dma_read")?;
            if (status_phase & 1) == self.phase {
                let mut dw2_cid = [0u8; 6];
                loan.page_read(cqe_pa + 8, &mut dw2_cid)
                    .ok_or("nvme_dma_read")?;
                let sqhd = u16::from_le_bytes([dw2_cid[0], dw2_cid[1]]);
                let sqid = u16::from_le_bytes([dw2_cid[2], dw2_cid[3]]);
                let got_cid = u16::from_le_bytes([dw2_cid[4], dw2_cid[5]]);

                self.cq_head += 1;
                if self.cq_head == self.depth {
                    self.cq_head = 0;
                    self.phase ^= 1;
                }
                loan.write(self.cq_doorbell(bar0, stride), 4, u32::from(self.cq_head))
                    .ok_or("nvme_doorbell")?;

                if sqid != self.qid {
                    return Err("nvme_cqe_sqid");
                }
                if sqhd >= self.depth {
                    return Err("nvme_cqe_sqhd");
                }
                if got_cid != cid {
                    return Err("nvme_cqe_cid");
                }
                if (status_phase >> 1) != 0 {
                    return Err("nvme_cqe_status");
                }
                return Ok(());
            }
            // Periodically inspect CSTS to fail closed immediately on fatal controller
            // status and pace CQE polling by PCIe MMIO turnaround rather than CPU speed.
            if (iter & 3) == 3 {
                let csts = loan.read(bar0 + REG_CSTS, 4).ok_or("nvme_mmio")?;
                if (csts & CSTS_CFS) != 0 {
                    return Err("nvme_cfs");
                }
            }
            core::hint::spin_loop();
        }
        Err("nvme_cmd_timeout")
    }
}

fn zero_page<P: Port>(loan: &mut LentNvme<P>, pa: u64) -> Result<(), &'static str> {
    let zeros = [0u8; 64];
    for off in (0..4096u64).step_by(64) {
        loan.page_write(pa + off, &zeros).ok_or("nvme_dma_write")?;
    }
    Ok(())
}

fn sanitize_model(raw: &[u8; 40]) -> ([u8; MAX_MODEL_LEN], u8) {
    let mut end = raw.len();
    while end > 0 && matches!(raw[end - 1], 0 | b' ') {
        end -= 1;
    }
    let mut start = 0;
    while start < end && matches!(raw[start], 0 | b' ') {
        start += 1;
    }
    let mut out = [0u8; MAX_MODEL_LEN];
    let mut len = 0usize;
    let mut prev_sep = false;
    for &b in &raw[start..end] {
        if len >= MAX_MODEL_LEN {
            break;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
            out[len] = b;
            len += 1;
            prev_sep = false;
        } else if matches!(b, b' ' | b'/' | b':') && !prev_sep && len > 0 {
            out[len] = b'_';
            len += 1;
            prev_sep = true;
        }
    }
    while len > 0 && out[len - 1] == b'_' {
        len -= 1;
    }
    if len == 0 {
        let fallback = b"unknown";
        out[..fallback.len()].copy_from_slice(fallback);
        return (out, fallback.len() as u8);
    }
    (out, len as u8)
}

fn wait_rdy<P: Port>(
    loan: &mut LentNvme<P>,
    bar0: u64,
    want_rdy: bool,
    poll_limit: u32,
) -> Result<(), &'static str> {
    for _ in 0..poll_limit {
        let csts = loan.read(bar0 + REG_CSTS, 4).ok_or("nvme_mmio")?;
        if want_rdy && (csts & CSTS_CFS) != 0 {
            return Err("nvme_cfs");
        }
        if ((csts & CSTS_RDY) != 0) == want_rdy {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(if want_rdy {
        "nvme_enable_timeout"
    } else {
        "nvme_reset_timeout"
    })
}

fn shutdown_and_disable<P: Port>(loan: &mut LentNvme<P>, bar0: u64, poll_limit: u32) {
    // Only request normal shutdown if the controller is ready and not in fatal status;
    // avoid spinning the full poll budget waiting for SHST on a controller that never
    // became ready (CSTS.RDY == 0).
    let ready_for_shutdown = loan
        .read(bar0 + REG_CSTS, 4)
        .is_some_and(|csts| (csts & CSTS_RDY) != 0 && (csts & CSTS_CFS) == 0);
    if ready_for_shutdown
        && loan
            .write(bar0 + REG_CC, 4, CC_BASE_CONFIG | CC_SHN_NORMAL | CC_EN)
            .is_some()
    {
        for _ in 0..poll_limit {
            let Some(csts) = loan.read(bar0 + REG_CSTS, 4) else {
                break;
            };
            if (csts & CSTS_CFS) != 0 || (csts & CSTS_SHST_MASK) == CSTS_SHST_COMPLETE {
                break;
            }
            core::hint::spin_loop();
        }
    }
    // Always disable controller (CC.EN = 0) and confirm CSTS.RDY = 0 before
    // returning DMA pages; poison the loan if the controller stays enabled.
    let disabled = loan.write(bar0 + REG_CC, 4, 0).is_some()
        && wait_rdy(loan, bar0, false, poll_limit).is_ok();
    if !disabled {
        loan.poison();
    }
}

/// Probe a claimed PCIe NVMe controller using the default hardware poll budget.
/// Records the outcome on `loan`; the caller must still call [`LentNvme::close`]
/// to clear bus mastering on the endpoint and any upstream bridges.
pub fn probe_readonly<P: Port>(loan: &mut LentNvme<P>) -> Result<NvmeProbe, &'static str> {
    probe_readonly_bounded(loan, DEFAULT_POLL_LIMIT)
}

/// Probe a claimed PCIe NVMe controller with an explicit bounded poll count
/// (used directly by simulator fault-injection tests).
pub fn probe_readonly_bounded<P: Port>(
    loan: &mut LentNvme<P>,
    poll_limit: u32,
) -> Result<NvmeProbe, &'static str> {
    let result = probe_inner(loan, poll_limit);
    loan.record_probe(result);
    result
}

fn probe_inner<P: Port>(
    loan: &mut LentNvme<P>,
    poll_limit: u32,
) -> Result<NvmeProbe, &'static str> {
    if poll_limit == 0 {
        return Err("nvme_timeout");
    }
    let claim = *loan.claim();
    if claim.function.class != NVME_CLASS {
        return Err("nvme_class");
    }
    let bar0 = claim.bars[0]
        .filter(|b| b.memory && b.len >= MIN_BAR0_LEN && claim.mapped[0].is_some())
        .ok_or("nvme_bar0")?
        .base;

    let cap_lo = loan.read(bar0 + REG_CAP_LO, 4).ok_or("nvme_mmio")?;
    let cap_hi = loan.read(bar0 + REG_CAP_HI, 4).ok_or("nvme_mmio")?;
    let cap = (u64::from(cap_hi) << 32) | u64::from(cap_lo);
    if cap == 0 || cap == u64::MAX {
        return Err("nvme_cap_absent");
    }

    let mqes = (cap & 0xFFFF) as u16;
    let dstrd = ((cap >> 32) & 0xF) as u32;
    let css = ((cap >> 37) & 0xFF) as u8;
    let mpsmin = ((cap >> 48) & 0xF) as u32;
    if mqes == 0 {
        return Err("nvme_mqes");
    }
    if mpsmin != 0 {
        return Err("nvme_mpsmin");
    }
    if (css & 1) == 0 {
        return Err("nvme_css");
    }
    if dstrd > 6 {
        return Err("nvme_dstrd");
    }
    let stride = 4u64 << dstrd;
    let depth = (u32::from(mqes) + 1).min(u32::from(QUEUE_DEPTH)) as u16;

    let vs = loan.read(bar0 + REG_VS, 4).ok_or("nvme_mmio")?;
    if vs == 0 || vs == u32::MAX {
        return Err("nvme_version");
    }
    let ver_major = (vs >> 16) as u16;
    let ver_minor = ((vs >> 8) & 0xFF) as u8;

    // Ensure controller is cleanly disabled before programming ASQ/ACQ (clearing
    // any residual CC.EN, CC.SHN, CSTS.RDY, CSTS.CFS, or CSTS.SHST left by UEFI).
    let cc = loan.read(bar0 + REG_CC, 4).ok_or("nvme_mmio")?;
    let csts = loan.read(bar0 + REG_CSTS, 4).ok_or("nvme_mmio")?;
    if cc != 0 || (csts & (CSTS_RDY | CSTS_CFS | CSTS_SHST_MASK)) != 0 {
        loan.write(bar0 + REG_CC, 4, 0).ok_or("nvme_mmio")?;
        wait_rdy(loan, bar0, false, poll_limit)?;
    }

    // Clear any residual firmware MSI-X enable/mask bits before touching INTMS
    // (NVMe §3.1.4.4 forbids writing INTMS while MSI-X is enabled, and Admin CQ
    // has no IEN toggle), then mask legacy interrupts and zero queue pages so
    // stale CQE phase bits cannot be misread as completions.
    loan.disable_msix().map_err(|_| "nvme_msix")?;
    loan.write(bar0 + REG_INTMS, 4, u32::MAX)
        .ok_or("nvme_mmio")?;
    let pages = loan.pages();
    for &page in &pages[..4] {
        zero_page(loan, page)?;
    }
    let aqa = (u32::from(depth - 1) << 16) | u32::from(depth - 1);
    loan.write(bar0 + REG_AQA, 4, aqa).ok_or("nvme_mmio")?;
    loan.write(bar0 + REG_ASQ_LO, 4, pages[0] as u32)
        .ok_or("nvme_mmio")?;
    loan.write(bar0 + REG_ASQ_HI, 4, (pages[0] >> 32) as u32)
        .ok_or("nvme_mmio")?;
    loan.write(bar0 + REG_ACQ_LO, 4, pages[1] as u32)
        .ok_or("nvme_mmio")?;
    loan.write(bar0 + REG_ACQ_HI, 4, (pages[1] >> 32) as u32)
        .ok_or("nvme_mmio")?;

    // Enable upstream PCIe bridge bus mastering (if behind a root port/switch)
    // and endpoint bus mastering before setting CC.EN = 1; roll back cleanly on
    // any early setup error so bus mastering never stays enabled past failure.
    loan.enable_bridges().map_err(|_| "nvme_bridge_master")?;
    if loan.bus_master(true).is_err() {
        if loan.disable_bridges().is_err() {
            loan.poison();
        }
        return Err("nvme_bus_master");
    }

    if loan
        .write(bar0 + REG_CC, 4, CC_BASE_CONFIG | CC_EN)
        .is_none()
    {
        let bm_err = loan.bus_master(false).is_err();
        let br_err = loan.disable_bridges().is_err();
        if bm_err || br_err {
            loan.poison();
        }
        return Err("nvme_mmio");
    }

    let outcome = run_enabled_probe(
        loan, bar0, stride, depth, pages, ver_major, ver_minor, poll_limit,
    );
    shutdown_and_disable(loan, bar0, poll_limit);
    outcome
}

#[allow(clippy::too_many_arguments)]
fn run_enabled_probe<P: Port>(
    loan: &mut LentNvme<P>,
    bar0: u64,
    stride: u64,
    depth: u16,
    pages: [u64; NVME_PAGES],
    ver_major: u16,
    ver_minor: u8,
    poll_limit: u32,
) -> Result<NvmeProbe, &'static str> {
    wait_rdy(loan, bar0, true, poll_limit)?;

    let mut admin = QueuePair::new(pages[0], pages[1], 0, depth);
    let data_pa = pages[4];

    // 1. Identify Controller (CNS = 1).
    zero_page(loan, data_pa)?;
    admin.submit_and_wait(
        loan,
        bar0,
        stride,
        poll_limit,
        ADMIN_IDENTIFY,
        0,
        data_pa,
        1,
        0,
        0,
    )?;
    let mut raw_model = [0u8; 40];
    loan.page_read(data_pa + 24, &mut raw_model)
        .ok_or("nvme_dma_read")?;
    let (model, model_len) = sanitize_model(&raw_model);
    let mut nn_bytes = [0u8; 4];
    loan.page_read(data_pa + 516, &mut nn_bytes)
        .ok_or("nvme_dma_read")?;
    let namespaces = u32::from_le_bytes(nn_bytes);
    if namespaces == 0 {
        return Err("nvme_no_namespaces");
    }

    // 2. Identify Active Namespace 1 (CNS = 0, NSID = 1).
    zero_page(loan, data_pa)?;
    admin.submit_and_wait(
        loan,
        bar0,
        stride,
        poll_limit,
        ADMIN_IDENTIFY,
        1,
        data_pa,
        0,
        0,
        0,
    )?;
    let mut nsze_bytes = [0u8; 8];
    loan.page_read(data_pa, &mut nsze_bytes)
        .ok_or("nvme_dma_read")?;
    let sectors = u64::from_le_bytes(nsze_bytes);
    if sectors == 0 {
        return Err("nvme_ns_empty");
    }
    let mut fmt_meta = [0u8; 2];
    loan.page_read(data_pa + 25, &mut fmt_meta)
        .ok_or("nvme_dma_read")?;
    let nlbaf = fmt_meta[0];
    let flbas = fmt_meta[1];
    let fmt_idx = if nlbaf <= 15 {
        usize::from(flbas & 0x0F)
    } else {
        usize::from((flbas & 0x0F) | ((flbas & 0x60) >> 1))
    };
    if fmt_idx > usize::from(nlbaf) || fmt_idx >= 64 {
        return Err("nvme_lbaf_range");
    }
    let mut lbaf = [0u8; 4];
    loan.page_read(data_pa + 128 + (fmt_idx as u64) * 4, &mut lbaf)
        .ok_or("nvme_dma_read")?;
    let meta_bytes = u16::from_le_bytes([lbaf[0], lbaf[1]]);
    let lbads = lbaf[2];
    if meta_bytes != 0 {
        return Err("nvme_lba_meta");
    }
    if !(9..=12).contains(&lbads) {
        return Err("nvme_lba_size");
    }
    let lba_bytes = 1u32 << lbads;

    // 3. Set Features — Number of Queues (FID = 0x07, SV = 0 non-persistent,
    //    NSQR = 0 -> 1 I/O SQ, NCQR = 0 -> 1 I/O CQ). Required before I/O queue
    //    creation by strict NVMe 1.x firmware (e.g., Samsung PM951).
    admin.submit_and_wait(
        loan,
        bar0,
        stride,
        poll_limit,
        ADMIN_SET_FEATURES,
        0,
        0,
        FEAT_NUM_QUEUES,
        0,
        0,
    )?;

    // 4. Create I/O Completion Queue 1 (QID = 1, PC = 1, IEN = 0).
    let q_cdw10 = (u32::from(depth - 1) << 16) | 1;
    admin.submit_and_wait(
        loan,
        bar0,
        stride,
        poll_limit,
        ADMIN_CREATE_IOCQ,
        0,
        pages[3],
        q_cdw10,
        1,
        0,
    )?;

    // 4. Create I/O Submission Queue 1 (QID = 1, CQID = 1, PC = 1).
    admin.submit_and_wait(
        loan,
        bar0,
        stride,
        poll_limit,
        ADMIN_CREATE_IOSQ,
        0,
        pages[2],
        q_cdw10,
        (1 << 16) | 1,
        0,
    )?;

    // 5. Strictly read-only NVM Read of LBA 0 (NSID = 1, SLBA = 0, NLB = 0 -> 1 block).
    let mut io = QueuePair::new(pages[2], pages[3], 1, depth);
    read_lba_into_data_page(&mut io, loan, bar0, stride, poll_limit, data_pa, 0, sectors)?;

    // Stream LBA 0 in 64-byte chunks to keep static stack usage minimal under EDK2.
    let (digest, mbr_sig) = hash_data_page(loan, data_pa, lba_bytes)?;

    // 6. Strictly read-only multi-LBA GPT CRC32, ESP, and Linux ext4 superblock scan.
    let gpt = inspect_gpt_readonly(
        &mut io, loan, bar0, stride, poll_limit, data_pa, sectors, lba_bytes,
    );

    // 7. Strictly read-only FAT16/FAT32 ESP and multi-group ext2/3/4 file inspection.
    let fs = match gpt {
        Ok(Some(summary)) => Some(inspect_fs_readonly(
            &mut io, loan, bar0, stride, poll_limit, data_pa, sectors, lba_bytes, &summary,
        )),
        _ => None,
    };

    Ok(NvmeProbe {
        ver_major,
        ver_minor,
        model,
        model_len,
        namespaces,
        sectors,
        lba_bytes,
        mbr_sig,
        sector0_digest: digest,
        gpt,
        fs,
    })
}

#[allow(clippy::too_many_arguments)]
fn read_lba_into_data_page<P: Port>(
    io: &mut QueuePair,
    loan: &mut LentNvme<P>,
    bar0: u64,
    stride: u64,
    poll_limit: u32,
    data_pa: u64,
    lba: u64,
    sectors: u64,
) -> Result<(), &'static str> {
    if lba >= sectors {
        return Err("nvme_out_of_range");
    }
    zero_page(loan, data_pa)?;
    io.submit_and_wait(
        loan,
        bar0,
        stride,
        poll_limit,
        NVM_READ,
        1,
        data_pa,
        lba as u32,
        (lba >> 32) as u32,
        0,
    )
}

fn hash_data_page<P: Port>(
    loan: &mut LentNvme<P>,
    data_pa: u64,
    lba_bytes: u32,
) -> Result<(u64, bool), &'static str> {
    let mut digest = 0xCBF2_9CE4_8422_2325u64;
    let mut boot_sig = false;
    let mut chunk = [0u8; 64];
    for off in (0..u64::from(lba_bytes)).step_by(64) {
        loan.page_read(data_pa + off, &mut chunk)
            .ok_or("nvme_dma_read")?;
        digest = fnv1a64_extend(digest, &chunk);
        if off == 448 {
            boot_sig = chunk[62] == 0x55 && chunk[63] == 0xAA;
        }
    }
    Ok((digest, boot_sig))
}

fn crc32_ieee_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

/// Pure-safe IEEE 802.3 CRC32 (matches UEFI GPT header & partition-array CRC32).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    !crc32_ieee_update(!0u32, bytes)
}

fn is_linux_gpt_type(guid: &[u8; 16]) -> bool {
    *guid == GPT_TYPE_LINUX_FS
        || *guid == GPT_TYPE_LINUX_ROOT_X64
        || *guid == GPT_TYPE_LINUX_ROOT_ARM64
}

#[allow(clippy::too_many_arguments)]
fn inspect_gpt_readonly<P: Port>(
    io: &mut QueuePair,
    loan: &mut LentNvme<P>,
    bar0: u64,
    stride: u64,
    poll_limit: u32,
    data_pa: u64,
    sectors: u64,
    lba_bytes: u32,
) -> Result<Option<NvmeGptSummary>, &'static str> {
    if sectors < 3 {
        return Ok(None);
    }
    read_lba_into_data_page(io, loan, bar0, stride, poll_limit, data_pa, 1, sectors)?;

    let mut hdr = [0u8; 92];
    loan.page_read(data_pa, &mut hdr).ok_or("nvme_dma_read")?;
    if &hdr[0..8] != b"EFI PART" {
        return Ok(None);
    }
    let revision = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let header_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let expected_hdr_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let reserved = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let my_lba = u64::from_le_bytes([
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31],
    ]);
    let alt_lba = u64::from_le_bytes([
        hdr[32], hdr[33], hdr[34], hdr[35], hdr[36], hdr[37], hdr[38], hdr[39],
    ]);
    let first_usable = u64::from_le_bytes([
        hdr[40], hdr[41], hdr[42], hdr[43], hdr[44], hdr[45], hdr[46], hdr[47],
    ]);
    let last_usable = u64::from_le_bytes([
        hdr[48], hdr[49], hdr[50], hdr[51], hdr[52], hdr[53], hdr[54], hdr[55],
    ]);
    let entry_lba = u64::from_le_bytes([
        hdr[72], hdr[73], hdr[74], hdr[75], hdr[76], hdr[77], hdr[78], hdr[79],
    ]);
    let num_entries = u32::from_le_bytes([hdr[80], hdr[81], hdr[82], hdr[83]]);
    let entry_size = u32::from_le_bytes([hdr[84], hdr[85], hdr[86], hdr[87]]);
    let expected_array_crc = u32::from_le_bytes([hdr[88], hdr[89], hdr[90], hdr[91]]);

    if revision != 0x0001_0000
        || header_size < 92
        || header_size > lba_bytes
        || reserved != 0
        || my_lba != 1
        || alt_lba <= 1
        || alt_lba >= sectors
    {
        return Err("gpt_header");
    }

    // Verify IEEE 802.3 CRC32 over header_size bytes with bytes 16..20 zeroed.
    let mut hdr_for_crc = hdr;
    hdr_for_crc[16..20].copy_from_slice(&[0; 4]);
    let mut crc = crc32_ieee_update(!0u32, &hdr_for_crc);
    let mut pos = 92u64;
    let mut extra = [0u8; 64];
    while pos < u64::from(header_size) {
        let take = (u64::from(header_size) - pos).min(64) as usize;
        loan.page_read(data_pa + pos, &mut extra[..take])
            .ok_or("nvme_dma_read")?;
        crc = crc32_ieee_update(crc, &extra[..take]);
        pos += take as u64;
    }
    if !crc != expected_hdr_crc {
        return Err("gpt_header_crc");
    }

    if first_usable < 2
        || first_usable > last_usable
        || last_usable >= sectors
        || entry_lba < 2
        || num_entries == 0
        || num_entries > MAX_GPT_ENTRIES
        || entry_size < 128
        || !entry_size.is_power_of_two()
        || entry_size > lba_bytes
    {
        return Err("gpt_layout");
    }
    let array_bytes = u64::from(num_entries) * u64::from(entry_size);
    let array_blocks = array_bytes.div_ceil(u64::from(lba_bytes));
    let Some(entry_end) = entry_lba.checked_add(array_blocks) else {
        return Err("gpt_layout");
    };
    if entry_end > sectors
        || (entry_lba <= last_usable && entry_end > first_usable)
        || (entry_lba..entry_end).contains(&alt_lba)
        || (first_usable..=last_usable).contains(&alt_lba)
    {
        return Err("gpt_layout");
    }

    // Stream partition entry array sector-by-sector, verifying array CRC32 and bounds.
    let mut array_crc = !0u32;
    let mut rem_bytes = array_bytes;
    let mut parts = 0u16;
    let mut esp: Option<(u64, u64)> = None;
    let mut data: Option<(u64, u64)> = None;
    let mut linux: Option<(u64, u64)> = None;
    let mut seen_spans: [(u64, u64); 128] = [(0, 0); 128];
    let mut seen_count = 0usize;
    let mut bounds_err: Option<&'static str> = None;
    let entries_per_block = lba_bytes / entry_size;
    let mut entries_left = num_entries;

    for blk in 0..array_blocks {
        read_lba_into_data_page(
            io,
            loan,
            bar0,
            stride,
            poll_limit,
            data_pa,
            entry_lba + blk,
            sectors,
        )?;
        let blk_bytes = rem_bytes.min(u64::from(lba_bytes));
        let mut off = 0u64;
        while off < blk_bytes {
            let take = (blk_bytes - off).min(64) as usize;
            loan.page_read(data_pa + off, &mut extra[..take])
                .ok_or("nvme_dma_read")?;
            array_crc = crc32_ieee_update(array_crc, &extra[..take]);
            off += take as u64;
        }
        rem_bytes -= blk_bytes;

        let count = entries_left.min(entries_per_block);
        for slot in 0..count {
            let entry_off = u64::from(slot) * u64::from(entry_size);
            let mut ent = [0u8; 48];
            loan.page_read(data_pa + entry_off, &mut ent)
                .ok_or("nvme_dma_read")?;
            let mut type_guid = [0u8; 16];
            type_guid.copy_from_slice(&ent[0..16]);
            if type_guid == [0; 16] {
                continue;
            }
            let first = u64::from_le_bytes([
                ent[32], ent[33], ent[34], ent[35], ent[36], ent[37], ent[38], ent[39],
            ]);
            let last = u64::from_le_bytes([
                ent[40], ent[41], ent[42], ent[43], ent[44], ent[45], ent[46], ent[47],
            ]);
            if first < first_usable || first > last || last > last_usable {
                bounds_err.get_or_insert("gpt_bounds");
                continue;
            }
            let Some(blocks) = (last - first).checked_add(1) else {
                bounds_err.get_or_insert("gpt_bounds");
                continue;
            };
            let overlaps_seen = seen_spans[..seen_count]
                .iter()
                .any(|&(s_first, s_last)| first <= s_last && s_first <= last);
            let overlaps_named =
                [esp, data, linux]
                    .into_iter()
                    .flatten()
                    .any(|(n_first, n_blocks)| {
                        let n_last = n_first + n_blocks - 1;
                        first <= n_last && n_first <= last
                    });
            if overlaps_seen || overlaps_named {
                bounds_err.get_or_insert("gpt_bounds");
                continue;
            }
            if seen_count < seen_spans.len() {
                seen_spans[seen_count] = (first, last);
                seen_count += 1;
            } else {
                // Fail closed rather than silently skipping overlap checks once the bounded
                // stack table is full (Doctrine C8).
                bounds_err.get_or_insert("gpt_bounds");
                continue;
            }
            parts = parts.saturating_add(1);
            if type_guid == GPT_TYPE_ESP && esp.is_none() {
                esp = Some((first, blocks));
            } else if type_guid == GPT_TYPE_FOS_DATA && data.is_none() {
                data = Some((first, blocks));
            } else if is_linux_gpt_type(&type_guid) && linux.is_none() {
                linux = Some((first, blocks));
            }
        }
        entries_left -= count;
    }

    if !array_crc != expected_array_crc {
        return Err("gpt_array_crc");
    }
    if let Some(err) = bounds_err {
        return Err(err);
    }

    // Read ESP first block (FAT BPB / boot signature + FNV-1a digest) if present.
    let mut esp_boot_sig = false;
    let mut esp_digest = None;
    if let Some((esp_first, _)) = esp {
        read_lba_into_data_page(
            io, loan, bar0, stride, poll_limit, data_pa, esp_first, sectors,
        )?;
        let (d, sig) = hash_data_page(loan, data_pa, lba_bytes)?;
        esp_digest = Some(d);
        esp_boot_sig = sig;
    }

    // Read Linux partition ext2/3/4 superblock (byte offset 1024) if present.
    let mut ext4_magic = false;
    let mut ext4_block_size = 0u32;
    if let Some((lx_first, lx_blocks)) = linux
        && lx_blocks.saturating_mul(u64::from(lba_bytes)) >= 2048
    {
        let sb_lba = lx_first + (1024 / u64::from(lba_bytes));
        let sb_off = 1024 % u64::from(lba_bytes);
        read_lba_into_data_page(io, loan, bar0, stride, poll_limit, data_pa, sb_lba, sectors)?;
        let mut sb = [0u8; 64];
        loan.page_read(data_pa + sb_off, &mut sb)
            .ok_or("nvme_dma_read")?;
        let log_bs = u32::from_le_bytes([sb[24], sb[25], sb[26], sb[27]]);
        let magic = u16::from_le_bytes([sb[56], sb[57]]);
        if magic == 0xEF53 && log_bs <= 6 {
            ext4_magic = true;
            ext4_block_size = 1024u32 << log_bs;
        }
    }

    Ok(Some(NvmeGptSummary {
        parts,
        esp,
        esp_boot_sig,
        esp_digest,
        data,
        linux,
        ext4_magic,
        ext4_block_size,
    }))
}

fn fnv1a64_extend(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3);
    }
    h
}

/// Strictly read-only byte-addressable partition window backed by the single
/// lent 4 KiB DMA page (`data_pa`), caching the last-read NVMe LBA so small
/// sequential structure reads do not re-issue duplicate DMA commands.
struct NvmePartReader<'a, P: Port> {
    io: &'a mut QueuePair,
    loan: &'a mut LentNvme<P>,
    bar0: u64,
    stride: u64,
    poll_limit: u32,
    data_pa: u64,
    sectors: u64,
    lba_bytes: u32,
    cached_lba: Option<u64>,
}

impl<'a, P: Port> NvmePartReader<'a, P> {
    fn read_bytes(
        &mut self,
        part_first: u64,
        part_blocks: u64,
        byte_off: u64,
        dst: &mut [u8],
        bounds_err: &'static str,
    ) -> Result<(), &'static str> {
        let lba_u64 = u64::from(self.lba_bytes);
        let part_bytes = part_blocks.checked_mul(lba_u64).ok_or(bounds_err)?;
        let end = byte_off.checked_add(dst.len() as u64).ok_or(bounds_err)?;
        if end > part_bytes {
            return Err(bounds_err);
        }
        let mut written = 0usize;
        while written < dst.len() {
            let cur = byte_off + written as u64;
            let rel_lba = cur / lba_u64;
            let lba_off = cur % lba_u64;
            let abs_lba = part_first.checked_add(rel_lba).ok_or(bounds_err)?;
            if self.cached_lba != Some(abs_lba) {
                self.cached_lba = None;
                read_lba_into_data_page(
                    self.io,
                    self.loan,
                    self.bar0,
                    self.stride,
                    self.poll_limit,
                    self.data_pa,
                    abs_lba,
                    self.sectors,
                )?;
                self.cached_lba = Some(abs_lba);
            }
            let take = (lba_u64 - lba_off).min((dst.len() - written) as u64) as usize;
            self.loan
                .page_read(self.data_pa + lba_off, &mut dst[written..written + take])
                .ok_or("nvme_dma_read")?;
            written += take;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct FatLayout {
    part_first: u64,
    part_blocks: u64,
    fat_bits: u8,
    bytes_per_sec: u64,
    sec_per_clus: u64,
    rsvd_sec_cnt: u64,
    fat_byte_len: u64,
    root_ent_cnt: u32,
    root_dir_byte_off: u64,
    first_data_byte_off: u64,
    count_of_clusters: u64,
    root_clus: u32,
}

#[derive(Clone, Copy)]
struct FatEntry {
    is_dir: bool,
    first_clus: u32,
    size: u32,
}

impl FatLayout {
    fn cluster_byte_off(&self, clus: u32) -> Result<u64, &'static str> {
        let c = u64::from(clus);
        if c < 2 || c >= self.count_of_clusters.saturating_add(2) {
            return Err("fat_bounds");
        }
        let clus_bytes = self
            .sec_per_clus
            .checked_mul(self.bytes_per_sec)
            .ok_or("fat_bounds")?;
        (c - 2)
            .checked_mul(clus_bytes)
            .and_then(|rel| self.first_data_byte_off.checked_add(rel))
            .ok_or("fat_bounds")
    }

    fn cluster_bytes(&self) -> Result<u64, &'static str> {
        self.sec_per_clus
            .checked_mul(self.bytes_per_sec)
            .ok_or("fat_bounds")
    }
}

fn fat_parse_bpb<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    part_first: u64,
    part_blocks: u64,
) -> Result<Option<FatLayout>, &'static str> {
    let mut bpb = [0u8; 64];
    reader.read_bytes(part_first, part_blocks, 0, &mut bpb, "fat_bounds")?;
    let mut boot_magic = [0u8; 2];
    reader.read_bytes(part_first, part_blocks, 510, &mut boot_magic, "fat_bounds")?;
    if boot_magic != [0x55, 0xAA] {
        return Ok(None);
    }

    let bytes_per_sec = u16::from_le_bytes([bpb[11], bpb[12]]);
    let sec_per_clus = bpb[13];
    let rsvd_sec_cnt = u16::from_le_bytes([bpb[14], bpb[15]]);
    let num_fats = bpb[16];
    let root_ent_cnt = u16::from_le_bytes([bpb[17], bpb[18]]);
    let tot_sec_16 = u16::from_le_bytes([bpb[19], bpb[20]]);
    let fat_sz_16 = u16::from_le_bytes([bpb[22], bpb[23]]);
    let tot_sec_32 = u32::from_le_bytes([bpb[32], bpb[33], bpb[34], bpb[35]]);
    let fat_sz_32 = u32::from_le_bytes([bpb[36], bpb[37], bpb[38], bpb[39]]);
    let root_clus = u32::from_le_bytes([bpb[44], bpb[45], bpb[46], bpb[47]]) & 0x0FFF_FFFF;

    if !matches!(bytes_per_sec, 512 | 1024 | 2048 | 4096)
        || sec_per_clus == 0
        || !sec_per_clus.is_power_of_two()
        || rsvd_sec_cnt == 0
        || !(1..=4).contains(&num_fats)
    {
        return Ok(None);
    }

    let bps = u64::from(bytes_per_sec);
    let spc = u64::from(sec_per_clus);
    let rsvd = u64::from(rsvd_sec_cnt);
    let tot_sec = if tot_sec_16 != 0 {
        u64::from(tot_sec_16)
    } else {
        u64::from(tot_sec_32)
    };
    let fat_sz = if fat_sz_16 != 0 {
        u64::from(fat_sz_16)
    } else {
        u64::from(fat_sz_32)
    };
    let part_bytes = part_blocks
        .checked_mul(u64::from(reader.lba_bytes))
        .ok_or("fat_bounds")?;
    if tot_sec == 0 || fat_sz == 0 || tot_sec.checked_mul(bps).is_none_or(|b| b > part_bytes) {
        return Ok(None);
    }

    let root_dir_secs = (u64::from(root_ent_cnt) * 32).div_ceil(bps);
    let fats_secs = u64::from(num_fats)
        .checked_mul(fat_sz)
        .ok_or("fat_bounds")?;
    let root_dir_sec = rsvd.checked_add(fats_secs).ok_or("fat_bounds")?;
    let first_data_sec = root_dir_sec
        .checked_add(root_dir_secs)
        .ok_or("fat_bounds")?;
    if first_data_sec >= tot_sec {
        return Ok(None);
    }
    let count_of_clusters = (tot_sec - first_data_sec) / spc;
    let fat_bits = if count_of_clusters < 4085 {
        if count_of_clusters == 0 || root_ent_cnt == 0 || fat_sz_16 == 0 {
            return Ok(None);
        }
        12
    } else if count_of_clusters < 65_525 {
        if root_ent_cnt == 0 || fat_sz_16 == 0 {
            return Ok(None);
        }
        16
    } else {
        if root_ent_cnt != 0
            || fat_sz_16 != 0
            || root_clus < 2
            || u64::from(root_clus) >= count_of_clusters.saturating_add(2)
        {
            return Ok(None);
        }
        32
    };

    Ok(Some(FatLayout {
        part_first,
        part_blocks,
        fat_bits,
        bytes_per_sec: bps,
        sec_per_clus: spc,
        rsvd_sec_cnt: rsvd,
        fat_byte_len: fat_sz.checked_mul(bps).ok_or("fat_bounds")?,
        root_ent_cnt: u32::from(root_ent_cnt),
        root_dir_byte_off: root_dir_sec.checked_mul(bps).ok_or("fat_bounds")?,
        first_data_byte_off: first_data_sec.checked_mul(bps).ok_or("fat_bounds")?,
        count_of_clusters,
        root_clus,
    }))
}

fn fat_next_cluster<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    fat: &FatLayout,
    clus: u32,
) -> Result<Option<u32>, &'static str> {
    let c = u64::from(clus);
    if c < 2 || c >= fat.count_of_clusters.saturating_add(2) {
        return Err("fat_bounds");
    }
    let fat_base = fat
        .rsvd_sec_cnt
        .checked_mul(fat.bytes_per_sec)
        .ok_or("fat_bounds")?;
    let next = match fat.fat_bits {
        16 => {
            let rel = c.checked_mul(2).ok_or("fat_bounds")?;
            if rel.checked_add(2).is_none_or(|end| end > fat.fat_byte_len) {
                return Err("fat_bounds");
            }
            let mut raw = [0u8; 2];
            reader.read_bytes(
                fat.part_first,
                fat.part_blocks,
                fat_base + rel,
                &mut raw,
                "fat_bounds",
            )?;
            let v = u16::from_le_bytes(raw);
            if v >= 0xFFF8 {
                return Ok(None);
            }
            if v == 0xFFF7 || v < 2 {
                return Err("fat_chain");
            }
            u32::from(v)
        }
        32 => {
            let rel = c.checked_mul(4).ok_or("fat_bounds")?;
            if rel.checked_add(4).is_none_or(|end| end > fat.fat_byte_len) {
                return Err("fat_bounds");
            }
            let mut raw = [0u8; 4];
            reader.read_bytes(
                fat.part_first,
                fat.part_blocks,
                fat_base + rel,
                &mut raw,
                "fat_bounds",
            )?;
            let v = u32::from_le_bytes(raw) & 0x0FFF_FFFF;
            if v >= 0x0FFF_FFF8 {
                return Ok(None);
            }
            if v == 0x0FFF_FFF7 || v < 2 {
                return Err("fat_chain");
            }
            v
        }
        _ => return Ok(None),
    };
    if next == clus {
        return Err("fat_loop");
    }
    if u64::from(next) >= fat.count_of_clusters.saturating_add(2) {
        return Err("fat_bounds");
    }
    Ok(Some(next))
}

fn fat_name83_eq(entry_name: &[u8; 11], want_upper: &[u8; 11]) -> bool {
    let mut i = 0usize;
    while i < 11 {
        if entry_name[i].to_ascii_uppercase() != want_upper[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn fat_scan_dir_span<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    fat: &FatLayout,
    base_off: u64,
    byte_len: u64,
    want: &[u8; 11],
) -> Result<(Option<FatEntry>, bool), &'static str> {
    let entries = byte_len / 32;
    let mut ent = [0u8; 32];
    for idx in 0..entries {
        reader.read_bytes(
            fat.part_first,
            fat.part_blocks,
            base_off + idx * 32,
            &mut ent,
            "fat_bounds",
        )?;
        if ent[0] == 0x00 {
            return Ok((None, true));
        }
        if ent[0] == 0xE5 {
            continue;
        }
        let attr = ent[11];
        if (attr & 0x0F) == 0x0F || (attr & 0x08) != 0 {
            continue;
        }
        let mut name = [0u8; 11];
        name.copy_from_slice(&ent[0..11]);
        if fat_name83_eq(&name, want) {
            let hi = u16::from_le_bytes([ent[20], ent[21]]);
            let lo = u16::from_le_bytes([ent[26], ent[27]]);
            let first_clus = if fat.fat_bits == 32 {
                ((u32::from(hi) << 16) | u32::from(lo)) & 0x0FFF_FFFF
            } else {
                u32::from(lo)
            };
            let size = u32::from_le_bytes([ent[28], ent[29], ent[30], ent[31]]);
            return Ok((
                Some(FatEntry {
                    is_dir: (attr & 0x10) != 0,
                    first_clus,
                    size,
                }),
                true,
            ));
        }
    }
    Ok((None, false))
}

fn fat_lookup_root<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    fat: &FatLayout,
    want: &[u8; 11],
) -> Result<Option<FatEntry>, &'static str> {
    if fat.fat_bits == 16 {
        let len = u64::from(fat.root_ent_cnt) * 32;
        let (found, _) = fat_scan_dir_span(reader, fat, fat.root_dir_byte_off, len, want)?;
        Ok(found)
    } else {
        fat_lookup_dir_cluster(reader, fat, fat.root_clus, want)
    }
}

fn fat_lookup_dir_cluster<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    fat: &FatLayout,
    start_clus: u32,
    want: &[u8; 11],
) -> Result<Option<FatEntry>, &'static str> {
    let clus_bytes = fat.cluster_bytes()?;
    let mut clus = start_clus;
    let mut visited = [0u32; 64];
    let mut seen = 0usize;
    for _ in 0..MAX_FAT_CHAIN_STEPS {
        if visited[..seen].contains(&clus) {
            return Err("fat_loop");
        }
        if seen < visited.len() {
            visited[seen] = clus;
            seen += 1;
        }
        let base = fat.cluster_byte_off(clus)?;
        let (found, ended) = fat_scan_dir_span(reader, fat, base, clus_bytes, want)?;
        if found.is_some() || ended {
            return Ok(found);
        }
        match fat_next_cluster(reader, fat, clus)? {
            Some(next) => clus = next,
            None => return Ok(None),
        }
    }
    Err("fat_loop")
}

fn fat_digest_file<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    fat: &FatLayout,
    entry: FatEntry,
) -> Result<(u32, u64), &'static str> {
    let capped = entry.size.min(MAX_NVME_FILE_READ);
    let mut digest = 0xCBF2_9CE4_8422_2325u64;
    if capped == 0 {
        return Ok((entry.size, digest));
    }
    let clus_bytes = fat.cluster_bytes()?;
    let mut rem = u64::from(capped);
    let mut clus = entry.first_clus;
    let mut visited = [0u32; 64];
    let mut seen = 0usize;
    let mut buf = [0u8; 64];
    for _ in 0..MAX_FAT_CHAIN_STEPS {
        if visited[..seen].contains(&clus) {
            return Err("fat_loop");
        }
        if seen < visited.len() {
            visited[seen] = clus;
            seen += 1;
        }
        let base = fat.cluster_byte_off(clus)?;
        let take_clus = rem.min(clus_bytes);
        let mut off = 0u64;
        while off < take_clus {
            let chunk = (take_clus - off).min(64) as usize;
            reader.read_bytes(
                fat.part_first,
                fat.part_blocks,
                base + off,
                &mut buf[..chunk],
                "fat_bounds",
            )?;
            digest = fnv1a64_extend(digest, &buf[..chunk]);
            off += chunk as u64;
        }
        rem -= take_clus;
        if rem == 0 {
            return Ok((entry.size, digest));
        }
        match fat_next_cluster(reader, fat, clus)? {
            Some(next) => clus = next,
            None => return Err("fat_chain"),
        }
    }
    Err("fat_loop")
}

#[inline(never)]
fn inspect_fat_esp_readonly<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    esp_first: u64,
    esp_blocks: u64,
    out: &mut NvmeFsSummary,
) -> Result<(), &'static str> {
    let Some(fat) = fat_parse_bpb(reader, esp_first, esp_blocks)? else {
        return Ok(());
    };
    out.fat_bits = fat.fat_bits;
    if fat.fat_bits != 16 && fat.fat_bits != 32 {
        return Ok(());
    }

    let Some(efi_dir) = fat_lookup_root(reader, &fat, b"EFI        ")? else {
        return Ok(());
    };
    if !efi_dir.is_dir || efi_dir.first_clus < 2 {
        return Ok(());
    }

    if let Some(fos_dir) = fat_lookup_dir_cluster(reader, &fat, efi_dir.first_clus, b"FOS        ")?
        && fos_dir.is_dir
        && fos_dir.first_clus >= 2
    {
        if let Some(cfg) = fat_lookup_dir_cluster(reader, &fat, fos_dir.first_clus, b"BOOT    CFG")?
            && !cfg.is_dir
        {
            let (sz, dg) = fat_digest_file(reader, &fat, cfg)?;
            out.cfg_bytes = Some(sz);
            out.cfg_digest = Some(dg);
        }
        if let Some(efi) = fat_lookup_dir_cluster(reader, &fat, fos_dir.first_clus, b"FOS-BOOTEFI")?
            && !efi.is_dir
        {
            out.efi_bytes = Some(efi.size);
        }
    }

    if (out.cfg_bytes.is_none() || out.efi_bytes.is_none())
        && let Some(boot_dir) =
            fat_lookup_dir_cluster(reader, &fat, efi_dir.first_clus, b"BOOT       ")?
        && boot_dir.is_dir
        && boot_dir.first_clus >= 2
    {
        if out.cfg_bytes.is_none()
            && let Some(cfg) =
                fat_lookup_dir_cluster(reader, &fat, boot_dir.first_clus, b"BOOT    CFG")?
            && !cfg.is_dir
        {
            let (sz, dg) = fat_digest_file(reader, &fat, cfg)?;
            out.cfg_bytes = Some(sz);
            out.cfg_digest = Some(dg);
        }
        if out.efi_bytes.is_none() {
            if let Some(efi) =
                fat_lookup_dir_cluster(reader, &fat, boot_dir.first_clus, b"BOOTX64 EFI")?
                && !efi.is_dir
            {
                out.efi_bytes = Some(efi.size);
            } else if let Some(efi) =
                fat_lookup_dir_cluster(reader, &fat, boot_dir.first_clus, b"BOOTAA64EFI")?
                && !efi.is_dir
            {
                out.efi_bytes = Some(efi.size);
            }
        }
    }

    Ok(())
}

#[derive(Clone, Copy)]
struct Ext4Layout {
    part_first: u64,
    part_blocks: u64,
    inodes_count: u32,
    total_blocks: u64,
    first_data_block: u32,
    block_size: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    inode_size: u16,
    desc_size: u16,
    is_64bit: bool,
}

#[derive(Clone, Copy)]
struct Ext4Inode {
    ino: u32,
    mode: u16,
    size: u64,
    blocks_lo: u32,
    flags: u32,
    file_acl: u32,
    i_block: [u8; 60],
}

impl Ext4Layout {
    fn bgdt_byte_off(&self) -> u64 {
        if self.block_size == 1024 {
            2048
        } else {
            u64::from(self.block_size)
        }
    }

    fn fs_bytes(&self) -> u64 {
        self.total_blocks * u64::from(self.block_size)
    }

    fn group_count(&self) -> u64 {
        self.total_blocks
            .saturating_sub(u64::from(self.first_data_block))
            .div_ceil(u64::from(self.blocks_per_group))
    }
}

fn ext4_parse_super<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    part_first: u64,
    part_blocks: u64,
) -> Result<Option<Ext4Layout>, &'static str> {
    let mut sb0 = [0u8; 104];
    reader.read_bytes(part_first, part_blocks, 1024, &mut sb0, "ext4_bounds")?;
    let magic = u16::from_le_bytes([sb0[56], sb0[57]]);
    if magic != EXT4_SUPER_MAGIC {
        return Ok(None);
    }

    let inodes_count = u32::from_le_bytes([sb0[0], sb0[1], sb0[2], sb0[3]]);
    let blocks_lo = u32::from_le_bytes([sb0[4], sb0[5], sb0[6], sb0[7]]);
    let first_data_block = u32::from_le_bytes([sb0[20], sb0[21], sb0[22], sb0[23]]);
    let log_bs = u32::from_le_bytes([sb0[24], sb0[25], sb0[26], sb0[27]]);
    let blocks_per_group = u32::from_le_bytes([sb0[32], sb0[33], sb0[34], sb0[35]]);
    let inodes_per_group = u32::from_le_bytes([sb0[40], sb0[41], sb0[42], sb0[43]]);
    let rev_level = u32::from_le_bytes([sb0[76], sb0[77], sb0[78], sb0[79]]);
    let raw_inode_size = u16::from_le_bytes([sb0[88], sb0[89]]);
    let incompat = u32::from_le_bytes([sb0[96], sb0[97], sb0[98], sb0[99]]);

    // Minimal superblock-only stub (no formatted inode/group tables): skip file scan cleanly.
    if inodes_count == 0 || blocks_per_group == 0 || inodes_per_group == 0 {
        return Ok(None);
    }
    if log_bs > 6 || inodes_count < EXT4_ROOT_INO {
        return Err("ext4_super");
    }
    let block_size = 1024u32 << log_bs;
    let inode_size = if rev_level == 0 {
        128
    } else {
        if !(128..=4096).contains(&raw_inode_size) || !raw_inode_size.is_power_of_two() {
            return Err("ext4_super");
        }
        raw_inode_size
    };

    if (incompat & !EXT4_FEATURE_INCOMPAT_SUPPORTED) != 0 {
        return Err("ext4_incompat");
    }
    let is_64bit = (incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0;
    let mut desc_size = 32u16;
    let mut blocks_hi = 0u32;
    if is_64bit {
        let mut ds = [0u8; 2];
        reader.read_bytes(part_first, part_blocks, 1024 + 0xFE, &mut ds, "ext4_bounds")?;
        let raw_ds = u16::from_le_bytes(ds);
        if raw_ds != 0 {
            if !(64..=1024).contains(&raw_ds) || !raw_ds.is_power_of_two() {
                return Err("ext4_super");
            }
            desc_size = raw_ds;
        }
        let mut bhi = [0u8; 4];
        reader.read_bytes(
            part_first,
            part_blocks,
            1024 + 0x150,
            &mut bhi,
            "ext4_bounds",
        )?;
        blocks_hi = u32::from_le_bytes(bhi);
    }

    let total_blocks = u64::from(blocks_lo) | (u64::from(blocks_hi) << 32);
    let part_bytes = part_blocks
        .checked_mul(u64::from(reader.lba_bytes))
        .ok_or("ext4_bounds")?;
    if total_blocks == 0
        || u64::from(first_data_block) >= total_blocks
        || total_blocks
            .checked_mul(u64::from(block_size))
            .is_none_or(|b| b > part_bytes)
    {
        return Err("ext4_bounds");
    }

    Ok(Some(Ext4Layout {
        part_first,
        part_blocks,
        inodes_count,
        total_blocks,
        first_data_block,
        block_size,
        blocks_per_group,
        inodes_per_group,
        inode_size,
        desc_size,
        is_64bit,
    }))
}

fn ext4_read_inode<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    fs: &Ext4Layout,
    ino: u32,
) -> Result<Ext4Inode, &'static str> {
    if ino == 0 || ino > fs.inodes_count {
        return Err("ext4_bounds");
    }
    let group = (ino - 1) / fs.inodes_per_group;
    let idx = (ino - 1) % fs.inodes_per_group;
    if u64::from(group) >= fs.group_count() {
        return Err("ext4_bounds");
    }

    let fs_bytes = fs.fs_bytes();
    let bg_off = fs
        .bgdt_byte_off()
        .checked_add(u64::from(group) * u64::from(fs.desc_size))
        .ok_or("ext4_bounds")?;
    if bg_off
        .checked_add(u64::from(fs.desc_size))
        .is_none_or(|end| end > fs_bytes)
    {
        return Err("ext4_bounds");
    }
    let mut lo_bytes = [0u8; 4];
    reader.read_bytes(
        fs.part_first,
        fs.part_blocks,
        bg_off + 8,
        &mut lo_bytes,
        "ext4_bounds",
    )?;
    let mut inode_table_blk = u64::from(u32::from_le_bytes(lo_bytes));
    if fs.is_64bit && fs.desc_size >= 64 {
        let mut hi_bytes = [0u8; 4];
        reader.read_bytes(
            fs.part_first,
            fs.part_blocks,
            bg_off + 40,
            &mut hi_bytes,
            "ext4_bounds",
        )?;
        inode_table_blk |= u64::from(u32::from_le_bytes(hi_bytes)) << 32;
    }
    if inode_table_blk >= fs.total_blocks {
        return Err("ext4_bounds");
    }

    let inode_off = inode_table_blk
        .checked_mul(u64::from(fs.block_size))
        .and_then(|base| base.checked_add(u64::from(idx) * u64::from(fs.inode_size)))
        .ok_or("ext4_bounds")?;
    if inode_off
        .checked_add(u64::from(fs.inode_size))
        .is_none_or(|end| end > fs_bytes)
    {
        return Err("ext4_bounds");
    }
    let mut raw = [0u8; 128];
    reader.read_bytes(
        fs.part_first,
        fs.part_blocks,
        inode_off,
        &mut raw,
        "ext4_bounds",
    )?;
    let mode = u16::from_le_bytes([raw[0], raw[1]]);
    let size_lo = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let size_hi = if (mode & EXT4_S_IFMT) == EXT4_S_IFREG {
        u32::from_le_bytes([raw[0x6C], raw[0x6D], raw[0x6E], raw[0x6F]])
    } else {
        0
    };
    let blocks_lo = u32::from_le_bytes([raw[0x1C], raw[0x1D], raw[0x1E], raw[0x1F]]);
    let flags = u32::from_le_bytes([raw[0x20], raw[0x21], raw[0x22], raw[0x23]]);
    if (flags & (EXT4_ENCRYPT_FL | EXT4_INLINE_DATA_FL)) != 0 {
        return Err("ext4_incompat");
    }
    let file_acl = u32::from_le_bytes([raw[0x68], raw[0x69], raw[0x6A], raw[0x6B]]);
    let mut i_block = [0u8; 60];
    i_block.copy_from_slice(&raw[0x28..0x64]);
    Ok(Ext4Inode {
        ino,
        mode,
        size: u64::from(size_lo) | (u64::from(size_hi) << 32),
        blocks_lo,
        flags,
        file_acl,
        i_block,
    })
}

fn ext4_map_logical_block<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    fs: &Ext4Layout,
    inode: &Ext4Inode,
    lblock: u32,
) -> Result<Option<u64>, &'static str> {
    if (inode.flags & EXT4_EXTENTS_FL) == 0 {
        if lblock < 12 {
            let off = (lblock as usize) * 4;
            let pb = u32::from_le_bytes([
                inode.i_block[off],
                inode.i_block[off + 1],
                inode.i_block[off + 2],
                inode.i_block[off + 3],
            ]);
            if pb == 0 {
                return Ok(None);
            }
            if u64::from(pb) >= fs.total_blocks {
                return Err("ext4_bounds");
            }
            return Ok(Some(u64::from(pb)));
        }
        let ptrs_per_blk = fs.block_size / 4;
        if lblock - 12 < ptrs_per_blk {
            let ind = u32::from_le_bytes([
                inode.i_block[48],
                inode.i_block[49],
                inode.i_block[50],
                inode.i_block[51],
            ]);
            if ind == 0 {
                return Ok(None);
            }
            if u64::from(ind) >= fs.total_blocks {
                return Err("ext4_bounds");
            }
            let off = u64::from(ind)
                .checked_mul(u64::from(fs.block_size))
                .and_then(|base| base.checked_add(u64::from(lblock - 12) * 4))
                .ok_or("ext4_bounds")?;
            if off.checked_add(4).is_none_or(|end| end > fs.fs_bytes()) {
                return Err("ext4_bounds");
            }
            let mut raw = [0u8; 4];
            reader.read_bytes(fs.part_first, fs.part_blocks, off, &mut raw, "ext4_bounds")?;
            let pb = u32::from_le_bytes(raw);
            if pb == 0 {
                return Ok(None);
            }
            if u64::from(pb) >= fs.total_blocks {
                return Err("ext4_bounds");
            }
            return Ok(Some(u64::from(pb)));
        }
        return Ok(None);
    }

    // Iterative extent-tree descent (depth 0..=5, zero recursion).
    let mut node_blk: Option<u64> = None;
    let mut expected_depth: Option<u16> = None;

    for _ in 0..=5 {
        let mut hdr = [0u8; 12];
        let max_entries: u16;
        if let Some(blk) = node_blk {
            reader.read_bytes(
                fs.part_first,
                fs.part_blocks,
                blk * u64::from(fs.block_size),
                &mut hdr,
                "ext4_bounds",
            )?;
            max_entries = ((fs.block_size - 12) / 12) as u16;
        } else {
            hdr.copy_from_slice(&inode.i_block[0..12]);
            max_entries = 4;
        }
        let magic = u16::from_le_bytes([hdr[0], hdr[1]]);
        let entries = u16::from_le_bytes([hdr[2], hdr[3]]);
        let eh_max = u16::from_le_bytes([hdr[4], hdr[5]]);
        let depth = u16::from_le_bytes([hdr[6], hdr[7]]);
        if magic != EXT4_EXTENT_MAGIC || entries > eh_max || entries > max_entries || depth > 5 {
            return Err("ext4_extent");
        }
        if let Some(want_depth) = expected_depth
            && depth != want_depth
        {
            return Err("ext4_extent");
        }

        if depth == 0 {
            let mut ent = [0u8; 12];
            for idx in 0..entries {
                let rel = 12 + usize::from(idx) * 12;
                if let Some(blk) = node_blk {
                    reader.read_bytes(
                        fs.part_first,
                        fs.part_blocks,
                        blk * u64::from(fs.block_size) + rel as u64,
                        &mut ent,
                        "ext4_bounds",
                    )?;
                } else {
                    ent.copy_from_slice(&inode.i_block[rel..rel + 12]);
                }
                let ee_block = u32::from_le_bytes([ent[0], ent[1], ent[2], ent[3]]);
                let ee_len_raw = u16::from_le_bytes([ent[4], ent[5]]);
                let ee_start_hi = u16::from_le_bytes([ent[6], ent[7]]);
                let ee_start_lo = u32::from_le_bytes([ent[8], ent[9], ent[10], ent[11]]);
                let unwritten = ee_len_raw > 32_768;
                let ee_len = if unwritten {
                    ee_len_raw - 32_768
                } else {
                    ee_len_raw
                };
                if ee_len == 0 {
                    return Err("ext4_extent");
                }
                let pstart = u64::from(ee_start_lo) | (u64::from(ee_start_hi) << 32);
                if pstart
                    .checked_add(u64::from(ee_len))
                    .is_none_or(|end| end > fs.total_blocks)
                {
                    return Err("ext4_bounds");
                }
                if let Some(rel_blk) = lblock.checked_sub(ee_block)
                    && rel_blk < u32::from(ee_len)
                {
                    return if unwritten {
                        Ok(None)
                    } else {
                        Ok(Some(pstart + u64::from(rel_blk)))
                    };
                }
            }
            return Ok(None);
        }

        // Internal index node: pick last child with ei_block <= lblock.
        let mut chosen: Option<u64> = None;
        let mut ent = [0u8; 12];
        for idx in 0..entries {
            let rel = 12 + usize::from(idx) * 12;
            if let Some(blk) = node_blk {
                reader.read_bytes(
                    fs.part_first,
                    fs.part_blocks,
                    blk * u64::from(fs.block_size) + rel as u64,
                    &mut ent,
                    "ext4_bounds",
                )?;
            } else {
                ent.copy_from_slice(&inode.i_block[rel..rel + 12]);
            }
            let ei_block = u32::from_le_bytes([ent[0], ent[1], ent[2], ent[3]]);
            let ei_leaf_lo = u32::from_le_bytes([ent[4], ent[5], ent[6], ent[7]]);
            let ei_leaf_hi = u16::from_le_bytes([ent[8], ent[9]]);
            let leaf = u64::from(ei_leaf_lo) | (u64::from(ei_leaf_hi) << 32);
            if leaf >= fs.total_blocks {
                return Err("ext4_bounds");
            }
            if ei_block <= lblock {
                chosen = Some(leaf);
            } else {
                break;
            }
        }
        let Some(next_blk) = chosen else {
            return Ok(None);
        };
        node_blk = Some(next_blk);
        expected_depth = Some(depth - 1);
    }

    Err("ext4_extent")
}

fn ext4_lookup_dir<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    fs: &Ext4Layout,
    dir: &Ext4Inode,
    want: &[u8],
) -> Result<Option<u32>, &'static str> {
    if (dir.mode & EXT4_S_IFMT) != EXT4_S_IFDIR || want.is_empty() || want.len() > 64 {
        return Ok(None);
    }
    let bs = u64::from(fs.block_size);
    let nblocks = dir.size.div_ceil(bs).min(u64::from(MAX_EXT4_DIR_BLOCKS)) as u32;
    let mut hdr = [0u8; 8];
    let mut name_buf = [0u8; 64];

    for lb in 0..nblocks {
        let Some(pb) = ext4_map_logical_block(reader, fs, dir, lb)? else {
            continue;
        };
        let blk_base = pb.checked_mul(bs).ok_or("ext4_bounds")?;
        let mut off = 0u64;
        while off < bs {
            if bs - off < 8 {
                return Err("ext4_dir");
            }
            reader.read_bytes(
                fs.part_first,
                fs.part_blocks,
                blk_base + off,
                &mut hdr,
                "ext4_bounds",
            )?;
            let ino = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let raw_rec_len = u16::from_le_bytes([hdr[4], hdr[5]]);
            let rec_len = if bs == 65_536 && raw_rec_len == u16::MAX {
                65_536u64
            } else {
                u64::from(raw_rec_len)
            };
            let name_len = usize::from(hdr[6]);
            if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > bs {
                return Err("ext4_dir");
            }
            if ino != 0 && name_len == want.len() && 8 + (name_len as u64) <= rec_len {
                reader.read_bytes(
                    fs.part_first,
                    fs.part_blocks,
                    blk_base + off + 8,
                    &mut name_buf[..name_len],
                    "ext4_bounds",
                )?;
                if &name_buf[..name_len] == want {
                    return Ok(Some(ino));
                }
            }
            off += rec_len;
        }
    }
    Ok(None)
}

fn normalize_posix_path(
    base_dir: &[u8],
    target: &[u8],
    suffix: &[u8],
    out: &mut [u8; 128],
) -> Option<usize> {
    let mut spans: [(usize, usize); 12] = [(0, 0); 12];
    let mut depth = 0usize;
    let mut buf = [0u8; 128];
    let mut used = 0usize;

    let sources: [&[u8]; 3] = if target.first() == Some(&b'/') {
        [b"", target, suffix]
    } else {
        [base_dir, target, suffix]
    };

    for src in sources {
        for comp in src.split(|&b| b == b'/') {
            if comp.is_empty() || comp == b"." {
                continue;
            }
            if comp == b".." {
                if depth > 0 {
                    depth -= 1;
                    used = spans[depth].0;
                }
                continue;
            }
            if depth >= spans.len() || used + 1 + comp.len() > buf.len() {
                return None;
            }
            let start = used;
            buf[used] = b'/';
            used += 1;
            buf[used..used + comp.len()].copy_from_slice(comp);
            used += comp.len();
            spans[depth] = (start, used);
            depth += 1;
        }
    }
    if used == 0 {
        return None;
    }
    out[..used].copy_from_slice(&buf[..used]);
    Some(used)
}

fn ext4_resolve_path<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    fs: &Ext4Layout,
    initial_path: &[u8],
) -> Result<Option<Ext4Inode>, &'static str> {
    let mut path_buf = [0u8; 128];
    if initial_path.len() > path_buf.len() {
        return Ok(None);
    }
    let mut path_len = initial_path.len();
    path_buf[..path_len].copy_from_slice(initial_path);

    let mut hops = 0usize;
    loop {
        let mut cur = ext4_read_inode(reader, fs, EXT4_ROOT_INO)?;
        let mut pos = 0usize;
        let mut missing = false;
        let mut followed_symlink = false;
        while pos < path_len {
            while pos < path_len && path_buf[pos] == b'/' {
                pos += 1;
            }
            if pos >= path_len {
                break;
            }
            let start = pos;
            while pos < path_len && path_buf[pos] != b'/' {
                pos += 1;
            }
            let comp = &path_buf[start..pos];
            let Some(next_ino) = ext4_lookup_dir(reader, fs, &cur, comp)? else {
                missing = true;
                break;
            };
            cur = ext4_read_inode(reader, fs, next_ino)?;
            if (cur.mode & EXT4_S_IFMT) == EXT4_S_IFLNK {
                if hops == MAX_EXT4_SYMLINK_HOPS {
                    return Err("ext4_symlink_loop");
                }
                hops += 1;
                let link_len = usize::try_from(cur.size).unwrap_or(usize::MAX);
                if link_len == 0 || link_len > 120 {
                    return Ok(None);
                }
                let mut link_buf = [0u8; 120];
                let ea_sectors = if cur.file_acl != 0 {
                    fs.block_size / 512
                } else {
                    0
                };
                if link_len <= 60
                    && (cur.flags & EXT4_EXTENTS_FL) == 0
                    && cur.blocks_lo <= ea_sectors
                {
                    link_buf[..link_len].copy_from_slice(&cur.i_block[..link_len]);
                } else {
                    let Some(pb) = ext4_map_logical_block(reader, fs, &cur, 0)? else {
                        return Ok(None);
                    };
                    reader.read_bytes(
                        fs.part_first,
                        fs.part_blocks,
                        pb * u64::from(fs.block_size),
                        &mut link_buf[..link_len],
                        "ext4_bounds",
                    )?;
                }
                let mut next_path = [0u8; 128];
                let Some(next_len) = normalize_posix_path(
                    &path_buf[..start],
                    &link_buf[..link_len],
                    &path_buf[pos..path_len],
                    &mut next_path,
                ) else {
                    return Ok(None);
                };
                path_buf = next_path;
                path_len = next_len;
                followed_symlink = true;
                break;
            }
        }
        if followed_symlink {
            continue;
        }
        if missing {
            return Ok(None);
        }
        if (cur.mode & EXT4_S_IFMT) == EXT4_S_IFREG {
            return Ok(Some(cur));
        }
        return Ok(None);
    }
}

/// Streaming single-pass parser extracting the first `ID=<value>` token from
/// `/etc/os-release` without allocating or buffering the file.
struct OsIdScanner {
    state: u8, // 0=line start, 1=saw I, 2=saw ID, 3=value start, 4=reading val, 5=skip line, 6=done
    quote: u8,
    id: [u8; MAX_OS_ID_LEN],
    len: u8,
}

impl OsIdScanner {
    const fn new() -> Self {
        Self {
            state: 0,
            quote: 0,
            id: [0; MAX_OS_ID_LEN],
            len: 0,
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.state == 6 {
                return;
            }
            if b == b'\n' || b == b'\r' {
                if self.state == 4 && self.len > 0 {
                    self.state = 6;
                } else {
                    self.state = 0;
                    self.quote = 0;
                    self.len = 0;
                }
                continue;
            }
            match self.state {
                0 => self.state = if b == b'I' { 1 } else { 5 },
                1 => self.state = if b == b'D' { 2 } else { 5 },
                2 => self.state = if b == b'=' { 3 } else { 5 },
                3 => {
                    if b == b'"' || b == b'\'' {
                        self.quote = b;
                        self.state = 4;
                    } else if Self::valid_id_byte(b) {
                        self.id[0] = b;
                        self.len = 1;
                        self.state = 4;
                    } else {
                        self.state = 5;
                    }
                }
                4 => {
                    if self.quote != 0 && b == self.quote {
                        self.state = if self.len > 0 { 6 } else { 5 };
                    } else if Self::valid_id_byte(b) {
                        if usize::from(self.len) < MAX_OS_ID_LEN {
                            self.id[usize::from(self.len)] = b;
                            self.len += 1;
                        }
                    } else {
                        self.state = if self.len > 0 { 6 } else { 5 };
                    }
                }
                _ => {}
            }
        }
    }

    const fn valid_id_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
    }
}

#[inline(never)]
fn inspect_ext4_root_readonly<P: Port>(
    reader: &mut NvmePartReader<'_, P>,
    lx_first: u64,
    lx_blocks: u64,
    out: &mut NvmeFsSummary,
) -> Result<(), &'static str> {
    let Some(fs) = ext4_parse_super(reader, lx_first, lx_blocks)? else {
        return Ok(());
    };
    let file = match ext4_resolve_path(reader, &fs, b"/etc/os-release")? {
        Some(ino) => ino,
        None => match ext4_resolve_path(reader, &fs, b"/usr/lib/os-release")? {
            Some(ino) => ino,
            None => return Ok(()),
        },
    };

    let capped = file.size.min(u64::from(MAX_NVME_FILE_READ)) as u32;
    let bs = u64::from(fs.block_size);
    let mut rem = u64::from(capped);
    let mut lb = 0u32;
    let mut digest = 0xCBF2_9CE4_8422_2325u64;
    let mut scanner = OsIdScanner::new();
    let mut buf = [0u8; 64];
    let zeros = [0u8; 64];

    while rem > 0 {
        let take_blk = rem.min(bs);
        let pb = ext4_map_logical_block(reader, &fs, &file, lb)?;
        let mut off = 0u64;
        while off < take_blk {
            let chunk = (take_blk - off).min(64) as usize;
            if let Some(pblk) = pb {
                reader.read_bytes(
                    fs.part_first,
                    fs.part_blocks,
                    pblk * bs + off,
                    &mut buf[..chunk],
                    "ext4_bounds",
                )?;
                digest = fnv1a64_extend(digest, &buf[..chunk]);
                scanner.feed(&buf[..chunk]);
            } else {
                digest = fnv1a64_extend(digest, &zeros[..chunk]);
                scanner.feed(&zeros[..chunk]);
            }
            off += chunk as u64;
        }
        rem -= take_blk;
        lb += 1;
    }

    out.ext4_ino = Some(file.ino);
    out.osrel_bytes = Some(file.size.min(u64::from(u32::MAX)) as u32);
    out.osrel_digest = Some(digest);
    out.os_id = scanner.id;
    out.os_id_len = scanner.len;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn inspect_fs_readonly<P: Port>(
    io: &mut QueuePair,
    loan: &mut LentNvme<P>,
    bar0: u64,
    stride: u64,
    poll_limit: u32,
    data_pa: u64,
    sectors: u64,
    lba_bytes: u32,
    gpt: &NvmeGptSummary,
) -> NvmeFsSummary {
    let mut reader = NvmePartReader {
        io,
        loan,
        bar0,
        stride,
        poll_limit,
        data_pa,
        sectors,
        lba_bytes,
        cached_lba: None,
    };
    let mut out = NvmeFsSummary::EMPTY;
    if let Some((esp_first, esp_blocks)) = gpt.esp
        && let Err(e) = inspect_fat_esp_readonly(&mut reader, esp_first, esp_blocks, &mut out)
    {
        out.error.get_or_insert(e);
        // Only format-level FAT errors leave the NVMe I/O queue synchronized;
        // transport/timeout/CFS/DMA errors must abort immediately so we never
        // submit further ext4 reads onto a desynchronized queue or reused DMA page.
        if !e.starts_with("fat_") {
            return out;
        }
    }
    if gpt.ext4_magic
        && let Some((lx_first, lx_blocks)) = gpt.linux
        && let Err(e) = inspect_ext4_root_readonly(&mut reader, lx_first, lx_blocks, &mut out)
    {
        out.error.get_or_insert(e);
    }
    out
}

/// Format a dedicated `FOS_NVME:probe` marker line (separate from `FOS_PCI:` so
/// existing positional `FOS_PCI:` sequence checks stay untouched).
pub fn write_nvme_probe(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    claim: &Claim,
    result: Result<NvmeProbe, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    let f = claim.function.at;
    let p = &claim.function;
    write!(
        out,
        "FOS_NVME:probe arch={arch} attempt={attempt} at={:04x}:{:02x}:{:02x}.{} id={:04x}:{:04x} ",
        claim.ecam.segment, f.bus, f.device, f.function, p.vendor, p.device,
    )?;
    match result {
        Ok(probe) => writeln!(
            out,
            "ver={}.{} model={} ns={} sectors={} lba_bytes={} mbr={} sector0_fnv1a64={:016x} ok",
            probe.ver_major,
            probe.ver_minor,
            probe.model_str(),
            probe.namespaces,
            probe.sectors,
            probe.lba_bytes,
            u8::from(probe.mbr_sig),
            probe.sector0_digest,
        ),
        Err(reason) => writeln!(out, "reason={reason} fail"),
    }
}

/// Format a dedicated `FOS_NVME:gpt` marker line reporting CRC32-verified GPT
/// partition discovery, ESP boot signature/digest, and Linux ext4 superblock
/// detection (separate from `FOS_PCI:` so existing positional checks stay intact).
pub fn write_nvme_gpt(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    claim: &Claim,
    result: Result<Option<NvmeGptSummary>, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    let f = claim.function.at;
    write!(
        out,
        "FOS_NVME:gpt arch={arch} attempt={attempt} at={:04x}:{:02x}:{:02x}.{} ",
        claim.ecam.segment, f.bus, f.device, f.function,
    )?;
    match result {
        Ok(None) => writeln!(out, "gpt=none ok"),
        Ok(Some(g)) => {
            write!(out, "parts={} ", g.parts)?;
            match g.esp {
                Some((first, blocks)) => write!(out, "esp={first}+{blocks} ")?,
                None => out.write_str("esp=none ")?,
            }
            write!(out, "esp_sig={} ", u8::from(g.esp_boot_sig))?;
            match g.esp_digest {
                Some(d) => write!(out, "esp_fnv1a64={d:016x} ")?,
                None => out.write_str("esp_fnv1a64=none ")?,
            }
            match g.data {
                Some((first, blocks)) => write!(out, "data={first}+{blocks} ")?,
                None => out.write_str("data=none ")?,
            }
            match g.linux {
                Some((first, blocks)) => write!(out, "linux={first}+{blocks} ")?,
                None => out.write_str("linux=none ")?,
            }
            writeln!(
                out,
                "ext4={} ext4_bs={} ok",
                u8::from(g.ext4_magic),
                g.ext4_block_size,
            )
        }
        Err(reason) => writeln!(out, "reason={reason} fail"),
    }
}

/// Format a dedicated `FOS_NVME:fs` marker line reporting read-only FAT16/FAT32
/// ESP (`BOOT.CFG` / EFI binary) and multi-group ext2/3/4 (`/etc/os-release`)
/// file inspection performed directly over PCIe NVMe I/O Read queues.
pub fn write_nvme_fs(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    claim: &Claim,
    fs: NvmeFsSummary,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    let f = claim.function.at;
    write!(
        out,
        "FOS_NVME:fs arch={arch} attempt={attempt} at={:04x}:{:02x}:{:02x}.{} ",
        claim.ecam.segment, f.bus, f.device, f.function,
    )?;
    if fs.fat_bits != 0 {
        write!(out, "fat={} ", fs.fat_bits)?;
    } else {
        out.write_str("fat=none ")?;
    }
    match fs.cfg_bytes {
        Some(n) => write!(out, "cfg_bytes={n} ")?,
        None => out.write_str("cfg_bytes=none ")?,
    }
    match fs.cfg_digest {
        Some(d) => write!(out, "cfg_fnv1a64={d:016x} ")?,
        None => out.write_str("cfg_fnv1a64=none ")?,
    }
    match fs.efi_bytes {
        Some(n) => write!(out, "efi_bytes={n} ")?,
        None => out.write_str("efi_bytes=none ")?,
    }
    match fs.ext4_ino {
        Some(ino) => write!(out, "ext4_ino={ino} ")?,
        None => out.write_str("ext4_ino=none ")?,
    }
    match fs.osrel_bytes {
        Some(n) => write!(out, "osrel_bytes={n} ")?,
        None => out.write_str("osrel_bytes=none ")?,
    }
    match fs.osrel_digest {
        Some(d) => write!(out, "osrel_fnv1a64={d:016x} ")?,
        None => out.write_str("osrel_fnv1a64=none ")?,
    }
    write!(out, "os_id={} ", fs.os_id_str())?;
    match fs.error {
        Some(reason) => writeln!(out, "reason={reason} fail"),
        None => writeln!(out, "ok"),
    }
}

/// Format a `FOS_NVME:probe` failure line when a matched NVMe controller could
/// not be claimed (e.g., unmapped BAR0 or bad MSI-X placement).
pub fn write_nvme_claim_fail(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    reason: &str,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    writeln!(
        out,
        "FOS_NVME:probe arch={arch} attempt={attempt} reason={reason} fail"
    )
}

/// Helper re-exported for tests verifying streaming FNV-1a equivalence.
pub fn digest_matches_fnv1a64(bytes: &[u8], expected: u64) -> bool {
    fnv1a64(bytes) == expected
}
