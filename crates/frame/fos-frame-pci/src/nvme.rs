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

/// Summary returned by [`probe_readonly`] after completing Identify Controller,
/// Identify Namespace 1, I/O queue setup, a strictly read-only LBA 0 read, and
/// CRC32-verified GPT / ESP / Linux ext4 superblock inspection.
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
                let mut cid_bytes = [0u8; 2];
                loan.page_read(cqe_pa + 12, &mut cid_bytes)
                    .ok_or("nvme_dma_read")?;
                let got_cid = u16::from_le_bytes(cid_bytes);

                self.cq_head += 1;
                if self.cq_head == self.depth {
                    self.cq_head = 0;
                    self.phase ^= 1;
                }
                loan.write(self.cq_doorbell(bar0, stride), 4, u32::from(self.cq_head))
                    .ok_or("nvme_doorbell")?;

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
    // Only request normal shutdown if the controller is not already in fatal status.
    let fatal = loan
        .read(bar0 + REG_CSTS, 4)
        .is_none_or(|csts| (csts & CSTS_CFS) != 0);
    if !fatal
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

    // Mask controller interrupts (polled bring-up probe) and configure Admin Queues.
    loan.write(bar0 + REG_INTMS, 4, u32::MAX)
        .ok_or("nvme_mmio")?;
    let pages = loan.pages();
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
    // and endpoint bus mastering before setting CC.EN = 1.
    loan.enable_bridges().map_err(|_| "nvme_bridge_master")?;
    loan.bus_master(true).map_err(|_| "nvme_bus_master")?;

    loan.write(bar0 + REG_CC, 4, CC_BASE_CONFIG | CC_EN)
        .ok_or("nvme_mmio")?;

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
    if entry_lba
        .checked_add(array_blocks)
        .is_none_or(|end| end > sectors)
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
