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

/// Summary returned by [`probe_readonly`] after completing Identify Controller,
/// Identify Namespace 1, I/O queue setup, and a strictly read-only LBA 0 read.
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
    zero_page(loan, data_pa)?;
    let mut io = QueuePair::new(pages[2], pages[3], 1, depth);
    io.submit_and_wait(
        loan, bar0, stride, poll_limit, NVM_READ, 1, data_pa, 0, 0, 0,
    )?;

    // Stream LBA 0 in 64-byte chunks to keep static stack usage minimal under EDK2.
    let mut digest = 0xCBF2_9CE4_8422_2325u64;
    let mut mbr_sig = false;
    let mut chunk = [0u8; 64];
    for off in (0..u64::from(lba_bytes)).step_by(64) {
        loan.page_read(data_pa + off, &mut chunk)
            .ok_or("nvme_dma_read")?;
        digest = fnv1a64_extend(digest, &chunk);
        if off == 448 {
            mbr_sig = chunk[62] == 0x55 && chunk[63] == 0xAA;
        }
    }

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
    })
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

/// Helper re-exported for tests verifying streaming FNV-1a equivalence.
pub fn digest_matches_fnv1a64(bytes: &[u8], expected: u64) -> bool {
    fnv1a64(bytes) == expected
}
