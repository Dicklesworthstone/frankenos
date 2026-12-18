//! `FRM.10` (`fos-op9q`) on aarch64: the PCI inventory, bus mastering off,
//! then the virtio-blk function claimed.
//!
//! Before the TTBR switch the early root maps each MCFG or device-tree
//! window writable as Device-nGnRnE ([`EarlyArmTables::map_device`]).
//! [`scan`] enumerates the windows, and [`quiesce`] clears bus mastering on
//! every function in them, only when the live root maps every byte of each
//! one that way and MAIR attribute 0, which those blocks select, is
//! Device-nGnRnE. Both check all windows before the first access. [`scan`]
//! only reads; [`quiesce`] writes nothing but command registers, one bit at a
//! time, confirmed by readback. [`claim`] sizes the virtio-blk function's
//! BARs, maps each memory BAR as device memory where it can, and switches
//! memory decoding on. Safe code: the volatile accesses are the caller's
//! `read` and `write`.

use crate::markers::MarkerBuf;
use crate::mmu::EarlyArmTables;
use core::fmt;
use fos_frame_pci::{Claim, ClaimError, Ecam, Present, QuiesceError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// MAIR attribute 0, which device blocks select, is not Device-nGnRnE.
    Mair,
    /// The live root does not map this window as writable device memory.
    Unmapped(Ecam),
    /// This window holds more than `fos_frame_pci::MAX_FUNCTIONS` functions.
    Full(Ecam),
    /// Bus mastering may still be on somewhere.
    Quiesce(QuiesceError),
    /// The virtio-blk function was not claimed.
    Claim(ClaimError),
    /// Bus mastering was not shown off everywhere, so nothing was claimed.
    NotQuiesced,
}

impl ScanError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Mair => "mair",
            Self::Unmapped(_) => "window_unmapped",
            Self::Full(_) => "inventory_full",
            Self::Quiesce(q) => q.reason(),
            Self::Claim(c) => c.reason(),
            Self::NotQuiesced => "not_quiesced",
        }
    }
}

/// MAIR attribute 0 is Device-nGnRnE and the live root maps every window
/// with it, writable.
fn mapped(
    windows: &[Option<Ecam>],
    tables: &EarlyArmTables,
    root: u64,
    mair: u64,
) -> Result<(), ScanError> {
    if mair & 0xFF != 0 {
        return Err(ScanError::Mair);
    }
    match windows
        .iter()
        .flatten()
        .find(|w| !tables.maps_device(root, w.base, w.span()))
    {
        Some(w) => Err(ScanError::Unmapped(*w)),
        None => Ok(()),
    }
}

/// Enumerate every window in order and pass each present function to
/// `found` with its window. `mair` is the `MAIR_EL1` value. Returns how many
/// functions were found.
pub fn scan(
    windows: &[Option<Ecam>],
    tables: &EarlyArmTables,
    root: u64,
    mair: u64,
    read: impl FnMut(u64) -> u32,
    found: impl FnMut(&Ecam, &Present),
) -> Result<usize, ScanError> {
    mapped(windows, tables, root, mair)?;
    fos_frame_pci::inventory(windows, read, found).map_err(ScanError::Full)
}

/// Clear bus mastering on every function of every window, under the checks
/// [`scan`] makes. Returns how many functions were cleared.
pub fn quiesce(
    windows: &[Option<Ecam>],
    tables: &EarlyArmTables,
    root: u64,
    mair: u64,
    read: impl FnMut(u64) -> u32,
    write: impl FnMut(u64, u32),
) -> Result<usize, ScanError> {
    mapped(windows, tables, root, mair)?;
    fos_frame_pci::quiesce(windows, read, write).map_err(ScanError::Quiesce)
}

/// Claim the first function `ids` names under the checks [`scan`] makes,
/// only once `quiet`, the [`quiesce`] result, shows bus mastering off
/// everywhere; otherwise nothing is touched. Each memory BAR is reached as writable device memory: at its own address
/// when the root maps it there or [`EarlyArmTables::map_device`] can add it,
/// otherwise through [`EarlyArmTables::map_remap`] for one past the 39-bit
/// identity map. The caller makes the new entries visible to the table
/// walker before anything reaches a BAR.
#[allow(clippy::too_many_arguments)]
pub fn claim(
    quiet: Result<usize, ScanError>,
    windows: &[Option<Ecam>],
    tables: &mut EarlyArmTables,
    root: u64,
    mair: u64,
    ids: &[(u16, u16)],
    read: impl FnMut(u64) -> u32,
    write: impl FnMut(u64, u32),
) -> Result<Option<Claim>, ScanError> {
    quiet.map_err(|_| ScanError::NotQuiesced)?;
    mapped(windows, tables, root, mair)?;
    let map = |bar: &fos_frame_pci::Bar| {
        let (base, len) = (bar.base, bar.len);
        if tables.maps_device(root, base, len)
            || (tables.map_device(root, base, len).is_ok() && tables.maps_device(root, base, len))
        {
            return Some(base);
        }
        let va = tables.map_remap(root, base, len).ok()?;
        (tables.remapped(root, base, len) == Some(va)).then_some(va)
    };
    fos_frame_pci::claim(windows, ids, read, write, map).map_err(ScanError::Claim)
}

/// Claim the first PCIe NVMe controller (`class == NVME_CLASS`) together with
/// its verified upstream PCI-to-PCI bridge chain under the exact checks of
/// [`claim`]. Returns `Ok(None)` when no NVMe controller is present.
#[allow(clippy::too_many_arguments)]
pub fn claim_nvme(
    quiet: Result<usize, ScanError>,
    windows: &[Option<Ecam>],
    tables: &mut EarlyArmTables,
    root: u64,
    mair: u64,
    read: impl FnMut(u64) -> u32,
    write: impl FnMut(u64, u32),
) -> Result<Option<fos_frame_pci::NvmeClaim>, ScanError> {
    quiet.map_err(|_| ScanError::NotQuiesced)?;
    mapped(windows, tables, root, mair)?;
    let map = |bar: &fos_frame_pci::Bar| {
        let (base, len) = (bar.base, bar.len);
        if tables.maps_device(root, base, len)
            || (tables.map_device(root, base, len).is_ok() && tables.maps_device(root, base, len))
        {
            return Some(base);
        }
        let va = tables.map_remap(root, base, len).ok()?;
        (tables.remapped(root, base, len) == Some(va)).then_some(va)
    };
    fos_frame_pci::claim_nvme(windows, read, write, map).map_err(ScanError::Claim)
}

/// `FOS_PCI:function arch=aarch64 attempt=<id> at=<seg:bus:dev.fn>
/// id=<vendor:device> class=<class> ok`, one per present function.
pub fn function_line(attempt: &str, ecam: &Ecam, p: &Present) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_function(&mut out, "aarch64", attempt, ecam, p)?;
    Ok(out)
}

/// The closing line: how many windows and functions, or why none was read.
pub fn inventory_line(
    attempt: &str,
    windows: usize,
    result: Result<usize, ScanError>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_inventory(
        &mut out,
        "aarch64",
        attempt,
        windows,
        result.map_err(ScanError::reason),
    )?;
    Ok(out)
}

/// The line after it: how many functions have bus mastering off, or why one
/// may not.
pub fn quiesce_line(
    attempt: &str,
    result: Result<usize, ScanError>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_quiesce(
        &mut out,
        "aarch64",
        attempt,
        result.map_err(ScanError::reason),
    )?;
    Ok(out)
}

/// The line after that: the function claimed and where its BARs are, or
/// why none was.
pub fn claim_line(
    attempt: &str,
    result: Result<Option<&Claim>, ScanError>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_claim(
        &mut out,
        "aarch64",
        attempt,
        result.map_err(ScanError::reason),
    )?;
    Ok(out)
}

/// The line after the boot path's read of the claimed disk: its capacity
/// and sector 0's digest, or why not.
pub fn read_line(
    attempt: &str,
    read: Result<Option<(&Claim, u64, u64)>, &str>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_read(&mut out, "aarch64", attempt, read)?;
    Ok(out)
}

/// The `FOS_PCI:irq` line after the disk's read. Frame routes no MSI-X on
/// this architecture yet, so the line says `at=none`.
pub fn irq_line(attempt: &str) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_irq(&mut out, "aarch64", attempt, Ok(None))?;
    Ok(out)
}

/// The `FOS_PCI:volume` line after the boot path read the disk through
/// `blockd`.
pub fn volume_line(
    attempt: &str,
    volume: Result<Option<(&Claim, fos_frame_pci::Volume)>, &str>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_volume(&mut out, "aarch64", attempt, volume)?;
    Ok(out)
}

/// The `FOS_PCI:write` line after the boot path wrote the disk through
/// `blockd`.
pub fn data_line(
    attempt: &str,
    data: Result<Option<(&Claim, Option<fos_frame_pci::Written>)>, &str>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_data(&mut out, "aarch64", attempt, data)?;
    Ok(out)
}

/// The `FOS_PCI:nic` line after the claim line: the network function
/// claimed for the boot path's first exchange and where its BARs are, or why
/// none was.
pub fn nic_line(
    attempt: &str,
    result: Result<Option<&Claim>, ScanError>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_nic(
        &mut out,
        "aarch64",
        attempt,
        result.map_err(ScanError::reason),
    )?;
    Ok(out)
}

/// The `FOS_PCI:arp` line after the boot path resolved its gateway.
pub fn arp_line(
    attempt: &str,
    arp: Result<Option<(&Claim, fos_frame_pci::Arp)>, &str>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_arp(&mut out, "aarch64", attempt, arp)?;
    Ok(out)
}

/// The `FOS_PCI:console` line after the network line: the console claimed
/// for the boot path's first line and where its BARs are, or why none was.
pub fn console_line(
    attempt: &str,
    result: Result<Option<&Claim>, ScanError>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_console_claim(
        &mut out,
        "aarch64",
        attempt,
        result.map_err(ScanError::reason),
    )?;
    Ok(out)
}

/// The `FOS_PCI:caps` line after each claim line: the claimed function's
/// capability IDs and where its MSI-X table and pending bits lie, or why
/// none was claimed.
pub fn caps_line(
    attempt: &str,
    result: Result<Option<&Claim>, ScanError>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_caps(
        &mut out,
        "aarch64",
        attempt,
        result.map_err(ScanError::reason),
    )?;
    Ok(out)
}

/// The `FOS_PCI:printed` line after the boot path printed on the console.
pub fn printed_line(
    attempt: &str,
    printed: Result<Option<(&Claim, fos_frame_pci::Printed)>, &str>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_printed(&mut out, "aarch64", attempt, printed)?;
    Ok(out)
}

/// The dedicated `FOS_NVME:probe` line emitted only when a PCIe NVMe controller
/// (`class == 0x010802`) is present.
pub fn nvme_line(
    attempt: &str,
    claim: &Claim,
    result: Result<fos_frame_pci::nvme::NvmeProbe, &str>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::nvme::write_nvme_probe(&mut out, "aarch64", attempt, claim, result)?;
    Ok(out)
}

/// The dedicated `FOS_NVME:gpt` line emitted after `FOS_NVME:probe` when a
/// PCIe NVMe controller probe succeeded.
pub fn nvme_gpt_line(
    attempt: &str,
    claim: &Claim,
    result: Result<Option<fos_frame_pci::nvme::NvmeGptSummary>, &str>,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::nvme::write_nvme_gpt(&mut out, "aarch64", attempt, claim, result)?;
    Ok(out)
}

/// The dedicated `FOS_NVME:fs` line emitted after `FOS_NVME:gpt` when a
/// verified GPT was discovered and inspected read-only.
pub fn nvme_fs_line(
    attempt: &str,
    claim: &Claim,
    fs: fos_frame_pci::nvme::NvmeFsSummary,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::nvme::write_nvme_fs(&mut out, "aarch64", attempt, claim, fs)?;
    Ok(out)
}

/// Failure line emitted when a matched PCIe NVMe controller could not be claimed.
pub fn nvme_claim_fail_line(attempt: &str, reason: &str) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::nvme::write_nvme_claim_fail(&mut out, "aarch64", attempt, reason)?;
    Ok(out)
}
