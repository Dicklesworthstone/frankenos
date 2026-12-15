//! `FRM.10` (`fos-op9q`) on aarch64: the PCI inventory, read-only.
//!
//! Before the TTBR switch the early root maps each MCFG or device-tree
//! window read-only as Device-nGnRnE ([`EarlyArmTables::map_device`]).
//! [`scan`] enumerates the windows only when the live root maps every byte of
//! each one as device memory and MAIR attribute 0, which those blocks select,
//! is Device-nGnRnE. It checks all of them before the first read. The shared
//! reader implements `ConfigRead` alone, so discovery cannot write
//! configuration space. Safe code: the volatile access is the caller's `read`.

use crate::markers::MarkerBuf;
use crate::mmu::EarlyArmTables;
use core::fmt;
use fos_frame_pci::{Ecam, Present};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// MAIR attribute 0, which device blocks select, is not Device-nGnRnE.
    Mair,
    /// The live root does not map this window as device memory.
    Unmapped(Ecam),
    /// This window holds more than `fos_frame_pci::MAX_FUNCTIONS` functions.
    Full(Ecam),
}

impl ScanError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Mair => "mair",
            Self::Unmapped(_) => "window_unmapped",
            Self::Full(_) => "inventory_full",
        }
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
    if mair & 0xFF != 0 {
        return Err(ScanError::Mair);
    }
    if let Some(w) = windows
        .iter()
        .flatten()
        .find(|w| !tables.maps_device(root, w.base, w.span()))
    {
        return Err(ScanError::Unmapped(*w));
    }
    fos_frame_pci::inventory(windows, read, found).map_err(ScanError::Full)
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
