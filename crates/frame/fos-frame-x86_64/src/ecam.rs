//! `FRM.10` (`fos-op9q`) on x86_64: the PCI inventory, read-only.
//!
//! The early root maps the last gigabyte below 4 GiB uncached for MMIO.
//! [`scan`] enumerates the MCFG windows only when the live root maps every
//! byte of each one that way and the PAT keeps that encoding uncached, and it
//! checks all of them before the first read. The shared reader implements
//! `ConfigRead` alone, so discovery cannot write configuration space. Safe
//! code: the volatile access is the caller's `read`.

use crate::markers::MarkerBuf;
use crate::paging::EarlyPageTables;
use core::fmt;
use fos_frame_pci::{Ecam, Present};

pub use fos_frame_pci::MAX_FUNCTIONS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// PAT entry 3, which PWT and PCD select, is not uncached.
    Pat,
    /// The live root does not map this window uncached in the MMIO gigabyte.
    Unmapped(Ecam),
    /// This window holds more than [`MAX_FUNCTIONS`] functions.
    Full(Ecam),
}

impl ScanError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Pat => "pat",
            Self::Unmapped(_) => "window_unmapped",
            Self::Full(_) => "inventory_full",
        }
    }
}

/// Enumerate every window in order and pass each present function to
/// `found` with its window. `pat` is the IA32_PAT value. Returns how many
/// functions were found.
pub fn scan(
    windows: &[Option<Ecam>],
    tables: &EarlyPageTables,
    root: u64,
    pat: u64,
    read: impl FnMut(u64) -> u32,
    found: impl FnMut(&Ecam, &Present),
) -> Result<usize, ScanError> {
    // PA3 is bits 24-31; 0 is uncached.
    if (pat >> 24) & 0xFF != 0 {
        return Err(ScanError::Pat);
    }
    if let Some(w) = windows
        .iter()
        .flatten()
        .find(|w| !tables.maps_mmio(root, w.base, w.span()))
    {
        return Err(ScanError::Unmapped(*w));
    }
    fos_frame_pci::inventory(windows, read, found).map_err(ScanError::Full)
}

/// `FOS_PCI:function arch=x86_64 attempt=<id> at=<seg:bus:dev.fn>
/// id=<vendor:device> class=<class> ok`, one per present function.
pub fn function_line(attempt: &str, ecam: &Ecam, p: &Present) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    fos_frame_pci::write_function(&mut out, "x86_64", attempt, ecam, p)?;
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
        "x86_64",
        attempt,
        windows,
        result.map_err(ScanError::reason),
    )?;
    Ok(out)
}
