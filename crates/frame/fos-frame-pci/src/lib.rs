//! `FRM.10` (`fos-op9q`): PCI discovery over ECAM, safe and bounded.
//!
//! The MCFG table names each ECAM window. Enumeration and isolation only read
//! configuration space, through [`ConfigRead`]; BAR sizing and command
//! changes also write it, through [`ConfigSpace`]. Frame reads with volatile
//! access to the uncached ECAM mapping and the lab implements both with a bus
//! model. Nothing here touches memory directly.
//!
//! [`set_command`] is how a granted function's decoding and bus mastering are
//! switched on, and how bus mastering is switched off before reset or
//! retirement: one named bit set at a time, confirmed by readback.
//!
//! [`isolation`] derives from the topology what DRV.01 needs to decide which
//! functions must be granted together.
//!
//! [`discover_mcfg`] finds the ECAM windows a UEFI system describes in ACPI,
//! for a loader that has only the RSDP (x86_64; Arm's discovery applies MCFG
//! itself). [`dt_window`] checks a device tree's `pci-host-ecam-generic`
//! window.
//!
//! [`inventory`] lists every window's functions through a physical reader,
//! and [`quiesce`] then clears bus mastering on each through a physical
//! writer. [`claim`] then takes the virtio-blk disk, after [`capabilities`]
//! walked its capability list and [`msix_placement`] placed its MSI-X table
//! and pending bits inside its BARs. [`write_function`],
//! [`write_inventory`], [`write_quiesce`], [`write_claim`] and
//! [`write_caps`] format the `FOS_PCI:` lines both ISAs print before Nucleus
//! runs.
//!
//! [`Lent`] lends the claimed disk to the boot path as a [`Disk`],
//! [`LentNic`] the claimed network function as a [`Nic`], and
//! [`LentConsole`] the claimed console as a [`Console`]: register access only
//! inside the claim's mapped memory BARs, byte access only inside pages Frame
//! sets aside, bus mastering only while the boot path uses the device.
//! [`write_read`] formats what it read, [`write_volume`] what it read through
//! `blockd`, [`write_data`] what it wrote through `blockd`, [`write_arp`]
//! what it learned on the network, and [`write_printed`] what it printed on
//! the console.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod nvme;

use core::fmt;

pub const MAX_ECAM: usize = 8;
const MCFG_HEADER: usize = 44;
const MCFG_ENTRY: usize = 16;

/// One function's address on its segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Function {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

/// 32-bit configuration reads at a dword-aligned offset below 4096. An
/// absent function reads as all ones.
pub trait ConfigRead {
    fn read32(&mut self, f: Function, offset: u16) -> u32;
}

/// Configuration reads and writes.
pub trait ConfigSpace: ConfigRead {
    fn write32(&mut self, f: Function, offset: u16, value: u32);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciError {
    Signature,
    Checksum,
    Length,
    TooManyWindows,
    EcamBase(u64),
    BusRange {
        start: u8,
        end: u8,
    },
    ReservedBarType(usize),
    UpperHalfMissing(usize),
    BarSize(usize),
    BarAlignment(usize),
    BarWraps(usize),
    BarOverlap(usize),
    Unassigned(usize),
    NotType0(Function),
    /// Command bits outside I/O, memory, bus master and interrupt disable.
    CommandBits(u16),
    /// The function reads as absent: all ones.
    Absent(Function),
    /// The command register did not take the change. After a failed clear of
    /// bus mastering the function may still issue DMA.
    CommandStuck {
        at: Function,
        wanted: u16,
        read: u16,
    },
    /// No bridge leads to this function's bus, two bridges claim it, or the
    /// bridge that claims it sits on the same or a later bus.
    Topology(Function),
    /// The firmware table reader refused this range or returned it short.
    Unreadable(u64),
    /// The RSDP predates ACPI 2.0, so there is no XSDT.
    AcpiRevision(u8),
    /// More than one MCFG, an MCFG listing no window, or windows sharing
    /// physical pages or (segment, bus) pairs: no single owner for a
    /// function's configuration space.
    EcamAmbiguous,
}

/// One ECAM window from the MCFG table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ecam {
    /// Address of `start_bus`'s first configuration page. MCFG names bus
    /// 0's address even when the range starts later; `parse_mcfg` adds the
    /// offset.
    pub base: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

impl Ecam {
    /// The physical address of `offset` in `f`'s 4 KiB configuration page.
    pub fn address(&self, f: Function, offset: u16) -> Option<u64> {
        if f.bus < self.start_bus
            || f.bus > self.end_bus
            || f.device > 31
            || f.function > 7
            || offset > 0xFFC
            || !offset.is_multiple_of(4)
        {
            return None;
        }
        let page = (u64::from(f.bus - self.start_bus) << 20)
            | (u64::from(f.device) << 15)
            | (u64::from(f.function) << 12);
        self.base.checked_add(page | u64::from(offset))
    }

    /// Bytes the window spans: 1 MiB per bus (0 if `start_bus > end_bus`).
    pub fn span(&self) -> u64 {
        self.end_bus
            .checked_sub(self.start_bus)
            .map_or(0, |buses| (u64::from(buses) + 1) << 20)
    }
}

fn le<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at + N)?.try_into().ok()
}

/// Parse an ACPI MCFG table: signature, length, checksum, then 16-byte
/// allocations of base, segment and bus range. No two windows may share a
/// physical page or a (segment, bus) pair.
pub fn parse_mcfg(table: &[u8]) -> Result<([Option<Ecam>; MAX_ECAM], usize), PciError> {
    if table.get(..4) != Some(b"MCFG".as_slice()) {
        return Err(PciError::Signature);
    }
    let len = le::<4>(table, 4)
        .map(u32::from_le_bytes)
        .ok_or(PciError::Length)? as usize;
    if len < MCFG_HEADER || !(len - MCFG_HEADER).is_multiple_of(MCFG_ENTRY) {
        return Err(PciError::Length);
    }
    let body = table.get(..len).ok_or(PciError::Length)?;
    if body.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) != 0 {
        return Err(PciError::Checksum);
    }
    let count = (len - MCFG_HEADER) / MCFG_ENTRY;
    if count > MAX_ECAM {
        return Err(PciError::TooManyWindows);
    }
    let mut out = [None; MAX_ECAM];
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let at = MCFG_HEADER + i * MCFG_ENTRY;
        let raw = le::<8>(body, at)
            .map(u64::from_le_bytes)
            .ok_or(PciError::Length)?;
        let segment = le::<2>(body, at + 8)
            .map(u16::from_le_bytes)
            .ok_or(PciError::Length)?;
        let start_bus = *body.get(at + 10).ok_or(PciError::Length)?;
        let end_bus = *body.get(at + 11).ok_or(PciError::Length)?;
        if start_bus > end_bus {
            return Err(PciError::BusRange {
                start: start_bus,
                end: end_bus,
            });
        }
        // MCFG gives bus 0's address. The mapped window starts `start_bus`
        // MiB later, must be 1 MiB aligned, nonzero, and must not wrap.
        let base = raw
            .checked_add(u64::from(start_bus) << 20)
            .filter(|b| *b != 0 && raw.is_multiple_of(1 << 20))
            .ok_or(PciError::EcamBase(raw))?;
        let ecam = Ecam {
            base,
            segment,
            start_bus,
            end_bus,
        };
        if base.checked_add(ecam.span()).is_none() {
            return Err(PciError::EcamBase(raw));
        }
        *slot = Some(ecam);
    }
    distinct(&out)?;
    Ok((out, count))
}

/// Both physical pages and (segment, bus) pairs need unique owners.
pub fn distinct(windows: &[Option<Ecam>]) -> Result<(), PciError> {
    for (i, window) in windows.iter().flatten().enumerate() {
        if window.start_bus > window.end_bus {
            return Err(PciError::BusRange {
                start: window.start_bus,
                end: window.end_bus,
            });
        }
        let window_end = window
            .base
            .checked_add(window.span())
            .ok_or(PciError::EcamBase(window.base))?;
        for prior in windows.iter().flatten().take(i) {
            let prior_end = prior
                .base
                .checked_add(prior.span())
                .ok_or(PciError::EcamBase(prior.base))?;
            let same_bus = window.segment == prior.segment
                && window.start_bus <= prior.end_bus
                && prior.start_bus <= window.end_bus;
            let alias = window.base < prior_end && prior.base < window_end;
            if same_bus || alias {
                return Err(PciError::EcamAmbiguous);
            }
        }
    }
    Ok(())
}

/// A device tree `pci-host-ecam-generic` node's window. Unlike MCFG, `reg`
/// names the first bus of `bus-range`, and its length must be exactly the
/// buses' span. The base must be nonzero and 1 MiB aligned, and the window
/// must not wrap.
pub fn dt_window(
    base: u64,
    len: u64,
    segment: u16,
    start_bus: u8,
    end_bus: u8,
) -> Result<Ecam, PciError> {
    if start_bus > end_bus {
        return Err(PciError::BusRange {
            start: start_bus,
            end: end_bus,
        });
    }
    let ecam = Ecam {
        base,
        segment,
        start_bus,
        end_bus,
    };
    if base == 0 || !base.is_multiple_of(1 << 20) || base.checked_add(len).is_none() {
        return Err(PciError::EcamBase(base));
    }
    if len != ecam.span() {
        return Err(PciError::Length);
    }
    Ok(ecam)
}

/// A present function's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Present {
    pub at: Function,
    pub vendor: u16,
    pub device: u16,
    pub class: u32,
    pub header: u8,
}

/// Every present function on `ecam`'s buses, in address order, into `out`.
/// Returns how many were found; more than `out` holds are counted but not
/// stored.
pub fn enumerate(cfg: &mut impl ConfigRead, ecam: &Ecam, out: &mut [Option<Present>]) -> usize {
    let mut found = 0;
    for bus in ecam.start_bus..=ecam.end_bus {
        for device in 0..32 {
            for function in 0..8 {
                let at = Function {
                    bus,
                    device,
                    function,
                };
                let id = cfg.read32(at, 0);
                if id & 0xFFFF == 0xFFFF {
                    if function == 0 {
                        break;
                    }
                    continue;
                }
                let class = cfg.read32(at, 8) >> 8;
                let header = (cfg.read32(at, 0x0C) >> 16) as u8;
                if let Some(slot) = out.get_mut(found) {
                    *slot = Some(Present {
                        at,
                        vendor: id as u16,
                        device: (id >> 16) as u16,
                        class,
                        header,
                    });
                }
                found += 1;
                // Only function 0 says whether functions 1-7 exist.
                if function == 0 && header & 0x80 == 0 {
                    break;
                }
            }
        }
    }
    found
}

/// The first 256 bytes of a function's configuration space.
pub fn config_bytes(cfg: &mut impl ConfigRead, f: Function) -> [u8; 256] {
    let mut out = [0u8; 256];
    for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        *chunk = cfg.read32(f, (i * 4) as u16).to_le_bytes();
    }
    out
}

/// Functions [`inventory`] lists per window. A window holding more is refused.
pub const MAX_FUNCTIONS: usize = 64;

/// Reads confined to one window. An address outside it reads as absent.
struct Window<'r, R> {
    ecam: Ecam,
    read: &'r mut R,
}

impl<R: FnMut(u64) -> u32> ConfigRead for Window<'_, R> {
    fn read32(&mut self, f: Function, offset: u16) -> u32 {
        self.ecam
            .address(f, offset)
            .map_or(u32::MAX, |addr| (self.read)(addr))
    }
}

/// Enumerate every window in order, reading physical addresses through
/// `read`, and pass each present function to `found` with its window.
/// Returns how many were found, or the first window holding more than
/// [`MAX_FUNCTIONS`]; none of that window's functions is passed on. The
/// caller has checked that every window is mapped for reading.
pub fn inventory(
    windows: &[Option<Ecam>],
    mut read: impl FnMut(u64) -> u32,
    mut found: impl FnMut(&Ecam, &Present),
) -> Result<usize, Ecam> {
    let mut total = 0;
    for ecam in windows.iter().flatten() {
        let mut list = [None; MAX_FUNCTIONS];
        let mut cfg = Window {
            ecam: *ecam,
            read: &mut read,
        };
        let count = enumerate(&mut cfg, ecam, &mut list);
        if count > MAX_FUNCTIONS {
            return Err(*ecam);
        }
        list.iter().flatten().for_each(|p| found(ecam, p));
        total += count;
    }
    Ok(total)
}

/// Reads and writes confined to one window. An address outside it reads as
/// absent and is never written.
struct Writable<'r, R, W> {
    window: Window<'r, R>,
    write: &'r mut W,
}

impl<R: FnMut(u64) -> u32, W> ConfigRead for Writable<'_, R, W> {
    fn read32(&mut self, f: Function, offset: u16) -> u32 {
        self.window.read32(f, offset)
    }
}

impl<R: FnMut(u64) -> u32, W: FnMut(u64, u32)> ConfigSpace for Writable<'_, R, W> {
    fn write32(&mut self, f: Function, offset: u16, value: u32) {
        if let Some(addr) = self.window.ecam.address(f, offset) {
            (self.write)(addr, value);
        }
    }
}

/// Why [`quiesce`] cannot show bus mastering off on every function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuiesceError {
    /// This window holds more than [`MAX_FUNCTIONS`] functions; those past
    /// the limit were never reached.
    Full(Ecam),
    /// [`set_command`] refused this function: bus mastering stayed on, or
    /// the function disappeared.
    Command(PciError),
}

impl QuiesceError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Full(_) => "inventory_full",
            Self::Command(PciError::CommandStuck { .. }) => "bus_master_stuck",
            Self::Command(PciError::Absent(_)) => "function_vanished",
            Self::Command(_) => "command_refused",
        }
    }
}

/// Clear bus mastering on every present function of every window, in
/// order, through [`set_command`], so that no function can start DMA until
/// a driver is granted it (plan §11.1). Decoding and every other command bit
/// stay as firmware left them. A refusal does not stop the pass: every
/// function reached is tried. Returns how many were cleared, or the first
/// refusal. The caller has checked that every window is mapped for reading
/// and writing.
pub fn quiesce(
    windows: &[Option<Ecam>],
    mut read: impl FnMut(u64) -> u32,
    mut write: impl FnMut(u64, u32),
) -> Result<usize, QuiesceError> {
    let mut cleared = 0;
    let mut first = None;
    for ecam in windows.iter().flatten() {
        let mut list = [None; MAX_FUNCTIONS];
        let mut cfg = Writable {
            window: Window {
                ecam: *ecam,
                read: &mut read,
            },
            write: &mut write,
        };
        let count = enumerate(&mut cfg, ecam, &mut list);
        for p in list.iter().flatten() {
            match set_command(&mut cfg, p.at, COMMAND_BUS_MASTER, false) {
                Ok(_) => cleared += 1,
                Err(e) => {
                    first.get_or_insert(QuiesceError::Command(e));
                }
            }
        }
        if count > MAX_FUNCTIONS {
            first.get_or_insert(QuiesceError::Full(*ecam));
        }
    }
    first.map_or(Ok(cleared), Err)
}

/// The functions [`claim`] takes for the first native disk read: virtio-blk,
/// transitional and modern.
pub const VIRTIO_BLK: [(u16, u16); 2] = [(0x1AF4, 0x1001), (0x1AF4, 0x1042)];

/// The functions [`claim`] takes for the first native network exchange:
/// virtio-net, transitional and modern.
pub const VIRTIO_NET: [(u16, u16); 2] = [(0x1AF4, 0x1000), (0x1AF4, 0x1041)];

/// The functions [`claim`] takes for the first native console line:
/// virtio-console, transitional and modern.
pub const VIRTIO_CONSOLE: [(u16, u16); 2] = [(0x1AF4, 0x1003), (0x1AF4, 0x1043)];

/// PCI class code for an NVM Express (NVMe) I/O controller: Mass Storage (`0x01`),
/// Non-Volatile Memory (`0x08`), NVM Express (`0x02`).
pub const NVME_CLASS: u32 = 0x01_08_02;

/// A claimed PCIe NVMe controller together with its verified upstream PCI-to-PCI
/// bridge chain (leaf-to-root, empty when the controller sits on `ecam.start_bus`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeClaim {
    pub claim: Claim,
    pub bridges: [Option<Function>; nvme::MAX_BRIDGES],
}

/// A function [`claim`] took: where it is, its sized BARs, the address the
/// CPU reaches each memory BAR at if it does, and its command register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim {
    pub ecam: Ecam,
    pub function: Present,
    pub bars: [Option<Bar>; 6],
    pub mapped: [Option<u64>; 6],
    /// Read back after memory decoding was switched on.
    pub command: u16,
    /// The first 256 configuration bytes, read after that.
    pub config: [u8; 256],
    /// Their standard capability list.
    pub capabilities: Capabilities,
    /// Where its MSI-X table and pending bits lie, if it has them.
    pub msix: Option<Msix>,
}

/// The MSI capability's ID (PCI Local Bus 3.0 §6.8.1).
pub const CAP_MSI: u8 = 0x05;
/// The MSI-X capability's ID.
pub const CAP_MSIX: u8 = 0x11;
/// Most entries a standard capability list can hold: one per dword from 0x40
/// to 0xFC.
pub const MAX_CAPABILITIES: usize = 48;

/// A function's standard capability list, in list order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    entries: [(u8, u8); MAX_CAPABILITIES],
    len: u8,
}

impl Capabilities {
    /// No capabilities.
    pub const NONE: Self = Self {
        entries: [(0, 0); MAX_CAPABILITIES],
        len: 0,
    };

    /// Each entry's configuration offset and ID, in list order.
    pub fn iter(&self) -> impl Iterator<Item = (u8, u8)> + '_ {
        self.entries.iter().take(usize::from(self.len)).copied()
    }

    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Why [`capabilities`], [`msi_capability`], or [`msix_placement`] refused a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityError {
    /// A pointer, other than 0, into the 64-byte header.
    Pointer(u8),
    /// The list returns to the entry at this offset.
    Loop(u8),
    /// The MSI-X capability at this offset runs past the 256 bytes.
    Truncated(u8),
    /// A second MSI-X capability, at this offset.
    SecondMsix(u8),
    /// The table or pending bits name a reserved BAR, or one that is not a
    /// sized memory BAR.
    MsixBar(u8),
    /// The table or pending bits run past the end of their BAR.
    MsixOutside,
    /// The table and pending bits share bytes.
    MsixOverlap,
    /// A second MSI capability, at this offset.
    SecondMsi(u8),
    /// The MSI capability at this offset runs past the 256 bytes.
    MsiTruncated(u8),
    /// The MSI Multiple Message Capable field encodes a reserved value (6 or 7).
    MsiReservedCount(u8),
}

impl CapabilityError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Pointer(_) => "caps_pointer",
            Self::Loop(_) => "caps_loop",
            Self::Truncated(_) => "msix_truncated",
            Self::SecondMsix(_) => "msix_second",
            Self::MsixBar(_) => "msix_bar",
            Self::MsixOutside => "msix_outside",
            Self::MsixOverlap => "msix_overlap",
            Self::SecondMsi(_) => "msi_second",
            Self::MsiTruncated(_) => "msi_truncated",
            Self::MsiReservedCount(_) => "msi_vectors",
        }
    }
}

/// Walk the standard capability list in `config`, a function's first 256
/// configuration bytes. There is none unless the status register says so.
/// The list starts at the pointer at 0x34 (0x14 for a CardBus bridge) and
/// follows each entry's next pointer until 0, each masked to a dword. A
/// pointer into the header, or one that returns to an entry already passed,
/// refuses the list.
pub fn capabilities(config: &[u8; 256]) -> Result<Capabilities, CapabilityError> {
    let mut caps = Capabilities::NONE;
    let [.., status_low, _] = cfg_dword(config, 0x04).to_le_bytes();
    if status_low & 0x10 == 0 {
        return Ok(caps);
    }
    let [.., header, _] = cfg_dword(config, 0x0C).to_le_bytes();
    let first = if header & 0x7F == 2 { 0x14 } else { 0x34 };
    // Pointers are dwords below 0x100: one bit per position.
    let mut visited = 0u64;
    let [mut at, ..] = cfg_dword(config, first).to_le_bytes();
    at &= 0xFC;
    while at != 0 {
        if at < 0x40 {
            return Err(CapabilityError::Pointer(at));
        }
        let bit = 1u64 << (at / 4);
        if visited & bit != 0 {
            return Err(CapabilityError::Loop(at));
        }
        visited |= bit;
        let [id, next, ..] = cfg_dword(config, at).to_le_bytes();
        // At most 48 distinct dwords lie at or above 0x40.
        let slot = caps
            .entries
            .get_mut(usize::from(caps.len))
            .ok_or(CapabilityError::Loop(at))?;
        *slot = (at, id);
        caps.len += 1;
        at = next & 0xFC;
    }
    Ok(caps)
}

/// The configuration dword at `at`, masked to a multiple of 4, of `config`.
fn cfg_dword(config: &[u8; 256], at: u8) -> u32 {
    let at = usize::from(at & 0xFC);
    let mut dword = [0; 4];
    if let Some(bytes) = config.get(at..at + 4) {
        dword.copy_from_slice(bytes);
    }
    u32::from_le_bytes(dword)
}

/// One MSI-X structure: inside memory BAR `bar`, `len` bytes from `offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixRange {
    pub bar: u8,
    pub offset: u32,
    pub len: u32,
}

/// Where a function's MSI-X table and pending-bit array lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msix {
    /// The capability's configuration offset.
    pub at: u8,
    /// Message control, as read.
    pub control: u16,
    /// Table entries: message control's table size plus one.
    pub vectors: u16,
    /// 16 bytes per vector.
    pub table: MsixRange,
    /// 8 bytes per 64 vectors.
    pub pba: MsixRange,
}

/// The one MSI-X capability in `caps`, with its table and pending-bit array
/// placed inside `bars`: each in the memory BAR its low three bits name, not
/// past its end, and not sharing bytes. `None` without one. A second one, a
/// capability past the 256 bytes, and a reserved BAR number or one that is
/// not a sized memory BAR are refused.
pub fn msix_placement(
    config: &[u8; 256],
    caps: &Capabilities,
    bars: &[Option<Bar>; 6],
) -> Result<Option<Msix>, CapabilityError> {
    let mut found = None;
    for (at, _) in caps.iter().filter(|&(_, id)| id == CAP_MSIX) {
        if found.is_some() {
            return Err(CapabilityError::SecondMsix(at));
        }
        if usize::from(at) + 12 > config.len() {
            return Err(CapabilityError::Truncated(at));
        }
        let control = (cfg_dword(config, at) >> 16) as u16;
        let vectors = (control & 0x7FF) + 1;
        let table = place(bars, cfg_dword(config, at + 4), u32::from(vectors) * 16)?;
        let pba = place(
            bars,
            cfg_dword(config, at + 8),
            u32::from(vectors).div_ceil(64) * 8,
        )?;
        let table_bar = bars[usize::from(table.bar)].expect("table bar checked");
        let pba_bar = bars[usize::from(pba.bar)].expect("pba bar checked");
        let table_start = u128::from(table_bar.base) + u128::from(table.offset);
        let table_end = table_start + u128::from(table.len);
        let pba_start = u128::from(pba_bar.base) + u128::from(pba.offset);
        let pba_end = pba_start + u128::from(pba.len);
        let apart = table_end <= pba_start || pba_end <= table_start;
        if !apart {
            return Err(CapabilityError::MsixOverlap);
        }
        found = Some(Msix {
            at,
            control,
            vectors,
            table,
            pba,
        });
    }
    Ok(found)
}

/// `len` bytes at the offset in `word`, inside the memory BAR its low three
/// bits name.
fn place(bars: &[Option<Bar>; 6], word: u32, len: u32) -> Result<MsixRange, CapabilityError> {
    let bar = (word & 7) as u8;
    let sized = bars
        .get(usize::from(bar))
        .copied()
        .flatten()
        .filter(|b| b.memory)
        .ok_or(CapabilityError::MsixBar(bar))?;
    let offset = word & !7;
    if u64::from(offset) + u64::from(len) > sized.len {
        return Err(CapabilityError::MsixOutside);
    }
    Ok(MsixRange { bar, offset, len })
}

/// A function's PCI MSI capability (`CAP_MSI = 0x05`, PCI Local Bus 3.0 §6.8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msi {
    /// The capability's configuration offset.
    pub at: u8,
    /// Message control, as read.
    pub control: u16,
    /// Requested vector count: `1 << mmc` (`1`, `2`, `4`, `8`, `16`, or `32`).
    pub vectors: u8,
    /// True when bit 7 (64-bit address capable) is set.
    pub addr64: bool,
    /// True when bit 8 (per-vector masking capable) is set.
    pub per_vector_mask: bool,
    /// Message address with reserved low 2 bits masked to zero.
    pub message_address: u64,
    /// 16-bit message data.
    pub message_data: u16,
    /// Structure byte length in configuration space (`12`, `16`, `20`, or `24`).
    pub len: u8,
}

/// Parse the unique MSI capability (`0x05`) in `caps`, if present.
///
/// Refuses a second MSI capability, a reserved Multiple Message Capable count
/// (`mmc > 5`), or a structure whose required dwords run past byte 256.
pub fn msi_capability(
    config: &[u8; 256],
    caps: &Capabilities,
) -> Result<Option<Msi>, CapabilityError> {
    let mut found = None;
    for (at, _) in caps.iter().filter(|&(_, id)| id == CAP_MSI) {
        if found.is_some() {
            return Err(CapabilityError::SecondMsi(at));
        }
        if usize::from(at) + 12 > config.len() {
            return Err(CapabilityError::MsiTruncated(at));
        }
        let control = (cfg_dword(config, at) >> 16) as u16;
        let mmc = ((control >> 1) & 0x7) as u8;
        if mmc > 5 {
            return Err(CapabilityError::MsiReservedCount(at));
        }
        let vectors = 1u8 << mmc;
        let addr64 = (control & (1 << 7)) != 0;
        let per_vector_mask = (control & (1 << 8)) != 0;
        let len: u8 = match (addr64, per_vector_mask) {
            (false, false) => 12,
            (true, false) => 16,
            (false, true) => 20,
            (true, true) => 24,
        };
        if usize::from(at) + usize::from(len) > config.len() {
            return Err(CapabilityError::MsiTruncated(at));
        }
        let addr_lo = cfg_dword(config, at + 4) & !0x3;
        let (addr_hi, data_off) = if addr64 {
            (cfg_dword(config, at + 8), at + 12)
        } else {
            (0, at + 8)
        };
        let message_address = (u64::from(addr_hi) << 32) | u64::from(addr_lo);
        let message_data = (cfg_dword(config, data_off) & 0xFFFF) as u16;
        found = Some(Msi {
            at,
            control,
            vectors,
            addr64,
            per_vector_mask,
            message_address,
            message_data,
            len,
        });
    }
    Ok(found)
}

/// Why [`allocate_vectors`] refused a vector allocation batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorAllocError<E> {
    ZeroRequested,
    ExceedsCapability { requested: usize, available: u16 },
    ExceedsCapacity { requested: usize, capacity: usize },
    Allocator(E),
}

/// Allocate `requested` interrupt vectors for an MSI or MSI-X capability
/// supporting `available` vectors, invoking `allocate(ctx, index)` for each slot.
///
/// If any allocation fails partway through, every already-allocated handle is
/// passed back to `release(ctx, v)` in reverse order before returning the error
/// so no vector leaks.
pub fn allocate_vectors<const N: usize, C, V: Copy, E>(
    ctx: &mut C,
    available: u16,
    requested: usize,
    mut allocate: impl FnMut(&mut C, usize) -> Result<V, E>,
    mut release: impl FnMut(&mut C, V),
) -> Result<([Option<V>; N], usize), VectorAllocError<E>> {
    if requested == 0 {
        return Err(VectorAllocError::ZeroRequested);
    }
    if requested > usize::from(available) {
        return Err(VectorAllocError::ExceedsCapability {
            requested,
            available,
        });
    }
    if requested > N {
        return Err(VectorAllocError::ExceedsCapacity {
            requested,
            capacity: N,
        });
    }
    let mut out = [None; N];
    let mut allocated = 0usize;
    while allocated < requested {
        match allocate(ctx, allocated) {
            Ok(v) => {
                out[allocated] = Some(v);
                allocated += 1;
            }
            Err(err) => {
                while allocated > 0 {
                    allocated -= 1;
                    if let Some(v) = out[allocated].take() {
                        release(ctx, v);
                    }
                }
                return Err(VectorAllocError::Allocator(err));
            }
        }
    }
    Ok((out, allocated))
}

impl Claim {
    /// Where the CPU reaches `len` bytes at bus address `pa`: all of them
    /// inside one mapped memory BAR.
    fn reach(&self, pa: u64, len: u64) -> Option<u64> {
        let end = pa.checked_add(len)?;
        self.bars.iter().zip(&self.mapped).find_map(|(bar, at)| {
            let bar = bar.filter(|b| b.memory)?;
            let inside = len != 0 && pa >= bar.base && end <= bar.base.checked_add(bar.len)?;
            inside.then(|| at.and_then(|va| va.checked_add(pa - bar.base)))?
        })
    }

    /// Whether `len` bytes at bus address `pa` lie inside one mapped memory
    /// BAR.
    pub fn reaches(&self, pa: u64, len: u64) -> bool {
        self.reach(pa, len).is_some()
    }

    /// Where the CPU reaches the register of `len` bytes (1, 2 or 4) at bus
    /// address `pa`, aligned to its size, inside one mapped memory BAR and
    /// clear of the MSI-X table and pending bits.
    pub fn register(&self, pa: u64, len: u8) -> Option<u64> {
        let len = u64::from(len);
        if !matches!(len, 1 | 2 | 4) || !pa.is_multiple_of(len) || self.touches_msix(pa, len) {
            return None;
        }
        self.reach(pa, len)
    }

    /// Whether `len` bytes at bus address `pa` touch the MSI-X table or
    /// pending bits. Frame keeps both: every lent register access is trapped
    /// by [`Claim::register`], so a doorbell sharing their page is still
    /// reached while neither structure is.
    fn touches_msix(&self, pa: u64, len: u64) -> bool {
        let Some(m) = self.msix else {
            return false;
        };
        let (pa, end) = (u128::from(pa), u128::from(pa) + u128::from(len));
        [m.table, m.pba].iter().any(|r| {
            // Placement found the BAR sized and in memory space; were it gone,
            // nothing would be reached.
            self.bars
                .get(usize::from(r.bar))
                .copied()
                .flatten()
                .filter(|b| b.memory)
                .is_none_or(|bar| {
                    let start = u128::from(bar.base) + u128::from(r.offset);
                    pa < start + u128::from(r.len) && start < end
                })
        })
    }
}

/// Why [`claim`] took no function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimError {
    /// This window holds more than [`MAX_FUNCTIONS`] functions and none of
    /// those listed matched: the wanted one may be past the limit.
    Full(Ecam),
    /// [`size_bars`] refused the function's BARs.
    Bars(PciError),
    /// No memory BAR could be mapped; decoding stayed as it was.
    Unmapped,
    /// [`set_command`] refused memory decoding.
    Decode(PciError),
    /// [`capabilities`] or [`msix_placement`] refused the function, and
    /// memory decoding went back off.
    Capabilities(CapabilityError),
}

impl ClaimError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Full(_) => "inventory_full",
            Self::Bars(_) => "bars_refused",
            Self::Unmapped => "bars_unmapped",
            Self::Decode(PciError::CommandStuck { .. }) => "decode_stuck",
            Self::Decode(PciError::Absent(_)) => "function_vanished",
            Self::Decode(_) => "command_refused",
            Self::Capabilities(e) => e.reason(),
        }
    }
}

/// Take the first function, in window and address order, whose vendor and
/// device are in `ids`: size its BARs with decoding off, every register
/// restored, pass each memory BAR to `map`, which returns the address the
/// CPU reaches it at or `None`, then switch memory decoding on, confirmed by
/// readback. Bus mastering and I/O decoding stay as they were. At least one
/// memory BAR must map. Its capability list and MSI-X placement are read
/// then; if either is refused, memory decoding goes back off, because no
/// page of a function whose MSI-X structures cannot be located can be lent
/// safely. Returns `None` when no window holds such a function.
/// The caller has checked that every window is mapped for reading and
/// writing, and cleared bus mastering ([`quiesce`]).
pub fn claim(
    windows: &[Option<Ecam>],
    ids: &[(u16, u16)],
    read: impl FnMut(u64) -> u32,
    write: impl FnMut(u64, u32),
    map: impl FnMut(&Bar) -> Option<u64>,
) -> Result<Option<Claim>, ClaimError> {
    claim_matching(
        windows,
        |p| ids.contains(&(p.vendor, p.device)),
        read,
        write,
        map,
    )
    .map(|found| found.map(|nc| nc.claim))
}

/// Claim the first PCIe NVMe controller (`class == NVME_CLASS`) in window and
/// address order, along with its verified upstream PCI-to-PCI bridge chain
/// (empty when the controller is on `ecam.start_bus`). Follows the exact BAR
/// sizing, uncached mapping, memory-decode readback, and capability/MSI-X
/// validation rules of [`claim`].
pub fn claim_nvme(
    windows: &[Option<Ecam>],
    read: impl FnMut(u64) -> u32,
    write: impl FnMut(u64, u32),
    map: impl FnMut(&Bar) -> Option<u64>,
) -> Result<Option<NvmeClaim>, ClaimError> {
    claim_matching(windows, |p| p.class == NVME_CLASS, read, write, map)
}

fn upstream_bridges(
    cfg: &mut impl ConfigRead,
    ecam: &Ecam,
    present: &[Option<Present>],
    at: Function,
) -> Result<[Option<Function>; nvme::MAX_BRIDGES], PciError> {
    let mut bridges = [None; nvme::MAX_BRIDGES];
    let mut depth = 0usize;
    let mut bus = at.bus;
    while bus != ecam.start_bus {
        let mut found = None;
        for b in present
            .iter()
            .flatten()
            .filter(|p| matches!(p.header & 0x7F, 1 | 2))
        {
            let reg = cfg.read32(b.at, 0x18);
            if reg == u32::MAX {
                return Err(PciError::Absent(b.at));
            }
            let [_, secondary, _, _] = reg.to_le_bytes();
            if secondary != bus {
                continue;
            }
            if found.is_some() || b.at.bus >= bus {
                return Err(PciError::Topology(b.at));
            }
            found = Some(b.at);
        }
        let bridge = found.ok_or(PciError::Topology(at))?;
        let slot = bridges.get_mut(depth).ok_or(PciError::Topology(at))?;
        *slot = Some(bridge);
        depth += 1;
        bus = bridge.bus;
    }
    Ok(bridges)
}

fn claim_matching(
    windows: &[Option<Ecam>],
    matches_fn: impl Fn(&Present) -> bool,
    mut read: impl FnMut(u64) -> u32,
    mut write: impl FnMut(u64, u32),
    mut map: impl FnMut(&Bar) -> Option<u64>,
) -> Result<Option<NvmeClaim>, ClaimError> {
    for ecam in windows.iter().flatten() {
        let mut list = [None; MAX_FUNCTIONS];
        let mut cfg = Writable {
            window: Window {
                ecam: *ecam,
                read: &mut read,
            },
            write: &mut write,
        };
        let count = enumerate(&mut cfg, ecam, &mut list);
        let Some(function) = list.iter().flatten().find(|p| matches_fn(p)).copied() else {
            if count > MAX_FUNCTIONS {
                return Err(ClaimError::Full(*ecam));
            }
            continue;
        };
        let bridges = if function.class == NVME_CLASS {
            upstream_bridges(&mut cfg, ecam, &list, function.at).map_err(ClaimError::Bars)?
        } else {
            [None; nvme::MAX_BRIDGES]
        };
        let bars = size_bars(&mut cfg, function.at).map_err(ClaimError::Bars)?;
        let mut mapped = [None; 6];
        for (slot, bar) in mapped.iter_mut().zip(&bars) {
            if let Some(bar) = bar.filter(|b| b.memory) {
                *slot = map(&bar);
            }
        }
        if mapped.iter().all(Option::is_none) {
            return Err(ClaimError::Unmapped);
        }
        let command =
            set_command(&mut cfg, function.at, COMMAND_MEMORY, true).map_err(ClaimError::Decode)?;
        let config = config_bytes(&mut cfg, function.at);
        let placed = capabilities(&config)
            .and_then(|caps| Ok((caps, msix_placement(&config, &caps, &bars)?)));
        let (capabilities, msix) = match placed {
            Ok(placed) => placed,
            Err(e) => {
                set_command(&mut cfg, function.at, COMMAND_MEMORY, false)
                    .map_err(ClaimError::Decode)?;
                return Err(ClaimError::Capabilities(e));
            }
        };
        return Ok(Some(NvmeClaim {
            claim: Claim {
                ecam: *ecam,
                function,
                bars,
                mapped,
                command,
                config,
                capabilities,
                msix,
            },
            bridges,
        }));
    }
    Ok(None)
}

/// A marker attempt id: 1 to 64 ASCII letters, digits or `._:/-`.
fn valid_attempt(attempt: &str) -> bool {
    (1..=64).contains(&attempt.len())
        && attempt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// `FOS_PCI:function arch=<arch> attempt=<id> at=<seg:bus:dev.fn>
/// id=<vendor:device> class=<class> ok`, one per present function.
pub fn write_function(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    ecam: &Ecam,
    p: &Present,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    writeln!(
        out,
        "FOS_PCI:function arch={arch} attempt={attempt} at={:04x}:{:02x}:{:02x}.{} id={:04x}:{:04x} class={:06x} ok",
        ecam.segment, p.at.bus, p.at.device, p.at.function, p.vendor, p.device, p.class,
    )
}

/// The closing line: how many windows and functions, or why none was read.
pub fn write_inventory(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    windows: usize,
    result: Result<usize, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    match result {
        Ok(functions) => writeln!(
            out,
            "FOS_PCI:inventory arch={arch} attempt={attempt} windows={windows} functions={functions} ok"
        ),
        Err(reason) => writeln!(
            out,
            "FOS_PCI:inventory arch={arch} attempt={attempt} reason={reason} fail"
        ),
    }
}

/// After the inventory: how many functions now have bus mastering off, or
/// why one may still have it on.
pub fn write_quiesce(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    result: Result<usize, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    match result {
        Ok(functions) => writeln!(
            out,
            "FOS_PCI:quiesce arch={arch} attempt={attempt} functions={functions} bus_master=0 ok"
        ),
        Err(reason) => writeln!(
            out,
            "FOS_PCI:quiesce arch={arch} attempt={attempt} reason={reason} fail"
        ),
    }
}

/// After the bus-master clear: the function [`claim`] took, each memory BAR
/// as `bar<i>=<base>+<len>@<address or none>`, and the command register; or
/// `at=none` when no function matched; or why none was taken.
pub fn write_claim(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    result: Result<Option<&Claim>, &str>,
) -> fmt::Result {
    write_claimed(out, "claim", arch, attempt, result)
}

/// `FOS_PCI:nic`: the network function [`claim`] took for the boot path's
/// first exchange, in the form of [`write_claim`].
pub fn write_nic(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    result: Result<Option<&Claim>, &str>,
) -> fmt::Result {
    write_claimed(out, "nic", arch, attempt, result)
}

/// `FOS_PCI:caps`, after each claim line: the claimed function's standard
/// capability IDs in list order (`caps=none` without a list) and where its
/// MSI-X table and pending bits lie (`msix=none` without them); `at=none`
/// when no function was claimed; or the claim's refusal again.
pub fn write_caps(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    result: Result<Option<&Claim>, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    write!(out, "FOS_PCI:caps arch={arch} attempt={attempt} ")?;
    let c = match result {
        Ok(Some(c)) => c,
        Ok(None) => return writeln!(out, "at=none ok"),
        Err(reason) => return writeln!(out, "reason={reason} fail"),
    };
    let f = c.function.at;
    write!(
        out,
        "at={:04x}:{:02x}:{:02x}.{} caps=",
        c.ecam.segment, f.bus, f.device, f.function,
    )?;
    if c.capabilities.is_empty() {
        out.write_str("none")?;
    }
    for (i, (_, id)) in c.capabilities.iter().enumerate() {
        let comma = if i == 0 { "" } else { "," };
        write!(out, "{comma}{id:02x}")?;
    }
    match c.msix {
        Some(m) => writeln!(
            out,
            " msix={} table=bar{}+{:#x} pba=bar{}+{:#x} ok",
            m.vectors, m.table.bar, m.table.offset, m.pba.bar, m.pba.offset,
        ),
        None => writeln!(out, " msix=none ok"),
    }
}

/// `FOS_PCI:console`: the console [`claim`] took for the boot path's first
/// line, in the form of [`write_claim`].
pub fn write_console_claim(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    result: Result<Option<&Claim>, &str>,
) -> fmt::Result {
    write_claimed(out, "console", arch, attempt, result)
}

fn write_claimed(
    out: &mut impl fmt::Write,
    tag: &str,
    arch: &str,
    attempt: &str,
    result: Result<Option<&Claim>, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    write!(out, "FOS_PCI:{tag} arch={arch} attempt={attempt} ")?;
    let c = match result {
        Ok(Some(c)) => c,
        Ok(None) => return writeln!(out, "at=none ok"),
        Err(reason) => return writeln!(out, "reason={reason} fail"),
    };
    let (f, p) = (c.function.at, &c.function);
    write!(
        out,
        "at={:04x}:{:02x}:{:02x}.{} id={:04x}:{:04x}",
        c.ecam.segment, f.bus, f.device, f.function, p.vendor, p.device,
    )?;
    for (i, (bar, at)) in c.bars.iter().zip(&c.mapped).enumerate() {
        if let Some(bar) = bar.filter(|b| b.memory) {
            write!(out, " bar{i}={:#x}+{:#x}@", bar.base, bar.len)?;
            match at {
                Some(va) => write!(out, "{va:#x}")?,
                None => out.write_str("none")?,
            }
        }
    }
    writeln!(out, " command={:#06x} ok", c.command)
}

/// Bytes in one sector of the disk a [`Lent`] lends.
pub const SECTOR: usize = 512;
/// Pages a [`Lent`] lends the disk: three rings, one buffer, and one for a
/// request's header and status, so that the buffer can be all data.
pub const DISK_PAGES: usize = 5;
/// Pages a [`LentNic`] lends the network function: three rings and one
/// buffer for each of its two queues, and three more for what it receives.
pub const NIC_PAGES: usize = 11;
/// Pages a [`LentConsole`] lends the console: three rings and one buffer for
/// port 0's transmit queue.
pub const CONSOLE_PAGES: usize = 4;
const PAGE: u64 = 4096;

/// FNV-1a, 64 bits: the digest the `FOS_PCI:read` line gives of a sector.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xCBF2_9CE4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3)
    })
}

/// One access a [`Port`] makes to a lent page.
#[derive(Debug, PartialEq, Eq)]
pub enum PageAccess<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
    /// Store little-endian after every earlier write is visible to the
    /// device.
    Release(u16),
    /// Load little-endian; later reads observe what the device wrote before
    /// it.
    Acquire(&'a mut u16),
}

/// The raw accesses a [`Lent`] makes, each at an address it checked.
/// `register` reaches device memory: inside a memory BAR the claim mapped,
/// or a configuration dword of the claimed function, `len` bytes (1, 2 or
/// 4) aligned to their size. `page` reaches inside one lent page, which the
/// device may also read and write.
pub trait Port {
    fn register(&mut self, va: u64, len: u8, store: Option<u32>) -> u32;
    fn page(&mut self, va: u64, access: PageAccess<'_>);
    /// Wait, bounded, for the interrupt [`Loan::route_msix`] routed: how
    /// many it has delivered since, or `None` when none arrived. An
    /// architecture that routes nothing never waits.
    fn wait_interrupt(&mut self) -> Option<u64> {
        None
    }
    /// Nanoseconds of Frame's clock, or `None` when the loan has none.
    fn now(&mut self) -> Option<u64> {
        None
    }
}

/// A function Frame claimed, lent to the boot path. Every access is checked:
/// registers inside a mapped memory BAR of the claimed function, bytes inside
/// one of the loan's pages. A refused access touches nothing and returns
/// `None`. After [`Device::poison`] only clearing bus mastering is allowed.
pub trait Device {
    fn claim(&self) -> &Claim;
    fn read(&mut self, pa: u64, len: u8) -> Option<u32>;
    fn write(&mut self, pa: u64, len: u8, value: u32) -> Option<()>;
    fn page_read(&mut self, pa: u64, out: &mut [u8]) -> Option<()>;
    fn page_write(&mut self, pa: u64, bytes: &[u8]) -> Option<()>;
    fn store_u16_release(&mut self, pa: u64, value: u16) -> Option<()>;
    fn load_u16_acquire(&mut self, pa: u64) -> Option<u16>;
    /// Switch bus mastering on or off, confirmed by readback.
    fn bus_master(&mut self, on: bool) -> Result<(), PciError>;
    /// The device may still reach the pages: refuse every later access.
    fn poison(&mut self);
    /// The MSI-X table entry Frame routed to a CPU interrupt for this loan,
    /// which a driver names as its queue's vector; `None` when Frame routed
    /// none and the driver polls.
    fn msix_entry(&self) -> Option<u16> {
        None
    }
    /// Wait, bounded, for the routed interrupt: how many it has delivered
    /// since routing, or `None` when nothing is routed or none arrived.
    fn wait_interrupt(&mut self) -> Option<u64> {
        None
    }
    /// Nanoseconds of a clock that never goes back, to bound a wait for the
    /// device by; `None` when the loan has none.
    fn now(&mut self) -> Option<u64> {
        None
    }
}

/// The disk Frame claimed, lent to the boot path for its first reads and
/// its first write.
pub trait Disk: Device {
    /// Page-aligned, distinct and zeroed when lent; addresses are the same
    /// for the CPU and the device.
    fn pages(&self) -> [u64; DISK_PAGES];
    /// What the boot path read: the disk's capacity in sectors and sector 0,
    /// or why not.
    fn record(&mut self, read: Result<(u64, &[u8; SECTOR]), &'static str>);
    /// What the boot path read through `blockd`: its EFI System Partition's
    /// first block and length, the partition's first block, and the block
    /// where it reread a sealed bootfs page, or why not.
    fn record_volume(&mut self, volume: VolumeRead<'_>);
    /// What the boot path wrote through `blockd`: its data partition's first
    /// block and length and the record it wrote there, `None` without a
    /// data partition, or why not.
    fn record_data(&mut self, data: DataWrite<'_>);
}

/// The network function Frame claimed, lent to the boot path to resolve its
/// gateway.
pub trait Nic: Device {
    /// Page-aligned, distinct and zeroed when lent; addresses are the same
    /// for the CPU and the device. The receive queue's rings and buffer come
    /// first, then the transmit queue's, then the other pages for received
    /// frames.
    fn pages(&self) -> [u64; NIC_PAGES];
    /// What the boot path learned: its own addresses and the gateway's, or
    /// why not.
    fn record_arp(&mut self, arp: Result<Arp, &'static str>);
}

/// The console Frame claimed, lent to the boot path to print its first line.
pub trait Console: Device {
    /// Page-aligned, distinct and zeroed when lent; addresses are the same
    /// for the CPU and the device: the transmit queue's rings, then its
    /// buffer.
    fn pages(&self) -> [u64; CONSOLE_PAGES];
    /// The bytes the boot path printed, or why not.
    fn record_printed(&mut self, printed: Result<&[u8], &'static str>);
}

/// What the boot path printed on the console, as the console loan's `close`
/// returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Printed {
    /// How many bytes the device took.
    pub bytes: u64,
    /// FNV-1a of those bytes.
    pub digest: u64,
}

/// What the boot path learned on the network, as the network loan's `close`
/// returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arp {
    /// The function's own MAC address, from its configuration.
    pub mac: [u8; 6],
    /// The IPv4 address the boot path asked from.
    pub ip: [u8; 4],
    /// The IPv4 address it asked for.
    pub gateway: [u8; 4],
    /// The MAC address that answered for the gateway.
    pub gateway_mac: [u8; 6],
}

/// What the boot path hands [`Disk::record_data`].
pub type DataWrite<'a> = Result<Option<(u64, u64, &'a [u8; SECTOR])>, &'static str>;

/// What the boot path wrote through `blockd` on its data partition, as
/// [`Lent::data`] returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// The partition's first block on the disk.
    pub first: u64,
    /// The partition's length in blocks.
    pub blocks: u64,
    /// FNV-1a of the record written as the partition's first block.
    pub digest: u64,
}

/// What the boot path hands [`Disk::record_volume`]: the partition's first
/// block and length, the bytes of its first block and the block where a
/// sealed bootfs page was reread, or why not.
pub type VolumeRead<'a> = Result<(u64, u64, &'a [u8; SECTOR], Option<u64>), &'static str>;

/// What the boot path read through `blockd` on its EFI System Partition, as
/// [`Lent::volume`] returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Volume {
    /// The partition's first block on the disk.
    pub first: u64,
    /// The partition's length in blocks.
    pub blocks: u64,
    /// FNV-1a of the partition's first block.
    pub digest: u64,
    /// The volume block where the first page of a sealed bootfs file was
    /// reread and verified; `None` when the loader handed over no seal.
    pub bootfs: Option<u64>,
}

/// A claim lent through a [`Port`] with [`DISK_PAGES`] pages.
/// A claimed function lent to the boot path with `N` pages, keeping what the
/// boot path records in `R`.
pub struct Loan<P, R, const N: usize> {
    claim: Claim,
    pages: [u64; N],
    port: P,
    poisoned: bool,
    stopped: bool,
    records: R,
    /// The MSI-X entry Frame routed, and where the CPU reaches it.
    route: Option<(MsixRoute, u64)>,
}

/// One MSI-X table entry Frame routes to a CPU interrupt: the message the
/// function writes when it signals that entry, as the architecture encodes
/// the interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixRoute {
    pub entry: u16,
    pub address: u64,
    pub data: u32,
}

/// Why [`Loan::route_msix`] routed nothing. The entry is masked and MSI-X is
/// off again, as far as readback shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    /// The function has no MSI-X, no such entry, or its table cannot be
    /// addressed.
    NoEntry,
    /// Already routed, the loan poisoned or ended, or bus mastering on.
    Busy,
    /// Message control did not read back with the enable and function-mask
    /// bits as written.
    Control { wanted: u16, read: u16 },
    /// An entry dword did not read back as written: its offset in the entry.
    Entry { offset: u8, wanted: u32, read: u32 },
}

impl RouteError {
    /// The name a marker line gives this refusal.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NoEntry => "msix_entry",
            Self::Busy => "msix_busy",
            Self::Control { .. } => "msix_control",
            Self::Entry { .. } => "msix_readback",
        }
    }
}

/// Message control: MSI-X on.
const MSIX_ENABLE: u16 = 1 << 15;
/// Message control: every entry masked, whatever its own mask bit.
const MSIX_FUNCTION_MASK: u16 = 1 << 14;
/// An entry's vector control: masked. The other bits are reserved and kept.
const MSIX_MASKED: u32 = 1;
/// An entry's vector control dword.
const MSIX_VECTOR_CONTROL: u8 = 12;

/// Write MSI-X message control at `at` with its enable and function-mask
/// bits set to `bits`, keeping every other bit and the capability's ID and
/// next pointer, then read both bits back.
fn msix_control(
    port: &mut impl Port,
    ecam: Ecam,
    f: Function,
    at: u8,
    bits: u16,
) -> Result<(), RouteError> {
    let mut cfg = Config { ecam, port };
    let offset = u16::from(at);
    let dword = cfg.read32(f, offset);
    if dword == u32::MAX {
        return Err(RouteError::Control {
            wanted: bits,
            read: u16::MAX,
        });
    }
    let wanted = ((dword >> 16) as u16 & !(MSIX_ENABLE | MSIX_FUNCTION_MASK)) | bits;
    cfg.write32(f, offset, (u32::from(wanted) << 16) | (dword & 0xFFFF));
    let after = cfg.read32(f, offset);
    let read = (after >> 16) as u16;
    if after == u32::MAX || read & (MSIX_ENABLE | MSIX_FUNCTION_MASK) != bits {
        return Err(RouteError::Control { wanted, read });
    }
    Ok(())
}

/// Write one dword of the entry at `entry_va`, then read it back.
fn msix_store(
    port: &mut impl Port,
    entry_va: u64,
    offset: u8,
    value: u32,
) -> Result<(), RouteError> {
    port.register(entry_va + u64::from(offset), 4, Some(value));
    let read = port.register(entry_va + u64::from(offset), 4, None);
    if read != value {
        return Err(RouteError::Entry {
            offset,
            wanted: value,
            read,
        });
    }
    Ok(())
}

/// Set or clear the entry's mask bit, keeping its reserved bits.
fn msix_mask(port: &mut impl Port, entry_va: u64, masked: bool) -> Result<(), RouteError> {
    let control = port.register(entry_va + u64::from(MSIX_VECTOR_CONTROL), 4, None);
    if control == u32::MAX {
        return Err(RouteError::Entry {
            offset: MSIX_VECTOR_CONTROL,
            wanted: if masked { MSIX_MASKED } else { 0 },
            read: control,
        });
    }
    let value = if masked {
        control | MSIX_MASKED
    } else {
        control & !MSIX_MASKED
    };
    msix_store(port, entry_va, MSIX_VECTOR_CONTROL, value)
}

/// Mask the entry, then switch MSI-X off with the function unmasked; both
/// are tried, and the first refusal is returned.
fn msix_off(
    port: &mut impl Port,
    ecam: Ecam,
    f: Function,
    at: u8,
    entry_va: u64,
) -> Result<(), RouteError> {
    let masked = msix_mask(port, entry_va, true);
    let off = msix_control(port, ecam, f, at, 0);
    masked.and(off)
}

/// The disk's loan.
pub type Lent<P> = Loan<P, DiskRecords, DISK_PAGES>;
/// The network function's loan.
pub type LentNic<P> = Loan<P, NicRecords, NIC_PAGES>;
/// The console's loan.
pub type LentConsole<P> = Loan<P, ConsoleRecords, CONSOLE_PAGES>;
/// The PCIe NVMe controller's read-only bring-up loan.
pub type LentNvme<P> = Loan<P, nvme::NvmeRecords, { nvme::NVME_PAGES }>;

/// What the boot path recorded of the disk.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskRecords {
    read: Option<Result<(u64, u64), &'static str>>,
    volume: Option<Result<Volume, &'static str>>,
    data: Option<Result<Option<Written>, &'static str>>,
}

/// What the boot path recorded of the network function.
#[derive(Clone, Copy, Debug, Default)]
pub struct NicRecords {
    arp: Option<Result<Arp, &'static str>>,
}

/// What the boot path recorded of the console.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleRecords {
    printed: Option<Result<Printed, &'static str>>,
}

/// Configuration access to the claimed function's window through a port.
struct Config<'p, P> {
    ecam: Ecam,
    port: &'p mut P,
}

impl<P: Port> ConfigRead for Config<'_, P> {
    fn read32(&mut self, f: Function, offset: u16) -> u32 {
        self.ecam
            .address(f, offset)
            .map_or(u32::MAX, |addr| self.port.register(addr, 4, None))
    }
}

impl<P: Port> ConfigSpace for Config<'_, P> {
    fn write32(&mut self, f: Function, offset: u16, value: u32) {
        if let Some(addr) = self.ecam.address(f, offset) {
            self.port.register(addr, 4, Some(value));
        }
    }
}

impl<P: Port, R: Default, const N: usize> Loan<P, R, N> {
    /// Lend `claim` with `pages`, which must be non-zero, page-aligned and
    /// distinct; each is zeroed. Bus mastering stays off until the borrower
    /// switches it on.
    pub fn new(claim: Claim, pages: [u64; N], mut port: P) -> Option<Self> {
        for (i, &pa) in pages.iter().enumerate() {
            if pa == 0
                || !pa.is_multiple_of(PAGE)
                || pa.checked_add(PAGE).is_none()
                || pages[..i].contains(&pa)
            {
                return None;
            }
        }
        for &pa in &pages {
            for chunk in (0..PAGE).step_by(SECTOR) {
                port.page(pa + chunk, PageAccess::Write(&[0; SECTOR]));
            }
        }
        Some(Self {
            claim,
            pages,
            port,
            poisoned: false,
            stopped: false,
            records: R::default(),
            route: None,
        })
    }
}

impl<P: Port> Lent<P> {
    /// End the loan: bus mastering off, confirmed by readback, then what the
    /// borrower recorded as `(capacity, FNV-1a of sector 0)`.
    pub fn close(&mut self) -> Result<(u64, u64), &'static str> {
        self.stop()?;
        self.records.read.unwrap_or(Err("not_read"))
    }

    /// After `close`: what the borrower recorded of its volume.
    pub fn volume(&self) -> Result<Volume, &'static str> {
        self.ended()?;
        self.records.volume.unwrap_or(Err("not_read"))
    }

    /// After `close`: what the borrower recorded of its write.
    pub fn data(&self) -> Result<Option<Written>, &'static str> {
        self.ended()?;
        self.records.data.unwrap_or(Err("not_written"))
    }
}

impl<P: Port> LentNic<P> {
    /// End the loan: bus mastering off, confirmed by readback, then what the
    /// borrower learned.
    pub fn close(&mut self) -> Result<Arp, &'static str> {
        self.stop()?;
        self.records.arp.unwrap_or(Err("not_resolved"))
    }
}

impl<P: Port> LentConsole<P> {
    /// End the loan: bus mastering off, confirmed by readback, then what the
    /// borrower printed.
    pub fn close(&mut self) -> Result<Printed, &'static str> {
        self.stop()?;
        self.records.printed.unwrap_or(Err("not_printed"))
    }
}

impl<P: Port> LentNvme<P> {
    /// Construct an NVMe loan carrying the controller's verified upstream
    /// PCI-to-PCI bridge chain (leaf-to-root) so `enable_bridges` / `close`
    /// mediate bridge bus mastering cleanly.
    pub fn with_bridges(
        claim: Claim,
        bridges: [Option<Function>; nvme::MAX_BRIDGES],
        pages: [u64; nvme::NVME_PAGES],
        port: P,
    ) -> Option<Self> {
        let mut loan = Self::new(claim, pages, port)?;
        loan.records.bridges = bridges;
        Some(loan)
    }

    /// The five distinct, zeroed, page-aligned DMA pages lent to the NVMe probe.
    pub fn pages(&self) -> [u64; nvme::NVME_PAGES] {
        self.pages
    }

    pub(crate) fn record_probe(&mut self, probe: Result<nvme::NvmeProbe, &'static str>) {
        self.records.probe = Some(probe);
    }

    /// Enable bus mastering on verified upstream bridges (root-down) before
    /// enabling endpoint DMA; rolls back on partial failure.
    pub(crate) fn enable_bridges(&mut self) -> Result<(), PciError> {
        if self.poisoned {
            return Err(PciError::CommandBits(COMMAND_BUS_MASTER));
        }
        let ecam = self.claim.ecam;
        let bridges = self.records.bridges;
        if bridges.iter().any(Option::is_some) {
            self.stopped = false;
        }
        let mut enabled = [None; nvme::MAX_BRIDGES];
        for (n, bridge) in bridges.into_iter().rev().flatten().enumerate() {
            let mut cfg = Config {
                ecam,
                port: &mut self.port,
            };
            if let Err(err) = set_command(&mut cfg, bridge, COMMAND_BUS_MASTER, true) {
                for prior in enabled[..n].iter().rev().flatten() {
                    let mut rollback_cfg = Config {
                        ecam,
                        port: &mut self.port,
                    };
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "`close` clears every bridge again, and reports one that stays on"
                    )]
                    let _ = set_command(&mut rollback_cfg, *prior, COMMAND_BUS_MASTER, false);
                }
                return Err(err);
            }
            enabled[n] = Some(bridge);
        }
        Ok(())
    }

    /// Clear bus mastering on every verified upstream bridge (leaf-up), trying
    /// all of them and returning the first error if any stayed stuck.
    pub(crate) fn disable_bridges(&mut self) -> Result<(), PciError> {
        let ecam = self.claim.ecam;
        let bridges = self.records.bridges;
        let mut first = None;
        for bridge in bridges.into_iter().flatten() {
            let mut cfg = Config {
                ecam,
                port: &mut self.port,
            };
            if let Err(err) = set_command(&mut cfg, bridge, COMMAND_BUS_MASTER, false) {
                first.get_or_insert(err);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Clear residual firmware MSI-X Enable / Function Mask bits before
    /// polled NVMe probe setup (`NVMe §3.1.4.4` forbids writing `INTMS` while
    /// MSI-X is enabled, and Admin CQ has no `IEN` toggle).
    pub(crate) fn disable_msix(&mut self) -> Result<(), RouteError> {
        let Some(m) = self.claim.msix else {
            return Ok(());
        };
        msix_control(
            &mut self.port,
            self.claim.ecam,
            self.claim.function.at,
            m.at,
            0,
        )
    }

    /// End the NVMe loan: clear endpoint bus mastering (and any routed MSI-X),
    /// always clear upstream bridge bus mastering, confirm readback on all of
    /// them, and return the recorded probe outcome.
    pub fn close(&mut self) -> Result<nvme::NvmeProbe, &'static str> {
        let stop_res = self.stop();
        let bridge_res = self.disable_bridges();
        if bridge_res.is_err() {
            self.stopped = false;
            self.poisoned = true;
        }
        stop_res?;
        bridge_res.map_err(|_| "bridge_bus_master_on")?;
        self.records.probe.unwrap_or(Err("not_probed"))
    }
}

impl<P: Port, R, const N: usize> Loan<P, R, N> {
    /// Route MSI-X `route.entry` to a CPU interrupt before the borrower
    /// switches bus mastering on. Only Frame calls this: the borrower never
    /// reaches the table ([`Claim::register`]). `table_va` is where the
    /// caller mapped the table's first byte, uncached and writable. MSI-X
    /// goes on with the function masked; the entry, masked, takes the
    /// address and data, each read back; then the entry is unmasked, then
    /// the function. A refusal masks the entry and switches MSI-X off again.
    pub fn route_msix(&mut self, table_va: u64, route: MsixRoute) -> Result<(), RouteError> {
        let m = self.claim.msix.ok_or(RouteError::NoEntry)?;
        let entry_va = table_va
            .checked_add(u64::from(route.entry) * 16)
            .filter(|va| {
                table_va != 0
                    && table_va.is_multiple_of(4)
                    && route.address != 0
                    && route.address.is_multiple_of(4)
                    && route.entry < m.vectors
                    && va.checked_add(16).is_some()
            })
            .ok_or(RouteError::NoEntry)?;
        let (ecam, f) = (self.claim.ecam, self.claim.function.at);
        if self.route.is_some() || self.poisoned || self.stopped {
            return Err(RouteError::Busy);
        }
        let mut cfg = Config {
            ecam,
            port: &mut self.port,
        };
        if cfg.read32(f, COMMAND) & u32::from(COMMAND_BUS_MASTER) != 0 {
            return Err(RouteError::Busy);
        }
        let port = &mut self.port;
        let address = (route.address as u32, (route.address >> 32) as u32);
        let routed = msix_control(port, ecam, f, m.at, MSIX_ENABLE | MSIX_FUNCTION_MASK)
            .and_then(|()| msix_mask(port, entry_va, true))
            .and_then(|()| msix_store(port, entry_va, 0, address.0))
            .and_then(|()| msix_store(port, entry_va, 4, address.1))
            .and_then(|()| msix_store(port, entry_va, 8, route.data))
            .and_then(|()| msix_mask(port, entry_va, false))
            .and_then(|()| msix_control(port, ecam, f, m.at, MSIX_ENABLE));
        if let Err(e) = routed {
            if msix_off(port, ecam, f, m.at, entry_va).is_err() {
                self.poisoned = true;
            }
            return Err(e);
        }
        self.route = Some((route, entry_va));
        Ok(())
    }

    /// The entry [`Self::route_msix`] routed, until the loan ends.
    pub const fn routed(&self) -> Option<MsixRoute> {
        match self.route {
            Some((route, _)) => Some(route),
            None => None,
        }
    }

    /// Bus mastering off, then a routed entry masked and MSI-X off, each
    /// confirmed by readback and each tried whatever the other did; after
    /// that the records may be read, unless the pages were poisoned.
    fn stop(&mut self) -> Result<(), &'static str> {
        self.stopped = false;
        let master = self.bus_master(false);
        let msix = match (self.route, self.claim.msix) {
            (Some((_, entry_va)), Some(m)) => {
                let (ecam, f) = (self.claim.ecam, self.claim.function.at);
                msix_off(&mut self.port, ecam, f, m.at, entry_va)
            }
            _ => Ok(()),
        };
        if master.is_err() || msix.is_err() {
            self.poisoned = true;
        }
        master.map_err(|_| "bus_master_on")?;
        msix.map_err(|_| "msix_on")?;
        self.route = None;
        self.stopped = true;
        self.ended()
    }

    /// Whether the loan ended with its pages intact.
    fn ended(&self) -> Result<(), &'static str> {
        if !self.stopped {
            return Err("bus_master_on");
        }
        if self.poisoned {
            return Err("pages_poisoned");
        }
        Ok(())
    }

    /// `len` bytes at `pa` inside one lent page, unless poisoned.
    fn in_page(&self, pa: u64, len: usize) -> bool {
        let Ok(len) = u64::try_from(len) else {
            return false;
        };
        !self.poisoned
            && pa.checked_add(len).is_some_and(|end| {
                self.pages
                    .iter()
                    .any(|&page| pa >= page && pa < page + PAGE && end <= page + PAGE)
            })
    }

    fn register_at(&self, pa: u64, len: u8) -> Option<u64> {
        if self.poisoned {
            return None;
        }
        self.claim.register(pa, len)
    }
}

impl<P: Port, R, const N: usize> Device for Loan<P, R, N> {
    fn claim(&self) -> &Claim {
        &self.claim
    }

    fn read(&mut self, pa: u64, len: u8) -> Option<u32> {
        let va = self.register_at(pa, len)?;
        Some(self.port.register(va, len, None))
    }

    fn write(&mut self, pa: u64, len: u8, value: u32) -> Option<()> {
        let va = self.register_at(pa, len)?;
        if len < 4 && value >> (8 * u32::from(len)) != 0 {
            return None;
        }
        self.port.register(va, len, Some(value));
        Some(())
    }

    fn page_read(&mut self, pa: u64, out: &mut [u8]) -> Option<()> {
        self.in_page(pa, out.len()).then_some(())?;
        self.port.page(pa, PageAccess::Read(out));
        Some(())
    }

    fn page_write(&mut self, pa: u64, bytes: &[u8]) -> Option<()> {
        self.in_page(pa, bytes.len()).then_some(())?;
        self.port.page(pa, PageAccess::Write(bytes));
        Some(())
    }

    fn store_u16_release(&mut self, pa: u64, value: u16) -> Option<()> {
        (pa.is_multiple_of(2) && self.in_page(pa, 2)).then_some(())?;
        self.port.page(pa, PageAccess::Release(value));
        Some(())
    }

    fn load_u16_acquire(&mut self, pa: u64) -> Option<u16> {
        (pa.is_multiple_of(2) && self.in_page(pa, 2)).then_some(())?;
        let mut value = 0;
        self.port.page(pa, PageAccess::Acquire(&mut value));
        Some(value)
    }

    fn bus_master(&mut self, on: bool) -> Result<(), PciError> {
        if on && self.poisoned {
            return Err(PciError::CommandBits(COMMAND_BUS_MASTER));
        }
        if on {
            self.stopped = false;
        }
        let mut cfg = Config {
            ecam: self.claim.ecam,
            port: &mut self.port,
        };
        set_command(&mut cfg, self.claim.function.at, COMMAND_BUS_MASTER, on).map(|_| ())
    }

    fn poison(&mut self) {
        self.poisoned = true;
    }

    fn msix_entry(&self) -> Option<u16> {
        self.routed().map(|route| route.entry)
    }

    fn wait_interrupt(&mut self) -> Option<u64> {
        if self.poisoned || self.route.is_none() {
            return None;
        }
        self.port.wait_interrupt()
    }

    fn now(&mut self) -> Option<u64> {
        self.port.now()
    }
}

impl<P: Port> Disk for Lent<P> {
    fn pages(&self) -> [u64; DISK_PAGES] {
        self.pages
    }

    fn record(&mut self, read: Result<(u64, &[u8; SECTOR]), &'static str>) {
        self.records.read = Some(read.map(|(capacity, sector)| (capacity, fnv1a64(sector))));
    }

    fn record_volume(&mut self, volume: VolumeRead<'_>) {
        self.records.volume = Some(volume.map(|(first, blocks, block, bootfs)| Volume {
            first,
            blocks,
            digest: fnv1a64(block),
            bootfs,
        }));
    }

    fn record_data(&mut self, data: DataWrite<'_>) {
        self.records.data = Some(data.map(|d| {
            d.map(|(first, blocks, record)| Written {
                first,
                blocks,
                digest: fnv1a64(record),
            })
        }));
    }
}

impl<P: Port> Nic for LentNic<P> {
    fn pages(&self) -> [u64; NIC_PAGES] {
        self.pages
    }

    fn record_arp(&mut self, arp: Result<Arp, &'static str>) {
        self.records.arp = Some(arp);
    }
}

impl<P: Port> Console for LentConsole<P> {
    fn pages(&self) -> [u64; CONSOLE_PAGES] {
        self.pages
    }

    fn record_printed(&mut self, printed: Result<&[u8], &'static str>) {
        self.records.printed = Some(printed.map(|bytes| Printed {
            bytes: bytes.len() as u64,
            digest: fnv1a64(bytes),
        }));
    }
}

/// After the boot path's read: the claimed function, the capacity it read
/// and sector 0's digest, as [`Lent::close`] returns them; or `at=none` when
/// nothing was claimed; or why not.
pub fn write_read(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    read: Result<Option<(&Claim, u64, u64)>, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    write!(out, "FOS_PCI:read arch={arch} attempt={attempt} ")?;
    let (c, capacity, digest) = match read {
        Ok(Some(read)) => read,
        Ok(None) => return writeln!(out, "at=none ok"),
        Err(reason) => return writeln!(out, "reason={reason} fail"),
    };
    let f = c.function.at;
    writeln!(
        out,
        "at={:04x}:{:02x}:{:02x}.{} sector=0 capacity={capacity} fnv1a64={digest:016x} ok",
        c.ecam.segment, f.bus, f.device, f.function,
    )
}

/// After the boot path's read: the claimed function's EFI System Partition
/// as `blockd` found it, the digest of its first block, the two requests
/// `blockd` refused, and the volume block where a sealed bootfs page was
/// reread (`unsealed` without a seal), as [`Lent::volume`] returns them; or
/// `at=none` when nothing was claimed; or why not.
pub fn write_volume(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    volume: Result<Option<(&Claim, Volume)>, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    write!(out, "FOS_PCI:volume arch={arch} attempt={attempt} ")?;
    let (c, v) = match volume {
        Ok(Some(volume)) => volume,
        Ok(None) => return writeln!(out, "at=none ok"),
        Err(reason) => return writeln!(out, "reason={reason} fail"),
    };
    let f = c.function.at;
    write!(
        out,
        "at={:04x}:{:02x}:{:02x}.{} esp={}+{} fnv1a64={:016x} beyond=out_of_range write=denied ",
        c.ecam.segment, f.bus, f.device, f.function, v.first, v.blocks, v.digest,
    )?;
    match v.bootfs {
        Some(block) => writeln!(out, "bootfs={block} ok"),
        None => writeln!(out, "bootfs=unsealed ok"),
    }
}

/// After the boot path's write: the claimed function's data partition, the
/// digest of the record written as its first block, its flush held until the
/// write was on the device, the read back, and the write past the partition
/// `blockd` refused, as [`Lent::data`] returns them; `data=none` without a
/// data partition; or `at=none` when nothing was claimed; or why not.
pub fn write_data(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    data: Result<Option<(&Claim, Option<Written>)>, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    write!(out, "FOS_PCI:write arch={arch} attempt={attempt} ")?;
    let (c, written) = match data {
        Ok(Some(data)) => data,
        Ok(None) => return writeln!(out, "at=none ok"),
        Err(reason) => return writeln!(out, "reason={reason} fail"),
    };
    let f = c.function.at;
    write!(
        out,
        "at={:04x}:{:02x}:{:02x}.{} ",
        c.ecam.segment, f.bus, f.device, f.function
    )?;
    match written {
        Some(w) => writeln!(
            out,
            "data={}+{} fnv1a64={:016x} flush=held_until_persisted readback=match beyond=out_of_range ok",
            w.first, w.blocks, w.digest,
        ),
        None => writeln!(out, "data=none ok"),
    }
}

/// After the boot path's exchange: the claimed network function, its MAC
/// address and the IPv4 address it asked from, then the gateway and the MAC
/// address that answered for it, as the network loan's `close` returns them;
/// or `at=none` when nothing was claimed; or why not.
pub fn write_arp(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    arp: Result<Option<(&Claim, Arp)>, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    write!(out, "FOS_PCI:arp arch={arch} attempt={attempt} ")?;
    let (c, a) = match arp {
        Ok(Some(arp)) => arp,
        Ok(None) => return writeln!(out, "at=none ok"),
        Err(reason) => return writeln!(out, "reason={reason} fail"),
    };
    let f = c.function.at;
    writeln!(
        out,
        "at={:04x}:{:02x}:{:02x}.{} mac={} ip={} gateway={} gateway_mac={} ok",
        c.ecam.segment,
        f.bus,
        f.device,
        f.function,
        Mac(a.mac),
        Ipv4(a.ip),
        Ipv4(a.gateway),
        Mac(a.gateway_mac),
    )
}

/// What Frame saw of an entry it routed, after the loan ended: the entry,
/// the CPU vector it named and how many interrupts that vector delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered {
    pub entry: u16,
    pub vector: u16,
    pub deliveries: u64,
}

/// After the disk's read line: the claimed function whose MSI-X entry Frame
/// routed, the entry, the CPU vector and how many interrupts it delivered;
/// `at=none` when Frame routed none; or why not.
pub fn write_irq(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    result: Result<Option<(&Claim, Delivered)>, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    write!(out, "FOS_PCI:irq arch={arch} attempt={attempt} ")?;
    let (c, d) = match result {
        Ok(Some(routed)) => routed,
        Ok(None) => return writeln!(out, "at=none ok"),
        Err(reason) => return writeln!(out, "reason={reason} fail"),
    };
    let f = c.function.at;
    writeln!(
        out,
        "at={:04x}:{:02x}:{:02x}.{} entry={} vector={:#x} deliveries={} ok",
        c.ecam.segment, f.bus, f.device, f.function, d.entry, d.vector, d.deliveries,
    )
}

/// After the boot path's line: the claimed console, how many bytes it took
/// and their FNV-1a, as the console loan's `close` returns them; or
/// `at=none` when nothing was claimed; or why not.
pub fn write_printed(
    out: &mut impl fmt::Write,
    arch: &str,
    attempt: &str,
    printed: Result<Option<(&Claim, Printed)>, &str>,
) -> fmt::Result {
    if !valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    write!(out, "FOS_PCI:printed arch={arch} attempt={attempt} ")?;
    let (c, p) = match printed {
        Ok(Some(printed)) => printed,
        Ok(None) => return writeln!(out, "at=none ok"),
        Err(reason) => return writeln!(out, "reason={reason} fail"),
    };
    let f = c.function.at;
    writeln!(
        out,
        "at={:04x}:{:02x}:{:02x}.{} bytes={} fnv1a64={:016x} ok",
        c.ecam.segment, f.bus, f.device, f.function, p.bytes, p.digest,
    )
}

/// A MAC address as six lowercase hex pairs joined by colons.
struct Mac([u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// An IPv4 address in dotted decimal.
struct Ipv4([u8; 4]);

impl fmt::Display for Ipv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub base: u64,
    pub len: u64,
    pub memory: bool,
    pub prefetchable: bool,
}

const COMMAND: u16 = 0x04;
const DECODE: u32 = 0b11;

/// Command register bits [`set_command`] may change.
pub const COMMAND_IO: u16 = 1 << 0;
pub const COMMAND_MEMORY: u16 = 1 << 1;
pub const COMMAND_BUS_MASTER: u16 = 1 << 2;
pub const COMMAND_INTX_DISABLE: u16 = 1 << 10;
const COMMAND_CONTROLLED: u16 =
    COMMAND_IO | COMMAND_MEMORY | COMMAND_BUS_MASTER | COMMAND_INTX_DISABLE;

/// The low half of a dword: the command register at offset 4.
const fn low_half(dword: u32) -> u16 {
    let [lo, hi, _, _] = dword.to_le_bytes();
    u16::from_le_bytes([lo, hi])
}

/// Set (`on`) or clear `bits` of `f`'s command register and confirm the
/// change by readback, returning the command register read back. Every other
/// command bit is written as it was read, and the status half is written as
/// zeros, which leaves its write-one-to-clear error bits pending. Only I/O
/// and memory decoding, bus mastering and the legacy interrupt disable may
/// change. A function that reads as absent before or after the write is
/// refused, and so is a readback that does not show the change.
pub fn set_command(
    cfg: &mut impl ConfigSpace,
    f: Function,
    bits: u16,
    on: bool,
) -> Result<u16, PciError> {
    if bits == 0 || bits & !COMMAND_CONTROLLED != 0 {
        return Err(PciError::CommandBits(bits));
    }
    if cfg.read32(f, 0) & 0xFFFF == 0xFFFF {
        return Err(PciError::Absent(f));
    }
    let before = cfg.read32(f, COMMAND);
    if before == u32::MAX {
        return Err(PciError::Absent(f));
    }
    let command = low_half(before);
    let wanted = if on { command | bits } else { command & !bits };
    cfg.write32(f, COMMAND, u32::from(wanted));
    let dword = cfg.read32(f, COMMAND);
    if dword == u32::MAX {
        return Err(PciError::Absent(f));
    }
    let read = low_half(dword);
    if read & bits != wanted & bits {
        return Err(PciError::CommandStuck {
            at: f,
            wanted,
            read,
        });
    }
    Ok(read)
}

fn probe_mask(cfg: &mut impl ConfigSpace, f: Function, offset: u16, original: u32) -> u32 {
    cfg.write32(f, offset, u32::MAX);
    let mask = cfg.read32(f, offset);
    cfg.write32(f, offset, original);
    mask
}

/// Size the six BARs of a type 0 function with decoding disabled, restoring
/// every register. A BAR that reads back no size bits is absent. A memory
/// BAR at 0 is unassigned; an I/O BAR may sit at bus address 0, where a host
/// bridge translates I/O space (Arm `virt` under EDK2 puts one there).
pub fn size_bars(cfg: &mut impl ConfigSpace, f: Function) -> Result<[Option<Bar>; 6], PciError> {
    if cfg.read32(f, 0) & 0xFFFF == 0xFFFF {
        return Err(PciError::Absent(f));
    }
    if (cfg.read32(f, 0x0C) >> 16) as u8 & 0x7F != 0 {
        return Err(PciError::NotType0(f));
    }
    // The status half is write-one-to-clear: write zeros there so pending
    // error bits survive.
    let before = cfg.read32(f, COMMAND);
    if before == u32::MAX {
        return Err(PciError::Absent(f));
    }
    let command = before & 0xFFFF;
    cfg.write32(f, COMMAND, command & !DECODE);
    // A BAR probed while its function decodes would answer at the probe's
    // all-ones address: confirm decoding is off first.
    let off = cfg.read32(f, COMMAND);
    if off == u32::MAX {
        return Err(PciError::Absent(f));
    }
    let sized = if off & DECODE != 0 {
        Err(PciError::CommandStuck {
            at: f,
            wanted: low_half(command & !DECODE),
            read: low_half(off),
        })
    } else {
        size_with_decode_off(cfg, f)
    };
    if !matches!(sized, Err(PciError::Absent(_))) {
        cfg.write32(f, COMMAND, command);
    }
    sized
}

fn size_with_decode_off(
    cfg: &mut impl ConfigSpace,
    f: Function,
) -> Result<[Option<Bar>; 6], PciError> {
    let mut bars = [None; 6];
    let mut i = 0;
    while i < 6 {
        let offset = 0x10 + 4 * i as u16;
        let original = cfg.read32(f, offset);
        if original == u32::MAX && cfg.read32(f, 0) & 0xFFFF == 0xFFFF {
            return Err(PciError::Absent(f));
        }
        // I/O BAR bit 1 is reserved (PCI Local Bus 3.0 §6.2.5.1) and must be 0.
        if original & 0b11 == 0b11 {
            return Err(PciError::ReservedBarType(i));
        }
        let mask = probe_mask(cfg, f, offset, original);
        if mask == u32::MAX && cfg.read32(f, 0) & 0xFFFF == 0xFFFF {
            return Err(PciError::Absent(f));
        }
        let index = i;
        i += 1;
        if original & 1 == 1 {
            let size_bits = mask & !0x3;
            if size_bits == 0 {
                continue;
            }
            // A 16-bit I/O decoder reads 0 in the upper half.
            let is_io16 = size_bits & 0xFFFF_0000 == 0;
            let size_bits = if is_io16 {
                size_bits | 0xFFFF_0000
            } else {
                size_bits
            };
            let len = u64::from((!size_bits).wrapping_add(1));
            let base = u64::from(original & !0x3);
            if is_io16 && base.checked_add(len).is_none_or(|end| end > 0x1_0000) {
                return Err(PciError::BarWraps(index));
            }
            let bar = check(index, base, len, false, false)?;
            if bars.iter().flatten().any(|&prior| bars_overlap(prior, bar)) {
                return Err(PciError::BarOverlap(index));
            }
            if let Some(slot) = bars.get_mut(index) {
                *slot = Some(bar);
            }
            continue;
        }
        let kind = (original >> 1) & 0b11;
        let prefetchable = original & 0x8 != 0;
        // The base, the size bits read back, and the bits above a 32-bit
        // BAR's width, which decode as ones.
        let (base, raw, above) = match kind {
            0 => (
                u64::from(original & !0xF),
                u64::from(mask & !0xF),
                0xFFFF_FFFF_0000_0000,
            ),
            2 => {
                if i >= 6 {
                    return Err(PciError::UpperHalfMissing(index));
                }
                let high = cfg.read32(f, offset + 4);
                if high == u32::MAX && cfg.read32(f, 0) & 0xFFFF == 0xFFFF {
                    return Err(PciError::Absent(f));
                }
                let high_mask = probe_mask(cfg, f, offset + 4, high);
                if high_mask == u32::MAX && cfg.read32(f, 0) & 0xFFFF == 0xFFFF {
                    return Err(PciError::Absent(f));
                }
                i += 1;
                (
                    (u64::from(high) << 32) | u64::from(original & !0xF),
                    (u64::from(high_mask) << 32) | u64::from(mask & !0xF),
                    0,
                )
            }
            _ => return Err(PciError::ReservedBarType(index)),
        };
        if raw == 0 {
            continue;
        }
        let len = (!(raw | above)).wrapping_add(1);
        let bar = check(index, base, len, true, prefetchable)?;
        if bars.iter().flatten().any(|&prior| bars_overlap(prior, bar)) {
            return Err(PciError::BarOverlap(index));
        }
        if let Some(slot) = bars.get_mut(index) {
            *slot = Some(bar);
        }
    }
    Ok(bars)
}

fn bars_overlap(a: Bar, b: Bar) -> bool {
    if a.memory != b.memory {
        return false;
    }
    if !a.memory && (a.base == 0 || b.base == 0) {
        return false;
    }
    let a_end = u128::from(a.base) + u128::from(a.len);
    let b_end = u128::from(b.base) + u128::from(b.len);
    u128::from(a.base) < b_end && u128::from(b.base) < a_end
}

fn check(
    index: usize,
    base: u64,
    len: u64,
    memory: bool,
    prefetchable: bool,
) -> Result<Bar, PciError> {
    if len == 0 || !len.is_power_of_two() {
        return Err(PciError::BarSize(index));
    }
    if base == 0 && memory {
        return Err(PciError::Unassigned(index));
    }
    if !base.is_multiple_of(len) {
        return Err(PciError::BarAlignment(index));
    }
    if base.checked_add(len).is_none() {
        return Err(PciError::BarWraps(index));
    }
    Ok(Bar {
        base,
        len,
        memory,
        prefetchable,
    })
}

/// A function's routing ID: bus, device and function.
pub const fn requester_id(f: Function) -> u16 {
    ((f.bus as u16) << 8) | (((f.device & 0x1F) as u16) << 3) | ((f.function & 0x7) as u16)
}

/// What DRV.01 needs about one function (`DriverFramework::discover_function`).
/// Two functions must be granted together when they share a requester ID or
/// a reset domain, or share a peer group with either not ACS-isolated. Every
/// field errs toward grouping: an error only refuses more.
///
/// Assumed: the root complex translates every request that reaches it, so a
/// function on the root bus is alone unless its device has several
/// functions, and two root ports are apart only when both enforce ACS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Isolation {
    pub at: Function,
    /// Its own ID, or below a conventional bridge (one without PCI Express
    /// port semantics), the topmost such bridge's: that bridge takes
    /// ownership of the requests it forwards.
    pub requester_id: u16,
    /// What one reset reaches. Below a conventional bridge: everything below
    /// that bridge. In a device of several functions that are not all
    /// capable of function-level reset: the whole device. Otherwise itself.
    pub reset_domain: u16,
    /// Who may reach it without the root complex translating. Below a root
    /// port that enforces ACS: that port's subtree. Below any other root-bus
    /// bridge: the subtrees of all of them together. On the root bus: its
    /// device.
    pub peer_group: u16,
    /// Every port above it, except a switch's upstream port, enforces source
    /// validation, request and completion redirect and upstream forwarding;
    /// in a device of several functions, the function itself also enforces
    /// request and completion redirect.
    pub acs_isolated: bool,
}

const STATUS_CAPS: u32 = 1 << 20;
const CAP_PCIE: u8 = 0x10;
const EXT_ACS: u32 = 0x000D;
/// ACS source validation, request redirect, completion redirect and
/// upstream forwarding.
const PORT_ACS: u32 = 0b1_1101;
/// ACS request and completion redirect.
const FUNCTION_ACS: u32 = 0b1100;
/// ACS Direct Translated P2P Enable (PCIe §7.7.8.2 bit 6): must remain 0 so
/// translated peer-to-peer memory requests cannot bypass the IOMMU.
const ACS_DIRECT_TRANSLATED_P2P: u32 = 1 << 6;
const FLR: u32 = 1 << 28;
const PORT_ROOT: u8 = 4;
const PORT_UPSTREAM: u8 = 5;
const PORT_DOWNSTREAM: u8 = 6;

/// The PCI Express capability's device/port type and whether function-level
/// reset is supported, or `None` for a conventional function. The capability
/// list walk is bounded.
fn pcie(cfg: &mut impl ConfigRead, f: Function) -> Option<(u8, bool)> {
    let status_cmd = cfg.read32(f, COMMAND);
    if status_cmd == u32::MAX || status_cmd & STATUS_CAPS == 0 {
        return None;
    }
    let header = (cfg.read32(f, 0x0C) >> 16) as u8 & 0x7F;
    if header == 2 {
        return None;
    }
    let mut at = (cfg.read32(f, 0x34) & 0xFC) as u16;
    for _ in 0..48 {
        if at < 0x40 {
            return None;
        }
        let head = cfg.read32(f, at);
        if head == u32::MAX {
            return None;
        }
        let [id, next, caps, _] = head.to_le_bytes();
        if id == CAP_PCIE {
            // Device Capabilities at `at + 4` must stay inside standard 256-byte config space.
            if at > 0xF8 {
                return None;
            }
            let dev_caps = cfg.read32(f, at + 4);
            if dev_caps == u32::MAX {
                return None;
            }
            return Some((caps >> 4, dev_caps & FLR != 0));
        }
        at = u16::from(next & 0xFC);
    }
    None
}

/// Whether the ACS extended capability is present with every `required`
/// control bit set. The extended capability list walk is bounded.
fn acs(cfg: &mut impl ConfigRead, f: Function, required: u32) -> bool {
    let mut at: u16 = 0x100;
    for _ in 0..(0x1000 - 0x100) / 4 {
        let head = cfg.read32(f, at);
        if head == 0 || head == u32::MAX {
            return false;
        }
        if head & 0xFFFF == EXT_ACS {
            // ACS Capability/Control at `at + 4` must stay inside the 4 KiB ECAM page,
            // and an absent-device `u32::MAX` read must fail closed rather than matching all bits.
            if at > 0xFF8 {
                return false;
            }
            let cap_ctrl = cfg.read32(f, at + 4);
            if cap_ctrl == u32::MAX {
                return false;
            }
            let control = cap_ctrl >> 16;
            return control & required == required && control & ACS_DIRECT_TRANSLATED_P2P == 0;
        }
        let next = (head >> 20) as u16;
        if next < 0x100 {
            return false;
        }
        at = next & 0xFFC;
    }
    false
}

/// Whether `f`'s device is single-function or every present sibling enforces
/// ACS (`PORT_ACS` for root/downstream ports, `FUNCTION_ACS` otherwise).
fn device_acs(cfg: &mut impl ConfigRead, f: Function) -> bool {
    if cfg.read32(f, 0) & 0xFFFF == 0xFFFF {
        return false;
    }
    let fn0 = Function { function: 0, ..f };
    let header0 = cfg.read32(fn0, 0x0C);
    let multi = f.function != 0 || header0 == u32::MAX || ((header0 >> 16) as u8 & 0x80 != 0);
    if !multi {
        return true;
    }
    let mut saw_self = false;
    for function in 0..8 {
        let g = Function { function, ..f };
        if cfg.read32(g, 0) & 0xFFFF == 0xFFFF {
            continue;
        }
        if g == f {
            saw_self = true;
        }
        let needed = if matches!(pcie(cfg, g), Some((PORT_ROOT | PORT_DOWNSTREAM, _))) {
            PORT_ACS
        } else {
            FUNCTION_ACS
        };
        if !acs(cfg, g, needed) {
            return false;
        }
    }
    saw_self
}

/// A root port that enforces ACS on everything below it and across any
/// sibling functions on the same multifunction device.
fn isolating_root(cfg: &mut impl ConfigRead, f: Function) -> bool {
    matches!(pcie(cfg, f), Some((PORT_ROOT, _))) && acs(cfg, f, PORT_ACS) && device_acs(cfg, f)
}

/// The one bridge whose secondary bus is `bus`; it must sit on an earlier
/// bus.
fn parent(
    cfg: &mut impl ConfigRead,
    present: &[Present],
    bus: u8,
) -> Result<Option<Function>, PciError> {
    let mut found = None;
    for b in present.iter().filter(|p| matches!(p.header & 0x7F, 1 | 2)) {
        let reg = cfg.read32(b.at, 0x18);
        if reg == u32::MAX {
            return Err(PciError::Absent(b.at));
        }
        let [_, secondary, _, _] = reg.to_le_bytes();
        if secondary != bus {
            continue;
        }
        if found.is_some() || b.at.bus >= bus {
            return Err(PciError::Topology(b.at));
        }
        found = Some(b.at);
    }
    Ok(found)
}

/// Whether every present function of `f`'s device can reset alone.
fn device_flr(cfg: &mut impl ConfigRead, f: Function) -> bool {
    let mut saw_self = false;
    for function in 0..8 {
        let g = Function { function, ..f };
        let present = cfg.read32(g, 0) & 0xFFFF != 0xFFFF;
        if g == f {
            saw_self = present;
        }
        if present && !pcie(cfg, g).is_some_and(|(_, flr)| flr) {
            return false;
        }
    }
    saw_self
}

/// Derive [`Isolation`] for each function in `present`, the functions
/// [`enumerate`] found on `ecam`, into `out` in the same order. Returns how
/// many were derived: no more than `out` holds. Only reads configuration
/// space. Refused with [`PciError::Topology`] when a function is off the
/// root bus and no single earlier bridge leads to it, as when `present`
/// misses a bridge or another host bridge roots a second bus.
pub fn isolation(
    cfg: &mut impl ConfigRead,
    ecam: &Ecam,
    present: &[Present],
    out: &mut [Option<Isolation>],
) -> Result<usize, PciError> {
    let mut shared_root = None;
    for b in present.iter().filter(|p| matches!(p.header & 0x7F, 1 | 2)) {
        if b.at.bus == ecam.start_bus && !isolating_root(cfg, b.at) {
            shared_root = shared_root.or(Some(b.at));
        }
    }
    let mut derived = 0;
    for (slot, p) in out.iter_mut().zip(present) {
        let f = p.at;
        let own = requester_id(f);
        let head = requester_id(Function { function: 0, ..f });
        let multi = f.function != 0 || p.header & 0x80 != 0;
        let mut conventional = None;
        let mut top = None;
        let mut ports_isolate = true;
        let mut bus = f.bus;
        while bus != ecam.start_bus {
            let bridge = parent(cfg, present, bus)?.ok_or(PciError::Topology(f))?;
            match pcie(cfg, bridge) {
                Some((PORT_UPSTREAM, _)) => {
                    ports_isolate &= device_acs(cfg, bridge);
                }
                Some((PORT_ROOT | PORT_DOWNSTREAM, _)) => {
                    ports_isolate &= acs(cfg, bridge, PORT_ACS) && device_acs(cfg, bridge);
                }
                _ => {
                    conventional = Some(bridge);
                    ports_isolate = false;
                }
            }
            top = Some(bridge);
            bus = bridge.bus;
        }
        let multi_shared_root = multi
            && f.bus == ecam.start_bus
            && present.iter().any(|b| {
                matches!(b.header & 0x7F, 1 | 2)
                    && b.at.bus == f.bus
                    && b.at.device == f.device
                    && !isolating_root(cfg, b.at)
            });
        *slot = Some(Isolation {
            at: f,
            requester_id: conventional.map_or(own, requester_id),
            reset_domain: match conventional {
                Some(bridge) => requester_id(bridge),
                None if multi && !device_flr(cfg, f) => head,
                None => own,
            },
            peer_group: match top {
                Some(root) if isolating_root(cfg, root) => requester_id(root),
                Some(root) => requester_id(shared_root.unwrap_or(root)),
                None if multi_shared_root => {
                    requester_id(shared_root.unwrap_or(Function { function: 0, ..f }))
                }
                None if multi => head,
                None => own,
            },
            acs_isolated: ports_isolate && (!multi || device_acs(cfg, f)),
        });
        derived += 1;
    }
    Ok(derived)
}

const SDT_HEADER: usize = 36;
const MAX_TABLE: usize = 1 << 20;
const MAX_XSDT_ENTRIES: usize = 256;

fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) == 0
}

/// The ECAM windows a UEFI system describes in ACPI. The 2.0-or-later RSDP
/// at `rsdp` names the XSDT, and at most one of the XSDT's tables is an MCFG
/// listing the windows ([`parse_mcfg`]). `read(address, len)` returns exactly
/// `len` bytes or nothing, after the caller has checked the range against
/// the firmware memory map; a range that wraps is refused unread. Only the RSDP, the XSDT, each listed table's
/// header and the MCFG are read. No MCFG yields no windows; an MCFG listing
/// none is refused.
pub fn discover_mcfg<'a>(
    rsdp: u64,
    read: impl Fn(u64, usize) -> Option<&'a [u8]>,
) -> Result<([Option<Ecam>; MAX_ECAM], usize), PciError> {
    // Address 0 or a range that wraps is refused before the reader sees it.
    let fetch = |at: u64, len: usize| {
        if at == 0 {
            return Err(PciError::Unreadable(0));
        }
        at.checked_add(len as u64)
            .and_then(|_| read(at, len))
            .filter(|bytes| bytes.len() == len)
            .ok_or(PciError::Unreadable(at))
    };
    let root = fetch(rsdp, SDT_HEADER)?;
    if root.get(..8) != Some(b"RSD PTR ".as_slice()) {
        return Err(PciError::Signature);
    }
    let [revision] = le::<1>(root, 15).ok_or(PciError::Length)?;
    if revision < 2 {
        return Err(PciError::AcpiRevision(revision));
    }
    if le::<4>(root, 20).map(u32::from_le_bytes) != Some(SDT_HEADER as u32) {
        return Err(PciError::Length);
    }
    if !root.get(..20).is_some_and(checksum_ok) || !checksum_ok(root) {
        return Err(PciError::Checksum);
    }
    let table = |at: u64| {
        let header = fetch(at, SDT_HEADER)?;
        let len = le::<4>(header, 4)
            .map(u32::from_le_bytes)
            .ok_or(PciError::Length)? as usize;
        if !(SDT_HEADER..=MAX_TABLE).contains(&len) {
            return Err(PciError::Length);
        }
        fetch(at, len)
    };
    let xsdt_at = le::<8>(root, 24)
        .map(u64::from_le_bytes)
        .ok_or(PciError::Length)?;
    let xsdt = table(xsdt_at)?;
    if xsdt.get(..4) != Some(b"XSDT".as_slice()) {
        return Err(PciError::Signature);
    }
    if !checksum_ok(xsdt) {
        return Err(PciError::Checksum);
    }
    let (entries, rest) = xsdt
        .get(SDT_HEADER..)
        .ok_or(PciError::Length)?
        .as_chunks::<8>();
    if entries.is_empty() || entries.len() > MAX_XSDT_ENTRIES || !rest.is_empty() {
        return Err(PciError::Length);
    }
    let mut found = None;
    for entry in entries {
        let at = u64::from_le_bytes(*entry);
        if at == 0 {
            return Err(PciError::Unreadable(0));
        }
        if fetch(at, SDT_HEADER)?.get(..4) != Some(b"MCFG".as_slice()) {
            continue;
        }
        if found.is_some() {
            return Err(PciError::EcamAmbiguous);
        }
        found = Some(parse_mcfg(table(at)?)?);
    }
    let Some((windows, count)) = found else {
        return Ok(([None; MAX_ECAM], 0));
    };
    if count == 0 {
        return Err(PciError::EcamAmbiguous);
    }
    Ok((windows, count))
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    struct TestSwitchBus {
        upstream_multi: bool,
        upstream_acs: u32,
    }

    impl ConfigRead for TestSwitchBus {
        fn read32(&mut self, f: Function, offset: u16) -> u32 {
            let (present, header, sec_bus, port_type, acs_bits) =
                match (f.bus, f.device, f.function) {
                    (0, 0x1C, 0) => (true, 0x01u8, 1u8, Some(PORT_ROOT), PORT_ACS),
                    (1, 0, 0) => (
                        true,
                        if self.upstream_multi { 0x81 } else { 0x01 },
                        2,
                        Some(PORT_UPSTREAM),
                        self.upstream_acs,
                    ),
                    (1, 0, 1) if self.upstream_multi => (true, 0x00, 0, Some(0), self.upstream_acs),
                    (2, 0, 0) => (true, 0x01, 3, Some(PORT_DOWNSTREAM), PORT_ACS),
                    (3, 0, 0) => (true, 0x00, 0, Some(0), 0),
                    _ => (false, 0, 0, None, 0),
                };
            if !present {
                return u32::MAX;
            }
            match offset {
                0x00 => 0x1000_1AF4,
                0x04 => STATUS_CAPS,
                0x0C => u32::from(header) << 16,
                0x18 if header & 0x7F == 1 => u32::from(sec_bus) << 8,
                0x34 => 0x40,
                0x40 => {
                    let pt = port_type.unwrap_or(0);
                    u32::from(CAP_PCIE) | (u32::from(pt) << 20)
                }
                0x44 => FLR,
                0x100 if acs_bits != 0 => EXT_ACS,
                0x104 if acs_bits != 0 => acs_bits << 16,
                _ => 0,
            }
        }
    }

    #[test]
    fn multifunction_upstream_port_requires_device_acs() {
        let ecam = Ecam {
            base: 0,
            segment: 0,
            start_bus: 0,
            end_bus: 4,
        };
        let run = |upstream_multi: bool, upstream_acs: u32| -> bool {
            let mut cfg = TestSwitchBus {
                upstream_multi,
                upstream_acs,
            };
            let mut present = [None; 8];
            let n = enumerate(&mut cfg, &ecam, &mut present);
            let mut compact = [Present {
                at: Function {
                    bus: 0,
                    device: 0,
                    function: 0,
                },
                vendor: 0,
                device: 0,
                class: 0,
                header: 0,
            }; 8];
            for (dst, src) in compact.iter_mut().zip(present.iter().take(n)) {
                *dst = src.unwrap();
            }
            let mut out = [None; 8];
            let m = isolation(&mut cfg, &ecam, &compact[..n], &mut out).unwrap();
            out[..m]
                .iter()
                .flatten()
                .find(|iso| {
                    iso.at
                        == Function {
                            bus: 3,
                            device: 0,
                            function: 0,
                        }
                })
                .unwrap()
                .acs_isolated
        };
        assert!(run(false, 0));
        assert!(!run(true, 0));
        assert!(run(true, FUNCTION_ACS));
    }
}
