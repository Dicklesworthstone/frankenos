//! Pure safe ACPI (RSDP/XSDT/SPCR/MADT/GTDT/FADT) and FDT/DTB platform discovery (`fos-typ`, §6.6).
//! 100% safe Rust — parses firmware tables over slices and checks ACPI vs DTB equivalence.

pub const FDT_MAGIC: u32 = 0xD00D_FEED;
pub(crate) const FDT_BEGIN_NODE: u32 = 1;
pub(crate) const FDT_END_NODE: u32 = 2;
pub(crate) const FDT_PROP: u32 = 3;
pub(crate) const FDT_NOP: u32 = 4;
pub(crate) const FDT_END: u32 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoverySource {
    Acpi,
    DeviceTree,
}

impl DiscoverySource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acpi => "acpi",
            Self::DeviceTree => "dtb",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryError {
    Truncated,
    BadMagic,
    BadChecksum,
    UnsupportedStructure,
    MissingEssentialResource,
    InvalidTableRange,
}

/// Essential platform resources discovered from ACPI or a Device Tree Blob (§6.6, OQ-60).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlatformResources {
    pub pl011_base: u64,
    pub spcr_interface_type: u8,
    pub gic_version: u8,
    pub gicd_base: u64,
    pub gicr_base: u64,
    pub gicc_base: u64,
    pub gic_its_base: u64,
    pub gic_msi_frame_base: u64,
    pub timer_ppi: u32,
    pub psci_hvc: bool,
    /// Validated firmware descriptions only. Mapping a window requires a device grant.
    pub ecam: [Option<fos_frame_pci::Ecam>; fos_frame_pci::MAX_ECAM],
    /// `FRM.07`: the processors listed as enabled (`docs/spec/smp.md`).
    pub cpus: Cpus,
    /// `FRM.07`: what the description calls each of them.
    pub cpu_names: CpuNames,
    /// `FRM.07`: where the XSDT puts the PPTT, SRAT and SLIT.
    pub pptt: Named,
    pub srat: Named,
    pub slit: Named,
}

/// Where the XSDT puts a table the boot reads later on its own (`FRM.07`):
/// a damaged one disables only its own facility (§6.14).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Named {
    #[default]
    Absent,
    At(u64),
    /// Named twice: no single authority.
    Repeated,
}

impl Named {
    fn note(&mut self, address: u64) {
        *self = match self {
            Self::Absent => Self::At(address),
            _ => Self::Repeated,
        };
    }
}

/// Processors one description's list keeps (`FRM.07`).
pub const MAX_CPUS: usize = 128;

/// The processors a description lists as enabled, by packed MPIDR affinity
/// (`crate::smp::affinity`), in description order. Past `MAX_CPUS` only the
/// count goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cpus {
    ids: [u32; MAX_CPUS],
    listed: usize,
}

impl Default for Cpus {
    fn default() -> Self {
        Self {
            ids: [0; MAX_CPUS],
            listed: 0,
        }
    }
}

impl Cpus {
    /// The kept processors.
    pub fn ids(&self) -> &[u32] {
        &self.ids[..self.listed.min(MAX_CPUS)]
    }

    /// How many the description lists, kept or not.
    pub const fn listed(&self) -> usize {
        self.listed
    }

    /// List the processor with this MPIDR. Bits outside the affinity fields,
    /// or a processor listed twice, refuse the description.
    pub fn push(&mut self, mpidr: u64) -> Result<(), DiscoveryError> {
        let id = crate::smp::affinity(mpidr).ok_or(DiscoveryError::UnsupportedStructure)?;
        if self.ids().contains(&id) {
            return Err(DiscoveryError::UnsupportedStructure);
        }
        if let Some(slot) = self.ids.get_mut(self.listed) {
            *slot = id;
        }
        self.listed += 1;
        Ok(())
    }
}

/// What a description calls each kept processor, by its index in
/// [`Cpus::ids`] (`FRM.07` topology): the ACPI processor UID of its MADT
/// GICC entry, or its device-tree node's `phandle` and `numa-node-id`.
/// Bit `i` of `named` and `noded` says whether processor `i` has each: the
/// loader's discovery frames copy this, so it stays small.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuNames {
    names: [u32; MAX_CPUS],
    nodes: [u32; MAX_CPUS],
    named: u128,
    noded: u128,
}

// One bit per kept processor.
const _: () = assert!(MAX_CPUS <= 128);

impl Default for CpuNames {
    fn default() -> Self {
        Self {
            names: [0; MAX_CPUS],
            nodes: [0; MAX_CPUS],
            named: 0,
            noded: 0,
        }
    }
}

impl CpuNames {
    /// Kept processor `i`'s UID or phandle.
    pub fn name(&self, i: usize) -> Option<u32> {
        let value = *self.names.get(i)?;
        (self.named >> i & 1 == 1).then_some(value)
    }

    /// Kept processor `i`'s `numa-node-id`.
    pub fn node(&self, i: usize) -> Option<u32> {
        let value = *self.nodes.get(i)?;
        (self.noded >> i & 1 == 1).then_some(value)
    }

    /// Name kept processor `i`. A name an earlier processor has refuses the
    /// description; past [`MAX_CPUS`] nothing is kept.
    pub fn set(
        &mut self,
        i: usize,
        name: Option<u32>,
        node: Option<u32>,
    ) -> Result<(), DiscoveryError> {
        if name.is_some() && (0..i.min(MAX_CPUS)).any(|k| self.name(k) == name) {
            return Err(DiscoveryError::UnsupportedStructure);
        }
        if let (Some(n), Some(d)) = (self.names.get_mut(i), self.nodes.get_mut(i)) {
            let bit = 1u128 << i;
            *n = name.unwrap_or(0);
            *d = node.unwrap_or(0);
            self.named = if name.is_some() {
                self.named | bit
            } else {
                self.named & !bit
            };
            self.noded = if node.is_some() {
                self.noded | bit
            } else {
                self.noded & !bit
            };
        }
        Ok(())
    }
}

impl PlatformResources {
    /// The G0 translation tables map only the low GiB as device memory.
    /// Check the complete register windows before any discovered MMIO access.
    pub fn supports_early_mmio(self) -> bool {
        let (cpu, span) = match self.gic_version {
            2 => (self.gicc_base, 0x1000),
            3 => (self.gicr_base, 0x20000),
            _ => return false,
        };
        let windows = [
            (self.pl011_base, 0x1000),
            (self.gicd_base, 0x1000),
            (cpu, span),
        ];
        let fixed_lo = fos_frame_api::trap::LoadedWindow::FIXED.base;
        let fixed_hi = fixed_lo
            + (fos_frame_api::trap::LOADED_BLOCKS * fos_frame_api::trap::LoadedWindow::BLOCK_BYTES)
                as u64;
        for (i, &(base, len)) in windows.iter().enumerate() {
            if base == 0 || !base.is_multiple_of(4096) || base > (1 << 30) - len {
                return false;
            }
            if base < fixed_hi && fixed_lo < base + len {
                return false;
            }
            if windows[..i]
                .iter()
                .any(|&(b, n)| base < b + n && b < base + len)
            {
                return false;
            }
        }
        self.psci_hvc && (16..32).contains(&self.timer_ppi)
    }

    /// Verify ACPI and Device Tree agree on all essential QEMU `virt` platform resources (`fos-typ`).
    pub const fn agrees_on_essentials(self, other: Self) -> bool {
        self.pl011_base != 0
            && self.pl011_base == other.pl011_base
            && self.gicd_base != 0
            && self.gicd_base == other.gicd_base
            && self.gic_version != 0
            && self.gic_version == other.gic_version
            && self.timer_ppi >= 16
            && self.timer_ppi < 32
            && self.timer_ppi == other.timer_ppi
            && self.psci_hvc
            && other.psci_hvc
            && ((self.gic_version == 3 && self.gicr_base != 0 && self.gicr_base == other.gicr_base)
                || (self.gic_version == 2
                    && self.gicc_base != 0
                    && self.gicc_base == other.gicc_base))
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub(crate) fn read_u32_be(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn read_u64_be(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off + 8)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub fn acpi_checksum_valid(bytes: &[u8]) -> bool {
    let mut sum: u8 = 0;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

/// Check an entire table read against the live EFI memory map. Descriptors can
/// have implementation-specific padding. Never join adjacent allocations.
pub fn table_memory_type(map: &[u8], stride: usize, address: u64, len: usize) -> Option<u32> {
    const READ_PROTECT: u64 = 0x2000;
    if address == 0 || len == 0 || stride < 40 || !map.len().is_multiple_of(stride) {
        return None;
    }
    let end = address.checked_add(len as u64)?;
    let mut found = None;
    for desc in map.chunks_exact(stride) {
        let base = read_u64_le(desc, 8)?;
        let pages = read_u64_le(desc, 24)?;
        let limit = base.checked_add(pages.checked_mul(4096)?)?;
        if base >= end || limit <= address {
            continue;
        }
        if found.is_some()
            || base > address
            || limit < end
            || !base.is_multiple_of(4096)
            || read_u64_le(desc, 32)? & READ_PROTECT != 0
        {
            return None;
        }
        found = Some(read_u32_le(desc, 0)?);
    }
    found
}

/// Only the blob installed directly under EFI_DTB_TABLE_GUID can reside
/// in boot-services data, and only during the boot-services lifetime.
pub fn table_range_allowed(
    map: &[u8],
    stride: usize,
    address: u64,
    len: usize,
    source: DiscoverySource,
) -> bool {
    const BOOT_SERVICES_DATA: u32 = 4;
    const ACPI_RECLAIM: u32 = 9;
    const ACPI_NVS: u32 = 10;
    match table_memory_type(map, stride, address, len) {
        Some(ACPI_RECLAIM | ACPI_NVS) => true,
        Some(BOOT_SERVICES_DATA) => source == DiscoverySource::DeviceTree,
        _ => false,
    }
}

/// Read only the requested bytes. The loader owns the physical mapping. Host
/// tests resolve the same references against ordinary byte slices.
pub fn discover_acpi<'a>(
    rsdp: u64,
    read: impl Fn(u64, usize) -> Option<&'a [u8]>,
) -> Result<PlatformResources, DiscoveryError> {
    use DiscoveryError::{InvalidTableRange, Truncated, UnsupportedStructure};
    let fetch = |addr: u64, len: usize| {
        addr.checked_add(len as u64)
            .and_then(|_| read(addr, len))
            .filter(|bytes| bytes.len() == len)
            .ok_or(InvalidTableRange)
    };
    let table = |addr: u64| {
        let header = fetch(addr, 36)?;
        let len = read_u32_le(header, 4).ok_or(Truncated)? as usize;
        if !(36..=1024 * 1024).contains(&len) {
            return Err(UnsupportedStructure);
        }
        fetch(addr, len)
    };
    let xsdt = table(parse_acpi_rsdp(fetch(rsdp, 36)?)?)?;
    let (tag, len) = validate_acpi_sdt(xsdt)?;
    let (entries, rest) = xsdt[36..len].as_chunks::<8>();
    if &tag != b"XSDT" || entries.is_empty() || entries.len() > 256 || !rest.is_empty() {
        return Err(UnsupportedStructure);
    }
    let mut resources = PlatformResources::default();
    let mut seen = 0u8;
    for entry in entries {
        let addr = u64::from_le_bytes(*entry);
        if addr == 0 {
            return Err(InvalidTableRange);
        }
        // Inspect the 36-byte SDT header first so damaged deferred topology
        // tables (PPTT/SRAT/SLIT, §6.14) or unrelated OEM/SSDT tables never
        // abort essential ACPI discovery.
        let header = fetch(addr, 36)?;
        let sig = &header[..4];
        match sig {
            b"PPTT" => {
                resources.pptt.note(addr);
                continue;
            }
            b"SRAT" => {
                resources.srat.note(addr);
                continue;
            }
            b"SLIT" => {
                resources.slit.note(addr);
                continue;
            }
            b"SPCR" | b"APIC" | b"GTDT" | b"FACP" | b"MCFG" => {}
            _ => continue,
        }
        let child = table(addr)?;
        // Each essential resource has a single authority.
        let bit = match &child[..4] {
            b"SPCR" => 1,
            b"APIC" => 2,
            b"GTDT" => 4,
            b"FACP" => 8,
            _ => 0,
        };
        if seen & bit != 0 {
            return Err(UnsupportedStructure);
        }
        seen |= bit;
        apply_acpi_table(child, &mut resources)?;
    }
    if seen != 15 {
        return Err(DiscoveryError::MissingEssentialResource);
    }
    Ok(resources)
}

pub fn discover_dtb<'a>(
    address: u64,
    read: impl Fn(u64, usize) -> Option<&'a [u8]>,
) -> Result<PlatformResources, DiscoveryError> {
    parse_dtb(read_dtb(address, read)?)
}

/// The whole tree at `address`, as long as its header says: 40 bytes to
/// 2 MiB.
pub fn read_dtb<'a>(
    address: u64,
    read: impl Fn(u64, usize) -> Option<&'a [u8]>,
) -> Result<&'a [u8], DiscoveryError> {
    let fetch = |len: usize| {
        address
            .checked_add(len as u64)
            .and_then(|_| read(address, len))
            .filter(|bytes| bytes.len() == len)
            .ok_or(DiscoveryError::InvalidTableRange)
    };
    let hdr = fetch(40)?;
    if read_u32_be(hdr, 0) != Some(FDT_MAGIC) {
        return Err(DiscoveryError::BadMagic);
    }
    let len = read_u32_be(hdr, 4).ok_or(DiscoveryError::Truncated)? as usize;
    if !(40..=2 * 1024 * 1024).contains(&len) {
        return Err(DiscoveryError::UnsupportedStructure);
    }
    fetch(len)
}

/// Validate an ACPI 2.0 RSDP slice (36 bytes) and return the XSDT physical address.
pub fn parse_acpi_rsdp(rsdp: &[u8]) -> Result<u64, DiscoveryError> {
    if rsdp.len() < 36 {
        return Err(DiscoveryError::Truncated);
    }
    if &rsdp[0..8] != b"RSD PTR " {
        return Err(DiscoveryError::BadMagic);
    }
    if !acpi_checksum_valid(&rsdp[0..20]) {
        return Err(DiscoveryError::BadChecksum);
    }
    let revision = rsdp[15];
    if revision < 2 {
        return Err(DiscoveryError::UnsupportedStructure);
    }
    let length = read_u32_le(rsdp, 20).ok_or(DiscoveryError::Truncated)? as usize;
    if length < 36 || length > rsdp.len() {
        return Err(DiscoveryError::Truncated);
    }
    if !acpi_checksum_valid(&rsdp[0..length]) {
        return Err(DiscoveryError::BadChecksum);
    }
    read_u64_le(rsdp, 24).ok_or(DiscoveryError::Truncated)
}

/// Parse one ACPI SDT header, verifying length and checksum, returning `(signature, full_table_len)`.
pub fn validate_acpi_sdt(table: &[u8]) -> Result<([u8; 4], usize), DiscoveryError> {
    if table.len() < 36 {
        return Err(DiscoveryError::Truncated);
    }
    let len = read_u32_le(table, 4).ok_or(DiscoveryError::Truncated)? as usize;
    if len < 36 || len > table.len() {
        return Err(DiscoveryError::Truncated);
    }
    if !acpi_checksum_valid(&table[..len]) {
        return Err(DiscoveryError::BadChecksum);
    }
    Ok(([table[0], table[1], table[2], table[3]], len))
}

/// Apply one validated ACPI table (`SPCR`, `APIC`/MADT, `GTDT`, `FACP`/FADT, `MCFG`) to `out`.
pub fn apply_acpi_table(table: &[u8], out: &mut PlatformResources) -> Result<(), DiscoveryError> {
    let (tag, len) = validate_acpi_sdt(table)?;
    let t = &table[..len];
    match &tag {
        b"SPCR" => {
            // SPCR Interface Type sits at offset 36 (3 = ARM PL011); 64-bit GAS address at offset 44.
            if t.get(36) != Some(&3) || t.get(40) != Some(&0) {
                return Err(DiscoveryError::UnsupportedStructure);
            }
            out.spcr_interface_type = 3;
            out.pl011_base = read_u64_le(t, 44).ok_or(DiscoveryError::Truncated)?;
        }
        b"APIC" => {
            // MADT entries start at offset 44.
            let mut off = 44usize;
            while off + 2 <= len {
                let kind = t[off];
                let elen = t[off + 1] as usize;
                if elen < 2 || off + elen > len {
                    return Err(DiscoveryError::Truncated);
                }
                let entry = &t[off..off + elen];
                match kind {
                    // Type 11 (0x0B): GIC CPU Interface (GICC), at least
                    // ACPI 5.1's 76 bytes: flags at 12, MPIDR at 68.
                    0x0B if elen >= 76 => {
                        if let Some(gicc) = read_u64_le(entry, 32)
                            && gicc != 0
                            && out.gicc_base == 0
                        {
                            out.gicc_base = gicc;
                        }
                        // Enabled (bit 0); online-capable alone is a hot-add slot.
                        // The ACPI processor UID is at 8.
                        if let (Some(flags), Some(mpidr)) =
                            (read_u32_le(entry, 12), read_u64_le(entry, 68))
                            && flags & 1 != 0
                        {
                            out.cpus.push(mpidr)?;
                            let uid = read_u32_le(entry, 8);
                            out.cpu_names.set(out.cpus.listed() - 1, uid, None)?;
                        }
                        if let Some(gicr) = read_u64_le(entry, 60)
                            && gicr != 0
                            && out.gicr_base == 0
                        {
                            out.gicr_base = gicr;
                        }
                    }
                    // Type 12 (0x0C): GIC Distributor (GICD)
                    0x0C if elen >= 24 => {
                        if let Some(gicd) = read_u64_le(entry, 8) {
                            out.gicd_base = gicd;
                        }
                        let ver = entry[20];
                        if ver != 0 {
                            out.gic_version = ver;
                        }
                    }
                    // Type 13 (0x0D): GIC MSI Frame (GICv2m, base address at offset 8)
                    0x0D if elen >= 16 => {
                        if let Some(msi) = read_u64_le(entry, 8)
                            && msi != 0
                        {
                            out.gic_msi_frame_base = msi;
                        }
                    }
                    // Type 14 (0x0E): GIC Redistributor (GICR)
                    0x0E if elen >= 16 => {
                        if read_u32_le(entry, 12).is_none_or(|len| len < 0x2_0000) {
                            return Err(DiscoveryError::MissingEssentialResource);
                        }
                        if let Some(gicr) = read_u64_le(entry, 4)
                            && gicr != 0
                        {
                            out.gicr_base = gicr;
                            if out.gic_version == 0 {
                                out.gic_version = 3;
                            }
                        }
                    }
                    // Type 15 (0x0F): GIC Interrupt Translation Service (ITS, base address at offset 8)
                    0x0F if elen >= 16 => {
                        if let Some(its) = read_u64_le(entry, 8)
                            && its != 0
                        {
                            out.gic_its_base = its;
                        }
                    }
                    0x0B | 0x0C | 0x0E => return Err(DiscoveryError::Truncated),
                    _ => {}
                }
                off += elen;
            }
            if off != len {
                return Err(DiscoveryError::Truncated);
            }
            if out.gic_version == 0 && out.gicd_base != 0 && out.gicc_base != 0 {
                out.gic_version = 2;
            }
        }
        b"GTDT" => {
            // ACPI 5.1+ GTDT Table 5.118:
            //   offset 48: Secure EL1 Timer GSIV
            //   offset 56: Non-Secure EL1 Physical Timer GSIV (CNTP_*, PPI 30 on QEMU virt)
            //   offset 64: Virtual EL1 Timer GSIV (CNTV_*, PPI 27 on QEMU virt)
            let gsiv = read_u32_le(t, 56).ok_or(DiscoveryError::Truncated)?;
            if !(16..32).contains(&gsiv) {
                return Err(DiscoveryError::MissingEssentialResource);
            }
            out.timer_ppi = gsiv;
        }
        b"FACP" => {
            // ARM Boot Architecture Flags sit at offset 129 (bit 0 = PSCI_COMPLIANT, bit 1 = PSCI_USE_HVC).
            if let Some(arm_flags) = read_u16_le(t, 129)
                && (arm_flags & 0x1) != 0
            {
                out.psci_hvc = (arm_flags & 0x2) != 0;
            }
        }
        b"MCFG" => {
            let (windows, count) =
                fos_frame_pci::parse_mcfg(t).map_err(|_| DiscoveryError::UnsupportedStructure)?;
            if count == 0 || out.ecam[0].is_some() {
                return Err(DiscoveryError::UnsupportedStructure);
            }
            // parse_mcfg translates the bus-zero bases and checks the span ends.
            // Both physical pages and (segment, bus) pairs need unique owners.
            for (i, window) in windows.iter().flatten().enumerate() {
                for prior in windows[..i].iter().flatten() {
                    let same_bus = window.segment == prior.segment
                        && window.start_bus <= prior.end_bus
                        && prior.start_bus <= window.end_bus;
                    let alias = window.base < prior.base + prior.span()
                        && prior.base < window.base + window.span();
                    if same_bus || alias {
                        return Err(DiscoveryError::UnsupportedStructure);
                    }
                }
            }
            out.ecam = windows;
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn cstr_at(bytes: &[u8], off: usize) -> Option<&[u8]> {
    let tail = bytes.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..nul])
}

pub(crate) fn compatible_contains(prop_val: &[u8], target: &[u8]) -> bool {
    let mut start = 0usize;
    while start < prop_val.len() {
        let rel = prop_val[start..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(prop_val.len() - start);
        if &prop_val[start..start + rel] == target {
            return true;
        }
        start += rel + 1;
    }
    false
}

/// A tree's structure and strings blocks, once its header checks.
pub(crate) fn fdt_blocks(dtb: &[u8]) -> Result<(&[u8], &[u8]), DiscoveryError> {
    if dtb.len() < 40 {
        return Err(DiscoveryError::Truncated);
    }
    let magic = read_u32_be(dtb, 0).ok_or(DiscoveryError::Truncated)?;
    if magic != FDT_MAGIC {
        return Err(DiscoveryError::BadMagic);
    }
    let totalsize = read_u32_be(dtb, 4).ok_or(DiscoveryError::Truncated)? as usize;
    let off_struct = read_u32_be(dtb, 8).ok_or(DiscoveryError::Truncated)? as usize;
    let off_strings = read_u32_be(dtb, 12).ok_or(DiscoveryError::Truncated)? as usize;
    let version = read_u32_be(dtb, 20).ok_or(DiscoveryError::Truncated)?;
    let last_comp = read_u32_be(dtb, 24).ok_or(DiscoveryError::Truncated)?;
    if version < 17 || last_comp > 17 || last_comp > version {
        return Err(DiscoveryError::UnsupportedStructure);
    }
    let size_strings = read_u32_be(dtb, 32).ok_or(DiscoveryError::Truncated)? as usize;
    let size_struct = read_u32_be(dtb, 36).ok_or(DiscoveryError::Truncated)? as usize;
    if totalsize > dtb.len()
        || off_struct
            .checked_add(size_struct)
            .is_none_or(|e| e > totalsize)
        || off_strings
            .checked_add(size_strings)
            .is_none_or(|e| e > totalsize)
    {
        return Err(DiscoveryError::Truncated);
    }

    if off_struct < 40
        || off_strings < 40
        || !off_struct.is_multiple_of(4)
        || (off_struct < off_strings + size_strings && off_strings < off_struct + size_struct)
    {
        return Err(DiscoveryError::UnsupportedStructure);
    }
    Ok((
        &dtb[off_struct..off_struct + size_struct],
        &dtb[off_strings..off_strings + size_strings],
    ))
}

/// Parse a Flattened Device Tree (FDT/DTB) blob and extract essential QEMU `virt` resources.
pub fn parse_dtb(dtb: &[u8]) -> Result<PlatformResources, DiscoveryError> {
    let (struct_blk, strings_blk) = fdt_blocks(dtb)?;
    let mut out = PlatformResources::default();
    let mut off = 0usize;
    let mut depth = 0usize;
    let mut root_seen = false;
    let mut properties_allowed = false;

    // Per-current-node accumulator (no nested device inside PL011/GIC/timer/psci).
    let mut node_compat: Option<&[u8]> = None;
    let mut node_reg: Option<&[u8]> = None;
    let mut node_interrupts: Option<&[u8]> = None;
    let mut node_method: Option<&[u8]> = None;
    let mut node_bus_range: Option<&[u8]> = None;
    let mut node_domain: Option<&[u8]> = None;
    // `device_type`, `status`, `enable-method`, `phandle` and
    // `numa-node-id`, for `cpu` nodes.
    let mut node_cpu: [Option<&[u8]>; 5] = [None; 5];

    // G0 virt uses two address cells and two size cells. Never touch a
    // register outside the range advertised by the device itself.
    let window = |reg: &[u8], offset, required| {
        let base = read_u64_be(reg, offset)?;
        let len = read_u64_be(reg, offset + 8)?;
        base.checked_add(len)?;
        (len >= required).then_some(base)
    };
    let finalize_node = |compat: Option<&[u8]>,
                         reg: Option<&[u8]>,
                         irqs: Option<&[u8]>,
                         method: Option<&[u8]>,
                         pci: [Option<&[u8]>; 2],
                         cpu: [Option<&[u8]>; 5],
                         res: &mut PlatformResources| {
        // FRM.07: a `cpu` node lists its processor unless its status or its
        // method rules it out. `reg` is one cell (MPIDR bits 23:0) or two
        // (bits 39:32, then bits 23:0). Its `phandle` and `numa-node-id`
        // are one cell each when present.
        let [kind, status, enable, phandle, node] = cpu;
        if status.is_some_and(|s| s != b"okay\0" && s != b"ok\0") {
            return Ok(());
        }
        if kind == Some(b"cpu\0") && enable.is_none_or(|m| m == b"psci\0") {
            let mpidr = match reg {
                Some(r) if r.len() == 4 => read_u32_be(r, 0).map(u64::from),
                Some(r) if r.len() == 8 => read_u64_be(r, 0),
                _ => None,
            };
            res.cpus
                .push(mpidr.ok_or(DiscoveryError::UnsupportedStructure)?)?;
            let cell = |p: Option<&[u8]>| match p {
                None => Ok(None),
                Some(v) if v.len() == 4 => Ok(read_u32_be(v, 0)),
                Some(_) => Err(DiscoveryError::UnsupportedStructure),
            };
            res.cpu_names
                .set(res.cpus.listed() - 1, cell(phandle)?, cell(node)?)?;
        }
        let Some(c) = compat else {
            return Ok(());
        };
        // One ECAM window: a single `reg` pair, a two-cell `bus-range`
        // and at most a one-cell 16-bit domain; anything else is refused.
        if compatible_contains(c, b"pci-host-ecam-generic") {
            let [bus, domain] = pci;
            let window = || {
                let (r, b) = (
                    reg.filter(|r| r.len() == 16)?,
                    bus.filter(|b| b.len() == 8)?,
                );
                let segment = match domain {
                    None => 0,
                    Some(d) if d.len() == 4 => u16::try_from(read_u32_be(d, 0)?).ok()?,
                    Some(_) => return None,
                };
                let start = u8::try_from(read_u32_be(b, 0)?).ok()?;
                let end = u8::try_from(read_u32_be(b, 4)?).ok()?;
                fos_frame_pci::dt_window(
                    read_u64_be(r, 0)?,
                    read_u64_be(r, 8)?,
                    segment,
                    start,
                    end,
                )
                .ok()
            };
            let slot = res.ecam.iter_mut().find(|w| w.is_none());
            match (window(), slot) {
                (Some(w), Some(slot)) => *slot = Some(w),
                _ => return Err(DiscoveryError::UnsupportedStructure),
            }
        }
        if compatible_contains(c, b"arm,pl011")
            && let Some(r) = reg
            && let Some(base) = window(r, 0, 0x1000)
            && res.pl011_base == 0
        {
            res.pl011_base = base;
        }
        if compatible_contains(c, b"arm,gic-v3")
            && let Some(r) = reg
            && let Some(gicd) = window(r, 0, 0x1000)
            && let Some(gicr) = window(r, 16, 0x2_0000)
        {
            res.gic_version = 3;
            res.gicd_base = gicd;
            res.gicr_base = gicr;
        } else if compatible_contains(c, b"arm,cortex-a15-gic")
            && let Some(r) = reg
            && let Some(gicd) = window(r, 0, 0x1000)
            && let Some(gicc) = window(r, 16, 0x1000)
            && res.gic_version == 0
        {
            res.gic_version = 2;
            res.gicd_base = gicd;
            res.gicc_base = gicc;
        }
        if compatible_contains(c, b"arm,gic-v3-its")
            && let Some(r) = reg
            && let Some(its) = window(r, 0, 0x1000)
        {
            res.gic_its_base = its;
        }
        if compatible_contains(c, b"arm,gic-v2m-frame")
            && let Some(r) = reg
            && let Some(msi) = window(r, 0, 0x1000)
        {
            res.gic_msi_frame_base = msi;
        }
        if compatible_contains(c, b"arm,armv8-timer") {
            // 2nd triple in `interrupts` is non-secure EL1 physical timer: (type=1 PPI, nr, flags).
            res.timer_ppi = irqs
                .filter(|iv| {
                    iv.len() >= 24 && iv.len().is_multiple_of(12) && read_u32_be(iv, 12) == Some(1)
                })
                .and_then(|iv| read_u32_be(iv, 16))
                .filter(|&num| num < 16)
                .map_or(0, |num| 16 + num);
        }
        if (compatible_contains(c, b"arm,psci-0.2") || compatible_contains(c, b"arm,psci-1.0"))
            && method == Some(b"hvc\0")
        {
            res.psci_hvc = true;
        }
        Ok(())
    };

    while off + 4 <= struct_blk.len() {
        let token = read_u32_be(struct_blk, off).ok_or(DiscoveryError::Truncated)?;
        off += 4;
        match token {
            FDT_BEGIN_NODE => {
                if depth == 0 && root_seen {
                    return Err(DiscoveryError::UnsupportedStructure);
                }
                finalize_node(
                    node_compat,
                    node_reg,
                    node_interrupts,
                    node_method,
                    [node_bus_range, node_domain],
                    node_cpu,
                    &mut out,
                )?;
                node_compat = None;
                node_reg = None;
                node_interrupts = None;
                node_method = None;
                node_bus_range = None;
                node_domain = None;
                node_cpu = [None; 5];
                let name = cstr_at(struct_blk, off).ok_or(DiscoveryError::Truncated)?;
                if name.is_empty() != (depth == 0) {
                    return Err(DiscoveryError::UnsupportedStructure);
                }
                root_seen = true;
                properties_allowed = true;
                let step = (name.len() + 1 + 3) & !3;
                off = off.checked_add(step).ok_or(DiscoveryError::Truncated)?;
                depth += 1;
            }
            FDT_END_NODE => {
                properties_allowed = false;
                finalize_node(
                    node_compat,
                    node_reg,
                    node_interrupts,
                    node_method,
                    [node_bus_range, node_domain],
                    node_cpu,
                    &mut out,
                )?;
                node_compat = None;
                node_reg = None;
                node_interrupts = None;
                node_method = None;
                node_bus_range = None;
                node_domain = None;
                node_cpu = [None; 5];
                depth = depth
                    .checked_sub(1)
                    .ok_or(DiscoveryError::UnsupportedStructure)?;
            }
            FDT_PROP => {
                if !properties_allowed {
                    return Err(DiscoveryError::UnsupportedStructure);
                }
                let prop_len =
                    read_u32_be(struct_blk, off).ok_or(DiscoveryError::Truncated)? as usize;
                let name_off =
                    read_u32_be(struct_blk, off + 4).ok_or(DiscoveryError::Truncated)? as usize;
                off += 8;
                let val = struct_blk
                    .get(off..off.checked_add(prop_len).ok_or(DiscoveryError::Truncated)?)
                    .ok_or(DiscoveryError::Truncated)?;
                let aligned = (prop_len + 3) & !3;
                off = off.checked_add(aligned).ok_or(DiscoveryError::Truncated)?;
                let pname = cstr_at(strings_blk, name_off).ok_or(DiscoveryError::Truncated)?;
                let slot = match pname {
                    b"compatible" if val.last() != Some(&0) => {
                        return Err(DiscoveryError::Truncated);
                    }
                    b"compatible" => &mut node_compat,
                    b"reg" => &mut node_reg,
                    b"interrupts" => &mut node_interrupts,
                    b"method" => &mut node_method,
                    b"bus-range" => &mut node_bus_range,
                    b"linux,pci-domain" => &mut node_domain,
                    b"device_type" => &mut node_cpu[0],
                    b"status" => &mut node_cpu[1],
                    b"enable-method" => &mut node_cpu[2],
                    b"phandle" => &mut node_cpu[3],
                    b"numa-node-id" => &mut node_cpu[4],
                    _ => continue,
                };
                if slot.replace(val).is_some() {
                    return Err(DiscoveryError::UnsupportedStructure);
                }
            }
            FDT_NOP => {}
            FDT_END => {
                if depth != 0 || !root_seen || off != struct_blk.len() {
                    return Err(DiscoveryError::UnsupportedStructure);
                }
                if out.timer_ppi == 0 {
                    return Err(DiscoveryError::MissingEssentialResource);
                }
                fos_frame_pci::distinct(&out.ecam)
                    .map_err(|_| DiscoveryError::UnsupportedStructure)?;
                return Ok(out);
            }
            _ => return Err(DiscoveryError::UnsupportedStructure),
        }
    }
    Err(DiscoveryError::Truncated)
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn fdt_blocks_rejects_v16_and_incompatible_versions() {
        let mut dtb = [0u8; 48];
        dtb[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        dtb[4..8].copy_from_slice(&48u32.to_be_bytes());
        dtb[8..12].copy_from_slice(&40u32.to_be_bytes());
        dtb[12..16].copy_from_slice(&44u32.to_be_bytes());
        dtb[20..24].copy_from_slice(&16u32.to_be_bytes()); // v16 lacks size_dt_struct
        dtb[24..28].copy_from_slice(&16u32.to_be_bytes());
        dtb[32..36].copy_from_slice(&4u32.to_be_bytes());
        dtb[36..40].copy_from_slice(&4u32.to_be_bytes());
        assert_eq!(fdt_blocks(&dtb), Err(DiscoveryError::UnsupportedStructure));

        dtb[20..24].copy_from_slice(&18u32.to_be_bytes());
        dtb[24..28].copy_from_slice(&18u32.to_be_bytes()); // incompatible with v17
        assert_eq!(fdt_blocks(&dtb), Err(DiscoveryError::UnsupportedStructure));

        dtb[20..24].copy_from_slice(&17u32.to_be_bytes());
        dtb[24..28].copy_from_slice(&16u32.to_be_bytes());
        assert!(fdt_blocks(&dtb).is_ok());
    }
}
