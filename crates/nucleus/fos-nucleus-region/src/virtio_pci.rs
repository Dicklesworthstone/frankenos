//! `NUC.19 G1` (`fos-qyv5`): the modern virtio-pci transport that Nucleus runs
//! (`docs/spec/virtio.md` item 10; virtio 1.2 §4.1; plan §11.3).
//!
//! Nucleus alone reads configuration space and touches the control registers.
//! This module turns configuration-space bytes and register reads into the
//! facts the virtqueue guard takes, and refuses every layout or device
//! behaviour it cannot verify. Register access goes through [`Regs`]: Frame's
//! MMIO natively, a device model in the lab.
#![forbid(unsafe_code)]

use crate::virtqueue_guard::{
    GuardError, MsixWindow, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1, VIRTIO_NET_F_CTRL_VQ,
    VIRTIO_NET_F_MQ, VirtioDeviceClass, VirtqueueGuard,
};

pub const VENDOR_VIRTIO: u16 = 0x1AF4;
const CAP_VENDOR: u8 = 0x09;
const CAP_MSIX: u8 = 0x11;
pub const CFG_COMMON: u8 = 1;
pub const CFG_NOTIFY: u8 = 2;
pub const CFG_ISR: u8 = 3;
pub const CFG_DEVICE: u8 = 4;
pub const CFG_PCI: u8 = 5;

pub const STATUS_ACKNOWLEDGE: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_NEEDS_RESET: u8 = 0x40;
pub const STATUS_FAILED: u8 = 0x80;

/// Common configuration register offsets (virtio 1.2 §4.1.4.3).
pub mod common {
    pub const DEVICE_FEATURE_SELECT: u64 = 0x00;
    pub const DEVICE_FEATURE: u64 = 0x04;
    pub const DRIVER_FEATURE_SELECT: u64 = 0x08;
    pub const DRIVER_FEATURE: u64 = 0x0C;
    pub const NUM_QUEUES: u64 = 0x12;
    pub const DEVICE_STATUS: u64 = 0x14;
    pub const CONFIG_GENERATION: u64 = 0x15;
    pub const QUEUE_SELECT: u64 = 0x16;
    pub const QUEUE_SIZE: u64 = 0x18;
    pub const QUEUE_MSIX_VECTOR: u64 = 0x1A;
    pub const QUEUE_ENABLE: u64 = 0x1C;
    pub const QUEUE_NOTIFY_OFF: u64 = 0x1E;
    pub const QUEUE_DESC: u64 = 0x20;
    pub const QUEUE_DRIVER: u64 = 0x28;
    pub const QUEUE_DEVICE: u64 = 0x30;
    /// Bytes through `queue_device`.
    pub const LEN: u32 = 0x38;
}

/// Status reads after writing 0 before reset counts as failed.
pub const RESET_POLLS: u32 = 1024;
/// Snapshots attempted before a churning configuration is refused.
pub const CONFIG_TRIES: u32 = 8;
const MAX_PROTECTED: usize = 16;
const HEADER: usize = 0x40;

const BLOCK_VERIFIED: u64 = (1 << 1) | (1 << 2) | (1 << 5) | (1 << 6) | (1 << 9) | (1 << 11);
const NET_VERIFIED: u64 = (1 << 3) | (1 << 5) | (1 << 16) | NET_MULTIQUEUE;
const NET_MULTIQUEUE: u64 = VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ;
/// `max_virtqueue_pairs` in virtio-net configuration.
const NET_MAX_PAIRS: u64 = 8;
const CONSOLE_VERIFIED: u64 = 1;

/// Bits Nucleus will acknowledge for a device type: never indirect
/// descriptors, packed rings or event index.
pub const fn verified(class: VirtioDeviceClass) -> u64 {
    let per = match class {
        VirtioDeviceClass::Block => BLOCK_VERIFIED,
        VirtioDeviceClass::Net => NET_VERIFIED,
        VirtioDeviceClass::Console => CONSOLE_VERIFIED,
        VirtioDeviceClass::Entropy
        | VirtioDeviceClass::Gpu2d
        | VirtioDeviceClass::UncoveredVendor => 0,
    };
    VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM | per
}

/// `§11.3`: a network function gets the control queue and multiple queue
/// pairs together or neither.
const fn qualified(class: VirtioDeviceClass, features: u64) -> u64 {
    if matches!(class, VirtioDeviceClass::Net) && features & NET_MULTIQUEUE != NET_MULTIQUEUE {
        features & !NET_MULTIQUEUE
    } else {
        features
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    B1 = 1,
    B2 = 2,
    B4 = 4,
}

impl Width {
    pub const fn bytes(self) -> u64 {
        self as u64
    }
}

/// Register access at a physical address.
pub trait Regs {
    fn read(&mut self, pa: u64, width: Width) -> u32;
    fn write(&mut self, pa: u64, width: Width, value: u32);
    /// Wait, bounded, for the interrupt of the MSI-X entry a queue names
    /// ([`Started::setup_queue_routed`]): how many that entry has delivered
    /// since it was routed, or `None` when none arrived. A function whose
    /// entries nobody routed never waits.
    fn wait_interrupt(&mut self) -> Option<u64> {
        None
    }
    /// Nanoseconds of a clock that never goes back, or `None` without one. A
    /// wait for a completion is bounded by it, and by a count without it.
    fn now(&mut self) -> Option<u64> {
        None
    }
}

/// A queue's or the configuration's MSI-X vector: none.
pub const NO_VECTOR: u16 = 0xFFFF;

/// A BAR as the PCI enumerator sized it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub base: u64,
    pub len: u64,
    pub memory: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub pa: u64,
    pub len: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciError {
    NotVirtio,
    Uncovered(u16),
    NotModern,
    NoCapabilities,
    CapabilityLoop,
    CapabilityTruncated(usize),
    BadBar(u8),
    IoBar(u8),
    OutsideBar(u8),
    ShortWindow(u8),
    /// A control window of this kind shares bytes with the MSI-X table or
    /// PBA, so Nucleus's own register writes would reach them.
    OverlapsMsix(u8),
    Missing(u8),
    TooManyWindows,
    ResetTimeout,
    MissingVersion1,
    FeatureReadback {
        wrote: u64,
        read: u64,
    },
    FeaturesRejected,
    NeedsReset,
    Failed,
    QueueUnavailable(u16),
    QueueSize {
        asked: u16,
        max: u32,
    },
    QueueEnabled(u16),
    /// The queue's MSI-X vector did not read back as written: the device
    /// refused the entry.
    QueueVector {
        asked: u16,
        read: u32,
    },
    Misaligned,
    NotifyOutsideWindow(u64),
    ConfigOutsideWindow,
    ConfigUnstable,
    NoMsix,
    Guard(GuardError),
}

/// A parsed modern virtio function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub class: VirtioDeviceClass,
    pub common: Window,
    pub notify: Window,
    pub notify_multiplier: u32,
    pub isr: Window,
    pub device: Option<Window>,
    pub msix: Option<MsixWindow>,
    /// Configuration-space offset of the `PCI_CFG` capability.
    pub pci_cfg: Option<usize>,
    protected: [Window; MAX_PROTECTED],
    protected_len: usize,
}

fn le16(c: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*c.get(at)?, *c.get(at + 1)?]))
}

fn le32(c: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *c.get(at)?,
        *c.get(at + 1)?,
        *c.get(at + 2)?,
        *c.get(at + 3)?,
    ]))
}

/// Transitional virtio-net PCI device ID (virtio 1.2 §4.1.2.1).
const PCI_DEVICE_VIRTIO_TRANSITIONAL_NET: u16 = 0x1000;

fn class(device: u16, revision: u8) -> Result<VirtioDeviceClass, PciError> {
    let kind = match device {
        // Transitional IDs name the type indirectly (virtio 1.2 §4.1.2.1).
        PCI_DEVICE_VIRTIO_TRANSITIONAL_NET => 1,
        0x1001 => 2,
        0x1003 => 3,
        0x1005 => 4,
        0x1040..=0x107F if revision == 0 => return Err(PciError::NotModern),
        0x1040..=0x107F => device - 0x1040,
        0x1002 | 0x1004 | 0x1006..=0x103F => return Err(PciError::Uncovered(device)),
        _ => return Err(PciError::NotVirtio),
    };
    match kind {
        1 => Ok(VirtioDeviceClass::Net),
        2 => Ok(VirtioDeviceClass::Block),
        3 => Ok(VirtioDeviceClass::Console),
        4 => Ok(VirtioDeviceClass::Entropy),
        16 => Ok(VirtioDeviceClass::Gpu2d),
        _ => Err(PciError::Uncovered(device)),
    }
}

/// The window `offset..offset + len` of BAR `bar`.
fn resolve(bars: &[Option<Bar>; 6], bar: u8, offset: u64, len: u64) -> Result<Window, PciError> {
    let b = bars
        .get(usize::from(bar))
        .copied()
        .flatten()
        .ok_or(PciError::BadBar(bar))?;
    if !b.memory {
        return Err(PciError::IoBar(bar));
    }
    let end = offset.checked_add(len).ok_or(PciError::OutsideBar(bar))?;
    if end > b.len {
        return Err(PciError::OutsideBar(bar));
    }
    let pa = b
        .base
        .checked_add(offset)
        .ok_or(PciError::OutsideBar(bar))?;
    pa.checked_add(len).ok_or(PciError::OutsideBar(bar))?;
    Ok(Window { pa, len })
}

#[derive(Default)]
struct Found {
    common: Option<Window>,
    notify: Option<(Window, u32)>,
    isr: Option<Window>,
    device: Option<Window>,
    msix: Option<MsixWindow>,
    pci_cfg: Option<usize>,
    protected: [Option<Window>; MAX_PROTECTED],
    protected_len: usize,
}

impl Found {
    fn protect(&mut self, w: Window) -> Result<(), PciError> {
        let slot = self
            .protected
            .get_mut(self.protected_len)
            .ok_or(PciError::TooManyWindows)?;
        *slot = Some(w);
        self.protected_len += 1;
        Ok(())
    }

    fn vendor(&mut self, c: &[u8], at: usize, bars: &[Option<Bar>; 6]) -> Result<(), PciError> {
        let truncated = PciError::CapabilityTruncated(at);
        let cap_len = usize::from(*c.get(at + 2).ok_or(truncated)?);
        let kind = *c.get(at + 3).ok_or(truncated)?;
        if kind == CFG_PCI {
            // Its window is programmed through configuration space, which no
            // driver reaches; record it so that stays true.
            if self.pci_cfg.is_none() {
                self.pci_cfg = Some(at);
            }
            return Ok(());
        }
        if !(CFG_COMMON..=CFG_DEVICE).contains(&kind) {
            return Ok(());
        }
        let need = if kind == CFG_NOTIFY { 20 } else { 16 };
        if cap_len < need || at + need > c.len() {
            return Err(truncated);
        }
        let bar = *c.get(at + 4).ok_or(truncated)?;
        let offset = u64::from(le32(c, at + 8).ok_or(truncated)?);
        let len = u64::from(le32(c, at + 12).ok_or(truncated)?);
        let w = resolve(bars, bar, offset, len)?;
        let floor = match kind {
            CFG_COMMON => u64::from(common::LEN),
            CFG_NOTIFY => 2,
            _ => 1,
        };
        if len < floor {
            return Err(PciError::ShortWindow(kind));
        }
        match kind {
            CFG_NOTIFY if self.notify.is_none() => {
                let multiplier = le32(c, at + 16).ok_or(truncated)?;
                self.notify = Some((w, multiplier));
            }
            CFG_COMMON if self.common.is_none() => self.common = Some(w),
            CFG_ISR if self.isr.is_none() => self.isr = Some(w),
            CFG_DEVICE if self.device.is_none() => self.device = Some(w),
            _ => {}
        }
        // Every control window, first or alias, stays with Nucleus.
        if kind != CFG_NOTIFY {
            self.protect(w)?;
        }
        Ok(())
    }

    fn msix(&mut self, c: &[u8], at: usize, bars: &[Option<Bar>; 6]) -> Result<(), PciError> {
        let truncated = PciError::CapabilityTruncated(at);
        let control = le16(c, at + 2).ok_or(truncated)?;
        let table = le32(c, at + 4).ok_or(truncated)?;
        let pba = le32(c, at + 8).ok_or(truncated)?;
        let vectors = u64::from(control & 0x7FF) + 1;
        let place = |word: u32, len: u64| {
            // The low three bits name the BAR; the rest is the offset.
            let bar = (word & 7) as u8;
            resolve(bars, bar, u64::from(word & !7), len)
        };
        let t = place(table, vectors * 16)?;
        let p = place(pba, vectors.div_ceil(64) * 8)?;
        self.protect(t)?;
        self.protect(p)?;
        if self.msix.is_none() {
            self.msix = Some(MsixWindow {
                table_pa: t.pa,
                table_len: t.len,
                pba_pa: p.pa,
                pba_len: p.len,
            });
        }
        Ok(())
    }
}

/// Parse a function's configuration space against its sized BARs.
pub fn parse(config: &[u8], bars: &[Option<Bar>; 6]) -> Result<Layout, PciError> {
    if config.len() < HEADER {
        return Err(PciError::CapabilityTruncated(0));
    }
    if le16(config, 0) != Some(VENDOR_VIRTIO) {
        return Err(PciError::NotVirtio);
    }
    let byte = |at: usize| {
        config
            .get(at)
            .copied()
            .ok_or(PciError::CapabilityTruncated(at))
    };
    let class = class(le16(config, 2).unwrap_or(0), byte(8)?)?;
    if le16(config, 6).unwrap_or(0) & 0x10 == 0 {
        return Err(PciError::NoCapabilities);
    }
    let mut found = Found::default();
    // Pointers are masked to dwords below 0x100: one bit per position.
    let mut visited = 0u64;
    let mut at = usize::from(byte(0x34)? & 0xFC);
    while at != 0 {
        if at < HEADER || at + 2 > config.len() {
            return Err(PciError::CapabilityTruncated(at));
        }
        let bit = 1u64 << (at / 4);
        if visited & bit != 0 {
            return Err(PciError::CapabilityLoop);
        }
        visited |= bit;
        match byte(at)? {
            CAP_VENDOR => found.vendor(config, at, bars)?,
            CAP_MSIX => found.msix(config, at, bars)?,
            _ => {}
        }
        at = usize::from(byte(at + 1)? & 0xFC);
    }
    let common = found.common.ok_or(PciError::Missing(CFG_COMMON))?;
    let (notify, notify_multiplier) = found.notify.ok_or(PciError::Missing(CFG_NOTIFY))?;
    let isr = found.isr.ok_or(PciError::Missing(CFG_ISR))?;
    // Nucleus writes the common and notify windows and reads the others; none
    // may reach the MSI-X structures, which only interrupt setup programs. A
    // window sharing a page with them stays usable but is never delegable.
    if let Some(msix) = found.msix {
        let tables = [
            Window {
                pa: msix.table_pa,
                len: msix.table_len,
            },
            Window {
                pa: msix.pba_pa,
                len: msix.pba_len,
            },
        ];
        let used = [
            (CFG_COMMON, Some(common)),
            (CFG_NOTIFY, Some(notify)),
            (CFG_ISR, Some(isr)),
            (CFG_DEVICE, found.device),
        ];
        for (kind, w) in used {
            let Some(w) = w else { continue };
            if tables
                .iter()
                .any(|t| w.pa < t.pa.saturating_add(t.len) && t.pa < w.pa.saturating_add(w.len))
            {
                return Err(PciError::OverlapsMsix(kind));
            }
        }
    }
    let mut protected = [Window { pa: 0, len: 0 }; MAX_PROTECTED];
    for (slot, w) in protected.iter_mut().zip(found.protected.iter().flatten()) {
        *slot = *w;
    }
    Ok(Layout {
        class,
        common,
        notify,
        notify_multiplier,
        isr,
        device: found.device,
        msix: found.msix,
        pci_cfg: found.pci_cfg,
        protected,
        protected_len: found.protected_len,
    })
}

/// `[start, end)` of `pa..pa + len` widened to whole pages of `granule`.
fn span(pa: u64, len: u64, granule: u64) -> Option<(u64, u64)> {
    if len == 0 || granule < fos_frame_sync::PAGE_SIZE_4K || !granule.is_power_of_two() {
        return None;
    }
    let start = pa & !(granule - 1);
    let end = pa.checked_add(len)?.checked_add(granule - 1)? & !(granule - 1);
    Some((start, end))
}

fn failed(regs: &mut impl Regs, layout: &Layout, status: u8, error: PciError) -> PciError {
    regs.write(
        layout.common.pa + common::DEVICE_STATUS,
        Width::B1,
        u32::from(status | STATUS_FAILED),
    );
    error
}

impl Layout {
    /// Control windows and MSI-X pages: never mapped to a driver.
    pub fn protected(&self) -> &[Window] {
        self.protected.get(..self.protected_len).unwrap_or(&[])
    }

    /// Whether `pa..pa + len` may be mapped to a driver at `granule`.
    pub fn delegable(&self, pa: u64, len: u64, granule: u64) -> bool {
        let Some((start, end)) = span(pa, len, granule) else {
            return false;
        };
        self.protected()
            .iter()
            .all(|w| span(w.pa, w.len, granule).is_some_and(|(s, e)| e <= start || end <= s))
    }

    fn reg(&self, offset: u64) -> u64 {
        self.common.pa + offset
    }

    /// Write status 0 and wait, bounded, until the device reads back 0.
    pub fn reset(&self, regs: &mut impl Regs) -> Result<(), PciError> {
        regs.write(self.reg(common::DEVICE_STATUS), Width::B1, 0);
        for _ in 0..RESET_POLLS {
            if regs.read(self.reg(common::DEVICE_STATUS), Width::B1) == 0 {
                return Ok(());
            }
        }
        Err(PciError::ResetTimeout)
    }

    fn features(&self, regs: &mut impl Regs, select: u64, value: u64) -> u64 {
        regs.write(self.reg(select), Width::B4, 0);
        let low = regs.read(self.reg(value), Width::B4);
        regs.write(self.reg(select), Width::B4, 1);
        let high = regs.read(self.reg(value), Width::B4);
        u64::from(low) | (u64::from(high) << 32)
    }

    /// Reset, acknowledge exactly `offered ∩ requested ∩ verified` (a network
    /// function's control queue and multiple pairs only together), and require
    /// `FEATURES_OK` on readback (virtio 1.2 §3.1.1 steps 1–6).
    pub fn start(&self, regs: &mut impl Regs, requested: u64) -> Result<Started, PciError> {
        self.reset(regs)?;
        let status_reg = self.reg(common::DEVICE_STATUS);
        let mut status = STATUS_ACKNOWLEDGE;
        regs.write(status_reg, Width::B1, u32::from(status));
        status |= STATUS_DRIVER;
        regs.write(status_reg, Width::B1, u32::from(status));
        let offered = self.features(regs, common::DEVICE_FEATURE_SELECT, common::DEVICE_FEATURE);
        let features = qualified(self.class, offered & requested & verified(self.class));
        if features & VIRTIO_F_VERSION_1 == 0 {
            return Err(failed(regs, self, status, PciError::MissingVersion1));
        }
        for (select, half) in [(0, features as u32), (1, (features >> 32) as u32)] {
            regs.write(self.reg(common::DRIVER_FEATURE_SELECT), Width::B4, select);
            regs.write(self.reg(common::DRIVER_FEATURE), Width::B4, half);
        }
        let read = self.features(regs, common::DRIVER_FEATURE_SELECT, common::DRIVER_FEATURE);
        if read != features {
            let error = PciError::FeatureReadback {
                wrote: features,
                read,
            };
            return Err(failed(regs, self, status, error));
        }
        status |= STATUS_FEATURES_OK;
        regs.write(status_reg, Width::B1, u32::from(status));
        let latched = regs.read(status_reg, Width::B1) as u8;
        if latched & STATUS_FAILED != 0 {
            return Err(failed(regs, self, status, PciError::Failed));
        }
        if latched & STATUS_NEEDS_RESET != 0 {
            return Err(failed(regs, self, status, PciError::NeedsReset));
        }
        if latched & status != status {
            let status = status & !STATUS_FEATURES_OK;
            return Err(failed(regs, self, status, PciError::FeaturesRejected));
        }
        Ok(Started {
            layout: *self,
            features,
            status,
        })
    }
}

/// Ring addresses for one queue, taken from the guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rings {
    pub desc: u64,
    pub driver: u64,
    pub device: u64,
}

/// A function past `FEATURES_OK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Started {
    layout: Layout,
    pub features: u64,
    status: u8,
}

impl Started {
    pub const fn layout(&self) -> &Layout {
        &self.layout
    }

    pub const fn status(&self) -> u8 {
        self.status
    }

    fn live(&self) -> Result<(), PciError> {
        if self.status & STATUS_FAILED != 0 {
            return Err(PciError::Failed);
        }
        Ok(())
    }

    fn fail(&mut self, regs: &mut impl Regs, error: PciError) -> PciError {
        let error = failed(regs, &self.layout, self.status, error);
        self.status |= STATUS_FAILED;
        error
    }

    /// The facts the guard takes. `legacy_bar0_requested` is false: this
    /// transport never touches a legacy BAR.
    /// The guard for this function. With multiple network pairs negotiated,
    /// the pair count is the device's own `max_virtqueue_pairs`, read here, so
    /// no caller can widen it.
    pub fn guard(
        &self,
        regs: &mut impl Regs,
        backend_enforces_iommu: bool,
    ) -> Result<VirtqueueGuard, PciError> {
        self.live()?;
        let msix = self.layout.msix.ok_or(PciError::NoMsix)?;
        let mut max_mq_pairs = [1];
        if matches!(self.layout.class, VirtioDeviceClass::Net)
            && self.features & NET_MULTIQUEUE == NET_MULTIQUEUE
        {
            self.read_config(regs, &[(NET_MAX_PAIRS, Width::B2)], &mut max_mq_pairs)?;
        }
        let [max_mq_pairs] = max_mq_pairs;
        VirtqueueGuard::negotiate(
            self.layout.class,
            false,
            self.features,
            self.status & STATUS_FEATURES_OK != 0,
            backend_enforces_iommu,
            msix,
            // A value wider than the field is no count: 0, which the guard refuses.
            u16::try_from(max_mq_pairs).unwrap_or(0),
        )
        .map_err(PciError::Guard)
    }

    /// Program and enable queue `index`; returns its notify address.
    pub fn setup_queue(
        &mut self,
        regs: &mut impl Regs,
        index: u16,
        size: u16,
        rings: Rings,
    ) -> Result<u64, PciError> {
        self.setup_queue_routed(regs, index, size, rings, None)
    }

    /// [`Self::setup_queue`], naming MSI-X entry `vector` for the queue's
    /// completions before it is enabled, confirmed by readback (virtio 1.2
    /// §4.1.5.1.3); `None` leaves the queue without a vector, as reset left
    /// it.
    pub fn setup_queue_routed(
        &mut self,
        regs: &mut impl Regs,
        index: u16,
        size: u16,
        rings: Rings,
        vector: Option<u16>,
    ) -> Result<u64, PciError> {
        self.live()?;
        let base = self.layout.common.pa;
        let reg = move |offset: u64| base + offset;
        if u32::from(index) >= regs.read(reg(common::NUM_QUEUES), Width::B2) {
            return Err(self.fail(regs, PciError::QueueUnavailable(index)));
        }
        regs.write(reg(common::QUEUE_SELECT), Width::B2, u32::from(index));
        let max = regs.read(reg(common::QUEUE_SIZE), Width::B2);
        if max == 0 {
            return Err(self.fail(regs, PciError::QueueUnavailable(index)));
        }
        if size == 0 || !size.is_power_of_two() || u32::from(size) > max {
            return Err(self.fail(regs, PciError::QueueSize { asked: size, max }));
        }
        if !rings.desc.is_multiple_of(16)
            || !rings.driver.is_multiple_of(2)
            || !rings.device.is_multiple_of(4)
        {
            return Err(self.fail(regs, PciError::Misaligned));
        }
        if regs.read(reg(common::QUEUE_ENABLE), Width::B2) != 0 {
            return Err(self.fail(regs, PciError::QueueEnabled(index)));
        }
        let off = regs.read(reg(common::QUEUE_NOTIFY_OFF), Width::B2);
        let at = u64::from(off) * u64::from(self.layout.notify_multiplier);
        if at + 2 > self.layout.notify.len {
            return Err(self.fail(regs, PciError::NotifyOutsideWindow(at)));
        }
        regs.write(reg(common::QUEUE_SIZE), Width::B2, u32::from(size));
        for (offset, pa) in [
            (common::QUEUE_DESC, rings.desc),
            (common::QUEUE_DRIVER, rings.driver),
            (common::QUEUE_DEVICE, rings.device),
        ] {
            regs.write(reg(offset), Width::B4, pa as u32);
            regs.write(reg(offset + 4), Width::B4, (pa >> 32) as u32);
        }
        if let Some(asked) = vector {
            regs.write(reg(common::QUEUE_MSIX_VECTOR), Width::B2, u32::from(asked));
            let read = regs.read(reg(common::QUEUE_MSIX_VECTOR), Width::B2);
            if asked == NO_VECTOR || read != u32::from(asked) {
                return Err(self.fail(regs, PciError::QueueVector { asked, read }));
            }
        }
        regs.write(reg(common::QUEUE_ENABLE), Width::B2, 1);
        Ok(self.layout.notify.pa + at)
    }

    /// Set `DRIVER_OK` after the last queue.
    pub fn driver_ok(&mut self, regs: &mut impl Regs) -> Result<(), PciError> {
        self.live()?;
        self.status |= STATUS_DRIVER_OK;
        let status_reg = self.layout.common.pa + common::DEVICE_STATUS;
        regs.write(status_reg, Width::B1, u32::from(self.status));
        let read = regs.read(status_reg, Width::B1) as u8;
        if read & STATUS_FAILED != 0 {
            return Err(self.fail(regs, PciError::Failed));
        }
        if read & STATUS_NEEDS_RESET != 0 {
            return Err(self.fail(regs, PciError::NeedsReset));
        }
        if read & self.status != self.status {
            return Err(self.fail(regs, PciError::Failed));
        }
        Ok(())
    }

    /// Read named device-configuration fields at their natural widths, as one
    /// snapshot under an unchanged configuration generation.
    pub fn read_config(
        &self,
        regs: &mut impl Regs,
        fields: &[(u64, Width)],
        out: &mut [u32],
    ) -> Result<(), PciError> {
        self.live()?;
        let device = self.layout.device.ok_or(PciError::ConfigOutsideWindow)?;
        let fits = |&(offset, width): &(u64, Width)| {
            offset.is_multiple_of(width.bytes())
                && offset
                    .checked_add(width.bytes())
                    .is_some_and(|end| end <= device.len)
        };
        if fields.len() != out.len() || !fields.iter().all(fits) {
            return Err(PciError::ConfigOutsideWindow);
        }
        let generation = self.layout.common.pa + common::CONFIG_GENERATION;
        for _ in 0..CONFIG_TRIES {
            let before = regs.read(generation, Width::B1);
            for (&(offset, width), slot) in fields.iter().zip(out.iter_mut()) {
                *slot = regs.read(device.pa + offset, width);
            }
            if regs.read(generation, Width::B1) == before {
                return Ok(());
            }
        }
        Err(PciError::ConfigUnstable)
    }
}
