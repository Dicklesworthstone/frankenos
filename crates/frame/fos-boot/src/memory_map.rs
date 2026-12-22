//! EFI 2.x §7.2.3 and §7.4.6. Only the successful exit transfers RAM.
use core::ops::Range;
use fos_frame_api::trap::{LOADED_BLOCKS, LoadedWindow};
use fos_frame_mm::{BootFrames, PAGE};

pub enum Exit {
    Done,
    StaleKey,
    Failed,
}

pub fn exit_with_map(
    bytes: &mut [u8],
    mut read: impl FnMut(&mut [u8]) -> Option<(usize, usize, usize)>,
    mut exit: impl FnMut(usize) -> Exit,
) -> Option<(&[u8], usize)> {
    for _ in 0..8 {
        let (size, stride, key) = read(bytes)?;
        if size == 0
            || size > bytes.len()
            || stride < 40
            || !stride.is_multiple_of(8)
            || !size.is_multiple_of(stride)
        {
            return None;
        }
        match exit(key) {
            Exit::Done => return Some((&bytes[..size], stride)),
            Exit::StaleKey => continue,
            Exit::Failed => return None,
        }
    }
    None
}

#[derive(Clone, Copy)]
pub enum BootRam {
    X86,
    ArmVirt,
}

struct Descriptor {
    start: u64,
    end: u64,
    usable: bool,
    /// Memory no code reaches once the firmware has exited, but the stack
    /// it left the loader on: free, reserved, unusable, the firmware's own
    /// boot services memory or its sleep state.
    unused: bool,
}

fn descriptor(bytes: &[u8]) -> Option<Descriptor> {
    let kind = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let start = u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?);
    let pages = u64::from_le_bytes(bytes.get(24..32)?.try_into().ok()?);
    let attr = u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?);
    if pages == 0 || !start.is_multiple_of(PAGE) {
        return None;
    }
    // EfiConventionalMemory supporting WB. Admit only normal cacheability
    // bits. In particular NV, runtime, protected and unknown attributes wait.
    Some(Descriptor {
        start,
        end: start.checked_add(pages.checked_mul(PAGE)?)?,
        usable: kind == 7 && attr & 8 != 0 && attr & !0xf == 0,
        unused: [0, 3, 4, 7, 8, 10].contains(&kind) && attr & (1 << 63) == 0,
    })
}

/// Whether nothing Frame may still reach lies in `hole` (`fos-1njuo`): the
/// map describes every page of it, as memory no code reaches once the
/// firmware has exited, and neither a live range nor the descriptor of the
/// `stack` the loader runs on touches it.
fn hole_unused(
    map: &[u8],
    stride: usize,
    hole: Range<u64>,
    live: &[Range<u64>],
    stack: u64,
) -> bool {
    let spans = || map.chunks_exact(stride).filter_map(descriptor);
    let touches = |span: &Range<u64>| span.start < hole.end && hole.start < span.end;
    let mut at = hole.start;
    while at < hole.end {
        match spans().find(|span| (span.start..span.end).contains(&at)) {
            Some(span) => at = span.end,
            None => return false,
        }
    }
    !live.iter().any(touches)
        && spans()
            .filter(|span| touches(&(span.start..span.end)))
            .all(|span| span.unused && !(span.start..span.end).contains(&stack))
}

/// Validate *all* owners, including reserved and out-of-window spans. The
/// firmware descriptor stride may be larger than the fields defined in v1.
/// Initializes `pool` in place with zero large stack copies so `SMP_BOOT_FRAMES`
/// can be populated directly in static BSS.
pub fn free_frames_into(
    pool: &BootFrames,
    map: &[u8],
    stride: usize,
    ram: BootRam,
    live: &[core::ops::Range<u64>],
) -> Result<(), &'static str> {
    if stride < 40
        || !stride.is_multiple_of(8)
        || map.is_empty()
        || map.len() > 32 * 1024
        || !map.len().is_multiple_of(stride)
    {
        return Err("invalid_map_size");
    }
    if live.iter().any(|range| range.is_empty()) {
        return Err("invalid_live_range");
    }
    let here = 0u8;
    let stack = core::ptr::from_ref(&here).addr() as u64;
    for (i, row) in map.chunks_exact(stride).enumerate() {
        let span = descriptor(row).ok_or("invalid_map_descriptor")?;
        if span.usable
            && ((span.start..span.end).contains(&stack)
                || live
                    .iter()
                    .any(|range| span.start < range.end && range.start < span.end))
        {
            return Err("live_boot_memory");
        }
        for prior in map[..i * stride].chunks_exact(stride) {
            let other = descriptor(prior).ok_or("invalid_map_descriptor")?;
            if span.start < other.end && other.start < span.end {
                return Err("overlapping_map_descriptors");
            }
        }
    }
    // Clamp admitted RAM to each architecture's early identity-mapped ceiling
    // (0..3 GiB on x86_64 EarlyPageTables, 1..2 GiB on aarch64 EarlyArmTables),
    // covering all RAM on >= 1 GiB guests including memory above 512 MiB.
    let (base, floor, ceiling) = match ram {
        BootRam::X86 => (0, 1 << 20, 3 << 30),
        BootRam::ArmVirt => (1 << 30, 1 << 30, 2 << 30),
    };
    let usable = map.chunks_exact(stride).filter_map(|row| {
        let span = descriptor(row)?;
        let lo = span.start.max(floor);
        let hi = span.end.min(ceiling);
        (span.usable && hi > lo).then_some(lo..hi)
    });
    // On x86_64 a program linked at the fixed window runs in place of
    // Frame's own map of it, so only where nothing of Frame's is: the pool
    // lends its frames to nobody then. Elsewhere no fixed program runs.
    let fixed = LoadedWindow::FIXED.base;
    let hole = fixed..fixed + (LOADED_BLOCKS * LoadedWindow::BLOCK_BYTES) as u64;
    let carve = matches!(ram, BootRam::X86) && hole_unused(map, stride, hole, live, stack);
    pool.init_with_hole(base, usable, carve.then_some((fixed, LOADED_BLOCKS)))
}

/// Validate *all* owners, including reserved and out-of-window spans, returning
/// a newly initialized `BootFrames`.
pub fn free_frames(
    map: &[u8],
    stride: usize,
    ram: BootRam,
    live: &[core::ops::Range<u64>],
) -> Result<BootFrames, &'static str> {
    let pool = BootFrames::empty();
    free_frames_into(&pool, map, stride, ram, live)?;
    Ok(pool)
}

/// Pre-`ExitBootServices` UEFI memory-map summary for OQ-60 bare-metal readiness probes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemMapSummary {
    pub descs: usize,
    pub stride: usize,
    pub conv: usize,
    pub usable: usize,
    pub conv_attr_or: u64,
    pub low_usable_pages: u64,
    pub max_conv_end: u64,
    pub rsdp_type: Option<u32>,
}

/// Summarize a live UEFI memory map for OQ-60 diagnostics without mutating admission rules.
#[inline(never)]
pub fn summarize_map(map: &[u8], stride: usize, rsdp: u64) -> Option<MemMapSummary> {
    if stride < 40
        || !stride.is_multiple_of(8)
        || map.is_empty()
        || !map.len().is_multiple_of(stride)
    {
        return None;
    }
    const X86_FLOOR: u64 = 1 << 20;
    const X86_WINDOW_END: u64 = fos_frame_mm::WINDOW;
    let mut out = MemMapSummary {
        descs: map.len() / stride,
        stride,
        ..MemMapSummary::default()
    };
    for row in map.chunks_exact(stride) {
        let kind = u32::from_le_bytes(row.get(..4)?.try_into().ok()?);
        let start = u64::from_le_bytes(row.get(8..16)?.try_into().ok()?);
        let pages = u64::from_le_bytes(row.get(24..32)?.try_into().ok()?);
        let attr = u64::from_le_bytes(row.get(32..40)?.try_into().ok()?);
        let Some(end) = pages
            .checked_mul(PAGE)
            .and_then(|bytes| start.checked_add(bytes))
        else {
            continue;
        };
        if rsdp != 0 && start <= rsdp && rsdp < end {
            out.rsdp_type = Some(kind);
        }
        if kind == 7 {
            out.conv = out.conv.saturating_add(1);
            out.conv_attr_or |= attr;
            out.max_conv_end = out.max_conv_end.max(end);
            if pages > 0 && start.is_multiple_of(PAGE) && attr & 8 != 0 && attr & !0xf == 0 {
                out.usable = out.usable.saturating_add(1);
                let lo = start.max(X86_FLOOR);
                let hi = end.min(X86_WINDOW_END);
                if hi > lo {
                    out.low_usable_pages = out.low_usable_pages.saturating_add((hi - lo) / PAGE);
                }
            }
        }
    }
    Some(out)
}
