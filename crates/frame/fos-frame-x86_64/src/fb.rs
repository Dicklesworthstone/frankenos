//! Pure safe `#![no_std]` UEFI GOP linear framebuffer console (`x86_64` bare-metal bring-up).
//!
//! Zero `unsafe` code lives in this module:
//! - Strict descriptor validation (`FramebufferInfo::validate`) rejects zero/unaligned bases,
//!   overflowing spans, non-canonical 48-bit addresses, `PixelBltOnly` / non-32bpp modes,
//!   degenerate dimensions, invalid scanline strides, and buffers over `MAX_FB_BYTES`.
//! - Embedded 8x16 printable ASCII bitmap font (`0x20..=0x7E`, 1,520 bytes in `.rodata`, zero stack).
//! - Automatic integer HiDPI scaling (`2x` on panels >= 2000x1200 such as a 3000x2000 Surface Book,
//!   `1x` on standard displays like 800x600 OVMF/QEMU).
//! - Write-only pixel rendering through [`PixelSink`]: never reads back from uncached MMIO, so
//!   scrolling/wrapping cannot stall x2APIC timer bring-up on real hardware.
//! - Host unit tests and Miri verify every invariant through [`SliceSink`] before any real pixel
//!   is written on hardware or QEMU.

use crate::markers::MarkerBuf;
use crate::paging::{PAGE_SIZE_4K, is_canonical_48};
use core::fmt::Write as _;

/// Maximum admitted framebuffer window (128 MiB). Protects against corrupt firmware descriptors.
pub const MAX_FB_BYTES: u64 = 128 * 1024 * 1024;
/// Minimum display width/height in pixels for a usable text console.
pub const MIN_DIM: u32 = 64;
/// Maximum display width/height in pixels.
pub const MAX_DIM: u32 = 8192;
/// Maximum scanline stride in pixels.
pub const MAX_STRIDE: u32 = 16384;
/// Native glyph width in pixels before integer HiDPI scaling.
pub const GLYPH_W: u32 = 8;
/// Native glyph height in pixels before integer HiDPI scaling.
pub const GLYPH_H: u32 = 16;
/// Number of header banner rows preserved across wraparound.
pub const BANNER_ROWS: u32 = 2;

/// UEFI `EFI_GRAPHICS_PIXEL_FORMAT` raw discriminants (UEFI Spec §12.9).
pub const UEFI_PIXEL_RGBX_8888: u32 = 0;
pub const UEFI_PIXEL_BGRX_8888: u32 = 1;
pub const UEFI_PIXEL_BITMASK: u32 = 2;
pub const UEFI_PIXEL_BLT_ONLY: u32 = 3;

/// Validated 32-bit linear pixel encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    /// `EFI_GRAPHICS_PIXEL_FORMAT::PixelRedGreenBlueReserved8BitPerColor`.
    Rgbx8888,
    /// `EFI_GRAPHICS_PIXEL_FORMAT::PixelBlueGreenRedReserved8BitPerColor`.
    Bgrx8888,
    /// `EFI_GRAPHICS_PIXEL_FORMAT::PixelBitMask` with three disjoint 8-bit byte-aligned channels.
    Bitmask {
        red_shift: u8,
        green_shift: u8,
        blue_shift: u8,
    },
}

impl PixelFormat {
    /// Decode UEFI GOP `PixelFormat` + optional `EFI_PIXEL_BITMASK` fail-closed.
    /// Rejects `PixelBltOnly`, unknown discriminants, and non-8-bit or overlapping bitmasks.
    pub const fn from_uefi(
        raw_format: u32,
        red_mask: u32,
        green_mask: u32,
        blue_mask: u32,
    ) -> Result<Self, FbError> {
        match raw_format {
            UEFI_PIXEL_RGBX_8888 => Ok(Self::Rgbx8888),
            UEFI_PIXEL_BGRX_8888 => Ok(Self::Bgrx8888),
            UEFI_PIXEL_BITMASK => {
                let Some(rs) = byte_lane_shift(red_mask) else {
                    return Err(FbError::UnsupportedFormat);
                };
                let Some(gs) = byte_lane_shift(green_mask) else {
                    return Err(FbError::UnsupportedFormat);
                };
                let Some(bs) = byte_lane_shift(blue_mask) else {
                    return Err(FbError::UnsupportedFormat);
                };
                if rs == gs || rs == bs || gs == bs {
                    return Err(FbError::UnsupportedFormat);
                }
                Ok(Self::Bitmask {
                    red_shift: rs,
                    green_shift: gs,
                    blue_shift: bs,
                })
            }
            _ => Err(FbError::UnsupportedFormat),
        }
    }

    /// Decode UEFI GOP `PixelFormat` + `EFI_PIXEL_BITMASK` (including `ReservedMask`) fail-closed.
    /// Rejects `PixelBltOnly`, unknown discriminants, 24bpp modes (`reserved_mask == 0`), and
    /// non-8-bit or overlapping bitmasks.
    pub const fn from_uefi_with_reserved(
        raw_format: u32,
        red_mask: u32,
        green_mask: u32,
        blue_mask: u32,
        reserved_mask: u32,
    ) -> Result<Self, FbError> {
        if raw_format == UEFI_PIXEL_BITMASK {
            let expected_reserved = !(red_mask | green_mask | blue_mask);
            if byte_lane_shift(reserved_mask).is_none() || reserved_mask != expected_reserved {
                return Err(FbError::UnsupportedFormat);
            }
        }
        Self::from_uefi(raw_format, red_mask, green_mask, blue_mask)
    }

    /// Encode an `(r, g, b)` triple into a 32-bit little-endian framebuffer pixel.
    pub const fn encode_rgb(self, r: u8, g: u8, b: u8) -> u32 {
        match self {
            Self::Rgbx8888 => (r as u32) | ((g as u32) << 8) | ((b as u32) << 16),
            Self::Bgrx8888 => (b as u32) | ((g as u32) << 8) | ((r as u32) << 16),
            Self::Bitmask {
                red_shift,
                green_shift,
                blue_shift,
            } => {
                ((r as u32) << red_shift) | ((g as u32) << green_shift) | ((b as u32) << blue_shift)
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rgbx8888 => "rgbx",
            Self::Bgrx8888 => "bgrx",
            Self::Bitmask { .. } => "bitmask",
        }
    }
}

const fn byte_lane_shift(mask: u32) -> Option<u8> {
    match mask {
        0x0000_00FF => Some(0),
        0x0000_FF00 => Some(8),
        0x00FF_0000 => Some(16),
        0xFF00_0000 => Some(24),
        _ => None,
    }
}

/// Raw UEFI GOP framebuffer descriptor handed from `fos-boot` to `fos-frame-x86_64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramebufferInfo {
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    /// Pixels per scanline (`PixelsPerScanLine`).
    pub stride: u32,
    pub format: PixelFormat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FbError {
    ZeroBase,
    MisalignedBase,
    ZeroDimensions,
    InvalidStride,
    BufferTooSmall,
    ExceedsMaxSize,
    AddressOverflow,
    NonCanonical,
    UnsupportedFormat,
}

/// Checked framebuffer geometry ready for page-table verification and rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedFb {
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: PixelFormat,
    /// Integer HiDPI scale (`1` or `2`).
    pub scale: u32,
    /// Usable text columns.
    pub cols: u32,
    /// Usable text rows.
    pub rows: u32,
}

impl FramebufferInfo {
    /// Validate all arithmetic, alignment, bounds, and canonicality invariants fail-closed.
    pub const fn validate(self) -> Result<ValidatedFb, FbError> {
        if self.base == 0 {
            return Err(FbError::ZeroBase);
        }
        if !self.base.is_multiple_of(PAGE_SIZE_4K) {
            return Err(FbError::MisalignedBase);
        }
        if self.width < MIN_DIM
            || self.height < MIN_DIM
            || self.width > MAX_DIM
            || self.height > MAX_DIM
        {
            return Err(FbError::ZeroDimensions);
        }
        if self.stride < self.width || self.stride > MAX_STRIDE {
            return Err(FbError::InvalidStride);
        }
        let Some(pixels) = (self.stride as u64).checked_mul(self.height as u64) else {
            return Err(FbError::AddressOverflow);
        };
        let Some(required_bytes) = pixels.checked_mul(4) else {
            return Err(FbError::AddressOverflow);
        };
        if required_bytes == 0 || self.size < required_bytes {
            return Err(FbError::BufferTooSmall);
        }
        let Some(rounded) = self.size.checked_add(PAGE_SIZE_4K - 1) else {
            return Err(FbError::AddressOverflow);
        };
        let aligned_size = rounded & !(PAGE_SIZE_4K - 1);
        if aligned_size > MAX_FB_BYTES {
            return Err(FbError::ExceedsMaxSize);
        }
        let Some(end) = self.base.checked_add(aligned_size) else {
            return Err(FbError::AddressOverflow);
        };
        // UEFI physical GOP framebuffers must lie in the lower canonical half (bit 47..63 clear);
        // upper-half canonical virtual addresses are never valid physical addresses.
        const PHYS_LIMIT: u64 = 1u64 << 47;
        if self.base >= PHYS_LIMIT
            || end > PHYS_LIMIT
            || !is_canonical_48(self.base)
            || !is_canonical_48(end - 1)
        {
            return Err(FbError::NonCanonical);
        }
        // Automatically use 2x integer scaling on HiDPI panels (e.g., 3000x2000 Surface Book)
        // so 8x16 glyphs render crisply at 16x32 while standard displays stay 1x.
        let scale = if self.width >= 2000 && self.height >= 1200 {
            2
        } else {
            1
        };
        let cols = self.width / (GLYPH_W * scale);
        let rows = self.height / (GLYPH_H * scale);
        if cols < 8 || rows <= BANNER_ROWS {
            return Err(FbError::ZeroDimensions);
        }
        Ok(ValidatedFb {
            base: self.base,
            size: self.size,
            width: self.width,
            height: self.height,
            stride: self.stride,
            format: self.format,
            scale,
            cols,
            rows,
        })
    }
}

impl ValidatedFb {
    /// Exclusive physical end address of the framebuffer aperture.
    pub const fn end(self) -> u64 {
        self.base + self.size
    }

    /// Size rounded up to a 4 KiB page multiple (guaranteed `<= MAX_FB_BYTES` and non-overflowing
    /// with `self.base`), suitable for `BootFrames::excludes_boot_span` and page-table checks.
    pub const fn page_aligned_size(self) -> u64 {
        (self.size + (PAGE_SIZE_4K - 1)) & !(PAGE_SIZE_4K - 1)
    }

    /// Page-aligned exclusive end address of the framebuffer aperture.
    pub const fn aligned_end(self) -> u64 {
        self.base + self.page_aligned_size()
    }

    /// Checked byte offset for pixel `(x, y)`, returning `None` if out of bounds.
    pub const fn pixel_byte_offset(self, x: u32, y: u32) -> Option<usize> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let off = (y as u64 * self.stride as u64 + x as u64) * 4;
        if off + 4 > self.size {
            return None;
        }
        Some(off as usize)
    }
}

/// Write-only pixel sink implemented by host slice simulators and hardware MMIO.
pub trait PixelSink {
    /// Write one 32-bit encoded pixel at a 4-byte-aligned offset within `0..fb.size`.
    fn write_pixel(&mut self, byte_offset: usize, pixel: u32);

    /// Fill `count` contiguous pixels starting at `byte_offset`.
    fn fill_span(&mut self, byte_offset: usize, count: usize, pixel: u32) {
        for i in 0..count {
            self.write_pixel(byte_offset + i * 4, pixel);
        }
    }
}

/// Safe host/Miri framebuffer simulator backed by a `u32` slice.
pub struct SliceSink<'a> {
    pub pixels: &'a mut [u32],
    pub writes: usize,
}

impl<'a> SliceSink<'a> {
    pub fn new(pixels: &'a mut [u32]) -> Self {
        Self { pixels, writes: 0 }
    }
}

impl PixelSink for SliceSink<'_> {
    fn write_pixel(&mut self, byte_offset: usize, pixel: u32) {
        debug_assert!(byte_offset.is_multiple_of(4));
        let idx = byte_offset / 4;
        if let Some(slot) = self.pixels.get_mut(idx) {
            *slot = pixel;
            self.writes = self.writes.saturating_add(1);
        }
    }
}

/// Semantic text palette on a dark slate-navy background (`#0B1220`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Palette {
    bg: u32,
    fg: u32,
    banner_bg: u32,
    banner_fg: u32,
    ok: u32,
    fail: u32,
    accent: u32,
}

impl Palette {
    const fn for_format(fmt: PixelFormat) -> Self {
        Self {
            bg: fmt.encode_rgb(0x0B, 0x12, 0x20),
            fg: fmt.encode_rgb(0xE6, 0xED, 0xF3),
            banner_bg: fmt.encode_rgb(0x16, 0x26, 0x3D),
            banner_fg: fmt.encode_rgb(0x79, 0xC0, 0xFF),
            ok: fmt.encode_rgb(0x3F, 0xB9, 0x50),
            fail: fmt.encode_rgb(0xF8, 0x51, 0x49),
            accent: fmt.encode_rgb(0xD2, 0xA8, 0xFF),
        }
    }
}

/// Write-only GOP text console state (fits in ~64 bytes, zero heap, zero MMIO reads).
#[derive(Clone, Copy, Debug)]
pub struct FbConsole {
    fb: ValidatedFb,
    palette: Palette,
    col: u32,
    row: u32,
    lines_drawn: u32,
    wraps: u32,
}

impl FbConsole {
    /// Initialize console, clear framebuffer to background, and render a 2-line header banner.
    #[inline(never)]
    pub fn init(fb: ValidatedFb, sink: &mut impl PixelSink) -> Self {
        let palette = Palette::for_format(fb.format);
        let con = Self {
            fb,
            palette,
            col: 0,
            row: BANNER_ROWS,
            lines_drawn: 0,
            wraps: 0,
        };
        con.clear_all(sink);
        con.draw_banner(sink);
        con
    }

    pub const fn geometry(&self) -> ValidatedFb {
        self.fb
    }

    pub const fn cursor(&self) -> (u32, u32) {
        (self.col, self.row)
    }

    pub const fn lines_drawn(&self) -> u32 {
        self.lines_drawn
    }

    pub const fn wraps(&self) -> u32 {
        self.wraps
    }

    fn clear_all(&self, sink: &mut impl PixelSink) {
        for y in 0..self.fb.height {
            if let Some(off) = self.fb.pixel_byte_offset(0, y) {
                sink.fill_span(off, self.fb.width as usize, self.palette.bg);
            }
        }
    }

    fn clear_text_row(&self, row: u32, bg: u32, sink: &mut impl PixelSink) {
        if row >= self.fb.rows {
            return;
        }
        let cell_h = GLYPH_H * self.fb.scale;
        let y0 = row * cell_h;
        for dy in 0..cell_h {
            if let Some(off) = self.fb.pixel_byte_offset(0, y0 + dy) {
                sink.fill_span(off, self.fb.width as usize, bg);
            }
        }
    }

    #[inline(never)]
    fn draw_banner(&self, sink: &mut impl PixelSink) {
        for r in 0..BANNER_ROWS {
            self.clear_text_row(r, self.palette.banner_bg, sink);
        }
        {
            let mut line = MarkerBuf::<128>::sized();
            line.add(format_args!(
                "FrankenOS x86_64 Native Bring-Up | UEFI GOP {}x{} ({}x, {})",
                self.fb.width,
                self.fb.height,
                self.fb.scale,
                self.fb.format.as_str()
            ));
            self.draw_row_text(
                0,
                line.as_str(),
                self.palette.banner_fg,
                self.palette.banner_bg,
                sink,
            );
        }
        {
            let mut line = MarkerBuf::<128>::sized();
            line.add(format_args!(
                "fb=0x{:x}..0x{:x} stride={} grid={}x{} (write-only console)",
                self.fb.base,
                self.fb.end(),
                self.fb.stride,
                self.fb.cols,
                self.fb.rows
            ));
            self.draw_row_text(
                1,
                line.as_str(),
                self.palette.fg,
                self.palette.banner_bg,
                sink,
            );
        }
    }

    fn draw_row_text(&self, row: u32, s: &str, fg: u32, bg: u32, sink: &mut impl PixelSink) {
        for (col, b) in s.bytes().take(self.fb.cols as usize).enumerate() {
            self.draw_glyph(col as u32, row, b, fg, bg, sink);
        }
    }

    fn draw_glyph(
        &self,
        col: u32,
        row: u32,
        byte: u8,
        fg: u32,
        bg: u32,
        sink: &mut impl PixelSink,
    ) {
        if col >= self.fb.cols || row >= self.fb.rows {
            return;
        }
        let bitmap = glyph_bitmap(byte);
        let scale = self.fb.scale;
        let x0 = col * GLYPH_W * scale;
        let y0 = row * GLYPH_H * scale;
        for (gy, &bits) in bitmap.iter().enumerate() {
            let py_base = y0 + (gy as u32) * scale;
            for sy in 0..scale {
                let y = py_base + sy;
                let Some(row_off) = self.fb.pixel_byte_offset(x0, y) else {
                    continue;
                };
                for gx in 0..GLYPH_W {
                    let on = (bits & (0x80 >> gx)) != 0;
                    let color = if on { fg } else { bg };
                    let px_off = row_off + ((gx * scale) as usize) * 4;
                    if scale == 1 {
                        sink.write_pixel(px_off, color);
                    } else {
                        sink.fill_span(px_off, scale as usize, color);
                    }
                }
            }
        }
    }

    fn advance_line(&mut self, sink: &mut impl PixelSink) {
        self.col = 0;
        self.row = self.row.saturating_add(1);
        self.lines_drawn = self.lines_drawn.saturating_add(1);
        if self.row >= self.fb.rows {
            self.row = BANNER_ROWS;
            self.wraps = self.wraps.saturating_add(1);
        }
        // Clear the incoming row and the following separator row (write-only, zero MMIO reads)
        // so wrapped output is always visually separated from older lines below it.
        self.clear_text_row(self.row, self.palette.bg, sink);
        if self.wraps > 0 {
            let next_row = if self.row.saturating_add(1) >= self.fb.rows {
                BANNER_ROWS
            } else {
                self.row.saturating_add(1)
            };
            if next_row != self.row {
                self.clear_text_row(next_row, self.palette.bg, sink);
            }
        }
    }

    fn pick_color(&self, raw: &[u8]) -> u32 {
        let trimmed = trim_line_end(raw);
        if bytes_ends_with(trimmed, b" fail")
            || (bytes_contains(trimmed, b"reason=") && bytes_contains(trimmed, b"fail"))
        {
            self.palette.fail
        } else if bytes_ends_with(trimmed, b" ok") {
            self.palette.ok
        } else if bytes_starts_with(trimmed, b"FOS_BOOT:")
            || bytes_starts_with(trimmed, b"FOS_PCI:")
        {
            self.palette.accent
        } else {
            self.palette.fg
        }
    }

    /// Write a UTF-8/ASCII string (one or more `FOS_BOOT:` / `FOS_PCI:` lines) to the console.
    /// Strictly panic-free (pure byte iteration via `split_at_checked` / `split_last`) so
    /// `#[panic_handler]` can emit to `com1_write_str` without introducing a call-graph cycle.
    #[inline(never)]
    pub fn write_str(&mut self, s: &str, sink: &mut impl PixelSink) {
        let mut rest = s.as_bytes();
        while !rest.is_empty() {
            let mut split = 0usize;
            for &b in rest {
                split = split.saturating_add(1);
                if b == b'\n' {
                    break;
                }
            }
            let Some((chunk, tail)) = rest.split_at_checked(split) else {
                break;
            };
            rest = tail;
            let fg = self.pick_color(chunk);
            let bg = self.palette.bg;
            for &b in chunk {
                match b {
                    b'\r' => {
                        self.col = 0;
                    }
                    b'\n' => {
                        self.advance_line(sink);
                    }
                    b'\t' => {
                        let next = self.col.saturating_add(4) & !3;
                        while self.col < next && self.col < self.fb.cols {
                            self.draw_glyph(self.col, self.row, b' ', fg, bg, sink);
                            self.col = self.col.saturating_add(1);
                        }
                        if self.col >= self.fb.cols {
                            self.advance_line(sink);
                        }
                    }
                    ch => {
                        if self.col >= self.fb.cols {
                            self.advance_line(sink);
                        }
                        self.draw_glyph(self.col, self.row, ch, fg, bg, sink);
                        self.col = self.col.saturating_add(1);
                    }
                }
            }
        }
    }

    /// Render a terminal halt notice on the framebuffer only (never emitted to COM1 serial).
    #[inline(never)]
    pub fn write_halt_notice(&mut self, ok: bool, sink: &mut impl PixelSink) {
        if self.col != 0 {
            self.advance_line(sink);
        }
        let msg = if ok {
            "=== FrankenOS x86_64 bring-up COMPLETE (ready) - CPU halted; power cycle to reboot ===\n"
        } else {
            "=== FrankenOS x86_64 bring-up HALTED (fail) - inspect line above; power cycle to reboot ===\n"
        };
        let fg = if ok {
            self.palette.ok
        } else {
            self.palette.fail
        };
        for &b in msg.as_bytes() {
            if b == b'\n' {
                self.advance_line(sink);
            } else {
                if self.col >= self.fb.cols {
                    self.advance_line(sink);
                }
                self.draw_glyph(self.col, self.row, b, fg, self.palette.bg, sink);
                self.col = self.col.saturating_add(1);
            }
        }
    }
}

fn trim_line_end(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b'\r' || last == b'\n' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn bytes_starts_with(haystack: &[u8], prefix: &[u8]) -> bool {
    let Some((head, _)) = haystack.split_at_checked(prefix.len()) else {
        return false;
    };
    head == prefix
}

fn bytes_ends_with(haystack: &[u8], suffix: &[u8]) -> bool {
    let Some(start) = haystack.len().checked_sub(suffix.len()) else {
        return false;
    };
    let Some((_, tail)) = haystack.split_at_checked(start) else {
        return false;
    };
    tail == suffix
}

fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let Some(max_start) = haystack.len().checked_sub(needle.len()) else {
        return false;
    };
    let mut i = 0usize;
    while i <= max_start {
        if let Some((_, rest)) = haystack.split_at_checked(i)
            && bytes_starts_with(rest, needle)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Format an OQ-60 firmware probe line describing UEFI GOP availability and geometry.
#[inline(never)]
pub fn format_gop_oq60(fb: Option<FramebufferInfo>, out: &mut MarkerBuf) -> core::fmt::Result {
    match fb {
        Some(info) => {
            let valid = u8::from(info.validate().is_ok());
            writeln!(
                out,
                "FOS_OQ60:gop present=1 valid={} base=0x{:x} size=0x{:x} width={} height={} stride={} fmt={}",
                valid,
                info.base,
                info.size,
                info.width,
                info.height,
                info.stride,
                info.format.as_str()
            )
        }
        None => writeln!(out, "FOS_OQ60:gop present=0"),
    }
}

/// Format an OQ-60 firmware probe line describing x86_64 CPUID features and physical width.
#[inline(never)]
pub fn format_cpu_oq60(
    features: crate::cpuid::X86Features,
    phys_bits: u32,
    out: &mut MarkerBuf,
) -> core::fmt::Result {
    let req_ok = u8::from(features.check_required().is_ok());
    writeln!(
        out,
        "FOS_OQ60:cpu req_ok={} lm={} nx={} smep={} smap={} x2apic={} rdrand={} rdseed={} tsc_deadline={} invtsc={} phys_bits={}",
        req_ok,
        u8::from(features.long_mode),
        u8::from(features.nx),
        u8::from(features.smep),
        u8::from(features.smap),
        u8::from(features.x2apic),
        u8::from(features.rdrand),
        u8::from(features.rdseed),
        u8::from(features.tsc_deadline),
        u8::from(features.invtsc),
        phys_bits,
    )
}

/// Look up an 8x16 bitmap for printable ASCII (`0x20..=0x7E`), falling back to `?`.
pub const fn glyph_bitmap(byte: u8) -> &'static [u8; 16] {
    if byte >= 0x20 && byte <= 0x7E {
        &FONT_8X16[(byte - 0x20) as usize]
    } else {
        &FONT_8X16[(b'?' - 0x20) as usize]
    }
}

/// Self-contained host/Miri verification suite invoked from frozen tests in `tests/frm02.rs`.
pub fn verify_simulator_contracts() -> Result<(), &'static str> {
    // 1. PixelFormat decoding & fail-closed controls.
    if PixelFormat::from_uefi(UEFI_PIXEL_RGBX_8888, 0, 0, 0) != Ok(PixelFormat::Rgbx8888) {
        return Err("rgbx_decode");
    }
    if PixelFormat::from_uefi(UEFI_PIXEL_BGRX_8888, 0, 0, 0) != Ok(PixelFormat::Bgrx8888) {
        return Err("bgrx_decode");
    }
    if PixelFormat::from_uefi(UEFI_PIXEL_BLT_ONLY, 0, 0, 0) != Err(FbError::UnsupportedFormat) {
        return Err("blt_only_accepted");
    }
    if PixelFormat::from_uefi(99, 0, 0, 0) != Err(FbError::UnsupportedFormat) {
        return Err("unknown_fmt_accepted");
    }
    // Overlapping or non-8-bit bitmasks must fail closed.
    if PixelFormat::from_uefi(UEFI_PIXEL_BITMASK, 0xFF, 0xFF, 0xFF00)
        != Err(FbError::UnsupportedFormat)
    {
        return Err("overlapping_bitmask_accepted");
    }
    if PixelFormat::from_uefi(UEFI_PIXEL_BITMASK, 0xF800, 0x07E0, 0x001F)
        != Err(FbError::UnsupportedFormat)
    {
        return Err("rgb565_bitmask_accepted");
    }
    let bm = PixelFormat::from_uefi(UEFI_PIXEL_BITMASK, 0x00FF_0000, 0x0000_FF00, 0x0000_00FF)
        .map_err(|_| "valid_bitmask_rejected")?;
    if bm.encode_rgb(0x12, 0x34, 0x56) != 0x0012_3456 {
        return Err("bitmask_encode");
    }
    if PixelFormat::Rgbx8888.encode_rgb(0x12, 0x34, 0x56) != 0x0056_3412 {
        return Err("rgbx_encode");
    }
    if PixelFormat::Bgrx8888.encode_rgb(0x12, 0x34, 0x56) != 0x0012_3456 {
        return Err("bgrx_encode");
    }

    // 2. FramebufferInfo validation: Surface Book 3000x2000 HiDPI (2x) + standard 800x600 (1x).
    let surface = FramebufferInfo {
        base: 0xC000_0000,
        size: 3008 * 2000 * 4,
        width: 3000,
        height: 2000,
        stride: 3008,
        format: PixelFormat::Bgrx8888,
    }
    .validate()
    .map_err(|_| "surface_valid")?;
    if surface.scale != 2 || surface.cols != 187 || surface.rows != 62 {
        return Err("surface_scale_grid");
    }

    let std_fb = FramebufferInfo {
        base: 0x8000_0000,
        size: 800 * 600 * 4,
        width: 800,
        height: 600,
        stride: 800,
        format: PixelFormat::Bgrx8888,
    }
    .validate()
    .map_err(|_| "std_valid")?;
    if std_fb.scale != 1
        || std_fb.cols != 100
        || std_fb.rows != 37
        || !std_fb.page_aligned_size().is_multiple_of(PAGE_SIZE_4K)
        || std_fb.page_aligned_size() != 1_921_024
    {
        return Err("std_scale_grid");
    }

    // 3. Negative fault controls on FramebufferInfo::validate.
    let bad_cases = [
        (
            FramebufferInfo {
                base: 0,
                size: 800 * 600 * 4,
                width: 800,
                height: 600,
                stride: 800,
                format: PixelFormat::Bgrx8888,
            },
            FbError::ZeroBase,
        ),
        (
            FramebufferInfo {
                base: 0x8000_0004,
                size: 800 * 600 * 4,
                width: 800,
                height: 600,
                stride: 800,
                format: PixelFormat::Bgrx8888,
            },
            FbError::MisalignedBase,
        ),
        (
            FramebufferInfo {
                base: 0x8000_0000,
                size: 800 * 600 * 4,
                width: 800,
                height: 600,
                stride: 799,
                format: PixelFormat::Bgrx8888,
            },
            FbError::InvalidStride,
        ),
        (
            FramebufferInfo {
                base: 0x8000_0000,
                size: 800 * 600 * 4 - 4,
                width: 800,
                height: 600,
                stride: 800,
                format: PixelFormat::Bgrx8888,
            },
            FbError::BufferTooSmall,
        ),
        (
            FramebufferInfo {
                base: 0x8000_0000,
                size: MAX_FB_BYTES + 4096,
                width: 800,
                height: 600,
                stride: 800,
                format: PixelFormat::Bgrx8888,
            },
            FbError::ExceedsMaxSize,
        ),
        (
            FramebufferInfo {
                base: 0x0000_8000_0000_0000,
                size: 800 * 600 * 4,
                width: 800,
                height: 600,
                stride: 800,
                format: PixelFormat::Bgrx8888,
            },
            FbError::NonCanonical,
        ),
        (
            FramebufferInfo {
                base: u64::MAX - 4095,
                size: 800 * 600 * 4,
                width: 800,
                height: 600,
                stride: 800,
                format: PixelFormat::Bgrx8888,
            },
            FbError::AddressOverflow,
        ),
    ];
    for (info, want) in bad_cases {
        if info.validate() != Err(want) {
            return Err("bad_fb_case");
        }
    }

    // 4. End-to-end simulated rendering on a 128x80 (16x5 cells, stride=132) buffer!
    let sim_info = FramebufferInfo {
        base: 0xC000_0000,
        size: 132 * 80 * 4,
        width: 128,
        height: 80,
        stride: 132,
        format: PixelFormat::Bgrx8888,
    };
    let sim_fb = sim_info.validate().map_err(|_| "sim_fb_valid")?;
    if sim_fb.cols != 16 || sim_fb.rows != 5 {
        return Err("sim_fb_grid");
    }
    let mut backing = [0xDEAD_BEEFu32; 132 * 80];
    let mut sink = SliceSink::new(&mut backing);
    let mut con = FbConsole::init(sim_fb, &mut sink);
    if con.cursor() != (0, BANNER_ROWS) {
        return Err("init_cursor");
    }
    // Stride padding columns (128..132) must remain completely untouched!
    for y in 0..80 {
        for x in 128..132 {
            if sink.pixels[y * 132 + x] != 0xDEAD_BEEF {
                return Err("stride_padding_clobbered");
            }
        }
    }
    // Write ok, fail, wrapped, and halt lines to exercise colors + wraparound.
    con.write_str("FOS_BOOT:mmu ok\n", &mut sink);
    con.write_str("FOS_BOOT:x fail\n", &mut sink);
    con.write_str("line3\nline4\nline5\n", &mut sink);
    con.write_halt_notice(true, &mut sink);
    if con.wraps() == 0 || con.lines_drawn() < 5 {
        return Err("wrap_count");
    }
    let pal = Palette::for_format(PixelFormat::Bgrx8888);
    let has_banner = sink.pixels[..132 * 16].contains(&pal.banner_fg);
    let has_ok = sink.pixels[132 * 32..].contains(&pal.ok);
    if !has_banner || !has_ok {
        return Err("missing_rendered_colors");
    }
    // Banner row 0 must survive wraparound intact!
    if !sink.pixels[..132 * 16].contains(&pal.banner_bg) {
        return Err("banner_clobbered_by_wrap");
    }

    // 5. OQ-60 GOP marker formatting.
    let mut oq = MarkerBuf::new();
    format_gop_oq60(Some(sim_info), &mut oq).map_err(|_| "oq60_some")?;
    if !oq
        .as_str()
        .contains("FOS_OQ60:gop present=1 valid=1 base=0xc0000000")
    {
        return Err("oq60_some_text");
    }
    let mut oq0 = MarkerBuf::new();
    format_gop_oq60(None, &mut oq0).map_err(|_| "oq60_none")?;
    if oq0.as_str() != "FOS_OQ60:gop present=0\n" {
        return Err("oq60_none_text");
    }

    // 6. OQ-60 CPUID feature probe formatting (required pass + fail-closed missing SMAP).
    let full_cpu = crate::cpuid::X86Features {
        long_mode: true,
        nx: true,
        smep: true,
        smap: true,
        x2apic: true,
        tsc_deadline: true,
        rdrand: true,
        rdseed: true,
        umip: false,
        invtsc: true,
        pcid: true,
    };
    let mut cpu_ok = MarkerBuf::new();
    format_cpu_oq60(full_cpu, 39, &mut cpu_ok).map_err(|_| "oq60_cpu_ok")?;
    if cpu_ok.as_str()
        != "FOS_OQ60:cpu req_ok=1 lm=1 nx=1 smep=1 smap=1 x2apic=1 rdrand=1 rdseed=1 tsc_deadline=1 invtsc=1 phys_bits=39\n"
    {
        return Err("oq60_cpu_ok_text");
    }
    let mut cpu_bad = MarkerBuf::new();
    let missing_smap = crate::cpuid::X86Features {
        smap: false,
        ..full_cpu
    };
    format_cpu_oq60(missing_smap, 36, &mut cpu_bad).map_err(|_| "oq60_cpu_bad")?;
    if !cpu_bad
        .as_str()
        .starts_with("FOS_OQ60:cpu req_ok=0 lm=1 nx=1 smep=1 smap=0 ")
    {
        return Err("oq60_cpu_bad_text");
    }
    Ok(())
}

/// Crisp 8x16 monospace bitmap font for printable ASCII `0x20..=0x7E` (95 glyphs, 1,520 bytes).
/// Bit 7 (0x80) is the leftmost pixel of each 8-pixel scanline.
#[rustfmt::skip]
const FONT_8X16: [[u8; 16]; 95] = [
    // 0x20 ' '
    [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
    // 0x21 '!'
    [0x00,0x00,0x18,0x3C,0x3C,0x3C,0x18,0x18,0x18,0x00,0x18,0x18,0x00,0x00,0x00,0x00],
    // 0x22 '"'
    [0x00,0x66,0x66,0x66,0x24,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
    // 0x23 '#'
    [0x00,0x00,0x00,0x6C,0x6C,0xFE,0x6C,0x6C,0x6C,0xFE,0x6C,0x6C,0x00,0x00,0x00,0x00],
    // 0x24 '$'
    [0x18,0x18,0x7C,0xC6,0xC2,0xC0,0x7C,0x06,0x06,0x86,0xC6,0x7C,0x18,0x18,0x00,0x00],
    // 0x25 '%'
    [0x00,0x00,0x00,0x00,0xC2,0xC6,0x0C,0x18,0x30,0x60,0xC6,0x86,0x00,0x00,0x00,0x00],
    // 0x26 '&'
    [0x00,0x00,0x38,0x6C,0x6C,0x38,0x76,0xDC,0xCC,0xCC,0xCC,0x76,0x00,0x00,0x00,0x00],
    // 0x27 '\''
    [0x00,0x30,0x30,0x30,0x60,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
    // 0x28 '('
    [0x00,0x00,0x0C,0x18,0x30,0x30,0x30,0x30,0x30,0x30,0x18,0x0C,0x00,0x00,0x00,0x00],
    // 0x29 ')'
    [0x00,0x00,0x30,0x18,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x18,0x30,0x00,0x00,0x00,0x00],
    // 0x2A '*'
    [0x00,0x00,0x00,0x00,0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00,0x00,0x00,0x00,0x00],
    // 0x2B '+'
    [0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x7E,0x18,0x18,0x00,0x00,0x00,0x00,0x00,0x00],
    // 0x2C ','
    [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x18,0x30,0x00,0x00,0x00],
    // 0x2D '-'
    [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFE,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
    // 0x2E '.'
    [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00,0x00,0x00,0x00],
    // 0x2F '/'
    [0x00,0x00,0x00,0x00,0x02,0x06,0x0C,0x18,0x30,0x60,0xC0,0x80,0x00,0x00,0x00,0x00],
    // 0x30 '0'
    [0x00,0x00,0x7C,0xC6,0xC6,0xCE,0xDE,0xF6,0xE6,0xC6,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x31 '1'
    [0x00,0x00,0x18,0x38,0x78,0x18,0x18,0x18,0x18,0x18,0x18,0x7E,0x00,0x00,0x00,0x00],
    // 0x32 '2'
    [0x00,0x00,0x7C,0xC6,0x06,0x0C,0x18,0x30,0x60,0xC0,0xC6,0xFE,0x00,0x00,0x00,0x00],
    // 0x33 '3'
    [0x00,0x00,0x7C,0xC6,0x06,0x06,0x3C,0x06,0x06,0x06,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x34 '4'
    [0x00,0x00,0x0C,0x1C,0x3C,0x6C,0xCC,0xFE,0x0C,0x0C,0x0C,0x1E,0x00,0x00,0x00,0x00],
    // 0x35 '5'
    [0x00,0x00,0xFE,0xC0,0xC0,0xC0,0xFC,0x06,0x06,0x06,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x36 '6'
    [0x00,0x00,0x38,0x60,0xC0,0xC0,0xFC,0xC6,0xC6,0xC6,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x37 '7'
    [0x00,0x00,0xFE,0xC6,0x06,0x06,0x0C,0x18,0x30,0x30,0x30,0x30,0x00,0x00,0x00,0x00],
    // 0x38 '8'
    [0x00,0x00,0x7C,0xC6,0xC6,0xC6,0x7C,0xC6,0xC6,0xC6,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x39 '9'
    [0x00,0x00,0x7C,0xC6,0xC6,0xC6,0x7E,0x06,0x06,0x06,0x0C,0x78,0x00,0x00,0x00,0x00],
    // 0x3A ':'
    [0x00,0x00,0x00,0x00,0x18,0x18,0x00,0x00,0x00,0x18,0x18,0x00,0x00,0x00,0x00,0x00],
    // 0x3B ';'
    [0x00,0x00,0x00,0x00,0x18,0x18,0x00,0x00,0x00,0x18,0x18,0x30,0x00,0x00,0x00,0x00],
    // 0x3C '<'
    [0x00,0x00,0x00,0x06,0x0C,0x18,0x30,0x60,0x30,0x18,0x0C,0x06,0x00,0x00,0x00,0x00],
    // 0x3D '='
    [0x00,0x00,0x00,0x00,0x00,0x7E,0x00,0x00,0x7E,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
    // 0x3E '>'
    [0x00,0x00,0x00,0x60,0x30,0x18,0x0C,0x06,0x0C,0x18,0x30,0x60,0x00,0x00,0x00,0x00],
    // 0x3F '?'
    [0x00,0x00,0x7C,0xC6,0xC6,0x0C,0x18,0x18,0x18,0x00,0x18,0x18,0x00,0x00,0x00,0x00],
    // 0x40 '@'
    [0x00,0x00,0x00,0x7C,0xC6,0xC6,0xDE,0xDE,0xDE,0xDC,0xC0,0x7C,0x00,0x00,0x00,0x00],
    // 0x41 'A'
    [0x00,0x00,0x10,0x38,0x6C,0xC6,0xC6,0xFE,0xC6,0xC6,0xC6,0xC6,0x00,0x00,0x00,0x00],
    // 0x42 'B'
    [0x00,0x00,0xFC,0x66,0x66,0x66,0x7C,0x66,0x66,0x66,0x66,0xFC,0x00,0x00,0x00,0x00],
    // 0x43 'C'
    [0x00,0x00,0x3C,0x66,0xC2,0xC0,0xC0,0xC0,0xC0,0xC2,0x66,0x3C,0x00,0x00,0x00,0x00],
    // 0x44 'D'
    [0x00,0x00,0xF8,0x6C,0x66,0x66,0x66,0x66,0x66,0x66,0x6C,0xF8,0x00,0x00,0x00,0x00],
    // 0x45 'E'
    [0x00,0x00,0xFE,0x66,0x62,0x68,0x78,0x68,0x60,0x62,0x66,0xFE,0x00,0x00,0x00,0x00],
    // 0x46 'F'
    [0x00,0x00,0xFE,0x66,0x62,0x68,0x78,0x68,0x60,0x60,0x60,0xF0,0x00,0x00,0x00,0x00],
    // 0x47 'G'
    [0x00,0x00,0x3C,0x66,0xC2,0xC0,0xC0,0xDE,0xC6,0xC6,0x66,0x3A,0x00,0x00,0x00,0x00],
    // 0x48 'H'
    [0x00,0x00,0xC6,0xC6,0xC6,0xC6,0xFE,0xC6,0xC6,0xC6,0xC6,0xC6,0x00,0x00,0x00,0x00],
    // 0x49 'I'
    [0x00,0x00,0x3C,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x3C,0x00,0x00,0x00,0x00],
    // 0x4A 'J'
    [0x00,0x00,0x1E,0x0C,0x0C,0x0C,0x0C,0x0C,0xCC,0xCC,0xCC,0x78,0x00,0x00,0x00,0x00],
    // 0x4B 'K'
    [0x00,0x00,0xE6,0x66,0x66,0x6C,0x78,0x78,0x6C,0x66,0x66,0xE6,0x00,0x00,0x00,0x00],
    // 0x4C 'L'
    [0x00,0x00,0xF0,0x60,0x60,0x60,0x60,0x60,0x60,0x62,0x66,0xFE,0x00,0x00,0x00,0x00],
    // 0x4D 'M'
    [0x00,0x00,0xC6,0xEE,0xFE,0xFE,0xD6,0xC6,0xC6,0xC6,0xC6,0xC6,0x00,0x00,0x00,0x00],
    // 0x4E 'N'
    [0x00,0x00,0xC6,0xE6,0xF6,0xFE,0xDE,0xCE,0xC6,0xC6,0xC6,0xC6,0x00,0x00,0x00,0x00],
    // 0x4F 'O'
    [0x00,0x00,0x7C,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x50 'P'
    [0x00,0x00,0xFC,0x66,0x66,0x66,0x7C,0x60,0x60,0x60,0x60,0xF0,0x00,0x00,0x00,0x00],
    // 0x51 'Q'
    [0x00,0x00,0x7C,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0xD6,0xDE,0x7C,0x0E,0x00,0x00,0x00],
    // 0x52 'R'
    [0x00,0x00,0xFC,0x66,0x66,0x66,0x7C,0x6C,0x66,0x66,0x66,0xE6,0x00,0x00,0x00,0x00],
    // 0x53 'S'
    [0x00,0x00,0x7C,0xC6,0xC6,0x60,0x38,0x0C,0x06,0xC6,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x54 'T'
    [0x00,0x00,0x7E,0x7E,0x5A,0x18,0x18,0x18,0x18,0x18,0x18,0x3C,0x00,0x00,0x00,0x00],
    // 0x55 'U'
    [0x00,0x00,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x56 'V'
    [0x00,0x00,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0x6C,0x38,0x10,0x00,0x00,0x00,0x00],
    // 0x57 'W'
    [0x00,0x00,0xC6,0xC6,0xC6,0xC6,0xD6,0xD6,0xD6,0xFE,0xEE,0x6C,0x00,0x00,0x00,0x00],
    // 0x58 'X'
    [0x00,0x00,0xC6,0xC6,0x6C,0x7C,0x38,0x38,0x7C,0x6C,0xC6,0xC6,0x00,0x00,0x00,0x00],
    // 0x59 'Y'
    [0x00,0x00,0x66,0x66,0x66,0x66,0x3C,0x18,0x18,0x18,0x18,0x3C,0x00,0x00,0x00,0x00],
    // 0x5A 'Z'
    [0x00,0x00,0xFE,0xC6,0x86,0x0C,0x18,0x30,0x60,0xC2,0xC6,0xFE,0x00,0x00,0x00,0x00],
    // 0x5B '['
    [0x00,0x00,0x3C,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x3C,0x00,0x00,0x00,0x00],
    // 0x5C '\\'
    [0x00,0x00,0x00,0x80,0xC0,0xE0,0x70,0x38,0x1C,0x0E,0x06,0x02,0x00,0x00,0x00,0x00],
    // 0x5D ']'
    [0x00,0x00,0x3C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x3C,0x00,0x00,0x00,0x00],
    // 0x5E '^'
    [0x10,0x38,0x6C,0xC6,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
    // 0x5F '_'
    [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0x00,0x00],
    // 0x60 '`'
    [0x30,0x30,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
    // 0x61 'a'
    [0x00,0x00,0x00,0x00,0x00,0x78,0x0C,0x7C,0xCC,0xCC,0xCC,0x76,0x00,0x00,0x00,0x00],
    // 0x62 'b'
    [0x00,0x00,0xE0,0x60,0x60,0x78,0x6C,0x66,0x66,0x66,0x66,0x7C,0x00,0x00,0x00,0x00],
    // 0x63 'c'
    [0x00,0x00,0x00,0x00,0x00,0x7C,0xC6,0xC0,0xC0,0xC0,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x64 'd'
    [0x00,0x00,0x1C,0x0C,0x0C,0x3C,0x6C,0xCC,0xCC,0xCC,0xCC,0x76,0x00,0x00,0x00,0x00],
    // 0x65 'e'
    [0x00,0x00,0x00,0x00,0x00,0x7C,0xC6,0xFE,0xC0,0xC0,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x66 'f'
    [0x00,0x00,0x38,0x6C,0x64,0x60,0xF0,0x60,0x60,0x60,0x60,0xF0,0x00,0x00,0x00,0x00],
    // 0x67 'g'
    [0x00,0x00,0x00,0x00,0x00,0x76,0xCC,0xCC,0xCC,0xCC,0xCC,0x7C,0x0C,0xCC,0x78,0x00],
    // 0x68 'h'
    [0x00,0x00,0xE0,0x60,0x60,0x6C,0x76,0x66,0x66,0x66,0x66,0xE6,0x00,0x00,0x00,0x00],
    // 0x69 'i'
    [0x00,0x00,0x18,0x18,0x00,0x38,0x18,0x18,0x18,0x18,0x18,0x3C,0x00,0x00,0x00,0x00],
    // 0x6A 'j'
    [0x00,0x00,0x06,0x06,0x00,0x0E,0x06,0x06,0x06,0x06,0x06,0x06,0x66,0x66,0x3C,0x00],
    // 0x6B 'k'
    [0x00,0x00,0xE0,0x60,0x60,0x66,0x6C,0x78,0x78,0x6C,0x66,0xE6,0x00,0x00,0x00,0x00],
    // 0x6C 'l'
    [0x00,0x00,0x38,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x3C,0x00,0x00,0x00,0x00],
    // 0x6D 'm'
    [0x00,0x00,0x00,0x00,0x00,0xEC,0xFE,0xD6,0xD6,0xD6,0xD6,0xC6,0x00,0x00,0x00,0x00],
    // 0x6E 'n'
    [0x00,0x00,0x00,0x00,0x00,0xDC,0x66,0x66,0x66,0x66,0x66,0x66,0x00,0x00,0x00,0x00],
    // 0x6F 'o'
    [0x00,0x00,0x00,0x00,0x00,0x7C,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x70 'p'
    [0x00,0x00,0x00,0x00,0x00,0xDC,0x66,0x66,0x66,0x66,0x66,0x7C,0x60,0x60,0xF0,0x00],
    // 0x71 'q'
    [0x00,0x00,0x00,0x00,0x00,0x76,0xCC,0xCC,0xCC,0xCC,0xCC,0x7C,0x0C,0x0C,0x1E,0x00],
    // 0x72 'r'
    [0x00,0x00,0x00,0x00,0x00,0xDC,0x76,0x66,0x60,0x60,0x60,0xF0,0x00,0x00,0x00,0x00],
    // 0x73 's'
    [0x00,0x00,0x00,0x00,0x00,0x7C,0xC6,0x60,0x38,0x0C,0xC6,0x7C,0x00,0x00,0x00,0x00],
    // 0x74 't'
    [0x00,0x00,0x10,0x30,0x30,0xFC,0x30,0x30,0x30,0x30,0x36,0x1C,0x00,0x00,0x00,0x00],
    // 0x75 'u'
    [0x00,0x00,0x00,0x00,0x00,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0x76,0x00,0x00,0x00,0x00],
    // 0x76 'v'
    [0x00,0x00,0x00,0x00,0x00,0x66,0x66,0x66,0x66,0x66,0x3C,0x18,0x00,0x00,0x00,0x00],
    // 0x77 'w'
    [0x00,0x00,0x00,0x00,0x00,0xC6,0xC6,0xD6,0xD6,0xD6,0xFE,0x6C,0x00,0x00,0x00,0x00],
    // 0x78 'x'
    [0x00,0x00,0x00,0x00,0x00,0xC6,0x6C,0x38,0x38,0x38,0x6C,0xC6,0x00,0x00,0x00,0x00],
    // 0x79 'y'
    [0x00,0x00,0x00,0x00,0x00,0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0x7E,0x06,0x0C,0xF8,0x00],
    // 0x7A 'z'
    [0x00,0x00,0x00,0x00,0x00,0xFE,0xCC,0x18,0x30,0x60,0xC6,0xFE,0x00,0x00,0x00,0x00],
    // 0x7B '{'
    [0x00,0x00,0x0E,0x18,0x18,0x18,0x70,0x18,0x18,0x18,0x18,0x0E,0x00,0x00,0x00,0x00],
    // 0x7C '|'
    [0x00,0x00,0x18,0x18,0x18,0x18,0x00,0x18,0x18,0x18,0x18,0x18,0x00,0x00,0x00,0x00],
    // 0x7D '}'
    [0x00,0x00,0x70,0x18,0x18,0x18,0x0E,0x18,0x18,0x18,0x18,0x70,0x00,0x00,0x00,0x00],
    // 0x7E '~'
    [0x00,0x00,0x76,0xDC,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
];

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn validate_rejects_upper_half_canonical_addresses_and_24bpp_bitmask() {
        let info = FramebufferInfo {
            base: 0xFFFF_8000_0000_0000,
            size: 1024 * 768 * 4,
            width: 1024,
            height: 768,
            stride: 1024,
            format: PixelFormat::Bgrx8888,
        };
        assert_eq!(info.validate(), Err(FbError::NonCanonical));

        // 24bpp PixelBitMask (reserved_mask == 0) must be rejected; 32bpp with unused top lane accepted.
        assert_eq!(
            PixelFormat::from_uefi_with_reserved(
                UEFI_PIXEL_BITMASK,
                0x0000_00FF,
                0x0000_FF00,
                0x00FF_0000,
                0,
            ),
            Err(FbError::UnsupportedFormat)
        );
        assert!(
            PixelFormat::from_uefi_with_reserved(
                UEFI_PIXEL_BITMASK,
                0x0000_00FF,
                0x0000_FF00,
                0x00FF_0000,
                0xFF00_0000,
            )
            .is_ok()
        );
    }
}
