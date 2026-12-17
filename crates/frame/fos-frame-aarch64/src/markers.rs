//! Fixed-grammar `FOS_BOOT:` marker formatter for aarch64 (`LAB.06`, `scripts/check_lab06.py`).
//! 100% safe `no_std` Rust.

use core::fmt::{self, Write};

const LINE_CAPACITY: usize = 384;

pub struct MarkerBuf {
    buf: [u8; LINE_CAPACITY],
    len: usize,
}

impl MarkerBuf {
    pub const fn new() -> Self {
        Self {
            buf: [0; LINE_CAPACITY],
            len: 0,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Default for MarkerBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Write for MarkerBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        if bytes.len() > avail {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

pub fn format_marker(
    stage: &str,
    attempt: &str,
    details: &str,
    ok: bool,
) -> Result<MarkerBuf, fmt::Error> {
    let mut out = MarkerBuf::new();
    let verdict = if ok { "ok" } else { "fail" };
    if details.is_empty() {
        writeln!(
            out,
            "FOS_BOOT:{stage} arch=aarch64 attempt={attempt} {verdict}"
        )?;
    } else {
        writeln!(
            out,
            "FOS_BOOT:{stage} arch=aarch64 attempt={attempt} {details} {verdict}"
        )?;
    }
    Ok(out)
}

/// [`format_marker`], or the same stage's short `reason=marker_overflow` failure when the line does
/// not fit, so a record is never silently lost.
pub fn marker_line(
    stage: &str,
    attempt: &str,
    details: &str,
    ok: bool,
) -> Result<MarkerBuf, fmt::Error> {
    format_marker(stage, attempt, details, ok)
        .or_else(|_| format_marker(stage, attempt, "reason=marker_overflow", false))
}
