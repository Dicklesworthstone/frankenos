//! Fixed-grammar `FOS_BOOT:` marker formatter matching `LAB.06` (`scripts/check_lab06.py`).
//! 100% safe `no_std` Rust.

use core::fmt::{self, Write};

const LINE_CAPACITY: usize = 384;

/// The `ready` record alone: a 64-byte attempt ID, two six-digit frame counts,
/// worker accounting, the user-mode round trip and, when BOOT.CFG names the lab
/// ports, the TCP and HTTP results come to about 443 bytes at their widest. A
/// line that does not fit is reported as the stage's failure, so at least 64
/// bytes stay free (fos-a5cnf; `tests/frm02.rs` checks it). Only this record
/// gets the larger buffer: the loader holds dozens of 384-byte lines on its
/// stack, which is bounded against EDK2's (`frame_evidence.STACK_BUDGET`).
pub const READY_CAPACITY: usize = 512;

/// Fixed-capacity stack buffer for formatting single `FOS_BOOT:` lines with zero heap allocation.
pub struct MarkerBuf<const N: usize = LINE_CAPACITY> {
    buf: [u8; N],
    len: usize,
}

impl MarkerBuf {
    pub const fn new() -> Self {
        Self::sized()
    }
}

impl<const N: usize> MarkerBuf<N> {
    pub const fn sized() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Add what fits. A piece that does not fit ends `args`, so a reader
    /// misses a field and never reads a cut one.
    pub fn add(&mut self, args: fmt::Arguments<'_>) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "every reader of a line looks for the fields it needs"
        )]
        let _ = self.write_fmt(args);
    }
}

impl Default for MarkerBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Write for MarkerBuf<N> {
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

/// Validate attempt identifier matches `LAB.06` (`[A-Za-z0-9._:/-]+`).
pub fn is_valid_attempt(attempt: &str) -> bool {
    !attempt.is_empty()
        && attempt.len() <= 64
        && attempt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// Format a `FOS_BOOT:<stage> arch=x86_64 attempt=<id> [<details>] <ok|fail>\n` line.
pub fn format_marker(
    stage: &str,
    attempt: &str,
    details: &str,
    ok: bool,
) -> Result<MarkerBuf, fmt::Error> {
    format_in(stage, attempt, details, ok)
}

fn format_in<const N: usize>(
    stage: &str,
    attempt: &str,
    details: &str,
    ok: bool,
) -> Result<MarkerBuf<N>, fmt::Error> {
    let mut out = MarkerBuf::<N>::sized();
    let verdict = if ok { "ok" } else { "fail" };
    if details.is_empty() {
        writeln!(
            out,
            "FOS_BOOT:{stage} arch=x86_64 attempt={attempt} {verdict}"
        )?;
    } else {
        writeln!(
            out,
            "FOS_BOOT:{stage} arch=x86_64 attempt={attempt} {details} {verdict}"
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
    line_in(stage, attempt, details, ok)
}

/// [`marker_line`] for the `ready` record, in its [`READY_CAPACITY`] buffer.
pub fn ready_line(
    attempt: &str,
    details: &str,
    ok: bool,
) -> Result<MarkerBuf<READY_CAPACITY>, fmt::Error> {
    line_in("ready", attempt, details, ok)
}

fn line_in<const N: usize>(
    stage: &str,
    attempt: &str,
    details: &str,
    ok: bool,
) -> Result<MarkerBuf<N>, fmt::Error> {
    format_in(stage, attempt, details, ok)
        .or_else(|_| format_in(stage, attempt, "reason=marker_overflow", false))
}
