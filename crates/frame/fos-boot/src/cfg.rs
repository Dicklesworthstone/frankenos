//! Pure safe `BOOT.CFG` parser for `fos-boot` (shared between UEFI and host tests).
#![forbid(unsafe_code)]

use fos_boot::nucleus::{AuditDegradedProbe, LoadedDefect, PairFault};
use fos_boot::programs;
use fos_boot::threads::Plan;
use fos_frame_api::power::{AfterReady, Ending, IdleDefect, MAX_IDLE_MS};

pub const DEFAULT_ATTEMPT_X86: &str = "frm02-g0";
pub const DEFAULT_ATTEMPT_ARM: &str = "frm03-g0";
pub const MAX_ATTEMPT_LEN: usize = 64;
pub const MAX_CFG_BYTES: usize = 512;
pub const PE_HEADER_BYTES: usize = 4096;

/// Parsed early-boot configuration loaded from `\EFI\FOS\BOOT.CFG` on the ESP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootCfg {
    attempt_buf: [u8; MAX_ATTEMPT_LEN],
    attempt_len: usize,
    pub requested_granule: u32,
    pub disable_hw_rng: bool,
    pub disable_fw_rng: bool,
    pub probe_firmware: bool,
    pub probe_unmapped_vectors: bool,
    pub probe_boot_info: bool,
    /// How many NMIs each of the first two processors sends the other
    /// (`fos-n1sn`), on x86_64.
    pub probe_nmi: u32,
    /// A defect for the loader's copy of its loaded program (`fos-bx7y4`).
    pub probe_loaded: Option<LoadedDefect>,
    /// `supervise=restart` (`fos-lbmwn`): kill the loaded program at its
    /// first yield, check its authority died, then start it again.
    pub supervise_restart: bool,
    /// `personality=linux` (Bet B3 / `FOS-INV-11`): run the loaded ELF under
    /// the contained Linux syscall personality (no native gateway mapped).
    pub linux_personality: bool,
    /// Optional TCP echo target port on QEMU SLIRP gateway (`10.0.2.2`, NET.01/DRV.04).
    pub net_tcp_port: Option<u16>,
    /// Optional HTTP/1.0 GET target port on QEMU SLIRP gateway (`10.0.2.2`, NET.01/DRV.04).
    pub net_http_port: Option<u16>,
    /// Optional native `FOS-INV-33` audit-degraded probe (`enforce` or seeded `ignore`, `fos-edx4x`).
    pub probe_audit_degraded: Option<AuditDegradedProbe>,
    /// `service=console`, `crash-received`, `crash-dispatched` or
    /// `suspend-received` (`fos-nfxov`): the loaded program is the linked
    /// client of a console service that `init` supervises, whose first run
    /// stops, or is suspended, where the value says.
    pub service: Option<PairFault>,
    /// `idle=<ms>`, `idle_defect=spin` or `early`, and `power=off` or `reset`
    /// (`fos-uf3v8`): what the boot processor does once the guest is ready.
    pub after: AfterReady,
    /// `threads=SEED:ROUNDS`, perhaps with `:MISTAKE` (`fos-gmu0o.3.2`): the work
    /// of the kernel's threads.
    pub threads: Plan,
    /// `programs=SEED:ROUNDS`, perhaps with `:MISTAKE` (`fos-gmu0o.3.3`): the
    /// programs that threads run in address spaces of their own.
    pub programs: programs::Plan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootCfgError {
    InvalidUtf8,
    InvalidLine,
    InvalidAttempt,
    InvalidGranule,
    InvalidFlag,
    UnknownKey,
    DuplicateKey,
    Oversize,
}

impl BootCfg {
    pub fn default_for_arch(is_aarch64: bool) -> Self {
        let def = if is_aarch64 {
            DEFAULT_ATTEMPT_ARM
        } else {
            DEFAULT_ATTEMPT_X86
        };
        let mut buf = [0u8; MAX_ATTEMPT_LEN];
        buf[..def.len()].copy_from_slice(def.as_bytes());
        Self {
            attempt_buf: buf,
            attempt_len: def.len(),
            requested_granule: 4096,
            disable_hw_rng: false,
            disable_fw_rng: false,
            probe_firmware: false,
            probe_unmapped_vectors: false,
            probe_boot_info: false,
            probe_nmi: 0,
            probe_loaded: None,
            supervise_restart: false,
            linux_personality: false,
            net_tcp_port: None,
            net_http_port: None,
            probe_audit_degraded: None,
            service: None,
            after: AfterReady::default(),
            threads: Plan::default(),
            programs: programs::Plan::default(),
        }
    }

    pub fn attempt(&self) -> &str {
        core::str::from_utf8(&self.attempt_buf[..self.attempt_len]).unwrap_or("invalid")
    }

    /// Check after parsing to retain the attempt ID for a typed refusal.
    /// Arm checks the request against its actual CPU features during handoff.
    pub fn check_granule(&self, is_aarch64: bool) -> Result<(), BootCfgError> {
        if !is_aarch64 && self.requested_granule != 4096 {
            return Err(BootCfgError::InvalidGranule);
        }
        Ok(())
    }

    /// Parse key=value lines from `\EFI\FOS\BOOT.CFG` fail-closed.
    pub fn parse(raw: &[u8], is_aarch64: bool) -> Result<Self, BootCfgError> {
        if raw.len() > MAX_CFG_BYTES {
            return Err(BootCfgError::Oversize);
        }
        let text = core::str::from_utf8(raw).map_err(|_| BootCfgError::InvalidUtf8)?;
        let mut cfg = Self::default_for_arch(is_aarch64);
        let mut seen = 0u32;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or(BootCfgError::InvalidLine)?;
            let key = k.trim();
            let val = v.trim();
            let flag = match key {
                "attempt" => {
                    if val.is_empty()
                        || val.len() > MAX_ATTEMPT_LEN
                        || !val.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
                        })
                    {
                        return Err(BootCfgError::InvalidAttempt);
                    }
                    cfg.attempt_buf = [0u8; MAX_ATTEMPT_LEN];
                    cfg.attempt_buf[..val.len()].copy_from_slice(val.as_bytes());
                    cfg.attempt_len = val.len();
                    1
                }
                "granule" => {
                    let g: u32 = val.parse().map_err(|_| BootCfgError::InvalidGranule)?;
                    if g == 0 {
                        return Err(BootCfgError::InvalidGranule);
                    }
                    cfg.requested_granule = g;
                    1 << 1
                }
                "disable_hw_rng" => {
                    cfg.disable_hw_rng = parse_bool01(val)?;
                    1 << 2
                }
                "disable_fw_rng" => {
                    cfg.disable_fw_rng = parse_bool01(val)?;
                    1 << 3
                }
                "probe_firmware" => {
                    cfg.probe_firmware = parse_bool01(val)?;
                    1 << 4
                }
                "probe_unmapped_vectors" if is_aarch64 => {
                    cfg.probe_unmapped_vectors = parse_bool01(val)?;
                    1 << 5
                }
                "probe_boot_info" => {
                    cfg.probe_boot_info = parse_bool01(val)?;
                    1 << 6
                }
                "probe_loaded" => {
                    cfg.probe_loaded = Some(match val {
                        "wx" => LoadedDefect::WriteExecute,
                        "entry" => LoadedDefect::Entry,
                        "trap" => LoadedDefect::Trap,
                        "divide" if !is_aarch64 => LoadedDefect::Divide,
                        "kernel" => LoadedDefect::Kernel,
                        "status" => LoadedDefect::Status,
                        _ => return Err(BootCfgError::InvalidFlag),
                    });
                    1 << 7
                }
                "net_tcp_port" => {
                    cfg.net_tcp_port = Some(parse_port(val)?);
                    1 << 8
                }
                "net_http_port" => {
                    cfg.net_http_port = Some(parse_port(val)?);
                    1 << 9
                }
                "supervise" => {
                    if val != "restart" {
                        return Err(BootCfgError::InvalidFlag);
                    }
                    cfg.supervise_restart = true;
                    1 << 10
                }
                "personality" => {
                    match val {
                        "native" => cfg.linux_personality = false,
                        "linux" => cfg.linux_personality = true,
                        _ => return Err(BootCfgError::InvalidFlag),
                    }
                    1 << 11
                }
                "probe_audit_degraded" => {
                    cfg.probe_audit_degraded = Some(match val {
                        "enforce" => AuditDegradedProbe::Enforce,
                        "ignore" => AuditDegradedProbe::Ignore,
                        _ => return Err(BootCfgError::InvalidFlag),
                    });
                    1 << 12
                }
                "service" => {
                    cfg.service = Some(match val {
                        "console" => PairFault::None,
                        "crash-received" => PairFault::Received,
                        "crash-dispatched" => PairFault::Dispatched,
                        "suspend-received" => PairFault::Suspended,
                        _ => return Err(BootCfgError::InvalidFlag),
                    });
                    1 << 13
                }
                "probe_nmi" if !is_aarch64 => {
                    cfg.probe_nmi = (val.parse().ok())
                        .filter(|count| (1..=1_000_000).contains(count))
                        .ok_or(BootCfgError::InvalidFlag)?;
                    1 << 14
                }
                "idle" => {
                    let ms: u32 = val.parse().map_err(|_| BootCfgError::InvalidFlag)?;
                    if !(1..=MAX_IDLE_MS).contains(&ms) {
                        return Err(BootCfgError::InvalidFlag);
                    }
                    cfg.after.idle_ms = Some(ms);
                    1 << 15
                }
                "idle_defect" => {
                    cfg.after.idle_defect = Some(match val {
                        "spin" => IdleDefect::Spin,
                        "early" => IdleDefect::Early,
                        _ => return Err(BootCfgError::InvalidFlag),
                    });
                    1 << 16
                }
                "power" => {
                    cfg.after.ending = Some(match val {
                        "off" => Ending::Off,
                        "reset" => Ending::Reset,
                        _ => return Err(BootCfgError::InvalidFlag),
                    });
                    1 << 17
                }
                "threads" => {
                    cfg.threads = Plan::parse(val).ok_or(BootCfgError::InvalidFlag)?;
                    1 << 18
                }
                "programs" => {
                    let plan = programs::Plan::parse(val);
                    cfg.programs = plan.ok_or(BootCfgError::InvalidFlag)?;
                    1 << 19
                }
                _ => return Err(BootCfgError::UnknownKey),
            };
            if seen & flag != 0 {
                return Err(BootCfgError::DuplicateKey);
            }
            seen |= flag;
        }
        // The pair's client is a program of its own, native and unsupervised.
        if cfg.service.is_some()
            && (cfg.supervise_restart || cfg.linux_personality || cfg.probe_loaded.is_some())
        {
            return Err(BootCfgError::InvalidFlag);
        }
        if cfg.after.idle_defect.is_some() && cfg.after.idle_ms.is_none() {
            return Err(BootCfgError::InvalidFlag);
        }
        Ok(cfg)
    }
}

/// A short successful read need not be EOF. The caller reserves one byte
/// beyond the maximum file size so that a valid prefix cannot hide a suffix.
pub fn read_bounded(
    buf: &mut [u8],
    mut read: impl FnMut(&mut [u8]) -> Option<usize>,
) -> Option<usize> {
    let mut used = 0;
    while used < buf.len() {
        let count = read(&mut buf[used..])?;
        if count > buf.len() - used {
            return None;
        }
        if count == 0 {
            break;
        }
        used += count;
    }
    Some(used)
}

fn parse_bool01(val: &str) -> Result<bool, BootCfgError> {
    match val {
        "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => Err(BootCfgError::InvalidFlag),
    }
}

fn parse_port(val: &str) -> Result<u16, BootCfgError> {
    let port: u16 = val.parse().map_err(|_| BootCfgError::InvalidFlag)?;
    if port == 0 {
        return Err(BootCfgError::InvalidFlag);
    }
    Ok(port)
}

/// Page-aligned executable `.text` RVA range extracted from a loaded PE/COFF UEFI image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeTextRange {
    pub start_rva: u64,
    pub end_rva: u64,
}

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Extract the page-aligned executable code range from a PE/COFF image header.
///
/// Fails closed (`None`) if:
/// - the DOS/PE signatures or bounds are invalid,
/// - any section is simultaneously writable and executable (W^X violation),
/// - the executable pages are disjoint, unordered, overlap headers or share
///   a page with a non-executable section, or
/// - no non-empty executable section exists.
pub fn parse_pe_exec_range(image_hdr: &[u8]) -> Option<PeTextRange> {
    if image_hdr.len() < 0x40 || &image_hdr[0..2] != b"MZ" {
        return None;
    }
    let pe_off = read_u32_le(image_hdr, 0x3C)? as usize;
    if pe_off < 0x40 || image_hdr.get(pe_off..pe_off.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let num_sections = usize::from(read_u16_le(image_hdr, pe_off + 6)?);
    let opt_hdr_size = usize::from(read_u16_le(image_hdr, pe_off + 20)?);
    if num_sections == 0 || num_sections > 64 {
        return None;
    }
    let sec_off = pe_off.checked_add(24)?.checked_add(opt_hdr_size)?;
    let sec_bytes_end = sec_off.checked_add(num_sections.checked_mul(40)?)?;
    if sec_bytes_end > image_hdr.len() || sec_bytes_end > PE_HEADER_BYTES {
        return None;
    }

    let mut exec_start = u64::MAX;
    let mut exec_end = 0u64;
    for i in 0..num_sections {
        let base = sec_off + i * 40;
        let vsz = u64::from(read_u32_le(image_hdr, base + 8)?);
        let rva = u64::from(read_u32_le(image_hdr, base + 12)?);
        let rsz = u64::from(read_u32_le(image_hdr, base + 16)?);
        let chars = read_u32_le(image_hdr, base + 36)?;
        let is_exec = (chars & IMAGE_SCN_MEM_EXECUTE) != 0;
        let is_write = (chars & IMAGE_SCN_MEM_WRITE) != 0;
        if is_exec && is_write {
            return None;
        }
        let span = vsz.max(rsz);
        if is_exec && span > 0 {
            let p_end = rva.checked_add(span)?.checked_add(0xFFF)? & !0xFFF;
            // Frame maps exactly one interval RX. Never grant execution to
            // a gap between sections, the header, or a partial leading page.
            if rva < PE_HEADER_BYTES as u64
                || !rva.is_multiple_of(4096)
                || p_end > 1 << 32
                || (exec_end != 0 && rva != exec_end)
            {
                return None;
            }
            exec_start = exec_start.min(rva);
            exec_end = p_end;
        }
    }
    if exec_start >= exec_end {
        return None;
    }

    // A non-executable section must stay NX even if it is read-only.
    for i in 0..num_sections {
        let base = sec_off + i * 40;
        let vsz = u64::from(read_u32_le(image_hdr, base + 8)?);
        let rva = u64::from(read_u32_le(image_hdr, base + 12)?);
        let rsz = u64::from(read_u32_le(image_hdr, base + 16)?);
        let chars = read_u32_le(image_hdr, base + 36)?;
        let span = vsz.max(rsz);
        if chars & IMAGE_SCN_MEM_EXECUTE == 0
            && span != 0
            && rva < exec_end
            && rva.checked_add(span)? > exec_start
        {
            return None;
        }
    }

    Some(PeTextRange {
        start_rva: exec_start,
        end_rva: exec_end,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fos_boot::threads::Slip;

    fn synthetic_pe(sections: &[(u32, u32, u32)]) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..2].copy_from_slice(b"MZ");
        let pe_off: u32 = 0x80;
        buf[0x3C..0x40].copy_from_slice(&pe_off.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        let nsec = sections.len() as u16;
        buf[0x86..0x88].copy_from_slice(&nsec.to_le_bytes());
        let opt_sz: u16 = 0x40;
        buf[0x94..0x96].copy_from_slice(&opt_sz.to_le_bytes());
        let sec_off = 0x80 + 24 + usize::from(opt_sz);
        for (i, &(rva, vsz, chars)) in sections.iter().enumerate() {
            let b = sec_off + i * 40;
            buf[b + 8..b + 12].copy_from_slice(&vsz.to_le_bytes());
            buf[b + 12..b + 16].copy_from_slice(&rva.to_le_bytes());
            buf[b + 36..b + 40].copy_from_slice(&chars.to_le_bytes());
        }
        buf
    }

    #[test]
    fn parses_valid_boot_cfg_and_rejects_malformed_inputs() {
        let valid = b"# comment\nattempt = frm02-clean-1\ngranule = 4096\ndisable_hw_rng = 1\ndisable_fw_rng = false\nprobe_firmware = 1\n";
        let parsed = BootCfg::parse(valid, false).unwrap();
        assert_eq!(parsed.attempt(), "frm02-clean-1");
        assert_eq!(parsed.requested_granule, 4096);
        assert_eq!(parsed.check_granule(false), Ok(()));
        let unsupported = BootCfg::parse(b"attempt=x86-16k\ngranule=16384", false).unwrap();
        assert_eq!(unsupported.attempt(), "x86-16k");
        assert_eq!(
            unsupported.check_granule(false),
            Err(BootCfgError::InvalidGranule)
        );
        assert_eq!(unsupported.check_granule(true), Ok(()));
        assert!(parsed.disable_hw_rng);
        assert!(!parsed.disable_fw_rng);
        assert!(parsed.probe_firmware);
        assert!(!parsed.probe_unmapped_vectors);
        let probe = b"probe_unmapped_vectors=1";
        assert!(BootCfg::parse(probe, true).unwrap().probe_unmapped_vectors);
        assert_eq!(BootCfg::parse(probe, false), Err(BootCfgError::UnknownKey));
        let probe = b"probe_boot_info=1";
        assert!(BootCfg::parse(probe, false).unwrap().probe_boot_info);
        assert!(BootCfg::parse(probe, true).unwrap().probe_boot_info);
        // The NMIs of the probe are x86_64's, and it sends no more than fit
        // its line.
        assert_eq!(BootCfg::parse(b"", false).unwrap().probe_nmi, 0);
        for (value, count) in [("1", 1), ("1000000", 1_000_000)] {
            let input = format!("probe_nmi={value}");
            let parsed = BootCfg::parse(input.as_bytes(), false).unwrap();
            assert_eq!(parsed.probe_nmi, count);
            assert_eq!(
                BootCfg::parse(input.as_bytes(), true),
                Err(BootCfgError::UnknownKey)
            );
        }
        for value in ["0", "1000001", "-1", "", "many"] {
            let input = format!("probe_nmi={value}");
            assert!(BootCfg::parse(input.as_bytes(), false).is_err(), "{value}");
        }
        assert_eq!(
            BootCfg::parse(b"probe_nmi=5\nprobe_nmi=5", false),
            Err(BootCfgError::DuplicateKey)
        );
        for key in [
            "attempt",
            "granule",
            "disable_hw_rng",
            "disable_fw_rng",
            "probe_firmware",
            "probe_unmapped_vectors",
            "probe_boot_info",
            "net_tcp_port",
            "net_http_port",
        ] {
            let input = format!("{key}=1\n # comment\n {key} = 1\r\n");
            assert_eq!(
                BootCfg::parse(input.as_bytes(), true),
                Err(BootCfgError::DuplicateKey)
            );
        }
        let net_cfg = BootCfg::parse(b"net_tcp_port=18081\nnet_http_port=18082", false).unwrap();
        assert_eq!(net_cfg.net_tcp_port, Some(18081));
        assert_eq!(net_cfg.net_http_port, Some(18082));
        assert_eq!(
            BootCfg::parse(b"net_tcp_port=0", false),
            Err(BootCfgError::InvalidFlag)
        );
        assert_eq!(
            BootCfg::parse(b"net_http_port=abc", true),
            Err(BootCfgError::InvalidFlag)
        );
        assert_eq!(
            BootCfg::parse(b"probe_boot_info=1\nprobe_boot_info=0", false),
            Err(BootCfgError::DuplicateKey)
        );
        assert_eq!(BootCfg::parse(b"", false).unwrap().probe_loaded, None);
        assert_eq!(
            BootCfg::parse(b"", true).unwrap().after,
            AfterReady::default()
        );
        for is_aarch64 in [false, true] {
            let parsed = BootCfg::parse(b"idle=2000\nidle_defect=early\npower=reset", is_aarch64);
            let after = AfterReady {
                idle_ms: Some(2_000),
                idle_defect: Some(IdleDefect::Early),
                ending: Some(Ending::Reset),
            };
            assert_eq!(parsed.unwrap().after, after);
            let off = BootCfg::parse(b"power = off", is_aarch64).unwrap().after;
            assert_eq!((off.idle_ms, off.ending), (None, Some(Ending::Off)));
        }
        for input in [
            "idle=0",
            "idle=60001",
            "idle=-1",
            "idle=",
            "idle_defect=spin",
            "idle=5\nidle_defect=1",
            "power=on",
            "power=",
        ] {
            let refused = BootCfg::parse(input.as_bytes(), false);
            assert_eq!(refused, Err(BootCfgError::InvalidFlag), "{input}");
        }
        let twice = BootCfg::parse(b"power=off\npower=reset", false);
        assert_eq!(twice, Err(BootCfgError::DuplicateKey));
        let plan = |seed, rounds, slip| Plan {
            workers: 0,
            rounds,
            seed,
            slip,
        };
        for (input, threads) in [
            ("", plan(1, 8, Slip::None)),
            ("threads=7:3", plan(7, 3, Slip::None)),
            (
                "threads = 16777215:256:call",
                plan(0xFF_FFFF, 256, Slip::Interrupt),
            ),
            ("threads=2:1:count", plan(2, 1, Slip::Count)),
            ("threads=2:1:twice", plan(2, 1, Slip::Twice)),
            ("threads=2:1:letter", plan(2, 1, Slip::Letter)),
            ("threads=2:1:mask", plan(2, 1, Slip::Mask)),
            ("threads=2:1:record", plan(2, 1, Slip::Record)),
            ("threads=2:1:deep", plan(2, 1, Slip::Deep)),
            ("threads=2:1:wide", plan(2, 1, Slip::Wide)),
            ("threads=2:1:deaf", plan(2, 1, Slip::Deaf)),
        ] {
            for is_aarch64 in [false, true] {
                let parsed = BootCfg::parse(input.as_bytes(), is_aarch64).unwrap();
                assert_eq!(parsed.threads, threads, "{input}");
            }
        }
        for value in [
            "",
            "7",
            "7:",
            ":8",
            "0:8",
            "7:0",
            "7:257",
            "16777216:8",
            "7:8:",
            "7:8:none",
            "7:8:count:",
            "-7:8",
            "7 : 8",
        ] {
            let refused = BootCfg::parse(format!("threads={value}").as_bytes(), false);
            assert_eq!(refused, Err(BootCfgError::InvalidFlag), "{value}");
        }
        let twice = BootCfg::parse(b"threads=7:3\nthreads=7:3", false);
        assert_eq!(twice, Err(BootCfgError::DuplicateKey));
        use programs::Slip as Wrong;
        for (input, seed, rounds, slip) in [
            ("", 1, 2, Wrong::None),
            ("programs=7:3", 7, 3, Wrong::None),
            ("programs = 16777215:16:flush", 0xFF_FFFF, 16, Wrong::Flush),
            ("programs=2:1:write", 2, 1, Wrong::Write),
            ("programs=2:1:clear", 2, 1, Wrong::Clear),
            ("programs=2:1:copy", 2, 1, Wrong::Copy),
            ("programs=2:1:root", 2, 1, Wrong::Root),
        ] {
            for is_aarch64 in [false, true] {
                let parsed = BootCfg::parse(input.as_bytes(), is_aarch64).unwrap();
                let programs = programs::Plan { rounds, seed, slip };
                assert_eq!(parsed.programs, programs, "{input}");
                assert_eq!(parsed.threads, plan(1, 8, Slip::None), "{input}");
            }
        }
        for value in [
            "",
            "7",
            "7:",
            ":1",
            "0:1",
            "7:0",
            "7:17",
            "16777216:1",
            "7:1:",
            "7:1:none",
            "7:1:flush:",
            "7 : 1",
        ] {
            let refused = BootCfg::parse(format!("programs={value}").as_bytes(), true);
            assert_eq!(refused, Err(BootCfgError::InvalidFlag), "{value}");
        }
        let twice = BootCfg::parse(b"programs=7:1\nprograms=7:1", true);
        assert_eq!(twice, Err(BootCfgError::DuplicateKey));
        for (value, defect) in [
            ("wx", LoadedDefect::WriteExecute),
            ("entry", LoadedDefect::Entry),
            ("trap", LoadedDefect::Trap),
            ("status", LoadedDefect::Status),
            ("kernel", LoadedDefect::Kernel),
        ] {
            for is_aarch64 in [false, true] {
                let input = format!("probe_loaded = {value}\n");
                let parsed = BootCfg::parse(input.as_bytes(), is_aarch64).unwrap();
                assert_eq!(parsed.probe_loaded, Some(defect));
            }
        }
        assert_eq!(
            BootCfg::parse(b"probe_loaded=divide", false)
                .unwrap()
                .probe_loaded,
            Some(LoadedDefect::Divide)
        );
        assert_eq!(
            BootCfg::parse(b"probe_loaded=divide", true),
            Err(BootCfgError::InvalidFlag)
        );
        for input in ["probe_loaded=1", "probe_loaded=", "probe_loaded=WX"] {
            assert_eq!(
                BootCfg::parse(input.as_bytes(), false),
                Err(BootCfgError::InvalidFlag)
            );
        }
        assert_eq!(
            BootCfg::parse(b"probe_loaded=wx\nprobe_loaded=trap", false),
            Err(BootCfgError::DuplicateKey)
        );
        assert!(!BootCfg::parse(b"", false).unwrap().supervise_restart);
        for is_aarch64 in [false, true] {
            let parsed = BootCfg::parse(b"supervise = restart\n", is_aarch64).unwrap();
            assert!(parsed.supervise_restart);
        }
        for input in [
            "supervise=1",
            "supervise=",
            "supervise=RESTART",
            "supervise=kill",
        ] {
            assert_eq!(
                BootCfg::parse(input.as_bytes(), false),
                Err(BootCfgError::InvalidFlag)
            );
        }
        assert_eq!(
            BootCfg::parse(b"supervise=restart\nsupervise=restart", false),
            Err(BootCfgError::DuplicateKey)
        );
        assert_eq!(BootCfg::parse(b"", false).unwrap().service, None);
        for (value, fault) in [
            ("console", PairFault::None),
            ("crash-received", PairFault::Received),
            ("crash-dispatched", PairFault::Dispatched),
            ("suspend-received", PairFault::Suspended),
        ] {
            let input = format!("service = {value}\npersonality=native\n");
            let parsed = BootCfg::parse(input.as_bytes(), true).unwrap();
            assert_eq!(parsed.service, Some(fault));
        }
        for input in [
            "service=",
            "service=Console",
            "service=crash",
            "service=suspend",
            "service=console\nsupervise=restart",
            "personality=linux\nservice=console",
            "service=console\nprobe_loaded=wx",
        ] {
            assert_eq!(
                BootCfg::parse(input.as_bytes(), false),
                Err(BootCfgError::InvalidFlag),
                "{input}"
            );
        }
        assert_eq!(
            BootCfg::parse(b"service=console\nservice=console", false),
            Err(BootCfgError::DuplicateKey)
        );
        assert!(!BootCfg::parse(b"", false).unwrap().linux_personality);
        for is_aarch64 in [false, true] {
            assert!(
                !BootCfg::parse(b"personality=native\n", is_aarch64)
                    .unwrap()
                    .linux_personality
            );
            assert!(
                BootCfg::parse(b"personality = linux\n", is_aarch64)
                    .unwrap()
                    .linux_personality
            );
        }
        for input in ["personality=", "personality=hybrid", "personality=LINUX"] {
            assert_eq!(
                BootCfg::parse(input.as_bytes(), false),
                Err(BootCfgError::InvalidFlag)
            );
        }
        assert_eq!(
            BootCfg::parse(b"personality=linux\npersonality=native", false),
            Err(BootCfgError::DuplicateKey)
        );
        assert_eq!(
            BootCfg::parse(b"", false).unwrap().probe_audit_degraded,
            None
        );
        for (value, expected) in [
            ("enforce", AuditDegradedProbe::Enforce),
            ("ignore", AuditDegradedProbe::Ignore),
        ] {
            for is_aarch64 in [false, true] {
                let input = format!("probe_audit_degraded = {value}\n");
                let parsed = BootCfg::parse(input.as_bytes(), is_aarch64).unwrap();
                assert_eq!(parsed.probe_audit_degraded, Some(expected));
            }
        }
        for input in [
            "probe_audit_degraded=",
            "probe_audit_degraded=1",
            "probe_audit_degraded=ENFORCE",
            "probe_audit_degraded=skip",
        ] {
            assert_eq!(
                BootCfg::parse(input.as_bytes(), false),
                Err(BootCfgError::InvalidFlag)
            );
        }
        assert_eq!(
            BootCfg::parse(
                b"probe_audit_degraded=enforce\nprobe_audit_degraded=ignore",
                false
            ),
            Err(BootCfgError::DuplicateKey)
        );
        let mut buf = [0u8; MAX_CFG_BYTES + 1];
        for size in [0, 1, 511, 512, 513, 1024] {
            let mut remaining = size;
            let len = read_bounded(&mut buf, |dst| {
                let n = remaining.min(31).min(dst.len());
                dst[..n].fill(b' ');
                remaining -= n;
                Some(n)
            })
            .unwrap();
            assert_eq!(len, size.min(buf.len()));
            assert_eq!(
                BootCfg::parse(&buf[..len], false).is_ok(),
                size <= MAX_CFG_BYTES
            );
        }
        assert_eq!(read_bounded(&mut buf, |dst| Some(dst.len() + 1)), None);
        assert_eq!(
            read_bounded(&mut buf, |dst| (dst.len() == 513).then_some(12)),
            None
        );

        assert_eq!(
            BootCfg::parse(b"\xff\xfe", false),
            Err(BootCfgError::InvalidUtf8)
        );
        assert_eq!(
            BootCfg::parse(b"no_equals_here\n", false),
            Err(BootCfgError::InvalidLine)
        );
        assert_eq!(
            BootCfg::parse(b"attempt=bad space\n", false),
            Err(BootCfgError::InvalidAttempt)
        );
        assert_eq!(
            BootCfg::parse(b"granule=0\n", true),
            Err(BootCfgError::InvalidGranule)
        );
        assert_eq!(
            BootCfg::parse(b"disable_hw_rng=maybe\n", true),
            Err(BootCfgError::InvalidFlag)
        );
        assert_eq!(
            BootCfg::parse(b"surprise_key=1\n", true),
            Err(BootCfgError::UnknownKey)
        );
    }

    #[test]
    fn parses_pe_exec_range_and_rejects_wx_or_overlapping_sections() {
        assert_eq!(
            crate::json_path("path/é\"\\\n\t\0"),
            r#"path/é\"\\\u000a\u0009\u0000"#
        );
        let clean = synthetic_pe(&[
            (0x1000, 0x67D4, 0x6000_0020), // .text (RX)
            (0x8000, 0x0BCE, 0x4000_0040), // .rdata (RO)
            (0x9000, 0x7040, 0xC000_0040), // .data (RW)
        ]);
        assert_eq!(
            parse_pe_exec_range(&clean),
            Some(PeTextRange {
                start_rva: 0x1000,
                end_rva: 0x8000,
            })
        );

        // W+X section MUST fail closed!
        let rwx = synthetic_pe(&[(0x1000, 0x2000, 0xE000_0020)]);
        assert_eq!(parse_pe_exec_range(&rwx), None);

        // Writable section sharing a 4 KiB page with executable section MUST fail closed!
        let overlap = synthetic_pe(&[(0x1000, 0x1200, 0x6000_0020), (0x2800, 0x0400, 0xC000_0040)]);
        assert_eq!(parse_pe_exec_range(&overlap), None);

        let rx = 0x6000_0020;
        let ro = 0x4000_0040;
        let joined = synthetic_pe(&[(0x1000, 0x830, rx), (0x2000, 0x1000, rx)]);
        assert_eq!(
            parse_pe_exec_range(&joined),
            Some(PeTextRange {
                start_rva: 0x1000,
                end_rva: 0x3000,
            })
        );
        for sections in [
            &[(0, 4096, rx)][..],
            &[(0x1001, 4095, rx)],
            &[(0x1000, 4096, rx), (0x3000, 4096, rx)],
            &[(0x1000, 4096, rx), (0x2000, 4096, ro), (0x3000, 4096, rx)],
            &[(0x1000, 1, rx), (0x1fff, 1, ro)],
            &[(0x2000, 4096, rx), (0x1000, 4096, rx)],
            &[(0x1000, 4097, rx), (0x2000, 4096, rx)],
            &[(0xffff_f000, 4097, rx)],
        ] {
            assert_eq!(parse_pe_exec_range(&synthetic_pe(sections)), None);
        }

        // Non-PE header rejected cleanly.
        assert_eq!(parse_pe_exec_range(b"not a pe"), None);
    }
}
