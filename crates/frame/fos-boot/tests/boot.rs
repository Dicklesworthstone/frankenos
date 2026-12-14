//! Host unit tests for `fos-boot` (`BootCfg` parsing and cross-crate linkage).
#![forbid(unsafe_code)]

use fos_frame_aarch64::features::GRANULE_4K;
use fos_frame_x86_64::markers::is_valid_attempt;

#[test]
fn fos_boot_links_both_frame_arch_crates_safely() {
    assert_eq!(GRANULE_4K, 4096);
    assert!(is_valid_attempt("frm02-clean-1"));
    assert!(is_valid_attempt("frm03-acpi-1"));
}

#[test]
fn only_successful_exit_can_supply_frames() {
    use fos_boot::memory_map::{BootRam, Exit, exit_with_map, free_frames};

    let mut bytes = [0u8; 96];
    for (status, expected) in [(Exit::StaleKey, 8), (Exit::Failed, 1)] {
        let mut attempts = 0;
        assert!(
            exit_with_map(
                &mut bytes,
                |_| Some((96, 48, 4)),
                |_| {
                    attempts += 1;
                    match status {
                        Exit::StaleKey => Exit::StaleKey,
                        _ => Exit::Failed,
                    }
                }
            )
            .is_none()
        );
        assert_eq!(attempts, expected);
    }
    for (len, stride) in [(97, 48), (96, 0), (0, 40), (95, 48), (96, 32), (82, 41)] {
        assert!(exit_with_map(&mut bytes, |_| Some((len, stride, 4)), |_| panic!()).is_none());
    }
    let row = |start: u64, pages: u64, attr: u64| {
        let mut r = [0u8; 48];
        r[0] = 7;
        r[8..16].copy_from_slice(&start.to_le_bytes());
        r[24..32].copy_from_slice(&pages.to_le_bytes());
        r[32..40].copy_from_slice(&attr.to_le_bytes());
        r[40..].fill(0xff);
        r
    };
    for bad in [
        row(0, 0, 8),
        row(1, 500, 8),
        row(0, u64::MAX, 8),
        row(u64::MAX - 4095, 2, 8),
        row(0, 256, 8),
        row(0, 257, 8 | (1 << 63)),
    ] {
        assert!(free_frames(&bad, 48, BootRam::X86, &[]).is_err());
    }
    let end = 257 * 4096;
    let map = row(0, 257, 8);
    for live in [end - 1..end + 1, end - 1..end, end..end] {
        assert!(free_frames(&map, 48, BootRam::X86, &[live]).is_err());
    }
    let mut pool = free_frames(&map, 48, BootRam::X86, &[end..end + 1, end + 2..end + 3]).unwrap();
    assert_eq!(pool.census_twice(), Ok(1));
    assert_eq!(pool.allocate().unwrap().address(), 1 << 20);
}
