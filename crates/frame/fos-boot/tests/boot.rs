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
