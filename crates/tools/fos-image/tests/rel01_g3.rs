//! `REL.01 G3` integration tests (`fos-34vy6`: `fos-dv1w`, `fos-1ga3`, `fos-c3vp`).
#![forbid(unsafe_code)]

use fos_image::candidate::{Arch, ImageBuildSpec, build_guest_image};
use fos_image::installer::{
    HostProvisioningBundle, InstallCutStage, InstallerError, compare_raw_images,
    install_to_disposable_image, run_rel01_g3_case,
};
use fos_kernel_crypto::sha256::sha256;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn fos_dv1w_fos_1ga3_disposable_installer_cuts_and_cross_root_double_build() {
    let r1 = run_rel01_g3_case("fos-dv1w").expect("fos-dv1w");
    assert!(r1.contains("\"status\":\"passed\""), "unexpected: {r1}");
    assert!(r1.contains("\"cuts_verified\":5"), "unexpected: {r1}");
    assert!(r1.contains("\"host_provisioning_external\":true"), "unexpected: {r1}");

    let r2 = run_rel01_g3_case("fos-1ga3").expect("fos-1ga3");
    assert!(r2.contains("\"byte_for_byte_identical\":true"), "unexpected: {r2}");
    assert!(r2.contains("\"divergence_input\":\"constellation.lock\""), "unexpected: {r2}");

    // Raw cross-host image comparator: identical passes; 1-byte flip in SLOT-A localizes offset+partition!
    let spec_cmp = ImageBuildSpec {
        arch: Arch::X86_64,
        init_elf: None,
        program: None,
        version: "1.0.0".into(),
        build_id: "raw-cmp".into(),
        slot_generation: 1,
        rollback_counter: 1,
        security_release: false,
        constellation_lock_sha256: sha256(b"lock-cmp"),
        format_table_sha256: sha256(b"fmt-cmp"),
        signing_seed: [0x51; 32],
        journal_key: [0x62; 32],
        disk_guid: [0x43; 16],
    };
    let built_cmp = build_guest_image(&spec_cmp).unwrap();
    let eq = compare_raw_images(&built_cmp.image_bytes, &built_cmp.image_bytes);
    assert!(eq.identical && eq.first_diff_offset.is_none());
    let mut mutated = built_cmp.image_bytes.clone();
    let gpt = fos_image::gpt::validate_gpt_image(&built_cmp.image_bytes).unwrap();
    let slot_a = gpt.partition("SLOT-A").expect("SLOT-A");
    let flip_offset = slot_a.byte_offset() + 17;
    mutated[flip_offset] ^= 0x5A;
    let diff = compare_raw_images(&built_cmp.image_bytes, &mutated);
    assert!(!diff.identical);
    assert_eq!(diff.first_diff_offset, Some(flip_offset));
    assert_eq!(diff.enclosing_partition.as_deref(), Some("SLOT-A"));
    assert_ne!(diff.byte_a, diff.byte_b);

    // Fresh-eyes regressions: provisioning sidecar must pass the same host-device/system-path
    // guardrail, and host_id must be properly JSON-escaped in to_canonical_json().
    let prov = HostProvisioningBundle::generate(
        "host-\"quoted\"\\slash",
        &[0xAA; 32],
        &[0xBB; 32],
        &[0xCC; 16],
    );
    let prov_json = prov.to_canonical_json();
    assert!(
        prov_json.contains("\"host_id\":\"host-\\\"quoted\\\"\\\\slash\""),
        "host_id was not JSON-escaped: {prov_json}"
    );
    let spec = ImageBuildSpec {
        arch: Arch::X86_64,
        init_elf: None,
        program: None,
        version: "1.0.0".into(),
        build_id: "guardrail-check".into(),
        slot_generation: 1,
        rollback_counter: 1,
        security_release: false,
        constellation_lock_sha256: sha256(b"lock"),
        format_table_sha256: sha256(b"fmt"),
        signing_seed: [0x51; 32],
        journal_key: [0x62; 32],
        disk_guid: [0x42; 16],
    };
    let built = build_guest_image(&spec).unwrap();
    let ok_img = env::temp_dir().join(format!("fos-guardrail-{}.img", std::process::id()));
    for bad_sidecar in [
        "/dev/sda",
        "/etc/passwd",
        "/var/db/pwn.json",
        "/tmp/../etc/pwn.json",
    ] {
        let res = install_to_disposable_image(
            &ok_img,
            Path::new(bad_sidecar),
            &built,
            &prov,
            InstallCutStage::BeforeWrite,
        );
        assert!(
            matches!(
                res,
                Err(InstallerError::RealDeviceTargetForbidden(_)
                    | InstallerError::InvalidTargetExtension(_))
            ),
            "forbidden provisioning sidecar {bad_sidecar} was not rejected: {res:?}"
        );
    }
}

#[test]
fn fos_c3vp_python_e2e_harness_passes() {
    let bin = env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-image").to_string());
    let repo_root = env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .expect("repo root")
                .to_path_buf()
        });
    let out = Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_rel01_g3_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_rel01_g3_e2e.py");
    assert!(
        out.status.success(),
        "test_rel01_g3_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
