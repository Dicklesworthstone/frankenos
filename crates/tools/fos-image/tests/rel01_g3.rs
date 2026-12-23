//! `REL.01 G3` integration tests (`fos-34vy6`: `fos-dv1w`, `fos-1ga3`, `fos-c3vp`).
#![forbid(unsafe_code)]

use fos_image::bootfs::SlotLimits;
use fos_image::candidate::{Arch, ImageBuildSpec, build_guest_image};
use fos_image::installer::{
    HostProvisioningBundle, InstallCutStage, InstallerError, compare_raw_images,
    install_to_disposable_image, run_rel01_g3_case, validate_disposable_target_from,
};
use fos_image::journal::{JOURNAL_SEG1_OFFSET, JOURNAL_SEGMENT_BYTES};
use fos_kernel_crypto::sha256::sha256;
use std::env;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn fos_dv1w_fos_1ga3_disposable_installer_cuts_and_cross_root_double_build() {
    let r1 = run_rel01_g3_case("fos-dv1w").expect("fos-dv1w");
    assert!(r1.contains("\"status\":\"passed\""), "unexpected: {r1}");
    assert!(r1.contains("\"cuts_verified\":5"), "unexpected: {r1}");
    assert!(
        r1.contains("\"host_provisioning_external\":true"),
        "unexpected: {r1}"
    );

    let r2 = run_rel01_g3_case("fos-1ga3").expect("fos-1ga3");
    assert!(
        r2.contains("\"byte_for_byte_identical\":true"),
        "unexpected: {r2}"
    );
    assert!(
        r2.contains("\"divergence_input\":\"constellation.lock\""),
        "unexpected: {r2}"
    );

    // Raw cross-host image comparator: identical passes; 1-byte flip in SLOT-A localizes offset+partition!
    let spec_cmp = ImageBuildSpec {
        arch: Arch::X86_64,
        init_elf: None,
        service_elf: None,
        program: None,
        limits: SlotLimits::default(),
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
        service_elf: None,
        program: None,
        limits: SlotLimits::default(),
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

    // Fresh-eyes regressions: relative paths in a forbidden CWD and dangling ancestor
    // symlinks must both fail closed with RealDeviceTargetForbidden.
    for forbidden_cwd in ["/dev", "/etc", "/boot"] {
        let res = validate_disposable_target_from(Path::new(forbidden_cwd), Path::new("disk.img"));
        assert!(
            matches!(res, Err(InstallerError::RealDeviceTargetForbidden(_))),
            "relative target under {forbidden_cwd} was not rejected: {res:?}"
        );
    }
    let reg_root = env::temp_dir().join(format!("fos-rel01-g3-reg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&reg_root);
    fs::create_dir_all(&reg_root).expect("mkdir reg_root");
    let dangling_dir = reg_root.join("dangling_dir");
    symlink("/dev/fos-nonexistent-block-dev", &dangling_dir).expect("symlink dangling_dir");
    let dangling_res = install_to_disposable_image(
        &dangling_dir.join("nested/out.img"),
        &reg_root.join("prov.json"),
        &built,
        &prov,
        InstallCutStage::BeforeWrite,
    );
    assert!(
        matches!(
            dangling_res,
            Err(InstallerError::RealDeviceTargetForbidden(_))
        ),
        "dangling ancestor symlink was not rejected: {dangling_res:?}"
    );

    // Fresh-eyes regressions on fos-image CLI:
    // 1. `--program-arg` containing single quotes must produce valid RFC 8259 JSON (no `\'`).
    // 2. `inspect-journal` must reject split-brain duplicate generations (including even gen 4).
    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-image").to_string());
    let mut stub_elf = vec![0u8; 64];
    stub_elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    stub_elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    stub_elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    let elf_path = reg_root.join("prog.elf");
    fs::write(&elf_path, &stub_elf).expect("write stub elf");
    let cli_img = reg_root.join("cli-prog.img");
    let build_out = Command::new(&bin)
        .args([
            "build",
            "--arch",
            "x86_64",
            "--out",
            &cli_img.display().to_string(),
            "--program",
            &format!("bin/sh={}", elf_path.display()),
            "--program-arg",
            "-c",
            "--program-arg",
            "echo 'hi'",
        ])
        .output()
        .expect("run fos-image build");
    assert!(
        build_out.status.success(),
        "fos-image build failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let build_stdout = String::from_utf8_lossy(&build_out.stdout);
    assert!(
        build_stdout.contains("\"args\":[\"-c\",\"echo 'hi'\"]") && !build_stdout.contains("\\'"),
        "program_json emitted invalid JSON: {build_stdout}"
    );
    let verify_out = Command::new(&bin)
        .args([
            "verify",
            "--image",
            &cli_img.display().to_string(),
            "--arch",
            "x86_64",
        ])
        .output()
        .expect("run fos-image verify");
    assert!(
        verify_out.status.success(),
        "fos-image verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(
        verify_stdout.contains("\"args\":[\"-c\",\"echo 'hi'\"]") && !verify_stdout.contains("\\'"),
        "verify program_json emitted invalid JSON: {verify_stdout}"
    );

    // Stage and commit a trial so generation 4 (even) lands in seg0, then clone seg0 -> seg1
    // to build an even-generation split-brain journal and assert inspect-journal fails closed.
    let commit_out = Command::new(&bin)
        .args([
            "stage-trial",
            "--image",
            &cli_img.display().to_string(),
            "--arch",
            "x86_64",
            "--commit",
        ])
        .output()
        .expect("run fos-image stage-trial --commit");
    assert!(
        commit_out.status.success(),
        "fos-image stage-trial --commit failed: {}",
        String::from_utf8_lossy(&commit_out.stderr)
    );
    let mut split_disk = fs::read(&cli_img).expect("read committed image");
    let split_gpt = fos_image::gpt::validate_gpt_image(&split_disk).expect("gpt");
    let cold = split_gpt.partition("COLD-JOURNAL").expect("COLD-JOURNAL");
    let cold_off = cold.byte_offset();
    let seg0_copy = split_disk[cold_off..cold_off + JOURNAL_SEGMENT_BYTES].to_vec();
    split_disk
        [cold_off + JOURNAL_SEG1_OFFSET..cold_off + JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES]
        .copy_from_slice(&seg0_copy);
    let split_img = reg_root.join("split-even.img");
    fs::write(&split_img, &split_disk).expect("write split-even.img");
    let split_out = Command::new(&bin)
        .args([
            "inspect-journal",
            "--image",
            &split_img.display().to_string(),
        ])
        .output()
        .expect("run fos-image inspect-journal on split-brain image");
    assert!(
        !split_out.status.success(),
        "inspect-journal accepted even-generation split-brain: {}",
        String::from_utf8_lossy(&split_out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&split_out.stderr)
            .contains("conflicting journal segments both claim generation"),
        "unexpected split-brain stderr: {}",
        String::from_utf8_lossy(&split_out.stderr)
    );

    // 3. `inspect-journal` must fail closed cleanly (without slice-bounds panic) when a
    //    CRC-valid GPT image has a COLD-JOURNAL partition shorter than both segments.
    let mut short_disk = split_disk.clone();
    let mut short_parts = split_gpt.partitions.clone();
    let cold_part = short_parts
        .iter_mut()
        .find(|p| p.name == "COLD-JOURNAL")
        .expect("COLD-JOURNAL partition");
    cold_part.last_lba = cold_part.first_lba; // 1 sector (512 B) < 8192 + 512 B
    fos_image::gpt::write_gpt_tables(&mut short_disk, split_gpt.disk_guid, &short_parts)
        .expect("rewrite valid GPT with short COLD-JOURNAL");
    let short_img = reg_root.join("short-journal.img");
    fs::write(&short_img, &short_disk).expect("write short-journal.img");
    let short_out = Command::new(&bin)
        .args([
            "inspect-journal",
            "--image",
            &short_img.display().to_string(),
        ])
        .output()
        .expect("run fos-image inspect-journal on short COLD-JOURNAL");
    assert_eq!(
        short_out.status.code(),
        Some(1),
        "inspect-journal on short COLD-JOURNAL must return clean error exit 1: stderr={}",
        String::from_utf8_lossy(&short_out.stderr)
    );
    let short_stderr = String::from_utf8_lossy(&short_out.stderr);
    assert!(
        short_stderr.contains("COLD-JOURNAL partition too small")
            && !short_stderr.contains("panicked"),
        "unexpected short-journal stderr: {short_stderr}"
    );

    // 4. `stage-trial` must fail closed when combining `--commit` and `--remaining-attempts`.
    let conflict_out = Command::new(&bin)
        .args([
            "stage-trial",
            "--image",
            &cli_img.display().to_string(),
            "--arch",
            "x86_64",
            "--commit",
            "--remaining-attempts",
            "2",
        ])
        .output()
        .expect("run fos-image stage-trial conflicting flags");
    assert_eq!(conflict_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&conflict_out.stderr)
            .contains("cannot combine --commit and --remaining-attempts"),
        "unexpected conflict stderr: {}",
        String::from_utf8_lossy(&conflict_out.stderr)
    );
    let _ = fs::remove_dir_all(&reg_root);
}

#[test]
fn fos_c3vp_python_e2e_harness_passes() {
    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-image").to_string());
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
