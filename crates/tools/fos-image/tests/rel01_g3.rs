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
    assert_wave10_cli_and_installer_regressions(&bin, &reg_root, &spec_cmp);
    let _ = fs::remove_dir_all(&reg_root);
}

fn assert_wave10_cli_and_installer_regressions(bin: &str, root: &Path, base_spec: &ImageBuildSpec) {
    use fos_image::installer::{compare_image_files, compare_independent_builds};

    // 1. compare_independent_builds must attribute SlotLimits diffs to "slot_limits".
    let mut lim_spec = base_spec.clone();
    lim_spec.limits.net_uses = Some(7);
    let built_base = build_guest_image(base_spec).expect("build base");
    let built_lim = build_guest_image(&lim_spec).expect("build lim");
    let cmp_same = compare_independent_builds(
        &built_base.image_bytes,
        base_spec,
        &built_base.image_bytes,
        base_spec,
    );
    assert!(cmp_same.identical && cmp_same.attributed_input.is_none());
    let cmp_lim = compare_independent_builds(
        &built_base.image_bytes,
        base_spec,
        &built_lim.image_bytes,
        &lim_spec,
    );
    assert!(!cmp_lim.identical);
    assert_eq!(cmp_lim.attributed_input.as_deref(), Some("slot_limits"));

    // 2. compare_image_files must fail closed on non-regular files (directories) via is_file().
    let img_ok = root.join("w10-ok.img");
    let build_ok = Command::new(bin)
        .args([
            "build",
            "--arch",
            "x86_64",
            "--out",
            &img_ok.display().to_string(),
        ])
        .output()
        .expect("build w10-ok.img via CLI");
    assert!(
        build_ok.status.success(),
        "fos-image build failed: {}",
        String::from_utf8_lossy(&build_ok.stderr)
    );
    assert!(
        compare_image_files(&img_ok, &img_ok)
            .expect("compare identical")
            .identical
    );
    let non_reg_err = compare_image_files(root, &img_ok)
        .expect_err("directory must be rejected by compare_image_files");
    assert!(
        non_reg_err.contains("is not a regular file"),
        "expected is_file() refusal, got: {non_reg_err}"
    );
    // Verify the CLI-built image actually passes clean verify and inspect-journal before
    // testing duplicate flags (H-07: prevents key-mismatch shadowing).
    let img_ok_s = img_ok.display().to_string();
    let clean_verify = Command::new(bin)
        .args(["verify", "--image", &img_ok_s, "--arch", "x86_64"])
        .output()
        .expect("clean verify");
    assert!(
        clean_verify.status.success(),
        "clean verify failed: {}",
        String::from_utf8_lossy(&clean_verify.stderr)
    );
    let clean_inspect = Command::new(bin)
        .args(["inspect-journal", "--image", &img_ok_s])
        .output()
        .expect("clean inspect-journal");
    assert!(
        clean_inspect.status.success(),
        "clean inspect-journal failed: {}",
        String::from_utf8_lossy(&clean_inspect.stderr)
    );

    // 3. Duplicate single-valued flags across build / verify / stage-trial / inspect-journal
    //    must fail closed with the exact duplicate-flag diagnostic (H-07).
    let dup_out = root.join("w10-dup.img");
    let dup_out_s = dup_out.display().to_string();
    let dup_cases: &[(&[&str], &str)] = &[
        (
            &[
                "build", "--arch", "x86_64", "--arch", "aarch64", "--out", &dup_out_s,
            ],
            "provide --arch once",
        ),
        (
            &[
                "verify",
                "--image",
                &img_ok_s,
                "--arch",
                "x86_64",
                "--min-floor",
                "5",
                "--min-floor",
                "1",
            ],
            "provide --min-floor once",
        ),
        (
            &[
                "stage-trial",
                "--image",
                &img_ok_s,
                "--arch",
                "x86_64",
                "--trial-id",
                "10",
                "--trial-id",
                "20",
            ],
            "provide --trial-id once",
        ),
        (
            &[
                "inspect-journal",
                "--image",
                &img_ok_s,
                "--expected-gen",
                "9",
                "--expected-gen",
                "1",
            ],
            "provide --expected-gen once",
        ),
    ];
    for (args, expected_msg) in dup_cases {
        let out = Command::new(bin)
            .args(*args)
            .output()
            .expect("run duplicate flag case");
        assert_eq!(
            out.status.code(),
            Some(1),
            "duplicate flag case unexpectedly succeeded: {args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_msg),
            "duplicate flag case {args:?} missing expected stderr `{expected_msg}`: {stderr}"
        );
    }
    assert!(
        !dup_out.exists(),
        "duplicate-flag build must not write output"
    );

    // 4. inspect-journal must reject an authenticated wrong-parity stale segment (odd gen 1 in
    //    seg0 beside valid higher odd gen 3 in seg1).
    let parity_img = root.join("w10-parity.img");
    let build_p = Command::new(bin)
        .args([
            "build",
            "--arch",
            "x86_64",
            "--out",
            &parity_img.display().to_string(),
        ])
        .output()
        .expect("build parity img");
    assert!(build_p.status.success());
    let fresh_bytes = fs::read(&parity_img).expect("read fresh parity img");
    let fresh_gpt = fos_image::gpt::validate_gpt_image(&fresh_bytes).expect("gpt");
    let cold_off = fresh_gpt
        .partition("COLD-JOURNAL")
        .expect("COLD-JOURNAL")
        .byte_offset();
    let gen1_seg = fresh_bytes
        [cold_off + JOURNAL_SEG1_OFFSET..cold_off + JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES]
        .to_vec();

    let stage_p = Command::new(bin)
        .args([
            "stage-trial",
            "--image",
            &parity_img.display().to_string(),
            "--arch",
            "x86_64",
            "--remaining-attempts",
            "2",
        ])
        .output()
        .expect("stage-trial for gen 3");
    assert!(stage_p.status.success());
    let clean_inspect = Command::new(bin)
        .args([
            "inspect-journal",
            "--image",
            &parity_img.display().to_string(),
            "--expected-gen",
            "3",
        ])
        .output()
        .expect("clean inspect-journal");
    assert!(clean_inspect.status.success());

    let mut bad_parity = fs::read(&parity_img).expect("read staged parity img");
    bad_parity[cold_off..cold_off + JOURNAL_SEGMENT_BYTES].copy_from_slice(&gen1_seg);
    let bad_parity_path = root.join("w10-bad-parity.img");
    fs::write(&bad_parity_path, &bad_parity).expect("write bad parity img");
    let bad_inspect = Command::new(bin)
        .args([
            "inspect-journal",
            "--image",
            &bad_parity_path.display().to_string(),
        ])
        .output()
        .expect("inspect bad parity img");
    assert_eq!(bad_inspect.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_inspect.stderr)
            .contains("generation 1 placed in wrong segment 0"),
        "unexpected bad-parity stderr: {}",
        String::from_utf8_lossy(&bad_inspect.stderr)
    );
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

#[test]
fn disposable_guardrails_atomic_writes_and_slot_b_protection() {
    use fos_image::installer::{
        read_disposable_file, validate_disposable_target, write_disposable_file_atomic,
    };
    use std::os::unix::fs::MetadataExt;

    let root = env::temp_dir().join(format!(
        "fos-rel01-g3-guardrail-atomic-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir root");

    // 1. Case-folded host device/system roots must fail closed before canonicalization.
    for bad in [
        "/DEV/disk0.img",
        "/Private/Dev/disk0.img",
        "/ETC/hosts.img",
        "/VAR/db/disk.img",
        "/System/Library/disk.img",
    ] {
        assert!(
            matches!(
                validate_disposable_target(Path::new(bad)),
                Err(InstallerError::RealDeviceTargetForbidden(_))
            ),
            "case-folded forbidden path {bad} was accepted"
        );
    }

    // 2. Non-directory existing ancestor (ENOTDIR / regular file parent) must fail closed.
    let plain_file = root.join("not-a-dir");
    fs::write(&plain_file, b"regular").expect("write plain_file");
    assert!(
        matches!(
            validate_disposable_target(&plain_file.join("nested.img")),
            Err(InstallerError::RealDeviceTargetForbidden(_))
        ),
        "regular-file ancestor was accepted"
    );

    // 3. Symlink leaf must fail closed for read and atomic write without touching symlink target.
    let victim = root.join("victim.img");
    fs::write(&victim, b"do-not-touch").expect("write victim");
    let link = root.join("link.img");
    symlink(&victim, &link).expect("symlink leaf");
    assert!(matches!(
        read_disposable_file(&link),
        Err(InstallerError::RealDeviceTargetForbidden(_))
    ));
    assert!(matches!(
        write_disposable_file_atomic(&link, &["img"], b"overwrite"),
        Err(InstallerError::RealDeviceTargetForbidden(_))
    ));
    assert_eq!(fs::read(&victim).expect("read victim"), b"do-not-touch");

    // 4. Pre-planted predictable `.staging` symlinks cannot redirect unique staging files.
    let spec = ImageBuildSpec {
        arch: Arch::X86_64,
        init_elf: None,
        service_elf: None,
        program: None,
        limits: SlotLimits::default(),
        version: "1.0.0".into(),
        build_id: "atomic-check".into(),
        slot_generation: 1,
        rollback_counter: 1,
        security_release: false,
        constellation_lock_sha256: sha256(b"lock-atomic"),
        format_table_sha256: sha256(b"fmt-atomic"),
        signing_seed: [0x51; 32],
        journal_key: [0x62; 32],
        disk_guid: [0x44; 16],
    };
    let built = build_guest_image(&spec).expect("build guest image");
    let prov =
        HostProvisioningBundle::generate("host-atomic", &[0x11; 32], &[0x22; 32], &[0x33; 16]);
    let target_img = root.join("guest.img");
    let target_prov = root.join("guest.json");
    symlink(&victim, target_img.with_extension("img.staging")).expect("plant img.staging symlink");
    symlink(&victim, target_prov.with_extension("json.staging"))
        .expect("plant json.staging symlink");
    install_to_disposable_image(
        &target_img,
        &target_prov,
        &built,
        &prov,
        InstallCutStage::Complete,
    )
    .expect("unique staging ignores predictable symlink");
    assert_eq!(fs::read(&victim).expect("victim intact"), b"do-not-touch");
    assert_eq!(
        fs::read(&target_img).expect("target_img"),
        built.image_bytes
    );

    // 5. CLI `build` and `stage-trial`:
    //    - `build` refuses existing target without clobbering and leaves no staging files.
    //    - `stage-trial --commit` replaces atomically (new inode, not in-place O_TRUNC) and
    //      refuses a symlink image target.
    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-image").to_string());
    let cli_img = root.join("cli-atomic.img");
    let build_ok = Command::new(&bin)
        .args([
            "build",
            "--arch",
            "x86_64",
            "--out",
            &cli_img.display().to_string(),
        ])
        .output()
        .expect("run build");
    assert!(
        build_ok.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build_ok.stderr)
    );
    let initial_bytes = fs::read(&cli_img).expect("read initial cli_img");
    let build_dup = Command::new(&bin)
        .args([
            "build",
            "--arch",
            "x86_64",
            "--out",
            &cli_img.display().to_string(),
        ])
        .output()
        .expect("run duplicate build");
    assert!(!build_dup.status.success(), "duplicate build must refuse");
    assert_eq!(
        fs::read(&cli_img).expect("read preserved cli_img"),
        initial_bytes
    );

    let ino_before = fs::symlink_metadata(&cli_img).expect("meta before").ino();
    let stage_ok = Command::new(&bin)
        .args([
            "stage-trial",
            "--image",
            &cli_img.display().to_string(),
            "--arch",
            "x86_64",
            "--commit",
        ])
        .output()
        .expect("run stage-trial --commit");
    assert!(
        stage_ok.status.success(),
        "stage-trial --commit failed: {}",
        String::from_utf8_lossy(&stage_ok.stderr)
    );
    let ino_after = fs::symlink_metadata(&cli_img).expect("meta after").ino();
    assert_ne!(
        ino_before, ino_after,
        "stage-trial must atomically replace via rename rather than truncating in place"
    );
    // H-08: point symlink at a REAL valid fos-image build image so refusal proves
    // validate_disposable_target / read_disposable_file fired (not GPT validation on 12 bytes).
    let valid_sym_target = root.join("cli-valid-sym-target.img");
    let build_sym_t = Command::new(&bin)
        .args([
            "build",
            "--arch",
            "x86_64",
            "--out",
            &valid_sym_target.display().to_string(),
        ])
        .output()
        .expect("build valid_sym_target");
    assert!(build_sym_t.status.success());
    let sym_target_bytes_before = fs::read(&valid_sym_target).expect("read sym target before");
    let sym_target_ino_before = fs::symlink_metadata(&valid_sym_target)
        .expect("meta sym target before")
        .ino();
    let valid_link = root.join("valid-link.img");
    symlink(&valid_sym_target, &valid_link).expect("symlink to valid image");
    let stage_sym = Command::new(&bin)
        .args([
            "stage-trial",
            "--image",
            &valid_link.display().to_string(),
            "--arch",
            "x86_64",
        ])
        .output()
        .expect("run stage-trial on symlink to valid image");
    assert!(!stage_sym.status.success(), "stage-trial accepted symlink");
    let stage_sym_stderr = String::from_utf8_lossy(&stage_sym.stderr);
    assert!(
        stage_sym_stderr.contains("RealDeviceTargetForbidden"),
        "stage-trial symlink refusal must report RealDeviceTargetForbidden: {stage_sym_stderr}"
    );
    assert_eq!(
        fs::read(&valid_sym_target).expect("valid_sym_target bytes unchanged"),
        sym_target_bytes_before
    );
    assert_eq!(
        fs::symlink_metadata(&valid_sym_target)
            .expect("meta sym target after")
            .ino(),
        sym_target_ino_before
    );

    // Regression for installer.rs COLD-JOURNAL excluded_trial_id/excluded_digest byte offsets
    // (144..184, not 104..144): non-zero excluded_digest at 152..184 with excluded_trial_id == 0
    // at 144..152 MUST fail closed in unkeyed journal validation.
    let mut bad_excl_bytes = sym_target_bytes_before;
    let bad_gpt = validate_gpt_image(&bad_excl_bytes).expect("gpt");
    let cold_part = bad_gpt.partition("COLD-JOURNAL").expect("COLD-JOURNAL");
    let seg1_off = cold_part.byte_offset() + fos_image::journal::JOURNAL_SEG1_OFFSET;
    bad_excl_bytes[seg1_off + 144..seg1_off + 152].fill(0);
    bad_excl_bytes[seg1_off + 152] = 0xAA;
    let bad_excl_img = root.join("bad-excl-offset.img");
    fs::write(&bad_excl_img, &bad_excl_bytes).expect("write bad_excl_img");
    let excl_res = install_to_disposable_image(
        &bad_excl_img,
        &target_prov,
        &built,
        &prov,
        InstallCutStage::AfterSlotBWrite,
    );
    assert!(
        matches!(
            excl_res,
            Err(InstallerError::VerificationFailed(ref msg)) if msg.contains("excluded digest without failed trial ID")
        ),
        "expected COLD-JOURNAL excluded-digest offset refusal, got: {excl_res:?}"
    );

    // 6. AfterSlotBWrite MUST refuse to tear SLOT-B when COLD-JOURNAL shows SLOT-B is committed!
    let committed_b_bytes = fs::read(&cli_img).expect("read committed SLOT-B image");
    let cut_res = install_to_disposable_image(
        &cli_img,
        &target_prov,
        &built,
        &prov,
        InstallCutStage::AfterSlotBWrite,
    );
    assert!(
        matches!(cut_res, Err(InstallerError::VerificationFailed(_))),
        "AfterSlotBWrite must refuse tearing committed SLOT-B: {cut_res:?}"
    );
    assert_eq!(
        fs::read(&cli_img).expect("committed SLOT-B bytes preserved"),
        committed_b_bytes
    );

    // 7. AfterSlotBWrite MUST also refuse tearing SLOT-B when COLD-JOURNAL has an armed active
    //    Trial on SLOT-B (committed_slot=SlotA, state=Trial, candidate_slot=SlotB) or structurally
    //    corrupt COLD-JOURNAL segments (zero generation, wrong segment parity, non-zero reserved).
    let trial_img = root.join("cli-trial.img");
    let trial_build = Command::new(&bin)
        .args([
            "build",
            "--arch",
            "x86_64",
            "--out",
            &trial_img.display().to_string(),
        ])
        .output()
        .expect("run build for trial check");
    assert!(
        trial_build.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&trial_build.stderr)
    );
    let fresh_idle_bytes = fs::read(&trial_img).expect("read fresh idle image");
    let stage_trial_out = Command::new(&bin)
        .args([
            "stage-trial",
            "--image",
            &trial_img.display().to_string(),
            "--arch",
            "x86_64",
        ])
        .output()
        .expect("run stage-trial");
    assert!(
        stage_trial_out.status.success(),
        "stage-trial failed: {}",
        String::from_utf8_lossy(&stage_trial_out.stderr)
    );
    let armed_trial_bytes = fs::read(&trial_img).expect("read armed trial image");
    let trial_cut = install_to_disposable_image(
        &trial_img,
        &target_prov,
        &built,
        &prov,
        InstallCutStage::AfterSlotBWrite,
    );
    assert!(
        matches!(trial_cut, Err(InstallerError::VerificationFailed(_))),
        "AfterSlotBWrite must refuse tearing armed trial SLOT-B: {trial_cut:?}"
    );
    assert_eq!(
        fs::read(&trial_img).expect("armed trial bytes preserved"),
        armed_trial_bytes
    );

    let fresh_gpt = fos_image::gpt::validate_gpt_image(&fresh_idle_bytes).expect("fresh gpt");
    let cold_off = fresh_gpt
        .partition("COLD-JOURNAL")
        .expect("COLD-JOURNAL")
        .byte_offset();
    type JournalMut = (&'static str, fn(&mut [u8], usize));
    let mutations: [JournalMut; 3] = [
        ("zero-gen", |img, off| {
            img[off + JOURNAL_SEG1_OFFSET + 8..off + JOURNAL_SEG1_OFFSET + 16].fill(0);
        }),
        ("wrong-parity", |img, off| {
            let seg1 = img
                [off + JOURNAL_SEG1_OFFSET..off + JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES]
                .to_vec();
            img[off..off + JOURNAL_SEGMENT_BYTES].copy_from_slice(&seg1);
        }),
        ("nonzero-reserved", |img, off| {
            img[off + JOURNAL_SEG1_OFFSET + 200] = 0x55;
        }),
    ];
    for (label, mutate) in mutations {
        let mut corrupt = fresh_idle_bytes.clone();
        mutate(&mut corrupt, cold_off);
        let corrupt_path = root.join(format!("corrupt-cold-{label}.img"));
        fs::write(&corrupt_path, &corrupt).expect("write corrupt cold image");
        let res = install_to_disposable_image(
            &corrupt_path,
            &target_prov,
            &built,
            &prov,
            InstallCutStage::AfterSlotBWrite,
        );
        assert!(
            matches!(res, Err(InstallerError::VerificationFailed(_))),
            "AfterSlotBWrite accepted corrupt COLD-JOURNAL ({label}): {res:?}"
        );
        assert_eq!(
            fs::read(&corrupt_path).expect("corrupt image preserved"),
            corrupt
        );
    }

    // No leftover `.fos-staging.` files in root.
    let leftovers: Vec<_> = fs::read_dir(&root)
        .expect("read_dir root")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".fos-staging."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "leftover staging files: {leftovers:?}"
    );

    let _ = fs::remove_dir_all(&root);
}
