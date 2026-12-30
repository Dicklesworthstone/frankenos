//! Release mode tests for `fos-image` (`fos-xfzvr`):
//! - real monolithic UEFI PE32+ `fos-boot.efi` formatted onto ESP-A & ESP-B with readback
//! - unexecuted slot-framing placeholder ELF renamed, explicitly recorded as `executed: false`,
//!   and refused if supplied as `--efi`, `--init`, or `--service`
//! - fail-closed digest pinning, wrong PE arch, public fixture seed, dirty git `--source`,
//!   and `cargo build -v` `rustc`-line compiler-settings extraction (no assumed defaults)

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fos_image::bootfs::{SlotLimits, hex_encode};
use fos_image::candidate::{
    Arch, DEFAULT_CHANNEL_SEED, VerifyError, build_unexecuted_slot_placeholder_elf64,
    is_slot_placeholder_elf, validate_efi_pe32_plus, verify_candidate_image,
};
use fos_image::ed25519_sign::public_key_from_seed;
use fos_image::gpt::{read_release_esp_loader, validate_gpt_image};
use fos_image::release::{
    NOT_SET, ReleaseBuildInputs, ReleaseError, build_release_bundle, inspect_clean_git_source,
    parse_cargo_build_log, verify_written_release_image_readback,
};
use fos_kernel_crypto::sha256::sha256;

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fos-image-rel-{label}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const RELEASE_SEED: [u8; 32] = [
    0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7, 0x08, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x80,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
];
const JOURNAL_KEY: [u8; 32] = [
    0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x80,
    0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0,
];

/// Build a small valid UEFI PE32+ application binary for testing (no external fixtures).
fn build_test_pe32_plus_efi(arch: Arch, payload_tag: &[u8]) -> Vec<u8> {
    let pe_off: usize = 0x80;
    let opt_size: usize = 240;
    let sec_off: usize = pe_off + 24 + opt_size; // 0x188
    let raw_off: usize = 0x200;
    let raw_size: usize = 0x200;
    let mut buf = vec![0u8; raw_off + raw_size];

    // DOS header
    buf[0..2].copy_from_slice(b"MZ");
    buf[60..64].copy_from_slice(&(pe_off as u32).to_le_bytes());

    // PE signature + COFF header (24 bytes)
    buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    buf[pe_off + 4..pe_off + 6].copy_from_slice(&arch.pe_machine().to_le_bytes());
    buf[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    buf[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
    buf[pe_off + 22..pe_off + 24].copy_from_slice(&0x0022u16.to_le_bytes()); // executable + large addr

    // Optional header PE32+ (240 bytes)
    let opt = pe_off + 24;
    buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
    buf[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes()); // IMAGE_SUBSYSTEM_EFI_APPLICATION
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // Single `.text` section header (40 bytes)
    buf[sec_off..sec_off + 8].copy_from_slice(b".text\0\0\0");
    buf[sec_off + 8..sec_off + 12].copy_from_slice(&(raw_size as u32).to_le_bytes()); // VirtualSize
    buf[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    buf[sec_off + 16..sec_off + 20].copy_from_slice(&(raw_size as u32).to_le_bytes()); // SizeOfRawData
    buf[sec_off + 20..sec_off + 24].copy_from_slice(&(raw_off as u32).to_le_bytes()); // PointerToRawData
    buf[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ

    // Deterministic section body
    let body_len = payload_tag.len().min(raw_size);
    buf[raw_off..raw_off + body_len].copy_from_slice(&payload_tag[..body_len]);
    buf
}

/// Build a small valid static-PIE userspace ELF64 distinct from the slot placeholder.
fn build_test_userspace_pie_elf(arch: Arch, tag: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    match arch {
        Arch::X86_64 => {
            code.extend_from_slice(&[0x31, 0xff, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x0f, 0x05])
        }
        Arch::Aarch64 => code.extend_from_slice(&[0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]),
    }
    code.extend_from_slice(b"USERSPACE-REAL-INIT:");
    code.extend_from_slice(tag);

    let code_off = 128u64;
    let load_len = code_off + code.len() as u64;
    let mut elf = vec![0u8; code_off as usize];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&arch.elf_machine().to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&code_off.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());

    let ph = 64usize;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    elf[ph + 32..ph + 40].copy_from_slice(&load_len.to_le_bytes());
    elf[ph + 40..ph + 48].copy_from_slice(&load_len.to_le_bytes());
    elf[ph + 48..ph + 56].copy_from_slice(&4096u64.to_le_bytes());

    elf.extend_from_slice(&code);
    assert!(!is_slot_placeholder_elf(&elf));
    elf
}

const DEFAULT_TEST_LOCK: &[u8] = b"schema = 1\n[suite]\nname = \"frankenos\"\n";

fn init_clean_git_repo_with_lock(dir: &Path, lock_bytes: Option<&[u8]>) -> (String, String) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .stdin(Stdio::null())
            .env("GIT_AUTHOR_NAME", "Release Test")
            .env("GIT_AUTHOR_EMAIL", "test@frankenos.invalid")
            .env("GIT_COMMITTER_NAME", "Release Test")
            .env("GIT_COMMITTER_EMAIL", "test@frankenos.invalid")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .expect("utf8")
            .trim()
            .to_string()
    };
    run(&["init", "-q"]);
    fs::write(dir.join("README.md"), b"clean test source\n").expect("write README");
    run(&["add", "README.md"]);
    if let Some(lock) = lock_bytes {
        fs::write(dir.join("constellation.lock"), lock).expect("write constellation.lock");
        run(&["add", "constellation.lock"]);
    }
    run(&["commit", "-q", "-m", "initial commit"]);
    let commit = run(&["rev-parse", "HEAD"]);
    let tree = run(&["rev-parse", "HEAD^{tree}"]);
    (commit, tree)
}

fn init_clean_git_repo(dir: &Path) -> (String, String) {
    init_clean_git_repo_with_lock(dir, Some(DEFAULT_TEST_LOCK))
}

fn sample_build_log_for_dir(
    boot_dir: &Path,
    target: &str,
    extra_flags: &str,
    bin_extra_flags: &str,
) -> Vec<u8> {
    let boot = boot_dir.display();
    format!(
        "   Compiling fos-kernel-crypto v0.1.0 (/work/crates/lab/fos-kernel-crypto)\n\
              Running `CARGO=/usr/bin/cargo /usr/bin/rustc --crate-name fos_kernel_crypto --edition=2024 crates/lab/fos-kernel-crypto/src/lib.rs --crate-type lib --target {target} -C opt-level=3`\n\
         Compiling fos-boot v0.1.0 ({boot})\n\
              Running `CARGO=/usr/bin/cargo /usr/bin/rustc --crate-name fos_boot --edition=2024 crates/frame/fos-boot/src/lib.rs --crate-type lib --target {target} {extra_flags} --check-cfg 'cfg(docsrs,test)'`\n\
              Running `CARGO=/usr/bin/cargo /usr/bin/rustc --crate-name fos_boot --edition=2024 crates/frame/fos-boot/src/main.rs --crate-type bin --target {target} {extra_flags} {bin_extra_flags}`\n\
         Finished `release` profile [optimized] target(s) in 1.23s\n"
    )
    .into_bytes()
}

fn sample_build_log(target: &str, extra_flags: &str, bin_extra_flags: &str) -> Vec<u8> {
    sample_build_log_for_dir(
        Path::new("/work/crates/frame/fos-boot"),
        target,
        extra_flags,
        bin_extra_flags,
    )
}

fn fos_image_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fos-image"))
}

struct CliFixture {
    _tmp: TempDir,
    repo: PathBuf,
    commit: String,
    tree: String,
    efi_path: PathBuf,
    efi_bytes: Vec<u8>,
    efi_sha: String,
    init_path: PathBuf,
    init_sha: String,
    service_path: PathBuf,
    service_sha: String,
    lock_path: PathBuf,
    lock_sha: String,
    seed_path: PathBuf,
    log_path: PathBuf,
    out_path: PathBuf,
    record_path: PathBuf,
}

impl CliFixture {
    fn new(label: &str, arch: Arch, extra_flags: &str, bin_extra_flags: &str) -> Self {
        let tmp = TempDir::new(label);
        let repo = tmp.path().join("src");
        fs::create_dir_all(&repo).expect("mkdir src");
        let (commit, tree) = init_clean_git_repo(&repo);

        let efi_bytes = build_test_pe32_plus_efi(arch, b"FOS-BOOT-MONOLITHIC-KERNEL-TEST");
        let efi_sha = hex_encode(&sha256(&efi_bytes));
        let efi_path = tmp.path().join("fos-boot.efi");
        fs::write(&efi_path, &efi_bytes).expect("write efi");

        let init_bytes = build_test_userspace_pie_elf(arch, b"init-v1");
        let init_sha = hex_encode(&sha256(&init_bytes));
        let init_path = tmp.path().join("init.elf");
        fs::write(&init_path, &init_bytes).expect("write init");

        let service_bytes = build_test_userspace_pie_elf(arch, b"consoled-v1");
        let service_sha = hex_encode(&sha256(&service_bytes));
        let service_path = tmp.path().join("consoled.elf");
        fs::write(&service_path, &service_bytes).expect("write service");

        let lock_bytes = DEFAULT_TEST_LOCK.to_vec();
        let lock_sha = hex_encode(&sha256(&lock_bytes));
        let lock_path = tmp.path().join("constellation.lock");
        fs::write(&lock_path, &lock_bytes).expect("write lock");

        let seed_path = tmp.path().join("release.seed");
        fs::write(&seed_path, RELEASE_SEED).expect("write seed");

        let boot_dir = repo.join("crates/frame/fos-boot");
        let log_bytes =
            sample_build_log_for_dir(&boot_dir, arch.uefi_target(), extra_flags, bin_extra_flags);
        let log_path = tmp.path().join("cargo-build.log");
        fs::write(&log_path, &log_bytes).expect("write log");

        let out_path = tmp.path().join(format!("release-{}.img", arch.as_str()));
        let record_path = tmp.path().join(format!("record-{}.json", arch.as_str()));

        Self {
            _tmp: tmp,
            repo,
            commit,
            tree,
            efi_path,
            efi_bytes,
            efi_sha,
            init_path,
            init_sha,
            service_path,
            service_sha,
            lock_path,
            lock_sha,
            seed_path,
            log_path,
            out_path,
            record_path,
        }
    }

    fn base_args(&self, arch: Arch) -> Vec<String> {
        vec![
            "build".into(),
            "--release".into(),
            "--arch".into(),
            arch.as_str().into(),
            "--out".into(),
            self.out_path.display().to_string(),
            "--record-out".into(),
            self.record_path.display().to_string(),
            "--efi".into(),
            self.efi_path.display().to_string(),
            "--expected-efi".into(),
            self.efi_sha.clone(),
            "--init".into(),
            self.init_path.display().to_string(),
            "--expected-init".into(),
            self.init_sha.clone(),
            "--lock".into(),
            self.lock_path.display().to_string(),
            "--expected-lock".into(),
            self.lock_sha.clone(),
            "--release-seed".into(),
            self.seed_path.display().to_string(),
            "--source".into(),
            self.repo.display().to_string(),
            "--build-log".into(),
            self.log_path.display().to_string(),
        ]
    }
}

#[test]
fn release_mode_builds_verifies_and_reads_back_efi_for_both_arches() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        let fx = CliFixture::new(
            &format!("clean-{}", arch.as_str()),
            arch,
            "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
            "-C lto=fat -C link-arg=/DEBUG:NONE",
        );
        let mut args = fx.base_args(arch);
        args.extend([
            "--service".into(),
            fx.service_path.display().to_string(),
            "--expected-service".into(),
            fx.service_sha.clone(),
        ]);

        let out = Command::new(fos_image_bin())
            .args(&args)
            .output()
            .expect("run fos-image build --release");
        assert!(
            out.status.success(),
            "release build failed for {}: stdout={} stderr={}",
            arch.as_str(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        let rec_on_disk = fs::read_to_string(&fx.record_path).expect("read --record-out");
        assert_eq!(rec_on_disk.trim(), stdout.trim());

        // Release record names the EFI as `kernel` and the placeholder separately as `slot_elf` (executed: false).
        let placeholder_sha = hex_encode(&sha256(&build_unexecuted_slot_placeholder_elf64(
            arch, "0.1.0-g1",
        )));
        assert_ne!(fx.efi_sha, placeholder_sha);
        assert!(stdout.contains("\"mode\":\"release\""));
        assert!(stdout.contains("\"slot_journal_key\":\"public_image_key\""));
        assert!(stdout.contains(&format!(
            "\"kernel\":{{\"role\":\"efi_kernel\",\"esp_path\":\"{}\",\"sha256\":\"{}\"",
            arch.efi_boot_path(),
            fx.efi_sha
        )));
        assert!(stdout.contains("\"readback_verified\":true"));
        assert!(stdout.contains(&format!(
            "\"slot_elf\":{{\"sha256\":\"{}\",\"executed\":false,\"status\":\"placeholder_not_started\"",
            placeholder_sha
        )));
        assert!(stdout.contains(&format!("\"init_sha256\":\"{}\"", fx.init_sha)));
        assert!(stdout.contains(&format!("\"service_sha256\":\"{}\"", fx.service_sha)));
        assert!(stdout.contains(&format!(
            "\"source\":{{\"commit\":\"{}\",\"tree\":\"{}\",\"dirty\":false}}",
            fx.commit, fx.tree
        )));
        assert!(stdout.contains(&format!("\"target\":\"{}\"", arch.uefi_target())));
        assert!(stdout.contains("\"opt_level\":\"3\""));
        assert!(stdout.contains("\"codegen_units\":\"1\""));
        assert!(stdout.contains("\"remap_path_prefix\":\"/src=/fos\""));
        assert!(stdout.contains("\"lto\":\"fat\""));
        assert!(stdout.contains("\"link_args\":\"/DEBUG:NONE\""));
        let expected_boot_dir = fx.repo.join("crates/frame/fos-boot");
        assert!(
            stdout.contains(&format!(
                "\"source_dir\":\"{}\"",
                expected_boot_dir.display()
            )),
            "stdout={stdout}"
        );

        // Independently read back the EFI binary from BOTH ESP-A and ESP-B of the written image!
        let disk_bytes = fs::read(&fx.out_path).expect("read finished image");
        let gpt = validate_gpt_image(&disk_bytes).expect("valid GPT");
        for part_name in ["ESP-A", "ESP-B"] {
            let part = gpt.partition(part_name).expect("ESP partition");
            let esp_slice = &disk_bytes[part.byte_offset()..part.byte_offset() + part.byte_len()];
            let extracted = read_release_esp_loader(
                esp_slice,
                part.first_lba as u32,
                arch.efi_boot_filename_83(),
            )
            .expect("extract EFI from finished image");
            assert_eq!(extracted, fx.efi_bytes.as_slice());
            assert_eq!(hex_encode(&sha256(extracted)), fx.efi_sha);
        }

        // Run `fos-image verify` with pinned release key, EFI, init, and service digests.
        let pk_hex = hex_encode(&public_key_from_seed(&RELEASE_SEED));
        let vout = Command::new(fos_image_bin())
            .args([
                "verify",
                "--image",
                &fx.out_path.display().to_string(),
                "--arch",
                arch.as_str(),
                "--release-key",
                &pk_hex,
                "--expected-efi",
                &fx.efi_sha,
                "--expected-init",
                &fx.init_sha,
                "--expected-service",
                &fx.service_sha,
            ])
            .output()
            .expect("run fos-image verify");
        assert!(
            vout.status.success(),
            "verify failed: stdout={} stderr={}",
            String::from_utf8_lossy(&vout.stdout),
            String::from_utf8_lossy(&vout.stderr)
        );
        let vstdout = String::from_utf8(vout.stdout).expect("utf8 verify stdout");
        assert!(vstdout.contains(&format!("\"kernel_efi_sha256\":\"{}\"", fx.efi_sha)));

        // Rebuilding to a second path produces byte-identical output.
        let second_out = fx._tmp.path().join(format!("second-{}.img", arch.as_str()));
        let mut args2 = args.clone();
        let out_idx = args2.iter().position(|a| a == "--out").unwrap() + 1;
        args2[out_idx] = second_out.display().to_string();
        let rec_idx = args2.iter().position(|a| a == "--record-out").unwrap() + 1;
        args2[rec_idx] = fx._tmp.path().join("record-2.json").display().to_string();
        let out2 = Command::new(fos_image_bin())
            .args(&args2)
            .output()
            .expect("second release build");
        assert!(out2.status.success());
        assert_eq!(disk_bytes, fs::read(&second_out).expect("read second img"));
    }
}

#[test]
fn release_mode_refuses_every_missing_required_input_without_writing_output() {
    let required_flags = [
        "--efi",
        "--expected-efi",
        "--init",
        "--expected-init",
        "--lock",
        "--expected-lock",
        "--release-seed",
        "--source",
        "--build-log",
    ];
    for omit in required_flags {
        let fx = CliFixture::new(
            &format!("omit-{}", omit.trim_start_matches('-')),
            Arch::X86_64,
            "-C opt-level=3",
            "",
        );
        let mut args = fx.base_args(Arch::X86_64);
        let pos = args.iter().position(|a| a == omit).expect("flag present");
        args.drain(pos..=pos + 1);

        let out = Command::new(fos_image_bin())
            .args(&args)
            .output()
            .expect("run fos-image");
        assert_eq!(out.status.code(), Some(1), "missing {omit} must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(omit),
            "refusal for missing {omit} must name the flag, got: {stderr}"
        );
        assert!(
            !fx.out_path.exists(),
            "output must not be created when {omit} is missing"
        );
    }

    // --service without --expected-service and vice versa are both refused.
    let fx = CliFixture::new("service-pair", Arch::X86_64, "-C opt-level=3", "");
    let mut only_svc = fx.base_args(Arch::X86_64);
    only_svc.extend(["--service".into(), fx.service_path.display().to_string()]);
    let out = Command::new(fos_image_bin())
        .args(&only_svc)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--expected-service"));
    assert!(!fx.out_path.exists());

    let mut only_pin = fx.base_args(Arch::X86_64);
    only_pin.extend(["--expected-service".into(), fx.service_sha.clone()]);
    let out = Command::new(fos_image_bin())
        .args(&only_pin)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--service"));
    assert!(!fx.out_path.exists());
}

#[test]
fn release_mode_refuses_planted_changed_byte_and_stale_inputs() {
    // Flip 1 byte in each pinned input (stale input vs digest) and verify refusal names the input.
    for (flag, which_file) in [
        ("--efi", "efi"),
        ("--init", "init"),
        ("--service", "service"),
        ("--lock", "lock"),
    ] {
        let fx = CliFixture::new(
            &format!("stale-{which_file}"),
            Arch::X86_64,
            "-C opt-level=3",
            "",
        );
        let mut args = fx.base_args(Arch::X86_64);
        args.extend([
            "--service".into(),
            fx.service_path.display().to_string(),
            "--expected-service".into(),
            fx.service_sha.clone(),
        ]);

        let target_path = match which_file {
            "efi" => &fx.efi_path,
            "init" => &fx.init_path,
            "service" => &fx.service_path,
            "lock" => &fx.lock_path,
            _ => unreachable!(),
        };
        let mut bytes = fs::read(target_path).expect("read target");
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01; // planted changed byte (stale input)
        fs::write(target_path, &bytes).expect("overwrite mutated input");

        let out = Command::new(fos_image_bin())
            .args(&args)
            .output()
            .expect("run fos-image");
        assert_eq!(out.status.code(), Some(1), "mutated {flag} must be refused");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(flag) && stderr.contains("digest mismatch"),
            "refusal must name {flag} digest mismatch, got: {stderr}"
        );
        assert!(
            !fx.out_path.exists(),
            "output must not be created when {flag} digest mismatches"
        );
    }
}

#[test]
fn release_mode_refuses_placeholder_wrong_pe_arch_and_public_fixture_seed() {
    // 1. Placeholder ELF passed as --efi (even with matching digest) -> refused.
    let fx = CliFixture::new("placeholder-efi", Arch::X86_64, "-C opt-level=3", "");
    let placeholder = build_unexecuted_slot_placeholder_elf64(Arch::X86_64, "0.1.0-g1");
    fs::write(&fx.efi_path, &placeholder).expect("write placeholder as efi");
    let mut args = fx.base_args(Arch::X86_64);
    let pin_idx = args.iter().position(|a| a == "--expected-efi").unwrap() + 1;
    args[pin_idx] = hex_encode(&sha256(&placeholder));
    let out = Command::new(fos_image_bin())
        .args(&args)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--efi") && stderr.contains("placeholder"),
        "got: {stderr}"
    );
    assert!(!fx.out_path.exists());

    // 2. Placeholder ELF passed as --init (even with matching digest) -> refused.
    let fx = CliFixture::new("placeholder-init", Arch::X86_64, "-C opt-level=3", "");
    fs::write(&fx.init_path, &placeholder).expect("write placeholder as init");
    let mut args = fx.base_args(Arch::X86_64);
    let pin_idx = args.iter().position(|a| a == "--expected-init").unwrap() + 1;
    args[pin_idx] = hex_encode(&sha256(&placeholder));
    let out = Command::new(fos_image_bin())
        .args(&args)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--init") && stderr.contains("placeholder"),
        "got: {stderr}"
    );
    assert!(!fx.out_path.exists());

    // 3. Wrong architecture in PE header (aarch64 PE passed for x86_64 release) -> refused.
    let fx = CliFixture::new("wrong-pe-arch", Arch::X86_64, "-C opt-level=3", "");
    let arm_pe = build_test_pe32_plus_efi(Arch::Aarch64, b"WRONG-ARCH-PE");
    fs::write(&fx.efi_path, &arm_pe).expect("write arm pe");
    let mut args = fx.base_args(Arch::X86_64);
    let pin_idx = args.iter().position(|a| a == "--expected-efi").unwrap() + 1;
    args[pin_idx] = hex_encode(&sha256(&arm_pe));
    let out = Command::new(fos_image_bin())
        .args(&args)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--efi") && stderr.contains("0xaa64"),
        "got: {stderr}"
    );
    assert!(!fx.out_path.exists());

    // 4. Non-UEFI PE subsystem (e.g. subsystem 3 Windows CUI) -> refused.
    let mut bad_subsys = build_test_pe32_plus_efi(Arch::X86_64, b"BAD-SUBSYS");
    bad_subsys[0x80 + 24 + 68..0x80 + 24 + 70].copy_from_slice(&3u16.to_le_bytes());
    assert!(validate_efi_pe32_plus(&bad_subsys, Arch::X86_64).is_err());

    // 5. Public DEFAULT_CHANNEL_SEED refused in release mode.
    let fx = CliFixture::new("default-seed", Arch::X86_64, "-C opt-level=3", "");
    fs::write(&fx.seed_path, DEFAULT_CHANNEL_SEED).expect("write public fixture seed");
    let out = Command::new(fos_image_bin())
        .args(fx.base_args(Arch::X86_64))
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--release-seed") && stderr.contains("DEFAULT_CHANNEL_SEED"),
        "got: {stderr}"
    );
    assert!(!fx.out_path.exists());
}

#[test]
fn release_mode_refuses_dirty_or_non_git_source_tree() {
    // 1. Untracked file makes git status --porcelain non-empty -> refused.
    let fx = CliFixture::new("dirty-untracked", Arch::X86_64, "-C opt-level=3", "");
    fs::write(fx.repo.join("stray.txt"), b"dirty\n").expect("write untracked");
    let out = Command::new(fos_image_bin())
        .args(fx.base_args(Arch::X86_64))
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--source") && stderr.contains("dirty"),
        "got: {stderr}"
    );
    assert!(!fx.out_path.exists());

    // 2. Modified tracked file -> refused.
    let fx = CliFixture::new("dirty-modified", Arch::X86_64, "-C opt-level=3", "");
    fs::write(fx.repo.join("README.md"), b"modified\n").expect("modify tracked");
    let err = inspect_clean_git_source(&fx.repo).expect_err("must reject modified tree");
    assert!(matches!(err, ReleaseError::DirtySourceTree(_)));

    // 3. Non-git directory -> refused.
    let plain = TempDir::new("non-git-src");
    let err = inspect_clean_git_source(plain.path()).expect_err("must reject non-git dir");
    assert!(matches!(err, ReleaseError::SourceGitFailed(_)));
}

#[test]
fn build_log_parser_records_observed_settings_never_defaults_and_refuses_missing_or_wrong_target() {
    // 1. No rustc lines -> did-not-run (exit code 2).
    let no_rustc = b"Finished `release` profile [optimized] target(s) in 0.12s\n";
    let err = parse_cargo_build_log(no_rustc, Arch::X86_64).expect_err("no rustc");
    assert!(err.is_did_not_run());
    assert_eq!(err.exit_code(), 2);

    // 2. Rustc lines present, but none for fos_boot -> did-not-run (exit code 2).
    let no_fos_boot = b"     Running `rustc --crate-name other_crate --target x86_64-unknown-uefi -C opt-level=3`\n";
    let err = parse_cargo_build_log(no_fos_boot, Arch::X86_64).expect_err("no fos_boot");
    assert!(err.is_did_not_run());
    assert_eq!(err.exit_code(), 2);

    // 3. Only lib fos_boot line, no bin line -> did-not-run (exit code 2).
    let lib_only = b"     Running `rustc --crate-name fos_boot --crate-type lib --target x86_64-unknown-uefi -C opt-level=3`\n";
    let err = parse_cargo_build_log(lib_only, Arch::X86_64).expect_err("lib only");
    assert!(err.is_did_not_run());
    assert_eq!(err.exit_code(), 2);

    // Verify CLI propagates exit code 2 + "did not run" JSON on missing fos_boot line.
    let fx = CliFixture::new("log-dnr", Arch::X86_64, "-C opt-level=3", "");
    fs::write(&fx.log_path, no_fos_boot).expect("write log without fos_boot");
    let out = Command::new(fos_image_bin())
        .args(fx.base_args(Arch::X86_64))
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"status\":\"did not run\""),
        "got: {stdout}"
    );
    assert!(!fx.out_path.exists());

    // 4. Wrong target in build log (aarch64 log for x86_64 release) -> exit code 1 refusal.
    let wrong_target_log = sample_build_log("aarch64-unknown-uefi", "-C opt-level=3", "");
    let err = parse_cargo_build_log(&wrong_target_log, Arch::X86_64).expect_err("wrong target");
    assert!(matches!(err, ReleaseError::BuildLogTargetMismatch { .. }));
    assert_eq!(err.exit_code(), 1);

    let fx = CliFixture::new("log-wrong-target", Arch::X86_64, "-C opt-level=3", "");
    fs::write(&fx.log_path, &wrong_target_log).expect("write wrong target log");
    let out = Command::new(fos_image_bin())
        .args(fx.base_args(Arch::X86_64))
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("target mismatch"));
    assert!(!fx.out_path.exists());

    // 5. Unset settings MUST be recorded literally as "not set", never guessed defaults.
    //    A log without Compiling/CARGO_MANIFEST_DIR/absolute path must record source_dir="not set".
    let bare_no_dir = b"     Running `rustc --crate-name fos_boot --crate-type bin src/main.rs --target x86_64-unknown-uefi`\n";
    let bare = parse_cargo_build_log(bare_no_dir, Arch::X86_64).expect("parse bare");
    assert_eq!(bare.target, "x86_64-unknown-uefi");
    assert_eq!(bare.opt_level, NOT_SET);
    assert_eq!(bare.codegen_units, NOT_SET);
    assert_eq!(bare.remap_path_prefix, NOT_SET);
    assert_eq!(bare.lto, NOT_SET);
    assert_eq!(bare.link_args, NOT_SET);
    assert_eq!(bare.source_dir, NOT_SET);

    //    CARGO_MANIFEST_DIR on the rustc line supplies absolute source_dir even without Compiling line.
    let manifest_env_log = b"     Running `CARGO_MANIFEST_DIR=/abs/tree/crates/frame/fos-boot rustc --crate-name fos_boot --crate-type bin src/main.rs --target x86_64-unknown-uefi -C link-arg=/DEBUG:NONE`\n";
    let from_env =
        parse_cargo_build_log(manifest_env_log, Arch::X86_64).expect("parse manifest env");
    assert_eq!(from_env.source_dir, "/abs/tree/crates/frame/fos-boot");
    assert_eq!(from_env.link_args, "/DEBUG:NONE");

    // 6. Changing ANY single compiler setting changes the recorded compiler_settings.
    let base_log = sample_build_log(
        "x86_64-unknown-uefi",
        "-C opt-level=3 -C codegen-units=1 --remap-path-prefix=/work=/fos",
        "-C lto=fat -C link-arg=/DEBUG:NONE",
    );
    let base = parse_cargo_build_log(&base_log, Arch::X86_64).expect("base");
    let changed_cgu = parse_cargo_build_log(
        &sample_build_log(
            "x86_64-unknown-uefi",
            "-C opt-level=3 -C codegen-units=4 --remap-path-prefix=/work=/fos",
            "-C lto=fat -C link-arg=/DEBUG:NONE",
        ),
        Arch::X86_64,
    )
    .expect("cgu");
    let changed_remap = parse_cargo_build_log(
        &sample_build_log(
            "x86_64-unknown-uefi",
            "-C opt-level=3 -C codegen-units=1 --remap-path-prefix=/other=/fos",
            "-C lto=fat -C link-arg=/DEBUG:NONE",
        ),
        Arch::X86_64,
    )
    .expect("remap");
    let changed_opt = parse_cargo_build_log(
        &sample_build_log(
            "x86_64-unknown-uefi",
            "-C opt-level=s -C codegen-units=1 --remap-path-prefix=/work=/fos",
            "-C lto=fat -C link-arg=/DEBUG:NONE",
        ),
        Arch::X86_64,
    )
    .expect("opt");
    let changed_lto = parse_cargo_build_log(
        &sample_build_log(
            "x86_64-unknown-uefi",
            "-C opt-level=3 -C codegen-units=1 --remap-path-prefix=/work=/fos",
            "-C lto=thin -C link-arg=/DEBUG:NONE",
        ),
        Arch::X86_64,
    )
    .expect("lto");
    let changed_link = parse_cargo_build_log(
        &sample_build_log(
            "x86_64-unknown-uefi",
            "-C opt-level=3 -C codegen-units=1 --remap-path-prefix=/work=/fos",
            "-C lto=fat -C link-arg=/DEBUG:NONE -C link-arg=/BREPRO",
        ),
        Arch::X86_64,
    )
    .expect("link");
    assert_ne!(base.codegen_units, changed_cgu.codegen_units);
    assert_ne!(base.remap_path_prefix, changed_remap.remap_path_prefix);
    assert_ne!(base.opt_level, changed_opt.opt_level);
    assert_ne!(base.lto, changed_lto.lto);
    assert_ne!(base.link_args, changed_link.link_args);
    assert_eq!(base.source_dir, "/work/crates/frame/fos-boot");
}

#[test]
fn finished_image_tamper_in_esp_a_or_esp_b_fails_readback_and_verify() {
    let tmp = TempDir::new("esp-tamper");
    let repo = tmp.path().join("src");
    fs::create_dir_all(&repo).expect("mkdir src");
    let _ = init_clean_git_repo(&repo);
    let source = inspect_clean_git_source(&repo).expect("clean source");

    let efi_bytes = build_test_pe32_plus_efi(Arch::X86_64, b"TAMPER-CHECK-EFI");
    let efi_sha = sha256(&efi_bytes);
    let init_bytes = build_test_userspace_pie_elf(Arch::X86_64, b"tamper-init");
    let init_sha = sha256(&init_bytes);
    let lock_bytes = DEFAULT_TEST_LOCK.to_vec();
    let lock_sha = sha256(&lock_bytes);
    let log = sample_build_log_for_dir(
        &repo.join("crates/frame/fos-boot"),
        "x86_64-unknown-uefi",
        "-C opt-level=3",
        "",
    );
    let cs = parse_cargo_build_log(&log, Arch::X86_64).expect("parse log");

    let output = build_release_bundle(ReleaseBuildInputs {
        arch: Arch::X86_64,
        efi_bytes,
        expected_efi: efi_sha,
        init_bytes,
        expected_init: init_sha,
        service: None,
        lock_bytes,
        expected_lock: lock_sha,
        signing_seed: RELEASE_SEED,
        source,
        compiler_settings: cs,
        version: "0.1.0-rel".into(),
        build_id: "rel-tamper-test".into(),
        slot_generation: 1,
        rollback_counter: 1,
        security_release: false,
        limits: SlotLimits::default(),
        journal_key: JOURNAL_KEY,
        disk_guid: [0x42; 16],
    })
    .expect("clean build_release_bundle");

    verify_written_release_image_readback(
        &output.built.image_bytes,
        Arch::X86_64,
        efi_sha,
        output.built.image_sha256,
    )
    .expect("clean readback passes");

    let gpt = validate_gpt_image(&output.built.image_bytes).expect("gpt");
    for part_name in ["ESP-A", "ESP-B"] {
        let mut tampered = output.built.image_bytes.clone();
        let part = gpt.partition(part_name).expect("part");
        // Flip a byte inside the EFI file data cluster (cluster 4 => data_start + 2 sectors).
        let efi_data_off = part.byte_offset() + (161 + 2) * 512 + 0x200;
        tampered[efi_data_off] ^= 0xff;

        assert!(
            verify_written_release_image_readback(
                &tampered,
                Arch::X86_64,
                efi_sha,
                sha256(&tampered),
            )
            .is_err(),
            "readback must reject tampered {part_name}"
        );
        assert_eq!(
            verify_candidate_image(
                &tampered,
                Arch::X86_64,
                Some(output.built.layout_identity),
                &[output.built.public_key],
                1,
                &JOURNAL_KEY,
            ),
            Err(VerifyError::EspMismatch),
            "verify_candidate_image must reject tampered {part_name}"
        );
    }
}

#[test]
fn rel03_scripts_read_2a_release_records_and_pass_unit_suite() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("workspace root");
    let check_script = workspace_root.join("scripts/check_rel03.py");
    let test_script = workspace_root.join("scripts/test_rel03_e2e.py");

    // 1. Run `Rel03UnitTests` from `scripts/test_rel03_e2e.py`.
    //    When `.git` is present (real checkout), run the entire `--unit` suite; on `.git`-less
    //    rsynced test roots (such as hz4 lane mirrors), run every test that does not require `ROOT/.git`
    //    so none of the REL.03 / fos-xfzvr controls are skipped.
    let uout = if workspace_root.join(".git").exists() {
        Command::new("python3")
            .args(["-IB", &test_script.display().to_string(), "--unit"])
            .stdin(Stdio::null())
            .output()
            .expect("run test_rel03_e2e.py --unit")
    } else {
        let scripts_dir = workspace_root.join("scripts");
        let runner = "import sys, unittest; sys.path.insert(0, sys.argv[1]); \
                      suite = unittest.defaultTestLoader.loadTestsFromNames(sys.argv[2:]); \
                      res = unittest.TextTestRunner(verbosity=2).run(suite); \
                      sys.exit(0 if res.wasSuccessful() else 1)";
        Command::new("python3")
            .args([
                "-IB",
                "-c",
                runner,
                &scripts_dir.display().to_string(),
                "test_rel03_e2e.Rel03UnitTests.test_clean_dsr_release_assembles_and_verifies",
                "test_rel03_e2e.Rel03UnitTests.test_fos_fyhu_omit_required_artifact_blocks_publication_and_retains_missing",
                "test_rel03_e2e.Rel03UnitTests.test_fos_xbbp_valid_checksum_paired_with_other_build_signature_rejected",
                "test_rel03_e2e.Rel03UnitTests.test_github_actions_provenance_rejected",
                "test_rel03_e2e.Rel03UnitTests.test_tampered_build_witness_provenance_and_leaves_rejected",
                "test_rel03_e2e.Rel03UnitTests.test_tampered_evidence_and_empty_qualification_table_rejected",
                "test_rel03_e2e.Rel03UnitTests.test_malformed_json_fails_closed",
                "test_rel03_e2e.Rel03UnitTests.test_fos_xfzvr_compiler_settings_from_release_record_fail_when_missing_unset_or_changed",
                "test_rel03_e2e.Rel03UnitTests.test_fos_mirt9_candidate_contract_unsigned_signed_and_unavailable_producer",
                "test_rel03_e2e.Rel03UnitTests.test_fos_fqgs5_signed_headers_and_metadata_never_qualify",
                "test_rel03_e2e.Rel03UnitTests.test_fos_mirt9_rejects_text_fixtures_swaps_links_permissions_extra_files_and_placeholders",
                "test_rel03_e2e.Rel03UnitTests.test_fos_mirt9_1e6x4_consumer_binding_rotation_relocation_and_interruption",
                "test_rel03_e2e.Rel03UnitTests.test_wave4_rel03_hardening_controls",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run non-git Rel03UnitTests")
    };
    assert!(
        uout.status.success(),
        "test_rel03_e2e.py unit suite failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&uout.stdout),
        String::from_utf8_lossy(&uout.stderr)
    );

    // Also run the 2-attempt frozen E2E harness (`run_e2e`) directly.
    let e2e_out = Command::new("python3")
        .args(["-IB", &test_script.display().to_string()])
        .stdin(Stdio::null())
        .output()
        .expect("run test_rel03_e2e.py");
    assert!(
        e2e_out.status.success(),
        "test_rel03_e2e.py E2E failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&e2e_out.stdout),
        String::from_utf8_lossy(&e2e_out.stderr)
    );

    // 2. End-to-end 2a -> 2b bridge: produce real Step 2a release records with `fos-image build --release`
    //    and feed them directly into `scripts/check_rel03.py`.
    let fx_x86 = CliFixture::new(
        "bridge-x86",
        Arch::X86_64,
        "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
        "-C lto=fat -C link-arg=/DEBUG:NONE",
    );
    let fx_arm = CliFixture::new(
        "bridge-arm",
        Arch::Aarch64,
        "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
        "-C lto=fat -C link-arg=/DEBUG:NONE",
    );
    for (fx, arch) in [(&fx_x86, Arch::X86_64), (&fx_arm, Arch::Aarch64)] {
        let out = Command::new(fos_image_bin())
            .args(fx.base_args(arch))
            .stdin(Stdio::null())
            .output()
            .expect("build --release");
        assert!(
            out.status.success(),
            "2a release build failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let bridge_dir = TempDir::new("rel03-bridge");
    let bundle_ok = bridge_dir.path().join("bundle-ok");
    let rec_x86_arg = format!("guest-x86_64.img={}", fx_x86.record_path.display());
    let rec_arm_arg = format!("guest-aarch64.img={}", fx_arm.record_path.display());

    // Assemble & verify using the real 2a release records -> must pass and report observed settings.
    let asm = Command::new("python3")
        .args([
            "-IB",
            &check_script.display().to_string(),
            "assemble",
            "--out",
            &bundle_ok.display().to_string(),
            "--build-id",
            "dsr-2a-2b-ok",
            "--source-commit",
            &fx_x86.commit,
            "--release-record",
            &rec_x86_arg,
            "--release-record",
            &rec_arm_arg,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("check_rel03 assemble");
    assert!(
        asm.status.success(),
        "check_rel03 assemble failed: stdout={} stderr={}",
        String::from_utf8_lossy(&asm.stdout),
        String::from_utf8_lossy(&asm.stderr)
    );
    let ver = Command::new("python3")
        .args([
            "-IB",
            &check_script.display().to_string(),
            "verify",
            "--bundle",
            &bundle_ok.display().to_string(),
            "--release-record",
            &rec_x86_arg,
            "--release-record",
            &rec_arm_arg,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("check_rel03 verify");
    assert!(
        ver.status.success(),
        "check_rel03 verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );
    let ver_stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_stdout.contains("\"codegen_units\": \"1\""));
    assert!(ver_stdout.contains("\"remap_path_prefix\": \"/src=/fos\""));
    assert!(ver_stdout.contains("\"lto\": \"fat\""));
    assert!(ver_stdout.contains("\"link_args\": \"/DEBUG:NONE\""));
    assert!(ver_stdout.contains("\"compiler_settings_compared_with\": \"release_record\""));
    assert!(ver_stdout.contains(&format!(
        "\"source_dir\": \"{}\"",
        fx_x86.repo.join("crates/frame/fos-boot").display()
    )));

    // Verifying without `--release-record` must explicitly report compared_with="nothing".
    let ver_norec = Command::new("python3")
        .args([
            "-IB",
            &check_script.display().to_string(),
            "verify",
            "--bundle",
            &bundle_ok.display().to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("check_rel03 verify without records");
    assert!(ver_norec.status.success());
    let ver_norec_stdout = String::from_utf8_lossy(&ver_norec.stdout);
    assert!(ver_norec_stdout.contains("\"compiler_settings_compared_with\": \"nothing\""));
    assert!(ver_norec_stdout.contains("compared with nothing"));

    // 3. Real 2a record with a changed setting (-C lto=thin) -> check_rel03 verify MUST fail!
    let fx_x86_thin = CliFixture::new(
        "bridge-x86-thin",
        Arch::X86_64,
        "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
        "-C lto=thin -C link-arg=/DEBUG:NONE",
    );
    let out_thin = Command::new(fos_image_bin())
        .args(fx_x86_thin.base_args(Arch::X86_64))
        .stdin(Stdio::null())
        .output()
        .expect("build thin");
    assert!(out_thin.status.success());
    let rec_x86_thin_arg = format!("guest-x86_64.img={}", fx_x86_thin.record_path.display());
    let ver_changed = Command::new("python3")
        .args([
            "-IB",
            &check_script.display().to_string(),
            "verify",
            "--bundle",
            &bundle_ok.display().to_string(),
            "--release-record",
            &rec_x86_thin_arg,
            "--release-record",
            &rec_arm_arg,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("check_rel03 verify changed");
    assert_eq!(ver_changed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ver_changed.stdout).contains("CompilerSettingsMismatch"));

    // 4. Real 2a record built WITHOUT -C codegen-units=1 / --remap-path-prefix ->
    //    2a records "not set", and check_rel03 MUST fail with CompilerSettingsNonCompliant
    //    while reporting the exact "not set" values it found!
    let fx_x86_unset = CliFixture::new("bridge-x86-unset", Arch::X86_64, "-C opt-level=3", "");
    let out_unset = Command::new(fos_image_bin())
        .args(fx_x86_unset.base_args(Arch::X86_64))
        .stdin(Stdio::null())
        .output()
        .expect("build unset");
    assert!(out_unset.status.success());
    let rec_x86_unset_arg = format!("guest-x86_64.img={}", fx_x86_unset.record_path.display());
    let bundle_unset = bridge_dir.path().join("bundle-unset");
    let asm_unset = Command::new("python3")
        .args([
            "-IB",
            &check_script.display().to_string(),
            "assemble",
            "--out",
            &bundle_unset.display().to_string(),
            "--build-id",
            "dsr-2a-2b-unset",
            "--source-commit",
            &fx_x86_unset.commit,
            "--release-record",
            &rec_x86_unset_arg,
            "--release-record",
            &rec_arm_arg,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("check_rel03 assemble unset");
    assert_eq!(asm_unset.status.code(), Some(1));
    let unset_stdout = String::from_utf8_lossy(&asm_unset.stdout);
    assert!(
        unset_stdout.contains("CompilerSettingsNonCompliant"),
        "got: {unset_stdout}"
    );
    assert!(
        unset_stdout.contains("\"codegen_units\": \"not set\""),
        "got: {unset_stdout}"
    );
    assert!(
        unset_stdout.contains("\"remap_path_prefix\": \"not set\""),
        "got: {unset_stdout}"
    );
    assert!(
        unset_stdout.contains("\"link_args\": \"not set\""),
        "got: {unset_stdout}"
    );

    // 5. Calling check_rel03 assemble with NO --release-record MUST fail with MissingCompilerSettings!
    let bundle_norec = bridge_dir.path().join("bundle-norec");
    let asm_norec = Command::new("python3")
        .args([
            "-IB",
            &check_script.display().to_string(),
            "assemble",
            "--out",
            &bundle_norec.display().to_string(),
            "--build-id",
            "dsr-2a-2b-norec",
            "--source-commit",
            &fx_x86.commit,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("check_rel03 assemble norec");
    assert_eq!(asm_norec.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&asm_norec.stdout).contains("MissingCompilerSettings"));

    // 6. Real 2a -> 2b `compare-release-records` CLI check:
    //    - same source_dir + identical EFI -> passes
    //    - different source_dir -> fails with DifferentSourceFolder ("different source folder")
    //    - same source_dir + 1 byte changed in `.text` -> fails with EfiBytesDiffer naming `.text` & offset
    let cmp_ok = Command::new("python3")
        .args([
            "-IB",
            &check_script.display().to_string(),
            "compare-release-records",
            "--record-a",
            &fx_x86.record_path.display().to_string(),
            "--record-b",
            &fx_x86.record_path.display().to_string(),
            "--efi-a",
            &fx_x86.efi_path.display().to_string(),
            "--efi-b",
            &fx_x86.efi_path.display().to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("compare-release-records ok");
    assert!(
        cmp_ok.status.success(),
        "compare-release-records ok failed: {}",
        String::from_utf8_lossy(&cmp_ok.stdout)
    );

    let fx_other_dir = CliFixture::new(
        "bridge-other-dir",
        Arch::X86_64,
        "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
        "-C lto=fat -C link-arg=/DEBUG:NONE",
    );
    assert!(
        Command::new(fos_image_bin())
            .args(fx_other_dir.base_args(Arch::X86_64))
            .stdin(Stdio::null())
            .output()
            .expect("build other dir")
            .status
            .success()
    );
    let cmp_diff_dir = Command::new("python3")
        .args([
            "-IB",
            &check_script.display().to_string(),
            "compare-release-records",
            "--record-a",
            &fx_x86.record_path.display().to_string(),
            "--record-b",
            &fx_other_dir.record_path.display().to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("compare-release-records diff dir");
    assert_eq!(cmp_diff_dir.status.code(), Some(1));
    let diff_dir_out = String::from_utf8_lossy(&cmp_diff_dir.stdout);
    assert!(
        diff_dir_out.contains("DifferentSourceFolder"),
        "got: {diff_dir_out}"
    );
    assert!(
        diff_dir_out.contains("different source folder"),
        "got: {diff_dir_out}"
    );

    // Build a second EFI from the SAME `--source` folder with 1 byte changed in `.text`.
    let fx_diff_efi = CliFixture::new(
        "bridge-diff-efi",
        Arch::X86_64,
        "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
        "-C lto=fat -C link-arg=/DEBUG:NONE",
    );
    let mut efi_b = fs::read(&fx_diff_efi.efi_path).expect("read efi");
    efi_b[0x205] ^= 0x55; // change byte inside `.text` at file offset 0x205
    fs::write(&fx_diff_efi.efi_path, &efi_b).expect("write mutated efi");
    let same_src_log = sample_build_log_for_dir(
        &fx_x86.repo.join("crates/frame/fos-boot"),
        Arch::X86_64.uefi_target(),
        "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
        "-C lto=fat -C link-arg=/DEBUG:NONE",
    );
    fs::write(&fx_diff_efi.log_path, &same_src_log).expect("write same-src log");
    let mut diff_args = fx_diff_efi.base_args(Arch::X86_64);
    let pin_idx = diff_args
        .iter()
        .position(|a| a == "--expected-efi")
        .unwrap()
        + 1;
    diff_args[pin_idx] = hex_encode(&sha256(&efi_b));
    let src_idx = diff_args.iter().position(|a| a == "--source").unwrap() + 1;
    diff_args[src_idx] = fx_x86.repo.display().to_string();
    assert!(
        Command::new(fos_image_bin())
            .args(&diff_args)
            .stdin(Stdio::null())
            .output()
            .expect("build diff efi")
            .status
            .success()
    );
    let cmp_diff_efi = Command::new("python3")
        .args([
            "-IB",
            &check_script.display().to_string(),
            "compare-release-records",
            "--record-a",
            &fx_x86.record_path.display().to_string(),
            "--record-b",
            &fx_diff_efi.record_path.display().to_string(),
            "--efi-a",
            &fx_x86.efi_path.display().to_string(),
            "--efi-b",
            &fx_diff_efi.efi_path.display().to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("compare-release-records diff efi");
    assert_eq!(cmp_diff_efi.status.code(), Some(1));
    let diff_efi_out = String::from_utf8_lossy(&cmp_diff_efi.stdout);
    assert!(
        diff_efi_out.contains("EfiBytesDiffer"),
        "got: {diff_efi_out}"
    );
    assert!(
        diff_efi_out.contains("\"first_diff_section\": \".text\""),
        "got: {diff_efi_out}"
    );
    assert!(
        diff_efi_out.contains("\"first_diff_offset\": 517"),
        "got: {diff_efi_out}"
    );
}

#[test]
fn release_mode_ties_build_log_source_dir_and_lock_to_source_tree() {
    // 1. Build log from a different folder than `--source/crates/frame/fos-boot` -> exit 1 naming both folders.
    let fx = CliFixture::new(
        "bind-other-log-dir",
        Arch::X86_64,
        "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
        "-C lto=fat -C link-arg=/DEBUG:NONE",
    );
    let foreign_boot = Path::new("/foreign-tree/crates/frame/fos-boot");
    let foreign_log = sample_build_log_for_dir(
        foreign_boot,
        Arch::X86_64.uefi_target(),
        "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
        "-C lto=fat -C link-arg=/DEBUG:NONE",
    );
    fs::write(&fx.log_path, &foreign_log).expect("write foreign log");
    let out = Command::new(fos_image_bin())
        .args(fx.base_args(Arch::X86_64))
        .stdin(Stdio::null())
        .output()
        .expect("run foreign log");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let canon_expected = fs::canonicalize(&fx.repo)
        .expect("canon repo")
        .join("crates/frame/fos-boot");
    assert!(
        stderr.contains(&canon_expected.display().to_string())
            && stderr.contains("/foreign-tree/crates/frame/fos-boot"),
        "error must name both folders, got: {stderr}"
    );
    assert!(!fx.out_path.exists());

    // 2. Build log with NO source folder ("not set") -> exit 2 ("did not run"), naming expected folder.
    let fx_nodir = CliFixture::new("bind-nodir", Arch::X86_64, "-C opt-level=3", "");
    let nodir_log = b"     Running `rustc --crate-name fos_boot --crate-type bin src/main.rs --target x86_64-unknown-uefi -C opt-level=3`\n";
    fs::write(&fx_nodir.log_path, nodir_log).expect("write nodir log");
    let out = Command::new(fos_image_bin())
        .args(fx_nodir.base_args(Arch::X86_64))
        .stdin(Stdio::null())
        .output()
        .expect("run nodir log");
    assert_eq!(out.status.code(), Some(2), "missing source_dir must exit 2");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("\"status\":\"did not run\""),
        "got: {stdout}"
    );
    assert!(stderr.contains("not set"), "got: {stderr}");
    assert!(!fx_nodir.out_path.exists());

    // 3. Symlinked `--source` alias resolves to the same path as the build log's folder -> ACCEPTED.
    #[cfg(unix)]
    {
        let fx_sym = CliFixture::new(
            "bind-symlink",
            Arch::X86_64,
            "-C opt-level=3 -C codegen-units=1 --remap-path-prefix /src=/fos",
            "-C lto=fat -C link-arg=/DEBUG:NONE",
        );
        let alias = fx_sym._tmp.path().join("src-alias");
        std::os::unix::fs::symlink(&fx_sym.repo, &alias).expect("symlink src-alias");
        let mut args = fx_sym.base_args(Arch::X86_64);
        let src_idx = args.iter().position(|a| a == "--source").unwrap() + 1;
        args[src_idx] = alias.display().to_string();
        let out = Command::new(fos_image_bin())
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .expect("run symlink alias");
        assert!(
            out.status.success(),
            "symlinked --source matching resolved build log folder must pass: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. Clean `--source` tree with NO `constellation.lock` -> exit 1 refusal.
    let fx_nolock = CliFixture::new("bind-nolock", Arch::X86_64, "-C opt-level=3", "");
    let nolock_repo = fx_nolock._tmp.path().join("repo-no-lock");
    fs::create_dir_all(&nolock_repo).expect("mkdir nolock repo");
    let _ = init_clean_git_repo_with_lock(&nolock_repo, None);
    let nolock_log = sample_build_log_for_dir(
        &nolock_repo.join("crates/frame/fos-boot"),
        Arch::X86_64.uefi_target(),
        "-C opt-level=3",
        "",
    );
    fs::write(&fx_nolock.log_path, &nolock_log).expect("write nolock log");
    let mut args = fx_nolock.base_args(Arch::X86_64);
    let src_idx = args.iter().position(|a| a == "--source").unwrap() + 1;
    args[src_idx] = nolock_repo.display().to_string();
    let out = Command::new(fos_image_bin())
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .expect("run nolock");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("constellation.lock") && stderr.contains("--source"),
        "got: {stderr}"
    );
    assert!(!fx_nolock.out_path.exists());

    // 5. Clean `--source` tree whose committed `constellation.lock` differs from `--lock`
    //    (even when `--expected-lock` matches `--lock`) -> exit 1 refusal.
    let fx_difflock = CliFixture::new("bind-difflock", Arch::X86_64, "-C opt-level=3", "");
    let other_lock = b"schema = 1\n[suite]\nname = \"other-tree-lock\"\n";
    fs::write(&fx_difflock.lock_path, other_lock).expect("write different --lock");
    let mut args = fx_difflock.base_args(Arch::X86_64);
    let pin_idx = args.iter().position(|a| a == "--expected-lock").unwrap() + 1;
    args[pin_idx] = hex_encode(&sha256(other_lock));
    let out = Command::new(fos_image_bin())
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .expect("run difflock");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--lock") && stderr.contains("constellation.lock"),
        "got: {stderr}"
    );
    assert!(!fx_difflock.out_path.exists());
    assert_release_esp_loader_and_build_log_reject_hidden_fat_dir_and_conflicting_compiling_dirs();
}

fn assert_release_esp_loader_and_build_log_reject_hidden_fat_dir_and_conflicting_compiling_dirs() {
    use fos_image::gpt::{QEMU_ESP_BYTES, SECTOR_SIZE, format_release_esp};

    let efi = build_test_pe32_plus_efi(Arch::X86_64, b"ESP-STRICT-PARSE-TEST");
    let name = Arch::X86_64.efi_boot_filename_83();
    let first_lba = 34u32;
    let mut esp = vec![0u8; QEMU_ESP_BYTES];
    format_release_esp(&mut esp, first_lba, name, &efi).expect("format release esp");
    assert_eq!(
        read_release_esp_loader(&esp, first_lba, name),
        Some(efi.as_slice())
    );

    // 1. Orphan allocated FAT cluster outside the walked EFI chain (even when both FAT copies match).
    let mut orphan_fat = esp.clone();
    let fat1_entry = SECTOR_SIZE + 200 * 2;
    let fat2_entry = (1 + 64) * SECTOR_SIZE + 200 * 2;
    orphan_fat[fat1_entry..fat1_entry + 2].copy_from_slice(&0xffffu16.to_le_bytes());
    orphan_fat[fat2_entry..fat2_entry + 2].copy_from_slice(&0xffffu16.to_le_bytes());
    assert_eq!(read_release_esp_loader(&orphan_fat, first_lba, name), None);

    // 2. Non-zero smuggled byte inside bytes 1..32 of a 0x00-terminated root directory slot.
    let mut dirty_tail = esp.clone();
    let root_off = (1 + 2 * 64) * SECTOR_SIZE;
    dirty_tail[root_off + 32 + 1] = 0x41;
    assert_eq!(read_release_esp_loader(&dirty_tail, first_lba, name), None);

    // 3. Corrupted `..` parent cluster pointer inside `\EFI\BOOT` (cluster 3).
    let data_off = 161 * SECTOR_SIZE;
    let boot_dir_off = data_off + SECTOR_SIZE;
    let mut bad_dotdot = esp.clone();
    bad_dotdot[boot_dir_off + 32 + 26..boot_dir_off + 32 + 28]
        .copy_from_slice(&99u16.to_le_bytes());
    assert_eq!(read_release_esp_loader(&bad_dotdot, first_lba, name), None);

    // 4. Non-zero file size on `.` entry inside `\EFI` (cluster 2).
    let mut bad_dot_size = esp.clone();
    bad_dot_size[data_off + 28..data_off + 32].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        read_release_esp_loader(&bad_dot_size, first_lba, name),
        None
    );

    // 5. Duplicate `.` entry inside `\EFI`.
    let mut dup_dot = esp.clone();
    let dot_entry = dup_dot[data_off..data_off + 32].to_vec();
    dup_dot[data_off + 96..data_off + 128].copy_from_slice(&dot_entry);
    assert_eq!(read_release_esp_loader(&dup_dot, first_lba, name), None);

    // 6. Build log parser: repeated identical `Compiling fos-boot` lines pass, while conflicting
    //    `Compiling fos-boot` directories in the same log must fail closed.
    let target = Arch::X86_64.uefi_target();
    let repeated_ok = format!(
        "   Compiling fos-boot v0.1.0 (/work/crates/frame/fos-boot)\n\
         Compiling fos-boot v0.1.0 (/work/crates/frame/./fos-boot/)\n\
              Running `rustc --crate-name fos_boot --crate-type bin crates/frame/fos-boot/src/main.rs --target {target} -C opt-level=3`\n"
    );
    let parsed_ok =
        parse_cargo_build_log(repeated_ok.as_bytes(), Arch::X86_64).expect("repeated same dir");
    assert_eq!(parsed_ok.source_dir, "/work/crates/frame/fos-boot");

    let conflicting = format!(
        "   Compiling fos-boot v0.1.0 (/other/crates/frame/fos-boot)\n\
         Compiling fos-boot v0.1.0 (/work/crates/frame/fos-boot)\n\
              Running `rustc --crate-name fos_boot --crate-type bin crates/frame/fos-boot/src/main.rs --target {target} -C opt-level=3`\n"
    );
    let err = parse_cargo_build_log(conflicting.as_bytes(), Arch::X86_64)
        .expect_err("conflicting Compiling fos-boot dirs must fail");
    assert!(
        matches!(err, ReleaseError::InvalidBuildLog(_)),
        "expected InvalidBuildLog, got {err:?}"
    );

    // 7. Conflicting CARGO_MANIFEST_DIR vs `Compiling fos-boot`, invalid relative CARGO_MANIFEST_DIR,
    //    and conflicting or empty `--crate-name` on one rustc line must fail closed.
    let aligned_env = format!(
        "   Compiling fos-boot v0.1.0 (/work/crates/frame/fos-boot)\n\
              Running `CARGO_MANIFEST_DIR=/work/crates/frame/./fos-boot rustc --crate-name fos_boot --crate-type bin src/main.rs --target {target} -C opt-level=3`\n"
    );
    assert_eq!(
        parse_cargo_build_log(aligned_env.as_bytes(), Arch::X86_64)
            .expect("matching CARGO_MANIFEST_DIR and Compiling dir")
            .source_dir,
        "/work/crates/frame/fos-boot"
    );
    let conflict_env = format!(
        "   Compiling fos-boot v0.1.0 (/other/crates/frame/fos-boot)\n\
              Running `CARGO_MANIFEST_DIR=/work/crates/frame/fos-boot rustc --crate-name fos_boot --crate-type bin src/main.rs --target {target} -C opt-level=3`\n"
    );
    assert!(matches!(
        parse_cargo_build_log(conflict_env.as_bytes(), Arch::X86_64),
        Err(ReleaseError::InvalidBuildLog(_))
    ));
    let relative_env = format!(
        "   Compiling fos-boot v0.1.0 (/work/crates/frame/fos-boot)\n\
              Running `CARGO_MANIFEST_DIR=relative/fos-boot rustc --crate-name fos_boot --crate-type bin src/main.rs --target {target} -C opt-level=3`\n"
    );
    assert!(matches!(
        parse_cargo_build_log(relative_env.as_bytes(), Arch::X86_64),
        Err(ReleaseError::InvalidBuildLog(_))
    ));
    for bad_crate_flag in [
        format!(
            "   Compiling fos-boot v0.1.0 (/work/crates/frame/fos-boot)\n\
                  Running `rustc --crate-name other --crate-name fos_boot --crate-type bin crates/frame/fos-boot/src/main.rs --target {target}`\n"
        ),
        format!(
            "   Compiling fos-boot v0.1.0 (/work/crates/frame/fos-boot)\n\
                  Running `rustc --crate-name= --crate-type bin crates/frame/fos-boot/src/main.rs --target {target}`\n"
        ),
    ] {
        assert!(
            matches!(
                parse_cargo_build_log(bad_crate_flag.as_bytes(), Arch::X86_64),
                Err(ReleaseError::InvalidBuildLog(_))
            ),
            "bad crate-name log was accepted: {bad_crate_flag}"
        );
    }

    // 8. `--source` pointing to a subdirectory of a clean git checkout must fail closed,
    //    while the repository root passes.
    let sub_tmp = TempDir::new("source-subdir");
    let repo_root = sub_tmp.path().join("repo");
    let sub_dir = repo_root.join("crates/sub");
    fs::create_dir_all(&sub_dir).expect("mkdir sub");
    let _ = init_clean_git_repo(&repo_root);
    fs::write(sub_dir.join("keep.txt"), b"ok\n").expect("write keep");
    let add_out = Command::new("git")
        .arg("-C")
        .arg(&repo_root)
        .args(["-c", "commit.gpgsign=false", "add", "crates/sub/keep.txt"])
        .stdin(Stdio::null())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .expect("git add");
    assert!(add_out.status.success());
    let commit_out = Command::new("git")
        .arg("-C")
        .arg(&repo_root)
        .args([
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "add subdir",
        ])
        .stdin(Stdio::null())
        .env("GIT_AUTHOR_NAME", "Release Test")
        .env("GIT_AUTHOR_EMAIL", "test@frankenos.invalid")
        .env("GIT_COMMITTER_NAME", "Release Test")
        .env("GIT_COMMITTER_EMAIL", "test@frankenos.invalid")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .expect("git commit");
    assert!(commit_out.status.success());
    assert!(inspect_clean_git_source(&repo_root).is_ok());
    assert!(matches!(
        inspect_clean_git_source(&sub_dir),
        Err(ReleaseError::SourceGitFailed(_))
    ));
}
