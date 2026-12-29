//! CLI entrypoint for `fos-image` (`REL.01` G1 + G2).
//!
//! Commands:
//!   fos-image build --arch <x86_64|aarch64> --out <path> [--lock <path>] [--init <path> [--service <path>]]
//!   fos-image build --arch <x86_64|aarch64> --out <path> --qemu-esp <path> --expected-esp <hex>
//!   fos-image build --release --arch <x86_64|aarch64> --out <path> --efi <path> --expected-efi <hex> --init <path> --expected-init <hex> [--service <path> --expected-service <hex>] --lock <path> --expected-lock <hex> --release-seed <path> --source <dir> --build-log <path> [--record-out <path>]
//!     Release EFI builds pass `-Clink-arg=/DEBUG:NONE` (with a fixed absolute source folder and
//!     matching toolchain path) so the PDB hash does not vary across runs. Without a PDB,
//!     `frame_evidence.pdb_names` cannot name the functions of a panic, so the QEMU lanes keep
//!     their normal build and only the release build gets `/DEBUG:NONE`.
//!   fos-image build --arch <x86_64|aarch64> --out <path> --program <path on the data volume>=<static ELF file> [--program-arg <text>]...
//!   Any build also takes what the slot lets its programs do: [--net-sink <ip:port|:port>]... [--net-uses <u64>] [--fs-uses <u64>]
//!   fos-image verify --image <path> --arch <x86_64|aarch64> [--expected-layout <hex>] [--expected-init <hex>] [--expected-service <hex>] [--expected-esp <hex>] [--expected-efi <hex>]
//!   fos-image stage-trial --image <path> --arch <x86_64|aarch64> [--trial-id <u64>] [--required-boots <1..=3>] [--remaining-attempts <0..=3>] [--version <str>] [--init <path>] [--release-seed <path>] [--corrupt-candidate] [--commit]
//!   fos-image inspect-journal --image <path> [--expected-gen <u64>] [--expected-slot <1|2>] [--expected-state <idle|staged|trial>] [--expected-remaining <u8>] [--expected-excluded <u64>]
//!   fos-image rel01 <case-id>
//!   fos-image rel01-g3 <case-id|all>
//!   fos-image compare-images --a <path> --b <path>
//!   fos-image sta08 <case-id|all>

#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fos_image::bootfs::{MAX_INIT_BYTES, ProgramPin, SlotLimits, hex_encode};
use fos_image::candidate::{
    Arch, DEFAULT_CHANNEL_SEED, DEFAULT_PAYLOAD_OFFSET, ENVELOPE_TOTAL_BYTES, ImageBuildSpec,
    Installation, VerifyError, build_guest_image, build_qemu_image, build_update,
    verify_candidate_image, verify_candidate_slot, verify_signed_slot_in_image,
};
use fos_image::ed25519_sign::public_key_from_seed;
use fos_image::gpt::{
    LayoutError, MAX_RELEASE_EFI_BYTES, QEMU_ESP_BYTES, QEMU_IMAGE_SECTORS, SECTOR_SIZE,
    default_partition_specs, validate_gpt_image, write_gpt_tables,
};
use fos_image::installer::{
    compare_image_files, read_disposable_file, validate_disposable_json_target,
    validate_disposable_target, write_disposable_file_atomic, write_new_disposable_file,
    write_new_disposable_json_file,
};
use fos_image::journal::{
    ColdUpdateJournal, DebitOutcome, JOURNAL_SEG1_OFFSET, JOURNAL_SEGMENT_BYTES, JournalError,
    JournalState, SlotId,
};
use fos_image::release::{
    ReleaseBuildInputs, ReleaseError, build_release_bundle, inspect_clean_git_source,
    parse_cargo_build_log, verify_written_release_image_readback,
};
use fos_image::update::{
    BootResult, FormatTable, SignedChannelIndex, UpdateEngine, WarmHealthDeclaration,
};
use fos_kernel_crypto::sha256::{Sha256, sha256};

const DEFAULT_JOURNAL_KEY: [u8; 32] = [
    0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x80,
    0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0,
];

fn default_spec(arch: Arch, lock_sha: [u8; 32], disk_tag: u8) -> ImageBuildSpec {
    let mut disk_guid = [
        0x46, 0x4f, 0x53, 0x21, 0x01, 0x02, 0x40, 0x03, 0x80, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        disk_tag,
    ];
    disk_guid[14] = arch as u8;
    ImageBuildSpec {
        arch,
        init_elf: None,
        service_elf: None,
        program: None,
        limits: SlotLimits::default(),
        version: "0.1.0-g1".to_string(),
        build_id: format!("rel01-{}-g1", arch.as_str()),
        slot_generation: 1,
        rollback_counter: 1,
        security_release: false,
        constellation_lock_sha256: lock_sha,
        format_table_sha256: sha256(b"FOS-FORMAT-TABLE-V1:witness=1,ext4=1,journal=1"),
        signing_seed: DEFAULT_CHANNEL_SEED,
        journal_key: DEFAULT_JOURNAL_KEY,
        disk_guid,
    }
}

fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", s.len()));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex character".to_string())?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex character".to_string())?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write for String is infallible"
                )]
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn read_artifact(path: &Path, flag: &str, limit: usize) -> Result<Vec<u8>, String> {
    let read_error = |e| format!("read {flag} {}: {e}", path.display());
    let metadata = fs::metadata(path).map_err(read_error)?;
    if !metadata.is_file() || !(1..=limit as u64).contains(&metadata.len()) {
        return Err(format!(
            "{flag} requires a regular file of 1..={limit} bytes"
        ));
    }
    let file = fs::File::open(path).map_err(read_error)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(format!("{flag} file length changed while reading"));
    }
    Ok(bytes)
}

fn init_json(digest: Option<[u8; 32]>) -> String {
    match digest {
        Some(d) => format!("\"{}\"", hex_encode(&d)),
        None => "null".into(),
    }
}

/// The largest file the guest's loader streams (`LOADED_FILE_MAX`).
const MAX_PROGRAM_BYTES: usize = 8 << 20;

/// Pin `VOLUME_PATH=FILE`. Only the digest goes into the slot; whoever
/// prepares the data volume puts the file there.
fn pin_program(arg: &str, args: &[String], arch: Arch) -> Result<ProgramPin, String> {
    let (path, file) = arg
        .split_once('=')
        .ok_or("--program takes <path on the data volume>=<file>")?;
    let elf = read_artifact(Path::new(file), "--program", MAX_PROGRAM_BYTES)?;
    // ET_EXEC or ET_DYN. Whether a fixed one fits its window is the guest's
    // check.
    let machine = arch.elf_machine().to_le_bytes();
    if elf.len() < 64
        || elf[..6] != *b"\x7fELF\x02\x01"
        || ![[2, 0], [3, 0]].contains(&[elf[16], elf[17]])
        || elf[18..20] != machine
    {
        return Err(format!(
            "--program requires an executable for {}",
            arch.as_str()
        ));
    }
    ProgramPin::new(path, sha256(&elf), args).map_err(|e| e.to_string())
}

fn program_json(pin: Option<&ProgramPin>) -> String {
    match pin {
        Some(pin) => {
            let args_json: Vec<String> = pin
                .args()
                .iter()
                .map(|a| format!("\"{}\"", json_escape(a)))
                .collect();
            format!(
                "{{\"path\":\"{}\",\"sha256\":\"{}\",\"args\":[{}]}}",
                json_escape(pin.path()),
                hex_encode(&pin.sha256),
                args_json.join(","),
            )
        }
        None => "null".into(),
    }
}

const MAX_LOCK_BYTES: usize = 4 << 20;
const MAX_BUILD_LOG_BYTES: usize = 16 << 20;
const MAX_IMAGE_BYTES: usize = 128 << 20;

fn release_fail(err: ReleaseError) -> (u8, String) {
    let status = if err.is_did_not_run() {
        "did not run"
    } else {
        "failed"
    };
    let msg = err.to_string();
    println!(
        "{{\"status\":\"{status}\",\"command\":\"build\",\"mode\":\"release\",\"reason\":\"{}\"}}",
        json_escape(&msg)
    );
    (err.exit_code(), msg)
}

fn cmd_build(args: &[String]) -> Result<(), (u8, String)> {
    let mut release_mode = false;
    let mut arch_s: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut record_out_path: Option<PathBuf> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut expected_lock: Option<[u8; 32]> = None;
    let mut efi_path: Option<PathBuf> = None;
    let mut expected_efi: Option<[u8; 32]> = None;
    let mut init_path: Option<PathBuf> = None;
    let mut expected_init: Option<[u8; 32]> = None;
    let mut service_path: Option<PathBuf> = None;
    let mut expected_service: Option<[u8; 32]> = None;
    let mut program = None;
    let mut program_args = Vec::new();
    let mut esp_path = None;
    let mut esp_pin = None;
    let mut seed_path: Option<PathBuf> = None;
    let mut source_dir: Option<PathBuf> = None;
    let mut build_log_path: Option<PathBuf> = None;
    let mut version_override: Option<String> = None;
    let mut build_id_override: Option<String> = None;
    let mut slot_generation_override: Option<u64> = None;
    let mut rollback_counter_override: Option<u64> = None;
    let mut security_release = false;
    let mut limits = SlotLimits::default();
    let mut i = 0usize;
    let fail = |msg: String| (1u8, msg);
    while i < args.len() {
        match args[i].as_str() {
            "--release" => {
                release_mode = true;
                i += 1;
            }
            "--arch" if i + 1 < args.len() && arch_s.is_none() => {
                arch_s = Some(args[i + 1].clone());
                i += 2;
            }
            "--arch" => return Err(fail("provide --arch once".into())),
            "--net-sink" if i + 1 < args.len() => {
                limits.net_sinks.push(args[i + 1].clone());
                i += 2;
            }
            "--net-sink" => return Err(fail("--net-sink needs ip:port or :port".into())),
            "--net-uses" if i + 1 < args.len() && limits.net_uses.is_none() => {
                let uses = args[i + 1].parse::<u64>();
                limits.net_uses = Some(uses.map_err(|e| fail(format!("--net-uses: {e}")))?);
                i += 2;
            }
            "--net-uses" => return Err(fail("provide --net-uses once with a number".into())),
            "--fs-uses" if i + 1 < args.len() && limits.fs_uses.is_none() => {
                let uses = args[i + 1].parse::<u64>();
                limits.fs_uses = Some(uses.map_err(|e| fail(format!("--fs-uses: {e}")))?);
                i += 2;
            }
            "--fs-uses" => return Err(fail("provide --fs-uses once with a number".into())),
            "--release-seed" if i + 1 < args.len() && seed_path.is_none() => {
                seed_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--release-seed" => {
                return Err(fail(
                    "provide --release-seed once with a 32-byte seed file".into(),
                ));
            }
            "--out" if i + 1 < args.len() && out_path.is_none() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out" => return Err(fail("provide --out once with a file path".into())),
            "--record-out" if i + 1 < args.len() && record_out_path.is_none() => {
                record_out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--record-out" => {
                return Err(fail("provide --record-out once with a file path".into()));
            }
            "--lock" if i + 1 < args.len() && lock_path.is_none() => {
                lock_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--lock" => return Err(fail("provide --lock once with a file path".into())),
            "--expected-lock" if i + 1 < args.len() && expected_lock.is_none() => {
                expected_lock = Some(
                    parse_hex32(&args[i + 1]).map_err(|e| fail(format!("--expected-lock: {e}")))?,
                );
                i += 2;
            }
            "--expected-lock" => {
                return Err(fail(
                    "provide --expected-lock once with a 64-hex SHA-256".into(),
                ));
            }
            "--efi" if i + 1 < args.len() && efi_path.is_none() => {
                efi_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--efi" => return Err(fail("provide --efi once with a PE32+ EFI path".into())),
            "--expected-efi" if i + 1 < args.len() && expected_efi.is_none() => {
                expected_efi = Some(
                    parse_hex32(&args[i + 1]).map_err(|e| fail(format!("--expected-efi: {e}")))?,
                );
                i += 2;
            }
            "--expected-efi" => {
                return Err(fail(
                    "provide --expected-efi once with a 64-hex SHA-256".into(),
                ));
            }
            "--init" if i + 1 < args.len() && init_path.is_none() => {
                init_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--init" => return Err(fail("provide --init once with an ELF path".into())),
            "--expected-init" if i + 1 < args.len() && expected_init.is_none() => {
                expected_init = Some(
                    parse_hex32(&args[i + 1]).map_err(|e| fail(format!("--expected-init: {e}")))?,
                );
                i += 2;
            }
            "--expected-init" => {
                return Err(fail(
                    "provide --expected-init once with a 64-hex SHA-256".into(),
                ));
            }
            "--service" if i + 1 < args.len() && service_path.is_none() => {
                service_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--service" => return Err(fail("provide --service once with an ELF path".into())),
            "--expected-service" if i + 1 < args.len() && expected_service.is_none() => {
                expected_service = Some(
                    parse_hex32(&args[i + 1])
                        .map_err(|e| fail(format!("--expected-service: {e}")))?,
                );
                i += 2;
            }
            "--expected-service" => {
                return Err(fail(
                    "provide --expected-service once with a 64-hex SHA-256".into(),
                ));
            }
            "--source" if i + 1 < args.len() && source_dir.is_none() => {
                source_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--source" => return Err(fail("provide --source once with a directory".into())),
            "--build-log" if i + 1 < args.len() && build_log_path.is_none() => {
                build_log_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--build-log" => return Err(fail("provide --build-log once with a file path".into())),
            "--version" if i + 1 < args.len() && version_override.is_none() => {
                version_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--build-id" if i + 1 < args.len() && build_id_override.is_none() => {
                build_id_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--slot-generation" if i + 1 < args.len() && slot_generation_override.is_none() => {
                let g = args[i + 1]
                    .parse::<u64>()
                    .map_err(|e| fail(format!("--slot-generation: {e}")))?;
                slot_generation_override = Some(g);
                i += 2;
            }
            "--rollback-counter" if i + 1 < args.len() && rollback_counter_override.is_none() => {
                let r = args[i + 1]
                    .parse::<u64>()
                    .map_err(|e| fail(format!("--rollback-counter: {e}")))?;
                rollback_counter_override = Some(r);
                i += 2;
            }
            "--security-release" => {
                security_release = true;
                i += 1;
            }
            "--program" if i + 1 < args.len() && program.is_none() => {
                program = Some(args[i + 1].as_str());
                i += 2;
            }
            "--program" => return Err(fail("provide --program once".into())),
            "--program-arg" if i + 1 < args.len() && program.is_some() => {
                program_args.push(args[i + 1].clone());
                i += 2;
            }
            "--program-arg" => return Err(fail("--program-arg follows --program".into())),
            "--qemu-esp" if i + 1 < args.len() && esp_path.is_none() => {
                esp_path = Some(Path::new(&args[i + 1]));
                i += 2;
            }
            "--expected-esp" if i + 1 < args.len() && esp_pin.is_none() => {
                esp_pin = Some(parse_hex32(&args[i + 1]).map_err(fail)?);
                i += 2;
            }
            other => return Err(fail(format!("unknown argument: {other}"))),
        }
    }

    if release_mode {
        if esp_path.is_some() || esp_pin.is_some() {
            return Err(release_fail(ReleaseError::InvalidArgument(
                "--qemu-esp/--expected-esp cannot be used in --release mode; pass --efi and --expected-efi".into(),
            )));
        }
        if program.is_some() || !program_args.is_empty() {
            return Err(release_fail(ReleaseError::InvalidArgument(
                "--program cannot be used in --release mode; pass --init and --expected-init"
                    .into(),
            )));
        }
        let arch = match arch_s.as_deref() {
            Some(s) => Arch::from_name(s).ok_or_else(|| {
                release_fail(ReleaseError::InvalidArgument(
                    "invalid --arch (expected x86_64 or aarch64)".into(),
                ))
            })?,
            None => return Err(release_fail(ReleaseError::MissingInput("--arch"))),
        };
        let out = out_path.ok_or_else(|| release_fail(ReleaseError::MissingInput("--out")))?;
        validate_disposable_target(&out)
            .map_err(|e| release_fail(ReleaseError::InvalidArgument(e.to_string())))?;
        let precheck_new_output = |path: &Path, flag: &str| -> Result<(), (u8, String)> {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && !fs::metadata(parent).is_ok_and(|m| m.is_dir())
            {
                return Err(release_fail(ReleaseError::InvalidArgument(format!(
                    "{flag} parent directory `{}` does not exist",
                    parent.display()
                ))));
            }
            match fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Ok(_) => Err(release_fail(ReleaseError::InvalidArgument(format!(
                    "{flag} output `{}` already exists; refusing to overwrite",
                    path.display()
                )))),
                Err(e) => Err(release_fail(ReleaseError::InvalidArgument(format!(
                    "stat {flag} `{}`: {e}",
                    path.display()
                )))),
            }
        };
        precheck_new_output(&out, "--out")?;
        if let Some(rec_path) = record_out_path.as_deref() {
            validate_disposable_json_target(rec_path)
                .map_err(|e| release_fail(ReleaseError::InvalidArgument(e.to_string())))?;
            if rec_path == out.as_path() {
                return Err(release_fail(ReleaseError::InvalidArgument(
                    "--record-out must differ from --out".into(),
                )));
            }
            precheck_new_output(rec_path, "--record-out")?;
        }
        let efi_p = efi_path.ok_or_else(|| release_fail(ReleaseError::MissingInput("--efi")))?;
        let efi_pin = expected_efi
            .ok_or_else(|| release_fail(ReleaseError::MissingInput("--expected-efi")))?;
        let init_p = init_path.ok_or_else(|| release_fail(ReleaseError::MissingInput("--init")))?;
        let init_pin = expected_init
            .ok_or_else(|| release_fail(ReleaseError::MissingInput("--expected-init")))?;
        let service = match (service_path, expected_service) {
            (None, None) => None,
            (Some(p), Some(pin)) => {
                let bytes = read_artifact(&p, "--service", MAX_INIT_BYTES)
                    .map_err(|e| release_fail(ReleaseError::InvalidArgument(e)))?;
                Some((bytes, pin))
            }
            (Some(_), None) => {
                return Err(release_fail(ReleaseError::MissingInput(
                    "--expected-service",
                )));
            }
            (None, Some(_)) => {
                return Err(release_fail(ReleaseError::MissingInput("--service")));
            }
        };
        let lock_p = lock_path.ok_or_else(|| release_fail(ReleaseError::MissingInput("--lock")))?;
        let lock_pin = expected_lock
            .ok_or_else(|| release_fail(ReleaseError::MissingInput("--expected-lock")))?;
        let seed_p =
            seed_path.ok_or_else(|| release_fail(ReleaseError::MissingInput("--release-seed")))?;
        let src_p =
            source_dir.ok_or_else(|| release_fail(ReleaseError::MissingInput("--source")))?;
        let log_p = build_log_path
            .ok_or_else(|| release_fail(ReleaseError::MissingInput("--build-log")))?;

        let signing_seed: [u8; 32] = read_artifact(&seed_p, "--release-seed", 32)
            .map_err(|e| release_fail(ReleaseError::InvalidArgument(e)))?
            .try_into()
            .map_err(|_| {
                release_fail(ReleaseError::InvalidArgument(
                    "--release-seed requires exactly 32 bytes".into(),
                ))
            })?;
        let lock_bytes = read_artifact(&lock_p, "--lock", MAX_LOCK_BYTES)
            .map_err(|e| release_fail(ReleaseError::InvalidArgument(e)))?;
        let efi_bytes = read_artifact(&efi_p, "--efi", MAX_RELEASE_EFI_BYTES)
            .map_err(|e| release_fail(ReleaseError::InvalidArgument(e)))?;
        let init_bytes = read_artifact(&init_p, "--init", MAX_INIT_BYTES)
            .map_err(|e| release_fail(ReleaseError::InvalidArgument(e)))?;
        let log_bytes = read_artifact(&log_p, "--build-log", MAX_BUILD_LOG_BYTES)
            .map_err(|e| release_fail(ReleaseError::InvalidArgument(e)))?;

        let source = inspect_clean_git_source(&src_p).map_err(release_fail)?;
        let compiler_settings = parse_cargo_build_log(&log_bytes, arch).map_err(release_fail)?;

        let mut base = default_spec(arch, lock_pin, 0x10);
        if let Some(v) = version_override {
            base.version = v;
        }
        if let Some(b) = build_id_override {
            base.build_id = b;
        } else {
            base.build_id = format!("rel03-{}-release", arch.as_str());
        }
        if let Some(g) = slot_generation_override {
            base.slot_generation = g;
        }
        if let Some(r) = rollback_counter_override {
            base.rollback_counter = r;
        }
        let inputs = ReleaseBuildInputs {
            arch,
            efi_bytes,
            expected_efi: efi_pin,
            init_bytes,
            expected_init: init_pin,
            service,
            lock_bytes,
            expected_lock: lock_pin,
            signing_seed,
            source,
            compiler_settings,
            version: base.version,
            build_id: base.build_id,
            slot_generation: base.slot_generation,
            rollback_counter: base.rollback_counter,
            security_release,
            limits,
            journal_key: base.journal_key,
            disk_guid: base.disk_guid,
        };
        let output = build_release_bundle(inputs).map_err(release_fail)?;
        write_new_disposable_file(&out, &output.built.image_bytes).map_err(|e| {
            release_fail(ReleaseError::BuildVerifyFailed(format!(
                "write {}: {e}",
                out.display()
            )))
        })?;
        // Read back the finished disk image from `--out` and compare the EFI digest on ESP-A & ESP-B.
        let on_disk = read_disposable_file(&out).map_err(|e| {
            release_fail(ReleaseError::ReadbackMismatch(format!(
                "read back {}: {e}",
                out.display()
            )))
        })?;
        verify_written_release_image_readback(
            &on_disk,
            arch,
            output.record.kernel_efi_sha256,
            output.record.image_sha256,
        )
        .map_err(release_fail)?;
        let record_json = output.record.to_canonical_json();
        if let Some(rec_path) = record_out_path.as_deref() {
            let mut body = record_json.clone();
            body.push('\n');
            write_new_disposable_json_file(rec_path, body.as_bytes()).map_err(|e| {
                release_fail(ReleaseError::BuildVerifyFailed(format!(
                    "write {}: {e}",
                    rec_path.display()
                )))
            })?;
        }
        println!("{record_json}");
        return Ok(());
    }

    if efi_path.is_some()
        || expected_efi.is_some()
        || expected_init.is_some()
        || expected_service.is_some()
        || expected_lock.is_some()
        || source_dir.is_some()
        || build_log_path.is_some()
        || record_out_path.is_some()
    {
        return Err(fail(
            "release inputs (--efi/--expected-*/--source/--build-log/--record-out) require --release".into(),
        ));
    }

    let arch = Arch::from_name(
        arch_s
            .as_deref()
            .ok_or_else(|| fail("missing --arch".into()))?,
    )
    .ok_or_else(|| fail("invalid --arch (expected x86_64 or aarch64)".into()))?;
    let out = out_path.ok_or_else(|| fail("missing --out".into()))?;
    validate_disposable_target(&out).map_err(|e| fail(e.to_string()))?;
    let lock_hash = match lock_path {
        Some(p) => sha256(&read_artifact(&p, "--lock", MAX_LOCK_BYTES).map_err(fail)?),
        None => sha256(include_bytes!("../../../../constellation.lock")),
    };
    let mut spec = default_spec(arch, lock_hash, 0x10);
    if let Some(v) = version_override {
        spec.version = v;
    }
    if let Some(b) = build_id_override {
        spec.build_id = b;
    }
    if let Some(g) = slot_generation_override {
        spec.slot_generation = g;
    }
    if let Some(r) = rollback_counter_override {
        spec.rollback_counter = r;
    }
    spec.security_release = security_release;
    spec.limits = limits;
    // A throwaway release key for one run, which the dev root certifies
    // outside this tool. The default is the public REL.01 fixture.
    if let Some(path) = seed_path.as_deref() {
        spec.signing_seed = read_artifact(path, "--release-seed", 32)
            .map_err(fail)?
            .try_into()
            .map_err(|_| fail("--release-seed requires exactly 32 bytes".to_string()))?;
        if spec.signing_seed == DEFAULT_CHANNEL_SEED {
            return Err(fail(
                "--release-seed must not be the public fixture seed".into(),
            ));
        }
    }
    spec.init_elf = init_path
        .as_deref()
        .map(|path| read_artifact(path, "--init", MAX_INIT_BYTES))
        .transpose()
        .map_err(fail)?;
    spec.service_elf = service_path
        .as_deref()
        .map(|path| read_artifact(path, "--service", MAX_INIT_BYTES))
        .transpose()
        .map_err(fail)?;
    spec.program = program
        .map(|arg| pin_program(arg, &program_args, arch))
        .transpose()
        .map_err(fail)?;
    let built = match (esp_path, esp_pin) {
        (None, None) => build_guest_image(&spec),
        (Some(path), Some(pin)) => {
            let esp = read_artifact(path, "--qemu-esp", QEMU_ESP_BYTES).map_err(fail)?;
            build_qemu_image(&spec, &esp, pin)
        }
        _ => return Err(fail("use --qemu-esp with --expected-esp".into())),
    }
    .map_err(|e| fail(e.to_string()))?;
    write_new_disposable_file(&out, &built.image_bytes)
        .map_err(|e| fail(format!("write {}: {e}", out.display())))?;
    println!(
        "{{\"status\":\"passed\",\"command\":\"build\",\"arch\":\"{}\",\"bytes\":{},\"release_public_key\":\"{}\",\"image_sha256\":\"{}\",\"layout_identity\":\"{}\",\"payload_sha256\":\"{}\",\"sidecar_sha256\":\"{}\",\"envelope_sha256\":\"{}\",\"bootfs_root_blake3\":\"{}\",\"init_sha256\":{},\"service_sha256\":{},\"program\":{}}}",
        arch.as_str(),
        built.image_bytes.len(),
        hex_encode(&built.public_key),
        hex_encode(&built.image_sha256),
        hex_encode(&built.layout_identity),
        hex_encode(&built.payload_sha256),
        hex_encode(&built.sidecar_sha256),
        hex_encode(&built.envelope_sha256),
        hex_encode(&built.bootfs_root_blake3),
        init_json(spec.init_elf.as_deref().map(sha256)),
        init_json(spec.service_elf.as_deref().map(sha256)),
        program_json(spec.program.as_ref()),
    );
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let mut img_path: Option<PathBuf> = None;
    let mut arch_s: Option<String> = None;
    let mut expected_layout: Option<[u8; 32]> = None;
    let mut expected_init = None;
    let mut expected_service = None;
    let mut expected_esp = None;
    let mut expected_efi = None;
    let mut min_floor: Option<u64> = None;
    let mut release_key = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--release-key" if i + 1 < args.len() && release_key.is_none() => {
                release_key = Some(parse_hex32(&args[i + 1])?);
                i += 2;
            }
            "--release-key" => return Err("provide --release-key once".into()),
            "--image" if i + 1 < args.len() && img_path.is_none() => {
                img_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--image" => return Err("provide --image once".into()),
            "--arch" if i + 1 < args.len() && arch_s.is_none() => {
                arch_s = Some(args[i + 1].clone());
                i += 2;
            }
            "--arch" => return Err("provide --arch once".into()),
            "--expected-layout" if i + 1 < args.len() && expected_layout.is_none() => {
                expected_layout = Some(parse_hex32(&args[i + 1])?);
                i += 2;
            }
            "--expected-layout" => return Err("provide --expected-layout once".into()),
            "--expected-init" if i + 1 < args.len() && expected_init.is_none() => {
                expected_init = Some(parse_hex32(&args[i + 1])?);
                i += 2;
            }
            "--expected-init" => return Err("provide --expected-init once with a SHA-256".into()),
            "--expected-service" if i + 1 < args.len() && expected_service.is_none() => {
                expected_service = Some(parse_hex32(&args[i + 1])?);
                i += 2;
            }
            "--expected-service" => {
                return Err("provide --expected-service once with a SHA-256".into());
            }
            "--expected-esp" if i + 1 < args.len() && expected_esp.is_none() => {
                expected_esp = Some(parse_hex32(&args[i + 1])?);
                i += 2;
            }
            "--expected-efi" if i + 1 < args.len() && expected_efi.is_none() => {
                expected_efi = Some(parse_hex32(&args[i + 1])?);
                i += 2;
            }
            "--expected-efi" => return Err("provide --expected-efi once with a SHA-256".into()),
            "--min-floor" if i + 1 < args.len() && min_floor.is_none() => {
                min_floor = Some(
                    args[i + 1]
                        .parse::<u64>()
                        .map_err(|_| "invalid --min-floor".to_string())?,
                );
                i += 2;
            }
            "--min-floor" => return Err("provide --min-floor once".into()),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let min_floor = min_floor.unwrap_or(1);
    let path = img_path.ok_or("missing --image")?;
    let arch =
        Arch::from_name(arch_s.as_deref().ok_or("missing --arch")?).ok_or("invalid --arch")?;
    let bytes = read_artifact(&path, "--image", MAX_IMAGE_BYTES)?;
    // The key the caller certified for this run, or the public fixture.
    let pk = release_key.unwrap_or_else(|| public_key_from_seed(&DEFAULT_CHANNEL_SEED));
    let verified = verify_candidate_image(
        &bytes,
        arch,
        expected_layout,
        &[pk],
        min_floor,
        &DEFAULT_JOURNAL_KEY,
    )
    .and_then(|v| {
        if expected_init.is_some_and(|d| v.init.map(|init| init.sha256) != Some(d)) {
            return Err(VerifyError::InitMismatch);
        }
        if expected_service.is_some_and(|d| v.service.map(|service| service.sha256) != Some(d)) {
            return Err(VerifyError::InitMismatch);
        }
        if expected_esp.is_some_and(|pin| v.qemu_esp_sha256 != Some(pin)) {
            return Err(VerifyError::EspMismatch);
        }
        if expected_efi.is_some_and(|pin| v.release_efi_sha256 != Some(pin)) {
            return Err(VerifyError::EspMismatch);
        }
        Ok(v)
    });
    match verified {
        Ok(v) => {
            println!(
                "{{\"status\":\"passed\",\"command\":\"verify\",\"arch\":\"{}\",\"layout_identity\":\"{}\",\"payload_sha256\":\"{}\",\"sidecar_sha256\":\"{}\",\"rollback_counter\":{},\"bootfs_entries\":{},\"bootfs_root_blake3\":\"{}\",\"kernel_efi_sha256\":{},\"init_sha256\":{},\"service_sha256\":{},\"program\":{}}}",
                v.arch.as_str(),
                hex_encode(&v.layout_identity),
                hex_encode(&v.payload_sha256),
                hex_encode(&v.sidecar_sha256),
                v.rollback_counter,
                v.bootfs_entry_count,
                hex_encode(&v.sidecar.bootfs_root_blake3),
                init_json(v.release_efi_sha256),
                init_json(v.init.map(|init| init.sha256)),
                init_json(v.service.map(|service| service.sha256)),
                program_json(v.program.as_ref()),
            );
            Ok(())
        }
        Err(e) => {
            println!(
                "{{\"status\":\"failed\",\"command\":\"verify\",\"arch\":\"{}\",\"reason\":\"{}\"}}",
                arch.as_str(),
                json_escape(&e.to_string()),
            );
            Err(e.to_string())
        }
    }
}

fn check_installed_switch(arch: Arch, lock: [u8; 32]) -> Result<u64, String> {
    let mut spec = default_spec(arch, lock, 0x10);
    spec.format_table_sha256 = sha256(&FormatTable::v1().encode());
    let (initial, manifest, payload) =
        build_update(&spec, FormatTable::v1(), None).map_err(|e| e.to_string())?;
    let mut owner = UpdateEngine::bootstrap(
        "disposable",
        initial.public_key,
        public_key_from_seed(&[0x32; 32]),
        spec.journal_key,
        [0x33; 32],
        manifest,
        payload,
    )
    .map_err(|e| e.to_string())?;
    let mut disk = initial.image_bytes;
    let mut installed = Installation::from_fresh(
        &disk,
        arch,
        initial.layout_identity,
        initial.envelope_sha256,
        &owner,
    )
    .map_err(|e| e.to_string())?;
    spec.version = "0.2.0".into();
    spec.slot_generation = 17;
    spec.rollback_counter = 2;
    spec.constellation_lock_sha256 = sha256(b"updated-lock");
    let (next, manifest, payload) =
        build_update(&spec, FormatTable::v1(), None).map_err(|e| e.to_string())?;
    let index = SignedChannelIndex::create_signed("stable", &manifest, 10, 20, &spec.signing_seed);
    owner
        .stage_inactive_slot(&index, manifest, &payload, 15, 3, None)
        .map_err(|e| e.to_string())?;
    let original = disk.clone();
    let gpt = validate_gpt_image(&disk).map_err(|e| e.to_string())?;
    let target = gpt.partition("SLOT-B").ok_or("missing slot B")?;
    let end = target.byte_offset() + target.byte_len();
    let staged = installed
        .write_staged_slot(&mut disk, &owner, &next.image_bytes, next.envelope_sha256)
        .map_err(|e| e.to_string())?;
    if staged != SlotId::SlotB
        || initial.payload_sha256 == next.payload_sha256
        || original[..target.byte_offset()] != disk[..target.byte_offset()]
        || original[end..] != disk[end..]
    {
        return Err("expected a distinct release written solely to slot B".into());
    }
    let cold = gpt
        .partition("COLD-JOURNAL")
        .ok_or("missing cold journal")?;
    let range = cold.byte_offset()..cold.byte_offset() + cold.byte_len();
    owner
        .arm_trial(90, 1, Default::default(), None, 15)
        .map_err(|e| e.to_string())?;
    let BootResult::LaunchedTrial { boot_id, .. } = owner
        .loader_select_and_boot(100, false)
        .map_err(|e| e.to_string())?
    else {
        return Err("missing trial launch".into());
    };
    // Snapshot the simulated journal in the disk at each recovery point.
    disk[range.clone()].copy_from_slice(&owner.cold_partition);
    if installed.verify_committed(&disk, &owner) != Err(VerifyError::NonIdleJournal) {
        return Err("trial treated as committed".into());
    }
    let health = WarmHealthDeclaration::create(
        &owner.warm_key,
        90,
        boot_id,
        SlotId::SlotB,
        next.payload_sha256,
        50,
    );
    owner
        .submit_health_declaration(health, None)
        .map_err(|e| e.to_string())?;
    if !matches!(
        installed.verify_committed(&disk, &owner),
        Err(VerifyError::InstalledJournal(_))
    ) {
        return Err("accepted stale on-disk journal after commit".into());
    }
    disk[range].copy_from_slice(&owner.cold_partition);
    let (slot, active) = installed
        .verify_committed(&disk, &owner)
        .map_err(|e| e.to_string())?;
    if slot != SlotId::SlotB
        || active.slot_generation != 17
        || active.payload_sha256 != next.payload_sha256
    {
        return Err("wrong committed release after recovery".into());
    }
    Ok(owner.cold_selector().0)
}

fn cmd_rel01(case_id: &str) -> Result<(), String> {
    let lock_sha = sha256(b"constellation.lock:rel01-fixture-v1");
    let pk = public_key_from_seed(&DEFAULT_CHANNEL_SEED);
    let verify = |image: &[u8], arch, layout| {
        verify_candidate_image(image, arch, layout, &[pk], 1, &DEFAULT_JOURNAL_KEY)
    };

    match case_id {
        "fos-p3h-generate-both-arches-and-reject-swapped-payloads" => {
            let x86 = build_guest_image(&default_spec(Arch::X86_64, lock_sha, 0x10))
                .map_err(|e| e.to_string())?;
            let arm = build_guest_image(&default_spec(Arch::Aarch64, lock_sha, 0x10))
                .map_err(|e| e.to_string())?;

            verify(&x86.image_bytes, Arch::X86_64, Some(x86.layout_identity))
                .map_err(|e| format!("x86_64 control failed: {e}"))?;
            verify(&arm.image_bytes, Arch::Aarch64, Some(arm.layout_identity))
                .map_err(|e| format!("aarch64 control failed: {e}"))?;

            // Negative control: exchange assembled architecture payloads and verify each mismatched guest is rejected!
            let swapped_x86_as_arm = matches!(
                verify(&x86.image_bytes, Arch::Aarch64, None),
                Err(VerifyError::ArchMismatch {
                    expected: Arch::Aarch64,
                    observed: Arch::X86_64
                })
            );
            let swapped_arm_as_x86 = matches!(
                verify(&arm.image_bytes, Arch::X86_64, None),
                Err(VerifyError::ArchMismatch {
                    expected: Arch::X86_64,
                    observed: Arch::Aarch64
                })
            );
            if !swapped_x86_as_arm || !swapped_arm_as_x86 {
                return Err("swapped architecture payloads were not rejected".into());
            }

            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-p3h\",\"case\":\"{case_id}\",\"x86_64_verified\":true,\"aarch64_verified\":true,\"swapped_x86_rejected\":true,\"swapped_arm_rejected\":true,\"x86_image_sha256\":\"{}\",\"arm_image_sha256\":\"{}\"}}",
                hex_encode(&x86.image_sha256),
                hex_encode(&arm.image_sha256),
            );
            Ok(())
        }
        "fos-4877-overlapping-slot-extents-refused-before-mount" => {
            let spec = default_spec(Arch::X86_64, lock_sha, 0x10);
            let built = build_guest_image(&spec).map_err(|e| e.to_string())?;
            validate_gpt_image(&built.image_bytes)
                .map_err(|e| format!("clean GPT control failed: {e}"))?;

            // Construct a CRC-valid disposable image whose SLOT-A and SLOT-B extents overlap!
            let mut bad_img = built.image_bytes.clone();
            let mut specs = default_partition_specs(spec.disk_guid);
            specs[2].last_lba = 425; // overlaps SLOT-B (418..=673)
            write_gpt_tables(&mut bad_img, spec.disk_guid, &specs)
                .map_err(|e| format!("write overlap fixture: {e}"))?;

            let overlap_refused = matches!(
                validate_gpt_image(&bad_img),
                Err(LayoutError::OverlappingExtents {
                    ref first_name,
                    ref second_name,
                    overlap_start_lba: 418,
                    overlap_end_lba: 425,
                }) if first_name == "SLOT-A" && second_name == "SLOT-B"
            );
            if !overlap_refused {
                return Err("overlapping slot extents were not refused".into());
            }

            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-4877\",\"case\":\"{case_id}\",\"clean_gpt_verified\":true,\"overlap_refused\":true,\"overlap_lbas\":[418,425],\"layout_identity\":\"{}\"}}",
                hex_encode(&built.layout_identity),
            );
            Ok(())
        }
        "fos-01nn-deterministic-signed-sidecar-and-offset-tamper-refused" => {
            let spec = default_spec(Arch::X86_64, lock_sha, 0x10);
            let build1 = build_guest_image(&spec).map_err(|e| e.to_string())?;
            let build2 = build_guest_image(&spec).map_err(|e| e.to_string())?;
            if build1.image_bytes != build2.image_bytes
                || build1.image_sha256 != build2.image_sha256
            {
                return Err("identical rebuild was not byte-for-byte deterministic".into());
            }
            verify(
                &build2.image_bytes,
                Arch::X86_64,
                Some(build2.layout_identity),
            )
            .map_err(|e| format!("identical rebuild verification failed: {e}"))?;

            // Mutate sidecar_offset in SLOT-A outer envelope without resigning!
            let gpt = validate_gpt_image(&build1.image_bytes).map_err(|e| e.to_string())?;
            let slot_a = gpt.partition("SLOT-A").ok_or("missing SLOT-A")?;
            let mut tampered = build1.image_bytes.clone();
            let off = slot_a.byte_offset() + 56; // sidecar_offset u64 LE
            let shifted =
                u64::from_le_bytes(tampered[off..off + 8].try_into().unwrap_or([0; 8])) + 512;
            tampered[off..off + 8].copy_from_slice(&shifted.to_le_bytes());

            let tamper_refused = matches!(
                verify(&tampered, Arch::X86_64, Some(build1.layout_identity)),
                Err(VerifyError::SignatureInvalid(_))
            );
            if !tamper_refused {
                return Err("tampered sidecar offset without resigning was not refused".into());
            }

            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-01nn\",\"case\":\"{case_id}\",\"deterministic_rebuild\":true,\"offset_tamper_refused\":true,\"image_sha256\":\"{}\",\"sidecar_sha256\":\"{}\"}}",
                hex_encode(&build1.image_sha256),
                hex_encode(&build1.sidecar_sha256),
            );
            Ok(())
        }
        "fos-m521-layout-identity-mismatch-and-journal-trial-recovery" => {
            let spec_a = default_spec(Arch::X86_64, lock_sha, 0x10);
            let spec_b = default_spec(Arch::X86_64, lock_sha, 0x20);
            let img_a = build_guest_image(&spec_a).map_err(|e| e.to_string())?;
            let img_b = build_guest_image(&spec_b).map_err(|e| e.to_string())?;

            // Negative control: verify signed candidate A against layout_identity B!
            let layout_mismatch_refused = matches!(
                verify(
                    &img_a.image_bytes,
                    Arch::X86_64,
                    Some(img_b.layout_identity)
                ),
                Err(VerifyError::LayoutIdentityMismatch { .. })
            );
            if !layout_mismatch_refused {
                return Err("layout_identity mismatch was not rejected".into());
            }

            // Exercise Cold Update Journal trial arming, k-bounds, pre-launch debit & single-segment recovery.
            let mut j = ColdUpdateJournal::new_idle(SlotId::SlotA, img_a.payload_sha256, 1);
            let k_zero_rejected = matches!(
                j.arm_trial(1, SlotId::SlotB, img_b.payload_sha256, 2, 0),
                Err(JournalError::InvalidRequiredBoots(0))
            );
            let k_four_rejected = matches!(
                j.arm_trial(1, SlotId::SlotB, img_b.payload_sha256, 2, 4),
                Err(JournalError::InvalidRequiredBoots(4))
            );
            if !k_zero_rejected || !k_four_rejected {
                return Err("invalid k outside 1..=3 was not rejected".into());
            }

            let mut jpart = vec![0u8; 16384];
            j.write_to_partition(&mut jpart, &DEFAULT_JOURNAL_KEY)
                .map_err(|e| e.to_string())?;
            j.arm_trial(42, SlotId::SlotB, img_b.payload_sha256, 2, 2)
                .map_err(|e| e.to_string())?;
            j.write_to_partition(&mut jpart, &DEFAULT_JOURNAL_KEY)
                .map_err(|e| e.to_string())?;
            let deb = j.debit_attempt_before_launch().map_err(|e| e.to_string())?;
            let debit_ok = matches!(
                deb,
                DebitOutcome::LaunchTrial {
                    slot: SlotId::SlotB,
                    trial_id: 42,
                    remaining_attempts: 2
                }
            );
            let seg = j
                .write_to_partition(&mut jpart, &DEFAULT_JOURNAL_KEY)
                .map_err(|e| e.to_string())?;
            let selector = (j.generation, j.sector_digest(&DEFAULT_JOURNAL_KEY));
            let recover = |partition: &[u8]| {
                ColdUpdateJournal::recover_selected_from_partition(
                    partition,
                    &DEFAULT_JOURNAL_KEY,
                    selector.0,
                    selector.1,
                    1,
                )
            };
            // The spare still authenticates with three attempts. It must
            // never replace the selected record carrying the first debit.
            let cur_off = if seg == 0 { 0 } else { 8192 };
            let mut lost_debit = jpart.clone();
            lost_debit[cur_off + 20] ^= 0xff;
            if recover(&lost_debit) != Err(JournalError::RecoveryEnvironmentRequired) {
                return Err("selected debit loss did not require recovery".into());
            }
            let old_off = if seg == 0 { 8192 } else { 0 };
            jpart[old_off + 20] ^= 0xff;
            let rec = recover(&jpart).map_err(|e| e.to_string())?;
            if !debit_ok || !rec.degraded_single_segment || rec.journal != j {
                return Err("journal debit or single-segment recovery failed".into());
            }
            // Corrupt surviving segment too -> must require authenticated recovery environment!
            jpart[cur_off + 20] ^= 0xff;
            let dual_loss_refused = matches!(
                recover(&jpart),
                Err(JournalError::RecoveryEnvironmentRequired)
            );
            if !dual_loss_refused {
                return Err("dual-segment journal loss did not refuse operational entry".into());
            }

            let x86 = check_installed_switch(Arch::X86_64, lock_sha)?;
            let arm = check_installed_switch(Arch::Aarch64, lock_sha)?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-m521\",\"case\":\"{case_id}\",\"layout_mismatch_refused\":true,\"invalid_k_refused\":true,\"single_segment_preserved_debit\":true,\"selected_debit_loss_refused\":true,\"dual_segment_loss_refused\":true,\"installed_b_generations\":{{\"x86_64\":{x86},\"aarch64\":{arm}}},\"expected_layout\":\"{}\",\"candidate_layout\":\"{}\"}}",
                hex_encode(&img_b.layout_identity),
                hex_encode(&img_a.layout_identity),
            );
            Ok(())
        }
        other => Err(format!("unknown rel01 case: {other}")),
    }
}

fn partition_map_digest(image: &[u8]) -> Result<[u8; 32], String> {
    if !image.len().is_multiple_of(SECTOR_SIZE) || image.len() < 1024 + 10 * 128 {
        return Err("image too small for GPT partition map".into());
    }
    let total_sectors = (image.len() / SECTOR_SIZE) as u64;
    let mut h = Sha256::new();
    h.update(&total_sectors.to_le_bytes());
    for idx in 0..10 {
        let start = 1024 + idx * 128;
        h.update(&image[start..start + 48]);
    }
    Ok(h.finalize())
}

fn journal_state_name(state: JournalState) -> &'static str {
    match state {
        JournalState::Idle => "idle",
        JournalState::Staged => "staged",
        JournalState::Trial => "trial",
    }
}

fn encode_ab_selector(
    generation: u64,
    min_floor: u64,
    sector_digest: &[u8; 32],
    committed_envelope: &[u8; 32],
    candidate_envelope: &[u8; 32],
    layout_identity: &[u8; 32],
    partition_map: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(184);
    out.extend_from_slice(b"FOSRAW03");
    out.extend_from_slice(&generation.to_le_bytes());
    out.extend_from_slice(&min_floor.to_le_bytes());
    out.extend_from_slice(sector_digest);
    out.extend_from_slice(committed_envelope);
    out.extend_from_slice(candidate_envelope);
    out.extend_from_slice(layout_identity);
    out.extend_from_slice(partition_map);
    out
}

fn cmd_stage_trial(args: &[String]) -> Result<(), String> {
    let mut img_path: Option<PathBuf> = None;
    let mut arch_s: Option<String> = None;
    let mut trial_id: Option<u64> = None;
    let mut required_boots: Option<u8> = None;
    let mut remaining_attempts: Option<u8> = None;
    let mut version: Option<String> = None;
    let mut init_path: Option<PathBuf> = None;
    let mut seed_path: Option<PathBuf> = None;
    let mut corrupt_candidate = false;
    let mut commit_slot_b = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--image" if i + 1 < args.len() && img_path.is_none() => {
                img_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--image" => return Err("provide --image once".into()),
            "--arch" if i + 1 < args.len() && arch_s.is_none() => {
                arch_s = Some(args[i + 1].clone());
                i += 2;
            }
            "--arch" => return Err("provide --arch once".into()),
            "--trial-id" if i + 1 < args.len() && trial_id.is_none() => {
                trial_id = Some(
                    args[i + 1]
                        .parse::<u64>()
                        .map_err(|_| "invalid --trial-id".to_string())?,
                );
                i += 2;
            }
            "--trial-id" => return Err("provide --trial-id once".into()),
            "--required-boots" if i + 1 < args.len() && required_boots.is_none() => {
                required_boots = Some(
                    args[i + 1]
                        .parse::<u8>()
                        .map_err(|_| "invalid --required-boots".to_string())?,
                );
                i += 2;
            }
            "--required-boots" => return Err("provide --required-boots once".into()),
            "--remaining-attempts" if i + 1 < args.len() && remaining_attempts.is_none() => {
                remaining_attempts = Some(
                    args[i + 1]
                        .parse::<u8>()
                        .map_err(|_| "invalid --remaining-attempts".to_string())?,
                );
                i += 2;
            }
            "--remaining-attempts" => return Err("provide --remaining-attempts once".into()),
            "--version" if i + 1 < args.len() && version.is_none() => {
                version = Some(args[i + 1].clone());
                i += 2;
            }
            "--version" => return Err("provide --version once".into()),
            "--init" if i + 1 < args.len() && init_path.is_none() => {
                init_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--release-seed" if i + 1 < args.len() && seed_path.is_none() => {
                seed_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--corrupt-candidate" => {
                corrupt_candidate = true;
                i += 1;
            }
            "--commit" => {
                commit_slot_b = true;
                i += 1;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let remaining_attempts_set = remaining_attempts.is_some();
    let trial_id = trial_id.unwrap_or(42);
    let required_boots = required_boots.unwrap_or(1);
    let remaining_attempts = remaining_attempts.unwrap_or(3);
    let version = version.unwrap_or_else(|| "0.2.0-trial".to_string());
    if remaining_attempts > 3 {
        return Err("--remaining-attempts must be 0..=3".into());
    }
    if commit_slot_b && corrupt_candidate {
        return Err("cannot combine --commit and --corrupt-candidate".into());
    }
    if commit_slot_b && remaining_attempts_set {
        return Err("cannot combine --commit and --remaining-attempts".into());
    }
    let path = img_path.ok_or("missing --image")?;
    validate_disposable_target(&path).map_err(|e| e.to_string())?;
    let arch =
        Arch::from_name(arch_s.as_deref().ok_or("missing --arch")?).ok_or("invalid --arch")?;
    let signing_seed = match seed_path.as_deref() {
        Some(p) => {
            let seed: [u8; 32] = read_artifact(p, "--release-seed", 32)?
                .try_into()
                .map_err(|_| "--release-seed requires exactly 32 bytes".to_string())?;
            if seed == DEFAULT_CHANNEL_SEED {
                return Err("--release-seed must not be the public fixture seed".into());
            }
            seed
        }
        None => DEFAULT_CHANNEL_SEED,
    };
    let pub_key = public_key_from_seed(&signing_seed);

    let mut disk =
        read_disposable_file(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let gpt = validate_gpt_image(&disk).map_err(|e| e.to_string())?;
    let slot_a = verify_candidate_image(
        &disk,
        arch,
        Some(gpt.layout_identity),
        &[pub_key],
        1,
        &DEFAULT_JOURNAL_KEY,
    )
    .map_err(|e| format!("verify base SLOT-A: {e}"))?;

    let mut next_spec = default_spec(arch, sha256(b"constellation.lock:ab-trial-v2"), 0x10);
    next_spec.disk_guid = gpt.disk_guid;
    next_spec.signing_seed = signing_seed;
    next_spec.format_table_sha256 = slot_a.sidecar.format_table_sha256;
    next_spec.version = version.clone();
    next_spec.build_id = format!("rel01-{}-ab-trial", arch.as_str());
    next_spec.slot_generation = slot_a
        .slot_generation
        .checked_add(1)
        .ok_or("slot_generation overflow")?;
    next_spec.rollback_counter = slot_a
        .rollback_counter
        .checked_add(1)
        .ok_or("rollback_counter overflow")?;
    next_spec.init_elf = init_path
        .as_deref()
        .map(|p| read_artifact(p, "--init", MAX_INIT_BYTES))
        .transpose()?;

    let next = if disk.len() == QEMU_IMAGE_SECTORS as usize * SECTOR_SIZE {
        let esp_a = gpt.partition("ESP-A").ok_or("missing ESP-A")?;
        let esp_bytes = disk[esp_a.byte_offset()..esp_a.byte_offset() + esp_a.byte_len()].to_vec();
        let pin = sha256(&esp_bytes);
        build_qemu_image(&next_spec, &esp_bytes, pin)
    } else {
        build_guest_image(&next_spec)
    }
    .map_err(|e| format!("build candidate SLOT-B: {e}"))?;

    if next.layout_identity != gpt.layout_identity {
        return Err("candidate layout_identity diverged from target disk".into());
    }
    let next_gpt = validate_gpt_image(&next.image_bytes).map_err(|e| e.to_string())?;
    let next_slot_a = next_gpt
        .partition("SLOT-A")
        .ok_or("missing source SLOT-A")?;
    let target_slot_b = gpt.partition("SLOT-B").ok_or("missing target SLOT-B")?;
    if next_slot_a.byte_len() != target_slot_b.byte_len() {
        return Err("slot capacities differ".into());
    }
    let verified_next = verify_candidate_slot(
        &next.image_bytes,
        SlotId::SlotA,
        arch,
        Some(gpt.layout_identity),
        &[pub_key],
        1,
    )
    .map_err(|e| format!("verify source candidate: {e}"))?;

    let src = &next.image_bytes
        [next_slot_a.byte_offset()..next_slot_a.byte_offset() + next_slot_a.byte_len()];
    let dst = &mut disk
        [target_slot_b.byte_offset()..target_slot_b.byte_offset() + target_slot_b.byte_len()];
    dst.fill(0);
    for (offset, len) in [
        (0u64, ENVELOPE_TOTAL_BYTES as u64),
        (verified_next.payload_offset, verified_next.payload_len),
        (verified_next.sidecar_offset, verified_next.sidecar_len),
    ] {
        let range = offset as usize..(offset + len) as usize;
        dst[range.clone()].copy_from_slice(&src[range]);
    }
    verify_signed_slot_in_image(
        &disk,
        SlotId::SlotB,
        arch,
        Some(gpt.layout_identity),
        &[pub_key],
        1,
    )
    .map_err(|e| format!("verify staged SLOT-B: {e}"))?;

    let cold = gpt
        .partition("COLD-JOURNAL")
        .ok_or("missing COLD-JOURNAL")?;
    let cold_range = cold.byte_offset()..cold.byte_offset() + cold.byte_len();
    let mut journal = ColdUpdateJournal::new_idle(
        SlotId::SlotA,
        slot_a.payload_sha256,
        slot_a.rollback_counter,
    );
    journal
        .arm_trial(
            trial_id,
            SlotId::SlotB,
            verified_next.payload_sha256,
            verified_next.rollback_counter,
            required_boots,
        )
        .map_err(|e| format!("arm trial: {e}"))?;
    journal
        .write_to_partition(&mut disk[cold_range.clone()], &DEFAULT_JOURNAL_KEY)
        .map_err(|e| format!("write armed journal: {e}"))?;

    if commit_slot_b {
        for _ in 0..required_boots {
            journal
                .debit_attempt_before_launch()
                .map_err(|e| format!("commit debit: {e}"))?;
            journal
                .write_to_partition(&mut disk[cold_range.clone()], &DEFAULT_JOURNAL_KEY)
                .map_err(|e| format!("write commit debit: {e}"))?;
            journal
                .credit_healthy_boot(trial_id, verified_next.payload_sha256)
                .map_err(|e| format!("credit healthy boot: {e}"))?;
            journal
                .write_to_partition(&mut disk[cold_range.clone()], &DEFAULT_JOURNAL_KEY)
                .map_err(|e| format!("write commit credit: {e}"))?;
        }
    } else {
        for _ in 0..(3 - remaining_attempts) {
            journal
                .debit_attempt_before_launch()
                .map_err(|e| format!("pre-debit trial: {e}"))?;
            journal
                .write_to_partition(&mut disk[cold_range.clone()], &DEFAULT_JOURNAL_KEY)
                .map_err(|e| format!("write pre-debit journal: {e}"))?;
        }
    }

    if corrupt_candidate {
        let bad_off = target_slot_b.byte_offset() + DEFAULT_PAYLOAD_OFFSET as usize;
        disk[bad_off] ^= 0x01;
    }

    write_disposable_file_atomic(&path, &["img", "raw"], &disk)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    let sector_digest = journal.sector_digest(&DEFAULT_JOURNAL_KEY);
    let partition_map = partition_map_digest(&disk)?;
    let (committed_env, candidate_env) = if commit_slot_b {
        (verified_next.envelope_sha256, [0u8; 32])
    } else {
        (slot_a.envelope_sha256, verified_next.envelope_sha256)
    };
    let selector = encode_ab_selector(
        journal.generation,
        journal.anti_rollback_floor,
        &sector_digest,
        &committed_env,
        &candidate_env,
        &gpt.layout_identity,
        &partition_map,
    );
    println!(
        "{{\"status\":\"passed\",\"command\":\"stage-trial\",\"arch\":\"{}\",\"generation\":{},\"min_floor\":{},\"state\":\"{}\",\"committed_slot\":{},\"candidate_slot\":{},\"trial_id\":{},\"remaining_attempts\":{},\"corrupt_candidate\":{},\"sector_digest\":\"{}\",\"committed_envelope\":\"{}\",\"candidate_envelope\":\"{}\",\"layout_identity\":\"{}\",\"partition_map_sha256\":\"{}\",\"slot_a_payload_sha256\":\"{}\",\"slot_b_payload_sha256\":\"{}\",\"selector_hex\":\"{}\"}}",
        arch.as_str(),
        journal.generation,
        journal.anti_rollback_floor,
        journal_state_name(journal.state),
        journal.committed_slot as u8,
        journal.candidate_slot as u8,
        journal.trial_id,
        journal.remaining_attempts,
        corrupt_candidate,
        hex_encode(&sector_digest),
        hex_encode(&committed_env),
        hex_encode(&candidate_env),
        hex_encode(&gpt.layout_identity),
        hex_encode(&partition_map),
        hex_encode(&slot_a.payload_sha256),
        hex_encode(&verified_next.payload_sha256),
        hex_encode(&selector),
    );
    Ok(())
}

fn cmd_inspect_journal(args: &[String]) -> Result<(), String> {
    let mut img_path: Option<PathBuf> = None;
    let mut expected_gen: Option<u64> = None;
    let mut expected_slot: Option<u8> = None;
    let mut expected_state: Option<String> = None;
    let mut expected_remaining: Option<u8> = None;
    let mut expected_excluded: Option<u64> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--image" if i + 1 < args.len() && img_path.is_none() => {
                img_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--image" => return Err("provide --image once".into()),
            "--expected-gen" if i + 1 < args.len() && expected_gen.is_none() => {
                expected_gen = Some(
                    args[i + 1]
                        .parse::<u64>()
                        .map_err(|_| "invalid --expected-gen".to_string())?,
                );
                i += 2;
            }
            "--expected-gen" => return Err("provide --expected-gen once".into()),
            "--expected-slot" if i + 1 < args.len() && expected_slot.is_none() => {
                expected_slot = Some(
                    args[i + 1]
                        .parse::<u8>()
                        .map_err(|_| "invalid --expected-slot".to_string())?,
                );
                i += 2;
            }
            "--expected-slot" => return Err("provide --expected-slot once".into()),
            "--expected-state" if i + 1 < args.len() && expected_state.is_none() => {
                expected_state = Some(args[i + 1].clone());
                i += 2;
            }
            "--expected-state" => return Err("provide --expected-state once".into()),
            "--expected-remaining" if i + 1 < args.len() && expected_remaining.is_none() => {
                expected_remaining = Some(
                    args[i + 1]
                        .parse::<u8>()
                        .map_err(|_| "invalid --expected-remaining".to_string())?,
                );
                i += 2;
            }
            "--expected-remaining" => return Err("provide --expected-remaining once".into()),
            "--expected-excluded" if i + 1 < args.len() && expected_excluded.is_none() => {
                expected_excluded = Some(
                    args[i + 1]
                        .parse::<u64>()
                        .map_err(|_| "invalid --expected-excluded".to_string())?,
                );
                i += 2;
            }
            "--expected-excluded" => return Err("provide --expected-excluded once".into()),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let path = img_path.ok_or("missing --image")?;
    let disk = read_artifact(&path, "--image", MAX_IMAGE_BYTES)?;
    let gpt = validate_gpt_image(&disk).map_err(|e| e.to_string())?;
    let cold = gpt
        .partition("COLD-JOURNAL")
        .ok_or("missing COLD-JOURNAL")?;
    let part = &disk[cold.byte_offset()..cold.byte_offset() + cold.byte_len()];
    let min_journal_bytes = JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES;
    if part.len() < min_journal_bytes {
        return Err(format!(
            "COLD-JOURNAL partition too small: {} < {min_journal_bytes}",
            part.len()
        ));
    }
    let seg0 =
        ColdUpdateJournal::decode_segment(&part[..JOURNAL_SEGMENT_BYTES], &DEFAULT_JOURNAL_KEY)
            .ok();
    let seg1 = ColdUpdateJournal::decode_segment(
        &part[JOURNAL_SEG1_OFFSET..JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES],
        &DEFAULT_JOURNAL_KEY,
    )
    .ok();
    let (active_seg, active) = match (seg0.as_ref(), seg1.as_ref()) {
        (Some(a), Some(b)) => {
            if a.generation == b.generation {
                return Err(format!(
                    "conflicting journal segments both claim generation {}",
                    a.generation
                ));
            }
            if !a.generation.is_multiple_of(2) {
                return Err(format!(
                    "generation {} placed in wrong segment 0 (expected 1)",
                    a.generation
                ));
            }
            if b.generation.is_multiple_of(2) {
                return Err(format!(
                    "generation {} placed in wrong segment 1 (expected 0)",
                    b.generation
                ));
            }
            if a.generation > b.generation {
                (0u8, a)
            } else {
                (1u8, b)
            }
        }
        (Some(a), None) => (0u8, a),
        (None, Some(b)) => (1u8, b),
        (None, None) => return Err("no valid authenticated journal segment found".into()),
    };
    let expected_seg = if active.generation.is_multiple_of(2) {
        0u8
    } else {
        1u8
    };
    if active_seg != expected_seg {
        return Err(format!(
            "generation {} placed in wrong segment {} (expected {})",
            active.generation, active_seg, expected_seg
        ));
    }
    let state_s = journal_state_name(active.state);
    if let Some(g) = expected_gen
        && active.generation != g
    {
        return Err(format!(
            "expected generation {g}, got {}",
            active.generation
        ));
    }
    if let Some(s) = expected_slot
        && active.committed_slot as u8 != s
    {
        return Err(format!(
            "expected committed_slot {s}, got {}",
            active.committed_slot as u8
        ));
    }
    if let Some(ref st) = expected_state
        && state_s != st.as_str()
    {
        return Err(format!("expected state {st}, got {state_s}"));
    }
    if let Some(rem) = expected_remaining
        && active.remaining_attempts != rem
    {
        return Err(format!(
            "expected remaining_attempts {rem}, got {}",
            active.remaining_attempts
        ));
    }
    if let Some(ex) = expected_excluded
        && active.excluded_trial_id != ex
    {
        return Err(format!(
            "expected excluded_trial_id {ex}, got {}",
            active.excluded_trial_id
        ));
    }
    let raw_off = if active_seg == 0 {
        0
    } else {
        JOURNAL_SEG1_OFFSET
    };
    let sector_digest = sha256(&part[raw_off..raw_off + JOURNAL_SEGMENT_BYTES]);
    let partition_map = partition_map_digest(&disk)?;
    let opt_u64 = |j: Option<&ColdUpdateJournal>| match j {
        Some(v) => v.generation.to_string(),
        None => "null".to_string(),
    };
    println!(
        "{{\"status\":\"passed\",\"command\":\"inspect-journal\",\"generation\":{},\"segment\":{},\"state\":\"{}\",\"committed_slot\":{},\"candidate_slot\":{},\"previous_slot\":{},\"anti_rollback_floor\":{},\"trial_id\":{},\"remaining_attempts\":{},\"healthy_credits\":{},\"outstanding_boot\":{},\"excluded_trial_id\":{},\"sector_digest\":\"{}\",\"layout_identity\":\"{}\",\"partition_map_sha256\":\"{}\",\"seg0_gen\":{},\"seg1_gen\":{}}}",
        active.generation,
        active_seg,
        state_s,
        active.committed_slot as u8,
        active.candidate_slot as u8,
        active.previous_slot as u8,
        active.anti_rollback_floor,
        active.trial_id,
        active.remaining_attempts,
        active.healthy_credits,
        active.outstanding_boot,
        active.excluded_trial_id,
        hex_encode(&sector_digest),
        hex_encode(&gpt.layout_identity),
        hex_encode(&partition_map),
        opt_u64(seg0.as_ref()),
        opt_u64(seg1.as_ref()),
    );
    Ok(())
}

fn cmd_compare_images(args: &[String]) -> Result<bool, String> {
    let mut path_a: Option<PathBuf> = None;
    let mut path_b: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--a" if i + 1 < args.len() && path_a.is_none() => {
                path_a = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--b" if i + 1 < args.len() && path_b.is_none() => {
                path_b = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => return Err(format!("unknown compare-images argument: {other}")),
        }
    }
    let a = path_a.ok_or("missing --a <path>")?;
    let b = path_b.ok_or("missing --b <path>")?;
    let cmp = compare_image_files(&a, &b)?;
    println!("{}", cmp.to_canonical_json());
    Ok(cmp.identical)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: fos-image <build|verify|stage-trial|inspect-journal|compare-images|rel01|rel01-g3|sta08> ..."
        );
        return ExitCode::from(2);
    }
    if args[1] == "compare-images" {
        return match cmd_compare_images(&args[2..]) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(1),
            Err(msg) => {
                eprintln!("error: {msg}");
                ExitCode::from(2)
            }
        };
    }
    if args[1] == "build" {
        return match cmd_build(&args[2..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err((code, msg)) => {
                eprintln!("error: {msg}");
                ExitCode::from(code)
            }
        };
    }
    let res = match args[1].as_str() {
        "verify" => cmd_verify(&args[2..]),
        "stage-trial" => cmd_stage_trial(&args[2..]),
        "inspect-journal" => cmd_inspect_journal(&args[2..]),
        "rel01" => {
            if args.len() != 3 {
                eprintln!("usage: fos-image rel01 <case-id>");
                return ExitCode::from(2);
            }
            cmd_rel01(&args[2])
        }
        "rel01-g3" => {
            if args.len() != 3 {
                eprintln!("usage: fos-image rel01-g3 <case-id|all>");
                return ExitCode::from(2);
            }
            fos_image::installer::run_rel01_g3_case(&args[2]).map(|json| println!("{json}"))
        }
        "sta08" => {
            if args.len() != 3 {
                eprintln!("usage: fos-image sta08 <case-id|all>");
                return ExitCode::from(2);
            }
            fos_image::update::run_sta08_case(&args[2]).map(|json| println!("{json}"))
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            return ExitCode::from(2);
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}
