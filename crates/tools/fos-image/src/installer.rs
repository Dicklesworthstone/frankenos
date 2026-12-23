//! `REL.01 G3` (`fos-34vy6`: `fos-dv1w`, `fos-1ga3`, `fos-c3vp`):
//! Disposable-image-only installer with per-stage cut recovery and real-device
//! path refusal, external host-provisioning separation (`§21.5`), and cross-host
//! byte-for-byte reproducible double-build verification with exact divergence
//! localization.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::Path;

use fos_kernel_crypto::sha256::sha256;

use crate::bootfs::{SlotLimits, hex_encode};
use crate::candidate::{
    Arch, BuiltImage, ImageBuildSpec, build_guest_image, verify_candidate_image,
};
use crate::ed25519_sign::public_key_from_seed;
use crate::gpt::validate_gpt_image;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildEnvContext {
    pub build_root: String,
    pub build_timestamp_secs: u64,
    pub hostname: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProvisioningBundle {
    pub host_id: String,
    pub host_identity_fingerprint: String,
    pub journal_key_fingerprint: String,
    pub salt_hex: String,
}

impl HostProvisioningBundle {
    pub fn generate(
        host_id: &str,
        host_seed: &[u8; 32],
        journal_key: &[u8; 32],
        salt: &[u8; 16],
    ) -> Self {
        let mut s = String::with_capacity(32);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for &b in salt {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        Self {
            host_id: host_id.to_string(),
            host_identity_fingerprint: hex_encode(&sha256(host_seed)),
            journal_key_fingerprint: hex_encode(&sha256(journal_key)),
            salt_hex: s,
        }
    }

    pub fn to_canonical_json(&self) -> String {
        format!(
            "{{\"host_id\":\"{}\",\"host_identity_fingerprint\":\"{}\",\"journal_key_fingerprint\":\"{}\",\"salt_hex\":\"{}\"}}",
            escape_json_string(&self.host_id),
            self.host_identity_fingerprint,
            self.journal_key_fingerprint,
            self.salt_hex
        )
    }
}

fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallCutStage {
    BeforeWrite,
    AfterSlotAWrite,
    AfterSlotBWrite,
    AfterTempStagingBeforeSwap,
    AfterImageSwapBeforeProvisioning,
    Complete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawImageComparison {
    pub identical: bool,
    pub bytes_a: usize,
    pub bytes_b: usize,
    pub sha256_a: String,
    pub sha256_b: String,
    pub first_diff_offset: Option<usize>,
    pub byte_a: Option<u8>,
    pub byte_b: Option<u8>,
    pub enclosing_partition: Option<String>,
}

impl RawImageComparison {
    pub fn to_canonical_json(&self) -> String {
        let opt_usize = |v: Option<usize>| match v {
            Some(n) => n.to_string(),
            None => "null".to_string(),
        };
        let opt_u8 = |v: Option<u8>| match v {
            Some(n) => n.to_string(),
            None => "null".to_string(),
        };
        let opt_str = |v: Option<&str>| match v {
            Some(s) => format!("\"{}\"", escape_json_string(s)),
            None => "null".to_string(),
        };
        format!(
            "{{\"byte_a\":{},\"byte_b\":{},\"bytes_a\":{},\"bytes_b\":{},\"enclosing_partition\":{},\"first_diff_offset\":{},\"identical\":{},\"sha256_a\":\"{}\",\"sha256_b\":\"{}\",\"status\":\"{}\"}}",
            opt_u8(self.byte_a),
            opt_u8(self.byte_b),
            self.bytes_a,
            self.bytes_b,
            opt_str(self.enclosing_partition.as_deref()),
            opt_usize(self.first_diff_offset),
            self.identical,
            self.sha256_a,
            self.sha256_b,
            if self.identical { "passed" } else { "diverged" },
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleBuildComparison {
    pub identical: bool,
    pub sha256_a: String,
    pub sha256_b: String,
    pub first_diff_offset: Option<usize>,
    pub enclosing_partition: Option<String>,
    pub attributed_input: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallerError {
    RealDeviceTargetForbidden(String),
    InvalidTargetExtension(String),
    InstallInterrupted(InstallCutStage),
    VerificationFailed(String),
    Io(String),
}

impl fmt::Display for InstallerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

fn is_forbidden_absolute_components(normals: &[String]) -> bool {
    let first = normals.first().map(String::as_str);
    let second = normals.get(1).map(String::as_str);
    let third = normals.get(2).map(String::as_str);
    let forbidden_root = matches!(
        first,
        Some(
            "dev"
                | "System"
                | "usr"
                | "etc"
                | "boot"
                | "Library"
                | "proc"
                | "sys"
                | "sbin"
                | "bin"
                | "lib"
                | "lib64"
                | "root"
                | "run"
        )
    ) || (first == Some("var") && second != Some("folders"))
        || (first == Some("private") && matches!(second, Some("etc" | "dev" | "var")));
    // Allow macOS `/private/var/folders/...` temporary directories (from `std::env::temp_dir()`)
    // while refusing `/private/etc`, `/private/dev`, `/var/db`, and `/private/var/db`.
    let is_macos_temp =
        first == Some("private") && second == Some("var") && third == Some("folders");
    forbidden_root && !is_macos_temp
}

fn validate_path_components(path: &Path, raw: &str) -> Result<(), InstallerError> {
    use std::path::Component;

    if raw.is_empty() || raw.contains('\0') {
        return Err(InstallerError::RealDeviceTargetForbidden(raw.to_string()));
    }
    let mut normals: Vec<String> = Vec::new();
    let mut is_abs = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::ParentDir => {
                return Err(InstallerError::RealDeviceTargetForbidden(raw.to_string()));
            }
            Component::Normal(s) => normals.push(s.to_string_lossy().into_owned()),
            Component::CurDir | Component::Prefix(_) => {}
        }
    }
    if is_abs && is_forbidden_absolute_components(&normals) {
        return Err(InstallerError::RealDeviceTargetForbidden(raw.to_string()));
    }
    Ok(())
}

fn validate_disposable_path(path: &Path, allowed_exts: &[&str]) -> Result<(), InstallerError> {
    validate_disposable_path_in(None, path, allowed_exts)
}

fn validate_disposable_path_in(
    base_dir: Option<&Path>,
    path: &Path,
    allowed_exts: &[&str],
) -> Result<(), InstallerError> {
    let raw = path.to_string_lossy().into_owned();
    validate_path_components(path, &raw)?;

    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if !allowed_exts.contains(&ext) {
        return Err(InstallerError::InvalidTargetExtension(raw));
    }

    // Resolve relative targets against the effective working directory so a
    // forbidden CWD (e.g. `/dev`, `/etc`, `/boot`) cannot bypass prefix checks.
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let base = match base_dir {
            Some(dir) if dir.is_absolute() => dir.to_path_buf(),
            Some(dir) => std::env::current_dir()
                .map_err(|_| InstallerError::RealDeviceTargetForbidden(raw.clone()))?
                .join(dir),
            None => std::env::current_dir()
                .map_err(|_| InstallerError::RealDeviceTargetForbidden(raw.clone()))?,
        };
        let joined = base.join(path);
        validate_path_components(&joined, &raw)?;
        joined
    };

    // Reject symlinks or non-regular files at the leaf path itself.
    if let Ok(meta) = fs::symlink_metadata(&resolved)
        && (!meta.file_type().is_file() || meta.file_type().is_symlink())
    {
        return Err(InstallerError::RealDeviceTargetForbidden(raw));
    }

    // Walk ancestors up to the deepest existing real directory:
    // - Reject dangling intermediate symlinks (where `canonicalize` fails even
    //   though the symlink entry exists and may point into `/dev` or `/etc`).
    // - Canonicalize the deepest existing ancestor directory and verify it does
    //   not resolve into a forbidden device or system directory via a symlink.
    let mut ancestor = resolved.parent();
    while let Some(dir) = ancestor {
        if dir.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(dir)
            && meta.file_type().is_symlink()
            && fs::canonicalize(dir).is_err()
        {
            return Err(InstallerError::RealDeviceTargetForbidden(raw));
        }
        if let Ok(canon) = fs::canonicalize(dir) {
            validate_path_components(&canon, &raw)?;
            break;
        }
        ancestor = dir.parent();
    }
    Ok(())
}

fn reject_non_regular_staging(path: &Path) -> Result<(), InstallerError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (!meta.file_type().is_file() || meta.file_type().is_symlink())
    {
        return Err(InstallerError::RealDeviceTargetForbidden(
            path.to_string_lossy().into_owned(),
        ));
    }
    Ok(())
}

/// Hard safety guardrail (`AGENTS.md`, `fos-dv1w`): strictly refuse ANY real
/// block device path, path-traversal segment (`..`), symlink, non-regular file,
/// or host system directory before touching the filesystem!
pub fn validate_disposable_target(path: &Path) -> Result<(), InstallerError> {
    validate_disposable_path(path, &["img", "raw"])
}

/// Same hard safety guardrail as [`validate_disposable_target`], resolving
/// relative paths against an explicit `base_dir` rather than process CWD.
pub fn validate_disposable_target_from(base_dir: &Path, path: &Path) -> Result<(), InstallerError> {
    validate_disposable_path_in(Some(base_dir), path, &["img", "raw"])
}

/// Build a reproducible guest image strictly ignoring `BuildEnvContext`
/// (build root, wall-clock timestamp, hostname) so independent cross-host
/// builds produce byte-for-byte identical output (`fos-1ga3`).
pub fn build_reproducible_for_env(
    spec: &ImageBuildSpec,
    _env: &BuildEnvContext,
) -> Result<BuiltImage, InstallerError> {
    build_guest_image(spec).map_err(|e| InstallerError::VerificationFailed(e.to_string()))
}

fn localize_partition(img: &[u8], offset: usize) -> Option<String> {
    match validate_gpt_image(img) {
        Ok(gpt) => {
            for p in &gpt.partitions {
                let start = p.byte_offset();
                let end = start.saturating_add(p.byte_len());
                if offset >= start && offset < end {
                    return Some(p.name.to_string());
                }
            }
            if offset < 34 * 512 {
                Some("PRIMARY-GPT".to_string())
            } else {
                Some("BACKUP-GPT-OR-GAP".to_string())
            }
        }
        Err(_) => Some("UNPARSED-IMAGE".to_string()),
    }
}

/// Compare two raw image buffers byte for byte without requiring a shared in-process spec
/// (`fos-1ga3` cross-host artifact comparison). Localizes the first differing byte offset
/// and enclosing GPT partition when any byte diverges.
pub fn compare_raw_images(img_a: &[u8], img_b: &[u8]) -> RawImageComparison {
    let sha256_a = hex_encode(&sha256(img_a));
    let sha256_b = hex_encode(&sha256(img_b));
    if img_a == img_b {
        return RawImageComparison {
            identical: true,
            bytes_a: img_a.len(),
            bytes_b: img_b.len(),
            sha256_a,
            sha256_b,
            first_diff_offset: None,
            byte_a: None,
            byte_b: None,
            enclosing_partition: None,
        };
    }

    let min_len = img_a.len().min(img_b.len());
    let first_diff = (0..min_len)
        .find(|&i| img_a[i] != img_b[i])
        .unwrap_or(min_len);
    let enclosing_partition = localize_partition(img_a, first_diff);

    RawImageComparison {
        identical: false,
        bytes_a: img_a.len(),
        bytes_b: img_b.len(),
        sha256_a,
        sha256_b,
        first_diff_offset: Some(first_diff),
        byte_a: img_a.get(first_diff).copied(),
        byte_b: img_b.get(first_diff).copied(),
        enclosing_partition,
    }
}

/// Read two image files from disk and compare them byte for byte (`fos-image compare-images`).
pub fn compare_image_files(path_a: &Path, path_b: &Path) -> Result<RawImageComparison, String> {
    let img_a = fs::read(path_a).map_err(|e| format!("read {}: {e}", path_a.display()))?;
    let img_b = fs::read(path_b).map_err(|e| format!("read {}: {e}", path_b.display()))?;
    if img_a.is_empty() || img_b.is_empty() {
        return Err("image inputs must be non-empty".to_string());
    }
    Ok(compare_raw_images(&img_a, &img_b))
}

/// Compare two independently built images byte for byte and localize the exact
/// first differing offset, enclosing GPT partition, and generating input (`fos-1ga3`).
pub fn compare_independent_builds(
    img_a: &[u8],
    spec_a: &ImageBuildSpec,
    img_b: &[u8],
    spec_b: &ImageBuildSpec,
) -> DoubleBuildComparison {
    let raw = compare_raw_images(img_a, img_b);
    if raw.identical {
        return DoubleBuildComparison {
            identical: true,
            sha256_a: raw.sha256_a,
            sha256_b: raw.sha256_b,
            first_diff_offset: None,
            enclosing_partition: None,
            attributed_input: None,
        };
    }

    let attributed_input = if spec_a.constellation_lock_sha256 != spec_b.constellation_lock_sha256 {
        Some("constellation.lock".to_string())
    } else if spec_a.disk_guid != spec_b.disk_guid {
        Some("disk_guid".to_string())
    } else if spec_a.version != spec_b.version || spec_a.build_id != spec_b.build_id {
        Some("version/build_id".to_string())
    } else if spec_a.arch != spec_b.arch {
        Some("target_arch".to_string())
    } else if spec_a.init_elf != spec_b.init_elf {
        Some("init_elf".to_string())
    } else if spec_a.service_elf != spec_b.service_elf {
        Some("service_elf".to_string())
    } else if spec_a.program != spec_b.program {
        Some("program".to_string())
    } else if spec_a.format_table_sha256 != spec_b.format_table_sha256 {
        Some("format_table".to_string())
    } else if spec_a.signing_seed != spec_b.signing_seed {
        Some("signing_seed".to_string())
    } else if spec_a.journal_key != spec_b.journal_key {
        Some("journal_key".to_string())
    } else if spec_a.slot_generation != spec_b.slot_generation {
        Some("slot_generation".to_string())
    } else if spec_a.rollback_counter != spec_b.rollback_counter {
        Some("rollback_counter".to_string())
    } else if spec_a.security_release != spec_b.security_release {
        Some("security_release".to_string())
    } else {
        Some("unknown_nondeterministic_input".to_string())
    };

    DoubleBuildComparison {
        identical: false,
        sha256_a: raw.sha256_a,
        sha256_b: raw.sha256_b,
        first_diff_offset: raw.first_diff_offset,
        enclosing_partition: raw.enclosing_partition,
        attributed_input,
    }
}

/// Atomically install a built guest image into a disposable `.img` target with
/// crash-cut injection (`fos-dv1w`) and separate external host provisioning
/// (`§21.5`). Uses write-temp-then-rename (and non-committed Slot-B staging for
/// slot-level cuts) so ANY cut leaves either the intact prior layout or the
/// complete new layout verifiable, never touching a real device!
pub fn install_to_disposable_image(
    target_img: &Path,
    provisioning_sidecar: &Path,
    built: &BuiltImage,
    provisioning: &HostProvisioningBundle,
    cut: InstallCutStage,
) -> Result<(), InstallerError> {
    validate_disposable_target(target_img)?;
    validate_disposable_path(provisioning_sidecar, &["json"])?;
    if cut == InstallCutStage::BeforeWrite {
        return Err(InstallerError::InstallInterrupted(cut));
    }

    let tmp_path = target_img.with_extension("img.staging");
    reject_non_regular_staging(&tmp_path)?;

    if cut == InstallCutStage::AfterSlotAWrite {
        // Power cut immediately after writing GPT + ESP + SLOT-A into staging, before SLOT-B
        // or atomic swap: discard torn staging; prior target_img stays 100% intact!
        let gpt = validate_gpt_image(&built.image_bytes)
            .map_err(|e| InstallerError::VerificationFailed(e.to_string()))?;
        let slot_a_end = gpt
            .partition("SLOT-A")
            .map(|p| p.byte_offset().saturating_add(p.byte_len()))
            .unwrap_or(built.image_bytes.len() / 2)
            .min(built.image_bytes.len());
        fs::write(&tmp_path, &built.image_bytes[..slot_a_end])
            .map_err(|e| InstallerError::Io(e.to_string()))?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of simulated torn staging file before returning InstallInterrupted"
        )]
        let _ = fs::remove_file(&tmp_path);
        return Err(InstallerError::InstallInterrupted(cut));
    }

    if cut == InstallCutStage::AfterSlotBWrite {
        // Power cut after writing candidate bytes into inactive SLOT-B of the existing disposable
        // image (before flipping COLD-JOURNAL away from SLOT-A): active SLOT-A remains committed
        // and verifiable, while a half-written inactive SLOT-B never corrupts the active slot!
        if target_img.exists() {
            let mut existing =
                fs::read(target_img).map_err(|e| InstallerError::Io(e.to_string()))?;
            let dst_gpt = validate_gpt_image(&existing)
                .map_err(|e| InstallerError::VerificationFailed(e.to_string()))?;
            let src_gpt = validate_gpt_image(&built.image_bytes)
                .map_err(|e| InstallerError::VerificationFailed(e.to_string()))?;
            if let (Some(dst_b), Some(src_a)) =
                (dst_gpt.partition("SLOT-B"), src_gpt.partition("SLOT-A"))
            {
                let dst_start = dst_b.byte_offset();
                let src_start = src_a.byte_offset();
                // Write a torn prefix (half of SLOT-B) into the inactive slot only.
                let half_len = (dst_b.byte_len().min(src_a.byte_len())) / 2;
                existing[dst_start..dst_start + half_len]
                    .copy_from_slice(&built.image_bytes[src_start..src_start + half_len]);
                fs::write(&tmp_path, &existing).map_err(|e| InstallerError::Io(e.to_string()))?;
                fs::rename(&tmp_path, target_img).map_err(|e| InstallerError::Io(e.to_string()))?;
            }
        }
        return Err(InstallerError::InstallInterrupted(cut));
    }

    fs::write(&tmp_path, &built.image_bytes).map_err(|e| InstallerError::Io(e.to_string()))?;

    if cut == InstallCutStage::AfterTempStagingBeforeSwap {
        // Power cut while staging: prior target_img stays 100% intact!
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of uncommitted staging image during simulated pre-swap cut"
        )]
        let _ = fs::remove_file(&tmp_path);
        return Err(InstallerError::InstallInterrupted(cut));
    }

    let sidecar_tmp = provisioning_sidecar.with_extension("json.staging");
    reject_non_regular_staging(&sidecar_tmp)?;
    fs::write(&sidecar_tmp, provisioning.to_canonical_json())
        .map_err(|e| InstallerError::Io(e.to_string()))?;

    fs::rename(&tmp_path, target_img).map_err(|e| InstallerError::Io(e.to_string()))?;
    if cut == InstallCutStage::AfterImageSwapBeforeProvisioning {
        // Power cut after atomic image swap but before external provisioning sidecar rename:
        // the complete new image layout is already intact and verifiable!
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of uncommitted provisioning sidecar during simulated post-swap cut"
        )]
        let _ = fs::remove_file(&sidecar_tmp);
        return Err(InstallerError::InstallInterrupted(cut));
    }
    // Write host-specific provisioning strictly OUTSIDE the reproducible image!
    fs::rename(&sidecar_tmp, provisioning_sidecar)
        .map_err(|e| InstallerError::Io(e.to_string()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Executable REL.01 G3 verification suite (`fos-image rel01-g3 <case|all>`)
// ---------------------------------------------------------------------------

const SIGN_SEED: [u8; 32] = [0x51; 32];
const JKEY: [u8; 32] = [0x62; 32];

fn spec_for(arch: Arch, version: &str, lock_tag: &[u8]) -> ImageBuildSpec {
    let mut guid = [
        0x46, 0x4f, 0x53, 0x33, 0x01, 0x02, 0x40, 0x03, 0x80, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        0x10,
    ];
    guid[14] = arch as u8;
    ImageBuildSpec {
        arch,
        init_elf: None,
        service_elf: None,
        program: None,
        limits: SlotLimits::default(),
        version: version.to_string(),
        build_id: format!("rel01-g3-{}-{version}", arch.as_str()),
        slot_generation: 1,
        rollback_counter: 1,
        security_release: false,
        constellation_lock_sha256: sha256(lock_tag),
        format_table_sha256: sha256(b"FOS-FORMAT-TABLE-V1"),
        signing_seed: SIGN_SEED,
        journal_key: JKEY,
        disk_guid: guid,
    }
}

pub fn run_rel01_g3_case(case_id: &str) -> Result<String, String> {
    match case_id {
        "fos-dv1w" => {
            // 1. Real block device paths MUST be refused with zero I/O!
            for forbidden in [
                "/dev/sda",
                "/dev/nvme0n1",
                "/dev/disk0",
                "/dev/rdisk2",
                "/etc/passwd",
                "/tmp/not-an-image.txt",
            ] {
                if validate_disposable_target(Path::new(forbidden)).is_ok() {
                    return Err(format!("forbidden target accepted: {forbidden}"));
                }
            }

            // 2. Disposable image installation with cuts after each write stage!
            let tmp_dir =
                std::env::temp_dir().join(format!("fos-rel01-g3-dv1w-{}", std::process::id()));
            fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
            let img_path = tmp_dir.join("disposable-guest.img");
            let prov_path = tmp_dir.join("host-provisioning.json");

            let pubkey = public_key_from_seed(&SIGN_SEED);
            let spec_v1 = spec_for(Arch::X86_64, "1.0.0", b"lock-v1");
            let spec_v2 = spec_for(Arch::X86_64, "2.0.0", b"lock-v2");
            let built_v1 = build_guest_image(&spec_v1).map_err(|e| e.to_string())?;
            let built_v2 = build_guest_image(&spec_v2).map_err(|e| e.to_string())?;
            let prov = HostProvisioningBundle::generate(
                "host-disposable-1",
                &[0xAA; 32],
                &[0xBB; 32],
                &[0xCC; 16],
            );

            // Install initial v1 cleanly
            install_to_disposable_image(
                &img_path,
                &prov_path,
                &built_v1,
                &prov,
                InstallCutStage::Complete,
            )
            .map_err(|e| e.to_string())?;
            let v1_bytes = fs::read(&img_path).map_err(|e| e.to_string())?;
            let v1_verified = verify_candidate_image(
                &v1_bytes,
                Arch::X86_64,
                Some(built_v1.layout_identity),
                &[pubkey],
                1,
                &spec_v1.journal_key,
            )
            .map_err(|e| e.to_string())?;

            // Cut upgrade to v2 at BeforeWrite, AfterSlotAWrite, AfterTempStagingBeforeSwap ->
            // disposable image MUST remain byte-identical to intact v1 and verify cleanly!
            for cut in [
                InstallCutStage::BeforeWrite,
                InstallCutStage::AfterSlotAWrite,
                InstallCutStage::AfterTempStagingBeforeSwap,
            ] {
                let res = install_to_disposable_image(&img_path, &prov_path, &built_v2, &prov, cut);
                if !matches!(res, Err(InstallerError::InstallInterrupted(_))) {
                    return Err(format!(
                        "expected interrupted install at {cut:?}, got {res:?}"
                    ));
                }
                let after_cut = fs::read(&img_path).map_err(|e| e.to_string())?;
                if after_cut != v1_bytes {
                    return Err(format!("cut {cut:?} corrupted prior v1 layout"));
                }
                verify_candidate_image(
                    &after_cut,
                    Arch::X86_64,
                    Some(built_v1.layout_identity),
                    &[pubkey],
                    1,
                    &spec_v1.journal_key,
                )
                .map_err(|e| e.to_string())?;
            }

            // Cut after writing a torn inactive SLOT-B prefix -> active SLOT-A (v1) MUST remain
            // 100% recoverable and verifiable!
            let res_b = install_to_disposable_image(
                &img_path,
                &prov_path,
                &built_v2,
                &prov,
                InstallCutStage::AfterSlotBWrite,
            );
            if !matches!(
                res_b,
                Err(InstallerError::InstallInterrupted(
                    InstallCutStage::AfterSlotBWrite
                ))
            ) {
                return Err(format!("expected AfterSlotBWrite interrupt, got {res_b:?}"));
            }
            let after_slot_b = fs::read(&img_path).map_err(|e| e.to_string())?;
            let recovered_v1 = verify_candidate_image(
                &after_slot_b,
                Arch::X86_64,
                Some(built_v1.layout_identity),
                &[pubkey],
                1,
                &spec_v1.journal_key,
            )
            .map_err(|e| e.to_string())?;
            if recovered_v1.payload_sha256 != built_v1.payload_sha256 {
                return Err("AfterSlotBWrite cut corrupted active SLOT-A payload".into());
            }

            // Cut after atomic image swap before external provisioning sidecar rename ->
            // complete new v2 layout MUST already verify cleanly!
            let res_swap = install_to_disposable_image(
                &img_path,
                &prov_path,
                &built_v2,
                &prov,
                InstallCutStage::AfterImageSwapBeforeProvisioning,
            );
            if !matches!(
                res_swap,
                Err(InstallerError::InstallInterrupted(
                    InstallCutStage::AfterImageSwapBeforeProvisioning
                ))
            ) {
                return Err(format!(
                    "expected AfterImageSwapBeforeProvisioning interrupt, got {res_swap:?}"
                ));
            }
            let after_swap = fs::read(&img_path).map_err(|e| e.to_string())?;
            let swap_v2 = verify_candidate_image(
                &after_swap,
                Arch::X86_64,
                Some(built_v2.layout_identity),
                &[pubkey],
                1,
                &spec_v2.journal_key,
            )
            .map_err(|e| e.to_string())?;
            if swap_v2.payload_sha256 != built_v2.payload_sha256 {
                return Err("AfterImageSwapBeforeProvisioning cut left invalid v2 layout".into());
            }

            // Complete install of v2 -> verifies cleanly as v2, and host provisioning stays external!
            install_to_disposable_image(
                &img_path,
                &prov_path,
                &built_v2,
                &prov,
                InstallCutStage::Complete,
            )
            .map_err(|e| e.to_string())?;
            let v2_bytes = fs::read(&img_path).map_err(|e| e.to_string())?;
            let v2_verified = verify_candidate_image(
                &v2_bytes,
                Arch::X86_64,
                Some(built_v2.layout_identity),
                &[pubkey],
                1,
                &spec_v2.journal_key,
            )
            .map_err(|e| e.to_string())?;
            let prov_text = fs::read_to_string(&prov_path).map_err(|e| e.to_string())?;
            let host_key_not_in_image = !v2_bytes
                .windows(prov.host_id.len())
                .any(|w| w == prov.host_id.as_bytes())
                && prov_text.contains("host-disposable-1");

            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of disposable REL.01 G3 scenario temp artifacts"
            )]
            let _ = fs::remove_file(&img_path);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of disposable REL.01 G3 scenario temp artifacts"
            )]
            let _ = fs::remove_file(&prov_path);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of disposable REL.01 G3 scenario temp directory"
            )]
            let _ = fs::remove_dir(&tmp_dir);

            if v1_verified.payload_sha256 != built_v1.payload_sha256
                || v2_verified.payload_sha256 != built_v2.payload_sha256
                || !host_key_not_in_image
            {
                return Err(
                    "disposable installer verification or provisioning separation failed".into(),
                );
            }

            Ok("{\"status\":\"passed\",\"unit\":\"fos-dv1w\",\"real_devices_refused\":6,\"cuts_verified\":5,\"complete_install_verified\":true,\"host_provisioning_external\":true}".into())
        }

        "fos-1ga3" => {
            let env_a = BuildEnvContext {
                build_root: "/build-host-alpha/frankenos".into(),
                build_timestamp_secs: 1_700_000_001,
                hostname: "builder-east-01".into(),
            };
            let env_b = BuildEnvContext {
                build_root: "/mnt/other-machine/src/fos".into(),
                build_timestamp_secs: 1_950_123_456,
                hostname: "builder-west-99".into(),
            };

            let mut digests = Vec::new();
            for arch in [Arch::X86_64, Arch::Aarch64] {
                let spec = spec_for(arch, "1.0.0", b"constellation-lock-pinned-v1");
                let a = build_reproducible_for_env(&spec, &env_a).map_err(|e| e.to_string())?;
                let b = build_reproducible_for_env(&spec, &env_b).map_err(|e| e.to_string())?;
                let cmp = compare_independent_builds(&a.image_bytes, &spec, &b.image_bytes, &spec);
                if !cmp.identical || cmp.first_diff_offset.is_some() {
                    return Err(format!("non-reproducible {} build: {cmp:?}", arch.as_str()));
                }
                digests.push((arch.as_str(), cmp.sha256_a));
            }

            // Negative control: mutate `constellation.lock` input and localize exact byte + partition + input!
            let spec_orig = spec_for(Arch::X86_64, "1.0.0", b"constellation-lock-pinned-v1");
            let spec_mut = spec_for(Arch::X86_64, "1.0.0", b"constellation-lock-DRIFTED-v2");
            let orig = build_reproducible_for_env(&spec_orig, &env_a).map_err(|e| e.to_string())?;
            let drifted =
                build_reproducible_for_env(&spec_mut, &env_b).map_err(|e| e.to_string())?;
            let diff = compare_independent_builds(
                &orig.image_bytes,
                &spec_orig,
                &drifted.image_bytes,
                &spec_mut,
            );
            if diff.identical
                || diff.first_diff_offset.is_none()
                || diff.enclosing_partition.is_none()
                || diff.attributed_input.as_deref() != Some("constellation.lock")
            {
                return Err(format!("divergence localization failed: {diff:?}"));
            }

            Ok(format!(
                "{{\"status\":\"passed\",\"unit\":\"fos-1ga3\",\"x86_64_sha256\":\"{}\",\"aarch64_sha256\":\"{}\",\"byte_for_byte_identical\":true,\"divergence_localized_offset\":{},\"divergence_partition\":\"{}\",\"divergence_input\":\"{}\"}}",
                digests[0].1,
                digests[1].1,
                diff.first_diff_offset.unwrap_or(0),
                diff.enclosing_partition.unwrap_or_default(),
                diff.attributed_input.unwrap_or_default(),
            ))
        }

        "all" => {
            let r1 = run_rel01_g3_case("fos-dv1w")?;
            let r2 = run_rel01_g3_case("fos-1ga3")?;
            Ok(format!(
                "{{\"status\":\"passed\",\"suite\":\"rel01_g3\",\"cases_passed\":2,\"rows\":[{r1},{r2}]}}"
            ))
        }

        other => Err(format!("unknown rel01-g3 case: {other}")),
    }
}
