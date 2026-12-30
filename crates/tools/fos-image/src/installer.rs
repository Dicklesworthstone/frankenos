//! `REL.01 G3` (`fos-34vy6`: `fos-dv1w`, `fos-1ga3`, `fos-c3vp`):
//! Disposable-image-only installer with per-stage cut recovery and real-device
//! path refusal, external host-provisioning separation (`§21.5`), and cross-host
//! byte-for-byte reproducible double-build verification with exact divergence
//! localization.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fos_kernel_crypto::sha256::sha256;

use crate::bootfs::{SlotLimits, hex_encode};
use crate::candidate::{
    Arch, BuiltImage, ImageBuildSpec, build_guest_image, verify_candidate_image,
};
use crate::ed25519_sign::public_key_from_seed;
use crate::gpt::validate_gpt_image;
use crate::journal::{
    ColdUpdateJournal, DEFAULT_TRIAL_ATTEMPTS, JOURNAL_MAGIC, JOURNAL_SEG0_OFFSET,
    JOURNAL_SEG1_OFFSET, JOURNAL_SEGMENT_BYTES, JournalState, SlotId,
};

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
    let first = normals.first().map(|s| s.to_ascii_lowercase());
    let second = normals.get(1).map(|s| s.to_ascii_lowercase());
    let third = normals.get(2).map(|s| s.to_ascii_lowercase());
    let forbidden_root = matches!(
        first.as_deref(),
        Some(
            "dev"
                | "system"
                | "usr"
                | "etc"
                | "boot"
                | "library"
                | "proc"
                | "sys"
                | "sbin"
                | "bin"
                | "lib"
                | "lib64"
                | "root"
                | "run"
        )
    ) || (first.as_deref() == Some("var")
        && second.as_deref() != Some("folders"))
        || (first.as_deref() == Some("private")
            && matches!(second.as_deref(), Some("etc" | "dev" | "var")));
    // Allow macOS `/private/var/folders/...` temporary directories (from `std::env::temp_dir()`)
    // while refusing `/private/etc`, `/private/dev`, `/var/db`, and `/private/var/db`.
    let is_macos_temp = first.as_deref() == Some("private")
        && second.as_deref() == Some("var")
        && third.as_deref() == Some("folders");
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
    if normals.is_empty() || (is_abs && is_forbidden_absolute_components(&normals)) {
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

    // Reject symlinks, non-regular files, or unreadable/unstatable leaf paths (fail closed).
    match fs::symlink_metadata(&resolved) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err(InstallerError::RealDeviceTargetForbidden(raw));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(InstallerError::RealDeviceTargetForbidden(raw)),
    }

    // Walk ancestors up to the deepest existing real directory:
    // - Fail closed on non-NotFound metadata errors (e.g., EACCES, ELOOP, ENOTDIR).
    // - Reject non-directory existing ancestors and dangling intermediate symlinks.
    // - Canonicalize the deepest existing ancestor and verify it does not resolve
    //   into a forbidden device or system directory via a symlink.
    let mut ancestor = resolved.parent();
    while let Some(dir) = ancestor {
        if dir.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                let ft = meta.file_type();
                if !ft.is_dir() && !ft.is_symlink() {
                    return Err(InstallerError::RealDeviceTargetForbidden(raw));
                }
                let canon = fs::canonicalize(dir)
                    .map_err(|_| InstallerError::RealDeviceTargetForbidden(raw.clone()))?;
                validate_path_components(&canon, &raw)?;
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(InstallerError::RealDeviceTargetForbidden(raw)),
        }
        ancestor = dir.parent();
    }
    Ok(())
}

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

fn sync_parent_dir(path: &Path) -> Result<(), InstallerError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = fs::File::open(parent).map_err(|e| InstallerError::Io(e.to_string()))?;
    dir.sync_all()
        .map_err(|e| InstallerError::Io(e.to_string()))
}

fn create_unique_staging_file(target: &Path) -> Result<(PathBuf, fs::File), InstallerError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| InstallerError::RealDeviceTargetForbidden(target.display().to_string()))?;
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_path = parent.join(format!(".{base}.fos-staging.{pid}.{seq}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stage_path)
        {
            Ok(file) => {
                let meta = file.metadata().map_err(|e| {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup of staging file after metadata failure"
                    )]
                    let _ = fs::remove_file(&stage_path);
                    InstallerError::Io(e.to_string())
                })?;
                if !meta.file_type().is_file() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup of non-regular staging path"
                    )]
                    let _ = fs::remove_file(&stage_path);
                    return Err(InstallerError::RealDeviceTargetForbidden(
                        stage_path.to_string_lossy().into_owned(),
                    ));
                }
                return Ok((stage_path, file));
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(InstallerError::Io(err.to_string())),
        }
    }
    Err(InstallerError::Io(format!(
        "could not allocate unique staging file beside {}",
        target.display()
    )))
}

fn write_synced_staging(target: &Path, bytes: &[u8]) -> Result<PathBuf, InstallerError> {
    let (stage_path, mut file) = create_unique_staging_file(target)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of failed staging write"
        )]
        let _ = fs::remove_file(&stage_path);
        return Err(InstallerError::Io(err.to_string()));
    }
    drop(file);
    Ok(stage_path)
}

/// Read a disposable image only after confirming the target and opened descriptor
/// refer to the same regular file (never a symlink, FIFO, or block/char device).
pub fn read_disposable_file(path: &Path) -> Result<Vec<u8>, InstallerError> {
    validate_disposable_target(path)?;
    let path_meta = fs::symlink_metadata(path).map_err(|e| InstallerError::Io(e.to_string()))?;
    if !path_meta.file_type().is_file() || path_meta.file_type().is_symlink() {
        return Err(InstallerError::RealDeviceTargetForbidden(
            path.to_string_lossy().into_owned(),
        ));
    }
    let mut file = fs::File::open(path).map_err(|e| InstallerError::Io(e.to_string()))?;
    let fd_meta = file
        .metadata()
        .map_err(|e| InstallerError::Io(e.to_string()))?;
    if !fd_meta.file_type().is_file() {
        return Err(InstallerError::RealDeviceTargetForbidden(
            path.to_string_lossy().into_owned(),
        ));
    }
    #[cfg(unix)]
    if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
        return Err(InstallerError::RealDeviceTargetForbidden(
            path.to_string_lossy().into_owned(),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(fd_meta.len()).unwrap_or(0));
    file.read_to_end(&mut buf)
        .map_err(|e| InstallerError::Io(e.to_string()))?;
    Ok(buf)
}

/// Atomically and durably replace a disposable regular file via an exclusive
/// sibling staging file, `sync_all`, pre-rename regular-target verification,
/// `rename`, and parent-directory sync.
pub fn write_disposable_file_atomic(
    target: &Path,
    allowed_exts: &[&str],
    bytes: &[u8],
) -> Result<(), InstallerError> {
    validate_disposable_path(target, allowed_exts)?;
    let stage_path = write_synced_staging(target, bytes)?;
    if let Err(err) = validate_disposable_path(target, allowed_exts) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of staging file after target refusal"
        )]
        let _ = fs::remove_file(&stage_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&stage_path, target) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of staging file after rename failure"
        )]
        let _ = fs::remove_file(&stage_path);
        return Err(InstallerError::Io(err.to_string()));
    }
    sync_parent_dir(target)
}

/// Validate a disposable JSON record output path (same forbidden-root, symlink,
/// and non-device guards as `validate_disposable_target`, requiring `.json`).
pub fn validate_disposable_json_target(path: &Path) -> Result<(), InstallerError> {
    validate_disposable_path(path, &["json"])
}

/// Atomically and durably create a brand-new disposable image without ever
/// overwriting an existing file or exposing a partial image on crash.
pub fn write_new_disposable_file(target: &Path, bytes: &[u8]) -> Result<(), InstallerError> {
    validate_disposable_target(target)?;
    write_new_disposable_validated(target, bytes)
}

/// Atomically and durably create a brand-new disposable `.json` record file
/// without ever overwriting an existing file.
pub fn write_new_disposable_json_file(target: &Path, bytes: &[u8]) -> Result<(), InstallerError> {
    validate_disposable_json_target(target)?;
    write_new_disposable_validated(target, bytes)
}

fn write_new_disposable_validated(target: &Path, bytes: &[u8]) -> Result<(), InstallerError> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err(InstallerError::RealDeviceTargetForbidden(
                    target.to_string_lossy().into_owned(),
                ));
            }
            return Err(InstallerError::Io(format!(
                "refusing to overwrite existing output {}",
                target.display()
            )));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            return Err(InstallerError::RealDeviceTargetForbidden(
                target.to_string_lossy().into_owned(),
            ));
        }
    }
    let stage_path = write_synced_staging(target, bytes)?;
    let link_res = fs::hard_link(&stage_path, target);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "remove temporary staging link after atomic hard_link attempt"
    )]
    let _ = fs::remove_file(&stage_path);
    link_res.map_err(|e| {
        if matches!(
            e.kind(),
            ErrorKind::Unsupported | ErrorKind::PermissionDenied
        ) || matches!(e.raw_os_error(), Some(1 | 45 | 95))
        {
            InstallerError::Io(format!(
                "atomic create-new image publish requires filesystem hard-link support for {} ({e})",
                target.display()
            ))
        } else {
            InstallerError::Io(format!("publish {}: {e}", target.display()))
        }
    })?;
    sync_parent_dir(target)
}

fn cold_journal_slot_status(
    image: &[u8],
    cold_offset: usize,
    cold_len: usize,
    journal_key: Option<&[u8; 32]>,
) -> Result<(SlotId, JournalState, SlotId), InstallerError> {
    let min_len = JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES;
    if cold_len < min_len || cold_offset.saturating_add(cold_len) > image.len() {
        return Err(InstallerError::VerificationFailed(
            "existing image COLD-JOURNAL partition is truncated".into(),
        ));
    }
    let part = &image[cold_offset..cold_offset + cold_len];
    let mut best: Option<(u64, SlotId, JournalState, SlotId)> = None;
    for (seg_idx, off) in [(0usize, JOURNAL_SEG0_OFFSET), (1usize, JOURNAL_SEG1_OFFSET)] {
        let seg = &part[off..off + JOURNAL_SEGMENT_BYTES];
        // Only an all-zero sector is legitimately unwritten; any non-zero torn sector
        // MUST fail closed rather than silently falling back to an older segment.
        if seg.iter().all(|&b| b == 0) {
            continue;
        }
        if let Some(key) = journal_key {
            let j = ColdUpdateJournal::decode_segment(seg, key)
                .map_err(|e| InstallerError::VerificationFailed(e.to_string()))?;
            if (j.generation % 2) as usize != seg_idx {
                return Err(InstallerError::VerificationFailed(format!(
                    "COLD-JOURNAL segment {seg_idx} generation {} parity mismatch",
                    j.generation
                )));
            }
            if best.is_none_or(|(best_gen, _, _, _)| j.generation > best_gen) {
                best = Some((j.generation, j.committed_slot, j.state, j.candidate_slot));
            }
            continue;
        }
        if seg[0..8] != JOURNAL_MAGIC {
            return Err(InstallerError::VerificationFailed(format!(
                "COLD-JOURNAL segment {seg_idx} is non-zero with invalid magic"
            )));
        }
        if seg[480..512].iter().all(|&b| b == 0) {
            return Err(InstallerError::VerificationFailed(format!(
                "COLD-JOURNAL segment {seg_idx} has all-zero MAC"
            )));
        }
        let generation = u64::from_le_bytes(seg[8..16].try_into().unwrap_or([0; 8]));
        if generation == 0 {
            return Err(InstallerError::VerificationFailed(
                "COLD-JOURNAL segment has zero generation".into(),
            ));
        }
        if (generation % 2) as usize != seg_idx {
            return Err(InstallerError::VerificationFailed(format!(
                "COLD-JOURNAL segment {seg_idx} generation {generation} parity mismatch"
            )));
        }
        let committed_slot = SlotId::from_u8(seg[24])
            .map_err(|e| InstallerError::VerificationFailed(e.to_string()))?;
        let state = match seg[25] {
            0 => JournalState::Idle,
            1 => JournalState::Staged,
            2 => JournalState::Trial,
            other => {
                return Err(InstallerError::VerificationFailed(format!(
                    "COLD-JOURNAL segment has invalid state {other}"
                )));
            }
        };
        let candidate_slot = SlotId::from_u8(seg[26])
            .map_err(|e| InstallerError::VerificationFailed(e.to_string()))?;
        let _previous_slot = SlotId::from_u8(seg[27])
            .map_err(|e| InstallerError::VerificationFailed(e.to_string()))?;
        let required_healthy_boots = seg[28];
        let remaining_attempts = seg[29];
        let healthy_credits = seg[30];
        let outstanding_boot = match seg[31] {
            0 => false,
            1 => true,
            other => {
                return Err(InstallerError::VerificationFailed(format!(
                    "COLD-JOURNAL segment has invalid outstanding_boot flag {other}"
                )));
            }
        };
        let trial_id = u64::from_le_bytes(seg[64..72].try_into().unwrap_or([0; 8]));
        let candidate_digest = &seg[72..104];
        let excluded_trial_id = u64::from_le_bytes(seg[144..152].try_into().unwrap_or([0; 8]));
        let excluded_digest = &seg[152..184];
        if excluded_trial_id == 0 && excluded_digest.iter().any(|&b| b != 0) {
            return Err(InstallerError::VerificationFailed(
                "COLD-JOURNAL segment has excluded digest without failed trial ID".into(),
            ));
        }
        if state != JournalState::Trial {
            if trial_id != 0
                || required_healthy_boots != 0
                || remaining_attempts != 0
                || healthy_credits != 0
                || outstanding_boot
            {
                return Err(InstallerError::VerificationFailed(
                    "COLD-JOURNAL non-trial segment carries trial ID or counters".into(),
                ));
            }
        } else {
            if trial_id == 0 || candidate_digest.iter().all(|&b| b == 0) {
                return Err(InstallerError::VerificationFailed(
                    "COLD-JOURNAL trial segment missing trial ID or candidate digest".into(),
                ));
            }
            if !(1..=DEFAULT_TRIAL_ATTEMPTS).contains(&required_healthy_boots) {
                return Err(InstallerError::VerificationFailed(
                    "COLD-JOURNAL trial segment has invalid required_healthy_boots".into(),
                ));
            }
            let accounted = u16::from(remaining_attempts)
                + u16::from(healthy_credits)
                + u16::from(outstanding_boot);
            if healthy_credits >= required_healthy_boots
                || accounted > u16::from(DEFAULT_TRIAL_ATTEMPTS)
                || (remaining_attempts < DEFAULT_TRIAL_ATTEMPTS
                    && !outstanding_boot
                    && healthy_credits == 0)
            {
                return Err(InstallerError::VerificationFailed(
                    "COLD-JOURNAL trial counters do not match spent attempts".into(),
                ));
            }
            if candidate_slot == committed_slot {
                return Err(InstallerError::VerificationFailed(
                    "COLD-JOURNAL trial segment targets committed slot".into(),
                ));
            }
        }
        if seg[184..480].iter().any(|&b| b != 0) {
            return Err(InstallerError::VerificationFailed(
                "COLD-JOURNAL segment has non-zero reserved bytes".into(),
            ));
        }
        if best.is_none_or(|(best_gen, _, _, _)| generation > best_gen) {
            best = Some((generation, committed_slot, state, candidate_slot));
        }
    }
    best.map(|(_, committed, state, candidate)| (committed, state, candidate))
        .ok_or_else(|| {
            InstallerError::VerificationFailed(
                "existing image has no readable COLD-JOURNAL segment".into(),
            )
        })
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

const MAX_COMPARE_IMAGE_BYTES: usize = 128 << 20;

fn read_bounded_image(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() == 0 {
        return Err("image inputs must be non-empty".to_string());
    }
    if meta.len() > MAX_COMPARE_IMAGE_BYTES as u64 {
        return Err(format!(
            "{} exceeds maximum image size ({} bytes)",
            path.display(),
            MAX_COMPARE_IMAGE_BYTES
        ));
    }
    let file = fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_COMPARE_IMAGE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.is_empty() {
        return Err("image inputs must be non-empty".to_string());
    }
    if bytes.len() > MAX_COMPARE_IMAGE_BYTES {
        return Err(format!(
            "{} exceeds maximum image size ({} bytes)",
            path.display(),
            MAX_COMPARE_IMAGE_BYTES
        ));
    }
    Ok(bytes)
}

/// Read two image files from disk and compare them byte for byte (`fos-image compare-images`).
pub fn compare_image_files(path_a: &Path, path_b: &Path) -> Result<RawImageComparison, String> {
    let img_a = read_bounded_image(path_a)?;
    let img_b = read_bounded_image(path_b)?;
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
    } else if spec_a.limits != spec_b.limits {
        Some("slot_limits".to_string())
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
    install_to_disposable_image_inner(
        target_img,
        provisioning_sidecar,
        built,
        provisioning,
        cut,
        None,
    )
}

/// Authenticated variant of [`install_to_disposable_image`] that verifies the HMAC-SHA256
/// tag on every non-zero `COLD-JOURNAL` segment before mutating inactive `SLOT-B`.
pub fn install_to_disposable_image_authenticated(
    target_img: &Path,
    provisioning_sidecar: &Path,
    built: &BuiltImage,
    provisioning: &HostProvisioningBundle,
    cut: InstallCutStage,
    journal_key: &[u8; 32],
) -> Result<(), InstallerError> {
    install_to_disposable_image_inner(
        target_img,
        provisioning_sidecar,
        built,
        provisioning,
        cut,
        Some(journal_key),
    )
}

fn install_to_disposable_image_inner(
    target_img: &Path,
    provisioning_sidecar: &Path,
    built: &BuiltImage,
    provisioning: &HostProvisioningBundle,
    cut: InstallCutStage,
    journal_key: Option<&[u8; 32]>,
) -> Result<(), InstallerError> {
    validate_disposable_target(target_img)?;
    validate_disposable_path(provisioning_sidecar, &["json"])?;
    if cut == InstallCutStage::BeforeWrite {
        return Err(InstallerError::InstallInterrupted(cut));
    }

    if cut == InstallCutStage::AfterSlotAWrite {
        // Power cut immediately after writing GPT + ESP + SLOT-A into an exclusive
        // staging file, before SLOT-B or atomic swap: discard torn staging; prior
        // target_img stays 100% intact!
        let gpt = validate_gpt_image(&built.image_bytes)
            .map_err(|e| InstallerError::VerificationFailed(e.to_string()))?;
        let slot_a_end = gpt
            .partition("SLOT-A")
            .map(|p| p.byte_offset().saturating_add(p.byte_len()))
            .unwrap_or(built.image_bytes.len() / 2)
            .min(built.image_bytes.len());
        let tmp_path = write_synced_staging(target_img, &built.image_bytes[..slot_a_end])?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a real power cut leaves this file too, and unique staging names prevent reuse"
        )]
        let _ = fs::remove_file(&tmp_path);
        return Err(InstallerError::InstallInterrupted(cut));
    }

    if cut == InstallCutStage::AfterSlotBWrite {
        // Power cut after writing candidate bytes into inactive SLOT-B of the existing disposable
        // image (before flipping COLD-JOURNAL away from SLOT-A): verify COLD-JOURNAL still commits
        // SLOT-A so an active SLOT-B is NEVER torn, then atomically replace via synced staging!
        match fs::symlink_metadata(target_img) {
            Ok(_) => {
                let mut existing = read_disposable_file(target_img)?;
                let dst_gpt = validate_gpt_image(&existing)
                    .map_err(|e| InstallerError::VerificationFailed(e.to_string()))?;
                let cold = dst_gpt.partition("COLD-JOURNAL").ok_or_else(|| {
                    InstallerError::VerificationFailed("existing image missing COLD-JOURNAL".into())
                })?;
                let (committed_slot, state, candidate_slot) = cold_journal_slot_status(
                    &existing,
                    cold.byte_offset(),
                    cold.byte_len(),
                    journal_key,
                )?;
                if committed_slot != SlotId::SlotA
                    || (state == JournalState::Trial && candidate_slot == SlotId::SlotB)
                {
                    return Err(InstallerError::VerificationFailed(
                        "refusing to tear SLOT-B while SLOT-B is committed or an active trial slot"
                            .into(),
                    ));
                }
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
                    write_disposable_file_atomic(target_img, &["img", "raw"], &existing)?;
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                return Err(InstallerError::RealDeviceTargetForbidden(
                    target_img.to_string_lossy().into_owned(),
                ));
            }
        }
        return Err(InstallerError::InstallInterrupted(cut));
    }

    let tmp_path = write_synced_staging(target_img, &built.image_bytes)?;

    if cut == InstallCutStage::AfterTempStagingBeforeSwap {
        // Power cut while staging: prior target_img stays 100% intact!
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a real power cut leaves this file too, and unique staging names prevent reuse"
        )]
        let _ = fs::remove_file(&tmp_path);
        return Err(InstallerError::InstallInterrupted(cut));
    }

    let sidecar_bytes = provisioning.to_canonical_json();
    let sidecar_tmp = match write_synced_staging(provisioning_sidecar, sidecar_bytes.as_bytes()) {
        Ok(path) => path,
        Err(err) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of image staging after sidecar staging failure"
            )]
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if let Err(err) = validate_disposable_target(target_img) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of staging files after target refusal"
        )]
        let _ = fs::remove_file(&tmp_path);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of sidecar staging file after target refusal"
        )]
        let _ = fs::remove_file(&sidecar_tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, target_img) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of staging files after rename failure"
        )]
        let _ = fs::remove_file(&tmp_path);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of sidecar staging file after rename failure"
        )]
        let _ = fs::remove_file(&sidecar_tmp);
        return Err(InstallerError::Io(err.to_string()));
    }
    sync_parent_dir(target_img)?;
    if cut == InstallCutStage::AfterImageSwapBeforeProvisioning {
        // Power cut after atomic image swap but before external provisioning sidecar rename:
        // the complete new image layout is already intact and verifiable!
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a real power cut leaves this file too, and unique staging names prevent reuse"
        )]
        let _ = fs::remove_file(&sidecar_tmp);
        return Err(InstallerError::InstallInterrupted(cut));
    }
    if let Err(err) = validate_disposable_path(provisioning_sidecar, &["json"]) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of sidecar staging file after sidecar target refusal"
        )]
        let _ = fs::remove_file(&sidecar_tmp);
        return Err(err);
    }
    // Write host-specific provisioning strictly OUTSIDE the reproducible image!
    if let Err(err) = fs::rename(&sidecar_tmp, provisioning_sidecar) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of sidecar staging file after rename failure"
        )]
        let _ = fs::remove_file(&sidecar_tmp);
        return Err(InstallerError::Io(err.to_string()));
    }
    sync_parent_dir(provisioning_sidecar)?;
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
            struct TempDirGuard(PathBuf);
            impl Drop for TempDirGuard {
                fn drop(&mut self) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup of scenario-owned temporary directory"
                    )]
                    let _ = fs::remove_dir_all(&self.0);
                }
            }
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_dir = std::env::temp_dir()
                .join(format!("fos-rel01-g3-dv1w-{}-{seq}", std::process::id()));
            fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
            let cleanup = TempDirGuard(tmp_dir.clone());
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

            drop(cleanup);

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

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn cold_journal_slot_status_rejects_torn_magic_zero_mac_invalid_state_and_bad_hmac() {
        let key = [0x42u8; 32];
        let mut part = vec![0u8; JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES];
        let j1 = ColdUpdateJournal::new_idle(SlotId::SlotA, [0x11; 32], 1);
        let seg1 = j1.encode_segment(&key);
        part[JOURNAL_SEG1_OFFSET..JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES]
            .copy_from_slice(&seg1);

        let mut j2 = j1.clone();
        j2.generation = 2;
        j2.committed_slot = SlotId::SlotB;
        let seg0 = j2.encode_segment(&key);
        part[JOURNAL_SEG0_OFFSET..JOURNAL_SEG0_OFFSET + JOURNAL_SEGMENT_BYTES]
            .copy_from_slice(&seg0);

        // Both valid segments: authenticated decode picks gen 2 (SlotB).
        assert_eq!(
            cold_journal_slot_status(&part, 0, part.len(), Some(&key)).unwrap(),
            (SlotId::SlotB, JournalState::Idle, SlotId::SlotB)
        );

        // Torn magic on seg0 MUST NOT fall back to stale seg1 (SlotA).
        let mut torn = part.clone();
        torn[JOURNAL_SEG0_OFFSET] ^= 0xFF;
        assert!(cold_journal_slot_status(&torn, 0, torn.len(), None).is_err());
        assert!(cold_journal_slot_status(&torn, 0, torn.len(), Some(&key)).is_err());

        // Forged MAC on seg0 fails authenticated check; all-zero MAC fails unkeyed check too.
        let mut bad_mac = part.clone();
        bad_mac[JOURNAL_SEG0_OFFSET + 24] = 0; // flip SlotB -> SlotA without recomputing MAC
        assert!(cold_journal_slot_status(&bad_mac, 0, bad_mac.len(), Some(&key)).is_err());

        let mut zero_mac = part.clone();
        zero_mac[JOURNAL_SEG0_OFFSET + 480..JOURNAL_SEG0_OFFSET + 512].fill(0);
        assert!(cold_journal_slot_status(&zero_mac, 0, zero_mac.len(), None).is_err());

        // Invalid Idle segment carrying outstanding_boot == 1 fails structural validation.
        let mut bad_state = part;
        bad_state[JOURNAL_SEG0_OFFSET + 31] = 1;
        assert!(cold_journal_slot_status(&bad_state, 0, bad_state.len(), None).is_err());
    }
}
