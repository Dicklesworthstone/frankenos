//! Fail-closed release image builder, clean-tree provenance checker, and
//! `cargo build -v` `rustc` compiler-settings extractor (`fos-xfzvr`).
//!
//! Under the monolithic UEFI kernel layout, `fos-boot.efi` on `ESP-A` and
//! `ESP-B` is the kernel that runs. The slot format still carries an
//! unexecuted ELF64 framing placeholder, which this module records separately
//! as `slot_elf` (`executed: false`) and never labels as the kernel.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fos_kernel_crypto::sha256::{ct_eq, sha256};

use crate::bootfs::{SlotLimits, hex_encode};
use crate::candidate::{
    Arch, BuiltImage, DEFAULT_CHANNEL_SEED, ImageBuildSpec, build_release_image,
    is_slot_placeholder_elf, validate_efi_pe32_plus, validate_init_elf_for_arch,
    verify_candidate_image,
};
use crate::ed25519_sign::{G0_FIXTURE_TEST_PUBLIC_KEY, public_key_from_seed};
use crate::gpt::{read_release_esp_loader, validate_gpt_image};

/// Sentinel value recorded when a compiler setting does not appear on the
/// observed `rustc` invocation line. Never substitute an assumed default.
pub const NOT_SET: &str = "not set";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseError {
    MissingInput(&'static str),
    InvalidArgument(String),
    FixtureSeedRejected(&'static str),
    DigestMismatch {
        input: &'static str,
        expected: [u8; 32],
        observed: [u8; 32],
    },
    PlaceholderRefused(&'static str),
    InvalidEfi(String),
    InvalidInit {
        input: &'static str,
        detail: String,
    },
    SourceGitFailed(String),
    DirtySourceTree(String),
    SourceLockMissing(String),
    SourceLockMismatch {
        source_dir: String,
        expected: [u8; 32],
        observed: [u8; 32],
    },
    BuildLogDidNotRun(String),
    BuildLogTargetMismatch {
        expected: String,
        observed: String,
    },
    BuildLogSourceMismatch {
        expected: String,
        observed: String,
    },
    InvalidBuildLog(String),
    BuildVerifyFailed(String),
    ReadbackMismatch(String),
}

impl ReleaseError {
    /// Returns true when the failure is a `did not run` refusal (exit code 2).
    pub fn is_did_not_run(&self) -> bool {
        matches!(self, Self::BuildLogDidNotRun(_))
    }

    pub fn exit_code(&self) -> u8 {
        if self.is_did_not_run() { 2 } else { 1 }
    }
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingInput(flag) => {
                write!(f, "release mode missing required input {flag}")
            }
            Self::InvalidArgument(msg) => write!(f, "release mode invalid argument: {msg}"),
            Self::FixtureSeedRejected(detail) => {
                write!(f, "--release-seed refused: {detail}")
            }
            Self::DigestMismatch {
                input,
                expected,
                observed,
            } => write!(
                f,
                "{input} digest mismatch: expected {}, observed {}",
                hex_encode(expected),
                hex_encode(observed)
            ),
            Self::PlaceholderRefused(input) => {
                write!(
                    f,
                    "{input} refused: unexecuted slot placeholder ELF is forbidden in release mode"
                )
            }
            Self::InvalidEfi(detail) => write!(f, "--efi refused: {detail}"),
            Self::InvalidInit { input, detail } => write!(f, "{input} refused: {detail}"),
            Self::SourceGitFailed(detail) => write!(f, "--source git check failed: {detail}"),
            Self::DirtySourceTree(detail) => {
                write!(f, "--source tree has uncommitted changes: {detail}")
            }
            Self::SourceLockMissing(dir) => {
                write!(
                    f,
                    "--source refused: missing committed constellation.lock in {dir}"
                )
            }
            Self::SourceLockMismatch {
                source_dir,
                expected,
                observed,
            } => write!(
                f,
                "--lock digest differs from {source_dir}/constellation.lock: source {}, --lock {}",
                hex_encode(expected),
                hex_encode(observed)
            ),
            Self::BuildLogDidNotRun(detail) => {
                write!(f, "did-not-run: --build-log {detail}")
            }
            Self::BuildLogTargetMismatch { expected, observed } => write!(
                f,
                "--build-log target mismatch: expected {expected}, observed {observed}"
            ),
            Self::BuildLogSourceMismatch { expected, observed } => write!(
                f,
                "--build-log source folder mismatch: expected {expected}, observed {observed}"
            ),
            Self::InvalidBuildLog(detail) => write!(f, "--build-log invalid: {detail}"),
            Self::BuildVerifyFailed(detail) => {
                write!(f, "release image assembly/verification failed: {detail}")
            }
            Self::ReadbackMismatch(detail) => {
                write!(
                    f,
                    "finished image EFI readback verification failed: {detail}"
                )
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceProvenance {
    pub root_dir: String,
    pub commit: String,
    pub tree: String,
    pub constellation_lock_sha256: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompilerSettings {
    pub build_log_sha256: [u8; 32],
    pub crate_name: String,
    pub rustc_lines_total: usize,
    pub fos_boot_rustc_lines: usize,
    pub target: String,
    pub opt_level: String,
    pub codegen_units: String,
    pub remap_path_prefix: String,
    pub lto: String,
    pub link_args: String,
    pub source_dir: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseBuildInputs {
    pub arch: Arch,
    pub efi_bytes: Vec<u8>,
    pub expected_efi: [u8; 32],
    pub init_bytes: Vec<u8>,
    pub expected_init: [u8; 32],
    pub service: Option<(Vec<u8>, [u8; 32])>,
    pub lock_bytes: Vec<u8>,
    pub expected_lock: [u8; 32],
    pub signing_seed: [u8; 32],
    pub source: SourceProvenance,
    pub compiler_settings: CompilerSettings,
    pub version: String,
    pub build_id: String,
    pub slot_generation: u64,
    pub rollback_counter: u64,
    pub security_release: bool,
    pub limits: SlotLimits,
    pub journal_key: [u8; 32],
    pub disk_guid: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseRecord {
    pub arch: Arch,
    pub image_bytes_len: usize,
    pub release_public_key: [u8; 32],
    pub image_sha256: [u8; 32],
    pub layout_identity: [u8; 32],
    pub payload_sha256: [u8; 32],
    pub sidecar_sha256: [u8; 32],
    pub envelope_sha256: [u8; 32],
    pub bootfs_root_blake3: [u8; 32],
    pub constellation_lock_sha256: [u8; 32],
    pub kernel_efi_sha256: [u8; 32],
    pub kernel_efi_bytes: usize,
    pub esp_a_sha256: [u8; 32],
    pub esp_b_sha256: [u8; 32],
    pub slot_elf_sha256: [u8; 32],
    pub init_sha256: [u8; 32],
    pub service_sha256: Option<[u8; 32]>,
    pub source: SourceProvenance,
    pub compiler_settings: CompilerSettings,
}

#[derive(Clone, Debug)]
pub struct ReleaseBuildOutput {
    pub built: BuiltImage,
    pub record: ReleaseRecord,
}

/// Check that `source_dir` is a clean git checkout (`git status --porcelain` empty)
/// and return its exact 40-hex commit and tree hashes.
pub fn inspect_clean_git_source(source_dir: &Path) -> Result<SourceProvenance, ReleaseError> {
    if !source_dir.is_dir() {
        return Err(ReleaseError::SourceGitFailed(format!(
            "{} is not an existing directory",
            source_dir.display()
        )));
    }
    let run_git = |args: &[&str]| -> Result<String, ReleaseError> {
        let out = Command::new("git")
            .arg("-C")
            .arg(source_dir)
            .args(args)
            .stdin(Stdio::null())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_COMMON_DIR")
            .output()
            .map_err(|e| ReleaseError::SourceGitFailed(format!("spawn git: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(ReleaseError::SourceGitFailed(format!(
                "git {} exited {:?}: {stderr}",
                args.join(" "),
                out.status.code()
            )));
        }
        String::from_utf8(out.stdout)
            .map_err(|e| ReleaseError::SourceGitFailed(format!("non-UTF-8 git output: {e}")))
    };

    let porcelain = run_git(&["status", "--porcelain=v1", "--untracked-files=normal"])?;
    if !porcelain.trim().is_empty() {
        let first = porcelain.lines().next().unwrap_or("").trim();
        return Err(ReleaseError::DirtySourceTree(format!(
            "working tree is dirty (first entry: {first})"
        )));
    }

    let root_path = fs::canonicalize(source_dir).map_err(|e| {
        ReleaseError::SourceGitFailed(format!("canonicalize {}: {e}", source_dir.display()))
    })?;
    let toplevel_raw = run_git(&["rev-parse", "--show-toplevel"])?;
    let toplevel_path = fs::canonicalize(toplevel_raw.trim()).map_err(|e| {
        ReleaseError::SourceGitFailed(format!(
            "canonicalize git toplevel {}: {e}",
            toplevel_raw.trim()
        ))
    })?;
    if toplevel_path != root_path {
        return Err(ReleaseError::SourceGitFailed(format!(
            "--source {} must be the git repository root {}",
            root_path.display(),
            toplevel_path.display()
        )));
    }
    let root_dir = root_path
        .to_str()
        .ok_or_else(|| {
            ReleaseError::SourceGitFailed(format!("non-UTF-8 source path: {}", root_path.display()))
        })?
        .to_string();

    let commit = run_git(&["rev-parse", "--verify", "HEAD"])?
        .trim()
        .to_string();
    let tree = run_git(&["rev-parse", "--verify", "HEAD^{tree}"])?
        .trim()
        .to_string();
    if !is_hex40(&commit) || !is_hex40(&tree) {
        return Err(ReleaseError::SourceGitFailed(format!(
            "unexpected commit/tree hash: commit={commit:?} tree={tree:?}"
        )));
    }
    let lock_path = root_path.join("constellation.lock");
    let constellation_lock_sha256 =
        if run_git(&["rev-parse", "--verify", "HEAD:constellation.lock"]).is_ok() {
            let meta = fs::symlink_metadata(&lock_path).map_err(|e| {
                ReleaseError::SourceGitFailed(format!("stat {}: {e}", lock_path.display()))
            })?;
            if !meta.file_type().is_file() {
                return Err(ReleaseError::SourceGitFailed(format!(
                    "{} is not a regular file",
                    lock_path.display()
                )));
            }
            let bytes = fs::read(&lock_path).map_err(|e| {
                ReleaseError::SourceGitFailed(format!("read {}: {e}", lock_path.display()))
            })?;
            Some(sha256(&bytes))
        } else {
            None
        };

    Ok(SourceProvenance {
        root_dir,
        commit,
        tree,
        constellation_lock_sha256,
    })
}

/// Resolve an absolute path for equality comparison across symlinked prefixes
/// (for example `/tmp` vs `/private/tmp` on macOS). When the full path does not
/// exist on disk, canonicalize its deepest existing ancestor and append the
/// normalized non-existent tail.
fn resolve_comparable_path(path: &Path) -> Result<String, ReleaseError> {
    if !path.is_absolute() {
        return Err(ReleaseError::InvalidBuildLog(format!(
            "expected absolute path, got {}",
            path.display()
        )));
    }
    if let Ok(canon) = fs::canonicalize(path) {
        return canon.to_str().map(str::to_string).ok_or_else(|| {
            ReleaseError::InvalidBuildLog(format!("non-UTF-8 resolved path: {}", canon.display()))
        });
    }
    let raw_str = path.to_str().ok_or_else(|| {
        ReleaseError::InvalidBuildLog(format!("non-UTF-8 path: {}", path.display()))
    })?;
    let normalized = normalize_abs_posix(raw_str).ok_or_else(|| {
        ReleaseError::InvalidBuildLog(format!("could not normalize path: {raw_str}"))
    })?;
    let mut cur = PathBuf::from(&normalized);
    let mut tail = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !cur.pop() {
            break;
        }
    }
    let mut resolved = fs::canonicalize(&cur).unwrap_or(cur);
    for comp in tail.into_iter().rev() {
        resolved.push(comp);
    }
    let s = resolved.to_str().ok_or_else(|| {
        ReleaseError::InvalidBuildLog(format!("non-UTF-8 path: {}", resolved.display()))
    })?;
    normalize_abs_posix(s).ok_or_else(|| {
        ReleaseError::InvalidBuildLog(format!("could not normalize resolved path: {s}"))
    })
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedRustcUnit {
    crate_name: String,
    crate_types: Vec<String>,
    target: String,
    opt_level: String,
    codegen_units: String,
    remap_path_prefix: String,
    lto: String,
    link_args: String,
    source_dir: String,
}

/// Parse `Compiling fos-boot vX.Y.Z (/abs/path/to/crates/frame/fos-boot)` when present in cargo `-v` output.
fn parse_compiling_fos_boot_dir(line: &str) -> Option<String> {
    let rest = line.strip_prefix("Compiling fos-boot ")?;
    let start = rest.find('(')?;
    let end = rest.rfind(')')?;
    if end <= start + 1 {
        return None;
    }
    let dir = rest[start + 1..end].trim();
    if dir.starts_with('/') {
        Some(dir.trim_end_matches('/').to_string())
    } else {
        None
    }
}

fn normalize_abs_posix(raw: &str) -> Option<String> {
    if !raw.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

/// Derive the crate's absolute source folder from the `src/main.rs` / `src/lib.rs`
/// token together with `CARGO_MANIFEST_DIR`, `Compiling fos-boot (...)`, or `PWD`.
/// Returns `"not set"` when the log does not supply an absolute folder.
fn resolve_source_dir(
    source_file: Option<&str>,
    env_manifest_dir: Option<&str>,
    env_pwd: Option<&str>,
    compiling_dir: Option<&str>,
) -> Result<String, ReleaseError> {
    let strip_src_entry = |abs_file: &str| -> Option<String> {
        let norm = normalize_abs_posix(abs_file)?;
        if let Some(base) = norm
            .strip_suffix("/src/main.rs")
            .or_else(|| norm.strip_suffix("/src/lib.rs"))
        {
            return Some(if base.is_empty() {
                "/".to_string()
            } else {
                base.to_string()
            });
        }
        let parent = norm.rsplit_once('/').map(|(p, _)| p)?;
        if let Some(grand) = parent.strip_suffix("/src") {
            return Some(if grand.is_empty() {
                "/".to_string()
            } else {
                grand.to_string()
            });
        }
        Some(if parent.is_empty() {
            "/".to_string()
        } else {
            parent.to_string()
        })
    };

    let env_manifest = match env_manifest_dir {
        Some(raw) => Some(normalize_abs_posix(raw).ok_or_else(|| {
            ReleaseError::InvalidBuildLog(format!(
                "invalid CARGO_MANIFEST_DIR `{raw}` in --build-log"
            ))
        })?),
        None => None,
    };
    let comp_manifest = match compiling_dir {
        Some(raw) => Some(normalize_abs_posix(raw).ok_or_else(|| {
            ReleaseError::InvalidBuildLog(format!(
                "invalid `Compiling fos-boot` directory `{raw}` in --build-log"
            ))
        })?),
        None => None,
    };
    if let (Some(em), Some(cm)) = (&env_manifest, &comp_manifest)
        && em != cm
    {
        return Err(ReleaseError::InvalidBuildLog(format!(
            "conflicting fos_boot source folder in --build-log: CARGO_MANIFEST_DIR={em} vs Compiling={cm}"
        )));
    }
    let manifest = env_manifest.or(comp_manifest);

    let from_file = match source_file {
        Some(sf) if sf.starts_with('/') => strip_src_entry(sf),
        Some(sf) => {
            if let Some(ref m) = manifest {
                if sf == "src/main.rs" || sf == "src/lib.rs" {
                    Some(m.clone())
                } else if let Some(pwd) = env_pwd.and_then(normalize_abs_posix) {
                    strip_src_entry(&format!("{pwd}/{sf}"))
                } else {
                    // Cargo with `--manifest-path crates/frame/fos-boot/Cargo.toml` passes
                    // `crates/frame/fos-boot/src/main.rs` alongside `Compiling fos-boot (/abs/.../crates/frame/fos-boot)`.
                    let suffix = sf
                        .strip_suffix("/src/main.rs")
                        .or_else(|| sf.strip_suffix("/src/lib.rs"));
                    if suffix.is_some_and(|s| m.ends_with(&format!("/{s}"))) {
                        Some(m.clone())
                    } else {
                        strip_src_entry(&format!("{m}/{sf}"))
                    }
                }
            } else if let Some(pwd) = env_pwd.and_then(normalize_abs_posix) {
                strip_src_entry(&format!("{pwd}/{sf}"))
            } else {
                None
            }
        }
        None => manifest.clone(),
    };

    if let (Some(sf_dir), Some(m_dir)) = (&from_file, &manifest)
        && sf_dir != m_dir
    {
        return Err(ReleaseError::InvalidBuildLog(format!(
            "conflicting fos_boot source folder in --build-log: {sf_dir} vs {m_dir}"
        )));
    }
    Ok(from_file.unwrap_or_else(|| NOT_SET.to_string()))
}

/// Parse `cargo build -v` output and extract compiler settings directly from the
/// `rustc` command lines for `fos_boot`. Missing settings are recorded literally
/// as `"not set"` — never filled with assumed compiler defaults.
pub fn parse_cargo_build_log(
    log_bytes: &[u8],
    expected_arch: Arch,
) -> Result<CompilerSettings, ReleaseError> {
    let text = std::str::from_utf8(log_bytes)
        .map_err(|e| ReleaseError::InvalidBuildLog(format!("non-UTF-8 log: {e}")))?;
    let build_log_sha256 = sha256(log_bytes);
    let expected_target = expected_arch.uefi_target();

    let mut rustc_lines_total = 0usize;
    let mut fos_boot_units: Vec<ParsedRustcUnit> = Vec::new();
    let mut compiling_fos_boot_dir: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(dir) = parse_compiling_fos_boot_dir(line) {
            let norm = normalize_abs_posix(&dir).ok_or_else(|| {
                ReleaseError::InvalidBuildLog(format!(
                    "invalid `Compiling fos-boot` directory `{dir}` in --build-log"
                ))
            })?;
            if let Some(prev) = compiling_fos_boot_dir.as_deref()
                && prev != norm
            {
                return Err(ReleaseError::InvalidBuildLog(format!(
                    "conflicting `Compiling fos-boot` directories in --build-log: {prev} vs {norm}"
                )));
            }
            compiling_fos_boot_dir = Some(norm);
            continue;
        }
        let Some(rest) = line.strip_prefix("Running `") else {
            continue;
        };
        let Some(cmd_str) = rest.strip_suffix('`') else {
            continue;
        };
        let tokens = tokenize_command(cmd_str)?;
        let Some((arg_start, env_manifest_dir, env_pwd)) = find_rustc_args_start(&tokens) else {
            continue;
        };
        rustc_lines_total += 1;
        let unit = parse_rustc_args(
            &tokens[arg_start..],
            env_manifest_dir.as_deref(),
            env_pwd.as_deref(),
            compiling_fos_boot_dir.as_deref(),
        )?;
        if unit.crate_name == "fos_boot" {
            fos_boot_units.push(unit);
        }
    }

    if rustc_lines_total == 0 {
        return Err(ReleaseError::BuildLogDidNotRun(
            "contains no `Running `rustc ...`` lines".into(),
        ));
    }
    if fos_boot_units.is_empty() {
        return Err(ReleaseError::BuildLogDidNotRun(
            "contains no `rustc` line for crate `fos_boot`".into(),
        ));
    }

    for unit in &fos_boot_units {
        if unit.target != expected_target {
            return Err(ReleaseError::BuildLogTargetMismatch {
                expected: expected_target.to_string(),
                observed: unit.target.clone(),
            });
        }
    }

    // Prefer `--crate-type bin` (the linked EFI binary), or a unit with no explicit
    // `--crate-type`. Refuse a log that only built the library without the EFI binary.
    let bin_units: Vec<&ParsedRustcUnit> = fos_boot_units
        .iter()
        .filter(|u| u.crate_types.is_empty() || u.crate_types.iter().any(|t| t == "bin"))
        .collect();
    if bin_units.is_empty() {
        return Err(ReleaseError::BuildLogDidNotRun(
            "contains only library `fos_boot` rustc lines and no binary EFI invocation".into(),
        ));
    }
    let chosen = bin_units[0];
    for other in &bin_units[1..] {
        if *other != chosen {
            return Err(ReleaseError::InvalidBuildLog(
                "conflicting `fos_boot` binary rustc lines in --build-log".into(),
            ));
        }
    }
    // If `fos_boot` library lines also appear, ensure their non-link settings do not contradict
    // the binary line (Cargo passes `-C lto` and `-C link-arg` only to the final binary link).
    for unit in &fos_boot_units {
        if unit.opt_level != chosen.opt_level
            || unit.codegen_units != chosen.codegen_units
            || unit.remap_path_prefix != chosen.remap_path_prefix
            || unit.source_dir != chosen.source_dir
        {
            return Err(ReleaseError::InvalidBuildLog(
                "inconsistent `fos_boot` lib/bin compiler settings in --build-log".into(),
            ));
        }
    }

    Ok(CompilerSettings {
        build_log_sha256,
        crate_name: chosen.crate_name.clone(),
        rustc_lines_total,
        fos_boot_rustc_lines: fos_boot_units.len(),
        target: chosen.target.clone(),
        opt_level: chosen.opt_level.clone(),
        codegen_units: chosen.codegen_units.clone(),
        remap_path_prefix: chosen.remap_path_prefix.clone(),
        lto: chosen.lto.clone(),
        link_args: chosen.link_args.clone(),
        source_dir: chosen.source_dir.clone(),
    })
}

fn tokenize_command(cmd: &str) -> Result<Vec<String>, ReleaseError> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_token {
                    out.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for sc in chars.by_ref() {
                    if sc == '\'' {
                        closed = true;
                        break;
                    }
                    cur.push(sc);
                }
                if !closed {
                    return Err(ReleaseError::InvalidBuildLog(
                        "unterminated single quote in Running command".into(),
                    ));
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(dc) = chars.next() {
                    if dc == '"' {
                        closed = true;
                        break;
                    }
                    if dc == '\\'
                        && let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`')
                    {
                        cur.push(chars.next().unwrap_or(dc));
                        continue;
                    }
                    cur.push(dc);
                }
                if !closed {
                    return Err(ReleaseError::InvalidBuildLog(
                        "unterminated double quote in Running command".into(),
                    ));
                }
            }
            '\\' => {
                in_token = true;
                if let Some(esc) = chars.next() {
                    cur.push(esc);
                } else {
                    cur.push('\\');
                }
            }
            other => {
                in_token = true;
                cur.push(other);
            }
        }
    }
    if in_token {
        out.push(cur);
    }
    Ok(out)
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((name, _)) = tok.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}

fn is_rustc_binary(tok: &str) -> bool {
    let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
    base == "rustc" || base == "rustc.exe"
}

fn find_rustc_args_start(tokens: &[String]) -> Option<(usize, Option<String>, Option<String>)> {
    let mut idx = 0usize;
    let mut manifest_dir = None;
    let mut pwd = None;
    while idx < tokens.len() && is_env_assignment(&tokens[idx]) {
        if let Some((k, v)) = tokens[idx].split_once('=') {
            if k == "CARGO_MANIFEST_DIR" && !v.is_empty() {
                manifest_dir = Some(v.to_string());
            } else if k == "PWD" && !v.is_empty() {
                pwd = Some(v.to_string());
            }
        }
        idx += 1;
    }
    if idx >= tokens.len() {
        return None;
    }
    if is_rustc_binary(&tokens[idx]) {
        return Some((idx + 1, manifest_dir, pwd));
    }
    // Permit a single rustc-wrapper (e.g. `sccache /path/to/rustc ...`).
    if idx + 1 < tokens.len() && is_rustc_binary(&tokens[idx + 1]) {
        return Some((idx + 2, manifest_dir, pwd));
    }
    None
}

fn set_crate_name(slot: &mut Option<String>, val: &str) -> Result<(), ReleaseError> {
    if val.is_empty() {
        return Err(ReleaseError::InvalidBuildLog(
            "empty --crate-name value".into(),
        ));
    }
    if let Some(prev) = slot.as_deref()
        && prev != val
    {
        return Err(ReleaseError::InvalidBuildLog(format!(
            "conflicting --crate-name flags on one rustc line: {prev} vs {val}"
        )));
    }
    *slot = Some(val.to_string());
    Ok(())
}

fn parse_rustc_args(
    args: &[String],
    env_manifest_dir: Option<&str>,
    env_pwd: Option<&str>,
    compiling_dir: Option<&str>,
) -> Result<ParsedRustcUnit, ReleaseError> {
    let mut crate_name: Option<String> = None;
    let mut crate_types: Vec<String> = Vec::new();
    let mut target: Option<String> = None;
    let mut opt_level: Option<String> = None;
    let mut codegen_units: Option<String> = None;
    let mut lto: Option<String> = None;
    let mut remaps: Vec<String> = Vec::new();
    let mut link_args: Vec<String> = Vec::new();
    let mut source_file: Option<String> = None;

    let mut apply_codegen = |kv: &str| -> Result<(), ReleaseError> {
        if let Some(val) = kv.strip_prefix("codegen-units=") {
            if val.is_empty() {
                return Err(ReleaseError::InvalidBuildLog(
                    "empty codegen-units value".into(),
                ));
            }
            codegen_units = Some(val.to_string());
        } else if let Some(val) = kv.strip_prefix("opt-level=") {
            if val.is_empty() {
                return Err(ReleaseError::InvalidBuildLog(
                    "empty opt-level value".into(),
                ));
            }
            opt_level = Some(val.to_string());
        } else if kv == "lto" {
            lto = Some("true".to_string());
        } else if let Some(val) = kv.strip_prefix("lto=") {
            if val.is_empty() {
                return Err(ReleaseError::InvalidBuildLog("empty lto value".into()));
            }
            lto = Some(val.to_string());
        } else if let Some(val) = kv.strip_prefix("link-arg=") {
            if val.is_empty() {
                return Err(ReleaseError::InvalidBuildLog("empty link-arg value".into()));
            }
            link_args.push(val.to_string());
        } else if let Some(vals) = kv.strip_prefix("link-args=") {
            let parts: Vec<&str> = vals.split_whitespace().collect();
            if parts.is_empty() {
                return Err(ReleaseError::InvalidBuildLog(
                    "empty link-args value".into(),
                ));
            }
            for part in parts {
                link_args.push(part.to_string());
            }
        }
        Ok(())
    };

    let takes_separate_value = |flag: &str| {
        matches!(
            flag,
            "--edition"
                | "--error-format"
                | "--json"
                | "--emit"
                | "--check-cfg"
                | "--cfg"
                | "--out-dir"
                | "--extern"
                | "--cap-lints"
                | "--sysroot"
                | "-L"
                | "-l"
                | "-o"
                | "-A"
                | "-W"
                | "-D"
                | "-F"
                | "-Z"
        )
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--test" {
            return Err(ReleaseError::InvalidBuildLog(
                "refused --test rustc invocation as release EFI build".into(),
            ));
        }
        if arg == "--crate-name" {
            if i + 1 >= args.len() {
                return Err(ReleaseError::InvalidBuildLog(
                    "missing value after --crate-name".into(),
                ));
            }
            set_crate_name(&mut crate_name, &args[i + 1])?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--crate-name=") {
            set_crate_name(&mut crate_name, val)?;
            i += 1;
        } else if arg == "--crate-type" {
            if i + 1 >= args.len() {
                return Err(ReleaseError::InvalidBuildLog(
                    "missing value after --crate-type".into(),
                ));
            }
            for part in args[i + 1].split(',') {
                if !part.is_empty() {
                    crate_types.push(part.to_string());
                }
            }
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--crate-type=") {
            for part in val.split(',') {
                if !part.is_empty() {
                    crate_types.push(part.to_string());
                }
            }
            i += 1;
        } else if arg == "--target" {
            if i + 1 >= args.len() {
                return Err(ReleaseError::InvalidBuildLog(
                    "missing value after --target".into(),
                ));
            }
            let next = args[i + 1].clone();
            if let Some(prev) = &target
                && prev != &next
            {
                return Err(ReleaseError::InvalidBuildLog(format!(
                    "conflicting --target flags on one rustc line: {prev} vs {next}"
                )));
            }
            target = Some(next);
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--target=") {
            if let Some(prev) = &target
                && prev != val
            {
                return Err(ReleaseError::InvalidBuildLog(format!(
                    "conflicting --target flags on one rustc line: {prev} vs {val}"
                )));
            }
            target = Some(val.to_string());
            i += 1;
        } else if arg == "-C" || arg == "--codegen" {
            if i + 1 >= args.len() {
                return Err(ReleaseError::InvalidBuildLog(format!(
                    "missing value after {arg}"
                )));
            }
            apply_codegen(&args[i + 1])?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("-C") {
            apply_codegen(val)?;
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--codegen=") {
            apply_codegen(val)?;
            i += 1;
        } else if arg == "--remap-path-prefix" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(ReleaseError::InvalidBuildLog(
                    "missing or empty --remap-path-prefix value".into(),
                ));
            }
            remaps.push(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--remap-path-prefix=") {
            if val.is_empty() {
                return Err(ReleaseError::InvalidBuildLog(
                    "empty --remap-path-prefix value".into(),
                ));
            }
            remaps.push(val.to_string());
            i += 1;
        } else if takes_separate_value(arg) && i + 1 < args.len() {
            i += 2;
        } else if !arg.starts_with('-') && arg.ends_with(".rs") && source_file.is_none() {
            source_file = Some(arg.to_string());
            i += 1;
        } else {
            i += 1;
        }
    }

    let crate_name = crate_name.unwrap_or_default();
    let source_dir = if crate_name == "fos_boot" {
        resolve_source_dir(
            source_file.as_deref(),
            env_manifest_dir,
            env_pwd,
            compiling_dir,
        )?
    } else {
        NOT_SET.to_string()
    };

    Ok(ParsedRustcUnit {
        crate_name,
        crate_types,
        target: target.unwrap_or_else(|| NOT_SET.to_string()),
        opt_level: opt_level.unwrap_or_else(|| NOT_SET.to_string()),
        codegen_units: codegen_units.unwrap_or_else(|| NOT_SET.to_string()),
        remap_path_prefix: if remaps.is_empty() {
            NOT_SET.to_string()
        } else {
            remaps.join("; ")
        },
        lto: lto.unwrap_or_else(|| NOT_SET.to_string()),
        link_args: if link_args.is_empty() {
            NOT_SET.to_string()
        } else {
            link_args.join("; ")
        },
        source_dir,
    })
}

/// Validate every release input before assembling or writing anything, assemble
/// the image with `fos-boot.efi` formatted onto `ESP-A` and `ESP-B`, verify
/// read-back of the EFI bytes from the finished image, and build the release record.
pub fn build_release_bundle(
    inputs: ReleaseBuildInputs,
) -> Result<ReleaseBuildOutput, ReleaseError> {
    // 1. Refuse public fixture seed and G0 fixture test key.
    if ct_eq(&inputs.signing_seed, &DEFAULT_CHANNEL_SEED) {
        return Err(ReleaseError::FixtureSeedRejected(
            "public DEFAULT_CHANNEL_SEED is forbidden in release mode",
        ));
    }
    let pub_key = public_key_from_seed(&inputs.signing_seed);
    if ct_eq(&pub_key, &G0_FIXTURE_TEST_PUBLIC_KEY) {
        return Err(ReleaseError::FixtureSeedRejected(
            "G0 fixture test key is forbidden in release mode",
        ));
    }

    // 2. Check every pinned digest BEFORE assembling or writing anything.
    let lock_sha = sha256(&inputs.lock_bytes);
    if !ct_eq(&lock_sha, &inputs.expected_lock) {
        return Err(ReleaseError::DigestMismatch {
            input: "--lock",
            expected: inputs.expected_lock,
            observed: lock_sha,
        });
    }
    let Some(source_lock_sha) = inputs.source.constellation_lock_sha256 else {
        return Err(ReleaseError::SourceLockMissing(
            inputs.source.root_dir.clone(),
        ));
    };
    if !ct_eq(&lock_sha, &source_lock_sha) {
        return Err(ReleaseError::SourceLockMismatch {
            source_dir: inputs.source.root_dir.clone(),
            expected: source_lock_sha,
            observed: lock_sha,
        });
    }

    let efi_sha = sha256(&inputs.efi_bytes);
    if !ct_eq(&efi_sha, &inputs.expected_efi) {
        return Err(ReleaseError::DigestMismatch {
            input: "--efi",
            expected: inputs.expected_efi,
            observed: efi_sha,
        });
    }
    if is_slot_placeholder_elf(&inputs.efi_bytes) {
        return Err(ReleaseError::PlaceholderRefused("--efi"));
    }
    validate_efi_pe32_plus(&inputs.efi_bytes, inputs.arch).map_err(ReleaseError::InvalidEfi)?;

    let init_sha = sha256(&inputs.init_bytes);
    if !ct_eq(&init_sha, &inputs.expected_init) {
        return Err(ReleaseError::DigestMismatch {
            input: "--init",
            expected: inputs.expected_init,
            observed: init_sha,
        });
    }
    if is_slot_placeholder_elf(&inputs.init_bytes) {
        return Err(ReleaseError::PlaceholderRefused("--init"));
    }
    validate_init_elf_for_arch(&inputs.init_bytes, inputs.arch).map_err(|e| {
        ReleaseError::InvalidInit {
            input: "--init",
            detail: e.to_string(),
        }
    })?;

    let (service_elf, service_sha) = match inputs.service {
        Some((svc_bytes, expected_svc)) => {
            let obs = sha256(&svc_bytes);
            if !ct_eq(&obs, &expected_svc) {
                return Err(ReleaseError::DigestMismatch {
                    input: "--service",
                    expected: expected_svc,
                    observed: obs,
                });
            }
            if is_slot_placeholder_elf(&svc_bytes) {
                return Err(ReleaseError::PlaceholderRefused("--service"));
            }
            validate_init_elf_for_arch(&svc_bytes, inputs.arch).map_err(|e| {
                ReleaseError::InvalidInit {
                    input: "--service",
                    detail: e.to_string(),
                }
            })?;
            (Some(svc_bytes), Some(obs))
        }
        None => (None, None),
    };

    // 3. Re-check compiler-settings target and bind the build log's source folder to `--source`.
    if inputs.compiler_settings.target != inputs.arch.uefi_target() {
        return Err(ReleaseError::BuildLogTargetMismatch {
            expected: inputs.arch.uefi_target().to_string(),
            observed: inputs.compiler_settings.target,
        });
    }
    let expected_boot_dir =
        resolve_comparable_path(&Path::new(&inputs.source.root_dir).join("crates/frame/fos-boot"))?;
    if inputs.compiler_settings.source_dir == NOT_SET {
        return Err(ReleaseError::BuildLogDidNotRun(format!(
            "has no source folder (observed \"{NOT_SET}\", expected {expected_boot_dir}); cannot tie build log to --source"
        )));
    }
    let observed_boot_dir =
        resolve_comparable_path(Path::new(&inputs.compiler_settings.source_dir))?;
    if observed_boot_dir != expected_boot_dir {
        return Err(ReleaseError::BuildLogSourceMismatch {
            expected: expected_boot_dir,
            observed: observed_boot_dir,
        });
    }

    // 4. Assemble release image with EFI formatted onto ESP-A & ESP-B + in-memory readback.
    let spec = ImageBuildSpec {
        arch: inputs.arch,
        init_elf: Some(inputs.init_bytes),
        service_elf,
        program: None,
        limits: inputs.limits,
        version: inputs.version,
        build_id: inputs.build_id,
        slot_generation: inputs.slot_generation,
        rollback_counter: inputs.rollback_counter,
        security_release: inputs.security_release,
        constellation_lock_sha256: lock_sha,
        format_table_sha256: sha256(b"FOS-FORMAT-TABLE-V1:witness=1,ext4=1,journal=1"),
        signing_seed: inputs.signing_seed,
        journal_key: inputs.journal_key,
        disk_guid: inputs.disk_guid,
    };

    let built = build_release_image(&spec, &inputs.efi_bytes, efi_sha)
        .map_err(|e| ReleaseError::BuildVerifyFailed(e.to_string()))?;

    // 5. Run full independent candidate verification over the finished image bytes.
    let verified = verify_candidate_image(
        &built.image_bytes,
        inputs.arch,
        Some(built.layout_identity),
        &[built.public_key],
        spec.rollback_counter,
        &spec.journal_key,
    )
    .map_err(|e| ReleaseError::BuildVerifyFailed(e.to_string()))?;

    if verified.release_efi_sha256 != Some(efi_sha)
        || verified.init.map(|i| i.sha256) != Some(init_sha)
        || verified.service.map(|s| s.sha256) != service_sha
    {
        return Err(ReleaseError::ReadbackMismatch(
            "verified candidate digests disagree with pinned inputs".into(),
        ));
    }

    let esp_a_sha256 = built
        .esp_a_sha256
        .ok_or_else(|| ReleaseError::ReadbackMismatch("missing ESP-A digest".into()))?;
    let esp_b_sha256 = built
        .esp_b_sha256
        .ok_or_else(|| ReleaseError::ReadbackMismatch("missing ESP-B digest".into()))?;

    let record = ReleaseRecord {
        arch: inputs.arch,
        image_bytes_len: built.image_bytes.len(),
        release_public_key: built.public_key,
        image_sha256: built.image_sha256,
        layout_identity: built.layout_identity,
        payload_sha256: built.payload_sha256,
        sidecar_sha256: built.sidecar_sha256,
        envelope_sha256: built.envelope_sha256,
        bootfs_root_blake3: built.bootfs_root_blake3,
        constellation_lock_sha256: lock_sha,
        kernel_efi_sha256: efi_sha,
        kernel_efi_bytes: inputs.efi_bytes.len(),
        esp_a_sha256,
        esp_b_sha256,
        slot_elf_sha256: built.slot_elf_sha256,
        init_sha256: init_sha,
        service_sha256: service_sha,
        source: inputs.source,
        compiler_settings: inputs.compiler_settings,
    };

    Ok(ReleaseBuildOutput { built, record })
}

/// Re-read the finished image bytes (e.g. from disk after writing) and confirm
/// both `ESP-A` and `ESP-B` hold the exact expected EFI kernel bytes.
pub fn verify_written_release_image_readback(
    disk_bytes: &[u8],
    arch: Arch,
    expected_efi_sha256: [u8; 32],
    expected_image_sha256: [u8; 32],
) -> Result<(), ReleaseError> {
    if !ct_eq(&sha256(disk_bytes), &expected_image_sha256) {
        return Err(ReleaseError::ReadbackMismatch(
            "written disk image SHA-256 differs from assembled bytes".into(),
        ));
    }
    let gpt = validate_gpt_image(disk_bytes)
        .map_err(|e| ReleaseError::ReadbackMismatch(e.to_string()))?;
    for part_name in ["ESP-A", "ESP-B"] {
        let part = gpt.partition(part_name).ok_or_else(|| {
            ReleaseError::ReadbackMismatch(format!("missing partition {part_name} on readback"))
        })?;
        let slice = &disk_bytes[part.byte_offset()..part.byte_offset() + part.byte_len()];
        let extracted =
            read_release_esp_loader(slice, part.first_lba as u32, arch.efi_boot_filename_83())
                .ok_or_else(|| {
                    ReleaseError::ReadbackMismatch(format!(
                        "could not parse {} loader on readback",
                        part_name
                    ))
                })?;
        let observed = sha256(extracted);
        if !ct_eq(&observed, &expected_efi_sha256) {
            return Err(ReleaseError::ReadbackMismatch(format!(
                "{part_name} loader SHA-256 {} != expected {}",
                hex_encode(&observed),
                hex_encode(&expected_efi_sha256)
            )));
        }
    }
    Ok(())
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

impl ReleaseRecord {
    pub fn to_canonical_json(&self) -> String {
        let svc = match self.service_sha256 {
            Some(d) => format!("\"{}\"", hex_encode(&d)),
            None => "null".to_string(),
        };
        let cs = &self.compiler_settings;
        format!(
            concat!(
                "{{\"schema\":1,\"status\":\"passed\",\"command\":\"build\",\"mode\":\"release\",",
                "\"arch\":\"{}\",\"target\":\"{}\",\"bytes\":{},",
                "\"release_public_key\":\"{}\",\"slot_journal_key\":\"public_image_key\",",
                "\"image_sha256\":\"{}\",",
                "\"layout_identity\":\"{}\",\"payload_sha256\":\"{}\",",
                "\"sidecar_sha256\":\"{}\",\"envelope_sha256\":\"{}\",",
                "\"bootfs_root_blake3\":\"{}\",\"constellation_lock_sha256\":\"{}\",",
                "\"kernel\":{{\"role\":\"efi_kernel\",\"esp_path\":\"{}\",\"sha256\":\"{}\",",
                "\"bytes\":{},\"esp_a_sha256\":\"{}\",\"esp_b_sha256\":\"{}\",\"readback_verified\":true}},",
                "\"slot_elf\":{{\"sha256\":\"{}\",\"executed\":false,\"status\":\"placeholder_not_started\",",
                "\"note\":\"unexecuted slot-framing ELF64 required by slot parser; fos-boot never stages or starts it\"}},",
                "\"init_sha256\":\"{}\",\"service_sha256\":{},",
                "\"source\":{{\"commit\":\"{}\",\"tree\":\"{}\",\"dirty\":false}},",
                "\"compiler_settings\":{{\"source\":\"cargo_build_verbose_rustc\",",
                "\"build_log_sha256\":\"{}\",\"crate_name\":\"{}\",",
                "\"rustc_lines_total\":{},\"fos_boot_rustc_lines\":{},",
                "\"target\":\"{}\",\"opt_level\":\"{}\",\"codegen_units\":\"{}\",",
                "\"remap_path_prefix\":\"{}\",\"lto\":\"{}\",\"link_args\":\"{}\",\"source_dir\":\"{}\"}}}}"
            ),
            self.arch.as_str(),
            self.arch.uefi_target(),
            self.image_bytes_len,
            hex_encode(&self.release_public_key),
            hex_encode(&self.image_sha256),
            hex_encode(&self.layout_identity),
            hex_encode(&self.payload_sha256),
            hex_encode(&self.sidecar_sha256),
            hex_encode(&self.envelope_sha256),
            hex_encode(&self.bootfs_root_blake3),
            hex_encode(&self.constellation_lock_sha256),
            self.arch.efi_boot_path(),
            hex_encode(&self.kernel_efi_sha256),
            self.kernel_efi_bytes,
            hex_encode(&self.esp_a_sha256),
            hex_encode(&self.esp_b_sha256),
            hex_encode(&self.slot_elf_sha256),
            hex_encode(&self.init_sha256),
            svc,
            json_escape(&self.source.commit),
            json_escape(&self.source.tree),
            hex_encode(&cs.build_log_sha256),
            json_escape(&cs.crate_name),
            cs.rustc_lines_total,
            cs.fos_boot_rustc_lines,
            json_escape(&cs.target),
            json_escape(&cs.opt_level),
            json_escape(&cs.codegen_units),
            json_escape(&cs.remap_path_prefix),
            json_escape(&cs.lto),
            json_escape(&cs.link_args),
            json_escape(&cs.source_dir),
        )
    }
}
