//! Deterministic `bootfs` archive encoder and strict parser (`§21.5`, `STO.02`/`REL.01`).
//!
//! Entries are sorted strictly by UTF-8 path with zero timestamps so identical
//! inputs always produce byte-for-byte identical archives.

use fos_kernel_crypto::blake3;
use fos_kernel_crypto::sha256::sha256;

pub const BOOTFS_MAGIC: [u8; 8] = *b"FOSBFS01";
pub const BOOTFS_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootfsEntry {
    pub path: String,
    pub mode: u32,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootfsError {
    InvalidPath(String),
    DuplicatePath(String),
    UnsortedPath { prev: String, current: String },
    Truncated,
    BadMagic,
    UnsupportedVersion(u32),
    TrailingBytes(usize),
    InvalidUtf8,
}

impl std::fmt::Display for BootfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath(p) => write!(f, "invalid bootfs path: {p}"),
            Self::DuplicatePath(p) => write!(f, "duplicate bootfs path: {p}"),
            Self::UnsortedPath { prev, current } => {
                write!(f, "unsorted bootfs path {current} after {prev}")
            }
            Self::Truncated => write!(f, "truncated bootfs archive"),
            Self::BadMagic => write!(f, "invalid bootfs magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported bootfs version {v}"),
            Self::TrailingBytes(n) => write!(f, "bootfs archive has {n} trailing bytes"),
            Self::InvalidUtf8 => write!(f, "invalid utf-8 in bootfs path"),
        }
    }
}

fn validate_path(path: &str) -> Result<(), BootfsError> {
    if path.is_empty()
        || path.len() > 255
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\0')
        || path.contains("//")
    {
        return Err(BootfsError::InvalidPath(path.to_string()));
    }
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(BootfsError::InvalidPath(path.to_string()));
        }
    }
    Ok(())
}

/// Deterministically encode `entries` sorted by path with zero timestamps.
pub fn encode_bootfs(entries: &[BootfsEntry]) -> Result<Vec<u8>, BootfsError> {
    let mut sorted: Vec<&BootfsEntry> = entries.iter().collect();
    for entry in &sorted {
        validate_path(&entry.path)?;
    }
    sorted.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    for pair in sorted.windows(2) {
        if pair[0].path == pair[1].path {
            return Err(BootfsError::DuplicatePath(pair[0].path.clone()));
        }
    }

    let mut out = Vec::new();
    out.extend_from_slice(&BOOTFS_MAGIC);
    out.extend_from_slice(&BOOTFS_VERSION.to_le_bytes());
    out.extend_from_slice(&(sorted.len() as u32).to_le_bytes());

    for entry in sorted {
        let pbytes = entry.path.as_bytes();
        out.extend_from_slice(&(pbytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&entry.mode.to_le_bytes());
        out.extend_from_slice(&(entry.bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(pbytes);
        out.extend_from_slice(&entry.bytes);
    }
    Ok(out)
}

/// Strictly decode and verify canonical sorted order and exact length of a bootfs archive.
pub fn decode_bootfs(raw: &[u8]) -> Result<Vec<BootfsEntry>, BootfsError> {
    if raw.len() < 16 {
        return Err(BootfsError::Truncated);
    }
    if raw[..8] != BOOTFS_MAGIC {
        return Err(BootfsError::BadMagic);
    }
    let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if version != BOOTFS_VERSION {
        return Err(BootfsError::UnsupportedVersion(version));
    }
    let count = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    let mut pos = 16usize;
    let mut entries = Vec::with_capacity(count.min(1024));
    let mut prev_path: Option<String> = None;

    for _ in 0..count {
        if pos + 10 > raw.len() {
            return Err(BootfsError::Truncated);
        }
        let path_len = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
        let mode = u32::from_le_bytes([raw[pos + 2], raw[pos + 3], raw[pos + 4], raw[pos + 5]]);
        let data_len = u32::from_le_bytes([raw[pos + 6], raw[pos + 7], raw[pos + 8], raw[pos + 9]])
            as usize;
        pos += 10;

        let end_path = pos.checked_add(path_len).ok_or(BootfsError::Truncated)?;
        let end_data = end_path.checked_add(data_len).ok_or(BootfsError::Truncated)?;
        if end_data > raw.len() {
            return Err(BootfsError::Truncated);
        }

        let path = std::str::from_utf8(&raw[pos..end_path])
            .map_err(|_| BootfsError::InvalidUtf8)?
            .to_string();
        validate_path(&path)?;
        if let Some(ref prev) = prev_path {
            if prev == &path {
                return Err(BootfsError::DuplicatePath(path));
            }
            if prev.as_bytes() > path.as_bytes() {
                return Err(BootfsError::UnsortedPath {
                    prev: prev.clone(),
                    current: path,
                });
            }
        }
        let bytes = raw[end_path..end_data].to_vec();
        prev_path = Some(path.clone());
        entries.push(BootfsEntry { path, mode, bytes });
        pos = end_data;
    }

    if pos != raw.len() {
        return Err(BootfsError::TrailingBytes(raw.len() - pos));
    }
    Ok(entries)
}

pub fn bootfs_digests(archive: &[u8]) -> ([u8; 32], [u8; 32]) {
    (sha256(archive), blake3::hash(archive))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Standard §21.5 early bootfs content set for a FrankenOS guest image.
pub fn default_bootfs_entries(
    arch_name: &str,
    version: &str,
    constellation_lock_sha256: &[u8; 32],
    trust_root_pubkey: &[u8; 32],
) -> Vec<BootfsEntry> {
    let lock_hex = hex_encode(constellation_lock_sha256);
    let pk_hex = hex_encode(trust_root_pubkey);
    let os_release = format!(
        "NAME=FrankenOS\nID=frankenos\nVERSION={version}\nARCH={arch_name}\nCONSTELLATION_LOCK_SHA256={lock_hex}\n"
    );
    let mut entries = vec![
        BootfsEntry {
            path: "etc/os-release".to_string(),
            mode: 0o444,
            bytes: os_release.into_bytes(),
        },
        BootfsEntry {
            path: "boot/constellation.lock.sha256".to_string(),
            mode: 0o444,
            bytes: format!("{lock_hex}\n").into_bytes(),
        },
        BootfsEntry {
            path: "boot/trust-roots.bin".to_string(),
            mode: 0o444,
            bytes: format!("role=channel-release-ed25519\npubkey={pk_hex}\n").into_bytes(),
        },
    ];
    for svc in ["init", "devd", "blockd", "witnessd", "secretd", "ffsd"] {
        entries.push(BootfsEntry {
            path: format!("boot/manifests/{svc}.toml"),
            mode: 0o444,
            bytes: format!("service = \"{svc}\"\narch = \"{arch_name}\"\nsealed = true\n")
                .into_bytes(),
        });
    }
    entries
}
