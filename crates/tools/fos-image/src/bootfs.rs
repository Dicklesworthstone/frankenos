//! Deterministic `bootfs` archive encoder and strict parser (`§21.5`, `STO.02`/`REL.01`).
//!
//! Entries are sorted strictly by UTF-8 path with zero timestamps so identical
//! inputs always produce byte-for-byte identical archives.

use core::net::Ipv4Addr;

use fos_kernel_crypto::blake3;
use fos_kernel_crypto::sha256::sha256;

pub const BOOTFS_MAGIC: [u8; 8] = *b"FOSBFS01";
pub const BOOTFS_VERSION: u32 = 1;
const HEADER: usize = 64;
const RECORD: usize = 60;
const PAGE: usize = 4096;
const HASH: usize = 32;
/// The guest's Warden keeps no more places than these (`MAX_DECLARED_SINKS`).
pub const MAX_NET_SINKS: usize = 8;
pub const INIT_PATH: &str = "sbin/init";
/// The console service whose client the sealed init is (`fos-nfxov`).
pub const SERVICE_PATH: &str = "sbin/consoled";
pub const SERVICE_MANIFEST_PATH: &str = "boot/manifests/consoled.toml";
// The default archive occupies ten pages. The gap before the sidecar
// holds fifteen, including the length fields and validation kernel.
pub const MAX_INIT_BYTES: usize = 4 * PAGE;
pub const PROGRAM_PATH: &str = "etc/program";

/// The Linux program on the data volume that a slot runs instead of its own
/// `/sbin/init` (`fos-a5chj`). The volume is unsigned, so the slot seals the
/// digest its file must have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramPin {
    path: String,
    pub sha256: [u8; HASH],
    args: Vec<String>,
}

impl ProgramPin {
    /// `path` is relative to the volume's root, as the guest's ext4 reader
    /// takes it: up to four plain names, 64 bytes in all. `args` follow the
    /// path in the program's `argv`: up to eight, of printable ASCII, whose
    /// sealed lines take at most 256 bytes.
    pub fn new(path: &str, sha256: [u8; HASH], args: &[String]) -> Result<Self, BootfsError> {
        let plain = |name: &str| {
            !matches!(name, "" | "." | "..")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        if path.len() > 64 || path.split('/').count() > 4 || !path.split('/').all(plain) {
            return Err(BootfsError::InvalidPath(path.into()));
        }
        let sealed: usize = args.iter().map(|arg| arg.len() + "arg=\n".len()).sum();
        let printable = |arg: &String| arg.bytes().all(|b| matches!(b, b' '..=b'~'));
        if args.len() > 8 || sealed > 256 || !args.iter().all(printable) {
            return Err(BootfsError::InvalidArguments);
        }
        Ok(Self {
            path: path.into(),
            sha256,
            args: args.to_vec(),
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn args(&self) -> &[String] {
        &self.args
    }

    pub(crate) fn entry(&self) -> BootfsEntry {
        let digest = hex_encode(&self.sha256);
        let mut text = format!("path={}\nsha256={digest}\n", self.path);
        for arg in &self.args {
            text.push_str(&format!("arg={arg}\n"));
        }
        BootfsEntry {
            path: PROGRAM_PATH.into(),
            mode: 0o444,
            bytes: text.into_bytes(),
        }
    }

    /// The pin this entry holds, if it is exactly what [`Self::entry`] writes.
    pub(crate) fn from_entry(entry: &BootfsEntry) -> Option<Self> {
        let text = std::str::from_utf8(&entry.bytes).ok()?;
        let (path, rest) = text.strip_prefix("path=")?.split_once("\nsha256=")?;
        let (digits, lines) = rest.split_once('\n')?;
        let mut sha256 = [0; HASH];
        for (i, byte) in sha256.iter_mut().enumerate() {
            *byte = u8::from_str_radix(digits.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        let args = lines
            .lines()
            .map(|line| line.strip_prefix("arg=").map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        let pin = Self::new(path, sha256, &args).ok()?;
        (pin.entry() == *entry).then_some(pin)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootfsEntry {
    pub path: String,
    pub mode: u32,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootfsError {
    InvalidPath(String),
    InvalidArguments,
    InvalidLimit,
    DuplicatePath(String),
    UnsortedPath { prev: String, current: String },
    Truncated,
    BadMagic,
    UnsupportedVersion(u32),
    TrailingBytes(usize),
    InvalidUtf8,
    InvalidMode,
    InvalidLayout,
    DigestMismatch,
    TooLarge,
}

impl std::fmt::Display for BootfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath(p) => write!(f, "invalid bootfs path: {p}"),
            Self::InvalidArguments => {
                write!(f, "program arguments too long, too many or not ASCII")
            }
            Self::InvalidLimit => write!(
                f,
                "a net sink is ip:port or :port, each named once and at most {MAX_NET_SINKS} of them"
            ),
            Self::DuplicatePath(p) => write!(f, "duplicate bootfs path: {p}"),
            Self::UnsortedPath { prev, current } => {
                write!(f, "unsorted bootfs path {current} after {prev}")
            }
            Self::Truncated => write!(f, "truncated bootfs archive"),
            Self::BadMagic => write!(f, "invalid bootfs magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported bootfs version {v}"),
            Self::TrailingBytes(n) => write!(f, "bootfs archive has {n} trailing bytes"),
            Self::InvalidUtf8 => write!(f, "invalid utf-8 in bootfs path"),
            Self::InvalidMode => write!(f, "unsupported sealed bootfs mode"),
            Self::InvalidLayout => write!(f, "invalid bootfs layout or padding"),
            Self::DigestMismatch => write!(f, "bootfs page or file hash mismatch"),
            Self::TooLarge => write!(f, "bootfs exceeds archive size limits"),
        }
    }
}

fn validate_path(path: &str) -> Result<(), BootfsError> {
    if path.is_empty()
        || path.len() >= 255 // Include the leading slash on disk.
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

// A sealed object has one rights mask. Never widen class-specific modes.
fn sealed_mode(mode: u32) -> Result<u16, BootfsError> {
    match mode {
        0o444 => Ok(1),
        0o111 => Ok(2),
        0o555 => Ok(3),
        _ => Err(BootfsError::InvalidMode),
    }
}

fn file_hash(hashes: &[u8]) -> [u8; HASH] {
    match hashes.try_into() {
        Ok(single) => single,
        Err(_) => blake3::hash(hashes),
    }
}

/// Bind both the exact input bytes and the padded STO.02 object. The latter
/// alone cannot distinguish files differing only in trailing zeroes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitArtifact {
    pub byte_len: usize,
    pub sha256: [u8; HASH],
    pub artifact_digest: [u8; HASH],
}

impl InitArtifact {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BootfsError> {
        if bytes.len() > MAX_INIT_BYTES {
            return Err(BootfsError::TooLarge);
        }
        let mut hashes = Vec::with_capacity(bytes.len().div_ceil(PAGE) * HASH);
        for chunk in bytes.chunks(PAGE) {
            let mut page = [0; PAGE];
            page[..chunk.len()].copy_from_slice(chunk);
            hashes.extend_from_slice(&blake3::hash(&page));
        }
        Ok(Self {
            byte_len: bytes.len(),
            sha256: sha256(bytes),
            artifact_digest: file_hash(&hashes),
        })
    }
}

pub(crate) fn init_manifest(arch: &str, init: Option<InitArtifact>) -> BootfsEntry {
    manifest("init", "boot/manifests/init.toml", INIT_PATH, arch, init)
}

/// The descriptor of [`SERVICE_PATH`], which is never without its executable.
pub(crate) fn service_manifest(arch: &str, service: InitArtifact) -> BootfsEntry {
    manifest(
        "consoled",
        SERVICE_MANIFEST_PATH,
        SERVICE_PATH,
        arch,
        Some(service),
    )
}

fn manifest(
    service: &str,
    path: &str,
    elf_path: &str,
    arch: &str,
    elf: Option<InitArtifact>,
) -> BootfsEntry {
    let mut text = format!("service = \"{service}\"\narch = \"{arch}\"\nsealed = true\n");
    if let Some(elf) = elf {
        text.push_str(&format!(
            "path = \"/{elf_path}\"\nsize = {}\nsha256 = \"{}\"\nartifact_digest = \"{}\"\n",
            elf.byte_len,
            hex_encode(&elf.sha256),
            hex_encode(&elf.artifact_digest),
        ));
    }
    BootfsEntry {
        path: path.into(),
        mode: 0o444,
        bytes: text.into_bytes(),
    }
}

/// The sealed service and its descriptor.
pub(crate) fn service_entries(arch: &str, elf: &[u8]) -> Result<[BootfsEntry; 2], BootfsError> {
    Ok([
        service_manifest(arch, InitArtifact::from_bytes(elf)?),
        BootfsEntry {
            path: SERVICE_PATH.into(),
            mode: 0o555,
            bytes: elf.to_vec(),
        },
    ])
}

/// Encode the STO.02 table, flat page hash list and aligned, zero-padded bodies.
pub fn encode_bootfs(entries: &[BootfsEntry]) -> Result<Vec<u8>, BootfsError> {
    let count = u32::try_from(entries.len()).map_err(|_| BootfsError::TooLarge)?;
    let mut sorted: Vec<&BootfsEntry> = entries.iter().collect();
    let mut hash_offset = HEADER;
    let mut pages = 0usize;
    for entry in &sorted {
        validate_path(&entry.path)?;
        sealed_mode(entry.mode)?;
        hash_offset = hash_offset
            .checked_add(RECORD + 1 + entry.path.len())
            .ok_or(BootfsError::TooLarge)?;
        pages = pages
            .checked_add(entry.bytes.len().div_ceil(PAGE))
            .ok_or(BootfsError::TooLarge)?;
    }
    sorted.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    for pair in sorted.windows(2) {
        if pair[0].path == pair[1].path {
            return Err(BootfsError::DuplicatePath(pair[0].path.clone()));
        }
    }

    u32::try_from(pages).map_err(|_| BootfsError::TooLarge)?;
    let body_offset = pages
        .checked_mul(HASH)
        .and_then(|n| hash_offset.checked_add(n))
        .and_then(|n| n.checked_next_multiple_of(PAGE))
        .ok_or(BootfsError::TooLarge)?;
    let total = pages
        .checked_mul(PAGE)
        .and_then(|n| body_offset.checked_add(n))
        .ok_or(BootfsError::TooLarge)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| BootfsError::TooLarge)?;
    out.extend_from_slice(&BOOTFS_MAGIC);
    out.extend_from_slice(&BOOTFS_VERSION.to_le_bytes());
    out.extend_from_slice(&(PAGE as u32).to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(HEADER as u32).to_le_bytes());
    out.extend_from_slice(&(hash_offset as u64).to_le_bytes());
    out.extend_from_slice(&(body_offset as u64).to_le_bytes());
    out.extend_from_slice(&(total as u64).to_le_bytes());
    out.resize(total, 0);

    let (metadata, bodies) = out.split_at_mut(body_offset);
    let (table, hashes) = metadata.split_at_mut(hash_offset);
    let mut cursor = HEADER;
    let mut index = 0usize;
    for entry in sorted {
        let path_len = 1 + entry.path.len();
        let count = entry.bytes.len().div_ceil(PAGE);
        let end = index + count;
        let body = &mut bodies[index * PAGE..end * PAGE];
        body[..entry.bytes.len()].copy_from_slice(&entry.bytes);
        let list = &mut hashes[index * HASH..end * HASH];
        for (dst, page) in list
            .as_chunks_mut::<HASH>()
            .0
            .iter_mut()
            .zip(body.as_chunks::<PAGE>().0)
        {
            *dst = blake3::hash(page);
        }
        let record = &mut table[cursor..cursor + RECORD + path_len];
        let offset = body_offset + index * PAGE;
        record[..2].copy_from_slice(&(path_len as u16).to_le_bytes());
        record[2..4].copy_from_slice(&sealed_mode(entry.mode)?.to_le_bytes());
        record[4..8].copy_from_slice(&(index as u32).to_le_bytes());
        record[8..12].copy_from_slice(&(count as u32).to_le_bytes());
        record[12..20].copy_from_slice(&(offset as u64).to_le_bytes());
        record[20..28].copy_from_slice(&(entry.bytes.len() as u64).to_le_bytes());
        record[28..RECORD].copy_from_slice(&file_hash(list));
        record[RECORD] = b'/';
        record[RECORD + 1..].copy_from_slice(entry.path.as_bytes());
        cursor += record.len();
        index = end;
    }
    Ok(out)
}

fn size(bytes: &[u8]) -> Result<usize, BootfsError> {
    let n = u64::from_le_bytes(bytes.try_into().map_err(|_| BootfsError::Truncated)?);
    usize::try_from(n).map_err(|_| BootfsError::TooLarge)
}

/// Compute the STO.02 commitment from a freshly built or validated archive.
pub(crate) fn metadata_root(raw: &[u8]) -> Result<[u8; HASH], BootfsError> {
    let end = size(raw.get(32..40).ok_or(BootfsError::Truncated)?)?;
    Ok(blake3::hash(raw.get(..end).ok_or(BootfsError::Truncated)?))
}

/// Check even the pages whose verification Nucleus may defer until first fault.
pub fn decode_bootfs(raw: &[u8]) -> Result<Vec<BootfsEntry>, BootfsError> {
    if raw.len() < HEADER {
        return Err(BootfsError::Truncated);
    }
    if raw[..8] != BOOTFS_MAGIC {
        return Err(BootfsError::BadMagic);
    }
    let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if version != BOOTFS_VERSION {
        return Err(BootfsError::UnsupportedVersion(version));
    }
    let count = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) as usize;
    let hash_offset = size(&raw[24..32])?;
    let body_offset = size(&raw[32..40])?;
    let total = size(&raw[40..48])?;
    if total < raw.len() {
        return Err(BootfsError::TrailingBytes(raw.len() - total));
    }
    if total > raw.len() {
        return Err(BootfsError::Truncated);
    }
    if raw[12..16] != (PAGE as u32).to_le_bytes()
        || raw[20..24] != (HEADER as u32).to_le_bytes()
        || raw[48..HEADER] != [0; 16]
        || !(HEADER..=body_offset).contains(&hash_offset)
        || body_offset > total
        || !body_offset.is_multiple_of(PAGE)
        || count > (hash_offset - HEADER) / RECORD
    {
        return Err(BootfsError::InvalidLayout);
    }
    let mut table = &raw[HEADER..hash_offset];
    let mut hashes = &raw[hash_offset..body_offset];
    let mut bodies = &raw[body_offset..];
    let mut entries: Vec<BootfsEntry> = Vec::with_capacity(count.min(1024));

    for _ in 0..count {
        let (r, rest) = table
            .split_first_chunk::<RECORD>()
            .ok_or(BootfsError::Truncated)?;
        let path_len = u16::from_le_bytes([r[0], r[1]]) as usize;
        let mode = match u16::from_le_bytes([r[2], r[3]]) {
            1 => 0o444,
            2 => 0o111,
            3 => 0o555,
            _ => return Err(BootfsError::InvalidMode),
        };
        let first = u32::from_le_bytes([r[4], r[5], r[6], r[7]]) as usize;
        let pages = u32::from_le_bytes([r[8], r[9], r[10], r[11]]) as usize;
        let len = size(&r[20..28])?;
        if first != (total - body_offset - bodies.len()) / PAGE
            || pages != len.div_ceil(PAGE)
            || size(&r[12..20])? != total - bodies.len()
            || pages > bodies.len() / PAGE
            || pages > hashes.len() / HASH
        {
            return Err(BootfsError::InvalidLayout);
        }

        let (name, remaining) = rest
            .split_at_checked(path_len)
            .ok_or(BootfsError::Truncated)?;
        table = remaining;
        let path = std::str::from_utf8(name)
            .map_err(|_| BootfsError::InvalidUtf8)?
            .strip_prefix('/')
            .ok_or(BootfsError::InvalidLayout)?;
        validate_path(path)?;
        if let Some(prev) = entries.last() {
            if prev.path == path {
                return Err(BootfsError::DuplicatePath(path.into()));
            }
            if prev.path.as_str() > path {
                return Err(BootfsError::UnsortedPath {
                    prev: prev.path.clone(),
                    current: path.into(),
                });
            }
        }
        let (list, remaining) = hashes.split_at(pages * HASH);
        hashes = remaining;
        let (body, remaining) = bodies.split_at(pages * PAGE);
        bodies = remaining;
        if body[len..].iter().any(|&b| b != 0) {
            return Err(BootfsError::InvalidLayout);
        }
        if file_hash(list) != r[28..RECORD]
            || body
                .as_chunks::<PAGE>()
                .0
                .iter()
                .zip(list.as_chunks::<HASH>().0)
                .any(|(page, digest)| blake3::hash(page) != *digest)
        {
            return Err(BootfsError::DigestMismatch);
        }
        entries.push(BootfsEntry {
            path: path.into(),
            mode,
            bytes: body[..len].to_vec(),
        });
    }

    if !table.is_empty()
        || !bodies.is_empty()
        || hashes.len() >= PAGE
        || hashes.iter().any(|&b| b != 0)
    {
        return Err(BootfsError::InvalidLayout);
    }
    Ok(entries)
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

/// What a slot lets its programs do (`SEC.03`, `docs/spec/security.md`). The guest's Warden
/// reads the lines from the sealed `etc/os-release`, so the release key signs them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotLimits {
    /// Where programs may send: `10.0.2.2:443`, or `:8080` for whoever connects to that port of
    /// the program. A place that is not here gets nothing, and by default no place is.
    pub net_sinks: Vec<String>,
    /// How many connections and datagrams to all of these places together. Without a number the
    /// guest has its own.
    pub net_uses: Option<u64>,
    /// How many changes to files a program may make. Counted changes are R2, so each needs an
    /// intent that survives a crash. Without a number they are R1 and not counted.
    pub fs_uses: Option<u64>,
}

impl SlotLimits {
    /// The lines for `etc/os-release`. With a place that it cannot read, or one too many, the
    /// guest takes none of them, so both are refused here.
    fn lines(&self) -> Result<String, BootfsError> {
        if self.net_sinks.len() > MAX_NET_SINKS {
            return Err(BootfsError::InvalidLimit);
        }
        for (at, sink) in self.net_sinks.iter().enumerate() {
            let (host, port) = sink.rsplit_once(':').ok_or(BootfsError::InvalidLimit)?;
            let port: u16 = port.parse().map_err(|_| BootfsError::InvalidLimit)?;
            if !host.is_empty() && host.parse::<Ipv4Addr>().is_err() {
                return Err(BootfsError::InvalidLimit);
            }
            // Spelled in one way only: no sign, no zero in front, no place twice.
            let again = self.net_sinks[..at].contains(sink);
            if port == 0 || again || format!("{host}:{port}") != *sink {
                return Err(BootfsError::InvalidLimit);
            }
        }
        let mut lines = String::new();
        if !self.net_sinks.is_empty() {
            lines += &format!("FOS_WARDEN_NET_SINKS={}\n", self.net_sinks.join(","));
        }
        if let Some(uses) = self.net_uses {
            lines += &format!("FOS_WARDEN_NET_USES={uses}\n");
        }
        if let Some(uses) = self.fs_uses {
            lines += &format!("FOS_WARDEN_FS_USES={uses}\n");
        }
        Ok(lines)
    }
}

/// Standard §21.5 early bootfs content set for a FrankenOS guest image.
pub fn default_bootfs_entries(
    arch_name: &str,
    version: &str,
    constellation_lock_sha256: &[u8; 32],
    trust_root_pubkey: &[u8; 32],
    init_elf: Option<&[u8]>,
    limits: &SlotLimits,
) -> Result<Vec<BootfsEntry>, BootfsError> {
    if arch_name.is_empty()
        || !arch_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || version.is_empty()
        || !version.bytes().all(|b| matches!(b, b' '..=b'~'))
    {
        return Err(BootfsError::InvalidArguments);
    }
    let limits = limits.lines()?;
    let lock_hex = hex_encode(constellation_lock_sha256);
    let pk_hex = hex_encode(trust_root_pubkey);
    let os_release = format!(
        "NAME=FrankenOS\nID=frankenos\nVERSION={version}\nARCH={arch_name}\nCONSTELLATION_LOCK_SHA256={lock_hex}\n{limits}"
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
    let init = init_elf.map(InitArtifact::from_bytes).transpose()?;
    entries.push(init_manifest(arch_name, init));
    if let Some(bytes) = init_elf {
        entries.push(BootfsEntry {
            path: INIT_PATH.into(),
            mode: 0o555,
            bytes: bytes.to_vec(),
        });
    }
    for svc in ["devd", "blockd", "witnessd", "secretd", "ffsd"] {
        entries.push(BootfsEntry {
            path: format!("boot/manifests/{svc}.toml"),
            mode: 0o444,
            bytes: format!("service = \"{svc}\"\narch = \"{arch_name}\"\nsealed = true\n")
                .into_bytes(),
        });
    }
    Ok(entries)
}
