//! Digest-pinned, uncompressed OCI layers. Paths remain data throughout.
use super::{
    Depot, DepotError, ObjectKind, PutReceipt, validate_digest, validate_domain, validate_token,
};
use DepotError::InvalidLayer;
use fos_kernel_crypto::sha256::{ct_eq, sha256};
use std::collections::{BTreeMap, BTreeSet};

const INDEX: &[u8] = b"FOS-OCI-LAYERS-V1\0";
const BLOCK: usize = 512;
const MAX_LAYERS: usize = 64;
pub const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 16_384;

pub struct Layer<'a> {
    pub sha256: [u8; 32],
    pub archive: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Content {
    Directory,
    File(Vec<u8>),
    Symlink(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub content: Content,
}

#[derive(Default)]
pub struct Image {
    pub entries: BTreeMap<String, Entry>,
    pub aliases: BTreeMap<[u8; 32], String>,
}

fn field(bytes: &[u8]) -> Result<&str, DepotError> {
    let end = bytes.iter().position(|&v| v == 0).unwrap_or(bytes.len());
    if bytes[end..].iter().any(|&v| v != 0) {
        return Err(InvalidLayer("nonzero field padding"));
    }
    std::str::from_utf8(&bytes[..end]).map_err(|_| InvalidLayer("non-UTF8 field"))
}

fn octal(bytes: &[u8]) -> Result<u64, DepotError> {
    let value = std::str::from_utf8(bytes)
        .map_err(|_| InvalidLayer("non-octal number"))?
        .trim_start_matches(' ')
        .trim_end_matches([' ', '\0']);
    if !value.bytes().all(|v| matches!(v, b'0'..=b'7')) {
        return Err(InvalidLayer("non-octal number"));
    }
    u64::from_str_radix(value, 8).map_err(|_| InvalidLayer("invalid number"))
}

fn canonical(path: &str) -> Result<(), DepotError> {
    if path.chars().any(char::is_control)
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| matches!(part, "" | "." | "..") || part.len() > 255)
    {
        return Err(InvalidLayer("unsafe path"));
    }
    Ok(())
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

#[derive(Default)]
struct Changes {
    entries: BTreeMap<String, Entry>,
    removed: BTreeSet<String>,
    opaque: BTreeSet<String>,
}

impl Changes {
    fn parse(mut data: &[u8], remaining: &mut usize) -> Result<Self, DepotError> {
        if !data.len().is_multiple_of(BLOCK) {
            return Err(InvalidLayer("partial block"));
        }
        let mut changes = Self::default();
        let mut seen = BTreeSet::new();
        while let Some((header, rest)) = data.split_first_chunk::<BLOCK>() {
            if header.iter().all(|&v| v == 0) {
                if rest.len() < BLOCK || rest.iter().any(|&v| v != 0) {
                    return Err(InvalidLayer("missing end block or trailing data"));
                }
                return Ok(changes);
            }
            *remaining = remaining
                .checked_sub(1)
                .ok_or(InvalidLayer("entry limit"))?;
            if &header[257..263] != b"ustar\0" || &header[263..265] != b"00" {
                return Err(InvalidLayer("not USTAR"));
            }
            let sum = header
                .iter()
                .enumerate()
                .map(|(i, &v)| u64::from(if (148..156).contains(&i) { b' ' } else { v }))
                .sum::<u64>();
            if octal(&header[148..156])? != sum {
                return Err(InvalidLayer("header checksum"));
            }
            let len = usize::try_from(octal(&header[124..136])?)
                .map_err(|_| InvalidLayer("file size"))?;
            let bytes = rest.get(..len).ok_or(InvalidLayer("truncated body"))?;
            // len is now bounded by the admitted archive size.
            let padded = len.next_multiple_of(BLOCK);
            if rest[len..padded].iter().any(|&v| v != 0) {
                return Err(InvalidLayer("nonzero body padding"));
            }
            data = &rest[padded..];
            let name = field(&header[..100])?;
            if name.is_empty() {
                return Err(InvalidLayer("empty name"));
            }
            let prefix = field(&header[345..500])?;
            let full = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let path = full.strip_prefix("./").unwrap_or(&full);
            let kind = header[156];
            let path = if kind == b'5' {
                path.strip_suffix('/').unwrap_or(path)
            } else {
                path
            };
            canonical(path)?;
            if !seen.insert(path.to_owned()) {
                return Err(InvalidLayer("duplicate member"));
            }
            let dir = parent(path);
            if dir.split('/').any(|p| p.starts_with(".wh.")) {
                return Err(InvalidLayer("reserved ancestor"));
            }
            let link = field(&header[157..257])?;
            if !link.is_empty() && kind != b'2' {
                return Err(InvalidLayer("unexpected link target"));
            }
            let mode = octal(&header[100..108])?;
            if mode > 0o7777 {
                return Err(InvalidLayer("invalid mode"));
            }
            let uid = u32::try_from(octal(&header[108..116])?).map_err(|_| InvalidLayer("uid"))?;
            let gid = u32::try_from(octal(&header[116..124])?).map_err(|_| InvalidLayer("gid"))?;
            let mtime = octal(&header[136..148])?;
            let basename = path.rsplit('/').next().ok_or(InvalidLayer("empty name"))?;
            if let Some(target) = basename.strip_prefix(".wh.") {
                if !matches!(kind, 0 | b'0') || len != 0 {
                    return Err(InvalidLayer("invalid whiteout"));
                }
                if target == ".wh..opq" {
                    changes.opaque.insert(dir.to_owned());
                } else {
                    canonical(target)?;
                    if target.starts_with(".wh.") {
                        return Err(InvalidLayer("reserved whiteout"));
                    }
                    changes.removed.insert(if dir.is_empty() {
                        target.to_owned()
                    } else {
                        format!("{dir}/{target}")
                    });
                }
                continue;
            }
            let content = match kind {
                b'0' | 0 => Content::File(bytes.to_vec()),
                b'5' if len == 0 => Content::Directory,
                b'2' if len == 0 => {
                    canonical(link)?;
                    Content::Symlink(link.to_owned())
                }
                _ => return Err(InvalidLayer("unsupported member")),
            };
            changes.entries.insert(
                path.to_owned(),
                Entry {
                    mode: mode as u32,
                    uid,
                    gid,
                    mtime,
                    content,
                },
            );
        }
        Err(InvalidLayer("unterminated archive"))
    }

    fn apply(self, lower: &mut BTreeMap<String, Entry>) -> Result<(), DepotError> {
        // Only inherited entries are candidates for masking. An upper
        // non-directory also hides all descendants of a lower directory.
        lower.retain(|path, _| {
            let mut p = path.as_str();
            while !p.is_empty() {
                if self.removed.contains(p)
                    || self.opaque.contains(parent(p))
                    || self
                        .entries
                        .get(p)
                        .is_some_and(|e| e.content != Content::Directory)
                {
                    return false;
                }
                p = parent(p);
            }
            true
        });
        let is_dir = |tree: &BTreeMap<String, Entry>, p: &str| {
            p.is_empty() || tree.get(p).is_some_and(|e| e.content == Content::Directory)
        };
        // Bytewise sort places each explicit parent before its children.
        for (path, entry) in self.entries {
            if !is_dir(lower, parent(&path)) {
                return Err(InvalidLayer("missing or non-directory parent"));
            }
            lower.insert(path, entry);
        }
        if self.opaque.iter().any(|p| !is_dir(lower, p))
            || self.removed.iter().any(|p| !is_dir(lower, parent(p)))
        {
            return Err(InvalidLayer("invalid whiteout parent"));
        }
        Ok(())
    }
}

struct Import {
    bytes: usize,
    entries: usize,
    image: Image,
}

impl Import {
    fn new(count: usize) -> Result<Self, DepotError> {
        if !(1..=MAX_LAYERS).contains(&count) {
            return Err(InvalidLayer("layer count"));
        }
        Ok(Self {
            bytes: MAX_ARCHIVE_BYTES,
            entries: MAX_ENTRIES,
            image: Image::default(),
        })
    }

    fn layer(&mut self, bytes: &[u8], expected: &[u8]) -> Result<(), DepotError> {
        self.bytes = self
            .bytes
            .checked_sub(bytes.len())
            .ok_or(InvalidLayer("archive limit"))?;
        if !ct_eq(&sha256(bytes), expected) {
            return Err(InvalidLayer("layer SHA-256"));
        }
        Changes::parse(bytes, &mut self.entries)?.apply(&mut self.image.entries)
    }
}

impl Depot {
    /// Prepare one publishable index. No layer becomes a named root by itself.
    pub fn import_oci_layers(
        &mut self,
        domain: &str,
        layers: &[Layer<'_>],
        tx: &str,
        owner: &str,
    ) -> Result<PutReceipt, DepotError> {
        self.require_writable()?;
        validate_domain(domain)?;
        validate_token("tx_id", tx)?;
        validate_token("owner", owner)?;
        let mut import = Import::new(layers.len())?;
        let mut index = INDEX.to_vec();
        for layer in layers {
            import.layer(layer.archive, &layer.sha256)?;
            index.extend_from_slice(&layer.sha256);
        }
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_write()?;
        let mut holds = Vec::new();
        let offer = (|| {
            let mut children = Vec::new();
            for layer in layers {
                let blob =
                    self.put_locked(domain, ObjectKind::Blob, layer.archive, &[], tx, owner)?;
                holds.push(blob.pub_id);
                children.push(blob.digest);
            }
            self.put_locked(domain, ObjectKind::OciImage, &index, &children, tx, owner)
        })();
        self.release_intermediate_holds_locked(holds, offer)
    }

    /// Rebuild the authorized layer view from a durable root, including after restart.
    pub fn open_oci(&mut self, domain: &str, root_name: &str) -> Result<Image, DepotError> {
        self.require_consistent_logs()?;
        validate_domain(domain)?;
        validate_token("root_name", root_name)?;
        let _lock = self.backing.lock_store()?;
        self.require_current_journals_for_read()?;
        let root = self
            .roots
            .get(&(domain.to_string(), root_name.to_string()))
            .ok_or_else(|| DepotError::NotFound(root_name.into()))?;
        let id = root.digest.clone();
        validate_digest(&id)?;
        let meta = self
            .objects
            .get(&(domain.to_string(), id.clone()))
            .filter(|m| m.kind == ObjectKind::OciImage)
            .ok_or(DepotError::InvalidManifest)?;
        if meta.quarantined {
            return Err(DepotError::ManifestUnreachable(id));
        }
        let mut import = Import::new(meta.children.len())?;
        let expected_index_len = INDEX
            .len()
            .checked_add(meta.children.len().saturating_mul(32))
            .ok_or(DepotError::InvalidManifest)?;
        if meta.byte_len != expected_index_len {
            return Err(DepotError::InvalidManifest);
        }
        let children = meta.children.clone();
        let (_, index) = self.verify_one(domain, &id)?;
        let hashes = index
            .strip_prefix(INDEX)
            .filter(|s| s.len() == 32 * children.len())
            .ok_or(DepotError::InvalidManifest)?;
        for (child, expected) in children.into_iter().zip(hashes.as_chunks::<32>().0) {
            let meta = self
                .objects
                .get(&(domain.to_string(), child.clone()))
                .filter(|m| m.kind == ObjectKind::Blob && m.children.is_empty())
                .ok_or(DepotError::InvalidManifest)?;
            if meta.quarantined {
                if let Some(parent_meta) = self.objects.get_mut(&(domain.to_string(), id)) {
                    parent_meta.quarantined = true;
                }
                return Err(DepotError::ManifestUnreachable(child));
            }
            if meta.byte_len > import.bytes {
                return Err(InvalidLayer("archive limit"));
            }
            let (_, bytes) = match self.verify_one(domain, &child) {
                Ok(pair) => pair,
                Err(err) => {
                    if !matches!(err, DepotError::IoError(_))
                        && let Some(parent_meta) = self.objects.get_mut(&(domain.to_string(), id))
                    {
                        parent_meta.quarantined = true;
                    }
                    return Err(err);
                }
            };
            import.layer(&bytes, expected)?;
            import.image.aliases.insert(*expected, child);
        }
        Ok(import.image)
    }
}
