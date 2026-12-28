//! An ext4 image with a journal, served by FrankenFS `ffs-core` (`STO.05`, `fos-by1f`).
//!
//! Every change goes through the library's publication boundary (`UCR-37`). [`FfsCoreVolume::prepare`]
//! stages it where no reader sees it, [`FfsCoreVolume::publish`] or [`FfsCoreVolume::abort`] is
//! its one verdict, and [`FfsCoreVolume::sync`] makes what was published survive a crash. On the
//! hosted plane there is no kernel to give the verdict, so whoever holds the [`Prepared`] does.
#![forbid(unsafe_code)]

use crate::device::FfsdError;
use crate::ext4_fs::{
    EXT4_FEATURE_COMPAT_HAS_JOURNAL, EXT4_MAGIC, EXT4_SB_OFFSET, EntryKind, Ext4DirEntry,
    Ext4FsckReport, Ext4Stat, split_path,
};
use crate::recovery_binding::BackendEngine;
use crate::server::ServedVolume;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use ffs_block::{ByteDevice, FileByteDevice};
use ffs_core::publication::{
    CommittedDecision, FrozenPreparation, PUBLICATION_FILE, PublicationConfig, PublicationError,
    PublicationKey,
};
use ffs_core::{
    Ext4DataMode, Ext4JournalReplayMode, FileType, FsOps, InodeAttr, OpenFs, OpenOptions,
    RequestOp, RequestScope, SetAttrRequest,
};
use ffs_error::FfsError;
use ffs_types::{EXT4_EXTENTS_FL, InodeNumber};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

const ROOT: InodeNumber = InodeNumber(2);
const SEAL_DOMAIN: &str = "frankenos 2026-12-22 ffsd hosted publication seal v1";
/// How much of a file one library call moves.
const PART: usize = 1 << 20;

/// Whether an image has a journal, which decides who serves it.
pub fn has_journal(image: &Path) -> Result<bool, FfsdError> {
    let io = |e: std::io::Error| FfsdError::Io(format!("{}: {e}", image.display()));
    let mut sb = [0u8; 0x60];
    File::open(image)
        .and_then(|file| file.read_exact_at(&mut sb, EXT4_SB_OFFSET as u64))
        .map_err(io)?;
    let compat = u32::from_le_bytes([sb[0x5C], sb[0x5D], sb[0x5E], sb[0x5F]]);
    Ok(u16::from_le_bytes([sb[0x38], sb[0x39]]) == EXT4_MAGIC
        && compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL != 0)
}

/// One change to the namespace or to a file. Paths are absolute.
#[derive(Clone, Copy, Debug)]
pub enum Change<'a> {
    Mkdir {
        path: &'a str,
        /// Also make what is missing above it, and accept a directory that exists.
        parents: bool,
    },
    /// Create a file, or replace its content whole.
    Write {
        path: &'a str,
        data: &'a [u8],
    },
    Append {
        path: &'a str,
        data: &'a [u8],
    },
    Unlink {
        path: &'a str,
    },
    Rmdir {
        path: &'a str,
    },
    Rename {
        from: &'a str,
        to: &'a str,
    },
}

impl<'a> Change<'a> {
    fn path(&self) -> &'a str {
        match self {
            Self::Mkdir { path, .. }
            | Self::Write { path, .. }
            | Self::Append { path, .. }
            | Self::Unlink { path }
            | Self::Rmdir { path }
            | Self::Rename { from: path, .. } => path,
        }
    }
}

/// Changes that are staged together and wait for their verdict. It can be given once: both
/// [`FfsCoreVolume::publish`] and [`FfsCoreVolume::abort`] take this value.
#[derive(Debug)]
#[must_use = "until its verdict, a preparation keeps the blocks that it changes"]
pub struct Prepared {
    frozen: FrozenPreparation,
    /// The inode that each change made or wrote to.
    inodes: Vec<u32>,
}

pub struct FfsCoreVolume {
    fs: OpenFs,
    runtime: Runtime,
    label: String,
    blocks: u32,
    requests: u64,
    /// Why nothing is served any more.
    stopped: Option<String>,
}

impl FfsCoreVolume {
    /// Open an image file, and keep every other server away from it.
    pub fn open_file(image: &Path, mount_gen: u64) -> Result<Self, FfsdError> {
        let name = image.display().to_string();
        let file = FileByteDevice::open_regular_read_write(image).map_err(|e| refusal(&name, e))?;
        Self::open(Box::new(file), mount_gen)
    }

    /// Recover the journal, start this server's generation and finish what a crash left undone.
    ///
    /// A published change was durable before its client was told. So there are no records to
    /// replay here, which only a kernel that outlived the server would have.
    pub fn open(device: Box<dyn ByteDevice>, mount_gen: u64) -> Result<Self, FfsdError> {
        if mount_gen == 0 {
            return Err(FfsdError::StaleMountGeneration {
                expected: 1,
                observed: 0,
            });
        }
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .map_err(|e| FfsdError::Io(format!("runtime: {e}")))?;
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let options = OpenOptions {
            ext4_journal_replay_mode: Ext4JournalReplayMode::Apply,
            // The reclaim below goes through the journal. The one on opening would not.
            ext4_defer_orphan_recovery: true,
            ext4_data_mode: Some(Ext4DataMode::Journal),
            ..OpenOptions::default()
        };
        let opening = |e: FfsError| refusal("open", e);
        let mut fs = OpenFs::from_device(&cx, device, &options).map_err(opening)?;
        let sb = fs
            .ext4_superblock()
            .ok_or_else(|| FfsdError::CorruptSuperblock("not an ext4 filesystem".into()))?;
        let (lineage, label) = (sb.uuid, sb.volume_name.clone());
        let blocks = narrow("block count", sb.blocks_count)?;
        fs.enable_writes(&cx).map_err(opening)?;
        if !fs.attach_ext4_internal_jbd2_writer(&cx).map_err(opening)? {
            return Err(FfsdError::CorruptJournal(
                "the image has no journal of its own".into(),
            ));
        }
        let config = PublicationConfig {
            lineage,
            server_generation: mount_gen,
            seal_key: blake3::derive_key(SEAL_DOMAIN, &lineage),
        };
        fs.open_publications(&cx, config)
            .map_err(|e| refusal("open", e))?;
        fs.reclaim_deferred_ext4_orphans(&cx).map_err(opening)?;
        let mut volume = Self {
            fs,
            runtime,
            label,
            blocks,
            requests: 0,
            stopped: None,
        };
        volume.sync()?;
        Ok(volume)
    }

    /// A context for one request.
    pub fn request_cx(&self) -> Cx {
        self.runtime.request_cx_with_budget(Budget::INFINITE)
    }

    /// The log sequence number of the last published change, and of the last durable one.
    pub fn published_and_durable(&self) -> Result<(u64, u64), FfsdError> {
        let lsn = |e| refusal("watermark", e);
        Ok((
            self.fs.publication_watermark().map_err(lsn)?.lsn,
            self.fs.durable_publication_lsn().map_err(lsn)?,
        ))
    }

    /// The maximum regular-file size this volume allows (`blocks * 4096`).
    pub fn max_file_bytes(&self) -> u64 {
        u64::from(self.blocks) * (crate::device::BLOCK_SIZE as u64)
    }

    /// Stage a regular-file truncation to `len` bytes for one verdict.
    /// Refuses directories, missing files, reserved names, and lengths above `max_file_bytes()`.
    pub fn prepare_truncate(
        &mut self,
        cx: &Cx,
        path: &str,
        len: u64,
    ) -> Result<Prepared, FfsdError> {
        self.running()?;
        let limit = self.max_file_bytes();
        if len > limit {
            return Err(FfsdError::Io(format!(
                "{path}: truncate length {len} exceeds volume limit {limit}"
            )));
        }
        let mut scope = self
            .fs
            .begin_publication_scope(cx, RequestOp::Write)
            .map_err(|e| refusal(path, e))?;
        let ino = match self.stage_truncate(cx, scope.request(), path, len) {
            Ok(ino) => ino,
            Err(refused) => {
                self.fs
                    .abandon_publication_scope(cx, scope)
                    .map_err(|e| refusal(path, e))?;
                return Err(refused);
            }
        };
        self.requests += 1;
        let key = PublicationKey {
            request_id: self.requests,
            slot_generation: 1,
        };
        let frozen = self
            .fs
            .prepare_publication(cx, scope, key, &[])
            .map_err(|e| refusal(path, e))?;
        Ok(Prepared {
            frozen,
            inodes: vec![ino],
        })
    }

    /// Truncate an existing regular file to `len` bytes, publish it, and make it durable.
    pub fn truncate(&mut self, path: &str, len: u64) -> Result<u32, FfsdError> {
        let cx = self.request_cx();
        let prepared = self.prepare_truncate(&cx, path, len)?;
        let inodes = self.publish(prepared)?;
        self.sync()?;
        Ok(inodes[0])
    }

    /// Stage `changes`, in order, for one verdict. If one of them fails, none is staged.
    pub fn prepare(&mut self, cx: &Cx, changes: &[Change<'_>]) -> Result<Prepared, FfsdError> {
        self.running()?;
        let batch = changes.first().map_or("nothing", Change::path);
        let mut scope = self
            .fs
            .begin_publication_scope(cx, RequestOp::Write)
            .map_err(|e| refusal(batch, e))?;
        let mut inodes = Vec::with_capacity(changes.len());
        for change in changes {
            match self.stage(cx, scope.request(), change) {
                Ok(ino) => inodes.push(ino),
                Err(refused) => {
                    self.fs
                        .abandon_publication_scope(cx, scope)
                        .map_err(|e| refusal(change.path(), e))?;
                    return Err(refused);
                }
            }
        }
        self.requests += 1;
        let key = PublicationKey {
            request_id: self.requests,
            slot_generation: 1,
        };
        let frozen = self
            .fs
            .prepare_publication(cx, scope, key, &[])
            .map_err(|e| refusal(batch, e))?;
        Ok(Prepared { frozen, inodes })
    }

    /// The verdict that `prepared` happens. Readers see it when this returns. A crash can still
    /// undo it until [`Self::sync`]. Returns the inode of each change.
    pub fn publish(&mut self, prepared: Prepared) -> Result<Vec<u32>, FfsdError> {
        self.running()?;
        let cx = self.request_cx();
        let applied = self.fs.publication_watermark().and_then(|last| {
            let decision = CommittedDecision {
                key: prepared.frozen.key,
                lsn: last.lsn + 1,
                staging_digest: prepared.frozen.staging_digest,
            };
            self.fs.apply_publication(&cx, &decision)
        });
        match applied {
            Ok(_) => Ok(prepared.inodes),
            Err(e) => Err(self.stop(format!("a published change was not applied: {e}"))),
        }
    }

    /// The verdict that `prepared` never happened.
    pub fn abort(&mut self, prepared: Prepared) -> Result<(), FfsdError> {
        self.running()?;
        self.fs
            .discard_publication(prepared.frozen.key)
            .map_err(|e| refusal("abort", e))
    }

    fn running(&self) -> Result<(), FfsdError> {
        match &self.stopped {
            Some(why) => Err(FfsdError::Stopped(why.clone())),
            None => Ok(()),
        }
    }

    fn stop(&mut self, why: String) -> FfsdError {
        self.stopped = Some(why.clone());
        FfsdError::Stopped(why)
    }

    /// Prepare one change, publish it and make it durable.
    fn change(&mut self, change: Change<'_>) -> Result<u32, FfsdError> {
        let cx = self.request_cx();
        let prepared = self.prepare(&cx, &[change])?;
        let inodes = self.publish(prepared)?;
        self.sync()?;
        Ok(inodes[0])
    }

    fn stage_truncate(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        path: &str,
        len: u64,
    ) -> Result<u32, FfsdError> {
        let fs = &self.fs;
        let refused = |e: FfsError| refusal(path, e);
        let (dir, name) = place(path, |d, n| FsOps::lookup(fs, cx, scope, d, n))?;
        let file = match FsOps::lookup(fs, cx, scope, dir, name) {
            Ok(found) if found.kind == FileType::RegularFile => found,
            Ok(found) if found.kind == FileType::Directory => {
                return Err(refused(FfsError::IsDirectory));
            }
            Ok(_) => {
                return Err(FfsdError::Io(format!("`{path}` is not a regular file")));
            }
            Err(e) => return Err(refused(e)),
        };
        let req = SetAttrRequest {
            size: Some(len),
            ..SetAttrRequest::default()
        };
        FsOps::setattr(fs, cx, scope, file.ino, &req).map_err(refused)?;
        narrow("inode", file.ino.0)
    }

    fn stage(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        change: &Change<'_>,
    ) -> Result<u32, FfsdError> {
        let fs = &self.fs;
        let path = change.path();
        let refused = |e: FfsError| refusal(path, e);
        if let Change::Mkdir {
            parents: true,
            path,
        } = change
        {
            let mut dir = ROOT;
            for name in names(path)? {
                let name = OsStr::new(name);
                dir = match FsOps::lookup(fs, cx, scope, dir, name) {
                    Ok(found) if found.kind == FileType::Directory => found.ino,
                    Ok(_) => return Err(refused(FfsError::NotDirectory)),
                    Err(FfsError::NotFound(_)) => {
                        let made = FsOps::mkdir(fs, cx, scope, dir, name, 0o755, 0, 0);
                        made.map_err(refused)?.ino
                    }
                    Err(e) => return Err(refused(e)),
                };
            }
            return narrow("inode", dir.0);
        }
        let mut find = |path| place(path, |dir, name| FsOps::lookup(fs, cx, scope, dir, name));
        let (dir, name) = find(path)?;
        let ino = match change {
            Change::Rename { to, .. } => {
                let (to_dir, to_name) = find(to)?;
                FsOps::rename(fs, cx, scope, dir, name, to_dir, to_name).map_err(refused)?;
                FsOps::lookup(fs, cx, scope, to_dir, to_name)
                    .map_err(refused)?
                    .ino
            }
            Change::Mkdir { .. } => {
                FsOps::mkdir(fs, cx, scope, dir, name, 0o755, 0, 0)
                    .map_err(refused)?
                    .ino
            }
            Change::Unlink { .. } => {
                FsOps::unlink(fs, cx, scope, dir, name).map_err(refused)?;
                dir
            }
            Change::Rmdir { .. } => {
                FsOps::rmdir(fs, cx, scope, dir, name).map_err(refused)?;
                dir
            }
            Change::Write { data, .. } => {
                let file = file_to_write(fs, cx, scope, dir, name).map_err(refused)?;
                if file.size > 0 {
                    let empty = SetAttrRequest {
                        size: Some(0),
                        ..SetAttrRequest::default()
                    };
                    FsOps::setattr(fs, cx, scope, file.ino, &empty).map_err(refused)?;
                }
                write_at(fs, cx, scope, file.ino, 0, data).map_err(refused)?;
                file.ino
            }
            Change::Append { data, .. } => {
                let file = file_to_write(fs, cx, scope, dir, name).map_err(refused)?;
                write_at(fs, cx, scope, file.ino, file.size, data).map_err(refused)?;
                file.ino
            }
        };
        narrow("inode", ino.0)
    }

    fn find(&self, cx: &Cx, path: &str) -> Result<InodeAttr, FfsdError> {
        self.running()?;
        // The library answers for the root with inode 1, as FUSE wants it. On disk that is the
        // inode of the bad blocks, so the number that the path led to stays.
        walk(&names(path)?, |dir, name| self.fs.lookup(cx, dir, name))
            .and_then(|ino| {
                Ok(InodeAttr {
                    ino,
                    ..self.fs.getattr(cx, ino)?
                })
            })
            .map_err(|e| refusal(path, e))
    }

    fn entries(&self, cx: &Cx, dir: InodeNumber) -> Result<Vec<Ext4DirEntry>, FfsdError> {
        let mut entries = Vec::new();
        let mut offset = 0;
        loop {
            let page = self.fs.readdir(cx, dir, offset);
            let page = page.map_err(|e| refusal("readdir", e))?;
            let Some(last) = page.last() else { break };
            offset = last.offset;
            for entry in &page {
                let name = String::from_utf8(entry.name.clone())
                    .map_err(|_| FfsdError::Io(format!("a name in inode {dir} is not UTF-8")))?;
                let hidden = dir == ROOT && name == PUBLICATION_FILE;
                if !hidden && name != "." && name != ".." {
                    entries.push(Ext4DirEntry {
                        ino: narrow("inode", entry.ino.0)?,
                        kind: kind(entry.kind),
                        name,
                    });
                }
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }
}

impl ServedVolume for FfsCoreVolume {
    fn engine(&self) -> BackendEngine {
        BackendEngine::FfsCoreExt4
    }

    fn block_count(&self) -> u32 {
        self.blocks
    }

    fn stat(&self, path: &str) -> Result<Ext4Stat, FfsdError> {
        let cx = self.request_cx();
        let attr = self.find(&cx, path)?;
        let inode = self.fs.read_inode(&cx, attr.ino);
        let inode = inode.map_err(|e| refusal(path, e))?;
        let extents = if inode.flags & EXT4_EXTENTS_FL == 0 {
            0
        } else {
            let extents = self.fs.collect_extents(&cx, &inode);
            extents.map_err(|e| refusal(path, e))?.len()
        };
        Ok(Ext4Stat {
            ino: narrow("inode", attr.ino.0)?,
            kind: kind(attr.kind),
            mode: inode.mode,
            size: attr.size,
            links: inode.links_count,
            blocks_512: narrow("blocks", attr.blocks)?,
            extent_count: narrow("extents", extents)?,
        })
    }

    fn list_dir(&self, path: &str) -> Result<Vec<Ext4DirEntry>, FfsdError> {
        let cx = self.request_cx();
        let attr = self.find(&cx, path)?;
        if attr.kind != FileType::Directory {
            return Err(refusal(path, FfsError::NotDirectory));
        }
        self.entries(&cx, attr.ino)
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, FfsdError> {
        let cx = self.request_cx();
        let attr = self.find(&cx, path)?;
        if attr.kind != FileType::RegularFile {
            return Err(FfsdError::Io(format!("`{path}` is not a regular file")));
        }
        let size: usize = narrow("size", attr.size)?;
        let mut data = Vec::new();
        while data.len() < size {
            let want: u32 = narrow("part", PART.min(size - data.len()))?;
            let part = self.fs.read(&cx, attr.ino, data.len() as u64, want);
            let part = part.map_err(|e| refusal(path, e))?;
            if part.is_empty() {
                return Err(FfsdError::Io(format!("`{path}` ends before its size")));
            }
            data.extend_from_slice(&part);
        }
        Ok(data)
    }

    fn mkdir(&mut self, path: &str) -> Result<u32, FfsdError> {
        self.change(Change::Mkdir {
            path,
            parents: false,
        })
    }

    fn mkdir_p(&mut self, path: &str) -> Result<u32, FfsdError> {
        self.change(Change::Mkdir {
            path,
            parents: true,
        })
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, FfsdError> {
        self.change(Change::Write { path, data })
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> Result<u32, FfsdError> {
        self.change(Change::Append { path, data })
    }

    fn unlink(&mut self, path: &str) -> Result<(), FfsdError> {
        self.change(Change::Unlink { path }).map(drop)
    }

    fn rmdir(&mut self, path: &str) -> Result<(), FfsdError> {
        self.change(Change::Rmdir { path }).map(drop)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), FfsdError> {
        self.change(Change::Rename { from, to }).map(drop)
    }

    /// Make every published change survive a crash.
    fn sync(&mut self) -> Result<(), FfsdError> {
        self.running()?;
        let cx = self.request_cx();
        let synced = self.fs.sync_all_to_device(&cx);
        match synced
            .map_err(|e| refusal("sync", e))
            .and_then(|()| self.published_and_durable())
        {
            Ok((published, durable)) if published == durable => Ok(()),
            Ok((published, durable)) => Err(self.stop(format!(
                "change {published} is published and only {durable} is durable"
            ))),
            Err(e) => Err(self.stop(format!("published changes may not be durable: {e}"))),
        }
    }

    /// Read every reachable directory and inode. This finds what the library cannot read, and more
    /// inodes than the superblock counts as used. Lost inodes and doubly used blocks are for
    /// `e2fsck` to find.
    fn fsck_validate(&self) -> Result<Ext4FsckReport, FfsdError> {
        self.running()?;
        let cx = self.request_cx();
        let mut inodes = BTreeSet::from([ROOT.0]);
        let mut dirs = vec![ROOT];
        let (mut reachable_files, mut reachable_dirs) = (0, 1);
        while let Some(dir) = dirs.pop() {
            for entry in self.entries(&cx, dir)? {
                let ino = InodeNumber(u64::from(entry.ino));
                let attr = self.fs.getattr(&cx, ino);
                let attr = attr.map_err(|e| refusal(&entry.name, e))?;
                if kind(attr.kind) != entry.kind {
                    return Err(FfsdError::OracleViolation(format!(
                        "`{}` is another kind of file than inode {ino}",
                        entry.name
                    )));
                }
                let first_name = inodes.insert(ino.0);
                if entry.kind != EntryKind::Directory {
                    reachable_files += 1;
                } else if first_name {
                    reachable_dirs += 1;
                    dirs.push(ino);
                } else {
                    return Err(FfsdError::OracleViolation(format!(
                        "directory inode {ino} has two names"
                    )));
                }
            }
        }
        let stat = self.fs.statfs(&cx, ROOT);
        let stat = stat.map_err(|e| refusal("statfs", e))?;
        let used = stat.files.saturating_sub(stat.files_free);
        if inodes.len() as u64 > used {
            return Err(FfsdError::OracleViolation(format!(
                "{} inodes have a name and only {used} are in use",
                inodes.len()
            )));
        }
        Ok(Ext4FsckReport {
            volume_name: self.label.clone(),
            block_count: self.blocks,
            inode_count: narrow("inode count", stat.files)?,
            free_blocks: narrow("free blocks", stat.blocks_free)?,
            free_inodes: narrow("free inodes", stat.files_free)?,
            used_dirs: narrow("directories", reachable_dirs)?,
            reachable_files,
            reachable_dirs,
            valid: true,
        })
    }
}

/// The names in `path`. The file that carries the watermark is the library's own.
fn names(path: &str) -> Result<Vec<&str>, FfsdError> {
    let names = split_path(path)?;
    if names.first() == Some(&PUBLICATION_FILE) {
        return Err(FfsdError::Io(format!("`{path}` is reserved")));
    }
    Ok(names)
}

/// Follow `names` down from the root. A symbolic link is not followed.
fn walk(
    names: &[&str],
    mut lookup: impl FnMut(InodeNumber, &OsStr) -> ffs_error::Result<InodeAttr>,
) -> ffs_error::Result<InodeNumber> {
    names
        .iter()
        .try_fold(ROOT, |dir, name| Ok(lookup(dir, OsStr::new(name))?.ino))
}

/// The directory that holds the last name of `path`, and that name.
fn place(
    path: &str,
    lookup: impl FnMut(InodeNumber, &OsStr) -> ffs_error::Result<InodeAttr>,
) -> Result<(InodeNumber, &OsStr), FfsdError> {
    let names = names(path)?;
    let Some((last, above)) = names.split_last() else {
        return Err(FfsdError::Io(format!("`{path}` names the root")));
    };
    let dir = walk(above, lookup).map_err(|e| refusal(path, e))?;
    Ok((dir, OsStr::new(*last)))
}

/// The regular file of that name, which is created if there is none.
fn file_to_write(
    fs: &OpenFs,
    cx: &Cx,
    scope: &mut RequestScope,
    dir: InodeNumber,
    name: &OsStr,
) -> ffs_error::Result<InodeAttr> {
    match FsOps::lookup(fs, cx, scope, dir, name) {
        Ok(file) if file.kind == FileType::RegularFile => Ok(file),
        Ok(other) if other.kind == FileType::Directory => Err(FfsError::IsDirectory),
        Ok(_) => Err(FfsError::Exists),
        Err(FfsError::NotFound(_)) => FsOps::create(fs, cx, scope, dir, name, 0o644, 0, 0),
        Err(e) => Err(e),
    }
}

fn write_at(
    fs: &OpenFs,
    cx: &Cx,
    scope: &mut RequestScope,
    ino: InodeNumber,
    mut at: u64,
    data: &[u8],
) -> ffs_error::Result<()> {
    for part in data.chunks(PART) {
        let written = FsOps::write(fs, cx, scope, ino, at, part)?;
        if written as usize != part.len() {
            return Err(FfsError::NoSpace);
        }
        at += u64::from(written);
    }
    Ok(())
}

fn kind(kind: FileType) -> EntryKind {
    match kind {
        FileType::RegularFile => EntryKind::File,
        FileType::Directory => EntryKind::Directory,
        _ => EntryKind::Other,
    }
}

fn narrow<T, U: TryFrom<T>>(what: &str, value: T) -> Result<U, FfsdError> {
    U::try_from(value).map_err(|_| FfsdError::Io(format!("{what} is too large for this server")))
}

/// What a client is told when the library refuses.
fn refusal(what: &str, error: impl Into<PublicationError>) -> FfsdError {
    match error.into() {
        PublicationError::StaleServer { recorded, offered } => FfsdError::StaleMountGeneration {
            expected: recorded,
            observed: offered,
        },
        PublicationError::Filesystem(e @ FfsError::MvccConflict { .. }) => {
            FfsdError::Conflict(format!("{what}: {e}"))
        }
        PublicationError::Filesystem(e @ FfsError::NotFound(_)) => {
            FfsdError::NotFound(format!("{what}: {e}"))
        }
        PublicationError::Filesystem(FfsError::Cancelled) => {
            FfsdError::ActivationCancelled(what.to_owned())
        }
        e => FfsdError::Io(format!("{what}: {e}")),
    }
}
