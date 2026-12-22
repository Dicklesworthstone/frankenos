//! A disk in memory that remembers every operation and which of them were synced.
//!
//! Afterwards [`SimDisk::crashed`] shows what a power cut at any point could have left behind. A
//! write is certain to be there only once its file was synced, and a name only once the directory
//! was. This is the storage of the crash campaign (plan §20.2, check 3), not of `atlasd` itself.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fsqlite::FrankenError;
use fsqlite::fsqlite_vfs::{ShmRegion, Vfs, VfsFile};
use fsqlite_types::LockLevel;
use fsqlite_types::cx::Cx;
use fsqlite_types::flags::{AccessFlags, SyncFlags, VfsOpenFlags};

/// What a disk writes in one piece.
const SECTOR: usize = 512;

type Answer<T> = Result<T, FrankenError>;

#[derive(Clone, Debug)]
enum Op {
    Write {
        file: usize,
        at: usize,
        data: Arc<[u8]>,
    },
    Truncate {
        file: usize,
        size: usize,
    },
    Sync {
        file: usize,
    },
    /// The name now stands for this file, or for none.
    Name {
        path: PathBuf,
        file: Option<usize>,
    },
    SyncNames,
}

/// What became of the operations that were not synced when the power went.
#[derive(Clone, Copy, Debug)]
pub enum Crash {
    /// None of them reached the disk.
    Lost,
    /// All of them did.
    Kept,
    /// Some of them did, whatever their order, and of some writes only some sectors. A sector
    /// arrives whole, with all that had been written to it by then.
    Torn(u64),
    /// As `Torn`, on a disk that reports a sync as done and does nothing. No database can hold on
    /// this one, so a campaign that finds nothing wrong here finds nothing at all.
    Lying(u64),
}

#[derive(Default)]
struct State {
    names: BTreeMap<PathBuf, usize>,
    files: Vec<Vec<u8>>,
    log: Vec<Op>,
    temporary: usize,
    random: u64,
    /// The operation that fails, counted from now.
    fails_in: Option<usize>,
}

impl State {
    fn apply(&mut self, op: &Op) {
        match op {
            Op::Write { file, at, data } => overwrite(&mut self.files[*file], *at, data),
            Op::Truncate { file, size } => self.files[*file].resize(*size, 0),
            Op::Name {
                path,
                file: Some(file),
            } => {
                self.names.insert(path.clone(), *file);
            }
            Op::Name { path, file: None } => {
                self.names.remove(path);
            }
            Op::Sync { .. } | Op::SyncNames => {}
        }
    }

    /// Carries out an operation, or half a write if this is the one that fails.
    fn perform(&mut self, op: Op) -> Answer<()> {
        let fails = match &mut self.fails_in {
            Some(0) => {
                self.fails_in = None;
                true
            }
            Some(left) => {
                *left -= 1;
                false
            }
            None => false,
        };
        let op = match op {
            Op::Write { file, at, data } if fails => {
                let data = data[..data.len() / 2].into();
                Op::Write { file, at, data }
            }
            _ if fails => return Err(broken()),
            op => op,
        };
        self.apply(&op);
        self.log.push(op);
        if fails { Err(broken()) } else { Ok(()) }
    }
}

fn overwrite(file: &mut Vec<u8>, at: usize, data: &[u8]) {
    let end = at + data.len();
    if file.len() < end {
        file.resize(end, 0);
    }
    file[at..end].copy_from_slice(data);
}

fn broken() -> FrankenError {
    FrankenError::Io(io::Error::other("the simulated disk failed"))
}

#[derive(Clone, Default)]
pub struct SimDisk(Arc<Mutex<State>>);

impl SimDisk {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many operations the disk has carried out.
    pub fn operations(&self) -> usize {
        self.state().log.len()
    }

    /// Lets one operation fail: the next one for 0. A write that fails leaves its first half.
    pub fn fail_in(&self, operations: usize) {
        self.state().fails_in = Some(operations);
    }

    /// Whether the operation that [`Self::fail_in`] named has been reached.
    pub fn has_failed(&self) -> bool {
        self.state().fails_in.is_none()
    }

    /// The disk after a power cut that followed its first `operations` operations.
    pub fn crashed(&self, operations: usize, crash: Crash) -> Self {
        let before = self.state();
        let mut after = State {
            files: vec![Vec::new(); before.files.len()],
            random: before.random,
            ..State::default()
        };
        let mut waiting: Vec<&Op> = Vec::new();
        for op in &before.log[..operations] {
            let lies = matches!(crash, Crash::Lying(_));
            match op {
                Op::Sync { .. } | Op::SyncNames if lies => {}
                Op::Sync { file: synced } => waiting.retain(|op| {
                    let same = matches!(op, Op::Write { file, .. } | Op::Truncate { file, .. } if file == synced);
                    if same {
                        after.apply(op);
                    }
                    !same
                }),
                Op::SyncNames => waiting.retain(|op| {
                    let name = matches!(op, Op::Name { .. });
                    if name {
                        after.apply(op);
                    }
                    !name
                }),
                _ => waiting.push(op),
            }
        }
        match crash {
            Crash::Lost => {}
            Crash::Kept => waiting.iter().for_each(|op| after.apply(op)),
            Crash::Torn(seed) | Crash::Lying(seed) => {
                let mut random = seed | 1;
                // What the files hold for whoever reads them while the power is on.
                let mut now = after.files.clone();
                for op in waiting {
                    let dice = next(&mut random);
                    match op {
                        Op::Write { file, at, data } => {
                            let (now, disk) = (&mut now[*file], &mut after.files[*file]);
                            overwrite(now, *at, data);
                            for sector in at / SECTOR..(at + data.len()).div_ceil(SECTOR) {
                                let arrives = match dice % 4 {
                                    0 => false,
                                    1 => next(&mut random).is_multiple_of(2),
                                    _ => true,
                                };
                                if arrives {
                                    let start = sector * SECTOR;
                                    let end = now.len().min(start + SECTOR);
                                    overwrite(disk, start, &now[start..end]);
                                }
                            }
                        }
                        op => {
                            if let Op::Truncate { file, size } = op {
                                now[*file].resize(*size, 0);
                            }
                            if !dice.is_multiple_of(4) {
                                after.apply(op);
                            }
                        }
                    }
                }
            }
        }
        Self(Arc::new(Mutex::new(after)))
    }
}

fn next(random: &mut u64) -> u64 {
    *random ^= *random << 13;
    *random ^= *random >> 7;
    *random ^= *random << 17;
    random.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
}

fn offset(offset: u64) -> Answer<usize> {
    usize::try_from(offset).map_err(|_| FrankenError::DatabaseFull)
}

/// An open file. Locks always succeed, because the campaign opens one connection at a time.
pub struct SimFile {
    disk: SimDisk,
    file: usize,
    /// The name to remove when the file is closed.
    temporary: Option<PathBuf>,
}

impl VfsFile for SimFile {
    fn close(&mut self, _: &Cx) -> Answer<()> {
        match self.temporary.take() {
            Some(path) => self.disk.state().perform(Op::Name { path, file: None }),
            None => Ok(()),
        }
    }

    async fn read(&self, _: &Cx, buf: &mut [u8], at: u64) -> Answer<usize> {
        let at = offset(at)?;
        let state = self.disk.state();
        let data = state.files[self.file].get(at..).unwrap_or_default();
        let count = data.len().min(buf.len());
        buf[..count].copy_from_slice(&data[..count]);
        buf[count..].fill(0);
        Ok(count)
    }

    async fn write(&self, _: &Cx, buf: &[u8], at: u64) -> Answer<()> {
        let (file, at) = (self.file, offset(at)?);
        let data = buf.into();
        self.disk.state().perform(Op::Write { file, at, data })
    }

    fn truncate(&mut self, _: &Cx, size: u64) -> Answer<()> {
        let (file, size) = (self.file, offset(size)?);
        self.disk.state().perform(Op::Truncate { file, size })
    }

    fn sync(&mut self, _: &Cx, _: SyncFlags) -> Answer<()> {
        let file = self.file;
        self.disk.state().perform(Op::Sync { file })
    }

    fn file_size(&self, _: &Cx) -> Answer<u64> {
        Ok(self.disk.state().files[self.file].len() as u64)
    }

    fn sector_size(&self) -> u32 {
        SECTOR as u32
    }

    fn lock(&mut self, _: &Cx, _: LockLevel) -> Answer<()> {
        Ok(())
    }

    fn unlock(&mut self, _: &Cx, _: LockLevel) -> Answer<()> {
        Ok(())
    }

    fn check_reserved_lock(&self, _: &Cx) -> Answer<bool> {
        Ok(false)
    }

    // What follows is the protocol of the shared WAL index between processes. The disk says in
    // `supports_native_wal_shm` that it has none.

    fn lock_external_shared_snapshot(&mut self, _: &Cx) -> Answer<()> {
        Err(FrankenError::Unsupported)
    }

    fn restore_external_shared_snapshot_attempt(&mut self, _: &Cx) -> Answer<()> {
        Err(FrankenError::Unsupported)
    }

    fn lock_external_wal_append(&mut self, _: &Cx) -> Answer<()> {
        Err(FrankenError::Unsupported)
    }

    fn owns_external_wal_append_write(&self, _: &Cx) -> Answer<bool> {
        Ok(false)
    }

    fn restore_external_wal_append_attempt(&mut self, _: &Cx) -> Answer<()> {
        Err(FrankenError::Unsupported)
    }

    fn lock_external_maintenance(&mut self, _: &Cx, _: bool) -> Answer<()> {
        Err(FrankenError::Unsupported)
    }

    fn lock_external_wal_recovery(&mut self, _: &Cx) -> Answer<()> {
        Err(FrankenError::Unsupported)
    }

    fn restore_external_maintenance_attempt(&mut self, _: &Cx) -> Answer<()> {
        Err(FrankenError::Unsupported)
    }

    fn shm_map(&mut self, _: &Cx, _: u32, _: u32, _: bool) -> Answer<ShmRegion> {
        Err(FrankenError::Unsupported)
    }

    fn shm_lock(&mut self, _: &Cx, _: u32, _: u32, _: u32) -> Answer<()> {
        Err(FrankenError::Unsupported)
    }

    fn shm_barrier(&self) {}

    fn shm_unmap(&mut self, _: &Cx, _: bool) -> Answer<()> {
        Ok(())
    }
}

impl Vfs for SimDisk {
    type File = SimFile;

    fn name(&self) -> &'static str {
        "atlas-simdisk"
    }

    fn open(
        &self,
        _: &Cx,
        path: Option<&Path>,
        flags: VfsOpenFlags,
    ) -> Answer<(Self::File, VfsOpenFlags)> {
        let mut state = self.state();
        let path = path.map_or_else(
            || {
                state.temporary += 1;
                PathBuf::from(format!("/temporary-{}", state.temporary))
            },
            Path::to_path_buf,
        );
        let file = match state.names.get(&path) {
            Some(_) if flags.contains(VfsOpenFlags::CREATE | VfsOpenFlags::EXCLUSIVE) => {
                return Err(FrankenError::CannotOpen { path });
            }
            Some(file) => *file,
            None if flags.contains(VfsOpenFlags::CREATE) => {
                state.files.push(Vec::new());
                let file = state.files.len() - 1;
                let path = path.clone();
                state.perform(Op::Name {
                    path,
                    file: Some(file),
                })?;
                file
            }
            None => return Err(FrankenError::CannotOpen { path }),
        };
        let temporary = flags.contains(VfsOpenFlags::DELETEONCLOSE).then_some(path);
        let disk = self.clone();
        Ok((
            SimFile {
                disk,
                file,
                temporary,
            },
            flags,
        ))
    }

    fn delete(&self, _: &Cx, path: &Path, sync_dir: bool) -> Answer<()> {
        let mut state = self.state();
        let path = path.to_path_buf();
        state.perform(Op::Name { path, file: None })?;
        if sync_dir {
            state.perform(Op::SyncNames)?;
        }
        Ok(())
    }

    fn sync_parent_directory(&self, _: &Cx, _: &Path) -> Answer<()> {
        self.state().perform(Op::SyncNames)
    }

    fn access(&self, _: &Cx, path: &Path, _: AccessFlags) -> Answer<bool> {
        Ok(self.state().names.contains_key(path))
    }

    fn full_pathname(&self, _: &Cx, path: &Path) -> Answer<PathBuf> {
        Ok(Path::new("/").join(path))
    }

    fn randomness(&self, _: &Cx, buf: &mut [u8]) {
        let mut state = self.state();
        state.random |= 1;
        for byte in buf {
            *byte = next(&mut state.random) as u8;
        }
    }

    fn current_time(&self, _: &Cx) -> f64 {
        2_460_000.5
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const FILE: usize = 0;

    fn disk(ops: &[Op]) -> SimDisk {
        let disk = SimDisk::default();
        disk.state().files.push(Vec::new());
        for op in ops {
            disk.state().perform(op.clone()).unwrap();
        }
        disk
    }

    fn name(path: &str) -> Op {
        Op::Name {
            path: path.into(),
            file: Some(FILE),
        }
    }

    fn write(at: usize, text: &[u8]) -> Op {
        Op::Write {
            file: FILE,
            at,
            data: text.into(),
        }
    }

    fn content(disk: &SimDisk, path: &str) -> Option<Vec<u8>> {
        let state = disk.state();
        state
            .names
            .get(Path::new(path))
            .map(|file| state.files[*file].clone())
    }

    #[test]
    fn only_what_was_synced_is_certain_to_survive() {
        let ops = [
            name("/a"),
            write(0, b"one"),
            Op::Sync { file: FILE },
            write(3, b"two"),
        ];
        let disk = disk(&ops);
        // The bytes are there, but no name leads to them yet.
        assert_eq!(content(&disk.crashed(4, Crash::Lost), "/a"), None);
        assert_eq!(
            content(&disk.crashed(4, Crash::Kept), "/a").unwrap(),
            b"onetwo"
        );
        disk.state().perform(Op::SyncNames).unwrap();
        assert_eq!(
            content(&disk.crashed(5, Crash::Lost), "/a").unwrap(),
            b"one"
        );
        assert_eq!(
            content(&disk.crashed(3, Crash::Kept), "/a").unwrap(),
            b"one"
        );
    }

    #[test]
    fn a_torn_write_keeps_any_of_its_sectors() {
        let ops = [name("/a"), Op::SyncNames, write(0, &[7; 3 * SECTOR])];
        let disk = disk(&ops);
        let arrived = |seed: u64| -> Vec<bool> {
            let left = content(&disk.crashed(3, Crash::Torn(seed * 2 + 1)), "/a").unwrap();
            assert_eq!(left.len() % SECTOR, 0);
            let sectors = left.chunks(SECTOR);
            let sectors = sectors.map(|sector| {
                assert!(sector.iter().all(|byte| *byte == sector[0]));
                sector[0] == 7
            });
            sectors.collect()
        };
        let found: BTreeSet<_> = (0..400).map(arrived).collect();
        // The file ends with the last sector that arrived, so each set of sectors shows.
        assert_eq!(found.len(), 1 << 3);
    }

    #[test]
    fn a_sector_arrives_with_all_that_was_written_to_it() {
        let ops = [
            name("/a"),
            Op::SyncNames,
            write(0, b"one"),
            write(3, b"two"),
        ];
        let disk = disk(&ops);
        let left = |seed: u64| content(&disk.crashed(4, Crash::Torn(seed * 2 + 1)), "/a").unwrap();
        let found: BTreeSet<_> = (0..200).map(left).collect();
        assert_eq!(found, ["", "one", "onetwo"].map(Vec::from).into());
    }

    #[test]
    fn an_operation_fails_once_and_a_write_leaves_half() {
        let disk = disk(&[name("/a")]);
        disk.fail_in(1);
        disk.state().perform(write(0, b"good")).unwrap();
        assert!(!disk.has_failed());
        assert!(disk.state().perform(write(4, b"half")).is_err());
        assert!(disk.has_failed());
        disk.state().perform(write(6, b"!")).unwrap();
        assert_eq!(content(&disk, "/a").unwrap(), b"goodha!");
    }
}
