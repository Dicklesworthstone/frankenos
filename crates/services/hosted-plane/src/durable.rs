//! The one place that replaces, renames and removes files that must outlive a
//! power cut (`fos-zckc7.7`).
//!
//! A new name, a changed name and a removed name are only durable once their
//! directory is synced. If that sync fails, the change is visible and may still
//! be undone by a power cut. So a caller learns which of the two happened.

use crate::witness::{DiskStep, PlaneError, disk};
use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
static UNSYNCED_PARENTS: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
static UNSYNCED_PARENT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Why a file is not what the caller asked for.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The old state is still there.
    Unchanged(io::Error),
    /// Something changed. It may be incomplete, or a power cut can undo it.
    Unsettled(io::Error),
}

impl Failure {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Unchanged(_) => "IO_ERROR",
            Self::Unsettled(_) => "OUTCOME_UNKNOWN",
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unchanged(e) => write!(f, "nothing was changed: {e}"),
            Self::Unsettled(e) => write!(
                f,
                "the change may be incomplete, or a power cut can undo it: {e}"
            ),
        }
    }
}

impl From<Failure> for PlaneError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Unchanged(e) => Self::Io(e.to_string()),
            Failure::Unsettled(_) => Self::OutcomeUnknown(failure.to_string()),
        }
    }
}

fn dir_key(dir: &Path) -> PathBuf {
    let effective = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    fs::canonicalize(effective).unwrap_or_else(|_| effective.components().collect())
}

fn record_unsynced_parent(dir: &Path) {
    let key = dir_key(dir);
    let mut set = UNSYNCED_PARENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if set.insert(key) {
        UNSYNCED_PARENT_COUNT.store(set.len(), Ordering::Release);
    }
}

fn clear_unsynced_parent(dir: &Path) {
    if UNSYNCED_PARENT_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let key = dir_key(dir);
    let lex: PathBuf = if dir.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        dir.components().collect()
    };
    let mut set = UNSYNCED_PARENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let removed = set.remove(&key) | set.remove(&lex);
    if removed {
        UNSYNCED_PARENT_COUNT.store(set.len(), Ordering::Release);
    }
}

/// True when any strict ancestor of `path` is remembered as unsynced after an
/// earlier directory creation whose parent sync failed.
#[cfg(test)]
pub(crate) fn has_unsynced_parent(path: &Path) -> bool {
    if UNSYNCED_PARENT_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    let set = UNSYNCED_PARENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    path.ancestors()
        .skip(1)
        .any(|anc| set.contains(&dir_key(anc)))
}

/// Sync every strict ancestor of `path` that an earlier directory creation left
/// unsynced, top-down. Returns `Ok(true)` if at least one ancestor was synced,
/// or `Ok(false)` with zero syncs when every ancestor is already durable.
pub(crate) fn sync_unsynced_parents(path: &Path) -> io::Result<bool> {
    if UNSYNCED_PARENT_COUNT.load(Ordering::Acquire) == 0 {
        return Ok(false);
    }
    let pending: Vec<PathBuf> = {
        let set = UNSYNCED_PARENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut found = Vec::new();
        for anc in path.ancestors().skip(1) {
            let key = dir_key(anc);
            if set.contains(&key) {
                found.push(key);
            }
        }
        found.reverse();
        found
    };
    let mut synced = false;
    for dir in pending {
        sync_dir(&dir)?;
        synced = true;
    }
    Ok(synced)
}

/// Sync any directory at or under `root` that an earlier directory creation left
/// unsynced, top-down. Returns `Ok(true)` if at least one directory was synced.
pub(crate) fn sync_unsynced_under(root: &Path) -> io::Result<bool> {
    if UNSYNCED_PARENT_COUNT.load(Ordering::Acquire) == 0 {
        return Ok(false);
    }
    let root_key = dir_key(root);
    let pending: Vec<PathBuf> = {
        let set = UNSYNCED_PARENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        set.iter()
            .filter(|dir| dir.starts_with(&root_key))
            .cloned()
            .collect()
    };
    let mut synced = false;
    for dir in pending {
        match sync_dir(&dir) {
            Ok(()) => synced = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => clear_unsynced_parent(&dir),
            Err(e) => return Err(e),
        }
    }
    Ok(synced)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    disk(DiskStep::SyncDir)?;
    // The parent of a bare file name is empty and means the current directory.
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    File::open(dir)?.sync_all()?;
    clear_unsynced_parent(dir);
    Ok(())
}

/// Make the names in the directory of `path` durable.
pub(crate) fn sync_dir_of(path: &Path) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    sync_dir(dir)
}

/// Remove a leftover file or directory created by this process, reporting I/O errors.
fn remove_entry(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Remove a settled leftover entry in `zones/`, checking the injectable `Rename` step so
/// failed removals can be exercised deterministically in tests.
fn try_discard_leftover(path: &Path) -> io::Result<()> {
    disk(DiskStep::Rename)?;
    remove_entry(path)
}

/// Remove what this process made for itself, such as a temporary file. It is not
/// part of any promise, so a failure leaves only a stray file.
pub(crate) fn discard(path: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "nothing reads a stray file, and the caller reports its own failure"
    )]
    let _ = remove_entry(path);
}

fn temporary(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let tag = depotd::blake3_hex(name.as_encoded_bytes());
    let tag = tag.strip_prefix("blake3:").unwrap_or(&tag);
    let nth = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let name = format!(".fos-tmp-{}-{nth}-{}", std::process::id(), &tag[..16]);
    Ok(path.with_file_name(name))
}

/// Give `path` this content. A crash leaves the old file or the new one, never a
/// part. A link or a directory in its place is refused. Without a mode, the file
/// gets the one that the process gives to new files.
pub(crate) fn replace(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), Failure> {
    let staged = || -> io::Result<PathBuf> {
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.is_file() => {
                return Err(io::Error::other("the target is not a regular file"));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let tmp = temporary(path)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        if let Some(mode) = mode {
            options.mode(mode);
        }
        let mut file = options.open(&tmp)?;
        let written = (|| {
            disk(DiskStep::Write)?;
            #[cfg(test)]
            crate::witness::settle_tests::record_written_bytes(bytes.len() as u64);
            file.write_all(bytes)?;
            if let Some(mode) = mode {
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            disk(DiskStep::Sync)?;
            file.sync_all()
        })();
        written.map(|()| tmp.clone()).inspect_err(|_| discard(&tmp))
    };
    let tmp = staged().map_err(Failure::Unchanged)?;
    rename(&tmp, path).inspect_err(|failure| {
        if matches!(failure, Failure::Unchanged(_)) {
            discard(&tmp);
        }
    })
}

/// Both names must be in the same directory.
pub(crate) fn rename(from: &Path, to: &Path) -> Result<(), Failure> {
    disk(DiskStep::Rename)
        .and_then(|()| fs::rename(from, to))
        .map_err(Failure::Unchanged)?;
    sync_dir_of(to).map_err(Failure::Unsettled)
}

/// Remove a file, or a directory with everything in it. Removing a directory can
/// stop halfway, so its failure never says that nothing was changed.
pub(crate) fn remove(path: &Path) -> Result<(), Failure> {
    let meta = fs::symlink_metadata(path).map_err(Failure::Unchanged)?;
    if meta.is_dir() {
        fs::remove_dir_all(path).map_err(Failure::Unsettled)?;
    } else {
        disk(DiskStep::Rename)
            .and_then(|()| fs::remove_file(path))
            .map_err(Failure::Unchanged)?;
    }
    sync_dir_of(path).map_err(Failure::Unsettled)
}

/// Remove `start` and the directories above it, up to `root`, while they are empty.
pub(crate) fn remove_empty_dirs(root: &Path, start: Option<&Path>) -> Result<(), Failure> {
    let mut at = start;
    while let Some(dir) = at.filter(|dir| *dir != root && dir.starts_with(root)) {
        // One that still holds something stays, and so do those above it.
        if fs::remove_dir(dir).is_err() {
            break;
        }
        sync_dir_of(dir).map_err(Failure::Unsettled)?;
        at = dir.parent();
    }
    Ok(())
}

/// Write a new file into a directory that nobody else reads yet. A power cut can
/// undo it until `sync_tree` has been there.
pub(crate) fn write_unsynced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    disk(DiskStep::Write)?;
    file.write_all(bytes)
}

/// Asked between two files of long work. An error ends the work there.
pub(crate) type GoOn<'a> = &'a dyn Fn() -> io::Result<()>;

/// Sync every file and directory in `dir`. Links have no content of their own.
pub(crate) fn sync_tree(dir: &Path, go_on: GoOn<'_>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_tree(&entry.path(), go_on)?;
        } else if kind.is_file() {
            go_on()?;
            File::open(entry.path())?.sync_all()?;
        }
    }
    disk(DiskStep::SyncDir)?;
    File::open(dir)?.sync_all()
}

/// Put the finished directory `stage` in the place of `dest`. All its files are
/// durable before it gets the name. `old` keeps what was there until then. All
/// three names are in one directory.
pub(crate) fn replace_dir(stage: &Path, dest: &Path, old: &Path) -> Result<(), Failure> {
    sync_tree(stage, &|| Ok(())).map_err(Failure::Unchanged)?;
    let replaces = match fs::symlink_metadata(dest) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(Failure::Unchanged(e)),
    };
    if replaces {
        disk(DiskStep::Rename)
            .and_then(|()| fs::rename(dest, old))
            .map_err(Failure::Unchanged)?;
    }
    if let Err(e) = disk(DiskStep::Rename).and_then(|()| fs::rename(stage, dest)) {
        if !replaces {
            return Err(Failure::Unchanged(e));
        }
        if let Err(back) = disk(DiskStep::Rename).and_then(|()| fs::rename(old, dest)) {
            return Err(Failure::Unsettled(io::Error::other(format!(
                "{e}, and what was there before could not be put back: {back}"
            ))));
        }
        if let Err(sync_err) = sync_dir_of(dest) {
            return Err(Failure::Unsettled(io::Error::other(format!(
                "{e}, and syncing the restored directory failed: {sync_err}"
            ))));
        }
        return Err(Failure::Unchanged(e));
    }
    sync_dir_of(dest).map_err(Failure::Unsettled)?;
    if replaces {
        discard(old);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZoneLeftover {
    Old,
    Stage,
}

struct ParsedLeftover<'a> {
    kind: ZoneLeftover,
    zone: &'a str,
    pid: u64,
    seq: u64,
}

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str, ignore_ascii_case: bool) -> Option<&'a str> {
    let bytes = s.as_bytes();
    let prefix_bytes = prefix.as_bytes();
    if bytes.len() < prefix_bytes.len() {
        return None;
    }
    let head = &bytes[..prefix_bytes.len()];
    let matches = if ignore_ascii_case {
        head.eq_ignore_ascii_case(prefix_bytes)
    } else {
        head == prefix_bytes
    };
    // `prefix` is ASCII, so a matching head is ASCII and `prefix_bytes.len()` is a
    // UTF-8 character boundary.
    matches.then(|| &s[prefix_bytes.len()..])
}

/// Parse `.old-<zone>-<pid>-<seq>` or `.stage-<zone>-<pid>-<seq>`, splitting `<pid>` and `<seq>`
/// from the right so hyphenated zone names (such as `zone-0`) recover cleanly.
fn parse_zone_leftover_name(name: &str, ignore_ascii_case: bool) -> Option<ParsedLeftover<'_>> {
    let (kind, rest) = strip_ascii_prefix(name, ".old-", ignore_ascii_case)
        .map(|rest| (ZoneLeftover::Old, rest))
        .or_else(|| {
            strip_ascii_prefix(name, ".stage-", ignore_ascii_case)
                .map(|rest| (ZoneLeftover::Stage, rest))
        })?;
    let (rest, seq_str) = rest.rsplit_once('-')?;
    let (zone, pid_str) = rest.rsplit_once('-')?;
    if seq_str.is_empty()
        || pid_str.is_empty()
        || !seq_str.bytes().all(|b| b.is_ascii_digit())
        || !pid_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let seq = seq_str.parse::<u64>().ok()?;
    let pid = pid_str.parse::<u64>().ok()?;
    if zone.is_empty()
        || zone.starts_with('.')
        || zone.contains('/')
        || zone.contains('\\')
        || zone.contains('\0')
    {
        return None;
    }
    Some(ParsedLeftover {
        kind,
        zone,
        pid,
        seq,
    })
}

fn parse_zone_leftover(name: &str) -> Option<ParsedLeftover<'_>> {
    parse_zone_leftover_name(name, false)
}

/// Whether `name` matches a zone leftover directory name (`.old-<zone>-<pid>-<seq>` or
/// `.stage-<zone>-<pid>-<seq>`) in any ASCII letter case.
pub(crate) fn is_reserved_zone_leftover_name(name: &str) -> bool {
    parse_zone_leftover_name(name, true).is_some()
}

pub(crate) fn format_ambiguous_zone(zone: &str, candidates: &[String]) -> String {
    format!(
        "zone `{zone}` is missing with .old leftovers from multiple processes ({}); rename the copy that you want to {zone}, and move the others out of zones/",
        candidates.join(", ")
    )
}

pub(crate) fn format_ambiguous_zones(
    ambiguous: &std::collections::BTreeMap<String, Vec<String>>,
) -> String {
    ambiguous
        .iter()
        .map(|(zone, candidates)| format_ambiguous_zone(zone, candidates))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Settle `.old-<zone>-<pid>-<seq>` and `.stage-<zone>-<pid>-<seq>` leftover directories
/// in `zones_dir` while the caller holds the `WorkspaceLock` on `zones_dir`.
///
/// Decides strictly by what is on disk (never by directory mtime or log state):
/// - Non-directory entries (regular files or symlinks) are never leftovers and stay untouched.
/// - No `<zone>` present and `.old-<zone>-*` all share one PID: move the highest numeric `<seq>`
///   back to `<zone>` and discard any lower-seq leftovers for that zone.
/// - No `<zone>` present and `.old-<zone>-*` come from different PIDs: leave every leftover of
///   that zone in place, restore none, and report that zone in the returned map so callers refuse
///   only that zone while letting unrelated zones proceed.
/// - `<zone>` present: discard all `.old-<zone>-*` directories.
/// - Discard `.stage-<zone>-*` directories for all non-ambiguous zones.
///
/// `force_sync` syncs `zones_dir` even when no leftover directory remains. It is for the
/// call after a zone replacement whose end could not be settled.
pub(crate) fn settle_zone_leftovers_locked_with_sync(
    zones_dir: &Path,
    _lock: &crate::workflow::WorkspaceLock,
    force_sync: bool,
) -> Result<std::collections::BTreeMap<String, Vec<String>>, Failure> {
    struct OldCandidate {
        pid: u64,
        seq: u64,
        path: PathBuf,
        name: String,
    }

    let mut old_by_zone: std::collections::BTreeMap<String, Vec<OldCandidate>> =
        std::collections::BTreeMap::new();
    let mut stages: Vec<(String, PathBuf)> = Vec::new();
    let entries = fs::read_dir(zones_dir).map_err(Failure::Unchanged)?;
    for entry in entries {
        let entry = entry.map_err(Failure::Unchanged)?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(parsed) = parse_zone_leftover(name) else {
            continue;
        };
        let path = entry.path();
        let is_real_dir = match fs::symlink_metadata(&path) {
            Ok(meta) => !meta.file_type().is_symlink() && meta.file_type().is_dir(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(Failure::Unchanged(e)),
        };
        if !is_real_dir {
            continue;
        }
        match parsed.kind {
            ZoneLeftover::Old => {
                old_by_zone
                    .entry(parsed.zone.to_owned())
                    .or_default()
                    .push(OldCandidate {
                        pid: parsed.pid,
                        seq: parsed.seq,
                        path,
                        name: name.to_owned(),
                    });
            }
            ZoneLeftover::Stage => {
                stages.push((parsed.zone.to_owned(), path));
            }
        }
    }
    if old_by_zone.is_empty() && stages.is_empty() {
        if force_sync {
            sync_dir(zones_dir).map_err(Failure::Unsettled)?;
        }
        return Ok(std::collections::BTreeMap::new());
    }
    let mut touched = false;
    let mut discard_err: Option<io::Error> = None;
    let mut ambiguous: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for (zone, mut olds) in old_by_zone {
        let dest = zones_dir.join(&zone);
        let dest_exists = match fs::symlink_metadata(&dest) {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(Failure::Unchanged(e)),
        };
        if !dest_exists {
            let first_pid = olds[0].pid;
            if olds.iter().any(|c| c.pid != first_pid) {
                olds.sort_by_key(|c| (c.pid, c.seq));
                let names: Vec<String> = olds.into_iter().map(|c| c.name).collect();
                ambiguous.insert(zone, names);
                continue;
            }
            olds.sort_by_key(|c| c.seq);
            if let Some(restore) = olds.pop() {
                rename(&restore.path, &dest)?;
                touched = true;
            }
        }
        for stale_old in olds {
            match try_discard_leftover(&stale_old.path) {
                Ok(()) => touched = true,
                Err(e) if discard_err.is_none() => discard_err = Some(e),
                Err(_) => {}
            }
        }
    }
    for (zone, stage) in stages {
        if ambiguous.contains_key(&zone) {
            continue;
        }
        match try_discard_leftover(&stage) {
            Ok(()) => touched = true,
            Err(e) if discard_err.is_none() => discard_err = Some(e),
            Err(_) => {}
        }
    }
    if touched || (force_sync && ambiguous.is_empty() && discard_err.is_none()) {
        sync_dir(zones_dir).map_err(Failure::Unsettled)?;
    }
    if let Some(err) = discard_err {
        return Err(Failure::Unsettled(err));
    }
    Ok(ambiguous)
}

/// Settle zone replacement leftovers in `zones_dir` if it is a real directory and no
/// other plane holds the `WorkspaceLock` on `zones_dir`.
/// - Missing or non-directory `zones_dir` (e.g. a regular file or symlink in the user's
///   workspace): nothing to clean up, returns `Ok(())`.
/// - Locked by another plane: cleans nothing up and returns `Ok(())`.
pub(crate) fn settle_zone_leftovers(zones_dir: &Path) -> Result<(), Failure> {
    settle_zone_leftovers_with_sync(zones_dir, false).map(|_| ())
}

/// Same as [`settle_zone_leftovers`], optionally forcing a directory sync even when no
/// leftover directory remains, and returning `Ok(false)` when another plane currently holds
/// the `zones` lock.
pub(crate) fn settle_zone_leftovers_with_sync(
    zones_dir: &Path,
    force_sync: bool,
) -> Result<bool, Failure> {
    match fs::symlink_metadata(zones_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {}
        Ok(_) => return Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(Failure::Unchanged(e)),
    }
    match crate::workflow::try_lock_dir(zones_dir) {
        Ok(None) => Ok(false),
        Ok(Some(lock)) => {
            let ambiguous = settle_zone_leftovers_locked_with_sync(zones_dir, &lock, force_sync)?;
            if !ambiguous.is_empty() {
                return Err(Failure::Unchanged(io::Error::other(
                    format_ambiguous_zones(&ambiguous),
                )));
            }
            Ok(true)
        }
        Err(e) => Err(Failure::Unchanged(io::Error::other(e.to_string()))),
    }
}

/// Create one directory that only its owner may enter, durable in its parent. If that sync
/// fails, the empty directory is taken away again. Otherwise the next caller would find it
/// and trust a name that a power cut can still undo.
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    sync_dir_of(path).inspect_err(|_| {
        if fs::remove_dir(path).is_err()
            && let Some(parent) = path.parent()
        {
            record_unsynced_parent(parent);
        }
    })
}

/// Create a directory and the missing ones above it, each durable in its parent.
/// If an earlier call created a directory along `path` and failed to sync its
/// parent, this call retries syncing every unsynced ancestor before succeeding.
/// A call on a directory whose ancestors are already durable performs no sync.
pub(crate) fn create_dirs(path: &Path) -> Result<(), Failure> {
    let mut missing = Vec::new();
    let mut at = path;
    while !at.as_os_str().is_empty() && !at.is_dir() {
        missing.push(at);
        let Some(parent) = at.parent() else { break };
        at = parent;
    }
    if missing.is_empty() {
        sync_unsynced_parents(path).map_err(Failure::Unsettled)?;
        return Ok(());
    }
    // `missing.last()` will sync `at` (its parent) once created; sync any unsynced
    // ancestors strictly above `at` first so none are missed or synced twice.
    sync_unsynced_parents(at).map_err(Failure::Unsettled)?;
    for dir in missing.into_iter().rev() {
        match fs::create_dir(dir) {
            // Another process can have made it in the meantime.
            Err(e) if !dir.is_dir() => return Err(Failure::Unchanged(e)),
            _ => {
                if let Err(e) = sync_dir_of(dir) {
                    if let Some(parent) = dir.parent() {
                        record_unsynced_parent(parent);
                    }
                    return Err(Failure::Unsettled(e));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::DiskStep::{Rename, Sync, SyncDir, Write as Full};
    use crate::witness::settle_tests::{fail, fail_after};

    fn place(name: &str) -> PathBuf {
        let dir = crate::witness::short_test_dir(name);
        fs::create_dir(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let names = fs::read_dir(dir).unwrap();
        let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<String> = names.collect();
        names.sort();
        names
    }

    fn text(path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }

    fn unsettled(failure: Failure) -> bool {
        let unsettled = matches!(failure, Failure::Unsettled(_));
        assert_eq!(failure.code() == "OUTCOME_UNKNOWN", unsettled);
        let as_plane = PlaneError::from(failure);
        assert_eq!(matches!(as_plane, PlaneError::OutcomeUnknown(_)), unsettled);
        unsettled
    }

    /// Each step fails once. The caller learns whether the new state is visible,
    /// and what it learns is what the disk shows.
    #[test]
    fn fos_zckc7_7_a_failed_step_is_reported_as_it_is() {
        let dir = place("steps");
        let file = dir.join("f");
        for step in [Full, Sync, Rename, SyncDir] {
            replace(&file, b"old", Some(0o640)).unwrap();
            fail(&[step]);
            let failure = replace(&file, b"new", Some(0o750)).unwrap_err();
            let (content, mode) = if unsettled(failure) {
                assert_eq!(step, SyncDir);
                ("new", 0o750)
            } else {
                assert_ne!(step, SyncDir);
                ("old", 0o640)
            };
            assert_eq!(text(&file), content, "{step:?}");
            let found = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(found, mode, "{step:?}");
            assert_eq!(names(&dir), ["f"], "{step:?} left a temporary file");
        }
        for step in [Rename, SyncDir] {
            replace(&file, b"old", None).unwrap();
            fail(&[step]);
            let gone = unsettled(remove(&file).unwrap_err());
            assert_eq!(gone, step == SyncDir);
            assert_eq!(file.exists(), !gone, "{step:?}");
        }

        let own = dir.join("own");
        fail(&[SyncDir]);
        create_private_dir(&own).unwrap_err();
        assert!(!own.exists(), "the next caller would trust this name");
        create_private_dir(&own).unwrap();
        let mode = fs::metadata(&own).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let again = create_private_dir(&own).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert!(own.is_dir(), "one that was there before stays");

        let deep = dir.join("a/b/c");
        fail(&[SyncDir]);
        assert!(unsettled(create_dirs(&deep).unwrap_err()));
        create_dirs(&deep).unwrap();
        assert!(deep.is_dir());
        replace(&dir.join("a/f"), b"stays", None).unwrap();
        fail(&[SyncDir]);
        assert!(unsettled(remove_empty_dirs(&dir, Some(&deep)).unwrap_err()));
        remove_empty_dirs(&dir, deep.parent()).unwrap();
        assert_eq!(names(&dir.join("a")), ["f"]);
        fail(&[]);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A directory with one below it takes the place of another one.
    #[test]
    fn fos_zckc7_7_a_directory_is_replaced_whole_or_not_at_all() {
        let dir = place("dirs");
        let (stage, dest, old) = (dir.join("stage"), dir.join("zone"), dir.join("old"));
        // The two directories in `stage`, then the rename, then the names.
        let plans = [
            (0, SyncDir, false),
            (1, SyncDir, false),
            (0, Rename, false),
            (2, SyncDir, true),
        ];
        for before in ["", "old"] {
            for (passes, step, visible) in plans {
                if !before.is_empty() {
                    create_dirs(&dest).unwrap();
                    fs::write(dest.join("f"), before).unwrap();
                }
                create_dirs(&stage.join("sub")).unwrap();
                fs::write(stage.join("f"), "new").unwrap();
                fail_after(passes, &[step]);
                let failure = replace_dir(&stage, &dest, &old).unwrap_err();
                fail(&[]);
                let at = format!("{before:?} {step:?} after {passes}");
                assert_eq!(unsettled(failure), visible, "{at}");
                if visible {
                    assert_eq!(text(&dest.join("f")), "new", "{at}");
                } else if before.is_empty() {
                    assert!(!dest.exists(), "{at}");
                } else {
                    assert_eq!(text(&dest.join("f")), before, "{at}");
                }
                for left in [&stage, &dest, &old] {
                    discard(left);
                }
            }
        }
        create_dirs(&stage).unwrap();
        replace_dir(&stage, &dest, &old).unwrap();
        assert_eq!(names(&dir), ["zone"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Part B: catches `replace_dir` (1) returning `Unchanged` without syncing the
    /// parent directory after rolling back `old -> dest`, (2) treating non-NotFound
    /// `symlink_metadata(dest)` errors (such as `ENOTDIR`) as "dest does not exist",
    /// and verifies every cut position settles cleanly via `settle_zone_leftovers`.
    #[test]
    fn part_b_replace_dir_syncs_rollback_and_propagates_metadata_errors() {
        use crate::witness::settle_tests::all_failed;

        let dir = place("partb-replace");
        let (stage, dest, old) = (
            dir.join(".stage-zone-0-42-1"),
            dir.join("zone-0"),
            dir.join(".old-zone-0-42-1"),
        );

        // (1a) Second rename fails, rollback `old -> dest` AND rollback `sync_dir_of` succeed ->
        //      returns `Unchanged` with `dest` restored and durable.
        create_dirs(&dest).unwrap();
        fs::write(dest.join("f"), "old").unwrap();
        create_dirs(&stage).unwrap();
        fs::write(stage.join("f"), "new").unwrap();
        fail_after(1, &[Rename]);
        let failure = replace_dir(&stage, &dest, &old).unwrap_err();
        fail(&[]);
        assert!(!unsettled(failure));
        assert_eq!(text(&dest.join("f")), "old");
        discard(&stage);

        // (1b) Second rename fails, rollback `old -> dest` succeeds, rollback `sync_dir_of` fails ->
        //      must report `Unsettled` (a power cut could still leave `dest` away), never `Unchanged`.
        create_dirs(&stage).unwrap();
        fs::write(stage.join("f"), "new").unwrap();
        fail_after(1, &[Rename, SyncDir]);
        let failure = replace_dir(&stage, &dest, &old).unwrap_err();
        fail(&[]);
        assert!(
            all_failed(),
            "rollback must call sync_dir_of(dest) after restoring old -> dest"
        );
        assert!(
            unsettled(failure),
            "failed sync_dir_of after rollback must return Unsettled, not Unchanged"
        );
        assert_eq!(text(&dest.join("f")), "old");
        discard(&stage);

        // (1c) Cut between `dest -> old` and `stage -> dest` (both 2nd rename and rollback fail):
        //      leaves `.old-zone-0-42-1` and `.stage-zone-0-42-1` with NO `zone-0`.
        //      `settle_zone_leftovers` must put `.old-*` back at `zone-0` and discard `.stage-*`.
        create_dirs(&stage).unwrap();
        fs::write(stage.join("f"), "new").unwrap();
        fail_after(1, &[Rename, Rename]);
        let failure = replace_dir(&stage, &dest, &old).unwrap_err();
        fail(&[]);
        assert!(all_failed());
        assert!(unsettled(failure));
        assert!(!dest.exists() && old.is_dir() && stage.is_dir());
        settle_zone_leftovers(&dir).unwrap();
        assert_eq!(text(&dest.join("f")), "old");
        assert_eq!(names(&dir), ["zone-0"]);

        // (1d) Cut after `stage -> dest` before `discard(old)` (`sync_dir_of` fails):
        //      leaves `zone-0` ("new") AND `.old-zone-0-42-1` ("old").
        //      `settle_zone_leftovers` must keep `zone-0` ("new") and discard `.old-*`.
        create_dirs(&stage).unwrap();
        fs::write(stage.join("f"), "new").unwrap();
        fail_after(1, &[SyncDir]);
        let failure = replace_dir(&stage, &dest, &old).unwrap_err();
        fail(&[]);
        assert!(unsettled(failure));
        assert!(dest.is_dir() && old.is_dir());
        settle_zone_leftovers(&dir).unwrap();
        assert_eq!(text(&dest.join("f")), "new");
        assert_eq!(names(&dir), ["zone-0"]);

        // (2) Non-NotFound metadata error (`ENOTDIR` because parent is a regular file) must fail
        //     before attempting any rename, instead of being treated as `replaces = false`.
        create_dirs(&stage).unwrap();
        fs::write(stage.join("f"), "new").unwrap();
        let blocker = dir.join("blocker");
        fs::write(&blocker, "not-a-dir").unwrap();
        let bad_dest = blocker.join("zone");
        fail(&[Rename]);
        let err = replace_dir(&stage, &bad_dest, &old).unwrap_err();
        let hit_rename = all_failed();
        fail(&[]);
        assert!(
            !hit_rename,
            "non-NotFound symlink_metadata error must fail before rename: {err}"
        );
        assert!(!unsettled(err));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Part B review #1: catches `settle_zone_leftovers` deciding by directory mtime
    /// (which restores a half-deleted older `.old-*` touched last by failed `discard`),
    /// comparing sequence numbers lexicographically (`10 < 9`), or guessing across
    /// different PIDs instead of leaving all candidates intact and reporting an error.
    #[test]
    fn part_b_review_1_numeric_seq_not_mtime_and_multi_pid_ambiguous() {
        let dir = place("partb-rev1");

        // (a) Same PID, older seq #3 half-deleted and touched LAST, newer seq #4 complete.
        let old3 = dir.join(".old-zone-0-999-3");
        let old4 = dir.join(".old-zone-0-999-4");
        create_dirs(&old4).unwrap();
        fs::write(old4.join("keep"), "complete-4").unwrap();
        create_dirs(&old3).unwrap();
        fs::write(old3.join("half"), "stale-3").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(25));
        // Simulate partial `discard` touching old3's mtime after old4.
        fs::write(old3.join("tmp"), "x").unwrap();
        fs::remove_file(old3.join("tmp")).unwrap();
        settle_zone_leftovers(&dir).unwrap();
        assert_eq!(
            text(&dir.join("zone-0/keep")),
            "complete-4",
            "must restore highest numeric seq (4), never older half-deleted seq (3) by mtime"
        );
        assert_eq!(names(&dir), ["zone-0"]);

        // (b) Same PID, numeric seq 10 > 9 even though "10" < "9" lexicographically and 9 touched last.
        fs::remove_dir_all(dir.join("zone-0")).unwrap();
        let old9 = dir.join(".old-zone-0-999-9");
        let old10 = dir.join(".old-zone-0-999-10");
        create_dirs(&old10).unwrap();
        fs::write(old10.join("v"), "seq-10").unwrap();
        create_dirs(&old9).unwrap();
        fs::write(old9.join("v"), "seq-9").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(25));
        fs::write(old9.join("touch"), "x").unwrap();
        fs::remove_file(old9.join("touch")).unwrap();
        settle_zone_leftovers(&dir).unwrap();
        assert_eq!(text(&dir.join("zone-0/v")), "seq-10");
        assert_eq!(names(&dir), ["zone-0"]);

        // (c) Different PIDs with no `zone-x`: must refuse to guess, leave both in place, report error.
        let p1 = dir.join(".old-zone-x-100-5");
        let p2 = dir.join(".old-zone-x-200-6");
        create_dirs(&p1).unwrap();
        fs::write(p1.join("v"), "pid-100").unwrap();
        create_dirs(&p2).unwrap();
        fs::write(p2.join("v"), "pid-200").unwrap();
        let err = settle_zone_leftovers(&dir).unwrap_err();
        assert!(
            !dir.join("zone-x").exists(),
            "multi-PID leftovers must not restore any candidate: {err}"
        );
        assert!(
            p1.is_dir() && p2.is_dir(),
            "both multi-PID leftovers must stay"
        );
        assert_eq!(text(&p1.join("v")), "pid-100");
        assert_eq!(text(&p2.join("v")), "pid-200");

        fs::remove_dir_all(&dir).unwrap();
    }

    /// Part B review #4: catches `settle_zone_leftovers` deleting or restoring regular
    /// files or symlinks that happen to match `.stage-*` or `.old-*` naming.
    #[test]
    fn part_b_review_4_non_directory_entries_stay_untouched() {
        let dir = place("partb-rev4");
        let target = dir.join("precious-dir");
        create_dirs(&target).unwrap();
        fs::write(target.join("keep"), "mine").unwrap();

        let stage_file = dir.join(".stage-a-1-2");
        let stage_link = dir.join(".stage-a-1-3");
        let old_file = dir.join(".old-b-1-2");
        let old_link = dir.join(".old-b-1-3");
        fs::write(&stage_file, "user-stage-file").unwrap();
        std::os::unix::fs::symlink(&target, &stage_link).unwrap();
        fs::write(&old_file, "user-old-file").unwrap();
        std::os::unix::fs::symlink(&target, &old_link).unwrap();

        settle_zone_leftovers(&dir).unwrap();

        assert_eq!(text(&stage_file), "user-stage-file");
        assert!(
            fs::symlink_metadata(&stage_link)
                .expect("stage symlink must stay")
                .file_type()
                .is_symlink()
        );
        assert_eq!(text(&old_file), "user-old-file");
        assert!(
            fs::symlink_metadata(&old_link)
                .expect("old symlink must stay")
                .file_type()
                .is_symlink()
        );
        assert!(!dir.join("a").exists() && !dir.join("b").exists());
        assert_eq!(text(&target.join("keep")), "mine");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn settle_zone_leftovers_reports_failed_discard_without_false_sync_or_clear() {
        use crate::witness::settle_tests::watch;
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        let dir = place("discard-fail");
        let stage = dir.join(".stage-z1-42-1");
        create_dirs(&stage).unwrap();
        fs::write(stage.join("f"), "tmp").unwrap();

        let syncs = Arc::new(AtomicUsize::new(0));
        let seen_syncs = Arc::clone(&syncs);
        let mut res = Ok(false);
        watch(
            move |step| {
                if step == SyncDir {
                    seen_syncs.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                fail(&[Rename]);
                res = settle_zone_leftovers_with_sync(&dir, true);
                fail(&[]);
            },
        );
        let err = res.expect_err("failed leftover discard must not clear zones_unsettled");
        assert!(unsettled(err), "failed discard must return Unsettled");
        assert_eq!(
            syncs.load(Ordering::Relaxed),
            0,
            "failed discard alone must not trigger SyncDir"
        );
        assert!(stage.is_dir(), "stage directory must remain until removed");

        // Same when an ambiguous zone exists alongside the undeleted `.stage-*` directory.
        let p1 = dir.join(".old-amb-100-1");
        let p2 = dir.join(".old-amb-200-1");
        create_dirs(&p1).unwrap();
        create_dirs(&p2).unwrap();
        syncs.store(0, Ordering::Relaxed);
        let seen_syncs = Arc::clone(&syncs);
        let mut amb_res = Ok(false);
        watch(
            move |step| {
                if step == SyncDir {
                    seen_syncs.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                fail(&[Rename]);
                amb_res = settle_zone_leftovers_with_sync(&dir, true);
                fail(&[]);
            },
        );
        let amb_err = amb_res.expect_err("ambiguous zone plus failed discard must fail");
        assert!(unsettled(amb_err));
        assert_eq!(
            syncs.load(Ordering::Relaxed),
            0,
            "failed discard alongside ambiguous leftovers must not trigger SyncDir"
        );

        // Once the ambiguous directories are cleared and removal succeeds, settle cleans up
        // the stage directory, syncs once, and returns Ok(true).
        fs::remove_dir_all(&p1).unwrap();
        fs::remove_dir_all(&p2).unwrap();
        syncs.store(0, Ordering::Relaxed);
        let seen_syncs = Arc::clone(&syncs);
        let mut ok_res = Ok(false);
        watch(
            move |step| {
                if step == SyncDir {
                    seen_syncs.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                ok_res = settle_zone_leftovers_with_sync(&dir, true);
            },
        );
        assert!(ok_res.unwrap());
        assert_eq!(syncs.load(Ordering::Relaxed), 1);
        assert!(!stage.exists());

        // Same for a stale `.old-<zone>-<pid>-<seq>` beside an existing `<zone>` directory
        // (exercises the `for stale_old in olds` loop directly without any `.stage-*` dir).
        let live_zone = dir.join("z2");
        let stale_old = dir.join(".old-z2-42-1");
        create_dirs(&live_zone).unwrap();
        fs::write(live_zone.join("v"), "current").unwrap();
        create_dirs(&stale_old).unwrap();
        fs::write(stale_old.join("v"), "stale").unwrap();
        syncs.store(0, Ordering::Relaxed);
        let seen_syncs = Arc::clone(&syncs);
        let mut old_fail_res = Ok(false);
        watch(
            move |step| {
                if step == SyncDir {
                    seen_syncs.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                fail(&[Rename]);
                old_fail_res = settle_zone_leftovers_with_sync(&dir, true);
                fail(&[]);
            },
        );
        let old_err = old_fail_res.expect_err("failed stale .old discard must fail unsettled");
        assert!(unsettled(old_err));
        assert_eq!(
            syncs.load(Ordering::Relaxed),
            0,
            "failed stale .old discard must not trigger SyncDir"
        );
        assert!(stale_old.is_dir());

        syncs.store(0, Ordering::Relaxed);
        let seen_syncs = Arc::clone(&syncs);
        let mut old_ok_res = Ok(false);
        watch(
            move |step| {
                if step == SyncDir {
                    seen_syncs.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                old_ok_res = settle_zone_leftovers_with_sync(&dir, true);
            },
        );
        assert!(old_ok_res.unwrap());
        assert_eq!(syncs.load(Ordering::Relaxed), 1);
        assert!(!stale_old.exists());
        assert_eq!(text(&live_zone.join("v")), "current");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reserved_zone_leftover_names_match_parser_and_create_dirs_synced_syncs_existing() {
        use crate::witness::settle_tests::watch;
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        for reserved in [
            ".old-dos-100-1",
            ".OLD-dos-100-1",
            ".Old-zone-0-999-10",
            ".stage-dos-100-1",
            ".STAGE-dos-100-1",
            ".Stage-zone-0-42-1",
            ".old-é-100-1",
        ] {
            assert!(
                is_reserved_zone_leftover_name(reserved),
                "{reserved} must be reserved"
            );
            assert!(
                parse_zone_leftover(&reserved.to_ascii_lowercase()).is_some(),
                "{reserved} lowercase form must parse as a leftover"
            );
        }
        for ordinary in [
            ".old-notes",
            ".stage-env",
            ".old-config.toml",
            ".old-v1",
            ".old-",
            ".stage-",
            ".OLD-README.md",
            ".old-.hidden-100-1",
            ".old-a-99999999999999999999999-1",
            ".old-a--1",
            "é.txt",
            "ééééé",
            ".keep",
        ] {
            assert!(
                !is_reserved_zone_leftover_name(ordinary),
                "{ordinary} must not be reserved"
            );
            assert!(
                parse_zone_leftover(&ordinary.to_ascii_lowercase()).is_none(),
                "{ordinary} must not parse as a leftover"
            );
        }

        let dir = place("create-dirs-unsynced-ancestors");
        let sub = dir.join("zones");
        // Initial `create_dirs` failing `SyncDir` leaves `sub` on disk with `dir` remembered unsynced.
        fail(&[SyncDir]);
        assert!(unsettled(create_dirs(&sub).unwrap_err()));
        fail(&[]);
        assert!(sub.is_dir());
        assert!(has_unsynced_parent(&sub));

        // A retry while `SyncDir` fails again stays unsettled and keeps the parent remembered.
        fail(&[SyncDir]);
        assert!(unsettled(create_dirs(&sub).unwrap_err()));
        fail(&[]);
        assert!(has_unsynced_parent(&sub));

        // A succeeding retry syncs the unsynced parent exactly once and clears it.
        let syncs = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&syncs);
        let mut res = Ok(());
        watch(
            move |step| {
                if step == SyncDir {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                res = create_dirs(&sub);
            },
        );
        res.as_ref().unwrap();
        assert_eq!(syncs.load(Ordering::Relaxed), 1);
        assert!(!has_unsynced_parent(&sub));

        // A call on a folder already known to be durable performs zero directory syncs.
        syncs.store(0, Ordering::Relaxed);
        let seen = Arc::clone(&syncs);
        watch(
            move |step| {
                if step == SyncDir {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                res = create_dirs(&sub);
            },
        );
        res.as_ref().unwrap();
        assert_eq!(syncs.load(Ordering::Relaxed), 0);

        // Multi-level unsynced ancestor with child still missing: `a` is created while
        // `dir` fails sync; retry must sync `dir` before creating `a/b` and syncing `a`.
        let deep = dir.join("a/b");
        fail(&[SyncDir]);
        assert!(unsettled(create_dirs(&deep).unwrap_err()));
        fail(&[]);
        assert!(dir.join("a").is_dir());
        assert!(!deep.exists());
        assert!(has_unsynced_parent(&deep));

        fail(&[SyncDir]);
        assert!(unsettled(create_dirs(&deep).unwrap_err()));
        fail(&[]);
        assert!(!deep.exists());
        assert!(has_unsynced_parent(&deep));

        syncs.store(0, Ordering::Relaxed);
        let seen = Arc::clone(&syncs);
        watch(
            move |step| {
                if step == SyncDir {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                res = create_dirs(&deep);
            },
        );
        res.as_ref().unwrap();
        assert_eq!(syncs.load(Ordering::Relaxed), 2);
        assert!(deep.is_dir());
        assert!(!has_unsynced_parent(&deep));

        syncs.store(0, Ordering::Relaxed);
        let seen = Arc::clone(&syncs);
        watch(
            move |step| {
                if step == SyncDir {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                res = create_dirs(&deep);
            },
        );
        res.as_ref().unwrap();
        assert_eq!(syncs.load(Ordering::Relaxed), 0);

        // Multi-level unsynced ancestor where another process creates the leaf in between:
        // retry sees `missing.is_empty()` and still syncs the unsynced ancestor `dir`.
        let raced = dir.join("c/d");
        fail(&[SyncDir]);
        assert!(unsettled(create_dirs(&raced).unwrap_err()));
        fail(&[]);
        assert!(dir.join("c").is_dir());
        fs::create_dir(&raced).unwrap();
        assert!(has_unsynced_parent(&raced));

        syncs.store(0, Ordering::Relaxed);
        let seen = Arc::clone(&syncs);
        watch(
            move |step| {
                if step == SyncDir {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                res = create_dirs(&raced);
            },
        );
        res.as_ref().unwrap();
        assert_eq!(syncs.load(Ordering::Relaxed), 1);
        assert!(!has_unsynced_parent(&raced));

        // `sync_unsynced_under` settles an unsynced nested directory under a subtree root
        // once and does zero syncs once clean.
        let z_root = dir.join("zroot");
        create_dirs(&z_root.join("z1")).unwrap();
        fail(&[SyncDir]);
        assert!(unsettled(create_dirs(&z_root.join("z1/etc")).unwrap_err()));
        fail(&[]);
        syncs.store(0, Ordering::Relaxed);
        let seen = Arc::clone(&syncs);
        let mut synced_any = false;
        watch(
            move |step| {
                if step == SyncDir {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                synced_any = sync_unsynced_under(&z_root).unwrap();
            },
        );
        assert!(synced_any);
        assert_eq!(syncs.load(Ordering::Relaxed), 1);
        assert!(!sync_unsynced_under(&z_root).unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fos_zckc7_7_a_wrong_or_missing_place_changes_nothing() {
        let dir = place("wrong");
        fs::write(dir.join("real"), "mine").unwrap();
        fs::create_dir(dir.join("d")).unwrap();
        std::os::unix::fs::symlink("real", dir.join("link")).unwrap();
        for name in ["d", "link", "missing/f"] {
            let failure = replace(&dir.join(name), b"x", None).unwrap_err();
            assert!(!unsettled(failure), "{name}");
        }
        for name in ["real", "real/below"] {
            let failure = create_dirs(&dir.join(name)).unwrap_err();
            assert!(!unsettled(failure), "{name}");
        }
        assert!(!unsettled(remove(&dir.join("missing")).unwrap_err()));
        // A directory that cannot be opened is not synced, and that is an error.
        assert!(sync_dir_of(&dir.join("missing/f")).is_err());
        assert_eq!(text(&dir.join("real")), "mine");
        assert_eq!(names(&dir), ["d", "link", "real"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Other files of this crate may not make or change a name on their own. The ones
    /// with a number do it so often, for a reason that has nothing to do with
    /// data that must last.
    #[test]
    fn fos_zckc7_7_names_change_only_here() {
        const DIRECT: [&str; 10] = [
            "fs::rename(",
            "fs::remove_file(",
            "fs::remove_dir(",
            "fs::remove_dir_all(",
            "fs::create_dir(",
            "fs::create_dir_all(",
            "fs::write(",
            "File::create",
            "OpenOptions::new()",
            "DirBuilder::new()",
        ];
        let sources = [
            ("agent_plane", include_str!("agent_plane.rs"), 0),
            ("anchors", include_str!("anchors.rs"), 0),
            // A file for a scenario.
            ("approvals", include_str!("approvals.rs"), 1),
            ("atlas", include_str!("atlas.rs"), 0),
            ("audit", include_str!("audit.rs"), 0),
            // A new zone and its files, synced before the zone gets its name, and the
            // directory of a socket.
            ("bus", include_str!("bus.rs"), 3),
            ("bus/mcp", include_str!("bus/mcp.rs"), 0),
            ("bus/turn", include_str!("bus/turn.rs"), 0),
            ("config", include_str!("config.rs"), 0),
            ("confinement", include_str!("confinement.rs"), 0),
            ("contacts", include_str!("contacts.rs"), 0),
            ("crash", include_str!("crash.rs"), 0),
            // It builds damaged profiles for a scenario.
            ("doctor", include_str!("doctor.rs"), 10),
            ("graph", include_str!("graph.rs"), 0),
            ("identity", include_str!("identity.rs"), 0),
            ("json", include_str!("json.rs"), 0),
            // A scenario damages a log.
            ("lib", include_str!("lib.rs"), 1),
            ("mail", include_str!("mail.rs"), 0),
            // The socket of a worker, which ends with the worker.
            ("main", include_str!("main.rs"), 3),
            ("methods", include_str!("methods.rs"), 0),
            ("methods/table", include_str!("methods/table.rs"), 0),
            // Files for a scenario.
            ("migration", include_str!("migration.rs"), 2),
            ("reply", include_str!("reply.rs"), 0),
            ("secrets", include_str!("secrets.rs"), 0),
            ("session", include_str!("session.rs"), 0),
            // Only for tests: a person at another terminal.
            ("terminal", include_str!("../tests/person/terminal.rs"), 0),
            // The working directory of one comparison, which must not exist before, and a lock.
            ("shadow", include_str!("shadow.rs"), 2),
            ("slots", include_str!("slots.rs"), 0),
            // The logs and their slots. Each place that can make one syncs its name.
            ("witness", include_str!("witness.rs"), 8),
            // The lock of a server.
            ("workflow", include_str!("workflow.rs"), 1),
        ];
        for module in include_str!("lib.rs").lines() {
            let module = module.trim_start_matches("pub ").strip_prefix("mod ");
            if let Some(name) = module.and_then(|name| name.strip_suffix(';')) {
                let known = sources.iter().any(|(source, ..)| *source == name);
                assert!(known || name == "durable", "{name} is not searched");
            }
        }
        for (name, text, allowed) in sources {
            let tests = ["#[cfg(test)]\nmod ", "#[cfg(test)]\npub(crate) mod "];
            let ends = tests.iter().filter_map(|head| text.find(head));
            let end = ends.min().unwrap_or(text.len());
            let found = DIRECT.iter().map(|call| text[..end].matches(call).count());
            assert_eq!(found.sum::<usize>(), allowed, "{name}");
        }
    }
}
