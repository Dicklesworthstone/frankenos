//! The one place that replaces, renames and removes files that must outlive a
//! power cut (`fos-zckc7.7`).
//!
//! A new name, a changed name and a removed name are only durable once their
//! directory is synced. If that sync fails, the change is visible and may still
//! be undone by a power cut. So a caller learns which of the two happened.

use crate::witness::{DiskStep, PlaneError, disk};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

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

/// Make the names in the directory of `path` durable.
pub(crate) fn sync_dir_of(path: &Path) -> io::Result<()> {
    disk(DiskStep::SyncDir)?;
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    // The parent of a bare file name is empty and means the current directory.
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    File::open(dir)?.sync_all()
}

/// Remove what this process made for itself, such as a temporary file. It is not
/// part of any promise, so a failure leaves only a stray file.
pub(crate) fn discard(path: &Path) {
    let gone = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        _ => fs::remove_file(path),
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "nothing reads a stray file, and the caller reports its own failure"
    )]
    let _ = gone;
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
    let replaces = fs::symlink_metadata(dest).is_ok();
    if replaces {
        fs::rename(dest, old).map_err(Failure::Unchanged)?;
    }
    if let Err(e) = disk(DiskStep::Rename).and_then(|()| fs::rename(stage, dest)) {
        return Err(match replaces.then(|| fs::rename(old, dest)) {
            Some(Err(back)) => Failure::Unsettled(io::Error::other(format!(
                "{e}, and what was there before could not be put back: {back}"
            ))),
            _ => Failure::Unchanged(e),
        });
    }
    sync_dir_of(dest).map_err(Failure::Unsettled)?;
    if replaces {
        discard(old);
    }
    Ok(())
}

/// Create a directory and the missing ones above it, each durable in its parent.
pub(crate) fn create_dirs(path: &Path) -> Result<(), Failure> {
    let mut missing = Vec::new();
    let mut at = path;
    while !at.as_os_str().is_empty() && !at.is_dir() {
        missing.push(at);
        let Some(parent) = at.parent() else { break };
        at = parent;
    }
    for dir in missing.into_iter().rev() {
        match fs::create_dir(dir) {
            // Another process can have made it in the meantime.
            Err(e) if !dir.is_dir() => return Err(Failure::Unchanged(e)),
            _ => sync_dir_of(dir).map_err(Failure::Unsettled)?,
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
        let name = format!("fos-durable-{name}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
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
            ("crash", include_str!("crash.rs"), 0),
            // It builds damaged profiles for a scenario.
            ("doctor", include_str!("doctor.rs"), 10),
            ("graph", include_str!("graph.rs"), 0),
            ("identity", include_str!("identity.rs"), 0),
            ("json", include_str!("json.rs"), 0),
            // A scenario damages a log.
            ("lib", include_str!("lib.rs"), 1),
            // The socket of a worker, which ends with the worker.
            ("main", include_str!("main.rs"), 3),
            ("methods", include_str!("methods.rs"), 0),
            ("methods/table", include_str!("methods/table.rs"), 0),
            // Files for a scenario.
            ("migration", include_str!("migration.rs"), 2),
            ("reply", include_str!("reply.rs"), 0),
            ("secrets", include_str!("secrets.rs"), 0),
            ("session", include_str!("session.rs"), 0),
            // The working directory of one comparison, which must not exist before, and a lock.
            ("shadow", include_str!("shadow.rs"), 2),
            // The logs and their slots. Each place that can make one syncs its name.
            ("witness", include_str!("witness.rs"), 9),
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
