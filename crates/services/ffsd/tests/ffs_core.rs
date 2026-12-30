//! `fos-by1f`: ext4 images with a journal, served by FrankenFS `ffs-core` through `ffsd`.
//!
//! `mkfs.ext4` makes the image, or `ffsd` itself for one test, and `e2fsck -fn` judges it. What
//! each path must hold comes from [`Model`], which shares no code with the library or the server.
//! Without the tools the tests fail: they have not run. Evidence from here is `Hosted`.
//!
//! To repeat: `cargo test --test ffs_core -- --nocapture`

use asupersync::Cx;
use ffs_block::ByteDevice;
use ffs_core::{Ext4DataMode, Ext4JournalReplayMode, OpenFs, OpenOptions};
use ffs_error::FfsError;
use ffs_types::{ByteOffset, InodeNumber};
use ffsd::device::FfsdError;
use ffsd::ext4_fs::{EntryKind, Ext4Volume};
use ffsd::ffs_core_volume::{Change, FfsCoreVolume, Prepared};
use ffsd::recovery_binding::PersistenceProfile;
use ffsd::server::{
    Ext4SocketServer, ServeOptions, ServedVolume, SocketRequest, encode_hex, send_client_request,
    serve_unix_socket_with_options,
};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

const BLOCK: usize = 4096;

// ── Storage ──────────────────────────────────────────────────────────────

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        Self::under(&std::env::temp_dir())
    }

    fn under(parent: &Path) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!("ffsd-core-{}-{n}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("private scratch directory");
        Self(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove the scratch directory");
    }
}

fn run_tool(command: &mut Command) -> Result<(), String> {
    let output = command.output();
    let name = command.get_program().to_string_lossy();
    let output = output.unwrap_or_else(|e| panic!("DID NOT RUN: `{name}` is needed: {e}"));
    if output.status.success() {
        return Ok(());
    }
    let said = [output.stdout, output.stderr].concat();
    Err(format!("{name}: {}", String::from_utf8_lossy(&said)))
}

fn check_image(image: &Path) -> Result<(), String> {
    run_tool(Command::new("e2fsck").arg("-fn").arg(image))
}

/// A fresh image of 16 MiB with a journal of 4 MiB.
fn format_image(image: &Path) {
    let file = fs::File::create(image).expect("create image");
    file.set_len(16 << 20).expect("size image");
    let args = [
        "-q",
        "-F",
        "-b",
        "4096",
        "-I",
        "256",
        "-N",
        "512",
        "-J",
        "size=4",
        "-L",
        "JOURNALED",
    ];
    run_tool(Command::new("mkfs.ext4").args(args).arg(image)).expect("format");
}

fn formatted() -> Vec<u8> {
    let scratch = Scratch::new();
    let image = scratch.file("fresh.ext4");
    format_image(&image);
    fs::read(&image).expect("read image")
}

#[derive(Clone)]
enum Event {
    Write { at: usize, bytes: Vec<u8> },
    Sync,
}

#[derive(Default)]
struct DiskState {
    bytes: Vec<u8>,
    events: Vec<Event>,
    broken: bool,
}

/// Memory that remembers every write and sync, so that the power can fail after any of them.
#[derive(Clone)]
struct Disk(Arc<Mutex<DiskState>>);

impl Disk {
    fn new(bytes: Vec<u8>) -> Self {
        Self(Arc::new(Mutex::new(DiskState {
            bytes,
            ..DiskState::default()
        })))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, DiskState> {
        self.0.lock().expect("disk")
    }

    fn bytes(&self) -> Vec<u8> {
        self.state().bytes.clone()
    }
}

fn no_io() -> FfsError {
    FfsError::Io(std::io::ErrorKind::UnexpectedEof.into())
}

impl ByteDevice for Disk {
    fn len_bytes(&self) -> u64 {
        self.state().bytes.len() as u64
    }

    fn read_exact_at(&self, _cx: &Cx, at: ByteOffset, buf: &mut [u8]) -> ffs_error::Result<()> {
        let at = at.0 as usize;
        let state = self.state();
        let from = state.bytes.get(at..at + buf.len()).ok_or_else(no_io)?;
        buf.copy_from_slice(from);
        Ok(())
    }

    fn write_all_at(&self, _cx: &Cx, at: ByteOffset, buf: &[u8]) -> ffs_error::Result<()> {
        let at = at.0 as usize;
        let mut state = self.state();
        if state.broken {
            return Err(no_io());
        }
        let to = state.bytes.get_mut(at..at + buf.len()).ok_or_else(no_io)?;
        to.copy_from_slice(buf);
        let bytes = buf.to_vec();
        state.events.push(Event::Write { at, bytes });
        Ok(())
    }

    fn sync(&self, _cx: &Cx) -> ffs_error::Result<()> {
        let mut state = self.state();
        if state.broken {
            return Err(no_io());
        }
        state.events.push(Event::Sync);
        Ok(())
    }
}

/// The storage after the power failed with `cut` events issued. What a sync covered is there. Of
/// the later writes all arrived, or, with a seed, an arbitrary half of their blocks.
fn after_power_failure(base: &[u8], events: &[Event], cut: usize, half: Option<u64>) -> Vec<u8> {
    let synced = events[..cut]
        .iter()
        .rposition(|event| matches!(event, Event::Sync))
        .unwrap_or(0);
    let mut image = base.to_vec();
    for (index, event) in events[..cut].iter().enumerate() {
        let Event::Write { at, bytes } = event else {
            continue;
        };
        for (number, block) in bytes.chunks(BLOCK).enumerate() {
            let arrived = index < synced
                || half.is_none_or(|seed| {
                    let which = seed ^ ((index as u64) << 32 | number as u64);
                    which.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 63 == 0
                });
            if arrived {
                let start = at + number * BLOCK;
                image[start..start + block.len()].copy_from_slice(block);
            }
        }
    }
    image
}

// ── What must be there ───────────────────────────────────────────────────

/// Every path, with the content of a file or `None` for a directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Model(BTreeMap<String, Option<Vec<u8>>>);

impl Model {
    fn apply(&mut self, change: &Change<'_>) {
        match *change {
            Change::Mkdir { path, .. } => {
                for (end, _) in path.match_indices('/').skip(1) {
                    self.0.insert(path[..end].to_owned(), None);
                }
                self.0.insert(path.to_owned(), None);
            }
            Change::Write { path, data } => {
                self.0.insert(path.to_owned(), Some(data.to_vec()));
            }
            Change::Append { path, data } => {
                let file = self.0.entry(path.to_owned()).or_insert(Some(Vec::new()));
                file.as_mut().expect("a file").extend_from_slice(data);
            }
            Change::Unlink { path } | Change::Rmdir { path } => {
                self.0.remove(path).expect("exists");
            }
            Change::Rename { from, to } => {
                let below = format!("{from}/");
                let (moved, kept) = std::mem::take(&mut self.0)
                    .into_iter()
                    .partition(|(path, _)| path == from || path.starts_with(&below));
                let moved: BTreeMap<String, Option<Vec<u8>>> = moved;
                self.0 = kept;
                for (path, node) in moved {
                    self.0.insert(format!("{to}{}", &path[from.len()..]), node);
                }
            }
        }
    }

    /// What a volume shows, without the directory that `mkfs.ext4` makes.
    fn read(volume: &impl ServedVolume) -> Self {
        let mut found = Self::default();
        let mut dirs = vec![String::new()];
        while let Some(dir) = dirs.pop() {
            let listed = volume.list_dir(if dir.is_empty() { "/" } else { &dir });
            for entry in listed.expect("list") {
                let path = format!("{dir}/{}", entry.name);
                if path == "/lost+found" {
                    continue;
                }
                let node = match entry.kind {
                    EntryKind::Directory => {
                        dirs.push(path.clone());
                        None
                    }
                    EntryKind::File => Some(volume.read_file(&path).expect("read")),
                    EntryKind::Other => panic!("{path} is a special file"),
                };
                found.0.insert(path, node);
            }
        }
        found
    }

    fn assert_shown_by(&self, volume: &impl ServedVolume) {
        let found = Self::read(volume);
        let paths = self.0.keys().chain(found.0.keys());
        for path in paths {
            let (expected, shown) = (self.0.get(path), found.0.get(path));
            assert!(
                expected == shown,
                "{path}: expected {}, found {}",
                describe(expected),
                describe(shown)
            );
        }
    }
}

fn describe(node: Option<&Option<Vec<u8>>>) -> String {
    match node {
        None => "nothing".to_owned(),
        Some(None) => "a directory".to_owned(),
        Some(Some(data)) => format!("{} bytes from {:?}", data.len(), data.first()),
    }
}

fn mkdir(path: &str) -> Change<'_> {
    Change::Mkdir {
        path,
        parents: true,
    }
}

fn write<'a>(path: &'a str, data: &'a [u8]) -> Change<'a> {
    Change::Write { path, data }
}

fn append<'a>(path: &'a str, data: &'a [u8]) -> Change<'a> {
    Change::Append { path, data }
}

fn rename<'a>(from: &'a str, to: &'a str) -> Change<'a> {
    Change::Rename { from, to }
}

/// A volume on a fresh disk, and what is on it.
struct Fixture {
    volume: FfsCoreVolume,
    disk: Disk,
    model: Model,
}

impl Fixture {
    fn new() -> Self {
        Self::on(formatted())
    }

    fn on(image: Vec<u8>) -> Self {
        let disk = Disk::new(image);
        let volume = FfsCoreVolume::open(Box::new(disk.clone()), 1).expect("open");
        Self {
            volume,
            disk,
            model: Model::default(),
        }
    }

    fn prepare(&mut self, changes: &[Change<'_>]) -> Result<Prepared, FfsdError> {
        let cx = self.volume.request_cx();
        self.volume.prepare(&cx, changes)
    }

    /// Publish `changes` with one verdict and make them durable.
    fn run(&mut self, changes: &[Change<'_>]) {
        let prepared = self.prepare(changes).expect("prepare");
        self.volume.publish(prepared).expect("publish");
        self.volume.sync().expect("sync");
        for change in changes {
            self.model.apply(change);
        }
    }

    fn check(&self) {
        self.model.assert_shown_by(&self.volume);
        self.volume.fsck_validate().expect("check");
    }

    /// Open what the storage holds as the next server would, and have `e2fsck` judge it.
    fn check_after_restart(self) {
        self.check();
        let bytes = self.disk.bytes();
        drop(self.volume);
        let next = Disk::new(bytes);
        let volume = FfsCoreVolume::open(Box::new(next.clone()), 2).expect("open again");
        self.model.assert_shown_by(&volume);
        drop(volume);
        judge(&next.bytes()).expect("clean image");
    }
}

fn judge(image: &[u8]) -> Result<(), String> {
    let scratch = Scratch::new();
    let path = scratch.file("judged.ext4");
    fs::write(&path, image).expect("write image");
    check_image(&path)
}

// ── Through the socket ───────────────────────────────────────────────────

/// Serve `image` as `ffsd serve` does, and hand `f` a way to ask it.
fn serve<T>(
    image: &Path,
    socket: &Path,
    mount_gen: u64,
    f: impl FnOnce(&dyn Fn(SocketRequest) -> String) -> T,
) -> T {
    std::thread::scope(|threads| {
        let options = ServeOptions::default_for_mount(mount_gen);
        let server = threads.spawn(|| serve_unix_socket_with_options(image, socket, options));
        let start = Instant::now();
        while !socket.exists() {
            // A server that has ended already says why.
            if server.is_finished() {
                panic!("no server: {:?}", server.join());
            }
            assert!(start.elapsed() < Duration::from_secs(60), "no server");
            std::thread::sleep(Duration::from_millis(20));
        }
        let ask = |request| send_client_request(socket, &request).expect("reply");
        // A failed assertion in `f` must not leave the scope waiting for the server.
        let result = catch_unwind(AssertUnwindSafe(|| f(&ask)));
        ask(request("shutdown", ""));
        server.join().expect("server").expect("served");
        result.unwrap_or_else(|failure| resume_unwind(failure))
    })
}

fn request(op: &str, path: &str) -> SocketRequest {
    SocketRequest {
        op: op.to_owned(),
        client_id: "test".to_owned(),
        path: Some(path.to_owned()),
        ..SocketRequest::default()
    }
}

#[test]
fn the_socket_serves_an_image_with_a_journal_and_a_restart_keeps_it() {
    let scratch = Scratch::new();
    // The worker's image directory alone can be longer than a Unix socket address.
    let images = scratch.file(&"nested-image-root-".repeat(6));
    fs::create_dir(&images).expect("image directory");
    let image = images.join("root.ext4");
    // Only the sockets need short names, including the private name used before publication.
    let sockets = Scratch::under(Path::new("/tmp"));
    format_image(&image);
    let big: Vec<u8> = (0..300_000_u32).map(|n| (n % 251) as u8).collect();
    let with = |op, path, data: &[u8]| SocketRequest {
        data_hex: Some(encode_hex(data)),
        ..request(op, path)
    };

    serve(&image, &sockets.file("1"), 1, |ask| {
        let ok = |request: SocketRequest| {
            let reply = ask(request.clone());
            assert!(reply.contains("\"ok\":true"), "{request:?}: {reply}");
            reply
        };
        let refused_as = |code: &str, request: SocketRequest| {
            let reply = ask(request.clone());
            let code = format!("\"code\":\"{code}\"");
            assert!(reply.contains(&code), "{request:?}: {reply}");
        };
        let refused = |request| refused_as("FS_ERROR", request);
        // A path that names nothing.
        let absent = |request| refused_as("NOT_FOUND", request);
        ok(SocketRequest {
            parents: true,
            ..request("mkdir", "/etc/fos")
        });
        ok(with("write", "/etc/fos/big", &big));
        ok(with("write", "/etc/name", b"a longer first version"));
        ok(with("write", "/etc/name", b"second"));
        ok(with("append", "/etc/name", b" and more"));
        ok(request("mkdir", "/tmp"));
        ok(with("write", "/tmp/x", b"x"));
        ok(request("rm", "/tmp/x"));
        ok(request("rmdir", "/tmp"));
        let mut moved = request("mv", "/etc/fos/big");
        moved.dst = Some("/big".to_owned());
        ok(moved);
        assert!(ok(request("ls", "/")).contains("\"name\":\"big\""));
        assert!(!ok(request("ls", "/")).contains("publication"));
        assert!(ok(request("check", "/")).contains("\"label\":\"JOURNALED\""));

        refused(request("mkdir", "/etc"));
        refused(request("rmdir", "/etc"));
        for op in ["rm", "rmdir", "cat", "stat", "ls"] {
            absent(request(op, "/none"));
        }
        refused(request("cat", "/etc"));
        refused(with("write", "/etc", b"a directory"));
        absent(with("write", "/none/x", b"no parent"));
        refused(request("cat", "/.ffs-publication"));
        refused(request("rm", "/.ffs-publication"));
        // Nobody else opens the image meanwhile.
        assert!(matches!(
            FfsCoreVolume::open_file(&image, 9),
            Err(FfsdError::Io(_))
        ));
    });
    check_image(&image).expect("clean image");

    let mut expected = Model::default();
    expected.apply(&mkdir("/etc/fos"));
    expected.apply(&write("/etc/name", b"second and more"));
    expected.apply(&write("/big", &big));
    let volume = FfsCoreVolume::open_file(&image, 2).expect("open again");
    let server = Ext4SocketServer::serving(volume, 2).expect("serve again");
    expected.assert_shown_by(server.volume());
    let stat = server.volume().stat("/big").expect("stat");
    assert_eq!((stat.size, stat.links, stat.mode), (300_000, 1, 0o100_644));
    assert!(stat.extent_count >= 1 && stat.blocks_512 >= 300_000 / 512);
    let root = server.volume().stat("/").expect("stat");
    assert_eq!((root.ino, root.mode), (2, 0o040_755));
    drop(server);

    // An older server, and options that this engine does not have.
    assert!(matches!(
        FfsCoreVolume::open_file(&image, 1),
        Err(FfsdError::StaleMountGeneration {
            expected: 2,
            observed: 1
        })
    ));
    let mut options = ServeOptions::default_for_mount(3);
    options.persistence_profile = PersistenceProfile::DishonestDropFlushes;
    assert!(matches!(
        serve_unix_socket_with_options(&image, &sockets.file("2"), options),
        Err(FfsdError::Io(reason)) if reason.contains("dishonest flush profiles")
    ));
    check_image(&image).expect("clean image");
}

// ── Preparation and verdict ──────────────────────────────────────────────

#[test]
fn a_reader_sees_a_change_only_after_its_verdict_and_a_rival_rename_loses() {
    let mut fixture = Fixture::new();
    fixture.run(&[write("/a", b"content")]);
    let prepared = fixture.prepare(&[rename("/a", "/b")]).expect("prepare");
    fixture.check();
    fixture.volume.sync().expect("a sync beside a preparation");
    fixture.check();

    let rival = fixture.prepare(&[rename("/a", "/c")]);
    assert!(matches!(rival, Err(FfsdError::Conflict(_))), "{rival:?}");
    let rival = fixture.volume.unlink("/a");
    assert!(matches!(rival, Err(FfsdError::Conflict(_))), "{rival:?}");
    fixture.check();

    fixture.volume.abort(prepared).expect("abort");
    fixture.check();
    fixture.run(&[rename("/a", "/c")]);
    fixture.check_after_restart();
}

#[test]
fn a_batch_has_one_verdict_and_separate_items_have_their_own() {
    let mut fixture = Fixture::new();
    fixture.run(&[
        mkdir("/d"),
        write("/d/x", b"x"),
        write("/y", b"y"),
        rename("/y", "/d/y"),
        append("/d/x", b"x"),
    ]);
    fixture.check();

    // The last item cannot be done, so none is.
    let batch = [write("/p", b"p"), Change::Unlink { path: "/none" }];
    assert!(fixture.prepare(&batch).is_err());
    fixture.volume.sync().expect("sync");
    fixture.check();
    fixture.run(&[write("/p", b"p")]);
    assert!(
        fixture
            .prepare(&[Change::Unlink { path: "/none" }])
            .is_err()
    );
    fixture.run(&[write("/q", b"q")]);
    fixture.check_after_restart();
}

#[test]
fn a_cancelled_request_prepares_nothing() {
    let mut fixture = Fixture::new();
    fixture.run(&[write("/a", b"a")]);
    let before = fixture.disk.bytes();
    let cx = fixture.volume.request_cx();
    cx.cancel_with(asupersync::CancelKind::User, Some("the client left"));
    let refused = fixture.volume.prepare(&cx, &[write("/b", b"b")]);
    assert!(
        matches!(refused, Err(FfsdError::ActivationCancelled(_))),
        "{refused:?}"
    );
    fixture.volume.sync().expect("sync");
    assert!(fixture.disk.bytes() == before, "it reached the storage");
    fixture.run(&[write("/b", b"b")]);
    fixture.check_after_restart();
}

/// Of two threads that want one preparation, one to publish it and one to abort it, one gets it.
#[test]
fn cancellation_races_publication_and_the_loser_leaves_nothing() {
    let mut fixture = Fixture::new();
    fixture.run(&[write("/log", b"")]);
    let (mut published, mut aborted) = (0, 0);
    for round in 0..30_u8 {
        let data = [round; 700];
        let change = append("/log", &data);
        let before = fixture.disk.bytes();
        let slot = Mutex::new(Some(fixture.prepare(&[change]).expect("prepare")));
        let volume = Mutex::new(&mut fixture.volume);
        let take = || slot.lock().expect("slot").take();
        let start = Barrier::new(2);
        // One round in three is a real race. In the others it is known who comes first.
        let (publisher_won, canceller_won) = std::thread::scope(|threads| {
            let canceller = threads.spawn(|| {
                let first = (round % 3 == 0).then(take).flatten();
                start.wait();
                let won = first.or_else(|| (round % 3 == 2).then(take).flatten());
                won.map(|it| volume.lock().expect("volume").abort(it).expect("abort"))
                    .is_some()
            });
            let first = (round % 3 == 1).then(take).flatten();
            start.wait();
            let won = first.or_else(|| (round % 3 == 2).then(take).flatten());
            let won = won
                .map(|it| volume.lock().expect("volume").publish(it).expect("publish"))
                .is_some();
            (won, canceller.join().expect("canceller"))
        });
        assert!(publisher_won != canceller_won, "round {round}");
        fixture.volume.sync().expect("sync");
        if publisher_won {
            published += 1;
            fixture.model.apply(&change);
        } else {
            aborted += 1;
            assert!(
                fixture.disk.bytes() == before,
                "round {round} reached the storage"
            );
        }
        fixture.check();
    }
    assert!(
        published >= 10 && aborted >= 10,
        "{published} and {aborted}"
    );
    let (last, durable) = fixture.volume.published_and_durable().expect("numbers");
    assert_eq!((last, durable), (published + 1, published + 1));
    fixture.check_after_restart();
}

/// The first of two preparations is stalled. The second is published and synced meanwhile.
#[test]
fn a_stalled_preparation_neither_blocks_nor_joins_a_later_one() {
    for publish_the_first in [false, true] {
        let mut fixture = Fixture::new();
        // Far enough apart that the two inodes are in different blocks.
        let names: Vec<String> = (0..40).map(|n| format!("/f{n:02}")).collect();
        for name in &names {
            fixture.run(&[write(name, b"start")]);
        }
        let (first, second) = (names[0].as_str(), names[39].as_str());
        let stalled = fixture.prepare(&[append(first, b" one")]).expect("first");
        fixture.run(&[append(second, b" two")]);
        fixture.check();
        assert_eq!(fixture.volume.published_and_durable(), Ok((41, 41)));
        if publish_the_first {
            fixture.volume.publish(stalled).expect("publish");
            assert_eq!(fixture.volume.published_and_durable(), Ok((42, 41)));
            fixture.volume.sync().expect("sync");
            assert_eq!(fixture.volume.published_and_durable(), Ok((42, 42)));
            fixture.model.apply(&append(first, b" one"));
        } else {
            fixture.volume.abort(stalled).expect("abort");
        }
        fixture.check_after_restart();
    }
}

/// Each volume counts its preparations from one, so those of two volumes have equal keys.
#[test]
fn a_verdict_on_a_preparation_of_another_volume_touches_nothing() {
    for publish in [false, true] {
        let (mut elsewhere, mut fixture) = (Fixture::new(), Fixture::new());
        let foreign = elsewhere.prepare(&[write("/foreign", b"foreign")]);
        let foreign = foreign.expect("prepare elsewhere");
        let own = write("/own", b"own");
        let mine = fixture.prepare(&[own]).expect("prepare");
        let refused = if publish {
            fixture.volume.publish(foreign).map(drop)
        } else {
            fixture.volume.abort(foreign)
        };
        assert!(
            matches!(refused, Err(FfsdError::TxNotFound(_))),
            "{refused:?}"
        );
        // The volume still serves, and its own preparation still waits for its verdict.
        fixture.check();
        fixture.volume.publish(mine).expect("publish");
        fixture.volume.sync().expect("sync");
        fixture.model.apply(&own);
        fixture.check_after_restart();
    }
}

#[test]
fn a_change_too_large_for_the_journal_is_refused_whole() {
    let mut fixture = Fixture::new();
    fixture.run(&[write("/a", b"small")]);
    let large = vec![7; 5 << 20];
    let refused = fixture.volume.write_file("/a", &large);
    assert!(matches!(refused, Err(FfsdError::Io(_))), "{refused:?}");
    fixture.check();
    fixture.run(&[write("/a", b"other")]);
    fixture.check_after_restart();
}

// ── Failures of the storage ──────────────────────────────────────────────

#[test]
fn after_a_failed_boundary_nothing_is_served_until_the_image_is_opened_again() {
    let mut fixture = Fixture::new();
    fixture.run(&[write("/a", b"old")]);
    fixture.disk.state().broken = true;
    let unknown = fixture.volume.write_file("/a", b"new");
    assert!(matches!(unknown, Err(FfsdError::Stopped(_))), "{unknown:?}");
    fixture.disk.state().broken = false;
    let stopped = |result| matches!(result, Err(FfsdError::Stopped(_)));
    assert!(stopped(fixture.volume.read_file("/a").map(drop)));
    assert!(stopped(fixture.volume.stat("/a").map(drop)));
    assert!(stopped(fixture.volume.list_dir("/").map(drop)));
    assert!(stopped(fixture.volume.write_file("/b", b"b").map(drop)));
    assert!(stopped(fixture.volume.sync()));
    let numbers = fixture.volume.published_and_durable();
    assert!(stopped(numbers.map(drop)));

    let next = Disk::new(fixture.disk.bytes());
    let volume = FfsCoreVolume::open(Box::new(next.clone()), 2).expect("open again");
    let content = volume.read_file("/a").expect("read");
    assert!(content == b"old" || content == b"new", "{content:?}");
    drop(volume);
    judge(&next.bytes()).expect("clean image");
}

/// A file lost its last name while somebody had it open, and then its server died. Nobody has it
/// open after that, so the next server gives its inode and its blocks back.
#[test]
fn what_an_open_file_without_a_name_held_is_free_after_a_restart() {
    let mut fixture = Fixture::new();
    fixture.run(&[write("/kept", b"kept")]);
    let before = fixture.volume.fsck_validate().expect("check");
    let content = [b'g'; 5 * BLOCK];
    let written = fixture
        .volume
        .write_file("/gone", &content)
        .expect("a file of five blocks");

    // `ffsd` keeps no file open for a client, so the server that dies is the library alone.
    let disk = Disk::new(fixture.disk.bytes());
    let cx = fixture.volume.request_cx();
    let options = OpenOptions {
        ext4_journal_replay_mode: Ext4JournalReplayMode::Apply,
        ext4_data_mode: Some(Ext4DataMode::Journal),
        ..OpenOptions::default()
    };
    let mut dying = OpenFs::from_device(&cx, Box::new(disk.clone()), &options).expect("open");
    dying.enable_writes(&cx).expect("enable writes");
    assert!(dying.attach_ext4_internal_jbd2_writer(&cx).expect("attach"));
    let root = InodeNumber(2);
    let gone = dying.lookup(&cx, root, OsStr::new("gone")).expect("lookup");
    assert_eq!(gone.ino.0, u64::from(written));
    dying.install_open_handle_oracle(Arc::new(move |ino| u64::from(ino == gone.ino)));
    dying.unlink(&cx, root, OsStr::new("gone")).expect("unlink");
    dying.sync_all_to_device(&cx).expect("sync");
    let held = dying.statfs(&cx, root).expect("statfs");
    drop(dying);
    // Otherwise the test would show nothing.
    assert_eq!(held.blocks_free + 5, u64::from(before.free_blocks));
    assert_eq!(held.files_free + 1, u64::from(before.free_inodes));

    let next = FfsCoreVolume::open(Box::new(disk.clone()), 2).expect("open again");
    fixture.model.assert_shown_by(&next);
    let after = next.fsck_validate().expect("check");
    assert_eq!(
        (after.free_blocks, after.free_inodes),
        (before.free_blocks, before.free_inodes)
    );
    drop(next);
    judge(&disk.bytes()).expect("clean image");
}

/// Let the power fail after every write and sync of a run that starts with the fresh image
/// `formatted`, and open what is left. Each image must show the first `n` changes, with `n` at
/// least the number that had been acknowledged. Returns the number of images, or the first one
/// that is wrong.
fn power_failures(formatted: Vec<u8>, settle: bool) -> Result<usize, String> {
    let long = vec![b'l'; 20_000];
    let changes = [
        mkdir("/d"),
        write("/d/a", &long),
        write("/d/a", b"short"),
        append("/d/a", b" and longer"),
        rename("/d/a", "/b"),
        write("/c", b"c"),
        rename("/c", "/b"),
        Change::Unlink { path: "/b" },
        Change::Rmdir { path: "/d" },
    ];
    let mut fixture = Fixture::on(formatted);
    let base = {
        let mut state = fixture.disk.state();
        state.events.clear();
        state.bytes.clone()
    };
    let mut models = vec![Model::default()];
    let mut acknowledged = Vec::new();
    for change in &changes {
        let prepared = fixture.prepare(&[*change]).expect("prepare");
        fixture.volume.publish(prepared).expect("publish");
        if settle {
            fixture.volume.sync().expect("sync");
        }
        acknowledged.push(fixture.disk.state().events.len());
        let mut next = models[models.len() - 1].clone();
        next.apply(change);
        models.push(next);
    }
    let events = fixture.disk.state().events.clone();

    let open_after = |cut: usize, half: Option<u64>| -> Result<(), String> {
        let place = format!("cut {cut} of {}, half {half:?}", events.len());
        let disk = Disk::new(after_power_failure(&base, &events, cut, half));
        let volume = FfsCoreVolume::open(Box::new(disk.clone()), 2)
            .map_err(|e| format!("{place}: does not open: {e}"))?;
        let told = acknowledged.iter().filter(|count| **count <= cut).count();
        let (published, _) = volume.published_and_durable().map_err(|e| e.to_string())?;
        let shown = Model::read(&volume);
        drop(volume);
        if (published as usize) < told {
            return Err(format!(
                "{place}: {told} changes acknowledged, {published} there"
            ));
        }
        if models.get(published as usize) != Some(&shown) {
            return Err(format!("{place}: not the state after {published} changes"));
        }
        judge(&disk.bytes()).map_err(|e| format!("{place}: {e}"))
    };
    let cases: Vec<(usize, Option<u64>)> = (0..=events.len())
        .flat_map(|cut| [(cut, None), (cut, Some(cut as u64 * 7 + 1))])
        .collect();
    std::thread::scope(|threads| {
        let workers: Vec<_> = (0..4)
            .map(|worker| {
                let mine = cases.iter().skip(worker).step_by(4);
                let open_after = &open_after;
                threads.spawn(move || {
                    mine.map(|(cut, half)| open_after(*cut, *half).map(|()| 1))
                        .sum::<Result<usize, String>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("worker"))
            .sum()
    })
}

#[test]
fn a_power_failure_at_any_point_keeps_a_prefix_with_every_acknowledged_change() {
    let images = power_failures(formatted(), true).expect("every image");
    println!("{images} images after a power failure");
    // At least one write and one sync for each change, and two images for each.
    assert!(images >= 9 * 4, "only {images}");
}

/// The control: a server that answers before its journal boundary is found out.
#[test]
fn a_reply_before_the_journal_boundary_is_noticed() {
    let found = power_failures(formatted(), false).expect_err("a defect");
    assert!(found.contains("acknowledged"), "{found}");
}

// ── An image from `ffsd ext4-format` ─────────────────────────────────────

#[test]
fn an_image_that_ffsd_formats_has_a_journal_that_works() {
    let scratch = Scratch::new();
    let image = scratch.file("own.ext4");
    let report = Ext4Volume::create_journaled_file(&image, 4096, 1024, "OWN").expect("format");
    // 13 blocks of metadata, with the root directory, and the journal.
    assert_eq!(report.free_blocks, 4096 - 13 - 1024);
    let bytes = fs::read(&image).expect("read image");
    judge(&bytes).expect("clean image");
    // s_feature_compat: a journal, and extended attributes, which the library may keep in their own block.
    assert_eq!(bytes[1024 + 0x5C..1024 + 0x60], 0x000C_u32.to_le_bytes());
    // s_default_mount_opts: whoever mounts the image chooses, not the formatter.
    assert_eq!(bytes[1024 + 0x100..1024 + 0x104], [0; 4]);
    // The engine that knows no journal must not write to it.
    assert!(Ext4Volume::open_bytes(&bytes).is_err());

    let images = power_failures(bytes.clone(), true).expect("every image");
    assert!(images >= 9 * 4, "only {images}");

    // The control: without its first block the journal is found missing.
    let mut broken = bytes;
    broken[13 * BLOCK..14 * BLOCK].fill(0);
    judge(&broken).expect_err("a journal without a header");
    let opened = FfsCoreVolume::open(Box::new(Disk::new(broken)), 1);
    assert!(opened.is_err(), "opened without a journal header");

    for blocks in [0, 1023, 4084, 4096, u32::MAX] {
        let refused = scratch.file("refused.ext4");
        let made = Ext4Volume::create_journaled_file(&refused, 4096, blocks, "OWN");
        assert!(made.is_err(), "a journal of {blocks} blocks");
        assert!(!refused.exists(), "a file for a journal of {blocks} blocks");
    }
}
