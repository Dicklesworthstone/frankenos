//! `STO.05 G1` (`fos-7tr81`: `fos-by1f`, `fos-cn1w`, `fos-ea7s`, `fos-g6br`,
//! `fos-gknz`, `fos-h3x2`, `fos-mhng`, `fos-x7yw`, `fos-3gdx`) unit + integration tests.
#![forbid(unsafe_code)]

use ffsd::device::{ByteDevice, FfsdError, HostedImageDevice, SimByteDevice};
use ffsd::ext4::{FfsdServer, JournalOp, cut_and_recover_sim, recover_ext4_image};
use ffsd::run_sto05_integrated;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_IMG: AtomicU64 = AtomicU64::new(1);

fn temp_img(tag: &str) -> PathBuf {
    let n = NEXT_IMG.fetch_add(1, Ordering::SeqCst);
    PathBuf::from(format!(
        "/tmp/fos-ffsd-{}-{n}-{tag}.img",
        std::process::id()
    ))
}

struct CleanupFile(PathBuf);
impl Drop for CleanupFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn fos_by1f_interleaved_mount_activations_and_isolated_cancel() {
    let mut srv =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-by1f"), 1, 4).expect("mount");
    srv.open_activation("c-alpha");
    srv.open_activation("c-beta");
    srv.poll_activation("c-alpha", 100).expect("a1");
    srv.poll_activation("c-beta", 200).expect("b1");
    srv.cancel_activation("c-beta");
    assert!(matches!(
        srv.poll_activation("c-beta", 300),
        Err(FfsdError::ActivationCancelled(_))
    ));
    srv.poll_activation("c-alpha", 150).expect("a2");
    let a = srv.activation("c-alpha").expect("a");
    let b = srv.activation("c-beta").expect("b");
    assert_eq!((a.poll_count, a.charged_bytes), (2, 250));
    assert_eq!((b.poll_count, b.charged_bytes), (1, 200));
}

#[test]
fn fos_cn1w_redirty_before_old_completion_preserves_newer_dirty_version() {
    let mut srv =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-cn1w"), 1, 4).expect("mount");
    assert_eq!(srv.dirty_page("f.dat", 0, b"v1").unwrap(), 1);
    let t1 = srv.submit_page_writeback("f.dat", 0).expect("submit v1");
    assert_eq!(srv.dirty_page("f.dat", 0, b"v2-newer").unwrap(), 2);
    let fully_clean = srv
        .complete_writeback_ticket(t1.ticket_id)
        .expect("complete t1");
    assert!(!fully_clean, "newer dirty version v2 must remain dirty");
    let pg = srv.page("f.dat", 0).expect("page");
    assert!(pg.dirty);
    assert_eq!(pg.version, 2);
    assert_eq!(pg.bytes.as_slice(), b"v2-newer");
    assert!(srv.ticket(t1.ticket_id).expect("t1").settled);
}

#[test]
fn fos_gknz_zero_allocation_dirty_ram_drain_and_fos_h3x2_uncovered_fsync_error() {
    let mut srv =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-gknz"), 1, 4).expect("mount");
    for p in 0..8u64 {
        srv.dirty_page("bulk.bin", p, &[p as u8; 128]).unwrap();
    }
    let (drained, allocs, depth) = srv.drain_dirty_zero_alloc().expect("zero-alloc drain");
    assert_eq!(drained, 8);
    assert_eq!(allocs, 0);
    assert_eq!(depth, 0);

    // `fos-h3x2`: inject error on pre-cutoff page while later writes succeed -> fsync MUST report error!
    srv.dirty_page("bad.bin", 12, b"fail-me").unwrap();
    let bad_lba = srv.page("bad.bin", 12).expect("bad page").lba;
    srv.device_mut().inject_write_error_on(bad_lba);
    assert!(matches!(
        srv.submit_page_writeback("bad.bin", 12),
        Err(FfsdError::InjectedWriteError { .. })
    ));
    srv.dirty_page("good.bin", 13, b"succeed-later").unwrap();
    let _ = srv
        .submit_page_writeback("good.bin", 13)
        .expect("later write ok");
    assert!(matches!(
        srv.fsync_root(),
        Err(FfsdError::UncoveredWriteError { lba, .. }) if lba == bad_lba
    ));

    // Regression: distinct files at the same page_idx get distinct LBAs, and failed
    // zero-alloc drain MUST leave dirty pages marked dirty + latch uncovered errors!
    let mut srv_col =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-col"), 1, 4).expect("mount");
    srv_col.dirty_page("alpha.bin", 0, b"ALPHA").unwrap();
    srv_col.dirty_page("beta.bin", 0, b"BETA").unwrap();
    let lba_a = srv_col.page("alpha.bin", 0).expect("a").lba;
    let lba_b = srv_col.page("beta.bin", 0).expect("b").lba;
    assert_ne!(
        lba_a, lba_b,
        "distinct files at same page_idx must not collide on LBA"
    );
    srv_col.device_mut().inject_write_error_on(lba_b);
    assert!(matches!(
        srv_col.drain_dirty_zero_alloc(),
        Err(FfsdError::InjectedWriteError { lba, .. }) if lba == lba_b
    ));
    assert!(
        srv_col.page("alpha.bin", 0).expect("a").dirty,
        "failed drain must not prematurely clear earlier page's dirty bit before sync"
    );
    assert!(matches!(
        srv_col.fsync_root(),
        Err(FfsdError::UncoveredWriteError { lba, .. }) if lba == lba_b
    ));

    // Batch N31 (F10): non-injected real I/O errors (`FfsdError::Io`) during writeback
    // and zero-alloc drain MUST also be latched into `uncovered_errors` so `fsync_root()` fails closed!
    struct FailHomeIoDev {
        inner: SimByteDevice,
        fail_home: bool,
    }
    impl ffsd::device::ByteDevice for FailHomeIoDev {
        fn device_id(&self) -> &str {
            self.inner.device_id()
        }
        fn block_count(&self) -> u64 {
            self.inner.block_count()
        }
        fn read_block(
            &self,
            lba: u64,
            out: &mut [u8; ffsd::device::BLOCK_SIZE],
        ) -> Result<(), FfsdError> {
            self.inner.read_block(lba, out)
        }
        fn write_block(
            &mut self,
            lba: u64,
            region: ffsd::device::BlockRegion,
            data: &[u8; ffsd::device::BLOCK_SIZE],
        ) -> Result<(), FfsdError> {
            if self.fail_home && region == ffsd::device::BlockRegion::HomeSector {
                return Err(FfsdError::Io("simulated EIO".into()));
            }
            self.inner.write_block(lba, region, data)
        }
        fn sync(&mut self) -> Result<(), FfsdError> {
            self.inner.sync()
        }
        fn snapshot_durable_bytes(&self) -> Result<Vec<u8>, FfsdError> {
            self.inner.snapshot_durable_bytes()
        }
    }
    let dev_io = FailHomeIoDev {
        inner: SimByteDevice::new("sim-eio"),
        fail_home: true,
    };
    let mut srv_eio = FfsdServer::format_and_mount(dev_io, 1, 4).expect("mount eio");
    srv_eio.dirty_page("io.bin", 0, b"DATA").unwrap();
    let io_lba = srv_eio.page("io.bin", 0).expect("io page").lba;
    assert!(matches!(
        srv_eio.submit_page_writeback("io.bin", 0),
        Err(FfsdError::Io(_))
    ));
    assert!(matches!(
        srv_eio.fsync_root(),
        Err(FfsdError::UncoveredWriteError { lba, .. }) if lba == io_lba
    ));

    let dev_drain_eio = FailHomeIoDev {
        inner: SimByteDevice::new("sim-drain-eio"),
        fail_home: true,
    };
    let mut srv_deio = FfsdServer::format_and_mount(dev_drain_eio, 1, 4).expect("mount deio");
    srv_deio.dirty_page("drain.bin", 0, b"DRAIN").unwrap();
    let drain_lba = srv_deio.page("drain.bin", 0).expect("drain page").lba;
    assert!(matches!(
        srv_deio.drain_dirty_zero_alloc(),
        Err(FfsdError::Io(_))
    ));
    assert!(matches!(
        srv_deio.fsync_root(),
        Err(FfsdError::UncoveredWriteError { lba, .. }) if lba == drain_lba
    ));
}

#[test]
fn fos_x7yw_fos_ea7s_fos_g6br_ucr37_private_abort_and_journal_prefix_recovery() {
    let mut srv =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-ucr37"), 3, 4).expect("mount");
    srv.open_activation("c1");
    for (oid, name, body) in [("op1", "left", b"LEFT"), ("op2", "right", b"RGHT")] {
        srv.prepare_private(
            "c1",
            3,
            oid,
            JournalOp::CreateWrite {
                name: name.into(),
                content: body.to_vec(),
                synced: true,
            },
        )
        .expect("prep");
        srv.publish_private(oid, true).expect("pub");
    }

    // Stale mount generation refused (`FOS-INV-50`).
    assert!(matches!(
        srv.prepare_private(
            "c1",
            2,
            "op-stale",
            JournalOp::Unlink {
                name: "left".into()
            }
        ),
        Err(FfsdError::StaleMountGeneration {
            expected: 3,
            observed: 2
        })
    ));

    // `fos-x7yw`: Abort privately prepared rename, then resume preparer -> preserves both old names!
    srv.prepare_private(
        "c1",
        3,
        "op-ren",
        JournalOp::Rename {
            old_name: "left".into(),
            new_name: "right".into(),
        },
    )
    .expect("prep rename");
    assert_eq!(srv.staged_reservations(), 1);
    srv.abort_private("op-ren").expect("abort rename");
    assert_eq!(srv.staged_reservations(), 0);
    assert!(matches!(
        srv.publish_private("op-ren", true),
        Err(FfsdError::TxAborted(_))
    ));
    assert_eq!(
        srv.files().get("left").map(Vec::as_slice),
        Some(b"LEFT".as_slice())
    );
    assert_eq!(
        srv.files().get("right").map(Vec::as_slice),
        Some(b"RGHT".as_slice())
    );

    // `fos-ea7s`: Power cut between journal writes recovers exact contiguous committed prefix!
    let rec = cut_and_recover_sim(srv.device(), srv.device().history().len()).expect("recover");
    assert_eq!(rec.watermark_lsn, 2);
    assert_eq!(rec.committed_ops.len(), 2);

    // `fos-g6br`: Kill before publication vs after commit with lost notification!
    srv.prepare_private(
        "c1",
        3,
        "op-before-pub",
        JournalOp::CreateWrite {
            name: "unpub".into(),
            content: b"NO".to_vec(),
            synced: true,
        },
    )
    .expect("prep before pub");
    let before =
        recover_ext4_image(&srv.device().snapshot_durable_bytes().expect("snap")).expect("rec");
    assert!(!before.files.contains_key("unpub"));
    srv.prepare_private(
        "c1",
        3,
        "op-after-commit",
        JournalOp::CreateWrite {
            name: "committed".into(),
            content: b"OK".to_vec(),
            synced: true,
        },
    )
    .expect("prep after commit");
    let _lsn = srv.publish_private("op-after-commit", true).expect("pub");
    let after =
        recover_ext4_image(&srv.device().snapshot_durable_bytes().expect("snap")).expect("rec");
    assert_eq!(
        after.files.get("committed").map(Vec::as_slice),
        Some(b"OK".as_slice())
    );

    // Regression: oversized journal payload (> 4 KiB slot) and delimiter-injected op_id/path
    // MUST fail closed instead of silently truncating or corrupting the journal record!
    assert!(matches!(
        srv.prepare_private(
            "c1",
            3,
            "bad\tid",
            JournalOp::CreateWrite {
                name: "ok".into(),
                content: b"x".to_vec(),
                synced: true,
            },
        ),
        Err(FfsdError::CorruptJournal(_))
    ));
    srv.prepare_private(
        "c1",
        3,
        "op-oversize",
        JournalOp::CreateWrite {
            name: "too_big.bin".into(),
            content: vec![0x5Au8; 2500],
            synced: true,
        },
    )
    .expect("prep oversize");
    assert!(matches!(
        srv.publish_private("op-oversize", true),
        Err(FfsdError::CorruptJournal(_))
    ));

    // Fresh-eyes regressions: unbounded truncate len must fail closed before resize OOM,
    // and conflicting duplicate committed LSNs in the journal ring must fail closed.
    assert!(matches!(
        srv.prepare_private(
            "c1",
            3,
            "op-huge-trunc",
            JournalOp::Truncate {
                name: "left".into(),
                new_len: usize::MAX,
            },
        ),
        Err(FfsdError::CorruptJournal(_))
    ));
    let mut dup_img = srv.device().snapshot_durable_bytes().expect("snap");
    // Copy committed slot 1 (LSN 1) with a forged second op at slot 10 carrying the same LSN 1
    // by creating a second valid committed LSN-1 block from another server.
    let mut srv_alt =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-alt"), 3, 4).expect("mount");
    srv_alt.open_activation("c1");
    srv_alt
        .prepare_private(
            "c1",
            3,
            "op-conflict",
            JournalOp::CreateWrite {
                name: "conflict".into(),
                content: b"EVIL".to_vec(),
                synced: true,
            },
        )
        .expect("prep alt");
    srv_alt
        .publish_private("op-conflict", true)
        .expect("pub alt");
    let alt_img = srv_alt.device().snapshot_durable_bytes().expect("alt snap");
    let blk_sz = ffsd::device::BLOCK_SIZE;
    let src_off = (ffsd::ext4::JOURNAL_START_LBA as usize) * blk_sz;
    let dst_off = (ffsd::ext4::JOURNAL_START_LBA as usize + 10) * blk_sz;
    dup_img[dst_off..dst_off + blk_sz].copy_from_slice(&alt_img[src_off..src_off + blk_sz]);
    assert!(matches!(
        recover_ext4_image(&dup_img),
        Err(FfsdError::CorruptJournal(_))
    ));

    // Batch N31 (F8/F9):
    // (a) Remounting preserves `committed_ops` so reusing an already-committed `op_id`
    //     within the same `mount_gen` fails closed with `TxAlreadyPublished` (`FOS-INV-50`).
    let mut remounted = FfsdServer::remount_from_device(srv.device().clone(), 4).expect("remount");
    remounted.open_activation("c1");
    assert!(matches!(
        remounted.prepare_private(
            "c1",
            3,
            "op1",
            JournalOp::CreateWrite {
                name: "dup".into(),
                content: b"DUP".to_vec(),
                synced: true,
            },
        ),
        Err(FfsdError::TxAlreadyPublished(_))
    ));

    // (b) Reformatting a previously populated device scrubs old journal slots AND binds
    //     journal records to `mount_gen` so pre-format commits NEVER resurrect on recovery!
    let mut reused_dev = srv.device().clone();
    ffsd::ext4::format_ext4_root(&mut reused_dev, 9).expect("reformat gen 9");
    let fresh_img = reused_dev.snapshot_durable_bytes().expect("snap gen 9");
    let rec_fresh = recover_ext4_image(&fresh_img).expect("recover gen 9");
    assert_eq!(rec_fresh.mount_gen, 9);
    assert_eq!(rec_fresh.watermark_lsn, 0);
    assert!(rec_fresh.files.is_empty());

    // Even if a raw stale journal block from gen 3 is copied back onto gen 9, MAC binding rejects it!
    let mut grafted = fresh_img.clone();
    let old_img = srv.device().snapshot_durable_bytes().expect("snap gen 3");
    grafted[src_off..src_off + blk_sz].copy_from_slice(&old_img[src_off..src_off + blk_sz]);
    let rec_grafted = recover_ext4_image(&grafted).expect("recover grafted");
    assert_eq!(rec_grafted.watermark_lsn, 0);
    assert!(rec_grafted.files.is_empty());
}

#[test]
fn fos_mhng_fos_3gdx_hosted_ext4_remount_and_python_e2e_harness() {
    let img = CleanupFile(temp_img("mhng"));
    let report = run_sto05_integrated(&img.0).expect("sto05 integrated");
    assert!(report.contains("\"all_passed\":true"), "report: {report}");

    let hdev = HostedImageDevice::open_existing("hosted-ext4-root", &img.0).expect("reopen");
    let offline =
        recover_ext4_image(&hdev.snapshot_durable_bytes().expect("snap")).expect("offline");
    let remounted = FfsdServer::remount_from_device(hdev, 4).expect("remount");
    assert_eq!(offline.files, *remounted.files());

    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
    let repo_root = std::env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .nth(3)
                .expect("repo root")
                .to_path_buf()
        });
    let out = Command::new("python3")
        .arg("-B")
        .arg(repo_root.join("scripts/test_sto05_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .output()
        .expect("run scripts/test_sto05_e2e.py");
    assert!(
        out.status.success(),
        "test_sto05_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Reality Check §4C / Priority 4: real standard Linux-interoperable ext4 volume
    // formatting, nested dirs, multi-block files, CLI roundtrip, reboot survival,
    // reclamation, independent fsck oracle, and native `e2fsck -fn` check when available!
    verify_standard_ext4_volume_and_reboot_persistence(&bin);
}

fn verify_standard_ext4_volume_and_reboot_persistence(ffsd_bin: &str) {
    use ffsd::ext4_fs::{DEFAULT_VOLUME_BLOCKS, EntryKind, Ext4Volume};

    let ext4_img = CleanupFile(temp_img("std-ext4"));
    let mut vol = Ext4Volume::create_file(&ext4_img.0, DEFAULT_VOLUME_BLOCKS, "FrankenOS")
        .expect("format standard ext4");
    let baseline = vol.fsck_validate().expect("baseline fsck");
    assert!(baseline.valid);
    assert_eq!(baseline.used_dirs, 1);

    vol.mkdir_p("/etc").expect("mkdir /etc");
    vol.mkdir_p("/home/agent").expect("mkdir /home/agent");
    vol.write_file(
        "/etc/os-release",
        b"NAME=\"FrankenOS\"\nVERSION=\"0.1-g1\"\n",
    )
    .expect("write /etc/os-release");
    vol.write_file("/home/agent/test.txt", b"hello\n")
        .expect("write /home/agent/test.txt");

    // Multi-block file spanning 3 × 4 KiB blocks (10,240 bytes) to exercise extent runs!
    let big_payload: Vec<u8> = (0..10_240u32)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    vol.write_file("/home/agent/big.bin", &big_payload)
        .expect("write multi-block big.bin");
    let pre_reboot = vol.fsck_validate().expect("pre-reboot fsck");
    assert_eq!(pre_reboot.reachable_dirs, 4); // /, /etc, /home, /home/agent
    assert_eq!(pre_reboot.reachable_files, 3);
    drop(vol);

    // Simulate full reboot: open completely fresh from disk image and verify every byte!
    let mut rebooted = Ext4Volume::open_file(&ext4_img.0).expect("reopen after reboot");
    let post_reboot = rebooted.fsck_validate().expect("post-reboot fsck");
    assert_eq!(post_reboot, pre_reboot);
    assert_eq!(
        rebooted
            .read_file("/etc/os-release")
            .expect("read os-release"),
        b"NAME=\"FrankenOS\"\nVERSION=\"0.1-g1\"\n"
    );
    assert_eq!(
        rebooted
            .read_file("/home/agent/test.txt")
            .expect("read test.txt"),
        b"hello\n"
    );
    assert_eq!(
        rebooted
            .read_file("/home/agent/big.bin")
            .expect("read big.bin"),
        big_payload
    );

    // Run real Linux `e2fsck -fn` if installed on the execution host (e.g. RCH Linux workers)!
    for e2fsck_path in ["/sbin/e2fsck", "/usr/sbin/e2fsck", "e2fsck"] {
        if let Ok(check) = Command::new(e2fsck_path)
            .args(["-f", "-n"])
            .arg(&ext4_img.0)
            .output()
        {
            assert!(
                check.status.success(),
                "{e2fsck_path} -fn rejected ffsd ext4 image (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
                check.status.code(),
                String::from_utf8_lossy(&check.stdout),
                String::from_utf8_lossy(&check.stderr)
            );
            break;
        }
    }

    // Exercise append, cross-directory rename, overwrite, unlink, rmdir, and exact reclamation!
    rebooted
        .append_file("/home/agent/test.txt", b"world\n")
        .expect("append");
    assert_eq!(
        rebooted.read_file("/home/agent/test.txt").unwrap(),
        b"hello\nworld\n"
    );
    rebooted
        .rename("/home/agent/test.txt", "/etc/moved.txt")
        .expect("cross-dir rename");
    assert!(rebooted.read_file("/home/agent/test.txt").is_err());
    assert_eq!(
        rebooted.read_file("/etc/moved.txt").unwrap(),
        b"hello\nworld\n"
    );
    let ls_etc = rebooted.list_dir("/etc").expect("list /etc");
    assert_eq!(
        ls_etc
            .iter()
            .map(|e| (e.name.as_str(), e.kind))
            .collect::<Vec<_>>(),
        vec![
            ("moved.txt", EntryKind::File),
            ("os-release", EntryKind::File),
        ]
    );
    rebooted.unlink("/etc/moved.txt").expect("unlink moved.txt");
    rebooted
        .unlink("/etc/os-release")
        .expect("unlink os-release");
    rebooted
        .unlink("/home/agent/big.bin")
        .expect("unlink big.bin");
    rebooted.rmdir("/etc").expect("rmdir /etc");
    rebooted.rmdir("/home/agent").expect("rmdir /home/agent");
    rebooted.rmdir("/home").expect("rmdir /home");
    let reclaimed = rebooted.fsck_validate().expect("post-reclaim fsck");
    assert_eq!(reclaimed.free_blocks, baseline.free_blocks);
    assert_eq!(reclaimed.free_inodes, baseline.free_inodes);
    assert_eq!(reclaimed.used_dirs, baseline.used_dirs);
    drop(rebooted);

    // Exercise the real `ffsd` CLI ext4 subcommands end-to-end!
    let cli_img = CleanupFile(temp_img("std-ext4-cli"));
    let img_arg = cli_img.0.to_str().expect("utf8 path");
    for argv in [
        vec!["ext4-format", "--image", img_arg, "--label", "FOSROOT"],
        vec!["ext4-mkdir", "--image", img_arg, "-p", "/home/agent"],
        vec![
            "ext4-write",
            "--image",
            img_arg,
            "/home/agent/test.txt",
            "--data",
            "hello\n",
        ],
        vec!["ext4-check", "--image", img_arg],
    ] {
        let res = Command::new(ffsd_bin)
            .args(&argv)
            .output()
            .expect("ffsd cli");
        assert!(
            res.status.success(),
            "ffsd {:?} failed: {}",
            argv,
            String::from_utf8_lossy(&res.stderr)
        );
    }
    let cat_out = Command::new(ffsd_bin)
        .args(["ext4-cat", "--image", img_arg, "/home/agent/test.txt"])
        .output()
        .expect("ffsd ext4-cat");
    assert!(cat_out.status.success());
    assert_eq!(cat_out.stdout, b"hello\n");
}

#[test]
fn fos_7tr81_ext4_socket_server_idempotency_fencing_and_corrupt_refusal() {
    use ffsd::ext4_fs::{DEFAULT_VOLUME_BLOCKS, Ext4Volume};
    use ffsd::server::{Ext4SocketServer, encode_hex};

    let img = CleanupFile(temp_img("sock-srv"));
    let vol =
        Ext4Volume::create_file(&img.0, DEFAULT_VOLUME_BLOCKS, "FOSOCK").expect("format ext4");
    drop(vol);

    let mut srv = Ext4SocketServer::open(&img.0, 3).expect("open valid ext4");
    let r1 = srv.handle_line(
        "{\"op\":\"mkdir\",\"client_id\":\"c1\",\"mount_gen\":3,\"op_id\":\"m1\",\"path\":\"/home/agent\",\"parents\":true}",
    );
    assert!(
        r1.contains("\"ok\":true") && r1.contains("\"replayed\":false"),
        "{r1}"
    );

    // Identical op_id replays without bumping durable_seq.
    let seq_after_m1 = srv.durable_seq();
    let r1_dup = srv.handle_line(
        "{\"op\":\"mkdir\",\"client_id\":\"c1\",\"mount_gen\":3,\"op_id\":\"m1\",\"path\":\"/home/agent\",\"parents\":true}",
    );
    assert!(r1_dup.contains("\"replayed\":true"), "{r1_dup}");
    assert_eq!(srv.durable_seq(), seq_after_m1);

    // Same op_id with a different path fails closed with IDEMPOTENCY_CONFLICT.
    let r1_conflict = srv.handle_line(
        "{\"op\":\"mkdir\",\"client_id\":\"c1\",\"mount_gen\":3,\"op_id\":\"m1\",\"path\":\"/other\",\"parents\":true}",
    );
    assert!(
        r1_conflict.contains("IDEMPOTENCY_CONFLICT"),
        "{r1_conflict}"
    );

    // Stale mount generation fails closed with STALE_MOUNT_GEN.
    let stale = srv.handle_line("{\"op\":\"ping\",\"client_id\":\"c1\",\"mount_gen\":2}");
    assert!(stale.contains("STALE_MOUNT_GEN"), "{stale}");

    // Duplicate JSON key fails closed.
    let dup_key = srv.handle_line("{\"op\":\"ping\",\"op\":\"shutdown\"}");
    assert!(dup_key.contains("BAD_REQUEST"), "{dup_key}");

    // Write + live STO.07 change-notification watches + cancel isolation (`FOS-INV-50`).
    let w_reg = srv.handle_line(
        "{\"op\":\"watch_register\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent\",\"recursive\":true,\"capacity\":8}",
    );
    assert!(
        w_reg.contains("\"ok\":true") && w_reg.contains("\"watch_id\":1"),
        "{w_reg}"
    );
    // Reject invalid watch paths (`..`) and capacity 0 fail-closed.
    assert!(
        srv.handle_line(
            "{\"op\":\"watch_register\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/../etc\",\"recursive\":true}"
        )
        .contains("BAD_REQUEST")
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"watch_register\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent\",\"capacity\":0}"
        )
        .contains("BAD_REQUEST")
    );
    // Bounded watch with capacity=2 to verify zero-silent-loss RescanRequired overflow.
    let w_small = srv.handle_line(
        "{\"op\":\"watch_register\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent\",\"recursive\":true,\"capacity\":2}",
    );
    assert!(
        w_small.contains("\"ok\":true") && w_small.contains("\"watch_id\":2"),
        "{w_small}"
    );
    // Non-recursive watch on /home/agent must NOT receive nested subdir file events.
    let w_shallow = srv.handle_line(
        "{\"op\":\"watch_register\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent\",\"recursive\":false,\"capacity\":8}",
    );
    assert!(
        w_shallow.contains("\"ok\":true") && w_shallow.contains("\"watch_id\":3"),
        "{w_shallow}"
    );

    let hex = encode_hex(b"hello\n");
    let wr = srv.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"c2\",\"mount_gen\":3,\"op_id\":\"w1\",\"path\":\"/home/agent/a.txt\",\"data_hex\":\"{hex}\"}}"
    ));
    assert!(wr.contains("\"ok\":true"), "{wr}");
    // Idempotent replay of w1 must NOT emit a duplicate watch event!
    let wr_dup = srv.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"c2\",\"mount_gen\":3,\"op_id\":\"w1\",\"path\":\"/home/agent/a.txt\",\"data_hex\":\"{hex}\"}}"
    ));
    assert!(wr_dup.contains("\"replayed\":true"), "{wr_dup}");
    // Overwrite emits Modified with exact BLAKE3 content digest.
    let v2 = b"hello-v2\n";
    let v2_digest = depotd::blake3_hex(v2);
    let wr2 = srv.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/a.txt\",\"data_hex\":\"{}\"}}",
        encode_hex(v2)
    ));
    assert!(wr2.contains("\"ok\":true"), "{wr2}");
    // Rename + nested file create + failed rm (must NOT emit event) + real rm.
    let mv = srv.handle_line(
        "{\"op\":\"mv\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/a.txt\",\"dst\":\"/home/agent/b.txt\"}",
    );
    assert!(mv.contains("\"ok\":true"), "{mv}");
    assert!(
        srv.handle_line(
            "{\"op\":\"mkdir\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/sub\"}"
        )
        .contains("\"ok\":true")
    );
    assert!(
        srv.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/sub/deep.txt\",\"data_hex\":\"{}\"}}",
            encode_hex(b"deep")
        ))
        .contains("\"ok\":true")
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"rm\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/does-not-exist\"}"
        )
        .contains("FS_ERROR")
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"rm\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/b.txt\"}"
        )
        .contains("\"ok\":true")
    );

    // Foreign client cannot poll or close watcher's watch (`FOS-INV-50`).
    assert!(
        srv.handle_line(
            "{\"op\":\"watch_poll\",\"client_id\":\"c2\",\"mount_gen\":3,\"watch_id\":1}"
        )
        .contains("PERMISSION_DENIED")
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"watch_close\",\"client_id\":\"c2\",\"mount_gen\":3,\"watch_id\":1}"
        )
        .contains("PERMISSION_DENIED")
    );

    // Recursive watch 1 receives exact 6 events: Created a.txt, Modified a.txt (digest),
    // Renamed a->b, Created sub, Created sub/deep.txt, Removed b.txt (zero dup/phantom events).
    let p1 = srv.handle_line(
        "{\"op\":\"watch_poll\",\"client_id\":\"watcher\",\"mount_gen\":3,\"watch_id\":1}",
    );
    assert!(p1.contains("\"delivery\":\"events\""), "{p1}");
    assert!(
        p1.contains("\"kind\":\"created\",\"path\":\"/home/agent/a.txt\""),
        "{p1}"
    );
    assert!(
        p1.contains(&format!(
            "\"kind\":\"modified\",\"path\":\"/home/agent/a.txt\",\"content_digest\":\"{v2_digest}\""
        )),
        "{p1}"
    );
    assert!(
        p1.contains("\"kind\":\"renamed\",\"old_path\":\"/home/agent/a.txt\",\"new_path\":\"/home/agent/b.txt\""),
        "{p1}"
    );
    assert!(p1.contains("\"path\":\"/home/agent/sub/deep.txt\""), "{p1}");
    assert!(
        p1.contains("\"kind\":\"removed\",\"path\":\"/home/agent/b.txt\""),
        "{p1}"
    );
    assert!(!p1.contains("does-not-exist"), "{p1}");
    // Second poll is empty once drained.
    let p1_empty = srv.handle_line(
        "{\"op\":\"watch_poll\",\"client_id\":\"watcher\",\"mount_gen\":3,\"watch_id\":1}",
    );
    assert!(p1_empty.contains("\"events\":[]"), "{p1_empty}");

    // Non-recursive watch 3 sees direct children ONLY (no sub/deep.txt).
    let p3 = srv.handle_line(
        "{\"op\":\"watch_poll\",\"client_id\":\"watcher\",\"mount_gen\":3,\"watch_id\":3}",
    );
    assert!(p3.contains("\"path\":\"/home/agent/sub\""), "{p3}");
    assert!(
        !p3.contains("deep.txt"),
        "non-recursive watch leaked nested path: {p3}"
    );

    // Bounded capacity=2 watch 2 overflowed across 6 events (change_seq 3..=8) -> explicit rescan_required!
    let p2 = srv
        .handle_line("{\"op\":\"watch_poll\",\"client_id\":\"c2\",\"mount_gen\":3,\"watch_id\":2}");
    assert!(
        p2.contains("\"delivery\":\"rescan_required\"")
            && p2.contains("\"from_seq\":3")
            && p2.contains("\"current_head_seq\":8")
            && p2.contains("\"dropped_count\":6"),
        "{p2}"
    );

    // Path-aliasing control: writing via `/other/../home/agent/alias.txt` MUST normalize
    // identically to ext4_fs::split_path and notify watch 1 on `/home/agent`.
    assert!(
        srv.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/other/../home/agent/alias.txt\",\"data_hex\":\"{}\"}}",
            encode_hex(b"aliased")
        ))
        .contains("\"ok\":true")
    );
    let p_alias = srv.handle_line(
        "{\"op\":\"watch_poll\",\"client_id\":\"watcher\",\"mount_gen\":3,\"watch_id\":1}",
    );
    assert!(
        p_alias.contains("\"kind\":\"created\",\"path\":\"/home/agent/alias.txt\""),
        "path-aliased write evaded watch: {p_alias}"
    );

    // Self-rename of a missing path MUST fail closed (`FS_ERROR`, zero watch event).
    let mv_missing = srv.handle_line(
        "{\"op\":\"mv\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/missing.txt\",\"dst\":\"/home/agent/missing.txt\"}",
    );
    assert!(mv_missing.contains("FS_ERROR"), "{mv_missing}");
    // Self-rename of an existing file succeeds as a no-op with zero spurious Renamed event.
    let mv_self = srv.handle_line(
        "{\"op\":\"mv\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/alias.txt\",\"dst\":\"/home/agent/./alias.txt\"}",
    );
    assert!(mv_self.contains("\"ok\":true"), "{mv_self}");
    let p_noop = srv.handle_line(
        "{\"op\":\"watch_poll\",\"client_id\":\"watcher\",\"mount_gen\":3,\"watch_id\":1}",
    );
    assert!(
        p_noop.contains("\"events\":[]"),
        "no-op rename leaked event: {p_noop}"
    );

    // Live STO.14 path-lease writer fencing (`FOS-INV-18`):
    // c2 acquires exclusive lease on /home/agent/sub with idempotent op_id.
    let l_acq = srv.handle_line(
        "{\"op\":\"lease_acquire\",\"client_id\":\"c2\",\"mount_gen\":3,\"op_id\":\"la-1\",\"path\":\"/home/agent/sub\",\"reason\":\"edit-sub\"}",
    );
    assert!(
        l_acq.contains("\"ok\":true")
            && l_acq.contains("\"lease_id\":1")
            && l_acq.contains("\"token\":\"e1:g3:s1\"")
            && l_acq.contains("\"live\":true")
            && l_acq.contains("\"replayed\":false"),
        "{l_acq}"
    );
    assert_eq!(srv.active_lease_count(), 1);
    // Exact op_id replay returns the same lease without double-acquiring; changed path fails with IDEMPOTENCY_CONFLICT.
    let l_dup = srv.handle_line(
        "{\"op\":\"lease_acquire\",\"client_id\":\"c2\",\"mount_gen\":3,\"op_id\":\"la-1\",\"path\":\"/home/agent/sub\",\"reason\":\"edit-sub\"}",
    );
    assert!(
        l_dup.contains("\"replayed\":true")
            && l_dup.contains("\"live\":true")
            && l_dup.contains("\"token\":\"e1:g3:s1\""),
        "{l_dup}"
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"lease_acquire\",\"client_id\":\"c2\",\"mount_gen\":3,\"op_id\":\"la-1\",\"path\":\"/home/agent/other\",\"reason\":\"edit-sub\"}"
        )
        .contains("IDEMPOTENCY_CONFLICT")
    );
    // Foreign client `watcher` is fenced on direct write, `..`-aliased write, ancestor rename,
    // move into leased subtree, overlapping ancestor lease, and foreign release, and errors
    // redact foreign principal identity (`FOS-INV-38`).
    let fenced_write = srv.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent/sub/intrude.txt\",\"data_hex\":\"{}\"}}",
        encode_hex(b"bad")
    ));
    assert!(
        fenced_write.contains("LEASE_CONFLICT")
            && !fenced_write.contains("\"c2\"")
            && !fenced_write.contains("`c2`"),
        "expected redacted LEASE_CONFLICT without foreign holder: {fenced_write}"
    );
    assert!(
        srv.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/other/../home/agent/sub/alias_intrude.txt\",\"data_hex\":\"{}\"}}",
            encode_hex(b"bad")
        ))
        .contains("LEASE_CONFLICT")
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"mv\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent\",\"dst\":\"/home/agent_stolen\"}"
        )
        .contains("LEASE_CONFLICT")
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"mv\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent/alias.txt\",\"dst\":\"/home/agent/sub/moved_in.txt\"}"
        )
        .contains("LEASE_CONFLICT")
    );
    let fenced_acq = srv.handle_line(
        "{\"op\":\"lease_acquire\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent\"}",
    );
    assert!(
        fenced_acq.contains("LEASE_CONFLICT") && !fenced_acq.contains("`c2`"),
        "expected redacted lease_acquire conflict: {fenced_acq}"
    );
    // Regression (`FOS-INV-38`): `lease_list` must redact foreign holder identity and reason
    // while continuing to disclose full metadata to the lease owner.
    let own_list = srv.handle_line("{\"op\":\"lease_list\",\"client_id\":\"c2\",\"mount_gen\":3}");
    assert!(
        own_list.contains("\"holder\":\"c2\"") && own_list.contains("\"reason\":\"edit-sub\""),
        "owner lease_list should show own holder/reason: {own_list}"
    );
    let foreign_list =
        srv.handle_line("{\"op\":\"lease_list\",\"client_id\":\"watcher\",\"mount_gen\":3}");
    assert!(
        foreign_list.contains("\"ok\":true")
            && foreign_list.contains("\"token\":\"e1:g3:s1\"")
            && foreign_list.contains("\"holder\":\"<redacted>\"")
            && foreign_list.contains("\"reason\":\"<redacted>\"")
            && !foreign_list.contains("\"c2\"")
            && !foreign_list.contains("edit-sub"),
        "foreign lease_list must redact holder and reason (FOS-INV-38): {foreign_list}"
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"lease_release\",\"client_id\":\"watcher\",\"mount_gen\":3,\"lease_id\":1}"
        )
        .contains("PERMISSION_DENIED")
    );
    // Sibling prefix `/home/agent/sub2` does NOT false-positive overlap `/home/agent/sub`!
    assert!(
        srv.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent/sub2\",\"data_hex\":\"{}\"}}",
            encode_hex(b"sibling-ok")
        ))
        .contains("\"ok\":true")
    );
    // Drain the single sibling event and confirm zero fenced mutations emitted events!
    let p_fenced = srv.handle_line(
        "{\"op\":\"watch_poll\",\"client_id\":\"watcher\",\"mount_gen\":3,\"watch_id\":1}",
    );
    assert!(
        p_fenced.contains("/home/agent/sub2") && !p_fenced.contains("intrude"),
        "{p_fenced}"
    );
    // Lease holder c2 writes cleanly inside its leased subtree.
    assert!(
        srv.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/sub/owner.txt\",\"data_hex\":\"{}\"}}",
            encode_hex(b"owner-ok")
        ))
        .contains("\"ok\":true")
    );

    // Close watch 3 cleanly; watch 2 AND lease 1 (both owned by c2) are retired automatically on cancel_client(c2).
    assert!(
        srv.handle_line(
            "{\"op\":\"watch_close\",\"client_id\":\"watcher\",\"mount_gen\":3,\"watch_id\":3}"
        )
        .contains("\"closed\":true")
    );
    assert_eq!(srv.active_watch_count(), 2);
    let can = srv.handle_line(
        "{\"op\":\"cancel_client\",\"client_id\":\"admin\",\"mount_gen\":3,\"target_client\":\"c2\"}",
    );
    assert!(
        can.contains("\"ok\":true")
            && can.contains("\"watches_retired\":1")
            && can.contains("\"leases_released\":1"),
        "{can}"
    );
    assert_eq!(srv.active_watch_count(), 1);
    assert_eq!(srv.active_lease_count(), 0);
    // Successor `watcher` can now acquire `/home/agent/sub` with op_id, release it, and a stale
    // op_id replay after release MUST honestly report `"live":false` instead of a live lease!
    let l_succ = srv.handle_line(
        "{\"op\":\"lease_acquire\",\"client_id\":\"watcher\",\"mount_gen\":3,\"op_id\":\"la-succ\",\"path\":\"/home/agent/sub\",\"reason\":\"takeover\"}",
    );
    assert!(
        l_succ.contains("\"ok\":true")
            && l_succ.contains("\"lease_id\":2")
            && l_succ.contains("\"live\":true"),
        "{l_succ}"
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"lease_release\",\"client_id\":\"watcher\",\"mount_gen\":3,\"lease_id\":2}"
        )
        .contains("\"released\":true")
    );
    assert_eq!(srv.active_lease_count(), 0);
    let l_stale_replay = srv.handle_line(
        "{\"op\":\"lease_acquire\",\"client_id\":\"watcher\",\"mount_gen\":3,\"op_id\":\"la-succ\",\"path\":\"/home/agent/sub\",\"reason\":\"takeover\"}",
    );
    assert!(
        l_stale_replay.contains("\"ok\":true")
            && l_stale_replay.contains("\"replayed\":true")
            && l_stale_replay.contains("\"live\":false")
            && srv.active_lease_count() == 0,
        "replayed released lease must report live=false without resurrecting: {l_stale_replay}"
    );
    // Fingerprint delimiter collision control: embedded `|` in path vs dst MUST trigger IDEMPOTENCY_CONFLICT!
    assert!(
        srv.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"watcher\",\"mount_gen\":3,\"op_id\":\"pipe-fp\",\"path\":\"/home/agent/a|b\",\"data_hex\":\"{}\"}}",
            encode_hex(b"ok")
        ))
        .contains("\"ok\":true")
    );
    let fp_collide = srv.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"watcher\",\"mount_gen\":3,\"op_id\":\"pipe-fp\",\"path\":\"/home/agent/a\",\"dst\":\"b\",\"data_hex\":\"{}\"}}",
        encode_hex(b"ok")
    ));
    assert!(
        fp_collide.contains("IDEMPOTENCY_CONFLICT"),
        "pipe-delimited field boundary collision must fail closed: {fp_collide}"
    );
    let refused = srv.handle_line("{\"op\":\"ping\",\"client_id\":\"c2\",\"mount_gen\":3}");
    assert!(refused.contains("ACTIVATION_CANCELLED"), "{refused}");

    // Scoped zone confinement regressions (`FOS-INV-10`, `FOS-INV-38`, `FOS-INV-50`):
    // a zone-scoped activation (`host:zone:untrusted:r1:g1`) cannot cancel host/peer
    // activations, cannot shut down the host daemon, and cannot read foreign activations.
    let zone_cancel_host = srv.handle_line(
        "{\"op\":\"cancel_client\",\"client_id\":\"host:zone:untrusted:r1:g1\",\"mount_gen\":3,\"target_client\":\"watcher\"}",
    );
    assert!(
        zone_cancel_host.contains("PERMISSION_DENIED")
            && !zone_cancel_host.contains("watcher")
            && srv.active_watch_count() == 1,
        "scoped zone must not cancel host/peer activation: {zone_cancel_host}"
    );
    assert!(
        srv.handle_line("{\"op\":\"ping\",\"client_id\":\"watcher\",\"mount_gen\":3}")
            .contains("\"ok\":true"),
        "watcher activation must remain live after refused zone cancel"
    );
    let zone_shutdown = srv.handle_line(
        "{\"op\":\"shutdown\",\"client_id\":\"host:zone:untrusted:r1:g1\",\"mount_gen\":3}",
    );
    assert!(
        zone_shutdown.contains("PERMISSION_DENIED") && !srv.shutdown_requested(),
        "scoped zone must not shut down host daemon: {zone_shutdown}"
    );
    let _ = srv.handle_line(
        "{\"op\":\"ping\",\"client_id\":\"host:zone:untrusted:r1:g1:child\",\"mount_gen\":3}",
    );
    let zone_acts = srv.handle_line(
        "{\"op\":\"activations\",\"client_id\":\"host:zone:untrusted:r1:g1\",\"mount_gen\":3}",
    );
    assert!(
        zone_acts.contains("\"ok\":true")
            && zone_acts.contains("host:zone:untrusted:r1:g1")
            && zone_acts.contains("host:zone:untrusted:r1:g1:child")
            && !zone_acts.contains("watcher")
            && !zone_acts.contains("admin")
            && !zone_acts.contains("\"c2\""),
        "scoped zone activations list must redact all foreign clients: {zone_acts}"
    );
    let zone_cancel_child = srv.handle_line(
        "{\"op\":\"cancel_client\",\"client_id\":\"host:zone:untrusted:r1:g1\",\"mount_gen\":3,\"target_client\":\"host:zone:untrusted:r1:g1:child\"}",
    );
    assert!(
        zone_cancel_child.contains("\"ok\":true"),
        "scoped zone may cancel its own nested child scope: {zone_cancel_child}"
    );
    let zone_cancel_self = srv.handle_line(
        "{\"op\":\"cancel_client\",\"client_id\":\"host:zone:untrusted:r1:g1\",\"mount_gen\":3}",
    );
    assert!(
        zone_cancel_self.contains("\"ok\":true"),
        "scoped zone may cancel itself: {zone_cancel_self}"
    );
    drop(srv);

    // Live multi-process Unix-socket daemon check: spawn real `ffsd serve` and run
    // `ffsd client` watch-register / write / foreign-denial / watch-poll / watch-close / shutdown!
    {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_path = PathBuf::from("/tmp").join(format!(
            "ffsd-w-{}-{:08x}.sock",
            std::process::id(),
            (nanos & 0xffff_ffff) as u32
        ));
        let _ = std::fs::remove_file(&sock_path);
        let ffsd_bin = std::env::var("FOS_TEST_BIN")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
        struct FfsdGuard {
            child: std::process::Child,
            sock: PathBuf,
        }
        impl Drop for FfsdGuard {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                let _ = std::fs::remove_file(&self.sock);
            }
        }
        let child = Command::new(&ffsd_bin)
            .args(["serve", "--image"])
            .arg(&img.0)
            .arg("--sock")
            .arg(&sock_path)
            .args(["--mount-gen", "7"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ffsd serve");
        let mut guard = FfsdGuard {
            child,
            sock: sock_path.clone(),
        };
        let mut ready = String::new();
        {
            let mut rdr = BufReader::new(guard.child.stdout.take().expect("ffsd stdout"));
            rdr.read_line(&mut ready).expect("read ffsd ready line");
        }
        if !ready.contains("\"status\":\"ready\"") {
            use std::io::Read;
            let mut err_buf = String::new();
            if let Some(mut se) = guard.child.stderr.take() {
                let _ = se.read_to_string(&mut err_buf);
            }
            panic!("ffsd ready={ready:?} stderr={err_buf:?}");
        }

        let run_cli = |args: &[&str]| {
            let out = Command::new(&ffsd_bin)
                .arg("client")
                .arg("--sock")
                .arg(&sock_path)
                .args(["--mount-gen", "7"])
                .args(args)
                .output()
                .expect("run ffsd client");
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        let (ok_reg, out_reg, err_reg) = run_cli(&[
            "--client",
            "cli-watcher",
            "watch-register",
            "/home/agent",
            "--recursive",
            "--capacity",
            "8",
        ]);
        assert!(
            ok_reg && out_reg.contains("\"watch_id\":1"),
            "watch-register: out={out_reg} err={err_reg}"
        );
        let (ok_w1, out_w1, err_w1) = run_cli(&[
            "--client",
            "cli-writer",
            "--data",
            "live-v1\n",
            "write",
            "/home/agent/live.txt",
        ]);
        assert!(ok_w1, "write v1: out={out_w1} err={err_w1}");
        let (ok_w2, out_w2, err_w2) = run_cli(&[
            "--client",
            "cli-writer",
            "--data",
            "live-v2\n",
            "write",
            "/home/agent/live.txt",
        ]);
        assert!(ok_w2, "write v2: out={out_w2} err={err_w2}");
        // Foreign client cannot poll cli-watcher's watch.
        let (ok_for, out_for, _) = run_cli(&["--client", "cli-writer", "watch-poll", "1"]);
        assert!(
            !ok_for && out_for.contains("PERMISSION_DENIED"),
            "foreign poll: {out_for}"
        );
        let (ok_poll, out_poll, err_poll) =
            run_cli(&["--client", "cli-watcher", "watch-poll", "1"]);
        let live_v2_digest = depotd::blake3_hex(b"live-v2\n");
        assert!(
            ok_poll
                && out_poll.contains("\"delivery\":\"events\"")
                && out_poll.contains("\"kind\":\"created\",\"path\":\"/home/agent/live.txt\"")
                && out_poll.contains(&format!(
                    "\"kind\":\"modified\",\"path\":\"/home/agent/live.txt\",\"content_digest\":\"{live_v2_digest}\""
                )),
            "watch-poll: out={out_poll} err={err_poll}"
        );
        // Regression: truncated frame without trailing newline and RFC 8259 leading-zero integers fail closed.
        {
            use std::io::Write;
            use std::net::Shutdown;
            use std::os::unix::net::UnixStream;
            let mut raw = UnixStream::connect(&sock_path).expect("raw connect");
            raw.write_all(b"{\"op\":\"ping\",\"client_id\":\"trunc\",\"mount_gen\":7}")
                .expect("write truncated");
            let _ = raw.shutdown(Shutdown::Write);
            let mut reply = String::new();
            let mut rdr = BufReader::new(raw);
            let _ = rdr.read_line(&mut reply);
            assert!(
                reply.contains("\"code\":\"TRUNCATED_FRAME\""),
                "expected TRUNCATED_FRAME for unterminated request, got: {reply:?}"
            );

            let mut raw2 = UnixStream::connect(&sock_path).expect("raw connect 2");
            raw2.write_all(b"{\"op\":\"ping\",\"client_id\":\"lz\",\"mount_gen\":07}\n")
                .expect("write leading zero");
            let mut reply2 = String::new();
            let mut rdr2 = BufReader::new(raw2);
            let _ = rdr2.read_line(&mut reply2);
            assert!(
                reply2.contains("\"code\":\"BAD_REQUEST\""),
                "expected BAD_REQUEST for leading-zero integer, got: {reply2:?}"
            );
        }

        let (ok_cls, out_cls, err_cls) = run_cli(&["--client", "cli-watcher", "watch-close", "1"]);
        assert!(
            ok_cls && out_cls.contains("\"closed\":true"),
            "watch-close: out={out_cls} err={err_cls}"
        );
        // Live multi-process STO.14 path-lease fencing via `ffsd client`:
        let (ok_la, out_la, err_la) = run_cli(&[
            "--client",
            "cli-holder",
            "--reason",
            "live-lock",
            "lease-acquire",
            "/home/agent/sub",
        ]);
        assert!(
            ok_la && out_la.contains("\"lease_id\":1") && out_la.contains("\"token\":\"e1:g7:s1\""),
            "lease-acquire: out={out_la} err={err_la}"
        );
        let (ok_ll, out_ll, _) = run_cli(&["--client", "cli-holder", "lease-list"]);
        assert!(
            ok_ll
                && out_ll.contains("\"holder\":\"cli-holder\"")
                && out_ll.contains("\"reason\":\"live-lock\""),
            "lease-list: {out_ll}"
        );
        // Regression: live Unix socket is owner-only (`0o600`) and foreign `lease-list`
        // redacts foreign holder identity and reason (`FOS-INV-38`).
        {
            use std::os::unix::fs::PermissionsExt;
            let sock_mode = std::fs::metadata(&sock_path)
                .expect("sock metadata")
                .permissions()
                .mode();
            assert_eq!(
                sock_mode & 0o077,
                0,
                "ffsd Unix socket must be owner-only (0o600), observed mode {:o}",
                sock_mode & 0o777
            );
        }
        let (ok_ll_for, out_ll_for, _) = run_cli(&["--client", "cli-writer", "lease-list"]);
        assert!(
            ok_ll_for
                && out_ll_for.contains("\"holder\":\"<redacted>\"")
                && out_ll_for.contains("\"reason\":\"<redacted>\"")
                && !out_ll_for.contains("cli-holder")
                && !out_ll_for.contains("live-lock"),
            "foreign live lease-list must redact holder/reason: {out_ll_for}"
        );
        let (ok_fen, out_fen, _) = run_cli(&[
            "--client",
            "cli-writer",
            "--data",
            "fenced\n",
            "write",
            "/home/agent/sub/blocked.txt",
        ]);
        assert!(
            !ok_fen && out_fen.contains("LEASE_CONFLICT"),
            "foreign write must be fenced: {out_fen}"
        );
        let (ok_lr, out_lr, err_lr) = run_cli(&["--client", "cli-holder", "lease-release", "1"]);
        assert!(
            ok_lr && out_lr.contains("\"released\":true"),
            "lease-release: out={out_lr} err={err_lr}"
        );
        let (ok_sd, out_sd, err_sd) = run_cli(&["--client", "admin", "shutdown"]);
        assert!(ok_sd, "shutdown: out={out_sd} err={err_sd}");
        let status = guard.child.wait().expect("wait ffsd serve");
        assert!(status.success(), "ffsd serve exited with {status:?}");
        drop(guard);
    }

    // Batch N31 (F11/F12/F14):
    // (a) Cancelling a parent scope cancels existing child scopes (retiring their watches
    //     and leases) AND blocks newly arriving child scopes (`FOS-INV-04`, `FOS-INV-50`).
    {
        let mut srv_scope = Ext4SocketServer::open(&img.0, 11).expect("open scope srv");
        let w_reg = srv_scope.handle_line(
            r#"{"op":"watch_register","client_id":"host:zone:z1:w1","mount_gen":11,"path":"/","recursive":true}"#,
        );
        assert!(
            w_reg.contains("\"ok\":true"),
            "child watch_register: {w_reg}"
        );
        let l_acq = srv_scope.handle_line(
            r#"{"op":"lease_acquire","client_id":"host:zone:z1:w1","mount_gen":11,"op_id":"lz1","path":"/home","reason":"child-lock"}"#,
        );
        assert!(
            l_acq.contains("\"ok\":true"),
            "child lease_acquire: {l_acq}"
        );
        let cancel = srv_scope.handle_line(
            r#"{"op":"cancel_client","client_id":"host","mount_gen":11,"target_client":"host:zone:z1"}"#,
        );
        assert!(
            cancel.contains("\"ok\":true")
                && cancel.contains("\"watches_retired\":1")
                && cancel.contains("\"leases_released\":1"),
            "parent cancel must cascade to child scopes: {cancel}"
        );
        let child_existing =
            srv_scope.handle_line(r#"{"op":"ping","client_id":"host:zone:z1:w1","mount_gen":11}"#);
        assert!(
            child_existing.contains("ACTIVATION_CANCELLED"),
            "existing child: {child_existing}"
        );
        let child_new =
            srv_scope.handle_line(r#"{"op":"ping","client_id":"host:zone:z1:w2","mount_gen":11}"#);
        assert!(
            child_new.contains("ACTIVATION_CANCELLED"),
            "new child: {child_new}"
        );

        // (b) Partial `mkdir -p` ENOSPC failure emits `Created` watch events and advances
        //     `durable_seq` for prefix dirs durably created before the volume filled up!
        let tight_img = CleanupFile(temp_img("mkdir-partial-enospc"));
        {
            let mut tight_vol =
                Ext4Volume::create_file(&tight_img.0, 32, "tight").expect("create 32-blk");
            // Leave exactly 1 free data block so `/partial_a` succeeds and `/partial_a/partial_b`
            // fails with ENOSPC!
            let free_now = tight_vol.fsck_validate().expect("fsck").free_blocks as usize;
            assert!(free_now >= 2);
            let filler = vec![0x55u8; (free_now - 1) * ffsd::device::BLOCK_SIZE];
            tight_vol.write_file("/filler.bin", &filler).expect("fill");
        }
        let mut srv_tight = Ext4SocketServer::open(&tight_img.0, 12).expect("open tight");
        let wr = srv_tight.handle_line(
            r#"{"op":"watch_register","client_id":"host","mount_gen":12,"path":"/","recursive":true}"#,
        );
        assert!(wr.contains("\"ok\":true"), "wr: {wr}");
        let seq_before = srv_tight.durable_seq();
        let part_res = srv_tight.handle_line(
            r#"{"op":"mkdir","client_id":"host","mount_gen":12,"op_id":"mk-part","path":"/partial_a/partial_b","parents":true}"#,
        );
        assert!(
            part_res.contains("\"ok\":false"),
            "partial mkdir ENOSPC must error: {part_res}"
        );
        assert!(
            srv_tight.durable_seq() > seq_before,
            "partial mkdir must advance durable_seq when prefix dir was durably created"
        );
        let polled = srv_tight.handle_line(
            r#"{"op":"watch_poll","client_id":"host","mount_gen":12,"watch_id":1,"max_events":16}"#,
        );
        assert!(
            polled.contains("/partial_a") && !polled.contains("/partial_a/partial_b"),
            "partial mkdir must emit Created event ONLY for durably created `/partial_a`: {polled}"
        );
    }

    // (c) `cat` on a file whose hex-encoded reply would exceed `MAX_FRAME_BYTES` fails closed
    //     with `FRAME_TOO_LARGE` before reading/charging!
    {
        let big_img = CleanupFile(temp_img("cat-frame-cap"));
        let mut big_vol = Ext4Volume::format_memory(2500, "big-cat").expect("format 2500");
        let b_ino = big_vol.write_file("/huge.bin", b"A").expect("write huge");
        let mut raw_big = big_vol.to_bytes();
        let ioff = (ffsd::ext4_fs::INODE_TABLE_START_BLOCK as usize) * ffsd::device::BLOCK_SIZE
            + ((b_ino as usize) - 1) * ffsd::ext4_fs::EXT4_INODE_SIZE;
        // Set i_size = 9_000_000 (<= 2500 * 4096 = 10_240_000, so fsck passes,
        // but 2 * 9_000_000 = 18 MB > 16 MiB MAX_FRAME_BYTES!).
        raw_big[ioff + 0x04..ioff + 0x08].copy_from_slice(&9_000_000u32.to_le_bytes());
        std::fs::write(&big_img.0, &raw_big).expect("write big img");
        let mut srv_big = Ext4SocketServer::open(&big_img.0, 1).expect("open big");
        let cat_rep = srv_big
            .handle_line(r#"{"op":"cat","client_id":"c1","mount_gen":1,"path":"/huge.bin"}"#);
        assert!(
            cat_rep.contains("FRAME_TOO_LARGE"),
            "oversized cat must fail closed with FRAME_TOO_LARGE: {cat_rep}"
        );
    }

    // Corrupt superblock magic fails closed on open.
    let mut raw = std::fs::read(&img.0).expect("read img");
    raw[1024 + 0x38] = 0;
    raw[1024 + 0x39] = 0;
    std::fs::write(&img.0, &raw).expect("write corrupt");
    assert!(Ext4SocketServer::open(&img.0, 4).is_err());
}

#[test]
fn ext4_corrupt_inode_extent_and_append_fail_closed() {
    use ffsd::device::BLOCK_SIZE;
    use ffsd::ext4_fs::{
        EXT4_INODE_SIZE, Ext4Volume, FIRST_DATA_BLOCK_NUM, INODE_TABLE_START_BLOCK,
    };

    let mut vol = Ext4Volume::format_memory(64, "corrupt-guard").expect("format");
    let ino = vol
        .write_file("/hello.txt", b"original-payload")
        .expect("write");
    assert_eq!(
        vol.read_file("/hello.txt").expect("read"),
        b"original-payload"
    );
    // Appending to a genuinely missing file creates it cleanly.
    vol.append_file("/created_by_append.txt", b"fresh")
        .expect("append create");
    assert_eq!(
        vol.read_file("/created_by_append.txt").expect("read fresh"),
        b"fresh"
    );

    let base_bytes = vol.to_bytes();
    let inode_off =
        (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * EXT4_INODE_SIZE;

    // 1. Out-of-bounds directory entry inode (`0x10_0000`, far beyond 4 KiB inode bitmap)
    // must return Err rather than panicking in `get_bitmap_bit`.
    let mut bad_dir_ino = base_bytes.clone();
    let root_blk_off = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
    // Third entry after `.` (12) and `..` (12) is `/hello.txt` at offset 24.
    assert_eq!(
        u32::from_le_bytes(
            bad_dir_ino[root_blk_off + 24..root_blk_off + 28]
                .try_into()
                .unwrap()
        ),
        ino
    );
    bad_dir_ino[root_blk_off + 24..root_blk_off + 28]
        .copy_from_slice(&0x0010_0000u32.to_le_bytes());
    let v_bad_dir = Ext4Volume::open_bytes(&bad_dir_ino).expect("open bytes");
    assert!(
        v_bad_dir.read_file("/hello.txt").is_err(),
        "OOB inode must fail closed"
    );
    assert!(
        v_bad_dir.stat("/hello.txt").is_err(),
        "OOB stat must fail closed"
    );

    // 2. Out-of-range extent physical start (`999_999`, `0` superblock, and `u32::MAX` overflow)
    // must fail closed without panicking or reading metadata blocks.
    for bad_phys in [999_999u32, 0u32, u32::MAX] {
        let mut bad_ext = base_bytes.clone();
        bad_ext[inode_off + 0x3C..inode_off + 0x40].copy_from_slice(&bad_phys.to_le_bytes());
        let v_ext = Ext4Volume::open_bytes(&bad_ext).expect("open bytes");
        assert!(
            v_ext.read_file("/hello.txt").is_err(),
            "bad phys_start={bad_phys} must fail closed"
        );
    }

    // 3. Unwritten extent (`ee_len = 0x8001 > 32768`) must fail closed.
    let mut bad_unwritten = base_bytes.clone();
    bad_unwritten[inode_off + 0x38..inode_off + 0x3A].copy_from_slice(&0x8001u16.to_le_bytes());
    let v_unwritten = Ext4Volume::open_bytes(&bad_unwritten).expect("open bytes");
    assert!(v_unwritten.read_file("/hello.txt").is_err());

    // 4. `append_file` on a corrupt existing file must fail closed instead of silently
    // swallowing the error and overwriting the file with just the suffix!
    let mut bad_magic = base_bytes.clone();
    bad_magic[inode_off + 0x28..inode_off + 0x2A].copy_from_slice(&0xDEADu16.to_le_bytes());
    let mut v_corrupt = Ext4Volume::open_bytes(&bad_magic).expect("open bytes");
    assert!(
        v_corrupt.append_file("/hello.txt", b"-appended").is_err(),
        "append_file must not silently overwrite a corrupt existing file"
    );
    assert!(
        v_corrupt.read_file("/hello.txt").is_err(),
        "corrupt inode must remain untouched after refused append_file"
    );

    // 5. Superblock UUID derives from real hex bytes after stripping `blake3:` prefix
    //    (not the 0xA5 fallback prefix caused by slicing "bl"/"ak"/"e3"/":x").
    let sb_uuid = &base_bytes[1024 + 0x68..1024 + 0x78];
    assert_ne!(
        &sb_uuid[..4],
        &[0xA5, 0xA5, 0xE3, 0xA5],
        "ext4 superblock UUID must decode real blake3 hex bytes, not fallback 0xA5"
    );

    // 6. `rename` into a full directory when no free data blocks remain MUST fail closed
    //    WITHOUT unlinking or orphaning the source file, keeping `fsck_validate()` clean!
    let mut full_vol = Ext4Volume::format_memory(32, "full-rename").expect("format 32-block");
    full_vol.mkdir("/dst").expect("mkdir dst");
    // Fill `/dst`'s single 4 KiB directory block to capacity with 252-byte filenames
    // (15 entries * 260 bytes = 3900 bytes + 24 bytes for `.`/`..` -> 172 bytes left, < 260).
    for idx in 0..15usize {
        let name = format!("/dst/{:02}_{}", idx, "x".repeat(249));
        full_vol.write_file(&name, b"").expect("fill dst dir");
    }
    let src_name = format!("/{}", "s".repeat(250));
    full_vol
        .write_file(&src_name, b"keep-me")
        .expect("write src");
    // Exhaust all remaining free data blocks with a filler file.
    let free_blks = full_vol.fsck_validate().expect("fsck").free_blocks as usize;
    full_vol
        .write_file("/filler", &vec![0x77u8; free_blks * BLOCK_SIZE])
        .expect("fill remaining blocks");
    assert_eq!(full_vol.fsck_validate().expect("fsck full").free_blocks, 0);
    let dst_long = format!("/dst/{}", "d".repeat(250));
    assert!(
        full_vol.rename(&src_name, &dst_long).is_err(),
        "rename requiring new dir block on 0-free-block volume must fail"
    );
    assert_eq!(
        full_vol.read_file(&src_name).expect("src must survive"),
        b"keep-me"
    );
    assert!(
        full_vol
            .fsck_validate()
            .expect("fsck after failed rename")
            .valid,
        "volume must stay fsck-clean after failed rename"
    );
    // Overwriting an existing file in place on a 0-free-block full volume succeeds cleanly.
    let existing_target = format!("/dst/{:02}_{}", 0, "x".repeat(249));
    full_vol
        .rename(&src_name, &existing_target)
        .expect("in-place overwrite rename on full volume");
    assert_eq!(
        full_vol
            .read_file(&existing_target)
            .expect("read overwritten"),
        b"keep-me"
    );
    assert!(
        full_vol
            .fsck_validate()
            .expect("fsck overwrite rename")
            .valid
    );

    // 7. Corrupt `inode.size = u32::MAX` (4 GiB) on a 64-block image MUST fail closed
    //    instead of OOM-aborting on `Vec::with_capacity(inode.size)`.
    let mut bad_size = base_bytes.clone();
    bad_size[inode_off + 0x04..inode_off + 0x08].copy_from_slice(&u32::MAX.to_le_bytes());
    let v_bad_size = Ext4Volume::open_bytes(&bad_size).expect("open bad_size");
    assert!(
        v_bad_size.read_file("/hello.txt").is_err(),
        "oversized corrupt inode.size must fail closed"
    );

    // 8. Corrupt `rec_len = 0` in directory block MUST fail closed on insert and unlink
    //    (formerly infinite-looped in `insert_dir_entry` / `remove_dir_entry`).
    let mut bad_reclen = base_bytes;
    bad_reclen[root_blk_off + 4..root_blk_off + 6].copy_from_slice(&0u16.to_le_bytes());
    let mut v_bad_rec = Ext4Volume::open_bytes(&bad_reclen).expect("open bad_reclen");
    assert!(v_bad_rec.write_file("/new_in_corrupt.txt", b"x").is_err());
    assert!(v_bad_rec.unlink("/hello.txt").is_err());

    // 9. Cross-parent directory `rename` when `.` has `rec_len = 24` (placing `..` at
    //    offset 24 instead of hardcoded 12) MUST update `..` at offset 24 without
    //    clobbering bytes 12..16 inside `.` padding, keeping `fsck_validate()` clean.
    let mut dir_vol = Ext4Volume::format_memory(64, "dotdot-off").expect("format");
    let dir_a = dir_vol.mkdir("/a").expect("mkdir a");
    let dir_b = dir_vol.mkdir("/b").expect("mkdir b");
    let child = dir_vol.mkdir("/a/child").expect("mkdir child");
    let mut dir_bytes = dir_vol.to_bytes();
    let child_ioff =
        (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((child as usize) - 1) * EXT4_INODE_SIZE;
    let child_blk = u32::from_le_bytes(
        dir_bytes[child_ioff + 0x3C..child_ioff + 0x40]
            .try_into()
            .unwrap(),
    ) as usize;
    let cb_off = child_blk * BLOCK_SIZE;
    // Widen `.` to rec_len=24 with sentinel at bytes 12..16, and shift `..` to offset 24.
    dir_bytes[cb_off + 4..cb_off + 6].copy_from_slice(&24u16.to_le_bytes());
    dir_bytes[cb_off + 12..cb_off + 16].copy_from_slice(&0x5555_5555u32.to_le_bytes());
    dir_bytes[cb_off + 16..cb_off + 24].fill(0);
    dir_bytes[cb_off + 24..cb_off + 28].copy_from_slice(&dir_a.to_le_bytes());
    dir_bytes[cb_off + 28..cb_off + 30].copy_from_slice(&((BLOCK_SIZE - 24) as u16).to_le_bytes());
    dir_bytes[cb_off + 30] = 2;
    dir_bytes[cb_off + 31] = 2; // EXT4_FT_DIR
    dir_bytes[cb_off + 32..cb_off + 34].copy_from_slice(b"..");
    let mut v_shifted = Ext4Volume::open_bytes(&dir_bytes).expect("open shifted");
    assert!(v_shifted.fsck_validate().expect("fsck shifted pre").valid);
    v_shifted
        .rename("/a/child", "/b/child")
        .expect("rename shifted dir");
    assert!(v_shifted.fsck_validate().expect("fsck shifted post").valid);
    let post_bytes = v_shifted.to_bytes();
    assert_eq!(
        u32::from_le_bytes(post_bytes[cb_off + 12..cb_off + 16].try_into().unwrap()),
        0x5555_5555,
        "rename must not clobber hardcoded offset 12 when `..` is at offset 24"
    );
    assert_eq!(
        u32::from_le_bytes(post_bytes[cb_off + 24..cb_off + 28].try_into().unwrap()),
        dir_b,
        "rename must update `..` at its true offset 24"
    );

    // 10. Batch N7 regressions:
    // (a) Sparse ext4 file (hole at logical block 0, extent at logical_block = 1) must read
    //     zeroes for the hole and place extent payload at byte offset 4096.
    let mut sparse_vol = Ext4Volume::format_memory(64, "sparse-n7").expect("format sparse");
    let s_ino = sparse_vol
        .write_file("/sparse.bin", b"TAIL-PAYLOAD-16B")
        .expect("write sparse base");
    let mut s_bytes = sparse_vol.to_bytes();
    let s_ioff =
        (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((s_ino as usize) - 1) * EXT4_INODE_SIZE;
    // Set i_size = 4096 + 16 and extent[0].logical_block = 1 (hole at logical block 0).
    s_bytes[s_ioff + 0x04..s_ioff + 0x08]
        .copy_from_slice(&((BLOCK_SIZE + 16) as u32).to_le_bytes());
    s_bytes[s_ioff + 0x34..s_ioff + 0x38].copy_from_slice(&1u32.to_le_bytes());
    let v_sparse = Ext4Volume::open_bytes(&s_bytes).expect("open sparse");
    let sparse_data = v_sparse.read_file("/sparse.bin").expect("read sparse");
    assert_eq!(sparse_data.len(), BLOCK_SIZE + 16);
    assert!(sparse_data[..BLOCK_SIZE].iter().all(|&b| b == 0));
    assert_eq!(&sparse_data[BLOCK_SIZE..], b"TAIL-PAYLOAD-16B");

    // (b) Overlapping/unsorted extents (ext[0].logical_block=1, ext[1].logical_block=0) must fail closed.
    let mut overlap_bytes = s_bytes.clone();
    // eh_entries = 2, second extent has logical_block = 0, len = 1, same phys_start.
    overlap_bytes[s_ioff + 0x2A..s_ioff + 0x2C].copy_from_slice(&2u16.to_le_bytes());
    let s_phys = u32::from_le_bytes(
        overlap_bytes[s_ioff + 0x3C..s_ioff + 0x40]
            .try_into()
            .unwrap(),
    );
    overlap_bytes[s_ioff + 0x40..s_ioff + 0x44].copy_from_slice(&0u32.to_le_bytes());
    overlap_bytes[s_ioff + 0x44..s_ioff + 0x46].copy_from_slice(&1u16.to_le_bytes());
    overlap_bytes[s_ioff + 0x46..s_ioff + 0x48].copy_from_slice(&0u16.to_le_bytes());
    overlap_bytes[s_ioff + 0x48..s_ioff + 0x4C].copy_from_slice(&s_phys.to_le_bytes());
    let v_overlap = Ext4Volume::open_bytes(&overlap_bytes).expect("open overlap");
    assert!(
        v_overlap.read_file("/sparse.bin").is_err(),
        "unsorted/overlapping extents must fail closed"
    );

    // (c) `open_bytes` must reject unsupported `s_feature_incompat` bits and invalid BGDT pointers.
    let mut bad_incompat = sparse_vol.to_bytes();
    bad_incompat[1024 + 0x60..1024 + 0x64].copy_from_slice(&0x0001_0042u32.to_le_bytes());
    assert!(
        Ext4Volume::open_bytes(&bad_incompat).is_err(),
        "unsupported s_feature_incompat must be refused"
    );
    let mut bad_bgdt = sparse_vol.to_bytes();
    bad_bgdt[BLOCK_SIZE + 0x08..BLOCK_SIZE + 0x0C].copy_from_slice(&99u32.to_le_bytes());
    assert!(
        Ext4Volume::open_bytes(&bad_bgdt).is_err(),
        "mismatched BGDT inode table block must be refused"
    );

    // (d) `fsck_validate` must reject duplicate directory entry names.
    let mut dup_vol = Ext4Volume::format_memory(64, "dup-name").expect("format dup");
    dup_vol.write_file("/alpha", b"1").expect("alpha");
    dup_vol.write_file("/beta", b"2").expect("beta");
    let mut dup_bytes = dup_vol.to_bytes();
    let r_off = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
    // Entries in root dir: `.` (0..12), `..` (12..24), `alpha` (24..40), `beta` (40..4096).
    // Rename `beta`'s entry name in place to `alpha` (len 5) so root has duplicate `alpha`.
    dup_bytes[r_off + 40 + 6] = 5;
    dup_bytes[r_off + 40 + 8..r_off + 40 + 13].copy_from_slice(b"alpha");
    let v_dup = Ext4Volume::open_bytes(&dup_bytes).expect("open dup");
    assert!(
        v_dup.fsck_validate().is_err(),
        "fsck must reject duplicate directory entry names"
    );

    // (e) `rename` when src and dst point to the same inode (hard link) must be a no-op and
    //     MUST NOT free the live inode!
    let mut same_ino_bytes = dup_vol.to_bytes();
    let alpha_ino = u32::from_le_bytes(same_ino_bytes[r_off + 24..r_off + 28].try_into().unwrap());
    same_ino_bytes[r_off + 40..r_off + 44].copy_from_slice(&alpha_ino.to_le_bytes());
    let mut v_same = Ext4Volume::open_bytes(&same_ino_bytes).expect("open same ino");
    v_same
        .rename("/alpha", "/beta")
        .expect("same-inode rename is no-op");
    assert_eq!(
        v_same.read_file("/alpha").expect("alpha still readable"),
        b"1"
    );
    assert_eq!(
        v_same.read_file("/beta").expect("beta still readable"),
        b"1"
    );

    // (f) Batch N31 (F5/F6/F7): missing `EXTENTS` incompat flag, cleared `EXT4_EXTENTS_FL`,
    //     non-zero `i_size_high`, oversized regular-file `i_size`, non-contiguous dir extents,
    //     and spoofed dir-entry `file_type` pointing at root inode 2 MUST all fail closed!
    let mut no_ext_sb = dup_vol.to_bytes();
    no_ext_sb[1024 + 0x60..1024 + 0x64].copy_from_slice(&0x0002u32.to_le_bytes());
    assert!(Ext4Volume::open_bytes(&no_ext_sb).is_err());

    let mut no_ext_fl = sparse_vol.to_bytes();
    no_ext_fl[s_ioff + 0x20..s_ioff + 0x24].copy_from_slice(&0u32.to_le_bytes());
    let v_no_ext = Ext4Volume::open_bytes(&no_ext_fl).expect("open no_ext_fl");
    assert!(v_no_ext.read_file("/sparse.bin").is_err());

    let mut hi_size = sparse_vol.to_bytes();
    hi_size[s_ioff + 0x6C..s_ioff + 0x70].copy_from_slice(&1u32.to_le_bytes());
    let v_hi = Ext4Volume::open_bytes(&hi_size).expect("open hi_size");
    assert!(v_hi.read_file("/sparse.bin").is_err());

    let mut huge_size = sparse_vol.to_bytes();
    huge_size[s_ioff + 0x04..s_ioff + 0x08].copy_from_slice(&u32::MAX.to_le_bytes());
    let v_huge = Ext4Volume::open_bytes(&huge_size).expect("open huge");
    assert!(
        v_huge.fsck_validate().is_err(),
        "fsck_validate must reject regular-file i_size exceeding volume capacity"
    );

    let mut gap_dir = dup_vol.to_bytes();
    let root_ioff = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + EXT4_INODE_SIZE;
    gap_dir[root_ioff + 0x34..root_ioff + 0x38].copy_from_slice(&5u32.to_le_bytes());
    let v_gap_dir = Ext4Volume::open_bytes(&gap_dir).expect("open gap_dir");
    assert!(
        v_gap_dir.fsck_validate().is_err(),
        "fsck_validate must reject non-contiguous directory logical extents"
    );

    let mut spoof_root = dup_vol.to_bytes();
    spoof_root[r_off + 24..r_off + 28].copy_from_slice(&2u32.to_le_bytes());
    spoof_root[r_off + 24 + 7] = 1; // EXT4_FT_REG_FILE
    let mut v_spoof = Ext4Volume::open_bytes(&spoof_root).expect("open spoof_root");
    assert!(v_spoof.write_file("/alpha", b"clobber").is_err());
    assert!(v_spoof.unlink("/alpha").is_err());
    assert!(v_spoof.rename("/alpha", "/gamma").is_err());
}

#[test]
fn ffsd_json_parser_linear_on_large_payload_and_decodes_surrogate_pairs() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::Ext4SocketServer;

    let img = CleanupFile(temp_img("json-linear"));
    let _vol = Ext4Volume::create_file(&img.0, 256, "json-linear").expect("format");
    let mut srv = Ext4SocketServer::open(&img.0, 1).expect("open server");
    let mg = srv.mount_gen();

    // 1. Writing a 128 KiB file (`262,144`-char hex JSON string) must complete in linear time
    //    (formerly O(N^2) UTF-8 tail rescan took tens of seconds for a single large write!).
    let big_hex = "41".repeat(131_072);
    let write_req = format!(
        r#"{{"op":"write","client_id":"bench","mount_gen":{mg},"op_id":"op-big-1","path":"/big.bin","data_hex":"{big_hex}"}}"#
    );
    let t0 = std::time::Instant::now();
    let reply = srv.handle_line(&write_req);
    let elapsed = t0.elapsed();
    assert!(reply.contains("\"ok\":true"), "large write failed: {reply}");
    assert!(
        elapsed.as_secs() < 5,
        "128 KiB JSON write took {elapsed:?} (quadratic parse regression?)"
    );

    // 2. Valid UTF-16 surrogate pair (`\uD83D\uDE00` = 😀) in reason decodes cleanly,
    //    while unpaired surrogates fail closed!
    let ok_surrogate = format!(
        r#"{{"op":"lease_acquire","client_id":"c1","mount_gen":{mg},"op_id":"op-surr-1","path":"/big.bin","reason":"hi \uD83D\uDE00"}}"#
    );
    let rep_ok = srv.handle_line(&ok_surrogate);
    assert!(
        rep_ok.contains("\"ok\":true"),
        "valid surrogate pair rejected: {rep_ok}"
    );
    assert!(
        rep_ok.contains("hi 😀"),
        "surrogate pair not decoded: {rep_ok}"
    );

    let bad_surrogate = format!(
        r#"{{"op":"lease_acquire","client_id":"c1","mount_gen":{mg},"op_id":"op-surr-2","path":"/big.bin","reason":"bad \uD83D"}}"#
    );
    let rep_bad = srv.handle_line(&bad_surrogate);
    assert!(
        rep_bad.contains("\"ok\":false"),
        "unpaired surrogate must fail closed: {rep_bad}"
    );
}
