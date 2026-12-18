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
    assert_eq!(srv.dirty_page("f.dat", 0, b"v1"), 1);
    let t1 = srv.submit_page_writeback("f.dat", 0).expect("submit v1");
    assert_eq!(srv.dirty_page("f.dat", 0, b"v2-newer"), 2);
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
        srv.dirty_page("bulk.bin", p, &[p as u8; 128]);
    }
    let (drained, allocs, depth) = srv.drain_dirty_zero_alloc().expect("zero-alloc drain");
    assert_eq!(drained, 8);
    assert_eq!(allocs, 0);
    assert_eq!(depth, 0);

    // `fos-h3x2`: inject error on pre-cutoff page while later writes succeed -> fsync MUST report error!
    srv.dirty_page("bad.bin", 12, b"fail-me");
    let bad_lba = srv.page("bad.bin", 12).expect("bad page").lba;
    srv.device_mut().inject_write_error_on(bad_lba);
    assert!(matches!(
        srv.submit_page_writeback("bad.bin", 12),
        Err(FfsdError::InjectedWriteError { .. })
    ));
    srv.dirty_page("good.bin", 13, b"succeed-later");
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
    srv_col.dirty_page("alpha.bin", 0, b"ALPHA");
    srv_col.dirty_page("beta.bin", 0, b"BETA");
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
            && l_acq.contains("\"replayed\":false"),
        "{l_acq}"
    );
    assert_eq!(srv.active_lease_count(), 1);
    // Exact op_id replay returns the same lease without double-acquiring; changed path fails with IDEMPOTENCY_CONFLICT.
    let l_dup = srv.handle_line(
        "{\"op\":\"lease_acquire\",\"client_id\":\"c2\",\"mount_gen\":3,\"op_id\":\"la-1\",\"path\":\"/home/agent/sub\",\"reason\":\"edit-sub\"}",
    );
    assert!(
        l_dup.contains("\"replayed\":true") && l_dup.contains("\"token\":\"e1:g3:s1\""),
        "{l_dup}"
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"lease_acquire\",\"client_id\":\"c2\",\"mount_gen\":3,\"op_id\":\"la-1\",\"path\":\"/home/agent/other\",\"reason\":\"edit-sub\"}"
        )
        .contains("IDEMPOTENCY_CONFLICT")
    );
    // Foreign client `watcher` is fenced on direct write, `..`-aliased write, ancestor rename,
    // move into leased subtree, overlapping ancestor lease, and foreign release!
    assert!(
        srv.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent/sub/intrude.txt\",\"data_hex\":\"{}\"}}",
            encode_hex(b"bad")
        ))
        .contains("LEASE_CONFLICT")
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
    assert!(
        srv.handle_line(
            "{\"op\":\"lease_acquire\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent\"}"
        )
        .contains("LEASE_CONFLICT")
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
    // Successor `watcher` can now acquire `/home/agent/sub` and release it cleanly!
    let l_succ = srv.handle_line(
        "{\"op\":\"lease_acquire\",\"client_id\":\"watcher\",\"mount_gen\":3,\"path\":\"/home/agent/sub\",\"reason\":\"takeover\"}",
    );
    assert!(
        l_succ.contains("\"ok\":true") && l_succ.contains("\"lease_id\":2"),
        "{l_succ}"
    );
    assert!(
        srv.handle_line(
            "{\"op\":\"lease_release\",\"client_id\":\"watcher\",\"mount_gen\":3,\"lease_id\":2}"
        )
        .contains("\"released\":true")
    );
    assert_eq!(srv.active_lease_count(), 0);
    let refused = srv.handle_line("{\"op\":\"ping\",\"client_id\":\"c2\",\"mount_gen\":3}");
    assert!(refused.contains("ACTIVATION_CANCELLED"), "{refused}");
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
        let ffsd_bin = env!("CARGO_BIN_EXE_ffsd");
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
        let child = Command::new(ffsd_bin)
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
            let out = Command::new(ffsd_bin)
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
            ok_ll && out_ll.contains("\"holder\":\"cli-holder\""),
            "lease-list: {out_ll}"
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

    // Corrupt superblock magic fails closed on open.
    let mut raw = std::fs::read(&img.0).expect("read img");
    raw[1024 + 0x38] = 0;
    raw[1024 + 0x39] = 0;
    std::fs::write(&img.0, &raw).expect("write corrupt");
    assert!(Ext4SocketServer::open(&img.0, 4).is_err());
}
