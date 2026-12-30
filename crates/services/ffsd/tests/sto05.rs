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

    // Batch F1 regressions (H13, H14, H15):
    // H14: misplaced committed LSN-1 block moved from slot 0 to slot 1 must fail closed.
    let mut misplaced = srv.device().snapshot_durable_bytes().expect("snap h14");
    let slot0_off = (ffsd::ext4::JOURNAL_START_LBA as usize) * blk_sz;
    let slot1_off = (ffsd::ext4::JOURNAL_START_LBA as usize + 1) * blk_sz;
    let mut slot0_copy = vec![0u8; blk_sz];
    slot0_copy.copy_from_slice(&misplaced[slot0_off..slot0_off + blk_sz]);
    misplaced[slot1_off..slot1_off + blk_sz].copy_from_slice(&slot0_copy);
    misplaced[slot0_off..slot0_off + blk_sz].fill(0);
    assert!(matches!(
        recover_ext4_image(&misplaced),
        Err(FfsdError::CorruptJournal(_))
    ));

    // H13: remount_from_device must scrub dirty volatile journal slots so a later fsync_root
    // cannot resurrect an unsynced commit.
    let mut srv_vol =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-h13"), 5, 4).expect("mount h13");
    srv_vol.open_activation("c1");
    srv_vol
        .prepare_private(
            "c1",
            5,
            "op-synced",
            JournalOp::CreateWrite {
                name: "durable.txt".into(),
                content: b"DURABLE".to_vec(),
                synced: true,
            },
        )
        .expect("prep synced");
    srv_vol
        .publish_private("op-synced", true)
        .expect("pub synced");
    srv_vol
        .prepare_private(
            "c1",
            5,
            "op-unsynced",
            JournalOp::CreateWrite {
                name: "volatile.txt".into(),
                content: b"VOLATILE-ONLY".to_vec(),
                synced: false,
            },
        )
        .expect("prep unsynced");
    srv_vol
        .publish_private("op-unsynced", false)
        .expect("pub unsynced");
    let mut rem_vol =
        FfsdServer::remount_from_device(srv_vol.device().clone(), 4).expect("remount h13");
    rem_vol.fsync_root().expect("fsync after remount h13");
    let rec_vol = recover_ext4_image(&rem_vol.device().snapshot_durable_bytes().expect("snap rem"))
        .expect("recover h13");
    assert_eq!(rec_vol.watermark_lsn, 1);
    assert!(rec_vol.files.contains_key("durable.txt"));
    assert!(!rec_vol.files.contains_key("volatile.txt"));

    // H15: open_activation must never overwrite/un-cancel a cancelled activation or reset counters,
    // and pre-open cancel_activation must leave the client cancelled.
    let mut srv_act =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-h15"), 6, 4).expect("mount h15");
    srv_act.open_activation("c_act");
    srv_act.poll_activation("c_act", 512).expect("poll");
    srv_act
        .prepare_private(
            "c_act",
            6,
            "op-h15",
            JournalOp::CreateWrite {
                name: "x.txt".into(),
                content: b"X".to_vec(),
                synced: true,
            },
        )
        .expect("prep h15");
    srv_act.cancel_activation("c_act");
    let reopened = srv_act.open_activation("c_act");
    assert!(reopened.cancelled);
    assert_eq!(reopened.poll_count, 1);
    assert_eq!(reopened.charged_bytes, 512);
    assert!(matches!(
        srv_act.publish_private("op-h15", true),
        Err(FfsdError::ActivationCancelled(_))
    ));
    srv_act.cancel_activation("c_pre");
    assert!(srv_act.open_activation("c_pre").cancelled);

    verify_ucr37_rename_cancellation_race();
}

/// `fos-0268x` / `UCR-37` / `M20` / `FOS-INV-50`: Race a prepared rename against cancellation,
/// resume both actors, run writeback + remount (fresh view) + unrelated client read, and verify
/// at most one decision survives and a stale generation cannot spend the replacement's slot.
fn verify_ucr37_rename_cancellation_race() {
    // 1. Cancellation wins race: neither resuming preparer, writeback, fsync, nor remount
    //    (fresh view) nor unrelated client may ever expose the staged rename!
    let mut srv =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-ucr37-race"), 4, 4).expect("mount");
    srv.open_activation("actor-prep");
    srv.open_activation("client-unrelated");
    for (oid, name, body) in [
        ("seed-a", "dir/src.txt", b"SRC-DATA".as_slice()),
        ("seed-b", "dir/dst.txt", b"DST-DATA".as_slice()),
    ] {
        srv.prepare_private(
            "actor-prep",
            4,
            oid,
            JournalOp::CreateWrite {
                name: name.into(),
                content: body.to_vec(),
                synced: true,
            },
        )
        .expect("seed prep");
        srv.publish_private_fenced(4, oid, true).expect("seed pub");
    }

    srv.prepare_private(
        "actor-prep",
        4,
        "op-race-cancel",
        JournalOp::Rename {
            old_name: "dir/src.txt".into(),
            new_name: "dir/dst.txt".into(),
        },
    )
    .expect("prepare rename");

    // Stale generation (3) CANNOT spend or abort generation 4's decision slot!
    assert!(matches!(
        srv.abort_private_fenced(3, "op-race-cancel"),
        Err(FfsdError::StaleMountGeneration {
            expected: 4,
            observed: 3
        })
    ));
    assert!(matches!(
        srv.publish_private_fenced(3, "op-race-cancel", true),
        Err(FfsdError::StaleMountGeneration {
            expected: 4,
            observed: 3
        })
    ));
    assert_eq!(srv.staged_reservations(), 1);

    // Cancellation wins: cancel actor + abort slot under gen 4.
    srv.cancel_activation("actor-prep");
    srv.abort_private_fenced(4, "op-race-cancel")
        .expect("abort wins");
    assert_eq!(srv.staged_reservations(), 0);

    // Resumed preparer fails closed (`TxAborted`); later writeback & fsync cannot resurrect it!
    assert!(matches!(
        srv.publish_private_fenced(4, "op-race-cancel", true),
        Err(FfsdError::TxAborted(_))
    ));
    srv.dirty_page("wb.bin", 0, b"LATE-WRITEBACK").unwrap();
    let _ = srv.drain_dirty_zero_alloc().expect("drain");
    let _ = srv.fsync_root().expect("fsync");

    // Unrelated client + fresh remounted view observe both original files untouched!
    srv.poll_activation("client-unrelated", 32)
        .expect("unrelated client alive");
    assert_eq!(
        srv.files().get("dir/src.txt").map(Vec::as_slice),
        Some(b"SRC-DATA".as_slice())
    );
    assert_eq!(
        srv.files().get("dir/dst.txt").map(Vec::as_slice),
        Some(b"DST-DATA".as_slice())
    );
    let fresh = FfsdServer::remount_from_device(srv.device().clone(), 4).expect("fresh remount");
    assert_eq!(
        fresh.files().get("dir/src.txt").map(Vec::as_slice),
        Some(b"SRC-DATA".as_slice())
    );
    assert_eq!(
        fresh.files().get("dir/dst.txt").map(Vec::as_slice),
        Some(b"DST-DATA".as_slice())
    );

    // 2. Publish wins race: once published, late abort fails (`TxAlreadyPublished`) and fresh
    //    view + unrelated client observe the single winning rename decision!
    let mut srv2 =
        FfsdServer::format_and_mount(SimByteDevice::new("sim-ucr37-pub"), 5, 4).expect("mount 2");
    srv2.open_activation("actor-prep");
    srv2.open_activation("client-unrelated");
    srv2.prepare_private(
        "actor-prep",
        5,
        "seed-1",
        JournalOp::CreateWrite {
            name: "dir/src.txt".into(),
            content: b"WIN-PAYLOAD".to_vec(),
            synced: true,
        },
    )
    .expect("seed 1");
    srv2.publish_private_fenced(5, "seed-1", true)
        .expect("pub seed 1");
    srv2.prepare_private(
        "actor-prep",
        5,
        "op-race-pub",
        JournalOp::Rename {
            old_name: "dir/src.txt".into(),
            new_name: "dir/dst.txt".into(),
        },
    )
    .expect("prep pub race");
    let winning_lsn = srv2
        .publish_private_fenced(5, "op-race-pub", true)
        .expect("publish wins");
    assert_eq!(winning_lsn, 2);
    assert!(matches!(
        srv2.abort_private_fenced(5, "op-race-pub"),
        Err(FfsdError::TxAlreadyPublished(_))
    ));
    let fresh2 = FfsdServer::remount_from_device(srv2.device().clone(), 4).expect("fresh 2");
    assert!(!fresh2.files().contains_key("dir/src.txt"));
    assert_eq!(
        fresh2.files().get("dir/dst.txt").map(Vec::as_slice),
        Some(b"WIN-PAYLOAD".as_slice())
    );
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

    // Run real Linux `e2fsck -fn` (fail closed if missing so CI/RCH never silently skips).
    let mut ran_e2fsck = false;
    for e2fsck_path in ["/sbin/e2fsck", "/usr/sbin/e2fsck", "e2fsck"] {
        if let Ok(check) = Command::new(e2fsck_path)
            .args(["-f", "-n"])
            .arg(&ext4_img.0)
            .output()
        {
            let stdout = String::from_utf8_lossy(&check.stdout);
            assert!(
                check.status.success() && !stdout.contains("Fix? no"),
                "{e2fsck_path} -fn rejected ffsd ext4 image (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{}",
                check.status.code(),
                String::from_utf8_lossy(&check.stderr)
            );
            ran_e2fsck = true;
            break;
        }
    }
    assert!(
        ran_e2fsck,
        "DID NOT RUN: `e2fsck` binary is required on PATH or /sbin:/usr/sbin to validate ext4 image"
    );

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
        .contains("\"code\":\"NOT_FOUND\"")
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

    // Self-rename of a missing path MUST fail closed (`NOT_FOUND`, zero watch event).
    let mv_missing = srv.handle_line(
        "{\"op\":\"mv\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"/home/agent/missing.txt\",\"dst\":\"/home/agent/missing.txt\"}",
    );
    assert!(
        mv_missing.contains("\"code\":\"NOT_FOUND\""),
        "{mv_missing}"
    );
    // A path that names nothing has a code of its own in every operation. One that names something
    // else does not.
    for (op, path, code) in [
        ("cat", "/home/agent/missing.txt", "NOT_FOUND"),
        ("stat", "/home/agent/missing.txt", "NOT_FOUND"),
        ("ls", "/home/missing", "NOT_FOUND"),
        ("rmdir", "/home/missing", "NOT_FOUND"),
        ("mkdir", "/missing/sub", "NOT_FOUND"),
        ("cat", "/home/agent", "FS_ERROR"),
        ("rm", "/home/agent", "FS_ERROR"),
        ("rmdir", "/home", "FS_ERROR"),
        ("mkdir", "/home/agent", "FS_ERROR"),
    ] {
        let reply = srv.handle_line(&format!(
            "{{\"op\":\"{op}\",\"client_id\":\"c2\",\"mount_gen\":3,\"path\":\"{path}\"}}"
        ));
        assert!(
            reply.contains(&format!("\"code\":\"{code}\"")),
            "{op} {path}: {reply}"
        );
    }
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

    // `fos-0268x` & `fos-vptb5`: Recovery credit binding, block-boundary format confirmation,
    // and full swap/lineage/generation/op/prefix/cut/reader/receipt negative-control matrix!
    verify_recovery_credit_binding_and_negative_controls();
}

fn verify_recovery_credit_binding_and_negative_controls() {
    use depotd::blake3_hex;
    use ffsd::device::TOTAL_BLOCKS;
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::recovery_binding::{
        BackendEngine, CheckStatus, ClientAckRecord, EmbeddingKind, ExecutedCutEvidence,
        IndependentReaderReport, PersistenceProfile, ReaderKind, RecoveryEvidenceBundle,
        RejectionReason, compute_evidence_receipt_digest, evaluate_recovery_evidence,
        inspect_block_boundary,
    };
    use ffsd::server::{Ext4SocketServer, ServeOptions, encode_hex};
    use std::collections::BTreeMap;

    // 1. Format an equal-sized (128 blocks = 524,288 bytes) real extent-based ext4 image AND
    //    a 128-block modeled `FRNKEXT4` image so same-size swaps are genuinely indistinguishable
    //    by byte length alone!
    let served_img = CleanupFile(temp_img("bind-served-128"));
    let vol = Ext4Volume::create_file(&served_img.0, TOTAL_BLOCKS as u32, "SERVED128")
        .expect("format served 128");
    let base_bytes = vol.to_bytes();
    drop(vol);

    let model_img = CleanupFile(temp_img("bind-model-128"));
    let model_report = run_sto05_integrated(&model_img.0).expect("run model sto05");
    assert!(
        model_report.contains("\"real_root_credit_granted\":false")
            && model_report.contains("\"independent_recovery_credit_granted\":false")
            && model_report.contains("\"served_campaign_credit_granted\":false")
            && model_report.contains("\"g1_root_qualified\":false")
            && model_report.contains("\"subject\":\"model-frnkext4\""),
        "model sto05 must refuse real/independent/campaign credit: {model_report}"
    );
    let model_bytes = fs::read(&model_img.0).expect("read model image");
    assert_eq!(
        base_bytes.len(),
        model_bytes.len(),
        "test requires equal-sized 128-block images for same-size swap controls"
    );

    // Confirm block-boundary inspector separates both formats and Ext4Volume refuses FRNKEXT4.
    let served_det = inspect_block_boundary(&base_bytes);
    let model_det = inspect_block_boundary(&model_bytes);
    assert_eq!(served_det.format_id(), "ext4-extent-4k-0xef53");
    assert_eq!(model_det.format_id(), "model-frnkext4");
    assert!(
        Ext4Volume::open_bytes(&model_bytes).is_err(),
        "standard Ext4Volume must refuse FRNKEXT4 model geometry"
    );

    // 2. Drive mutations through the real `Ext4SocketServer` serving adapter with tracing attached.
    let trace_file = CleanupFile(temp_img("bind-trace.jsonl"));
    let mut opts = ServeOptions::default_for_mount(4);
    opts.trace_path = Some(trace_file.0.clone());
    opts.device_id = Some("hosted-primary-dev0".to_owned());
    opts.source_revision = "rev-test-sto05".to_owned();
    let mut srv = Ext4SocketServer::open_with_options(&served_img.0, opts).expect("open observed");
    let owner_pid = std::process::id();

    let mk = srv.handle_line(
        "{\"op\":\"mkdir\",\"client_id\":\"c-live\",\"mount_gen\":4,\"op_id\":\"op-mk-etc\",\"path\":\"/etc\"}",
    );
    assert!(mk.contains("\"ok\":true"), "{mk}");
    let payload = b"hello-bound-g1\n";
    let wr = srv.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"c-live\",\"mount_gen\":4,\"op_id\":\"op-wr-hello\",\"path\":\"/etc/hello.txt\",\"data_hex\":\"{}\"}}",
        encode_hex(payload)
    ));
    assert!(wr.contains("\"ok\":true"), "{wr}");
    let summary =
        srv.handle_line("{\"op\":\"trace_summary\",\"client_id\":\"c-live\",\"mount_gen\":4}");
    assert!(
        summary.contains("\"engine\":\"ffsd-ext4-fs\"")
            && summary.contains("\"format\":\"ext4-extent-4k-0xef53\"")
            && summary.contains("\"sync_debt\":0"),
        "{summary}"
    );

    let stream = srv
        .volume()
        .trace_recorder()
        .expect("trace attached")
        .stream()
        .clone();
    let total_events = stream.events.len();
    assert!(total_events >= 4, "expected real write+flush boundaries");
    assert!(stream.write_count() > 0 && stream.flush_count() > 0);
    let cut_bytes = srv.volume().snapshot_durable_bytes();
    assert_eq!(cut_bytes, fs::read(&served_img.0).expect("read on-disk"));

    let mut expected_files = BTreeMap::new();
    expected_files.insert("/etc/hello.txt".to_owned(), payload.to_vec());
    let cut_digest = blake3_hex(&cut_bytes);
    let good_reader = IndependentReaderReport {
        reader_kind: ReaderKind::CrossProcessSpecObserver,
        reader_tool: "sto_recovery_judge.py".to_owned(),
        status: CheckStatus::Passed,
        reason: None,
        source_revision: "rev-test-sto05".to_owned(),
        image_digest: cut_digest.clone(),
        detected_format: "ext4-extent-4k-0xef53".to_owned(),
        structural_valid: true,
        recovered_files: expected_files.clone(),
    };
    let good_acks = vec![ClientAckRecord::file_write(
        "op-wr-hello",
        "c-live",
        4,
        "/etc/hello.txt",
        payload.to_vec(),
        true,
    )];
    let all_cut_evidences: Vec<ExecutedCutEvidence> = (1..=total_events)
        .map(|cut_k| {
            let cut_k_bytes = stream
                .materialize_durable_cut(&base_bytes, cut_k)
                .expect("materialize cut_k");
            let det_k = inspect_block_boundary(&cut_k_bytes);
            let valid_k = det_k.format_id() == "ext4-extent-4k-0xef53"
                && Ext4Volume::open_bytes(&cut_k_bytes).is_ok();
            ExecutedCutEvidence {
                cut_index: cut_k,
                image_digest: blake3_hex(&cut_k_bytes),
                reader_kind: ReaderKind::CrossProcessSpecObserver,
                reader_tool: "sto_recovery_judge.py".to_owned(),
                status: if valid_k {
                    CheckStatus::Passed
                } else {
                    CheckStatus::Failed
                },
                structural_valid: valid_k,
            }
        })
        .collect();
    let good_receipt = compute_evidence_receipt_digest(
        &base_bytes,
        &cut_bytes,
        &stream.stream_digest,
        total_events,
        Some(&good_reader),
    );

    let base_bundle = RecoveryEvidenceBundle {
        declared_source_revision: "rev-test-sto05".to_owned(),
        declared_engine: BackendEngine::ServedExt4Fs,
        declared_features: served_det.features_string(),
        declared_transport: "unix-socket".to_owned(),
        declared_embedding: EmbeddingKind::Hosted,
        declared_format: "ext4-extent-4k-0xef53".to_owned(),
        declared_geometry: served_det.geometry_tag(),
        declared_mount_gen: 4,
        declared_owner_pid: owner_pid,
        declared_serving_instance_id: None,
        declared_run_id: None,
        base_image_bytes: &base_bytes,
        cut_image_bytes: &cut_bytes,
        stream: &stream,
        cut_index: total_events,
        executed_cut_indices: None,
        executed_cuts: Some(all_cut_evidences.clone()),
        acknowledged_ops: good_acks,
        independent_client_log: None,
        reader_report: Some(good_reader.clone()),
        replica: None,
        asserted_receipt_digest: Some(good_receipt.clone()),
    };

    // Positive control: genuine served ext4 with independent reader passes hosted served recovery
    // and served campaign credit, while STILL refusing `g1_root_qualified` (hosted server alone!).
    let ok_j = evaluate_recovery_evidence(&base_bundle);
    assert_eq!(ok_j.status, CheckStatus::Passed, "{ok_j:?}");
    assert!(ok_j.hosted_served_recovery_credit);
    assert!(ok_j.independent_recovery_credit);
    assert!(!ok_j.external_e2fsprogs_credit);
    assert!(ok_j.served_campaign_credit);
    assert!(
        !ok_j.g1_root_qualified,
        "passing hosted server alone must NEVER qualify G1 root"
    );
    assert!(
        ok_j.rejections
            .contains(&RejectionReason::HostedServerAloneCannotQualifyG1Root)
    );

    // Positive control with ExternalE2fsprogs: grants external_e2fsprogs_credit, STILL denies G1 root.
    let mut e2_bundle = base_bundle.clone();
    let mut e2_reader = good_reader.clone();
    e2_reader.reader_kind = ReaderKind::ExternalE2fsprogs;
    e2_reader.reader_tool = "e2fsck+debugfs".to_owned();
    e2_bundle.asserted_receipt_digest = Some(compute_evidence_receipt_digest(
        &base_bytes,
        &cut_bytes,
        &stream.stream_digest,
        total_events,
        Some(&e2_reader),
    ));
    e2_bundle.reader_report = Some(e2_reader);
    let e2_j = evaluate_recovery_evidence(&e2_bundle);
    assert_eq!(e2_j.status, CheckStatus::Passed);
    assert!(e2_j.external_e2fsprogs_credit);
    assert!(!e2_j.g1_root_qualified);

    // Negative control 1: same-size FRNKEXT4 swap into cut_image_bytes -> BlockBoundaryFormatMismatch!
    let mut swap_cut = base_bundle.clone();
    swap_cut.cut_image_bytes = &model_bytes;
    swap_cut.asserted_receipt_digest = None;
    let j_swap = evaluate_recovery_evidence(&swap_cut);
    assert_eq!(j_swap.status, CheckStatus::Failed);
    assert!(!j_swap.hosted_served_recovery_credit);
    assert!(
        j_swap
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::BlockBoundaryFormatMismatch { .. })),
        "{j_swap:?}"
    );

    // Negative control 2: model-only engine claiming credit -> ModelOnlySubjectCannotGrantRealCredit!
    let mut model_stream = stream.clone();
    model_stream.engine = BackendEngine::ModelFrnkExt4;
    model_stream.format_id = "model-frnkext4".to_owned();
    model_stream.features = model_det.features_string();
    model_stream.geometry_tag = model_det.geometry_tag();
    model_stream.base_image_digest = blake3_hex(&model_bytes);
    model_stream.stream_digest = model_stream.recompute_stream_digest();
    let model_bundle = RecoveryEvidenceBundle {
        declared_source_revision: "rev-test-sto05".to_owned(),
        declared_engine: BackendEngine::ModelFrnkExt4,
        declared_features: model_det.features_string(),
        declared_transport: "unix-socket".to_owned(),
        declared_embedding: EmbeddingKind::Simulated,
        declared_format: "model-frnkext4".to_owned(),
        declared_geometry: model_det.geometry_tag(),
        declared_mount_gen: 4,
        declared_owner_pid: owner_pid,
        declared_serving_instance_id: None,
        declared_run_id: None,
        base_image_bytes: &model_bytes,
        cut_image_bytes: &model_bytes,
        stream: &model_stream,
        cut_index: 0,
        executed_cut_indices: None,
        executed_cuts: None,
        acknowledged_ops: vec![],
        independent_client_log: None,
        reader_report: Some(good_reader.clone()),
        replica: None,
        asserted_receipt_digest: None,
    };
    let j_model = evaluate_recovery_evidence(&model_bundle);
    assert!(!j_model.hosted_served_recovery_credit);
    assert!(!j_model.independent_recovery_credit);
    assert!(!j_model.served_campaign_credit);
    assert!(!j_model.g1_root_qualified);
    assert!(
        j_model
            .rejections
            .contains(&RejectionReason::ModelOnlySubjectCannotGrantRealCredit)
    );

    // Negative control 3: mismatched engine / geometry / source_revision / mount_gen / owner_pid / op_id!
    let mut bad_eng = base_bundle.clone();
    bad_eng.declared_engine = BackendEngine::FfsCoreExt4;
    bad_eng.asserted_receipt_digest = None;
    assert!(
        evaluate_recovery_evidence(&bad_eng)
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::EngineMismatch { .. }))
    );

    let mut bad_geo = base_bundle.clone();
    bad_geo.declared_geometry = "ext4-extent-4k:bs=4096:blocks=64:inodes=128:bytes=262144".into();
    bad_geo.asserted_receipt_digest = None;
    assert!(
        evaluate_recovery_evidence(&bad_geo)
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::GeometryMismatch { .. }))
    );

    let mut bad_rev = base_bundle.clone();
    bad_rev.declared_source_revision = "rev-other".into();
    bad_rev.asserted_receipt_digest = None;
    assert!(
        evaluate_recovery_evidence(&bad_rev)
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::SourceRevisionMismatch { .. }))
    );

    let mut bad_gen = base_bundle.clone();
    bad_gen.declared_mount_gen = 99;
    bad_gen.asserted_receipt_digest = None;
    assert!(
        evaluate_recovery_evidence(&bad_gen)
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::MountGenerationMismatch { .. }))
    );

    let mut bad_pid = base_bundle.clone();
    bad_pid.declared_owner_pid = owner_pid.wrapping_add(1);
    bad_pid.asserted_receipt_digest = None;
    assert!(
        evaluate_recovery_evidence(&bad_pid)
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::OwnerPidMismatch { .. }))
    );

    let mut bad_op = base_bundle.clone();
    bad_op.acknowledged_ops[0].op_id = "op-never-observed".into();
    bad_op.asserted_receipt_digest = None;
    assert!(
        evaluate_recovery_evidence(&bad_op)
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::OperationIdUnobserved { .. }))
    );

    // Negative control 4: equal user bytes (`/etc/hello.txt == "hello-bound-g1\n"`) on a DIFFERENT
    // independent 128-block ext4 image (different volume label/UUID -> different durable prefix!).
    let mut alt_vol =
        Ext4Volume::format_memory(TOTAL_BLOCKS as u32, "OTHER128").expect("format alt");
    alt_vol.mkdir("/etc").expect("alt mkdir");
    alt_vol
        .write_file("/etc/hello.txt", payload)
        .expect("alt write");
    let alt_bytes = alt_vol.to_bytes();
    assert_eq!(alt_vol.read_file("/etc/hello.txt").unwrap(), payload);
    assert_ne!(blake3_hex(&alt_bytes), cut_digest);
    let mut diff_prefix = base_bundle.clone();
    diff_prefix.cut_image_bytes = &alt_bytes;
    let mut alt_reader = good_reader.clone();
    alt_reader.image_digest = blake3_hex(&alt_bytes);
    diff_prefix.reader_report = Some(alt_reader);
    diff_prefix.asserted_receipt_digest = None;
    let j_diff_prefix = evaluate_recovery_evidence(&diff_prefix);
    assert_eq!(j_diff_prefix.status, CheckStatus::Failed);
    assert!(
        j_diff_prefix
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::DurablePrefixMismatch { .. })),
        "equal user bytes with different durable prefix MUST be rejected: {j_diff_prefix:?}"
    );

    // Negative control 5: spliced trace (splice block payload from `alt_vol` into stream and
    // recompute stream_digest, plus test untampered-digest mismatch) -> rejected!
    let mut spliced_stream = stream.clone();
    if let Some(ev) = spliced_stream
        .events
        .iter_mut()
        .find(|e| e.post_block_bytes.is_some())
    {
        let mut fake_blk = [0xA5u8; ffsd::device::BLOCK_SIZE];
        fake_blk[..4].copy_from_slice(&alt_bytes[..4]);
        ev.post_block_digest = Some(blake3_hex(&fake_blk));
        ev.post_block_bytes = Some(fake_blk.to_vec());
    }
    spliced_stream.stream_digest = spliced_stream.recompute_stream_digest();
    let mut spliced_bundle = base_bundle.clone();
    spliced_bundle.stream = &spliced_stream;
    spliced_bundle.asserted_receipt_digest = None;
    let j_spliced = evaluate_recovery_evidence(&spliced_bundle);
    assert_eq!(j_spliced.status, CheckStatus::Failed, "{j_spliced:?}");
    assert!(
        j_spliced
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::DurablePrefixMismatch { .. })),
        "spliced trace must fail durable prefix replay: {j_spliced:?}"
    );
    let mut bad_stream_digest = stream.clone();
    bad_stream_digest.stream_digest = "blake3:0000000000000000".to_owned();
    let mut bad_sd_bundle = base_bundle.clone();
    bad_sd_bundle.stream = &bad_stream_digest;
    bad_sd_bundle.asserted_receipt_digest = None;
    assert!(
        evaluate_recovery_evidence(&bad_sd_bundle)
            .rejections
            .contains(&RejectionReason::StreamDigestTampered)
    );

    // Negative control 6a: claiming `1..=N` in `executed_cut_indices` without per-cut image
    // digests & reader results (or with only 1 cut evidenced) MUST be refused (`fos-3uj6m.1`)!
    let mut unproven_bundle = base_bundle.clone();
    unproven_bundle.executed_cut_indices = Some((1..=total_events).collect());
    unproven_bundle.executed_cuts = None;
    unproven_bundle.asserted_receipt_digest = None;
    let j_unproven = evaluate_recovery_evidence(&unproven_bundle);
    assert_eq!(j_unproven.status, CheckStatus::Failed);
    assert!(!j_unproven.served_campaign_credit);
    assert!(
        j_unproven.rejections.iter().any(|r| matches!(
            r,
            RejectionReason::UnprovenCutClaim {
                claimed_cuts,
                evidenced_cuts: 0
            } if *claimed_cuts == total_events
        )),
        "bare 1..=N range without per-cut evidence must fail closed: {j_unproven:?}"
    );

    let mut single_cut_claim = base_bundle.clone();
    single_cut_claim.executed_cut_indices = Some((1..=total_events).collect());
    single_cut_claim.executed_cuts = Some(vec![all_cut_evidences[total_events - 1].clone()]);
    single_cut_claim.asserted_receipt_digest = None;
    let j_single_claim = evaluate_recovery_evidence(&single_cut_claim);
    assert_eq!(j_single_claim.status, CheckStatus::Failed);
    assert!(!j_single_claim.served_campaign_credit);
    assert!(
        j_single_claim.rejections.iter().any(|r| matches!(
            r,
            RejectionReason::UnprovenCutClaim {
                evidenced_cuts: 1,
                ..
            }
        )),
        "claiming 1..=N while showing 1 cut must fail closed: {j_single_claim:?}"
    );

    // Negative control 6b: per-cut evidence with forged digest on cut 1 MUST be refused!
    let mut forged_cuts = all_cut_evidences.clone();
    forged_cuts[0].image_digest = "blake3:0000000000000000".to_owned();
    let mut forged_bundle = base_bundle.clone();
    forged_bundle.executed_cuts = Some(forged_cuts);
    forged_bundle.asserted_receipt_digest = None;
    let j_forged = evaluate_recovery_evidence(&forged_bundle);
    assert_eq!(j_forged.status, CheckStatus::Failed);
    assert!(!j_forged.served_campaign_credit);
    assert!(
        j_forged
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::ReaderImageDigestMismatch { .. })),
        "forged per-cut digest must fail closed: {j_forged:?}"
    );

    // Negative control 6c: omitted cut compensated by a duplicate cut index (same total length N!).
    let mut dup_cuts = all_cut_evidences;
    dup_cuts[1] = dup_cuts[0].clone(); // cut 2 omitted, cut 1 duplicated -> len == total_events!
    let mut bad_cuts = base_bundle.clone();
    bad_cuts.executed_cuts = Some(dup_cuts);
    bad_cuts.asserted_receipt_digest = None;
    let j_dup_cuts = evaluate_recovery_evidence(&bad_cuts);
    assert_eq!(j_dup_cuts.status, CheckStatus::Failed);
    assert!(!j_dup_cuts.served_campaign_credit);
    assert!(
        j_dup_cuts.rejections.iter().any(|r| matches!(
            r,
            RejectionReason::MissingOrDuplicateCut {
                missing_cuts,
                duplicate_cuts,
                ..
            } if missing_cuts == &[2] && duplicate_cuts == &[1]
        )),
        "omitted cut compensated by duplicate must fail closed: {j_dup_cuts:?}"
    );

    // Negative control 7: producer decoder passed as independent reader -> rejected!
    let mut prod_reader = good_reader.clone();
    prod_reader.reader_kind = ReaderKind::ProducerDecoder;
    prod_reader.reader_tool = "ffsd-ext4-check-copy".to_owned();
    let mut prod_bundle = base_bundle.clone();
    prod_bundle.reader_report = Some(prod_reader);
    prod_bundle.asserted_receipt_digest = None;
    let j_prod = evaluate_recovery_evidence(&prod_bundle);
    assert_eq!(j_prod.status, CheckStatus::Failed);
    assert!(!j_prod.independent_recovery_credit);
    assert!(
        j_prod
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::ProducerDecoderNotIndependent { .. }))
    );

    // Negative control 8: missing independent reader (`DidNotRun`) denies independent credit
    // visibly WITHOUT erasing narrower valid hosted recovery result!
    let mut dnr_reader = good_reader;
    dnr_reader.reader_kind = ReaderKind::ExternalE2fsprogs;
    dnr_reader.status = CheckStatus::DidNotRun;
    dnr_reader.reason = Some("e2fsck_not_installed".to_owned());
    let mut dnr_bundle = base_bundle.clone();
    dnr_bundle.reader_report = Some(dnr_reader);
    dnr_bundle.asserted_receipt_digest = None;
    let j_dnr = evaluate_recovery_evidence(&dnr_bundle);
    assert_eq!(j_dnr.status, CheckStatus::DidNotRun);
    assert!(
        j_dnr.hosted_served_recovery_credit,
        "missing reader must not erase valid narrower hosted check"
    );
    assert!(!j_dnr.independent_recovery_credit);
    assert!(!j_dnr.served_campaign_credit);
    assert!(
        j_dnr
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::MissingIndependentReader { .. }))
    );

    // Negative control 9: zero observed events -> DidNotRun & zero credit!
    let mut empty_stream = stream.clone();
    empty_stream.events.clear();
    empty_stream.stream_digest = empty_stream.recompute_stream_digest();
    let mut empty_bundle = base_bundle.clone();
    empty_bundle.stream = &empty_stream;
    empty_bundle.cut_index = 0;
    empty_bundle.executed_cut_indices = None;
    empty_bundle.executed_cuts = Some(vec![]);
    empty_bundle.acknowledged_ops = vec![];
    empty_bundle.asserted_receipt_digest = None;
    let j_empty = evaluate_recovery_evidence(&empty_bundle);
    assert_eq!(j_empty.status, CheckStatus::DidNotRun);
    assert!(!j_empty.hosted_served_recovery_credit);
    assert!(
        j_empty
            .rejections
            .contains(&RejectionReason::ZeroObservedEvents)
    );

    // Negative control 10: tampering with the receipt alone CANNOT turn a rejected image eligible!
    let mut tampered_receipt = swap_cut;
    tampered_receipt.asserted_receipt_digest = Some(good_receipt);
    let j_tampered = evaluate_recovery_evidence(&tampered_receipt);
    assert_eq!(j_tampered.status, CheckStatus::Failed);
    assert!(!j_tampered.hosted_served_recovery_credit);
    assert!(
        j_tampered
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::TamperedReceiptDigest { .. }))
            && j_tampered
                .rejections
                .iter()
                .any(|r| matches!(r, RejectionReason::BlockBoundaryFormatMismatch { .. }))
    );

    // Confirm PersistenceProfile::parse round-trip.
    assert_eq!(
        PersistenceProfile::parse("honest"),
        Some(PersistenceProfile::HonestSyncAll)
    );
    assert_eq!(
        PersistenceProfile::parse("dishonest-drop-flush"),
        Some(PersistenceProfile::DishonestDropFlushes)
    );
    assert_eq!(
        PersistenceProfile::parse("skip-flush"),
        Some(PersistenceProfile::SkipFlush)
    );
    assert_eq!(PersistenceProfile::parse("bogus"), None);
}

#[test]
fn fos_0268x_vptb5_two_view_ledger_permutations_overwrite_rename_and_concurrency() {
    use depotd::blake3_hex;
    use ffsd::device::TOTAL_BLOCKS;
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::recovery_binding::{
        BackendEngine, CheckStatus, ClientAckRecord, ClientAttemptOutcome, EmbeddingKind,
        ExecutedCutEvidence, IndependentClientLog, IndependentReaderReport, MAX_OFFLINE_ATTEMPTS,
        ReaderKind, RecoveryEvidenceBundle, RejectionReason, compute_evidence_receipt_digest_v2,
        evaluate_concurrent_partial_order, evaluate_recovery_evidence, inspect_block_boundary,
    };
    use ffsd::server::{Ext4SocketServer, ServeOptions, encode_hex};
    use std::collections::BTreeMap;

    fn collect_ext4_files(vol: &Ext4Volume) -> BTreeMap<String, Vec<u8>> {
        fn walk(vol: &Ext4Volume, dir: &str, out: &mut BTreeMap<String, Vec<u8>>) {
            let Ok(entries) = vol.list_dir(dir) else {
                return;
            };
            for ent in entries {
                if ent.name == "." || ent.name == ".." {
                    continue;
                }
                let path = if dir == "/" {
                    format!("/{}", ent.name)
                } else {
                    format!("{dir}/{}", ent.name)
                };
                match ent.kind {
                    ffsd::ext4_fs::EntryKind::File => {
                        if let Ok(bytes) = vol.read_file(&path) {
                            out.insert(path, bytes);
                        }
                    }
                    ffsd::ext4_fs::EntryKind::Directory => walk(vol, &path, out),
                    ffsd::ext4_fs::EntryKind::Other => panic!("special file {path}"),
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(vol, "/", &mut out);
        out
    }

    fn all_perms<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        if items.len() <= 1 {
            return vec![items.to_vec()];
        }
        let mut out = Vec::new();
        for i in 0..items.len() {
            let mut rest = items.to_vec();
            let head = rest.remove(i);
            for mut tail in all_perms(&rest) {
                tail.insert(0, head.clone());
                out.push(tail);
            }
        }
        out
    }

    let owner_pid = std::process::id();
    let match_bytes = b"match\n".to_vec();

    // =========================================================================
    // 1. Clean two-file trace: all 5 peer-review ack mutations + stale base +
    //    embedding mismatch + future op at earlier cut (`fos-vptb5` AC #4)!
    // =========================================================================
    let img1 = CleanupFile(temp_img("vptb5-twofile"));
    let base1 = Ext4Volume::create_file(&img1.0, TOTAL_BLOCKS as u32, "TWOFILE")
        .expect("fmt1")
        .to_bytes();
    let det1 = inspect_block_boundary(&base1);
    let mut opts1 = ServeOptions::default_for_mount(1);
    opts1.device_id = Some("dev-twofile".to_owned());
    opts1.source_revision = "rev-vptb5".to_owned();
    let mut srv1 = Ext4SocketServer::open_with_options(&img1.0, opts1).expect("srv1");
    let hello = b"NAME=FrankenOS\n".to_vec();
    let second = b"SECOND-BYTES\n".to_vec();
    assert!(
        srv1.handle_line(
            "{\"op\":\"mkdir\",\"client_id\":\"distinct-client\",\"mount_gen\":1,\"op_id\":\"op-mk-etc\",\"path\":\"/etc\"}"
        )
        .contains("\"ok\":true")
    );
    assert!(
        srv1.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"distinct-client\",\"mount_gen\":1,\"op_id\":\"op-wr-hello\",\"path\":\"/etc/hello.txt\",\"data_hex\":\"{}\"}}",
            encode_hex(&hello)
        ))
        .contains("\"ok\":true")
    );
    assert!(
        srv1.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"distinct-client\",\"mount_gen\":1,\"op_id\":\"op-wr-second\",\"path\":\"/etc/second.txt\",\"data_hex\":\"{}\"}}",
            encode_hex(&second)
        ))
        .contains("\"ok\":true")
    );
    assert!(
        srv1.handle_line(
            "{\"op\":\"mv\",\"client_id\":\"distinct-client\",\"mount_gen\":1,\"op_id\":\"op-mv-second\",\"path\":\"/etc/second.txt\",\"dst\":\"/etc/moved.txt\"}"
        )
        .contains("\"ok\":true")
    );
    assert!(
        srv1.handle_line(
            "{\"op\":\"fsync\",\"client_id\":\"distinct-client\",\"mount_gen\":1,\"op_id\":\"op-fsync-1\"}"
        )
        .contains("\"ok\":true")
    );
    let stream1 = srv1.volume().trace_recorder().unwrap().stream().clone();
    let cut1 = srv1.volume().snapshot_durable_bytes();
    let files1 = collect_ext4_files(&Ext4Volume::open_bytes(&cut1).expect("open cut1"));
    let reader1 = IndependentReaderReport {
        reader_kind: ReaderKind::CrossProcessSpecObserver,
        reader_tool: "sto_recovery_judge.py".to_owned(),
        status: CheckStatus::Passed,
        reason: None,
        source_revision: "rev-vptb5".to_owned(),
        image_digest: blake3_hex(&cut1),
        detected_format: "ext4-extent-4k-0xef53".to_owned(),
        structural_valid: true,
        recovered_files: files1,
    };
    let mut mk_call = ClientAckRecord::fsync("op-mk-etc", "distinct-client", 1);
    mk_call.op_name = Some("mkdir".to_owned());
    mk_call.path = "/etc".to_owned();
    let wr_hello = ClientAckRecord::file_write(
        "op-wr-hello",
        "distinct-client",
        1,
        "/etc/hello.txt",
        hello.clone(),
        true,
    );
    let wr_second = ClientAckRecord::file_write(
        "op-wr-second",
        "distinct-client",
        1,
        "/etc/second.txt",
        second.clone(),
        true,
    );
    let mv_second = ClientAckRecord::rename(
        "op-mv-second",
        "distinct-client",
        1,
        "/etc/second.txt",
        "/etc/moved.txt",
        true,
    );
    let fsync1 = ClientAckRecord::fsync("op-fsync-1", "distinct-client", 1);
    let log1 = IndependentClientLog {
        source_revision: "rev-vptb5".to_owned(),
        run_id: "run-twofile-1".to_owned(),
        serving_instance_id: "inst-twofile-1".to_owned(),
        device_id: "dev-twofile".to_owned(),
        mount_gen: 1,
        owner_pid,
        workload_boundary_complete: true,
        enforce_bounded_caps: true,
        calls: vec![
            mk_call,
            wr_hello.clone(),
            wr_second.clone(),
            mv_second.clone(),
            fsync1,
        ],
    };
    let true_acks1 = vec![wr_hello.clone(), wr_second.clone(), mv_second.clone()];
    let cuts1_evidences: Vec<ExecutedCutEvidence> = (1..=stream1.events.len())
        .map(|k| {
            let b = stream1
                .materialize_durable_cut(&base1, k)
                .expect("materialize stream1 cut");
            let valid = inspect_block_boundary(&b).format_id() == "ext4-extent-4k-0xef53"
                && Ext4Volume::open_bytes(&b).is_ok();
            ExecutedCutEvidence {
                cut_index: k,
                image_digest: blake3_hex(&b),
                reader_kind: ReaderKind::CrossProcessSpecObserver,
                reader_tool: "sto_recovery_judge.py".to_owned(),
                status: if valid {
                    CheckStatus::Passed
                } else {
                    CheckStatus::Failed
                },
                structural_valid: valid,
            }
        })
        .collect();
    let mut b1 = RecoveryEvidenceBundle {
        declared_source_revision: "rev-vptb5".to_owned(),
        declared_engine: BackendEngine::ServedExt4Fs,
        declared_features: det1.features_string(),
        declared_transport: "unix-socket".to_owned(),
        declared_embedding: EmbeddingKind::Hosted,
        declared_format: "ext4-extent-4k-0xef53".to_owned(),
        declared_geometry: det1.geometry_tag(),
        declared_mount_gen: 1,
        declared_owner_pid: owner_pid,
        declared_serving_instance_id: Some("inst-twofile-1".to_owned()),
        declared_run_id: Some("run-twofile-1".to_owned()),
        base_image_bytes: &base1,
        cut_image_bytes: &cut1,
        stream: &stream1,
        cut_index: stream1.events.len(),
        executed_cut_indices: None,
        executed_cuts: Some(cuts1_evidences),
        acknowledged_ops: true_acks1.clone(),
        independent_client_log: Some(log1.clone()),
        reader_report: Some(reader1.clone()),
        replica: None,
        asserted_receipt_digest: None,
    };
    let v2_rcpt1 = compute_evidence_receipt_digest_v2(&b1);
    b1.asserted_receipt_digest = Some(v2_rcpt1);
    let j1 = evaluate_recovery_evidence(&b1);
    assert_eq!(j1.status, CheckStatus::Passed, "{j1:?}");
    assert!(j1.all_calls_proven && j1.served_campaign_credit && !j1.g1_root_qualified);
    assert_eq!(j1.historical_effect_count, 3);
    assert_eq!(j1.historical_fsync_count, 1);
    assert_eq!(j1.projected_visible_file_count, 2);

    // 5 peer-review acknowledgement mutations (holding original V2 receipt fixed!):
    // (a) foreign client on op-wr-hello
    let mut m_client = b1.clone();
    m_client.acknowledged_ops[0].client_id = "foreign-client".to_owned();
    let jm_c = evaluate_recovery_evidence(&m_client);
    assert_eq!(jm_c.status, CheckStatus::Failed, "foreign client must fail");
    assert!(!jm_c.served_campaign_credit);
    // (b) mkdir ID substituted for write
    let mut m_mkdir = b1.clone();
    m_mkdir.acknowledged_ops[0].op_id = "op-mk-etc".to_owned();
    assert_eq!(
        evaluate_recovery_evidence(&m_mkdir).status,
        CheckStatus::Failed
    );
    // (c) write & mv IDs swapped
    let mut m_swap = b1.clone();
    m_swap.acknowledged_ops[0].op_id = "op-mv-second".to_owned();
    m_swap.acknowledged_ops[2].op_id = "op-wr-hello".to_owned();
    assert_eq!(
        evaluate_recovery_evidence(&m_swap).status,
        CheckStatus::Failed
    );
    // (d) empty acks
    let mut m_empty = b1.clone();
    m_empty.acknowledged_ops.clear();
    assert_eq!(
        evaluate_recovery_evidence(&m_empty).status,
        CheckStatus::Failed
    );
    // (e) duplicate first ack
    let mut m_dup = b1.clone();
    m_dup.acknowledged_ops = vec![wr_hello.clone(), wr_hello.clone()];
    assert_eq!(
        evaluate_recovery_evidence(&m_dup).status,
        CheckStatus::Failed
    );

    // Also test ALL 5 mutations WITHOUT `independent_client_log` and WITHOUT `op_name`!
    let mut b1_nolog = b1.clone();
    b1_nolog.independent_client_log = None;
    b1_nolog.asserted_receipt_digest = None;
    for mut_acks in [
        {
            let mut a = true_acks1.clone();
            a[0].client_id = "foreign-client".to_owned();
            a[0].op_name = None;
            a
        },
        {
            let mut a = true_acks1.clone();
            a[0].op_id = "op-mk-etc".to_owned();
            a[0].op_name = None;
            a
        },
        {
            let mut a = true_acks1.clone();
            a[0].op_id = "op-mv-second".to_owned();
            a[0].op_name = None;
            a[2].op_id = "op-wr-hello".to_owned();
            a[2].op_name = None;
            a[2].dst_path = None;
            a[2].path = "/etc/moved.txt".to_owned();
            a[2].expected_content = Some(second.clone());
            a
        },
        vec![],
        vec![wr_hello.clone(), wr_hello.clone()],
    ] {
        let mut t = b1_nolog.clone();
        t.acknowledged_ops = mut_acks;
        let jt = evaluate_recovery_evidence(&t);
        assert_eq!(
            jt.status,
            CheckStatus::Failed,
            "no-log mutation must fail: {jt:?}"
        );
        assert!(!jt.served_campaign_credit);
    }

    // Mismatched embedding & stale base digest & cross-run & reused PID & incomplete boundary!
    let mut b_emb = b1.clone();
    b_emb.declared_embedding = EmbeddingKind::Native;
    b_emb.asserted_receipt_digest = None;
    assert!(
        evaluate_recovery_evidence(&b_emb)
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::EmbeddingMismatch { .. }))
    );

    let mut b_inst = b1.clone();
    b_inst.declared_serving_instance_id = Some("reused-pid-other-instance".to_owned());
    b_inst.asserted_receipt_digest = None;
    assert!(
        evaluate_recovery_evidence(&b_inst)
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::ServingInstanceOrRunMismatch { .. }))
    );

    let mut b_inc = b1.clone();
    b_inc.asserted_receipt_digest = None;
    b_inc
        .independent_client_log
        .as_mut()
        .unwrap()
        .workload_boundary_complete = false;
    let j_inc = evaluate_recovery_evidence(&b_inc);
    assert_eq!(j_inc.status, CheckStatus::DidNotRun);
    assert!(j_inc.hosted_served_recovery_credit);
    assert!(!j_inc.all_calls_proven && !j_inc.served_campaign_credit);
    // Definite contradiction + incomplete boundary MUST stay Failed!
    let mut b_inc_bad = b_inc.clone();
    b_inc_bad.acknowledged_ops[0].client_id = "foreign-client".to_owned();
    assert_eq!(
        evaluate_recovery_evidence(&b_inc_bad).status,
        CheckStatus::Failed
    );

    // Bounded offline cap exceeded (`> 32` attempts) -> DidNotRun without silent truncation!
    let mut b_cap = b1.clone();
    b_cap.asserted_receipt_digest = None;
    let cap_log = b_cap.independent_client_log.as_mut().unwrap();
    for _ in 0..(MAX_OFFLINE_ATTEMPTS + 1) {
        let mut r = wr_hello.clone();
        r.outcome = ClientAttemptOutcome::ReplayedRetry;
        cap_log.calls.push(r);
    }
    let j_cap = evaluate_recovery_evidence(&b_cap);
    assert_eq!(j_cap.status, CheckStatus::DidNotRun);
    assert!(!j_cap.all_calls_proven);
    assert!(
        j_cap
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::ResourceCapExceeded { .. }))
    );

    // =========================================================================
    // 2. Shared local op_id across clients `a` and `b` + retry/conflict/stale +
    //    exact 21-list (`2/21`) & 820-list (`6/820`) enumerations (`fos-vptb5` AC #5)!
    // =========================================================================
    let img2 = CleanupFile(temp_img("vptb5-shared-ab"));
    let base2 = Ext4Volume::create_file(&img2.0, TOTAL_BLOCKS as u32, "SHAREDAB")
        .expect("fmt2")
        .to_bytes();
    let det2 = inspect_block_boundary(&base2);
    let mut opts2 = ServeOptions::default_for_mount(1);
    opts2.device_id = Some("dev-ab".to_owned());
    opts2.source_revision = "rev-vptb5".to_owned();
    let mut srv2 = Ext4SocketServer::open_with_options(&img2.0, opts2).expect("srv2");
    assert!(
        srv2.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"a\",\"mount_gen\":1,\"op_id\":\"op-shared\",\"path\":\"/a\",\"data_hex\":\"{}\"}}",
            encode_hex(&match_bytes)
        ))
        .contains("\"ok\":true")
    );
    assert!(
        srv2.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"b\",\"mount_gen\":1,\"op_id\":\"op-shared\",\"path\":\"/b\",\"data_hex\":\"{}\"}}",
            encode_hex(&match_bytes)
        ))
        .contains("\"ok\":true")
    );
    let evs_before_noop = srv2
        .volume()
        .trace_recorder()
        .unwrap()
        .stream()
        .events
        .len();
    // Exact retry -> replayed=true, ZERO event growth!
    let retry_resp = srv2.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"a\",\"mount_gen\":1,\"op_id\":\"op-shared\",\"path\":\"/a\",\"data_hex\":\"{}\"}}",
        encode_hex(&match_bytes)
    ));
    assert!(retry_resp.contains("\"ok\":true") && retry_resp.contains("\"replayed\":true"));
    assert_eq!(
        srv2.volume()
            .trace_recorder()
            .unwrap()
            .stream()
            .events
            .len(),
        evs_before_noop
    );
    // Conflict on changed request -> IDEMPOTENCY_CONFLICT, ZERO event growth!
    let conf_resp = srv2.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"a\",\"mount_gen\":1,\"op_id\":\"op-shared\",\"path\":\"/a\",\"data_hex\":\"{}\"}}",
        encode_hex(b"other\n")
    ));
    assert!(conf_resp.contains("IDEMPOTENCY_CONFLICT"));
    assert_eq!(
        srv2.volume()
            .trace_recorder()
            .unwrap()
            .stream()
            .events
            .len(),
        evs_before_noop
    );
    // Stale mount_gen -> STALE_MOUNT_GEN, ZERO event growth!
    let stale_resp = srv2.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"a\",\"mount_gen\":9,\"op_id\":\"op-stale\",\"path\":\"/z\",\"data_hex\":\"{}\"}}",
        encode_hex(&match_bytes)
    ));
    assert!(stale_resp.contains("STALE_MOUNT_GEN"), "{stale_resp}");
    assert_eq!(
        srv2.volume()
            .trace_recorder()
            .unwrap()
            .stream()
            .events
            .len(),
        evs_before_noop
    );
    // Final explicit fsync -> retained in historical ledger even though dirty blocks == 0!
    assert!(
        srv2.handle_line(
            "{\"op\":\"fsync\",\"client_id\":\"a\",\"mount_gen\":1,\"op_id\":\"op-fsync\"}"
        )
        .contains("\"ok\":true")
    );
    let stream2 = srv2.volume().trace_recorder().unwrap().stream().clone();
    assert_eq!(stream2.events.len(), evs_before_noop + 1);
    let cut2 = srv2.volume().snapshot_durable_bytes();
    let reader2 = IndependentReaderReport {
        reader_kind: ReaderKind::CrossProcessSpecObserver,
        reader_tool: "sto_recovery_judge.py".to_owned(),
        status: CheckStatus::Passed,
        reason: None,
        source_revision: "rev-vptb5".to_owned(),
        image_digest: blake3_hex(&cut2),
        detected_format: "ext4-extent-4k-0xef53".to_owned(),
        structural_valid: true,
        recovered_files: collect_ext4_files(&Ext4Volume::open_bytes(&cut2).expect("open cut2")),
    };
    let a_wr = ClientAckRecord::file_write("op-shared", "a", 1, "/a", match_bytes.clone(), true);
    let b_wr = ClientAckRecord::file_write("op-shared", "b", 1, "/b", match_bytes.clone(), true);
    let mut a_retry = a_wr.clone();
    a_retry.outcome = ClientAttemptOutcome::ReplayedRetry;
    let mut a_conf =
        ClientAckRecord::file_write("op-shared", "a", 1, "/a", b"other\n".to_vec(), false);
    a_conf.outcome = ClientAttemptOutcome::Conflict;
    let mut a_stale =
        ClientAckRecord::file_write("op-stale", "a", 9, "/z", match_bytes.clone(), false);
    a_stale.outcome = ClientAttemptOutcome::StaleGeneration;
    let log2 = IndependentClientLog {
        source_revision: "rev-vptb5".to_owned(),
        run_id: "run-ab".to_owned(),
        serving_instance_id: "inst-ab".to_owned(),
        device_id: "dev-ab".to_owned(),
        mount_gen: 1,
        owner_pid,
        workload_boundary_complete: true,
        enforce_bounded_caps: true,
        calls: vec![
            a_wr,
            b_wr,
            a_retry,
            a_conf,
            a_stale,
            ClientAckRecord::fsync("op-fsync", "a", 1),
        ],
    };
    let pairs4 = [("a", "/a"), ("a", "/b"), ("b", "/a"), ("b", "/b")];
    let mut lists21: Vec<Vec<ClientAckRecord>> = vec![vec![]];
    for &(c1, p1) in &pairs4 {
        lists21.push(vec![ClientAckRecord::file_write(
            "op-shared",
            c1,
            1,
            p1,
            match_bytes.clone(),
            true,
        )]);
        for &(c2, p2) in &pairs4 {
            lists21.push(vec![
                ClientAckRecord::file_write("op-shared", c1, 1, p1, match_bytes.clone(), true),
                ClientAckRecord::file_write("op-shared", c2, 1, p2, match_bytes.clone(), true),
            ]);
        }
    }
    assert_eq!(lists21.len(), 21);
    let mut matched21 = 0usize;
    for cand in lists21 {
        let b_cand = RecoveryEvidenceBundle {
            declared_source_revision: "rev-vptb5".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: det2.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: "ext4-extent-4k-0xef53".to_owned(),
            declared_geometry: det2.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: owner_pid,
            declared_serving_instance_id: Some("inst-ab".to_owned()),
            declared_run_id: Some("run-ab".to_owned()),
            base_image_bytes: &base2,
            cut_image_bytes: &cut2,
            stream: &stream2,
            cut_index: stream2.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: cand,
            independent_client_log: Some(log2.clone()),
            reader_report: Some(reader2.clone()),
            replica: None,
            asserted_receipt_digest: None,
        };
        if evaluate_recovery_evidence(&b_cand).status == CheckStatus::Passed {
            matched21 += 1;
        }
    }
    assert_eq!(matched21, 2, "exactly 2 of 21 declarations must pass!");

    // =========================================================================
    // 3. 4-write swap `(a,/a),(a,/b),(b,/a),(b,/b)` with `x,y,y,x` vs `y,x,x,y`:
    //    24/24 own-run match, 48/48 cross-run substitutions REJECTED (`fos-vptb5` AC #6)!
    // =========================================================================
    let run_4w = |tag: &str, ops: [(&str, &str, &str); 4]| {
        let img = CleanupFile(temp_img(tag));
        let base = Ext4Volume::create_file(&img.0, TOTAL_BLOCKS as u32, "FOURWR")
            .expect("fmt4")
            .to_bytes();
        let det = inspect_block_boundary(&base);
        let mut o = ServeOptions::default_for_mount(1);
        o.device_id = Some(format!("dev-{tag}"));
        o.source_revision = "rev-vptb5".to_owned();
        let mut s = Ext4SocketServer::open_with_options(&img.0, o).expect("srv4");
        let mut calls = Vec::new();
        for (c, op_id, p) in ops {
            assert!(
                s.handle_line(&format!(
                    "{{\"op\":\"write\",\"client_id\":\"{c}\",\"mount_gen\":1,\"op_id\":\"{op_id}\",\"path\":\"{p}\",\"data_hex\":\"{}\"}}",
                    encode_hex(&match_bytes)
                ))
                .contains("\"ok\":true")
            );
            calls.push(ClientAckRecord::file_write(
                op_id,
                c,
                1,
                p,
                match_bytes.clone(),
                true,
            ));
        }
        assert!(
            s.handle_line(
                "{\"op\":\"fsync\",\"client_id\":\"a\",\"mount_gen\":1,\"op_id\":\"f1\"}"
            )
            .contains("\"ok\":true")
        );
        let mut log_calls = calls.clone();
        log_calls.push(ClientAckRecord::fsync("f1", "a", 1));
        let stream = s.volume().trace_recorder().unwrap().stream().clone();
        let cut = s.volume().snapshot_durable_bytes();
        let reader = IndependentReaderReport {
            reader_kind: ReaderKind::CrossProcessSpecObserver,
            reader_tool: "sto_recovery_judge.py".to_owned(),
            status: CheckStatus::Passed,
            reason: None,
            source_revision: "rev-vptb5".to_owned(),
            image_digest: blake3_hex(&cut),
            detected_format: "ext4-extent-4k-0xef53".to_owned(),
            structural_valid: true,
            recovered_files: collect_ext4_files(&Ext4Volume::open_bytes(&cut).expect("open4")),
        };
        let log = IndependentClientLog {
            source_revision: "rev-vptb5".to_owned(),
            run_id: format!("run-{tag}"),
            serving_instance_id: format!("inst-{tag}"),
            device_id: format!("dev-{tag}"),
            mount_gen: 1,
            owner_pid,
            workload_boundary_complete: true,
            enforce_bounded_caps: true,
            calls: log_calls,
        };
        (base, det, cut, stream, reader, log, calls)
    };
    let (b4a, d4a, c4a, s4a, r4a, l4a, calls4a) = run_4w(
        "4w-xyyx",
        [
            ("a", "x", "/a"),
            ("a", "y", "/b"),
            ("b", "y", "/a"),
            ("b", "x", "/b"),
        ],
    );
    let (b4b, d4b, c4b, s4b, r4b, l4b, calls4b) = run_4w(
        "4w-yxxy",
        [
            ("a", "y", "/a"),
            ("a", "x", "/b"),
            ("b", "x", "/a"),
            ("b", "y", "/b"),
        ],
    );
    let perms_a = all_perms(&calls4a);
    let perms_b = all_perms(&calls4b);
    assert_eq!(perms_a.len(), 24);
    assert_eq!(perms_b.len(), 24);
    for pa in &perms_a {
        let ba_ok = RecoveryEvidenceBundle {
            declared_source_revision: "rev-vptb5".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: d4a.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: "ext4-extent-4k-0xef53".to_owned(),
            declared_geometry: d4a.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: owner_pid,
            declared_serving_instance_id: Some(l4a.serving_instance_id.clone()),
            declared_run_id: Some(l4a.run_id.clone()),
            base_image_bytes: &b4a,
            cut_image_bytes: &c4a,
            stream: &s4a,
            cut_index: s4a.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: pa.clone(),
            independent_client_log: Some(l4a.clone()),
            reader_report: Some(r4a.clone()),
            replica: None,
            asserted_receipt_digest: None,
        };
        assert_eq!(
            evaluate_recovery_evidence(&ba_ok).status,
            CheckStatus::Passed
        );
        let ba_cross = RecoveryEvidenceBundle {
            declared_source_revision: "rev-vptb5".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: d4b.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: "ext4-extent-4k-0xef53".to_owned(),
            declared_geometry: d4b.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: owner_pid,
            declared_serving_instance_id: Some(l4b.serving_instance_id.clone()),
            declared_run_id: Some(l4b.run_id.clone()),
            base_image_bytes: &b4b,
            cut_image_bytes: &c4b,
            stream: &s4b,
            cut_index: s4b.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: pa.clone(),
            independent_client_log: Some(l4b.clone()),
            reader_report: Some(r4b.clone()),
            replica: None,
            asserted_receipt_digest: None,
        };
        assert_eq!(
            evaluate_recovery_evidence(&ba_cross).status,
            CheckStatus::Failed
        );
    }
    for pb in &perms_b {
        let bb_ok = RecoveryEvidenceBundle {
            declared_source_revision: "rev-vptb5".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: d4b.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: "ext4-extent-4k-0xef53".to_owned(),
            declared_geometry: d4b.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: owner_pid,
            declared_serving_instance_id: Some(l4b.serving_instance_id.clone()),
            declared_run_id: Some(l4b.run_id.clone()),
            base_image_bytes: &b4b,
            cut_image_bytes: &c4b,
            stream: &s4b,
            cut_index: s4b.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: pb.clone(),
            independent_client_log: Some(l4b.clone()),
            reader_report: Some(r4b.clone()),
            replica: None,
            asserted_receipt_digest: None,
        };
        assert_eq!(
            evaluate_recovery_evidence(&bb_ok).status,
            CheckStatus::Passed
        );
        let bb_cross = RecoveryEvidenceBundle {
            declared_source_revision: "rev-vptb5".to_owned(),
            declared_engine: BackendEngine::ServedExt4Fs,
            declared_features: d4a.features_string(),
            declared_transport: "unix-socket".to_owned(),
            declared_embedding: EmbeddingKind::Hosted,
            declared_format: "ext4-extent-4k-0xef53".to_owned(),
            declared_geometry: d4a.geometry_tag(),
            declared_mount_gen: 1,
            declared_owner_pid: owner_pid,
            declared_serving_instance_id: Some(l4a.serving_instance_id.clone()),
            declared_run_id: Some(l4a.run_id.clone()),
            base_image_bytes: &b4a,
            cut_image_bytes: &c4a,
            stream: &s4a,
            cut_index: s4a.events.len(),
            executed_cut_indices: None,
            executed_cuts: None,
            acknowledged_ops: pb.clone(),
            independent_client_log: Some(l4a.clone()),
            reader_report: Some(r4a.clone()),
            replica: None,
            asserted_receipt_digest: None,
        };
        assert_eq!(
            evaluate_recovery_evidence(&bb_cross).status,
            CheckStatus::Failed
        );
    }

    // =========================================================================
    // 4. Overwrite + rename history (`fos-vptb5` AC #7):
    //    a writes /a (v1), b writes /a (v1), a writes /a (v2), a renames /a->/b.
    //    Check earlier flush cut (future write rejected!), final projection = 1
    //    visible /b (v2) + 4 historical effects, dropped history rejected!
    // =========================================================================
    let img_ow = CleanupFile(temp_img("vptb5-ow-rename"));
    let base_ow = Ext4Volume::create_file(&img_ow.0, TOTAL_BLOCKS as u32, "OWREN")
        .expect("fmt-ow")
        .to_bytes();
    let det_ow = inspect_block_boundary(&base_ow);
    let mut o_ow = ServeOptions::default_for_mount(1);
    o_ow.device_id = Some("dev-ow".to_owned());
    o_ow.source_revision = "rev-vptb5".to_owned();
    let mut s_ow = Ext4SocketServer::open_with_options(&img_ow.0, o_ow).expect("srv-ow");
    let v1 = b"version-one\n".to_vec();
    let v2 = b"version-two-updated\n".to_vec();
    assert!(
        s_ow.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"a\",\"mount_gen\":1,\"op_id\":\"ow-1\",\"path\":\"/a\",\"data_hex\":\"{}\"}}",
            encode_hex(&v1)
        ))
        .contains("\"ok\":true")
    );
    let cut_after_op1 = s_ow
        .volume()
        .trace_recorder()
        .unwrap()
        .stream()
        .events
        .len();
    assert!(
        s_ow.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"b\",\"mount_gen\":1,\"op_id\":\"ow-2\",\"path\":\"/a\",\"data_hex\":\"{}\"}}",
            encode_hex(&v1)
        ))
        .contains("\"ok\":true")
    );
    assert!(
        s_ow.handle_line(&format!(
            "{{\"op\":\"write\",\"client_id\":\"a\",\"mount_gen\":1,\"op_id\":\"ow-3\",\"path\":\"/a\",\"data_hex\":\"{}\"}}",
            encode_hex(&v2)
        ))
        .contains("\"ok\":true")
    );
    assert!(
        s_ow.handle_line(
            "{\"op\":\"mv\",\"client_id\":\"a\",\"mount_gen\":1,\"op_id\":\"ow-4\",\"path\":\"/a\",\"dst\":\"/b\"}"
        )
        .contains("\"ok\":true")
    );
    let st_ow = s_ow.volume().trace_recorder().unwrap().stream().clone();
    let c1 = ClientAckRecord::file_write("ow-1", "a", 1, "/a", v1.clone(), true);
    let c2 = ClientAckRecord::file_write("ow-2", "b", 1, "/a", v1, true);
    let c3 = ClientAckRecord::file_write("ow-3", "a", 1, "/a", v2.clone(), true);
    let c4 = ClientAckRecord::rename("ow-4", "a", 1, "/a", "/b", true);
    let log_ow = IndependentClientLog {
        source_revision: "rev-vptb5".to_owned(),
        run_id: "run-ow".to_owned(),
        serving_instance_id: "inst-ow".to_owned(),
        device_id: "dev-ow".to_owned(),
        mount_gen: 1,
        owner_pid,
        workload_boundary_complete: true,
        enforce_bounded_caps: true,
        calls: vec![c1.clone(), c2.clone(), c3.clone(), c4.clone()],
    };
    // Earlier cut after op1: offering future op `ow-2` MUST fail with FutureOperationAtEarlierCut!
    let early_bytes = st_ow
        .materialize_durable_cut(&base_ow, cut_after_op1)
        .expect("early cut");
    let early_reader = IndependentReaderReport {
        reader_kind: ReaderKind::CrossProcessSpecObserver,
        reader_tool: "sto_recovery_judge.py".to_owned(),
        status: CheckStatus::Passed,
        reason: None,
        source_revision: "rev-vptb5".to_owned(),
        image_digest: blake3_hex(&early_bytes),
        detected_format: "ext4-extent-4k-0xef53".to_owned(),
        structural_valid: true,
        recovered_files: collect_ext4_files(&Ext4Volume::open_bytes(&early_bytes).expect("early")),
    };
    let b_early_ok = RecoveryEvidenceBundle {
        declared_source_revision: "rev-vptb5".to_owned(),
        declared_engine: BackendEngine::ServedExt4Fs,
        declared_features: det_ow.features_string(),
        declared_transport: "unix-socket".to_owned(),
        declared_embedding: EmbeddingKind::Hosted,
        declared_format: "ext4-extent-4k-0xef53".to_owned(),
        declared_geometry: det_ow.geometry_tag(),
        declared_mount_gen: 1,
        declared_owner_pid: owner_pid,
        declared_serving_instance_id: Some("inst-ow".to_owned()),
        declared_run_id: Some("run-ow".to_owned()),
        base_image_bytes: &base_ow,
        cut_image_bytes: &early_bytes,
        stream: &st_ow,
        cut_index: cut_after_op1,
        executed_cut_indices: None,
        executed_cuts: None,
        acknowledged_ops: vec![c1.clone()],
        independent_client_log: Some(log_ow.clone()),
        reader_report: Some(early_reader.clone()),
        replica: None,
        asserted_receipt_digest: None,
    };
    assert_eq!(
        evaluate_recovery_evidence(&b_early_ok).status,
        CheckStatus::Passed
    );
    let mut b_future = b_early_ok;
    b_future.acknowledged_ops = vec![c1.clone(), c2.clone()];
    let j_future = evaluate_recovery_evidence(&b_future);
    assert_eq!(j_future.status, CheckStatus::Failed);
    assert!(
        j_future
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::FutureOperationAtEarlierCut { op_id, .. } if op_id == "ow-2")),
        "{j_future:?}"
    );

    // Final cut: 1 visible `/b` with v2 (NOT `/a`!) and 4 historical effects!
    let final_ow = s_ow.volume().snapshot_durable_bytes();
    let final_ow_files = collect_ext4_files(&Ext4Volume::open_bytes(&final_ow).expect("fin-ow"));
    assert_eq!(final_ow_files.len(), 1);
    assert_eq!(final_ow_files.get("/b"), Some(&v2));
    let final_ow_reader = IndependentReaderReport {
        reader_kind: ReaderKind::CrossProcessSpecObserver,
        reader_tool: "sto_recovery_judge.py".to_owned(),
        status: CheckStatus::Passed,
        reason: None,
        source_revision: "rev-vptb5".to_owned(),
        image_digest: blake3_hex(&final_ow),
        detected_format: "ext4-extent-4k-0xef53".to_owned(),
        structural_valid: true,
        recovered_files: final_ow_files,
    };
    let b_fin_ow = RecoveryEvidenceBundle {
        declared_source_revision: "rev-vptb5".to_owned(),
        declared_engine: BackendEngine::ServedExt4Fs,
        declared_features: det_ow.features_string(),
        declared_transport: "unix-socket".to_owned(),
        declared_embedding: EmbeddingKind::Hosted,
        declared_format: "ext4-extent-4k-0xef53".to_owned(),
        declared_geometry: det_ow.geometry_tag(),
        declared_mount_gen: 1,
        declared_owner_pid: owner_pid,
        declared_serving_instance_id: Some("inst-ow".to_owned()),
        declared_run_id: Some("run-ow".to_owned()),
        base_image_bytes: &base_ow,
        cut_image_bytes: &final_ow,
        stream: &st_ow,
        cut_index: st_ow.events.len(),
        executed_cut_indices: None,
        executed_cuts: None,
        acknowledged_ops: vec![c1.clone(), c2.clone(), c3.clone(), c4.clone()],
        independent_client_log: Some(log_ow),
        reader_report: Some(final_ow_reader),
        replica: None,
        asserted_receipt_digest: None,
    };
    let j_fin_ow = evaluate_recovery_evidence(&b_fin_ow);
    assert_eq!(j_fin_ow.status, CheckStatus::Passed, "{j_fin_ow:?}");
    assert_eq!(j_fin_ow.historical_effect_count, 4);
    assert_eq!(j_fin_ow.projected_visible_file_count, 1);

    // Dropping one superseded historical effect (`ow-2`) MUST fail (`DroppedHistoricalEffect`)!
    let mut b_drop_hist = b_fin_ow;
    b_drop_hist.acknowledged_ops = vec![c1, c3, c4];
    let j_drop = evaluate_recovery_evidence(&b_drop_hist);
    assert_eq!(j_drop.status, CheckStatus::Failed);
    assert!(
        j_drop.rejections.iter().any(|r| matches!(
            r,
            RejectionReason::DroppedHistoricalEffect {
                expected: 4,
                observed: 3
            }
        )),
        "{j_drop:?}"
    );

    // =========================================================================
    // 5. Concurrent partial-order lab test (`fos-vptb5` AC #9):
    //    commuting disjoint pair vs overlapping same-path pair!
    // =========================================================================
    let mut px = ClientAckRecord::file_write("cx", "a", 1, "/x", b"x\n".to_vec(), true);
    px.invoke_order = Some(1);
    px.complete_order = Some(4);
    let mut py = ClientAckRecord::file_write("cy", "b", 1, "/y", b"y\n".to_vec(), true);
    py.invoke_order = Some(2);
    py.complete_order = Some(3);
    let mut ns_comm = BTreeMap::new();
    ns_comm.insert("/x".to_owned(), b"x\n".to_vec());
    ns_comm.insert("/y".to_owned(), b"y\n".to_vec());
    let r_comm = evaluate_concurrent_partial_order(&[px, py], &ns_comm, None);
    assert_eq!(r_comm.status, CheckStatus::Passed);
    assert!(r_comm.commuted_independent_pair && !r_comm.overlapping_same_path);

    // Overlapping same-path writes `[1..4]` & `[2..3]` to `/s`: without order witness -> DidNotRun;
    // with trace witness -> Passed; violating completion-before-invocation -> Failed!
    let mut ps1 = ClientAckRecord::file_write("s1", "a", 1, "/s", b"one".to_vec(), true);
    ps1.invoke_order = Some(1);
    ps1.complete_order = Some(4);
    let mut ps2 = ClientAckRecord::file_write("s2", "b", 1, "/s", b"two".to_vec(), true);
    ps2.invoke_order = Some(2);
    ps2.complete_order = Some(3);
    let mut ns_two = BTreeMap::new();
    ns_two.insert("/s".to_owned(), b"two".to_vec());
    let r_unres = evaluate_concurrent_partial_order(&[ps1.clone(), ps2.clone()], &ns_two, None);
    assert_eq!(r_unres.status, CheckStatus::DidNotRun);
    assert!(r_unres.overlapping_same_path);
    let wit = vec![
        ("a".to_owned(), "s1".to_owned()),
        ("b".to_owned(), "s2".to_owned()),
    ];
    let r_wit = evaluate_concurrent_partial_order(&[ps1, ps2], &ns_two, Some(&wit));
    assert_eq!(r_wit.status, CheckStatus::Passed);

    // Completion-before-invocation (`c1=[1..2]` strictly before `c2=[3..4]`): observing `c1`'s
    // stale bytes MUST fail `PartialOrderViolation`!
    let mut seq1 = ClientAckRecord::file_write("q1", "a", 1, "/s", b"first".to_vec(), true);
    seq1.invoke_order = Some(1);
    seq1.complete_order = Some(2);
    let mut seq2 = ClientAckRecord::file_write("q2", "b", 1, "/s", b"second".to_vec(), true);
    seq2.invoke_order = Some(3);
    seq2.complete_order = Some(4);
    let mut ns_stale = BTreeMap::new();
    ns_stale.insert("/s".to_owned(), b"first".to_vec());
    let r_viol = evaluate_concurrent_partial_order(&[seq1, seq2], &ns_stale, None);
    assert_eq!(r_viol.status, CheckStatus::Failed);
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

    // 5. Of the volumes in the table that the boot kernel tests itself against, only those
    //    that it would write are opened (`fos-7tr81.1`).
    let mut rows = [0; 2];
    for row in include_str!("ext4_features.txt")
        .lines()
        .filter(|row| !row.is_empty() && !row.starts_with('#'))
    {
        let fields: Vec<&str> = row.split(' ').collect();
        let mut volume = base_bytes.clone();
        for (i, field) in fields[..3].iter().enumerate() {
            let bits = u32::from_str_radix(field.trim_start_matches("0x"), 16).expect("bits");
            volume[1024 + 92 + 4 * i..][..4].copy_from_slice(&bits.to_le_bytes());
        }
        let opened = Ext4Volume::open_bytes(&volume).is_ok();
        assert_eq!(opened, fields[3] == "read-write", "{row}");
        rows[usize::from(opened)] += 1;
    }
    assert_eq!(rows, [51, 3]);

    // 6. Superblock UUID derives from real hex bytes after stripping `blake3:` prefix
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

    // (g) Batch F2 (H5): fsck_validate must reject regular files with initialized extents past EOF,
    //     and journaled volumes with corrupt JBD2 superblock or bad inode-8 metadata/extents.
    let mut past_eof = sparse_vol.to_bytes();
    past_eof[s_ioff + 0x04..s_ioff + 0x08].copy_from_slice(&0u32.to_le_bytes());
    let v_past_eof = Ext4Volume::open_bytes(&past_eof).expect("open past_eof");
    assert!(
        v_past_eof.fsck_validate().is_err(),
        "fsck_validate must reject initialized extent past i_size == 0"
    );

    let j_tmp =
        std::env::temp_dir().join(format!("fos-sto05-h5-journal-{}.ext4", std::process::id()));
    let j_vol =
        Ext4Volume::create_journaled_file(&j_tmp, 128, 16, "H5JRNL").expect("create journaled");
    let j_good = j_vol.to_bytes();
    let _ = std::fs::remove_file(&j_tmp);
    assert!(
        Ext4Volume::open_bytes(&j_good)
            .expect("open good journal")
            .fsck_validate()
            .expect("good journal fsck")
            .valid
    );
    let j_ino_off = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + 7 * EXT4_INODE_SIZE;
    let j_first_blk = u32::from_le_bytes(
        j_good[j_ino_off + 0x3C..j_ino_off + 0x40]
            .try_into()
            .unwrap(),
    ) as usize;
    // Zero JBD2 superblock block 0 -> must fail fsck_validate!
    let mut j_zero_sb = j_good.clone();
    j_zero_sb[j_first_blk * BLOCK_SIZE..(j_first_blk + 1) * BLOCK_SIZE].fill(0);
    assert!(
        Ext4Volume::open_bytes(&j_zero_sb)
            .expect("open j_zero_sb")
            .fsck_validate()
            .is_err(),
        "fsck_validate must reject zeroed JBD2 superblock"
    );
    // Bad inode-8 links_count (9 instead of 1) -> must fail fsck_validate!
    let mut j_bad_links = j_good.clone();
    j_bad_links[j_ino_off + 0x1A..j_ino_off + 0x1C].copy_from_slice(&9u16.to_le_bytes());
    assert!(
        Ext4Volume::open_bytes(&j_bad_links)
            .expect("open j_bad_links")
            .fsck_validate()
            .is_err(),
        "fsck_validate must reject inode-8 links_count != 1"
    );
    // Bad inode-8 logical_block = 5 (sparse journal) -> must fail fsck_validate!
    let mut j_sparse = j_good;
    j_sparse[j_ino_off + 0x34..j_ino_off + 0x38].copy_from_slice(&5u32.to_le_bytes());
    assert!(
        Ext4Volume::open_bytes(&j_sparse)
            .expect("open j_sparse")
            .fsck_validate()
            .is_err(),
        "fsck_validate must reject sparse journal inode extent"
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

    // (g) Pass-2 regressions: `stat` classifies non-dir/non-reg inodes as `EntryKind::Other`,
    //     and `fsck_validate` refuses journal inodes with out-of-range, double-allocated, or
    //     non-regular inode metadata.
    let mut sym_bytes = dup_vol.to_bytes();
    let alpha_ioff = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE
        + ((alpha_ino as usize) - 1) * EXT4_INODE_SIZE;
    sym_bytes[alpha_ioff..alpha_ioff + 2].copy_from_slice(&0xA1FFu16.to_le_bytes()); // S_IFLNK
    let v_sym = Ext4Volume::open_bytes(&sym_bytes).expect("open symlink inode");
    assert_eq!(
        v_sym.stat("/alpha").expect("stat symlink").kind,
        ffsd::ext4_fs::EntryKind::Other,
        "non-regular non-dir inode must report EntryKind::Other"
    );

    let j_img = CleanupFile(temp_img("fsck-journal-bad"));
    Ext4Volume::create_journaled_file(&j_img.0, 2048, 1024, "JCHECK").expect("journaled format");
    let j_orig = std::fs::read(&j_img.0).expect("read journaled img");
    // `open_bytes` still refuses journaled volumes (FrankenFS serves them), while read-only
    // `fsck_bytes` validates journal inode metadata directly.
    assert!(
        Ext4Volume::open_bytes(&j_orig).is_err(),
        "open_bytes must continue refusing journaled ext4 images"
    );
    assert!(
        Ext4Volume::fsck_bytes(&j_orig)
            .expect("clean journaled image passes fsck_bytes")
            .valid
    );
    let j_ioff = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + 7 * EXT4_INODE_SIZE; // ino 8
    // 1. Out-of-range journal extent physical block (0 < FIRST_DATA_BLOCK_NUM).
    let mut j_oob = j_orig.clone();
    j_oob[j_ioff + 0x3C..j_ioff + 0x40].copy_from_slice(&0u32.to_le_bytes());
    let err_joob = Ext4Volume::fsck_bytes(&j_oob)
        .expect_err("fsck_bytes must reject journal inode claiming metadata block 0");
    assert!(
        err_joob.to_string().contains("out-of-range"),
        "expected out-of-range journal block error, got: {err_joob}"
    );
    // 2. Duplicate/overlapping journal extents (two extents claiming the same block).
    let mut j_dup = j_orig.clone();
    let j_first_blk = u32::from_le_bytes(j_dup[j_ioff + 0x3C..j_ioff + 0x40].try_into().unwrap());
    j_dup[j_ioff + 0x2A..j_ioff + 0x2C].copy_from_slice(&2u16.to_le_bytes());
    j_dup[j_ioff + 0x38..j_ioff + 0x3A].copy_from_slice(&1u16.to_le_bytes());
    j_dup[j_ioff + 0x40..j_ioff + 0x44].copy_from_slice(&1u32.to_le_bytes());
    j_dup[j_ioff + 0x44..j_ioff + 0x46].copy_from_slice(&1u16.to_le_bytes());
    j_dup[j_ioff + 0x46..j_ioff + 0x48].copy_from_slice(&0u16.to_le_bytes());
    j_dup[j_ioff + 0x48..j_ioff + 0x4C].copy_from_slice(&j_first_blk.to_le_bytes());
    let err_jdup = Ext4Volume::fsck_bytes(&j_dup)
        .expect_err("fsck_bytes must reject double-allocated journal blocks");
    assert!(
        err_jdup.to_string().contains("double-allocated journal"),
        "expected double-allocated journal block error, got: {err_jdup}"
    );
    // 3. Non-regular journal inode mode (directory mode).
    let mut j_dir = j_orig;
    j_dir[j_ioff..j_ioff + 2].copy_from_slice(&0x41EDu16.to_le_bytes());
    let err_jdir = Ext4Volume::fsck_bytes(&j_dir)
        .expect_err("fsck_bytes must reject non-regular journal inode");
    assert!(
        err_jdir.to_string().contains("not a regular file"),
        "expected non-regular journal inode error, got: {err_jdir}"
    );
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

fn temp_sock(tag: &str) -> PathBuf {
    let n = NEXT_IMG.fetch_add(1, Ordering::SeqCst);
    PathBuf::from(format!("/tmp/ffsd-{}-{n}-{tag}.sock", std::process::id()))
}

fn wait_for_socket_ready(
    sock_path: &std::path::Path,
    server: &std::thread::ScopedJoinHandle<'_, Result<(), FfsdError>>,
) {
    let start = std::time::Instant::now();
    while !sock_path.exists() {
        assert!(
            !server.is_finished(),
            "ffsd server exited before publishing socket {}",
            sock_path.display()
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "timed out waiting for socket {}",
            sock_path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn fos_7tr81_silent_client_does_not_block_write_sync_or_bounded_shutdown() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::{
        ServeOptions, SocketRequest, decode_hex, encode_hex, extract_json_string_field,
        send_client_request, serve_unix_socket_with_options,
    };
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::time::{Duration, Instant};

    let img = CleanupFile(temp_img("silent-client"));
    let sock = CleanupFile(temp_sock("silent"));
    drop(Ext4Volume::create_file(&img.0, 64, "SILENT").expect("format ext4"));

    let expected_bytes = b"silent-client-did-not-block\n";
    std::thread::scope(|scope| {
        let img_ref = &img.0;
        let sock_ref = &sock.0;
        let server = scope.spawn(move || {
            serve_unix_socket_with_options(img_ref, sock_ref, ServeOptions::default_for_mount(1))
        });
        wait_for_socket_ready(sock_ref, &server);

        let silent = UnixStream::connect(sock_ref).expect("connect silent client");
        let body_res = catch_unwind(AssertUnwindSafe(|| {
            // While `silent` stays open and sends zero bytes, a second client completes
            // a write, an fsync, and a read far below the 30s SOCKET_IO_TIMEOUT.
            let t_ops = Instant::now();
            let wr = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "write".to_owned(),
                    client_id: "active-writer".to_owned(),
                    mount_gen: Some(1),
                    op_id: Some("op-w1".to_owned()),
                    path: Some("/live.txt".to_owned()),
                    data_hex: Some(encode_hex(expected_bytes)),
                    ..SocketRequest::default()
                },
            )
            .expect("write while silent peer connected");
            assert!(wr.contains("\"ok\":true"), "write failed: {wr}");

            let sy = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "fsync".to_owned(),
                    client_id: "active-writer".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
            )
            .expect("fsync while silent peer connected");
            assert!(
                sy.contains("\"ok\":true") && sy.contains("\"valid\":true"),
                "fsync failed: {sy}"
            );

            let cat = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "cat".to_owned(),
                    client_id: "active-writer".to_owned(),
                    mount_gen: Some(1),
                    path: Some("/live.txt".to_owned()),
                    ..SocketRequest::default()
                },
            )
            .expect("cat while silent peer connected");
            let hex = extract_json_string_field(&cat, "data_hex").expect("data_hex");
            assert_eq!(decode_hex(&hex).expect("decode hex"), expected_bytes);
            assert!(
                t_ops.elapsed() < Duration::from_secs(5),
                "active client was delayed by silent peer: {:?}",
                t_ops.elapsed()
            );

            // Shutdown while `silent` is STILL open and silent must finish within a short bound
            // (well below the 30s SOCKET_IO_TIMEOUT) and join all server threads.
            let t_sd = Instant::now();
            let sd = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
            )
            .expect("shutdown while silent peer connected");
            assert!(sd.contains("\"ok\":true"), "shutdown failed: {sd}");
            t_sd
        }));

        if body_res.is_err() {
            let _ = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
            );
        }
        let srv_res = server.join().expect("join server thread");
        let t_sd = match body_res {
            Ok(t) => t,
            Err(payload) => resume_unwind(payload),
        };
        srv_res.expect("serve returned clean Ok(())");
        assert!(
            t_sd.elapsed() < Duration::from_secs(5),
            "shutdown with silent peer exceeded bound: {:?}",
            t_sd.elapsed()
        );

        // Silent client sees SERVER_SHUTTING_DOWN, immediate EOF, or reset after server exit.
        silent
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set silent read timeout");
        let mut rdr = BufReader::new(silent);
        let mut line = String::new();
        match rdr.read_line(&mut line) {
            Ok(0) => {}
            Ok(_) => assert!(
                line.contains("\"code\":\"SERVER_SHUTTING_DOWN\""),
                "unexpected silent peer reply on shutdown: {line:?}"
            ),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("unexpected error reading silent peer on shutdown: {e}"),
        }
    });

    let reopened = Ext4Volume::open_file(&img.0).expect("reopen after shutdown");
    assert!(reopened.fsck_validate().expect("fsck").valid);
    assert_eq!(
        reopened.read_file("/live.txt").expect("read persisted"),
        expected_bytes
    );
}

#[test]
fn fos_7tr81_over_limit_client_is_refused_and_slot_reclaimed() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::{
        MAX_CONCURRENT_CLIENTS_LIMIT, ServeOptions, SocketRequest, send_client_request,
        serve_unix_socket_with_options,
    };
    use std::os::unix::net::UnixStream;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::time::{Duration, Instant};

    let img = CleanupFile(temp_img("over-limit"));
    let sock = CleanupFile(temp_sock("limit"));
    drop(Ext4Volume::create_file(&img.0, 64, "LIMIT").expect("format ext4"));

    // Invalid configured bounds (0 and > MAX_CONCURRENT_CLIENTS_LIMIT) fail closed before bind.
    let mut bad_zero = ServeOptions::default_for_mount(1);
    bad_zero.max_concurrent_clients = 0;
    assert!(serve_unix_socket_with_options(&img.0, &sock.0, bad_zero).is_err());
    assert!(!sock.0.exists());

    let mut bad_high = ServeOptions::default_for_mount(1);
    bad_high.max_concurrent_clients = MAX_CONCURRENT_CLIENTS_LIMIT + 1;
    assert!(serve_unix_socket_with_options(&img.0, &sock.0, bad_high).is_err());
    assert!(!sock.0.exists());

    let mut opts = ServeOptions::default_for_mount(1);
    opts.max_concurrent_clients = 2;

    std::thread::scope(|scope| {
        let img_ref = &img.0;
        let sock_ref = &sock.0;
        let server = scope.spawn(move || serve_unix_socket_with_options(img_ref, sock_ref, opts));
        wait_for_socket_ready(sock_ref, &server);

        let silent1 = UnixStream::connect(sock_ref).expect("silent1");
        let silent2 = UnixStream::connect(sock_ref).expect("silent2");
        let mut holders = (Some(silent1), Some(silent2));

        let body_res = catch_unwind(AssertUnwindSafe(|| {
            // Both slots are occupied by silent1 and silent2 (enqueued in FIFO order before ping).
            // A 3rd client MUST be immediately refused with SERVER_BUSY.
            let t_refuse = Instant::now();
            let busy = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "ping".to_owned(),
                    client_id: "third".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
            )
            .expect("third client gets typed refusal");
            assert!(
                busy.contains("\"ok\":false") && busy.contains("\"code\":\"SERVER_BUSY\""),
                "expected SERVER_BUSY over limit, got: {busy}"
            );
            assert!(
                t_refuse.elapsed() < Duration::from_secs(5),
                "over-limit refusal stalled: {:?}",
                t_refuse.elapsed()
            );

            // Closing one silent peer releases its slot so a new client succeeds while silent2 remains open.
            holders.0 = None;
            let reclaim_deadline = Instant::now() + Duration::from_secs(3);
            let mut reclaimed = false;
            while Instant::now() < reclaim_deadline {
                let rep = send_client_request(
                    sock_ref,
                    &SocketRequest {
                        op: "ping".to_owned(),
                        client_id: "reclaim".to_owned(),
                        mount_gen: Some(1),
                        ..SocketRequest::default()
                    },
                )
                .expect("ping after slot release");
                if rep.contains("\"ok\":true") {
                    reclaimed = true;
                    break;
                }
                assert!(
                    rep.contains("\"code\":\"SERVER_BUSY\""),
                    "unexpected reply while waiting for slot release: {rep}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(reclaimed, "freed client slot was not reclaimed");

            // Shutdown succeeds via the freed slot even while silent2 stays connected and silent.
            let t_sd = Instant::now();
            let sd = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
            )
            .expect("shutdown via freed slot");
            assert!(sd.contains("\"ok\":true"), "shutdown failed: {sd}");
            t_sd
        }));

        if body_res.is_err() {
            holders.0 = None;
            holders.1 = None;
            for _ in 0..50 {
                match send_client_request(
                    sock_ref,
                    &SocketRequest {
                        op: "shutdown".to_owned(),
                        client_id: "admin".to_owned(),
                        mount_gen: Some(1),
                        ..SocketRequest::default()
                    },
                ) {
                    Ok(rep) if rep.contains("\"code\":\"SERVER_BUSY\"") => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    _ => break,
                }
            }
        }
        let srv_res = server.join().expect("join server");
        drop(holders);
        let t_sd = match body_res {
            Ok(t) => t,
            Err(payload) => resume_unwind(payload),
        };
        srv_res.expect("serve returned clean Ok(())");
        assert!(
            t_sd.elapsed() < Duration::from_secs(5),
            "shutdown with remaining silent peer exceeded bound: {:?}",
            t_sd.elapsed()
        );
    });
}

#[test]
fn fos_7tr81_two_concurrent_writers_to_same_file_yield_one_serial_result() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::{
        ServeOptions, SocketRequest, decode_hex, encode_hex, extract_json_string_field,
        send_client_request, serve_unix_socket_with_options,
    };
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::sync::Barrier;

    let img = CleanupFile(temp_img("concurrent-writers"));
    let sock = CleanupFile(temp_sock("race"));
    drop(Ext4Volume::create_file(&img.0, 128, "SERIAL").expect("format ext4"));

    // Two distinct multi-block (2 * 4 KiB) payloads so any torn or interleaved write is caught.
    let payload_a = vec![b'A'; 8192];
    let payload_b = vec![b'B'; 8192];
    let hex_a = encode_hex(&payload_a);
    let hex_b = encode_hex(&payload_b);

    std::thread::scope(|scope| {
        let img_ref = &img.0;
        let sock_ref = &sock.0;
        let server = scope.spawn(move || {
            serve_unix_socket_with_options(img_ref, sock_ref, ServeOptions::default_for_mount(1))
        });
        wait_for_socket_ready(sock_ref, &server);

        let body_res = catch_unwind(AssertUnwindSafe(|| {
            for round in 0..8usize {
                let barrier = Barrier::new(2);
                let (res_a, res_b) = std::thread::scope(|pair| {
                    let b_ref = &barrier;
                    let hex_a_ref = &hex_a;
                    let hex_b_ref = &hex_b;
                    let t_a = pair.spawn(move || {
                        b_ref.wait();
                        send_client_request(
                            sock_ref,
                            &SocketRequest {
                                op: "write".to_owned(),
                                client_id: "writer-a".to_owned(),
                                mount_gen: Some(1),
                                op_id: Some(format!("a-{round}")),
                                path: Some("/contested.bin".to_owned()),
                                data_hex: Some(hex_a_ref.clone()),
                                ..SocketRequest::default()
                            },
                        )
                    });
                    let t_b = pair.spawn(move || {
                        b_ref.wait();
                        send_client_request(
                            sock_ref,
                            &SocketRequest {
                                op: "write".to_owned(),
                                client_id: "writer-b".to_owned(),
                                mount_gen: Some(1),
                                op_id: Some(format!("b-{round}")),
                                path: Some("/contested.bin".to_owned()),
                                data_hex: Some(hex_b_ref.clone()),
                                ..SocketRequest::default()
                            },
                        )
                    });
                    (t_a.join().expect("writer a"), t_b.join().expect("writer b"))
                });
                let rep_a = res_a.expect("writer-a reply");
                let rep_b = res_b.expect("writer-b reply");
                assert!(rep_a.contains("\"ok\":true"), "round {round} a: {rep_a}");
                assert!(rep_b.contains("\"ok\":true"), "round {round} b: {rep_b}");

                let cat = send_client_request(
                    sock_ref,
                    &SocketRequest {
                        op: "cat".to_owned(),
                        client_id: "reader".to_owned(),
                        mount_gen: Some(1),
                        path: Some("/contested.bin".to_owned()),
                        ..SocketRequest::default()
                    },
                )
                .expect("cat contested");
                let hex = extract_json_string_field(&cat, "data_hex").expect("data_hex");
                let observed = decode_hex(&hex).expect("decode hex");
                assert!(
                    observed == payload_a || observed == payload_b,
                    "round {round} observed mixed/corrupt payload of len {}",
                    observed.len()
                );

                let chk = send_client_request(
                    sock_ref,
                    &SocketRequest {
                        op: "check".to_owned(),
                        client_id: "reader".to_owned(),
                        mount_gen: Some(1),
                        ..SocketRequest::default()
                    },
                )
                .expect("check");
                assert!(chk.contains("\"valid\":true"), "round {round} check: {chk}");
            }
        }));

        let sd = send_client_request(
            sock_ref,
            &SocketRequest {
                op: "shutdown".to_owned(),
                client_id: "admin".to_owned(),
                mount_gen: Some(1),
                ..SocketRequest::default()
            },
        );
        let srv_res = server.join().expect("join server");
        if let Err(payload) = body_res {
            resume_unwind(payload);
        }
        assert!(sd.expect("shutdown").contains("\"ok\":true"));
        srv_res.expect("serve returned clean Ok(())");
    });

    let reopened = Ext4Volume::open_file(&img.0).expect("reopen after concurrent writes");
    assert!(reopened.fsck_validate().expect("fsck").valid);
    let persisted = reopened
        .read_file("/contested.bin")
        .expect("read persisted");
    assert!(persisted == payload_a || persisted == payload_b);
}

#[test]
fn fos_7tr81_shutdown_is_bounded_with_slow_reader_on_large_reply() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::{
        ServeOptions, SocketRequest, encode_request_json, send_client_request,
        serve_unix_socket_with_options,
    };
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let img = CleanupFile(temp_img("slow-reader-sd"));
    let sock = CleanupFile(temp_sock("slowsd"));
    let mut vol = Ext4Volume::create_file(&img.0, 512, "SLOWSD").expect("format ext4");
    let big = vec![0xCDu8; 1024 * 1024];
    vol.write_file("/big.bin", &big).expect("seed 1 MiB file");
    drop(vol);

    let stop_trickle = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let img_ref = &img.0;
        let sock_ref = &sock.0;
        let stop_trickle_ref = &stop_trickle;
        let server = scope.spawn(move || {
            serve_unix_socket_with_options(img_ref, sock_ref, ServeOptions::default_for_mount(1))
        });
        wait_for_socket_ready(sock_ref, &server);

        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let slow_reader = scope.spawn(move || {
            let mut stream = UnixStream::connect(sock_ref).expect("connect slow reader");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set timeout");
            let req = encode_request_json(&SocketRequest {
                op: "cat".to_owned(),
                client_id: "slow-reader".to_owned(),
                mount_gen: Some(1),
                path: Some("/big.bin".to_owned()),
                ..SocketRequest::default()
            });
            stream.write_all(req.as_bytes()).expect("write req");
            stream.write_all(b"\n").expect("write nl");
            stream.flush().expect("flush req");

            let mut buf = [0u8; 4096];
            let first = stream.read(&mut buf[..64]).expect("initial reply bytes");
            assert!(first > 0, "expected reply to start streaming");
            let mut total = first;
            let _ = started_tx.send(());

            loop {
                if !stop_trickle_ref.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(40));
                }
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
                    Err(e) => panic!("unexpected slow-reader read error: {e}"),
                }
            }
            total
        });

        let body_res = catch_unwind(AssertUnwindSafe(|| {
            started_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("slow reader began reading");
            let t_sd = Instant::now();
            let sd = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
            )
            .expect("shutdown while slow reader trickles");
            assert!(sd.contains("\"ok\":true"), "shutdown failed: {sd}");
            t_sd
        }));

        if body_res.is_err() {
            stop_trickle.store(true, Ordering::Release);
            let _ = send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
            );
        }
        let srv_res = server.join().expect("join server");
        stop_trickle.store(true, Ordering::Release);
        let received = slow_reader.join().expect("join slow reader");
        let t_sd = match body_res {
            Ok(t) => t,
            Err(payload) => resume_unwind(payload),
        };
        srv_res.expect("serve returned clean Ok(())");
        assert!(
            t_sd.elapsed() < Duration::from_secs(5),
            "shutdown with slow reader exceeded bound: {:?}",
            t_sd.elapsed()
        );
        assert!(
            received < big.len() * 2,
            "slow reader should have been cut off before receiving full 2 MiB reply (got {received})"
        );
    });
}

#[test]
fn fos_7tr81_over_limit_1mib_request_200_times_receives_server_busy() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::{
        ServeOptions, SocketRequest, encode_hex, send_client_request,
        serve_unix_socket_with_options,
    };
    use std::os::unix::net::UnixStream;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::time::Duration;

    let img = CleanupFile(temp_img("busy-1mib"));
    let sock = CleanupFile(temp_sock("busy1m"));
    drop(Ext4Volume::create_file(&img.0, 64, "BUSY1M").expect("format ext4"));

    let mut opts = ServeOptions::default_for_mount(1);
    opts.max_concurrent_clients = 2;

    // 1 MiB of file data (2 MiB hex wire frame, far exceeding kernel Unix socket buffers).
    let large_req = SocketRequest {
        op: "write".to_owned(),
        client_id: "over-limit-1mib".to_owned(),
        mount_gen: Some(1),
        path: Some("/big.bin".to_owned()),
        data_hex: Some(encode_hex(&vec![0x5Au8; 1024 * 1024])),
        ..SocketRequest::default()
    };

    std::thread::scope(|scope| {
        let img_ref = &img.0;
        let sock_ref = &sock.0;
        let server = scope.spawn(move || serve_unix_socket_with_options(img_ref, sock_ref, opts));
        wait_for_socket_ready(sock_ref, &server);

        let silent1 = UnixStream::connect(sock_ref).expect("silent1");
        let silent2 = UnixStream::connect(sock_ref).expect("silent2");
        let mut holders = (Some(silent1), Some(silent2));

        let body_res = catch_unwind(AssertUnwindSafe(|| {
            for iter in 0..200usize {
                let rep = send_client_request(sock_ref, &large_req).unwrap_or_else(|e| {
                    panic!("iter {iter}/200 lost SERVER_BUSY to connection error: {e}")
                });
                assert!(
                    rep.contains("\"ok\":false") && rep.contains("\"code\":\"SERVER_BUSY\""),
                    "iter {iter}/200 expected SERVER_BUSY, got: {rep}"
                );
            }
        }));

        holders.0 = None;
        for _ in 0..100 {
            match send_client_request(
                sock_ref,
                &SocketRequest {
                    op: "shutdown".to_owned(),
                    client_id: "admin".to_owned(),
                    mount_gen: Some(1),
                    ..SocketRequest::default()
                },
            ) {
                Ok(rep) if rep.contains("\"code\":\"SERVER_BUSY\"") => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(rep) => {
                    assert!(rep.contains("\"ok\":true"), "shutdown failed: {rep}");
                    break;
                }
                Err(_) => break,
            }
        }
        let srv_res = server.join().expect("join server");
        drop(holders);
        if let Err(payload) = body_res {
            resume_unwind(payload);
        }
        srv_res.expect("serve returned clean Ok(())");
    });
}

#[test]
fn fos_7tr81_1000_sequential_pings_complete_without_accept_polling_delay() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::{
        ServeOptions, SocketRequest, send_client_request, serve_unix_socket_with_options,
    };
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::time::{Duration, Instant};

    let img = CleanupFile(temp_img("seq-pings"));
    let sock = CleanupFile(temp_sock("pings"));
    drop(Ext4Volume::create_file(&img.0, 64, "PINGS").expect("format ext4"));

    std::thread::scope(|scope| {
        let img_ref = &img.0;
        let sock_ref = &sock.0;
        let server = scope.spawn(move || {
            serve_unix_socket_with_options(img_ref, sock_ref, ServeOptions::default_for_mount(1))
        });
        wait_for_socket_ready(sock_ref, &server);

        let body_res = catch_unwind(AssertUnwindSafe(|| {
            let ping_req = SocketRequest {
                op: "ping".to_owned(),
                client_id: "pinger".to_owned(),
                mount_gen: Some(1),
                ..SocketRequest::default()
            };
            let t0 = Instant::now();
            for iter in 0..1000usize {
                let rep = send_client_request(sock_ref, &ping_req)
                    .unwrap_or_else(|e| panic!("ping {iter} failed: {e}"));
                assert!(rep.contains("\"ok\":true"), "ping {iter} bad reply: {rep}");
            }
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_secs(3),
                "1000 sequential pings took {elapsed:?} (accept loop must block, not poll)"
            );
        }));

        let sd = send_client_request(
            sock_ref,
            &SocketRequest {
                op: "shutdown".to_owned(),
                client_id: "admin".to_owned(),
                mount_gen: Some(1),
                ..SocketRequest::default()
            },
        );
        let srv_res = server.join().expect("join server");
        if let Err(payload) = body_res {
            resume_unwind(payload);
        }
        assert!(sd.expect("shutdown").contains("\"ok\":true"));
        srv_res.expect("serve returned clean Ok(())");
    });
}

#[test]
fn fos_59656_ffsd_serve_and_client_socket_path_limit_exact_and_one_over() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::{
        ServeOptions, SocketRequest, UNIX_SOCKET_PATH_MAX_BYTES, send_client_request,
        serve_unix_socket_with_options,
    };
    use std::os::unix::ffi::OsStrExt;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    let base = PathBuf::from(format!("/tmp/ffsd59656-{}", std::process::id()));
    drop(fs::remove_dir_all(&base));
    fs::create_dir_all(&base).expect("create ffsd boundary base");
    let canon_base = fs::canonicalize(&base).expect("canonicalize base");

    let img_path = canon_base.join("disk.img");
    drop(Ext4Volume::create_file(&img_path, 64, "SOCKBND").expect("format ext4"));

    let sock_name = "ffsd.sock";
    let prefix_len = canon_base.as_os_str().as_bytes().len() + 1;
    let suffix_len = 1 + sock_name.len();
    assert!(
        UNIX_SOCKET_PATH_MAX_BYTES > prefix_len + suffix_len,
        "base dir {} too long for ffsd boundary test",
        canon_base.display()
    );
    let exact_dir_len = UNIX_SOCKET_PATH_MAX_BYTES - prefix_len - suffix_len;
    let exact_dir = canon_base.join("e".repeat(exact_dir_len));
    let over_dir = canon_base.join("o".repeat(exact_dir_len + 1));
    fs::create_dir_all(&exact_dir).expect("create exact_dir");
    fs::create_dir_all(&over_dir).expect("create over_dir");
    let exact_sock = exact_dir.join(sock_name);
    let over_sock = over_dir.join(sock_name);

    assert_eq!(
        exact_sock.as_os_str().as_bytes().len(),
        UNIX_SOCKET_PATH_MAX_BYTES
    );
    assert_eq!(
        over_sock.as_os_str().as_bytes().len(),
        UNIX_SOCKET_PATH_MAX_BYTES + 1
    );

    let limit_s = UNIX_SOCKET_PATH_MAX_BYTES.to_string();
    let over_s = (UNIX_SOCKET_PATH_MAX_BYTES + 1).to_string();
    let over_sock_s = over_sock.to_string_lossy().into_owned();
    let bin = env!("CARGO_BIN_EXE_ffsd");

    // 1. One byte over limit: library API refuses before creating any staging dir or socket.
    let serve_err =
        serve_unix_socket_with_options(&img_path, &over_sock, ServeOptions::default_for_mount(1))
            .expect_err("serve_unix_socket_with_options must refuse 1-byte-over socket");
    assert!(
        matches!(
            serve_err,
            FfsdError::SocketPathTooLong { len, limit, .. }
                if len == UNIX_SOCKET_PATH_MAX_BYTES + 1 && limit == UNIX_SOCKET_PATH_MAX_BYTES
        ),
        "expected SocketPathTooLong, got {serve_err:?}"
    );
    assert_eq!(
        fs::read_dir(&over_dir).expect("read over_dir").count(),
        0,
        "serve must not create staging dir or socket before refusal"
    );

    let client_err = send_client_request(
        &over_sock,
        &SocketRequest {
            op: "ping".to_owned(),
            client_id: "c1".to_owned(),
            mount_gen: Some(1),
            ..SocketRequest::default()
        },
    )
    .expect_err("send_client_request must refuse 1-byte-over socket");
    assert!(matches!(
        client_err,
        FfsdError::SocketPathTooLong { len, limit, .. }
            if len == UNIX_SOCKET_PATH_MAX_BYTES + 1 && limit == UNIX_SOCKET_PATH_MAX_BYTES
    ));

    // 2. Real `ffsd serve` and `ffsd client` binaries exit 2 (usage) naming path, len, limit,
    //    and remediation, writing nothing in `over_dir` (and even refusing without a valid image).
    let serve_out = Command::new(bin)
        .args(["serve", "--image"])
        .arg(&img_path)
        .arg("--sock")
        .arg(&over_sock)
        .output()
        .expect("run ffsd serve oversized");
    let serve_stderr = String::from_utf8_lossy(&serve_out.stderr);
    assert_eq!(
        serve_out.status.code(),
        Some(2),
        "ffsd serve must exit 2: stderr={serve_stderr}"
    );
    assert!(
        serve_stderr.contains("SOCKET_PATH_TOO_LONG"),
        "{serve_stderr}"
    );
    assert!(serve_stderr.contains(&over_sock_s), "{serve_stderr}");
    assert!(serve_stderr.contains(&over_s), "{serve_stderr}");
    assert!(serve_stderr.contains(&limit_s), "{serve_stderr}");
    assert!(serve_stderr.contains("shorter"), "{serve_stderr}");
    assert_eq!(
        fs::read_dir(&over_dir).expect("read over_dir").count(),
        0,
        "ffsd serve binary must not write anything into over_dir before refusal"
    );

    let client_out = Command::new(bin)
        .args(["client", "--sock"])
        .arg(&over_sock)
        .arg("ping")
        .output()
        .expect("run ffsd client oversized");
    let client_stderr = String::from_utf8_lossy(&client_out.stderr);
    assert_eq!(
        client_out.status.code(),
        Some(2),
        "ffsd client must exit 2: stderr={client_stderr}"
    );
    assert!(
        client_stderr.contains("SOCKET_PATH_TOO_LONG"),
        "{client_stderr}"
    );
    assert!(client_stderr.contains(&over_sock_s), "{client_stderr}");
    assert!(client_stderr.contains(&over_s), "{client_stderr}");
    assert!(client_stderr.contains(&limit_s), "{client_stderr}");
    assert!(client_stderr.contains("shorter"), "{client_stderr}");

    // 3. Exact fit (`len == UNIX_SOCKET_PATH_MAX_BYTES`): `ffsd serve` binds cleanly via its
    //    short staging fallback, answers live `ffsd client ping`, and shuts down cleanly.
    std::thread::scope(|scope| {
        let img_ref = &img_path;
        let sock_ref = &exact_sock;
        let server = scope.spawn(move || {
            serve_unix_socket_with_options(img_ref, sock_ref, ServeOptions::default_for_mount(1))
        });
        wait_for_socket_ready(sock_ref, &server);

        let body_res = catch_unwind(AssertUnwindSafe(|| {
            let ping_out = Command::new(bin)
                .args(["client", "--sock"])
                .arg(sock_ref)
                .args(["--client", "exact-fit", "--mount-gen", "1", "ping"])
                .output()
                .expect("run ffsd client exact-fit ping");
            let ping_stdout = String::from_utf8_lossy(&ping_out.stdout);
            let ping_stderr = String::from_utf8_lossy(&ping_out.stderr);
            assert_eq!(
                ping_out.status.code(),
                Some(0),
                "exact-fit ffsd client ping failed: stdout={ping_stdout} stderr={ping_stderr}"
            );
            assert!(ping_stdout.contains("\"ok\":true"), "{ping_stdout}");
        }));

        let sd = send_client_request(
            sock_ref,
            &SocketRequest {
                op: "shutdown".to_owned(),
                client_id: "admin".to_owned(),
                mount_gen: Some(1),
                ..SocketRequest::default()
            },
        );
        let srv_res = server.join().expect("join ffsd server");
        if let Err(payload) = body_res {
            resume_unwind(payload);
        }
        assert!(sd.expect("shutdown").contains("\"ok\":true"));
        srv_res.expect("exact-fit ffsd serve must exit cleanly");
    });

    drop(fs::remove_dir_all(&base));
}

/// Without checking `--sock` before reading stdin, `ffsd client write --stdin`
/// blocks waiting for stdin EOF instead of refusing an oversized path immediately
/// with `SOCKET_PATH_TOO_LONG`.
#[test]
fn ffsd_client_write_stdin_refuses_oversized_sock_before_reading_stdin() {
    use ffsd::server::UNIX_SOCKET_PATH_MAX_BYTES;
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let over_sock = format!("/{}", "a".repeat(UNIX_SOCKET_PATH_MAX_BYTES));
    assert_eq!(over_sock.len(), UNIX_SOCKET_PATH_MAX_BYTES + 1);
    let bin = env!("CARGO_BIN_EXE_ffsd");

    let mut child = Command::new(bin)
        .args(["client", "--sock", &over_sock, "write", "/a", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ffsd client write --stdin");
    // Keep stdin open on purpose: `ffsd client` must refuse `--sock` before reading stdin.
    let open_stdin = child.stdin.take().expect("piped stdin");
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait ffsd client") {
            break status;
        }
        if Instant::now() >= deadline {
            drop(child.kill());
            drop(child.wait());
            drop(open_stdin);
            panic!(
                "ffsd client blocked waiting for open stdin instead of refusing oversized --sock immediately"
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    drop(open_stdin);
    let mut stderr = String::new();
    if let Some(mut err_pipe) = child.stderr.take() {
        drop(err_pipe.read_to_string(&mut stderr));
    }
    assert_eq!(
        status.code(),
        Some(2),
        "ffsd client write --stdin must exit 2: stderr={stderr}"
    );
    assert!(stderr.contains("SOCKET_PATH_TOO_LONG"), "{stderr}");
    assert!(stderr.contains(&over_sock), "{stderr}");
    assert!(
        stderr.contains(&(UNIX_SOCKET_PATH_MAX_BYTES + 1).to_string()),
        "{stderr}"
    );
    assert!(
        stderr.contains(&UNIX_SOCKET_PATH_MAX_BYTES.to_string()),
        "{stderr}"
    );
    assert!(stderr.contains("shorter"), "{stderr}");

    // Pass-2 CLI strictness regressions: duplicate flags, unknown flags, conflicting
    // --data/--stdin, and non-UTF-8 args must all fail closed with exit 2 (never panic!).
    let dup_img = Command::new(bin)
        .args([
            "ext4-check",
            "--image",
            "/tmp/a.img",
            "--image",
            "/tmp/b.img",
        ])
        .output()
        .expect("run dup --image");
    assert_eq!(dup_img.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&dup_img.stderr).contains("duplicate --image"));

    let bad_fmt = Command::new(bin)
        .args(["ext4-format", "--image", "/tmp/a.img", "--bogus"])
        .output()
        .expect("run unknown ext4-format flag");
    assert_eq!(bad_fmt.status.code(), Some(2));

    let conflict = Command::new(bin)
        .args([
            "ext4-write",
            "--image",
            "/tmp/a.img",
            "/x",
            "--data",
            "hi",
            "--stdin",
        ])
        .output()
        .expect("run conflicting --data --stdin");
    assert_eq!(conflict.status.code(), Some(2));

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad_utf8 = OsString::from_vec(vec![0xff, 0xfe]);
        let non_utf8 = Command::new(bin)
            .arg(bad_utf8)
            .output()
            .expect("run non-utf8 arg");
        assert_eq!(non_utf8.status.code(), Some(2));
    }
}
