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
    PathBuf::from(format!("/tmp/fos-ffsd-{}-{n}-{tag}.img", std::process::id()))
}

struct CleanupFile(PathBuf);
impl Drop for CleanupFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn fos_by1f_interleaved_mount_activations_and_isolated_cancel() {
    let mut srv = FfsdServer::format_and_mount(SimByteDevice::new("sim-by1f"), 1, 4).expect("mount");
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
    let mut srv = FfsdServer::format_and_mount(SimByteDevice::new("sim-cn1w"), 1, 4).expect("mount");
    assert_eq!(srv.dirty_page("f.dat", 0, b"v1"), 1);
    let t1 = srv.submit_page_writeback("f.dat", 0).expect("submit v1");
    assert_eq!(srv.dirty_page("f.dat", 0, b"v2-newer"), 2);
    let fully_clean = srv.complete_writeback_ticket(t1.ticket_id).expect("complete t1");
    assert!(!fully_clean, "newer dirty version v2 must remain dirty");
    let pg = srv.page("f.dat", 0).expect("page");
    assert!(pg.dirty);
    assert_eq!(pg.version, 2);
    assert_eq!(pg.bytes.as_slice(), b"v2-newer");
    assert!(srv.ticket(t1.ticket_id).expect("t1").settled);
}

#[test]
fn fos_gknz_zero_allocation_dirty_ram_drain_and_fos_h3x2_uncovered_fsync_error() {
    let mut srv = FfsdServer::format_and_mount(SimByteDevice::new("sim-gknz"), 1, 4).expect("mount");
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
    let _ = srv.submit_page_writeback("good.bin", 13).expect("later write ok");
    assert!(matches!(
        srv.fsync_root(),
        Err(FfsdError::UncoveredWriteError { lba, .. }) if lba == bad_lba
    ));

    // Regression: distinct files at the same page_idx get distinct LBAs, and failed
    // zero-alloc drain MUST leave dirty pages marked dirty + latch uncovered errors!
    let mut srv_col = FfsdServer::format_and_mount(SimByteDevice::new("sim-col"), 1, 4).expect("mount");
    srv_col.dirty_page("alpha.bin", 0, b"ALPHA");
    srv_col.dirty_page("beta.bin", 0, b"BETA");
    let lba_a = srv_col.page("alpha.bin", 0).expect("a").lba;
    let lba_b = srv_col.page("beta.bin", 0).expect("b").lba;
    assert_ne!(lba_a, lba_b, "distinct files at same page_idx must not collide on LBA");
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
    let mut srv = FfsdServer::format_and_mount(SimByteDevice::new("sim-ucr37"), 3, 4).expect("mount");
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
        srv.prepare_private("c1", 2, "op-stale", JournalOp::Unlink { name: "left".into() }),
        Err(FfsdError::StaleMountGeneration { expected: 3, observed: 2 })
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
    assert_eq!(srv.files().get("left").map(Vec::as_slice), Some(b"LEFT".as_slice()));
    assert_eq!(srv.files().get("right").map(Vec::as_slice), Some(b"RGHT".as_slice()));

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
    let before = recover_ext4_image(&srv.device().snapshot_durable_bytes().expect("snap")).expect("rec");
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
    let after = recover_ext4_image(&srv.device().snapshot_durable_bytes().expect("snap")).expect("rec");
    assert_eq!(after.files.get("committed").map(Vec::as_slice), Some(b"OK".as_slice()));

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
    let mut srv_alt = FfsdServer::format_and_mount(SimByteDevice::new("sim-alt"), 3, 4).expect("mount");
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
    srv_alt.publish_private("op-conflict", true).expect("pub alt");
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
    let offline = recover_ext4_image(&hdev.snapshot_durable_bytes().expect("snap")).expect("offline");
    let remounted = FfsdServer::remount_from_device(hdev, 4).expect("remount");
    assert_eq!(offline.files, *remounted.files());

    let bin = std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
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
        .arg(bin)
        .output()
        .expect("run scripts/test_sto05_e2e.py");
    assert!(
        out.status.success(),
        "test_sto05_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
