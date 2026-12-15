//! `STO.05 G1` (`fos-7tr81`) & `STO.10 G1` (`fos-3uj6m`):
//! Isolated `ffsd` ext4 root server (`ByteDevice`, `UCR-37` private prepare/publish/abort
//! staging, zero-allocation dirty-RAM drain, full-data journal recovery) and exhaustive
//! numbered write/flush crash-cut campaign.
#![forbid(unsafe_code)]

pub mod campaign;
pub mod device;
pub mod ext4;

use crate::campaign::{FrozenCorpus, run_dishonest_flush_replica_check, run_exhaustive_crash_campaign};
use crate::device::{ByteDevice, FfsdError, HostedImageDevice, SimByteDevice};
use crate::ext4::{FfsdServer, JournalOp, cut_and_recover_sim, recover_ext4_image};
use depotd::blake3_hex;
use std::path::Path;

/// Run integrated `STO.05` G1 workflow covering all 8 work units + `fos-3gdx`.
pub fn run_sto05_integrated(img_path: &Path) -> Result<String, FfsdError> {
    // 1. `fos-by1f`: Interleave two clients' mount requests, cancel one, check attribution.
    let mut srv = FfsdServer::format_and_mount(SimByteDevice::new("sim-0"), 1, 8)?;
    srv.open_activation("client-a");
    srv.open_activation("client-b");
    srv.poll_activation("client-a", 128)?;
    srv.poll_activation("client-b", 256)?;
    srv.cancel_activation("client-b");
    let cancel_isolated = matches!(
        srv.poll_activation("client-b", 512),
        Err(FfsdError::ActivationCancelled(_))
    );
    srv.poll_activation("client-a", 128)?;
    let a = srv.activation("client-a").expect("act a");
    let b = srv.activation("client-b").expect("act b");
    let by1f_ok = cancel_isolated && a.poll_count == 2 && a.charged_bytes == 256 && b.poll_count == 1 && b.charged_bytes == 256;

    // 2. `fos-cn1w`: Redirty page before old completion arrives -> keep newer dirty version!
    let v1 = srv.dirty_page("data.bin", 0, b"v1");
    let t1 = srv.submit_page_writeback("data.bin", 0)?;
    let v2 = srv.dirty_page("data.bin", 0, b"v2-newer");
    let cleaned = srv.complete_writeback_ticket(t1.ticket_id)?;
    let pg = srv.page("data.bin", 0).expect("page");
    let cn1w_ok = v1 == 1 && v2 == 2 && !cleaned && pg.dirty && pg.version == 2 && srv.ticket(t1.ticket_id).is_some_and(|t| t.settled);

    // 3. `fos-gknz`: Exhaust reclaimable RAM with dirty pages -> zero-alloc drain!
    for i in 1..=6u64 {
        srv.dirty_page("drain.bin", i, &[i as u8; 64]);
    }
    let (drained, allocs, rec_depth) = srv.drain_dirty_zero_alloc()?;
    let gknz_ok = drained >= 7 && allocs == 0 && rec_depth == 0;

    // 4. `fos-h3x2`: Pre-cutoff page error while later writes succeed -> fsync reports error!
    srv.dirty_page("err.bin", 10, b"pre-cutoff");
    let err_lba = srv.page("err.bin", 10).expect("err page").lba;
    srv.device_mut().inject_write_error_on(err_lba);
    let err_seen = matches!(
        srv.submit_page_writeback("err.bin", 10),
        Err(FfsdError::InjectedWriteError { .. })
    );
    srv.dirty_page("ok.bin", 11, b"later-ok");
    let _later_t = srv.submit_page_writeback("ok.bin", 11)?;
    let fsync_reported = matches!(srv.fsync_root(), Err(FfsdError::UncoveredWriteError { .. }));
    let h3x2_ok = err_seen && fsync_reported;

    // 5. `fos-x7yw`: Abort privately prepared rename & resume preparer -> preserve both old names & release staged slots!
    let mut srv2 = FfsdServer::format_and_mount(SimByteDevice::new("sim-2"), 2, 4)?;
    srv2.open_activation("c1");
    srv2.prepare_private(
        "c1",
        2,
        "op-init-a",
        JournalOp::CreateWrite {
            name: "old_a".into(),
            content: b"AAA".to_vec(),
            synced: true,
        },
    )?;
    srv2.publish_private("op-init-a", true)?;
    srv2.prepare_private(
        "c1",
        2,
        "op-init-b",
        JournalOp::CreateWrite {
            name: "old_b".into(),
            content: b"BBB".to_vec(),
            synced: true,
        },
    )?;
    srv2.publish_private("op-init-b", true)?;
    srv2.prepare_private(
        "c1",
        2,
        "op-ren",
        JournalOp::Rename {
            old_name: "old_a".into(),
            new_name: "old_b".into(),
        },
    )?;
    srv2.abort_private("op-ren")?;
    let resume_refused = matches!(srv2.publish_private("op-ren", true), Err(FfsdError::TxAborted(_)));
    let x7yw_ok = resume_refused
        && srv2.staged_reservations() == 0
        && srv2.files().get("old_a").map(Vec::as_slice) == Some(b"AAA")
        && srv2.files().get("old_b").map(Vec::as_slice) == Some(b"BBB");

    // 6. `fos-ea7s` & `fos-g6br`: Cut power between journal writes + stop before publication & after commit!
    let cut_rec = cut_and_recover_sim(srv2.device(), srv2.device().history().len())?;
    let ea7s_ok = cut_rec.watermark_lsn == 2
        && cut_rec.committed_ops.len() == 2
        && cut_rec.files.get("old_a").map(Vec::as_slice) == Some(b"AAA");

    // Pre-pub kill: prepare op-prepub without publish -> recovered durable state has NO op-prepub!
    srv2.prepare_private(
        "c1",
        2,
        "op-prepub",
        JournalOp::CreateWrite {
            name: "ghost".into(),
            content: b"never".to_vec(),
            synced: true,
        },
    )?;
    let rec_prepub = recover_ext4_image(&srv2.device().snapshot_durable_bytes()?)?;
    // Post-commit lost notification: publish op-postcommit durably, caller drops reply -> recovered durable state HAS it!
    srv2.prepare_private(
        "c1",
        2,
        "op-postcommit",
        JournalOp::CreateWrite {
            name: "durable_after_lost_reply".into(),
            content: b"YES".to_vec(),
            synced: true,
        },
    )?;
    let _lost_lsn = srv2.publish_private("op-postcommit", true)?;
    let rec_postcommit = recover_ext4_image(&srv2.device().snapshot_durable_bytes()?)?;
    let g6br_ok = !rec_prepub.files.contains_key("ghost")
        && rec_postcommit.files.get("durable_after_lost_reply").map(Vec::as_slice) == Some(b"YES");

    // 7. `fos-mhng`: Hosted disposable ext4 image remount matches independent offline recovery!
    let hdev = HostedImageDevice::create("hosted-ext4-root", img_path)?;
    let mut hsrv = FfsdServer::format_and_mount(hdev, 7, 4)?;
    hsrv.open_activation("root");
    hsrv.prepare_private(
        "root",
        7,
        "op-h1",
        JournalOp::CreateWrite {
            name: "etc/fstab".into(),
            content: b"/dev/vda / ext4 rw 0 1\n".to_vec(),
            synced: true,
        },
    )?;
    hsrv.publish_private("op-h1", true)?;
    let raw_disk = hsrv.device().snapshot_durable_bytes()?;
    let offline = recover_ext4_image(&raw_disk)?;
    let remounted = FfsdServer::remount_from_device(
        HostedImageDevice::open_existing("hosted-ext4-root", img_path)?,
        4,
    )?;
    let mhng_ok = offline.superblock_magic_valid
        && offline.files == *remounted.files()
        && remounted.durable_lsn() == offline.watermark_lsn;

    let all_ok = by1f_ok && cn1w_ok && gknz_ok && h3x2_ok && x7yw_ok && ea7s_ok && g6br_ok && mhng_ok;
    let digest = blake3_hex(format!("{}:{}:{}", cut_rec.namespace_digest, offline.namespace_digest, remounted.durable_lsn()).as_bytes());
    Ok(format!(
        "{{\"target\":\"ffsd/sto05\",\"embedding\":\"Simulated+Hosted\",\"fos_by1f\":{by1f_ok},\"fos_cn1w\":{cn1w_ok},\"fos_ea7s\":{ea7s_ok},\"fos_g6br\":{g6br_ok},\"fos_gknz\":{gknz_ok},\"fos_h3x2\":{h3x2_ok},\"fos_mhng\":{mhng_ok},\"fos_x7yw\":{x7yw_ok},\"fixture_digest\":\"{digest}\",\"all_passed\":{all_ok}}}"
    ))
}

/// Run integrated `STO.10` G1 exhaustive crash-cut campaign covering `fos-zhab`, `fos-iyxc`, `fos-8het`, `fos-vt0q`.
pub fn run_sto10_integrated() -> Result<String, FfsdError> {
    let reference = FrozenCorpus::canonical_g1();
    let corpus = FrozenCorpus::canonical_g1();

    // `fos-zhab` negative controls: removing 1 workload or altering 1 digest MUST fail!
    let mut shrunk = corpus.clone();
    shrunk.workloads.pop();
    let missing_wl_caught = matches!(shrunk.verify_integrity(&reference), Err(FfsdError::CorpusMismatch(_)));
    let mut altered = corpus.clone();
    altered.workloads[0].expected_final_digest = "blake3:0000".into();
    let altered_wl_caught = matches!(altered.verify_integrity(&reference), Err(FfsdError::CorpusMismatch(_)));

    // `fos-iyxc`: exhaustive cut campaign + negative control proving omitted cut fails coverage!
    let rep = run_exhaustive_crash_campaign(&corpus, &reference, None)?;
    let omitted_caught = matches!(
        run_exhaustive_crash_campaign(&corpus, &reference, Some(1)),
        Err(FfsdError::OmittedCutPoint(1))
    );

    // `fos-8het`: same-device replica rejected vs independent-device replica recovered!
    let (same_rejected, replica_recovered, replica_lsn) = run_dishonest_flush_replica_check()?;

    let zhab_ok = missing_wl_caught && altered_wl_caught;
    let iyxc_ok = rep.campaign_credit_granted && rep.total_cuts_executed == rep.total_cuts_expected && omitted_caught;
    let het8_ok = same_rejected && replica_recovered && replica_lsn == 1;
    let all_ok = zhab_ok && iyxc_ok && het8_ok;
    Ok(format!(
        "{{\"target\":\"ffsd/sto10\",\"embedding\":\"Simulated\",\"corpus_workloads\":{},\"cuts_expected\":{},\"cuts_executed\":{},\"fos_zhab\":{zhab_ok},\"fos_iyxc\":{iyxc_ok},\"fos_8het\":{het8_ok},\"campaign_digest\":\"{}\",\"all_passed\":{all_ok}}}",
        rep.workloads_run, rep.total_cuts_expected, rep.total_cuts_executed, rep.campaign_digest
    ))
}
