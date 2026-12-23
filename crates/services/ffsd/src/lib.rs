//! `STO.05 G1` (`fos-7tr81`) & `STO.10 G1` (`fos-3uj6m`):
//! Isolated `ffsd` ext4 root server (`ByteDevice`, `UCR-37` private prepare/publish/abort
//! staging, zero-allocation dirty-RAM drain, full-data journal recovery) and exhaustive
//! numbered write/flush crash-cut campaign.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod branch;
pub mod campaign;
pub mod change_notify;
pub mod crash_states;
pub mod device;
pub mod ext4;
pub mod ext4_fs;
pub mod ffs_core_volume;
pub mod formats;
pub mod lease_fence;
pub mod recovery_binding;
pub mod server;
pub mod workspace;

use crate::branch::{
    BaseLayer, BranchError, BranchStack, RenameCrashStage, SealPhase, three_way_merge,
};
use crate::campaign::{
    FrozenCorpus, run_dishonest_flush_replica_check, run_exhaustive_crash_campaign,
};
use crate::device::{ByteDevice, FfsdError, HostedImageDevice, SimByteDevice};
use crate::ext4::{FfsdServer, JournalOp, cut_and_recover_sim, recover_ext4_image};
use crate::lease_fence::{LeaseError, LeaseState, PathLeaseFencer};
use crate::recovery_binding::{BackendEngine, ReaderKind, inspect_block_boundary};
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
    let by1f_ok = cancel_isolated
        && a.poll_count == 2
        && a.charged_bytes == 256
        && b.poll_count == 1
        && b.charged_bytes == 256;

    // 2. `fos-cn1w`: Redirty page before old completion arrives -> keep newer dirty version!
    let v1 = srv.dirty_page("data.bin", 0, b"v1")?;
    let t1 = srv.submit_page_writeback("data.bin", 0)?;
    let v2 = srv.dirty_page("data.bin", 0, b"v2-newer")?;
    let cleaned = srv.complete_writeback_ticket(t1.ticket_id)?;
    let pg = srv.page("data.bin", 0).expect("page");
    let cn1w_ok = v1 == 1
        && v2 == 2
        && !cleaned
        && pg.dirty
        && pg.version == 2
        && srv.ticket(t1.ticket_id).is_some_and(|t| t.settled);

    // 3. `fos-gknz`: Exhaust reclaimable RAM with dirty pages -> zero-alloc drain!
    for i in 1..=6u64 {
        srv.dirty_page("drain.bin", i, &[i as u8; 64])?;
    }
    let (drained, allocs, rec_depth) = srv.drain_dirty_zero_alloc()?;
    let gknz_ok = drained >= 7 && allocs == 0 && rec_depth == 0;

    // 4. `fos-h3x2`: Pre-cutoff page error while later writes succeed -> fsync reports error!
    srv.dirty_page("err.bin", 10, b"pre-cutoff")?;
    let err_lba = srv.page("err.bin", 10).expect("err page").lba;
    srv.device_mut().inject_write_error_on(err_lba);
    let err_seen = matches!(
        srv.submit_page_writeback("err.bin", 10),
        Err(FfsdError::InjectedWriteError { .. })
    );
    srv.dirty_page("ok.bin", 11, b"later-ok")?;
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
    // Race prepared rename against cancellation (`UCR-37` / `FOS-INV-50` / `M20`):
    // stale generation (1) cannot spend gen-2's decision slot; cancellation wins;
    // resuming preparer, dirty-page writeback, fsync, fresh remount, and unrelated client
    // must NEVER expose the staged rename!
    let stale_abort_refused = matches!(
        srv2.abort_private_fenced(1, "op-ren"),
        Err(FfsdError::StaleMountGeneration {
            expected: 2,
            observed: 1
        })
    );
    let stale_pub_refused = matches!(
        srv2.publish_private_fenced(1, "op-ren", true),
        Err(FfsdError::StaleMountGeneration {
            expected: 2,
            observed: 1
        })
    );
    srv2.abort_private_fenced(2, "op-ren")?;
    let resume_refused = matches!(
        srv2.publish_private_fenced(2, "op-ren", true),
        Err(FfsdError::TxAborted(_))
    );
    srv2.dirty_page("unrelated.bin", 0, b"WRITEBACK")?;
    let _ = srv2.drain_dirty_zero_alloc()?;
    let _ = srv2.fsync_root()?;
    let fresh_view = FfsdServer::remount_from_device(srv2.device().clone(), 4)?;
    let x7yw_ok = stale_abort_refused
        && stale_pub_refused
        && resume_refused
        && srv2.staged_reservations() == 0
        && srv2.files().get("old_a").map(Vec::as_slice) == Some(b"AAA")
        && srv2.files().get("old_b").map(Vec::as_slice) == Some(b"BBB")
        && fresh_view.files().get("old_a").map(Vec::as_slice) == Some(b"AAA")
        && fresh_view.files().get("old_b").map(Vec::as_slice) == Some(b"BBB");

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
        && rec_postcommit
            .files
            .get("durable_after_lost_reply")
            .map(Vec::as_slice)
            == Some(b"YES");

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
    let detected_fmt = inspect_block_boundary(&raw_disk);
    let model_image_digest = blake3_hex(&raw_disk);
    let offline = recover_ext4_image(&raw_disk)?;
    let remounted = FfsdServer::remount_from_device(
        HostedImageDevice::open_existing("hosted-ext4-root", img_path)?,
        4,
    )?;
    let mhng_ok = offline.superblock_magic_valid
        && detected_fmt.format_id() == BackendEngine::ModelFrnkExt4.expected_format_id()
        && offline.files == *remounted.files()
        && remounted.durable_lsn() == offline.watermark_lsn;

    let all_ok =
        by1f_ok && cn1w_ok && gknz_ok && h3x2_ok && x7yw_ok && ea7s_ok && g6br_ok && mhng_ok;
    let digest = blake3_hex(
        format!(
            "{}:{}:{}",
            cut_rec.namespace_digest,
            offline.namespace_digest,
            remounted.durable_lsn()
        )
        .as_bytes(),
    );
    Ok(format!(
        "{{\"target\":\"ffsd/sto05\",\"embedding\":\"Simulated+Hosted\",\"subject\":\"model-frnkext4\",\"verdict_scope\":\"model_only\",\"engine\":\"{}\",\"format\":\"{}\",\"detected_block_format\":\"{}\",\"geometry\":\"{}\",\"features\":\"{}\",\"reader_kind\":\"{}\",\"image_digest\":\"{}\",\"fos_by1f\":{by1f_ok},\"fos_cn1w\":{cn1w_ok},\"fos_ea7s\":{ea7s_ok},\"fos_g6br\":{g6br_ok},\"fos_gknz\":{gknz_ok},\"fos_h3x2\":{h3x2_ok},\"fos_mhng\":{mhng_ok},\"fos_mhng_scope\":\"model_only\",\"fos_mhng_real_ext4_credit\":false,\"fos_x7yw\":{x7yw_ok},\"real_root_credit_granted\":false,\"independent_recovery_credit_granted\":false,\"served_campaign_credit_granted\":false,\"g1_root_qualified\":false,\"credit_denial_reasons\":[\"model_only_subject_frnkext4\",\"producer_decoder_not_independent\",\"hosted_or_model_cannot_qualify_g1_root\"],\"fixture_digest\":\"{digest}\",\"all_passed\":{all_ok}}}",
        BackendEngine::ModelFrnkExt4.as_str(),
        BackendEngine::ModelFrnkExt4.expected_format_id(),
        detected_fmt.format_id(),
        detected_fmt.geometry_tag(),
        detected_fmt.features_string(),
        ReaderKind::ProducerDecoder.as_str(),
        model_image_digest,
    ))
}

/// Run integrated `STO.10` G1 exhaustive crash-cut campaign covering `fos-zhab`, `fos-iyxc`, `fos-8het`, `fos-vt0q`.
pub fn run_sto10_integrated() -> Result<String, FfsdError> {
    let reference = FrozenCorpus::canonical_g1();
    let corpus = FrozenCorpus::canonical_g1();

    // `fos-zhab` negative controls: removing 1 workload or altering 1 digest MUST fail!
    let mut shrunk = corpus.clone();
    shrunk.workloads.pop();
    let missing_wl_caught = matches!(
        shrunk.verify_integrity(&reference),
        Err(FfsdError::CorpusMismatch(_))
    );
    let mut altered = corpus.clone();
    altered.workloads[0].expected_final_digest = "blake3:0000".into();
    let altered_wl_caught = matches!(
        altered.verify_integrity(&reference),
        Err(FfsdError::CorpusMismatch(_))
    );

    // `fos-iyxc`: exhaustive cut campaign + negative control proving omitted cut fails coverage!
    let rep = run_exhaustive_crash_campaign(&corpus, &reference, None)?;
    let omitted_caught = matches!(
        run_exhaustive_crash_campaign(&corpus, &reference, Some(1)),
        Err(FfsdError::OmittedCutPoint(1))
    );

    // `fos-8het`: same-device replica rejected vs independent-device replica recovered!
    let (same_rejected, replica_recovered, replica_lsn) = run_dishonest_flush_replica_check()?;

    let zhab_ok = missing_wl_caught && altered_wl_caught;
    let iyxc_ok = rep.campaign_credit_granted
        && rep.total_cuts_executed == rep.total_cuts_expected
        && omitted_caught;
    let het8_ok = same_rejected && replica_recovered && replica_lsn == 1;
    let all_ok = zhab_ok && iyxc_ok && het8_ok;
    Ok(format!(
        "{{\"target\":\"ffsd/sto10\",\"embedding\":\"Simulated\",\"subject\":\"model-frnkext4\",\"verdict_scope\":\"model_only\",\"engine\":\"{}\",\"format\":\"{}\",\"reader_kind\":\"{}\",\"corpus_workloads\":{},\"cuts_expected\":{},\"cuts_executed\":{},\"fos_zhab\":{zhab_ok},\"fos_iyxc\":{iyxc_ok},\"fos_8het\":{het8_ok},\"real_root_credit_granted\":false,\"independent_recovery_credit_granted\":false,\"served_campaign_credit_granted\":false,\"g1_root_qualified\":false,\"credit_denial_reasons\":[\"model_only_subject_frnkext4\",\"producer_decoder_not_independent\",\"hosted_or_model_cannot_qualify_g1_root\"],\"campaign_digest\":\"{}\",\"all_passed\":{all_ok}}}",
        BackendEngine::ModelFrnkExt4.as_str(),
        BackendEngine::ModelFrnkExt4.expected_format_id(),
        ReaderKind::ProducerDecoder.as_str(),
        rep.workloads_run,
        rep.total_cuts_expected,
        rep.total_cuts_executed,
        rep.campaign_digest
    ))
}

/// Run integrated `STO.14` G2 fenced path leases contract (`fos-50rjk`: `fos-isds`, `fos-ynad`, `fos-ae5k`).
pub fn run_sto14_integrated() -> Result<String, FfsdError> {
    let mut fencer = PathLeaseFencer::new(1, 10);
    fencer
        .add_bind_alias("mnt/bind", "repo/src")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    fencer
        .register_inode_path("repo/src/net/tcp.rs", 77)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    fencer
        .register_inode_path("aliases/tcp_hardlink.rs", 77)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;

    let grant1 = fencer
        .acquire_lease("sess-1", "key-1", 101, 1001, "repo/src/net/**", 50)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;

    // `fos-isds`: ancestor rename through bind alias during active glob lease refused & fence identified!
    let anc_refused = matches!(
        fencer.check_rename_authorized(None, 202, 2002, "mnt/bind", "repo/moved"),
        Err(LeaseError::AncestorRenameFenced { fence_token, .. }) if fence_token == grant1.token
    );
    let why = fencer
        .lease_why("mnt/bind/net/tcp.rs")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let why_ok = why.fenced && why.fence_token == Some(grant1.token);
    let hardlink_refused = matches!(
        fencer.check_hard_link_authorized(None, 202, 2002, "repo/src/net/tcp.rs", "outside/hl.rs"),
        Err(LeaseError::CrossBoundaryHardLinkFenced { fence_token, .. }) if fence_token == grant1.token
    );
    let same_as_other_thread_refused = matches!(
        fencer.check_write_authorized(Some(grant1.token), 101, 1002, "repo/src/net/tcp.rs"),
        Err(LeaseError::NonHolderWriteRefused { .. })
    );
    let base_tok = fencer
        .acquire_internal_base_lease("frozen/base")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let frozen_refused = matches!(
        fencer.check_write_authorized(None, 202, 2002, "frozen/base/etc/hosts"),
        Err(LeaseError::FrozenBaseImmutable { fence_token, .. }) if fence_token == base_tok
    );
    let isds_ok =
        anc_refused && why_ok && hardlink_refused && same_as_other_thread_refused && frozen_refused;

    // `fos-ynad`: delay holder's accepted mapped write beyond expiry -> preserve bytes & block successor until sync!
    let mut srv = FfsdServer::format_and_mount(SimByteDevice::new("sto14-sim"), 10, 4)?;
    srv.open_activation("lease-drain");
    fencer
        .accept_mapped_write(
            grant1.token,
            101,
            1001,
            "repo/src/net/tcp.rs",
            b"PRESERVED-DELAYED-BYTES",
        )
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let _ = fencer.advance_clock(60); // past expiry=50 -> enters Draining!
    let draining_ok = fencer
        .lease(grant1.token)
        .is_some_and(|l| l.state == LeaseState::Draining);
    let succ_blocked = matches!(
        fencer.acquire_lease("sess-2", "key-2", 202, 2002, "repo/src/net/**", 50),
        Err(LeaseError::SuccessorBlockedPendingDrain { prior_token, pending_writes: 1 }) if prior_token == grant1.token
    );
    let flushed = fencer
        .drain_and_sync_to_volume(grant1.token, &mut srv, 10)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let durable_rec = recover_ext4_image(&srv.device().snapshot_durable_bytes()?)?;
    let bytes_preserved = durable_rec
        .files
        .get("repo/src/net/tcp.rs")
        .map(Vec::as_slice)
        == Some(b"PRESERVED-DELAYED-BYTES");
    let grant2 = fencer
        .acquire_lease("sess-2", "key-2", 202, 2002, "repo/src/net/**", 50)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let ynad_ok =
        draining_ok && succ_blocked && flushed == 1 && bytes_preserved && grant2.live_binding;

    // `fos-ae5k`: lost-CLI retry after expiry never reacquires; region close advances once; reboot fences numeric token!
    let retry_expired = fencer
        .acquire_lease("sess-1", "key-1", 101, 1001, "repo/src/net/**", 50)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let lost_cli_ok = retry_expired.replayed_receipt
        && retry_expired.historical_granted
        && !retry_expired.live_binding
        && retry_expired.current_state == LeaseState::Expired;
    let adv_before = fencer.fenced_token_advances();
    let closed1 = fencer.close_holder_region(202);
    let closed2 = fencer.close_holder_region(202);
    let region_close_once =
        closed1 == 1 && closed2 == 0 && fencer.fenced_token_advances() == adv_before + 1;

    let grant_pre_reboot = fencer
        .acquire_lease("sess-3", "key-3", 303, 3003, "repo/app/**", 50)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    fencer.simulate_reboot_remount();
    let reboot_fenced = matches!(
        fencer.check_write_authorized(Some(grant_pre_reboot.token), 303, 3003, "repo/app/a.rs"),
        Err(LeaseError::StaleLeaseFence { .. })
    );
    let ae5k_ok = lost_cli_ok && region_close_once && reboot_fenced;

    let all_ok = isds_ok && ynad_ok && ae5k_ok;
    let digest = blake3_hex(
        format!(
            "{}:{}:{}:{}",
            grant1.token, grant2.token, durable_rec.namespace_digest, all_ok
        )
        .as_bytes(),
    );
    Ok(format!(
        "{{\"target\":\"ffsd/sto14\",\"embedding\":\"Simulated\",\"fos_isds\":{isds_ok},\"fos_ynad\":{ynad_ok},\"fos_ae5k\":{ae5k_ok},\"fixture_digest\":\"{digest}\",\"all_passed\":{all_ok}}}"
    ))
}

/// Default branch upper-layer byte quota used in the `STO.08` integrated scenario.
const STO08_BRANCH_QUOTA_BYTES: u64 = 4096;

/// Run integrated `STO.08` G2 branch layer contract covering all 8 work units + `fos-meb7`.
pub fn run_sto08_integrated() -> Result<String, FfsdError> {
    let mut base = BaseLayer::new();
    base.add_file("shared/a.txt", 10, 0o644, b"LOWER-SHARED-DATA");
    base.add_hard_link("shared/b.txt", 10)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    base.add_file("big/mapped.bin", 11, 0o644, &[0xAB; 2048]);
    base.add_file("rename/old.txt", 12, 0o644, b"RENAME-PAYLOAD");
    base.add_file("open/live.txt", 13, 0o644, b"HELLO-ANON-WORLD");
    base.add_file("merge/conflict.txt", 14, 0o644, b"BASE-VAL");

    // 1. `fos-0ro0`: hide one lower hard link & metadata-only copy-up through another!
    let mut s_meta = BranchStack::from_frozen_base(base.clone(), STO08_BRANCH_QUOTA_BYTES);
    s_meta
        .unlink("shared/b.txt")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let st_meta = s_meta
        .chmod("shared/a.txt", 0o600)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let ro0_ok = st_meta.nlink == 1
        && st_meta.mode == 0o600
        && st_meta.metadata_only_upper
        && s_meta.used_upper_bytes() == 0
        && s_meta.read_file("shared/a.txt").ok().as_deref() == Some(b"LOWER-SHARED-DATA");

    // 2. `fos-o63d`: compact copied-up hard-linked file, remount & allocate new inode -> stable v_ino & no reuse!
    let mut s_ino = BranchStack::from_frozen_base(base.clone(), 8192);
    let st_a_before = s_ino
        .stat("shared/a.txt")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let st_b_before = s_ino
        .stat("shared/b.txt")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    s_ino
        .write_at("shared/a.txt", 0, b"COPIED-UP")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let compacted = s_ino
        .compact(false)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let mut remounted = BranchStack::remount_from_persisted(compacted, 8192);
    let st_a_after = remounted
        .stat("shared/a.txt")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let st_b_after = remounted
        .stat("shared/b.txt")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let new_ino = remounted
        .create_file("fresh.txt", 0o644, b"NEW")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let o63d_ok = st_a_before.v_ino == st_b_before.v_ino
        && st_a_after.v_ino == st_a_before.v_ino
        && st_b_after.v_ino == st_b_before.v_ino
        && new_ino != st_a_after.v_ino
        && new_ino > st_a_after.v_ino;

    // 3. `fos-l0zx`: 1-byte write to mapped lower file > remaining quota rejected with 0 staged bytes & same map gen!
    let mut s_quota = BranchStack::from_frozen_base(base.clone(), 512);
    let (big_v, gen_before) = s_quota
        .map_file("big/mapped.bin")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let quota_rejected = matches!(
        s_quota.write_at("big/mapped.bin", 0, b"X"),
        Err(BranchError::QuotaExceeded {
            required: 2048,
            available: 512
        })
    );
    let l0zx_ok = quota_rejected
        && s_quota.used_upper_bytes() == 0
        && s_quota.mapping_generation(big_v) == gen_before;

    // 4. `fos-6lnc`: unlink open file, snapshot, reuse old name -> anonymous handle keeps bytes & offset!
    let mut s_open = BranchStack::from_frozen_base(base.clone(), STO08_BRANCH_QUOTA_BYTES);
    let h = s_open
        .open_handle("open/live.txt")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let head = s_open
        .read_handle(h, 6)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    s_open
        .unlink("open/live.txt")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let snap = s_open.snapshot("after-unlink");
    s_open
        .create_file("open/live.txt", 0o644, b"REUSED-NEW-CONTENT")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let tail = s_open
        .read_handle(h, 16)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    s_open
        .close_handle(h)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let lnc6_ok = head == b"HELLO-"
        && tail == b"ANON-WORLD"
        && !snap.files.contains_key("open/live.txt")
        && s_open.read_file("open/live.txt").ok().as_deref() == Some(b"REUSED-NEW-CONTENT");

    // 5. `fos-8mri`: crash during lower-file rename with whiteout -> atomic pre- or post-commit recovery!
    let mut s_ren = BranchStack::from_frozen_base(base.clone(), STO08_BRANCH_QUOTA_BYTES);
    let committed_pre = s_ren
        .rename_with_whiteout_journaled(
            "rename/old.txt",
            "rename/new.txt",
            Some(RenameCrashStage::AfterUpperBeforeWhiteout),
        )
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let pre_clean = !committed_pre
        && s_ren.read_file("rename/old.txt").ok().as_deref() == Some(b"RENAME-PAYLOAD")
        && s_ren.read_file("rename/new.txt").is_err();
    let committed_post = s_ren
        .rename_with_whiteout_journaled(
            "rename/old.txt",
            "rename/new.txt",
            Some(RenameCrashStage::AfterJournalCommit),
        )
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let post_clean = committed_post
        && s_ren.read_file("rename/old.txt").is_err()
        && s_ren.read_file("rename/new.txt").ok().as_deref() == Some(b"RENAME-PAYLOAD");
    let mri8_ok = pre_clean && post_clean;

    // 6. `fos-hfox`: disjoint edits on two branches + one conflicting path -> exact merge & conflict set!
    let mut left = BranchStack::from_frozen_base(base.clone(), STO08_BRANCH_QUOTA_BYTES);
    let mut right = BranchStack::from_frozen_base(base.clone(), STO08_BRANCH_QUOTA_BYTES);
    left.create_file("left/only.txt", 0o644, b"L")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    left.write_at("merge/conflict.txt", 0, b"LEFT-EDIT")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    right
        .create_file("right/only.txt", 0o644, b"R")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    right
        .write_at("merge/conflict.txt", 0, b"RIGHT-EDIT")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let mres = three_way_merge(&left, &right);
    let hfox_ok = mres
        .merged_files
        .get("left/only.txt")
        .map(|(_, d)| d.as_slice())
        == Some(b"L")
        && mres
            .merged_files
            .get("right/only.txt")
            .map(|(_, d)| d.as_slice())
            == Some(b"R")
        && mres.conflicts.len() == 1
        && mres.conflicts[0].path == "merge/conflict.txt";

    // 7. `fos-awys`: close writer region & lose seal reply -> recover identical root by seal_id with 0 duplicate pub!
    let mut s_seal = BranchStack::from_frozen_base(base.clone(), STO08_BRANCH_QUOTA_BYTES);
    s_seal
        .create_file("work/out.txt", 0o644, b"SEALED")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let lost = s_seal
        .freeze_and_seal("seal-001", 64, true)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let frozen_blocks_write = matches!(
        s_seal.create_file("work/late.txt", 0o644, b"NO"),
        Err(BranchError::BranchFrozen(_))
    );
    let rec1 = s_seal
        .recover_seal_by_id("seal-001")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let rec2 = s_seal
        .freeze_and_seal("seal-001", 64, false)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?
        .expect("idempotent seal");
    let awys_ok = lost.is_none()
        && frozen_blocks_write
        && s_seal.writer_region_live_work() == 0
        && rec1.phase == SealPhase::DurableSnapshot
        && rec1.root_digest == rec2.root_digest
        && rec2.publication_count == 1;

    // 8. `fos-ispp`: interrupt compaction after preparing new layers -> recover Witness stack & verify snapshots!
    let mut s_cmp = BranchStack::from_frozen_base(base, 8192);
    s_cmp
        .create_file("snap/v1.txt", 0o644, b"V1")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let sn1 = s_cmp.snapshot("snap-1");
    s_cmp
        .create_file("snap/v2.txt", 0o644, b"V2")
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let sn2 = s_cmp.snapshot("snap-2");
    let recovered_stack = s_cmp
        .compact(true)
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let verified_snaps = s_cmp
        .verify_all_snapshots()
        .map_err(|e| FfsdError::OracleViolation(e.to_string()))?;
    let ispp_ok = s_cmp.staged_compaction_layers() == 0
        && verified_snaps == 2
        && recovered_stack.snapshots.len() == 2
        && recovered_stack.snapshots[0].root_digest == sn1.root_digest
        && recovered_stack.snapshots[1].root_digest == sn2.root_digest;

    let all_ok =
        ro0_ok && o63d_ok && l0zx_ok && lnc6_ok && mri8_ok && hfox_ok && awys_ok && ispp_ok;
    let digest =
        blake3_hex(format!("{}:{}:{}", rec1.root_digest, sn2.root_digest, all_ok).as_bytes());
    Ok(format!(
        "{{\"target\":\"ffsd/sto08\",\"embedding\":\"Simulated\",\"fos_0ro0\":{ro0_ok},\"fos_o63d\":{o63d_ok},\"fos_l0zx\":{l0zx_ok},\"fos_6lnc\":{lnc6_ok},\"fos_8mri\":{mri8_ok},\"fos_hfox\":{hfox_ok},\"fos_awys\":{awys_ok},\"fos_ispp\":{ispp_ok},\"fixture_digest\":\"{digest}\",\"all_passed\":{all_ok}}}"
    ))
}
