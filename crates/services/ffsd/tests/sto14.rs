//! `STO.14 G2` (`fos-50rjk`: `fos-isds`, `fos-ynad`, `fos-ae5k`)
//! Path leases with fencing (`FOS-INV-18`).
#![forbid(unsafe_code)]

use ffsd::device::{ByteDevice, SimByteDevice};
use ffsd::ext4::{FfsdServer, recover_ext4_image};
use ffsd::lease_fence::{LeaseError, LeaseState, PathLeaseFencer};
use std::env;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_isds_bind_alias_ancestor_rename_hardlink_and_frozen_base_fenced() {
    let mut fencer = PathLeaseFencer::new(1, 5);
    fencer.add_bind_alias("mnt/alias", "repo/workspace/src").unwrap();
    fencer.register_inode_path("repo/workspace/src/net/core.rs", 99).unwrap();
    fencer.register_inode_path("other/hardlink_core.rs", 99).unwrap();

    let g1 = fencer
        .acquire_lease("sess-a", "req-1", 10, 100, "repo/workspace/src/net/**", 100)
        .unwrap();
    assert!(g1.live_binding);

    // 1. Rename an ancestor through a bind alias during active glob lease -> REFUSED with conflicting fence!
    assert_eq!(
        fencer.check_rename_authorized(None, 20, 200, "mnt/alias", "repo/stolen"),
        Err(LeaseError::AncestorRenameFenced {
            canonical_target: "repo/workspace/src".into(),
            fence_token: g1.token,
            glob: "repo/workspace/src/net/**".into(),
        })
    );
    // 2. Rename directly on an ancestor directory above the glob -> REFUSED!
    assert!(matches!(
        fencer.check_rename_authorized(None, 20, 200, "repo/workspace", "repo/other"),
        Err(LeaseError::AncestorRenameFenced { fence_token, .. }) if fence_token == g1.token
    ));
    // 3. `fos lease why` via bind alias identifies conflicting fence without leaking foreign principal text!
    let why = fencer.lease_why("mnt/alias/net/core.rs").unwrap();
    assert!(why.fenced);
    assert_eq!(why.fence_token, Some(g1.token));

    // 4. Write via hard-link alias outside the leased glob -> REFUSED by object authority!
    assert!(matches!(
        fencer.check_write_authorized(None, 20, 200, "other/hardlink_core.rs"),
        Err(LeaseError::NonHolderWriteRefused { fence_token, .. }) if fence_token == g1.token
    ));
    // 4b. Acquiring a concurrent lease or internal base lock via a hard-link alias to the
    //     same inode MUST ALSO be refused (`FOS-INV-18` object-authority exclusivity)!
    assert!(matches!(
        fencer.acquire_lease("sess-b", "req-hl", 20, 200, "other/hardlink_core.rs", 100),
        Err(LeaseError::Conflict { fence_token, .. }) if fence_token == g1.token
    ));
    assert!(matches!(
        fencer.acquire_internal_base_lease("other"),
        Err(LeaseError::Conflict { fence_token, .. }) if fence_token == g1.token
    ));

    // 4c. Renaming an ancestor directory above a hard-link alias of a leased inode
    //     MUST also be refused (`FOS-INV-18` object-authority fence), and `lease_why`
    //     must report the exact conflicting fence for that ancestor directory.
    assert!(matches!(
        fencer.check_rename_authorized(None, 20, 200, "other", "moved_other"),
        Err(LeaseError::AncestorRenameFenced { fence_token, .. }) if fence_token == g1.token
    ));
    let why_other = fencer.lease_why("other").unwrap();
    assert!(why_other.fenced);
    assert_eq!(why_other.fence_token, Some(g1.token));

    // 4e. Empty or delimiter-containing session_id/idempotency_key and wildcard bind aliases
    //     must fail closed at entry.
    for (sess, idem) in [("", "k"), ("s", ""), ("s\t1", "k"), ("s", "k\n1")] {
        assert!(matches!(
            fencer.acquire_lease(sess, idem, 20, 200, "clean/**", 10),
            Err(LeaseError::UnfenceablePath(_))
        ));
    }
    assert!(matches!(
        fencer.add_bind_alias("mnt/*", "repo/src"),
        Err(LeaseError::UnfenceablePath(_))
    ));
    assert!(matches!(
        fencer.add_bind_alias("mnt/ok", "repo/?"),
        Err(LeaseError::UnfenceablePath(_))
    ));
    // 4d. Reusing `(session_id, idempotency_key)` with a DIFFERENT glob or holder binding
    //     MUST fail closed with `Conflict` rather than returning an unrelated receipt.
    assert!(matches!(
        fencer.acquire_lease("sess-a", "req-1", 10, 100, "unrelated/dir/**", 100),
        Err(LeaseError::Conflict { fence_token, .. }) if fence_token == g1.token
    ));
    assert!(matches!(
        fencer.acquire_lease("sess-a", "req-1", 10, 999, "repo/workspace/src/net/**", 100),
        Err(LeaseError::Conflict { fence_token, .. }) if fence_token == g1.token
    ));

    // 5. Non-holder thread sharing the SAME address space / region -> REFUSED!
    assert!(matches!(
        fencer.check_write_authorized(Some(g1.token), 10, 101, "repo/workspace/src/net/core.rs"),
        Err(LeaseError::NonHolderWriteRefused { .. })
    ));
    // Authorized holder thread succeeds!
    assert_eq!(
        fencer
            .check_write_authorized(Some(g1.token), 10, 100, "mnt/alias/net/core.rs")
            .unwrap(),
        "repo/workspace/src/net/core.rs"
    );

    // 6. Cross-boundary hard link & subtree rename refused!
    assert!(matches!(
        fencer.check_hard_link_authorized(Some(g1.token), 10, 100, "repo/workspace/src/net/core.rs", "outside/escape.rs"),
        Err(LeaseError::CrossBoundaryHardLinkFenced { .. })
    ));
    assert!(matches!(
        fencer.check_rename_authorized(Some(g1.token), 10, 100, "repo/workspace/src/net/core.rs", "outside/moved.rs"),
        Err(LeaseError::SubtreeRenameFenced { .. })
    ));

    // 7. Frozen base tree internal lease blocks external mutation & external release!
    let base_tok = fencer.acquire_internal_base_lease("base/v1").unwrap();
    assert!(matches!(
        fencer.check_write_authorized(None, 20, 200, "base/v1/lib/std.rs"),
        Err(LeaseError::FrozenBaseImmutable { fence_token, .. }) if fence_token == base_tok
    ));
    assert_eq!(
        fencer.release_lease(base_tok),
        Err(LeaseError::InternalBaseLeaseProtected)
    );

    // Regression: multi-`*` and `?` segment globs, chained bind aliases, and ancestor renames
    // beneath wildcard segments (e.g. `repo/team1` under `repo/*/secret?.rs`) MUST be fenced!
    assert!(ffsd::lease_fence::glob_matches_path("a*b*c/f?.rs", "axbxc/f1.rs"));
    assert!(!ffsd::lease_fence::glob_matches_path("a*b*c/f?.rs", "axbxc/f12.rs"));
    let mut f2 = PathLeaseFencer::new(1, 9);
    f2.add_bind_alias("link1", "link2").unwrap();
    f2.add_bind_alias("link2", "real/dir").unwrap();
    assert_eq!(f2.canonicalize("link1/sub").unwrap(), "real/dir/sub");
    let gw = f2
        .acquire_lease("s-wild", "k-wild", 30, 300, "real/*/secret?.rs", 50)
        .unwrap();
    assert!(matches!(
        f2.check_rename_authorized(None, 40, 400, "link1", "real/exfil"),
        Err(LeaseError::AncestorRenameFenced { fence_token, .. }) if fence_token == gw.token
    ));

    // Fresh-eyes regressions:
    // (1) Presenting an active lease token for an UNRELATED glob must NOT authorize writes
    //     to a path outside that token's glob!
    assert!(matches!(
        f2.check_write_authorized(Some(gw.token), 30, 300, "unrelated/target/HEAD"),
        Err(LeaseError::NonHolderWriteRefused { fence_token, .. }) if fence_token == gw.token
    ));
    // (2) Repeated `**` segments must evaluate in polynomial time (no exponential backtracking).
    let pathological_glob = "**/**/**/**/**/**/**/**/**/**/**/**/**/**/**/**/needle.rs";
    let pathological_path = "a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/other.rs";
    assert!(!ffsd::lease_fence::glob_matches_path(
        pathological_glob,
        pathological_path
    ));
    assert!(ffsd::lease_fence::is_ancestor_of_glob(
        "a/a/a/a/a/a/a/a/a/a",
        pathological_glob
    ));

    // Batch F1 regressions (H8, M16):
    // H8: check_write_authorized and check_hard_link_authorized must fence ancestor prefixes
    // of active leases, hard-linked descendants, and frozen bases (matching lease_why).
    fencer
        .register_inode_path("other_dir/hl.rs", 777)
        .expect("register outside hard link");
    fencer
        .register_inode_path("repo/workspace/src/net/core.rs", 777)
        .expect("register leased hard link");
    assert!(matches!(
        fencer.check_write_authorized(None, 20, 200, "repo/workspace/src"),
        Err(LeaseError::NonHolderWriteRefused { .. })
    ));
    assert!(matches!(
        fencer.check_write_authorized(None, 20, 200, "other_dir"),
        Err(LeaseError::NonHolderWriteRefused { .. })
    ));
    assert!(matches!(
        fencer.check_write_authorized(None, 20, 200, "base"),
        Err(LeaseError::FrozenBaseImmutable { fence_token, .. }) if fence_token == base_tok
    ));
    assert!(matches!(
        fencer.check_hard_link_authorized(None, 20, 200, "free/f.rs", "repo/workspace/src"),
        Err(LeaseError::CrossBoundaryHardLinkFenced { .. })
    ));
    // Unfenced sibling under repo/workspace/src still succeeds.
    assert_eq!(
        fencer
            .check_write_authorized(None, 20, 200, "repo/workspace/src/app.rs")
            .unwrap(),
        "repo/workspace/src/app.rs"
    );

    // M16: add_bind_alias rejects multi-hop cycles and duplicate alias keys without poisoning table.
    f2.add_bind_alias("cyc_a", "cyc_b").unwrap();
    assert!(matches!(
        f2.add_bind_alias("cyc_b", "cyc_a"),
        Err(LeaseError::UnfenceablePath(_))
    ));
    assert!(matches!(
        f2.add_bind_alias("cyc_a", "other/target"),
        Err(LeaseError::UnfenceablePath(_))
    ));
    assert_eq!(f2.canonicalize("cyc_a/x").unwrap(), "cyc_b/x");
}

#[test]
fn fos_ynad_delayed_mapped_write_survives_expiry_and_blocks_successor_until_sync() {
    let mut fencer = PathLeaseFencer::new(1, 7);
    let mut srv = FfsdServer::format_and_mount(SimByteDevice::new("ynad-sim"), 7, 4).unwrap();
    srv.open_activation("lease-drain");

    let g1 = fencer
        .acquire_lease("sess-holder", "k-1", 11, 110, "src/**", 25)
        .unwrap();

    // Holder issues an accepted mapped write BEFORE expiry.
    let wid = fencer
        .accept_mapped_write(g1.token, 11, 110, "src/lib.rs", b"ACCEPTED-BEFORE-EXPIRY")
        .unwrap();
    assert_eq!(wid, 1);

    // Lease expires while the accepted mapped write is still delayed in volatile page cache!
    let expired = fencer.advance_clock(30);
    assert_eq!(expired, vec![g1.token]);
    assert_eq!(fencer.lease(g1.token).unwrap().state, LeaseState::Draining);

    // Post-expiry holder cannot accept NEW writes!
    assert!(matches!(
        fencer.accept_mapped_write(g1.token, 11, 110, "src/lib.rs", b"LATE-WRITE"),
        Err(LeaseError::StaleLeaseFence { .. })
    ));

    // Successor acquisition MUST be withheld until delayed write-back finishes draining & syncing!
    assert_eq!(
        fencer.acquire_lease("sess-succ", "k-2", 22, 220, "src/**", 25),
        Err(LeaseError::SuccessorBlockedPendingDrain {
            prior_token: g1.token,
            pending_writes: 1,
        })
    );

    // Drain & sync durably to Ext4JournalVolume -> preserves exact accepted bytes and unblocks successor!
    let flushed = fencer.drain_and_sync_to_volume(g1.token, &mut srv, 7).unwrap();
    assert_eq!(flushed, 1);
    assert_eq!(fencer.lease(g1.token).unwrap().state, LeaseState::Expired);
    let recovered = recover_ext4_image(&srv.device().snapshot_durable_bytes().unwrap()).unwrap();
    assert_eq!(
        recovered.files.get("src/lib.rs").map(Vec::as_slice),
        Some(b"ACCEPTED-BEFORE-EXPIRY".as_slice())
    );

    // Now successor lease admission succeeds cleanly!
    let g2 = fencer
        .acquire_lease("sess-succ", "k-2", 22, 220, "src/**", 25)
        .unwrap();
    assert!(g2.live_binding);
    assert!(g2.token.seq > g1.token.seq);

    // Regression: if `srv.fsync_root()` fails during `drain_and_sync_to_volume`, pending
    // writes MUST remain unsynced and the lease MUST stay Draining (blocking successor)!
    let mut srv_err = FfsdServer::format_and_mount(SimByteDevice::new("ynad-err"), 7, 4).unwrap();
    srv_err.open_activation("lease-drain");
    srv_err.dirty_page("poison.bin", 0, b"boom").unwrap();
    let poison_lba = srv_err.page("poison.bin", 0).unwrap().lba;
    srv_err.device_mut().inject_write_error_on(poison_lba);
    let _ = srv_err.submit_page_writeback("poison.bin", 0);

    let g3 = fencer
        .acquire_lease("sess-err", "k-3", 33, 330, "err/**", 10)
        .unwrap();
    fencer
        .accept_mapped_write(g3.token, 33, 330, "err/a.rs", b"MUST-NOT-DROP")
        .unwrap();
    fencer.advance_clock(100);
    assert!(matches!(
        fencer.drain_and_sync_to_volume(g3.token, &mut srv_err, 7),
        Err(LeaseError::Storage(_))
    ));
    assert_eq!(fencer.lease(g3.token).unwrap().state, LeaseState::Draining);
    assert!(matches!(
        fencer.acquire_lease("sess-err-succ", "k-4", 44, 440, "err/**", 10),
        Err(LeaseError::SuccessorBlockedPendingDrain { prior_token, pending_writes: 1 })
            if prior_token == g3.token
    ));
    // Batch F1 regression (H9): wrong mount_gen fails with StaleLeaseFence, and retrying
    // drain_and_sync_to_volume against a restarted/fresh server must still durably write err/a.rs!
    assert!(matches!(
        fencer.drain_and_sync_to_volume(g3.token, &mut srv_err, 99),
        Err(LeaseError::StaleLeaseFence { .. })
    ));
    let mut srv_fresh = FfsdServer::format_and_mount(SimByteDevice::new("ynad-fresh"), 7, 4).unwrap();
    srv_fresh.open_activation("lease-drain");
    assert_eq!(
        fencer
            .drain_and_sync_to_volume(g3.token, &mut srv_fresh, 7)
            .unwrap(),
        1
    );
    let rec_fresh =
        recover_ext4_image(&srv_fresh.device().snapshot_durable_bytes().unwrap()).unwrap();
    assert_eq!(
        rec_fresh.files.get("err/a.rs").map(Vec::as_slice),
        Some(b"MUST-NOT-DROP".as_slice())
    );

    // Regression: draining an unknown lease token must fail with LeaseNotFound, and
    // acquiring a lease whose `now_tick + ttl_ticks` overflows u64 must fail closed.
    let missing_tok = ffsd::lease_fence::LeaseToken {
        boot_epoch: 99,
        mount_gen: 99,
        seq: 999,
    };
    assert_eq!(
        fencer.drain_and_sync_to_volume(missing_tok, &mut srv, 7),
        Err(LeaseError::LeaseNotFound(missing_tok))
    );
    assert!(matches!(
        fencer.acquire_lease("sess-ovf", "k-ovf", 55, 550, "ovf/**", u64::MAX),
        Err(LeaseError::UnfenceablePath(_))
    ));
}

#[test]
fn fos_ae5k_region_close_reboot_token_fence_lost_cli_retry_and_e2e_harness() {
    let mut fencer = PathLeaseFencer::new(1, 3);
    let g1 = fencer
        .acquire_lease("cli-sess", "idem-42", 50, 500, "pkg/**", 10)
        .unwrap();
    assert!(!g1.replayed_receipt);

    // Advance past expiry (no dirty writes) -> transitions immediately to Expired.
    fencer.advance_clock(20);
    // Lost-CLI retry with the same idempotency key returns historical receipt + live_binding=false (NEVER reacquires!).
    let replay = fencer
        .acquire_lease("cli-sess", "idem-42", 50, 500, "pkg/**", 10)
        .unwrap();
    assert!(replay.replayed_receipt);
    assert!(replay.historical_granted);
    assert!(!replay.live_binding);
    assert_eq!(replay.current_state, LeaseState::Expired);

    // Holder-region close releases leases and advances tokens strictly ONCE!
    let g2 = fencer
        .acquire_lease("cli-sess-2", "idem-43", 60, 600, "pkg/**", 50)
        .unwrap();
    let adv0 = fencer.fenced_token_advances();
    assert_eq!(fencer.close_holder_region(60), 1);
    assert_eq!(fencer.fenced_token_advances(), adv0 + 1);
    assert_eq!(fencer.close_holder_region(60), 0);
    assert_eq!(fencer.fenced_token_advances(), adv0 + 1);
    assert_eq!(fencer.lease(g2.token).unwrap().state, LeaseState::Released);

    // Reboot/remount bumps boot_epoch & resets seq=1 -> pre-reboot numeric seq=1 token MUST be fenced!
    let g_before_reboot = fencer
        .acquire_lease("cli-sess-3", "idem-44", 70, 700, "app/**", 50)
        .unwrap();
    fencer.simulate_reboot_remount();
    assert!(matches!(
        fencer.check_write_authorized(Some(g_before_reboot.token), 70, 700, "app/main.rs"),
        Err(LeaseError::StaleLeaseFence { .. })
    ));

    // Execute two-attempt Python E2E harness over real compiled `ffsd` binary!
    let bin = env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
    let repo_root = env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .expect("repo root")
                .to_path_buf()
        });
    let out = Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_sto14_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sto14_e2e.py");
    assert!(
        out.status.success(),
        "test_sto14_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
