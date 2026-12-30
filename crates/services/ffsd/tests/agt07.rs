//! `AGT.07 G2` (`fos-2a224`: `fos-nyqv`, `fos-pth3`, `fos-q3mj`, `fos-fytb`, `fos-qse0`) integration tests.
#![forbid(unsafe_code)]

use ffsd::branch::SealPhase;
use ffsd::workspace::{MergeDriverKind, SwitchPowerCut, WorkspaceError, WorkspaceRegistry};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn sample_base() -> BTreeMap<String, (u32, Vec<u8>)> {
    let mut base = BTreeMap::new();
    base.insert(".git/index".into(), (0o644, b"GIT-INDEX-V0".to_vec()));
    base.insert("src/lib.rs".into(), (0o644, b"pub fn a() {}\n".to_vec()));
    base.insert("audit.log".into(), (0o644, b"seed\n".to_vec()));
    base.insert("flags.bin".into(), (0o644, vec![0, 0, 0, 0, 0, 0, 0, 0]));
    base.insert("tmp/a.txt".into(), (0o644, b"a".to_vec()));
    base.insert("tmp/b.txt".into(), (0o644, b"b".to_vec()));
    base
}

fn default_checks() -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    s.insert("unit".to_string());
    s.insert("clippy".to_string());
    s
}

#[test]
fn fos_nyqv_sibling_fork_index_isolation_and_auto_checkpoint_policy() {
    let mut reg =
        WorkspaceRegistry::new("repo/main", sample_base(), "owner:main", default_checks());
    reg.fork_workspace("ws-1", 10, 101, 65_536).unwrap();
    reg.fork_workspace("ws-2", 20, 202, 65_536).unwrap();

    // Unchanged branch takes ZERO automatic checkpoints on propose!
    reg.propose_merge("p-noop", "ws-2").unwrap();
    assert_eq!(reg.workspace("ws-2").unwrap().checkpoints.len(), 0);

    // Mutate ws-1's .git/index -> sibling ws-2 & base stay byte-identical!
    reg.workspace_mut("ws-1")
        .unwrap()
        .branch
        .write_at(".git/index", 0, b"GIT-INDEX-WS1")
        .unwrap();
    assert_eq!(
        reg.workspace("ws-2")
            .unwrap()
            .branch
            .read_file(".git/index")
            .unwrap(),
        b"GIT-INDEX-V0"
    );
    assert_eq!(
        reg.target_files()
            .get(".git/index")
            .map(|(_, d)| d.as_slice()),
        Some(b"GIT-INDEX-V0".as_slice())
    );

    // Regression: bulk_delete with a missing path fails atomically without deleting earlier paths
    // or creating a spurious checkpoint.
    let cp_count_before = reg.workspace("ws-2").unwrap().checkpoints.len();
    assert!(
        reg.bulk_delete("ws-2", &["tmp/a.txt", "tmp/does_not_exist.txt"])
            .is_err()
    );
    assert_eq!(
        reg.workspace("ws-2").unwrap().checkpoints.len(),
        cp_count_before
    );
    assert_eq!(
        reg.workspace("ws-2")
            .unwrap()
            .branch
            .read_file("tmp/a.txt")
            .unwrap(),
        b"a"
    );

    // Bulk delete takes an automatic checkpoint BEFORE deleting!
    let cp = reg
        .bulk_delete("ws-2", &["tmp/a.txt", "tmp/b.txt"])
        .unwrap()
        .expect("bulk delete must take auto-checkpoint");
    assert_eq!(cp.trigger, "bulk_delete");
    assert!(cp.files.contains_key("tmp/a.txt"));
    assert!(
        reg.workspace("ws-2")
            .unwrap()
            .branch
            .read_file("tmp/a.txt")
            .is_err()
    );

    // Regression: a conflicted `propose_merge` must fail closed WITHOUT leaking a spurious
    // automatic undo checkpoint into the workspace.
    reg.fork_workspace("ws-conflict", 30, 303, 65_536).unwrap();
    reg.workspace_mut("ws-conflict")
        .unwrap()
        .branch
        .write_at("src/lib.rs", 0, b"pub fn conflict_b() {}\n")
        .unwrap();
    let l1 = reg
        .fencer_mut()
        .acquire_lease("s-nyqv", "k-nyqv", 10, 101, "repo/main/**", 100)
        .unwrap();
    reg.workspace_mut("ws-1")
        .unwrap()
        .branch
        .write_at("src/lib.rs", 0, b"pub fn conflict_a() {}\n")
        .unwrap();
    reg.propose_merge("p-nyqv-a", "ws-1").unwrap();
    reg.run_checks("p-nyqv-a", default_checks(), false).unwrap();
    reg.promote_proposal("p-nyqv-a", l1.token, 10, 101, None)
        .unwrap();
    assert_eq!(reg.workspace("ws-conflict").unwrap().checkpoints.len(), 0);
    assert!(matches!(
        reg.propose_merge("p-nyqv-conflict", "ws-conflict"),
        Err(WorkspaceError::MergeConflictDetected(_))
    ));
    assert_eq!(
        reg.workspace("ws-conflict").unwrap().checkpoints.len(),
        0,
        "conflicted propose_merge must not create a spurious undo checkpoint"
    );
}

#[test]
fn fos_pth3_revoked_shared_target_lease_blocks_promotion_and_undo_discard() {
    let mut reg =
        WorkspaceRegistry::new("repo/main", sample_base(), "owner:main", default_checks());
    reg.fork_workspace("ws-1", 10, 101, 65_536).unwrap();
    let lease = reg
        .fencer_mut()
        .acquire_lease("s-1", "k-1", 10, 101, "repo/main/**", 100)
        .unwrap();

    reg.workspace_mut("ws-1")
        .unwrap()
        .branch
        .write_at("src/lib.rs", 0, b"pub fn updated() {}\n")
        .unwrap();
    reg.propose_merge("p-1", "ws-1").unwrap();
    reg.run_checks("p-1", default_checks(), false).unwrap();
    assert_eq!(reg.workspace("ws-1").unwrap().checkpoints.len(), 1);
    let cp_id = reg.workspace("ws-1").unwrap().checkpoints[0]
        .checkpoint_id
        .clone();

    // Revoke shared-target lease BEFORE promotion!
    reg.fencer_mut().revoke_lease(lease.token).unwrap();
    let head_before = reg.target_head_digest().to_string();

    assert!(matches!(
        reg.promote_proposal("p-1", lease.token, 10, 101, None),
        Err(WorkspaceError::LeaseFenceRefused(_))
    ));
    assert_eq!(
        reg.target_head_digest(),
        head_before,
        "target must not move under stale lease"
    );

    assert!(matches!(
        reg.discard_undo_checkpoint("ws-1", &cp_id, lease.token, 10, 101),
        Err(WorkspaceError::LeaseFenceRefused(_))
    ));
    assert_eq!(
        reg.workspace("ws-1").unwrap().checkpoints.len(),
        1,
        "stale writer must not discard undo checkpoint"
    );

    // Fresh-eyes regression: acquiring a live lease on an UNRELATED glob (`sandbox/evil/**`)
    // MUST NOT authorize promoting a proposal or discarding a checkpoint on `repo/main`!
    let evil_lease = reg
        .fencer_mut()
        .acquire_lease("s-evil", "k-evil", 99, 999, "sandbox/evil/**", 100)
        .unwrap();
    assert!(matches!(
        reg.promote_proposal("p-1", evil_lease.token, 99, 999, None),
        Err(WorkspaceError::LeaseFenceRefused(_))
    ));
    assert!(matches!(
        reg.discard_undo_checkpoint("ws-1", &cp_id, evil_lease.token, 99, 999),
        Err(WorkspaceError::LeaseFenceRefused(_))
    ));
    assert_eq!(reg.target_head_digest(), head_before);
    assert_eq!(reg.workspace("ws-1").unwrap().checkpoints.len(), 1);

    // Batch N31 (F1/F2):
    // (a) Cross-workspace caller holding a valid lease on `repo/main/**` MUST NOT discard
    //     another workspace's undo checkpoint (`ws-1` is owned by region 10 / thread 101).
    let other_ws_lease = reg
        .fencer_mut()
        .acquire_lease("s-other", "k-other", 20, 202, "repo/main/**", 100)
        .unwrap();
    assert!(matches!(
        reg.discard_undo_checkpoint("ws-1", &cp_id, other_ws_lease.token, 20, 202),
        Err(WorkspaceError::LeaseFenceRefused(_))
    ));
    assert_eq!(reg.workspace("ws-1").unwrap().checkpoints.len(), 1);
    reg.fencer_mut()
        .release_lease(other_ws_lease.token)
        .unwrap();

    // (b) `promote_proposal` MUST authorize every modified target path, not just `HEAD`:
    //     a lease covering only `repo/main/HEAD` cannot bypass a foreign lease on `repo/main/src/**`!
    let head_only_lease = reg
        .fencer_mut()
        .acquire_lease("s-head", "k-head", 10, 101, "repo/main/HEAD", 100)
        .unwrap();
    let _src_lease = reg
        .fencer_mut()
        .acquire_lease("s-src", "k-src", 30, 303, "repo/main/src/**", 100)
        .unwrap();
    assert!(matches!(
        reg.promote_proposal("p-1", head_only_lease.token, 10, 101, None),
        Err(WorkspaceError::LeaseFenceRefused(_))
    ));
    assert_eq!(reg.target_head_digest(), head_before);
}

#[test]
fn fos_q3mj_check_manifest_owner_revalidation_merge_drivers_and_switch_power_cuts() {
    let mut reg =
        WorkspaceRegistry::new("repo/main", sample_base(), "owner:main", default_checks());
    reg.register_merge_driver("audit.log", MergeDriverKind::AppendOnly);
    reg.register_merge_driver("flags.bin", MergeDriverKind::RangeOverlay);

    // Proposer CANNOT remove a required check!
    let mut weak = BTreeSet::new();
    weak.insert("unit".to_string());
    assert!(matches!(
        reg.update_check_manifest("agent:proposer", weak),
        Err(WorkspaceError::CheckManifestOwnerRequired { .. })
    ));

    // Fork two concurrent workspaces modifying AppendOnly & RangeOverlay files cleanly!
    reg.fork_workspace("ws-1", 10, 101, 65_536).unwrap();
    reg.fork_workspace("ws-2", 20, 202, 65_536).unwrap();

    let l1 = reg
        .fencer_mut()
        .acquire_lease("s-1", "k-1", 10, 101, "repo/main/**", 100)
        .unwrap();
    reg.workspace_mut("ws-1")
        .unwrap()
        .branch
        .write_at("audit.log", 5, b"one\n")
        .unwrap();
    reg.workspace_mut("ws-1")
        .unwrap()
        .branch
        .write_at("flags.bin", 1, &[0xAA])
        .unwrap();
    reg.propose_merge("p-1", "ws-1").unwrap();
    reg.run_checks("p-1", default_checks(), false).unwrap();

    // Mutated check working copy MUST be rejected!
    reg.propose_merge("p-mut", "ws-1").unwrap();
    reg.run_checks("p-mut", default_checks(), true).unwrap();
    assert!(matches!(
        reg.promote_proposal("p-mut", l1.token, 10, 101, None),
        Err(WorkspaceError::CheckWorkingCopyMutated)
    ));

    // Power cut BEFORE root switch leaves target completely unchanged!
    let head0 = reg.target_head_digest().to_string();
    let pre = reg
        .promote_proposal(
            "p-1",
            l1.token,
            10,
            101,
            Some(SwitchPowerCut::BeforeRootSwitch),
        )
        .unwrap();
    assert!(pre.rolled_back_before_switch);
    assert_eq!(reg.target_head_digest(), head0);

    // Power cut AFTER root switch commits atomically AND blocks duplicate promotion!
    let post = reg
        .promote_proposal(
            "p-1",
            l1.token,
            10,
            101,
            Some(SwitchPowerCut::AfterRootSwitch),
        )
        .unwrap();
    assert!(!post.rolled_back_before_switch);
    assert_ne!(reg.target_head_digest(), head0);
    assert!(matches!(
        reg.promote_proposal("p-1", l1.token, 10, 101, None),
        Err(WorkspaceError::DuplicatePromotionRefused(_))
    ));
    // Regression: neither `run_checks` nor `propose_merge` may reset or overwrite an already-promoted proposal!
    assert!(matches!(
        reg.run_checks("p-1", default_checks(), false),
        Err(WorkspaceError::DuplicatePromotionRefused(_))
    ));
    assert!(matches!(
        reg.propose_merge("p-1", "ws-1"),
        Err(WorkspaceError::DuplicatePromotionRefused(_))
    ));
    reg.fencer_mut().release_lease(l1.token).unwrap();

    // Now ws-2 appends to audit.log and updates disjoint byte 5 in flags.bin -> merge drivers resolve BOTH!
    let l2 = reg
        .fencer_mut()
        .acquire_lease("s-2", "k-2", 20, 202, "repo/main/**", 100)
        .unwrap();
    reg.workspace_mut("ws-2")
        .unwrap()
        .branch
        .write_at("audit.log", 5, b"two\n")
        .unwrap();
    reg.workspace_mut("ws-2")
        .unwrap()
        .branch
        .write_at("flags.bin", 5, &[0xBB])
        .unwrap();
    let prop2 = reg.propose_merge("p-2", "ws-2").unwrap();
    assert_eq!(prop2.drivers_used.len(), 2);
    assert_eq!(prop2.merged_files["audit.log"].1, b"seed\none\ntwo\n");
    assert_eq!(
        prop2.merged_files["flags.bin"].1,
        vec![0, 0xAA, 0, 0, 0, 0xBB, 0, 0]
    );
    reg.run_checks("p-2", default_checks(), false).unwrap();

    // Owner replaces check manifest AFTER scratch merge -> forces revalidation & zero ref movement!
    let mut v2_checks = default_checks();
    v2_checks.insert("integration".to_string());
    reg.update_check_manifest("owner:main", v2_checks.clone())
        .unwrap();
    let head1 = reg.target_head_digest().to_string();
    assert!(matches!(
        reg.promote_proposal("p-2", l2.token, 20, 202, None),
        Err(WorkspaceError::RevalidationRequired(_))
    ));
    assert_eq!(reg.target_head_digest(), head1);

    // Re-propose & pass new manifest -> succeeds!
    reg.propose_merge("p-2-reval", "ws-2").unwrap();
    // Regression: once `run_checks` observes a mutated check working copy, a later
    // `run_checks(..., false)` cannot silently clear the tamper latch!
    reg.run_checks("p-2-reval", v2_checks.clone(), true)
        .unwrap();
    reg.run_checks("p-2-reval", v2_checks.clone(), false)
        .unwrap();
    assert!(matches!(
        reg.promote_proposal("p-2-reval", l2.token, 20, 202, None),
        Err(WorkspaceError::CheckWorkingCopyMutated)
    ));
    reg.propose_merge("p-2-clean", "ws-2").unwrap();
    reg.run_checks("p-2-clean", v2_checks, false).unwrap();
    let rec2 = reg
        .promote_proposal("p-2-clean", l2.token, 20, 202, None)
        .unwrap();
    assert_eq!(reg.target_head_digest(), rec2.new_target_head);
    assert_eq!(reg.target_files()["audit.log"].1, b"seed\none\ntwo\n");

    // Regression: CheckManifest digest uses length-prefixed framing so a check containing `\n`
    // cannot collide with two distinct checks.
    let m_single = ffsd::workspace::CheckManifest::new(
        "owner:main",
        BTreeSet::from(["unit\nclippy".to_string()]),
    );
    let m_pair = ffsd::workspace::CheckManifest::new("owner:main", default_checks());
    assert_ne!(m_single.manifest_digest, m_pair.manifest_digest);
}

#[test]
fn fos_fytb_stalled_seal_custody_survival_and_e2e_harness() {
    let mut reg =
        WorkspaceRegistry::new("repo/main", sample_base(), "owner:main", default_checks());
    reg.fork_workspace("ws-seal", 30, 303, 65_536).unwrap();
    reg.workspace_mut("ws-seal")
        .unwrap()
        .branch
        .write_at("src/lib.rs", 0, b"pub fn sealed() {}\n")
        .unwrap();

    // Regression: empty seal_id must fail closed before closing or freezing the workspace.
    assert!(matches!(
        reg.close_workspace_with_stalled_seal("ws-seal", "", 64),
        Err(WorkspaceError::SealNotFound(_))
    ));
    assert!(!reg.workspace("ws-seal").unwrap().closed);
    assert!(!reg.workspace("ws-seal").unwrap().branch.is_frozen());

    let stalled = reg
        .close_workspace_with_stalled_seal("ws-seal", "seal-1", 64)
        .unwrap();
    assert_eq!(stalled.phase, SealPhase::FrozenPendingDurability);
    assert!(stalled.funded_custody_alive);
    assert!(
        !stalled.durable_claimed,
        "closure MUST NOT grant premature durability claim"
    );
    assert_eq!(stalled.writer_region_live_work, 0);
    // Regression: branch itself MUST be frozen upon stalled-seal closure so direct writes fail closed!
    assert!(
        reg.workspace_mut("ws-seal")
            .unwrap()
            .branch
            .create_file("late.rs", 0o644, b"NO")
            .is_err()
    );
    // Fresh-eyes regression: re-closing an already-closed workspace must refuse instead of
    // overwriting the active stalled seal, and discarding undo checkpoints on a closed
    // workspace must fail closed even with a live lease token.
    assert!(matches!(
        reg.close_workspace_with_stalled_seal("ws-seal", "seal-overwrite", 64),
        Err(WorkspaceError::WorkspaceClosed(_))
    ));
    let live_tok = reg
        .fencer_mut()
        .acquire_lease("s-closed", "k-closed", 30, 303, "repo/main/**", 100)
        .unwrap();
    assert!(matches!(
        reg.discard_undo_checkpoint("ws-seal", "cp-any", live_tok.token, 30, 303),
        Err(WorkspaceError::WorkspaceClosed(_))
    ));

    let done = reg.complete_funded_seal("ws-seal", "seal-1").unwrap();
    assert_eq!(done.phase, SealPhase::DurableSnapshot);
    assert!(done.durable_claimed);
    assert_eq!(done.root_digest, stalled.root_digest);

    // Batch F1 regressions (M18, M19):
    // M19: consecutive propose_merge calls without intervening edits do not duplicate checkpoints.
    let mut reg_f1 = WorkspaceRegistry::new("repo/f1", sample_base(), "owner:f1", default_checks());
    reg_f1.fork_workspace("ws-dup", 10, 101, 65_536).unwrap();
    reg_f1
        .workspace_mut("ws-dup")
        .unwrap()
        .branch
        .create_file("dup.txt", 0o644, b"v1")
        .unwrap();
    reg_f1.propose_merge("p-dup-1", "ws-dup").unwrap();
    assert_eq!(reg_f1.workspace("ws-dup").unwrap().checkpoints.len(), 1);
    reg_f1.propose_merge("p-dup-2", "ws-dup").unwrap();
    assert_eq!(reg_f1.workspace("ws-dup").unwrap().checkpoints.len(), 1);
    reg_f1
        .workspace_mut("ws-dup")
        .unwrap()
        .branch
        .write_at("dup.txt", 0, b"v2")
        .unwrap();
    reg_f1.propose_merge("p-dup-3", "ws-dup").unwrap();
    assert_eq!(reg_f1.workspace("ws-dup").unwrap().checkpoints.len(), 2);

    // M18: ABA target-head promotion (H0 -> H1 -> H0) still forces RevalidationRequired on p-aba-1.
    let h0 = reg_f1.target_head_digest().to_string();
    let orig_lib = reg_f1.target_files().get("src/lib.rs").unwrap().1.clone();
    reg_f1.fork_workspace("ws-aba-1", 11, 111, 65_536).unwrap();
    reg_f1.fork_workspace("ws-aba-2", 12, 112, 65_536).unwrap();
    reg_f1
        .workspace_mut("ws-aba-1")
        .unwrap()
        .branch
        .create_file("aba.txt", 0o644, b"aba")
        .unwrap();
    reg_f1.propose_merge("p-aba-1", "ws-aba-1").unwrap();
    reg_f1
        .run_checks("p-aba-1", default_checks(), false)
        .unwrap();
    reg_f1
        .workspace_mut("ws-aba-2")
        .unwrap()
        .branch
        .write_at("src/lib.rs", 0, b"pub fn temp_h1() {}\n")
        .unwrap();
    reg_f1.propose_merge("p-aba-2", "ws-aba-2").unwrap();
    reg_f1
        .run_checks("p-aba-2", default_checks(), false)
        .unwrap();
    let tok_aba = reg_f1
        .fencer_mut()
        .acquire_lease("s-aba", "k-aba", 12, 112, "repo/f1/**", 100)
        .unwrap();
    reg_f1
        .promote_proposal("p-aba-2", tok_aba.token, 12, 112, None)
        .unwrap();
    assert_ne!(reg_f1.target_head_digest(), h0);
    // Revert back to H0 via ws-aba-3:
    reg_f1.fork_workspace("ws-aba-3", 13, 113, 65_536).unwrap();
    reg_f1
        .workspace_mut("ws-aba-3")
        .unwrap()
        .branch
        .unlink("src/lib.rs")
        .unwrap();
    reg_f1
        .workspace_mut("ws-aba-3")
        .unwrap()
        .branch
        .create_file("src/lib.rs", 0o644, &orig_lib)
        .unwrap();
    reg_f1.propose_merge("p-aba-3", "ws-aba-3").unwrap();
    reg_f1
        .run_checks("p-aba-3", default_checks(), false)
        .unwrap();
    reg_f1
        .promote_proposal("p-aba-3", tok_aba.token, 12, 112, None)
        .unwrap();
    assert_eq!(reg_f1.target_head_digest(), h0);
    assert!(matches!(
        reg_f1.promote_proposal("p-aba-1", tok_aba.token, 12, 112, None),
        Err(WorkspaceError::RevalidationRequired(_))
    ));

    // Invoke Python E2E harness (`fos-qse0`)!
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
        .arg(repo_root.join("scripts/test_agt07_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_agt07_e2e.py");
    assert!(
        out.status.success(),
        "test_agt07_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
