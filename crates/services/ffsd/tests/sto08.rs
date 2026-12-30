//! `STO.08 G2` (`fos-0uhq2`: `fos-o63d`, `fos-l0zx`, `fos-8mri`, `fos-0ro0`,
//! `fos-6lnc`, `fos-hfox`, `fos-awys`, `fos-ispp`, `fos-meb7`)
//! Format-independent overlay branch layer tests.
#![forbid(unsafe_code)]

use ffsd::branch::{
    BaseLayer, BranchError, BranchStack, DiffKind, RenameCrashStage, SealPhase, three_way_merge,
};
use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn sample_base() -> BaseLayer {
    let mut base = BaseLayer::new();
    base.add_file("shared/a.txt", 10, 0o644, b"LOWER-HARDLINK-PAYLOAD");
    base.add_hard_link("shared/b.txt", 10).unwrap();
    base.add_file("mapped/large.bin", 11, 0o644, &[0xCC; 4096]);
    base.add_file("rename/orig.txt", 12, 0o644, b"MOVE-ME-ATOMICALLY");
    base.add_file("open/file.txt", 13, 0o644, b"PREFIX-ANONYMOUS-SUFFIX");
    base.add_file("tree/common.txt", 14, 0o644, b"BASE-COMMON");
    base.add_file("tree/keep.txt", 15, 0o644, b"UNCHANGED");
    base
}

#[test]
fn fos_o63d_fos_0ro0_stable_virtual_inodes_origin_index_and_metadata_only_copyup() {
    // `fos-0ro0`: hide one lower hard link and change only metadata through another!
    let mut s = BranchStack::from_frozen_base(sample_base(), 16384);
    assert_eq!(s.stat("shared/a.txt").unwrap().nlink, 2);
    s.unlink("shared/b.txt").unwrap();
    let st = s.chmod("shared/a.txt", 0o600).unwrap();
    assert_eq!(
        st.nlink, 1,
        "hidden origin-index link MUST be excluded from visible nlink"
    );
    assert_eq!(st.mode, 0o600);
    assert!(st.metadata_only_upper);
    assert_eq!(
        s.used_upper_bytes(),
        0,
        "metadata-only copy-up must not duplicate payload bytes"
    );
    assert_eq!(
        s.read_file("shared/a.txt").unwrap(),
        b"LOWER-HARDLINK-PAYLOAD"
    );

    // `fos-o63d`: compact a copied-up hard-linked file, remount & allocate another inode!
    let mut s2 = BranchStack::from_frozen_base(sample_base(), 16384);
    let ino_a_0 = s2.stat("shared/a.txt").unwrap().v_ino;
    let ino_b_0 = s2.stat("shared/b.txt").unwrap().v_ino;
    assert_eq!(ino_a_0, ino_b_0);
    s2.write_at("shared/a.txt", 0, b"UPDATED").unwrap();
    assert!(
        s2.read_file("shared/b.txt")
            .unwrap()
            .starts_with(b"UPDATED")
    );

    let persisted = s2.compact(false).unwrap();
    let mut remounted = BranchStack::remount_from_persisted(persisted, 16384);
    let ino_a_1 = remounted.stat("shared/a.txt").unwrap().v_ino;
    let ino_b_1 = remounted.stat("shared/b.txt").unwrap().v_ino;
    assert_eq!(
        ino_a_1, ino_a_0,
        "alias A must retain identical virtual inode across compact+remount"
    );
    assert_eq!(
        ino_b_1, ino_b_0,
        "alias B must retain identical virtual inode across compact+remount"
    );
    let allocated = remounted
        .create_file("brand/new.txt", 0o644, b"FRESH")
        .unwrap();
    assert!(
        allocated > ino_a_1,
        "new inode must never reuse persisted virtual inode numbers"
    );

    // Regression: file-vs-directory path collisions must fail closed without mutating namespace,
    // and remounting a persisted image with a stale `next_v_ino` must never recycle live inodes.
    assert!(matches!(
        remounted.create_file("shared/a.txt/child", 0o644, b"NO"),
        Err(BranchError::InvalidPath(_))
    ));
    assert!(matches!(
        remounted.create_file("shared", 0o644, b"NO"),
        Err(BranchError::InvalidPath(_))
    ));
    let mut stale_img = remounted.export_persisted();
    stale_img.next_v_ino = 1;
    let mut safe_remount = BranchStack::remount_from_persisted(stale_img, 16384);
    let fresh_ino = safe_remount
        .create_file("brand/second.txt", 0o644, b"SAFE")
        .unwrap();
    assert!(fresh_ino > allocated);
}

#[test]
fn fos_l0zx_fos_6lnc_quota_copyup_refusal_and_open_unlinked_snapshot_handle() {
    // `fos-l0zx`: write 1 byte to a mapped lower file larger than remaining quota -> reject at write!
    let mut s = BranchStack::from_frozen_base(sample_base(), 1024);
    let (v_ino, map_gen_before) = s.map_file("mapped/large.bin").unwrap();
    assert_eq!(
        s.write_at("mapped/large.bin", 0, b"Z"),
        Err(BranchError::QuotaExceeded {
            required: 4096,
            available: 1024,
        })
    );
    assert_eq!(
        s.used_upper_bytes(),
        0,
        "quota refusal must stage zero upper bytes"
    );
    assert_eq!(
        s.mapping_generation(v_ino),
        map_gen_before,
        "quota refusal must not invalidate or rebind mappings"
    );

    // Control: with sufficient quota, copy-up succeeds AND bumps mapping generation atomically!
    let mut s_ok = BranchStack::from_frozen_base(sample_base(), 8192);
    let (v_ok, gen0) = s_ok.map_file("mapped/large.bin").unwrap();
    let gen1 = s_ok.write_at("mapped/large.bin", 0, b"Z").unwrap();
    assert!(gen1 > gen0);
    assert_eq!(s_ok.mapping_generation(v_ok), gen1);
    assert_eq!(s_ok.read_file("mapped/large.bin").unwrap()[0], b'Z');

    // `fos-6lnc`: unlink open file, snapshot, reuse its old name -> anonymous handle preserves bytes & offset!
    let mut s_open = BranchStack::from_frozen_base(sample_base(), 8192);
    let h = s_open.open_handle("open/file.txt").unwrap();
    assert_eq!(s_open.read_handle(h, 7).unwrap(), b"PREFIX-");
    s_open.unlink("open/file.txt").unwrap();
    let snap = s_open.snapshot("post-unlink-snap");
    assert!(!snap.files.contains_key("open/file.txt"));
    s_open
        .create_file("open/file.txt", 0o644, b"COMPLETELY-NEW-FILE")
        .unwrap();
    assert_eq!(s_open.read_handle(h, 32).unwrap(), b"ANONYMOUS-SUFFIX");
    assert_eq!(
        s_open.read_file("open/file.txt").unwrap(),
        b"COMPLETELY-NEW-FILE"
    );
    s_open.close_handle(h).unwrap();
    assert_eq!(
        s_open.read_handle(h, 1),
        Err(BranchError::HandleNotFound(h))
    );
}

#[test]
fn fos_8mri_fos_hfox_whiteout_rename_crash_and_incremental_diff_merge() {
    // `fos-8mri`: crash at BeforeJournalCommit & AfterUpperBeforeWhiteout -> atomic rollback to original pair!
    for stage in [
        RenameCrashStage::BeforeJournalCommit,
        RenameCrashStage::AfterUpperBeforeWhiteout,
    ] {
        let mut s = BranchStack::from_frozen_base(sample_base(), 8192);
        let orig_ino = s.stat("rename/orig.txt").unwrap().v_ino;
        assert!(
            !s.rename_with_whiteout_journaled("rename/orig.txt", "rename/moved.txt", Some(stage))
                .unwrap()
        );
        assert_eq!(s.stat("rename/orig.txt").unwrap().v_ino, orig_ino);
        assert_eq!(
            s.read_file("rename/orig.txt").unwrap(),
            b"MOVE-ME-ATOMICALLY"
        );
        assert!(s.read_file("rename/moved.txt").is_err());
    }
    // Crash AfterJournalCommit -> recovers complete new binding + hidden whiteout source with same v_ino!
    let mut s_post = BranchStack::from_frozen_base(sample_base(), 8192);
    let orig_ino = s_post.stat("rename/orig.txt").unwrap().v_ino;
    assert!(
        s_post
            .rename_with_whiteout_journaled(
                "rename/orig.txt",
                "rename/moved.txt",
                Some(RenameCrashStage::AfterJournalCommit)
            )
            .unwrap()
    );
    assert!(s_post.read_file("rename/orig.txt").is_err());
    assert_eq!(s_post.stat("rename/moved.txt").unwrap().v_ino, orig_ino);
    assert_eq!(
        s_post.read_file("rename/moved.txt").unwrap(),
        b"MOVE-ME-ATOMICALLY"
    );
    // Regression: post-rename mapping_gen in memory MUST match persisted/remounted value!
    let post_gen = s_post.stat("rename/moved.txt").unwrap().mapping_gen;
    let remount_post = BranchStack::remount_from_persisted(s_post.export_persisted(), 8192);
    assert_eq!(
        remount_post.stat("rename/moved.txt").unwrap().mapping_gen,
        post_gen
    );

    // Regression: chmod on one hard link MUST surface sibling link in incremental_diff / three_way_merge!
    let mut left_hl = BranchStack::from_frozen_base(sample_base(), 8192);
    let right_hl = BranchStack::from_frozen_base(sample_base(), 8192);
    left_hl.chmod("shared/a.txt", 0o600).unwrap();
    let merged_hl = three_way_merge(&left_hl, &right_hl);
    assert_eq!(merged_hl.merged_files["shared/a.txt"].0, 0o600);
    assert_eq!(merged_hl.merged_files["shared/b.txt"].0, 0o600);
    assert_eq!(left_hl.used_upper_bytes(), 0);

    // Regression: POSIX rename between hard links to the SAME inode is a no-op keeping both links!
    let mut same_hl = BranchStack::from_frozen_base(sample_base(), 8192);
    assert!(
        same_hl
            .rename_with_whiteout_journaled("shared/a.txt", "shared/b.txt", None)
            .unwrap()
    );
    assert_eq!(same_hl.stat("shared/a.txt").unwrap().nlink, 2);
    assert_eq!(same_hl.stat("shared/b.txt").unwrap().nlink, 2);
    assert_eq!(
        same_hl.read_file("shared/a.txt").unwrap(),
        b"LOWER-HARDLINK-PAYLOAD"
    );
    assert_eq!(same_hl.used_upper_bytes(), 0);

    // Regression: renaming a metadata-only copied-up file over another base file MUST report Modified, not MetadataOnly!
    let mut meta_over = BranchStack::from_frozen_base(sample_base(), 8192);
    meta_over.chmod("shared/a.txt", 0o600).unwrap();
    assert!(
        meta_over
            .rename_with_whiteout_journaled("shared/a.txt", "rename/orig.txt", None)
            .unwrap()
    );
    assert_eq!(
        meta_over.read_file("rename/orig.txt").unwrap(),
        b"LOWER-HARDLINK-PAYLOAD"
    );
    let diff_over = meta_over.incremental_diff();
    assert_eq!(
        diff_over
            .iter()
            .find(|e| e.path == "rename/orig.txt")
            .map(|e| &e.kind),
        Some(&DiffKind::Modified)
    );
    assert_eq!(
        diff_over
            .iter()
            .find(|e| e.path == "shared/b.txt")
            .map(|e| &e.kind),
        Some(&DiffKind::MetadataOnly)
    );

    // Regression: renaming a file onto an existing directory prefix or beneath an existing file
    // must fail closed without altering source or namespace.
    assert!(matches!(
        meta_over.rename_with_whiteout_journaled("rename/orig.txt", "shared", None),
        Err(BranchError::InvalidPath(_))
    ));
    assert!(matches!(
        meta_over.rename_with_whiteout_journaled("rename/orig.txt", "shared/b.txt/sub", None),
        Err(BranchError::InvalidPath(_))
    ));
    assert_eq!(
        meta_over.read_file("rename/orig.txt").unwrap(),
        b"LOWER-HARDLINK-PAYLOAD"
    );

    // `fos-hfox`: disjoint edits on opposite branches + conflict on one path verified against independent full walk!
    let base = sample_base();
    let mut left = BranchStack::from_frozen_base(base.clone(), 8192);
    let mut right = BranchStack::from_frozen_base(base.clone(), 8192);
    left.create_file("sub_a/file1.txt", 0o644, b"LEFT-1")
        .unwrap();
    left.write_at("tree/common.txt", 0, b"LEFT-CONFLICT")
        .unwrap();
    right
        .create_file("sub_b/file2.txt", 0o644, b"RIGHT-2")
        .unwrap();
    right
        .write_at("tree/common.txt", 0, b"RIGHT-CONFLICT")
        .unwrap();

    let res = three_way_merge(&left, &right);
    assert_eq!(res.clean_left_paths, vec!["sub_a/file1.txt"]);
    assert_eq!(res.clean_right_paths, vec!["sub_b/file2.txt"]);
    assert_eq!(res.conflicts.len(), 1);
    assert_eq!(res.conflicts[0].path, "tree/common.txt");

    // Independent full-tree walk oracle over all paths in base ∪ left ∪ right:
    let b_map: BTreeMap<String, Vec<u8>> = base
        .links
        .iter()
        .map(|(p, l)| (p.clone(), base.inodes[l].data.clone()))
        .collect();
    let l_map: BTreeMap<String, Vec<u8>> = left
        .visible_namespace()
        .into_iter()
        .map(|(p, (_, _, d))| (p, d))
        .collect();
    let r_map: BTreeMap<String, Vec<u8>> = right
        .visible_namespace()
        .into_iter()
        .map(|(p, (_, _, d))| (p, d))
        .collect();
    let mut oracle_conflicts = Vec::new();
    for p in b_map.keys().chain(l_map.keys()).chain(r_map.keys()) {
        let bv = b_map.get(p);
        let lv = l_map.get(p);
        let rv = r_map.get(p);
        if lv != bv && rv != bv && lv != rv && !oracle_conflicts.contains(p) {
            oracle_conflicts.push(p.clone());
        }
    }
    oracle_conflicts.sort();
    let got_conflicts: Vec<String> = res.conflicts.iter().map(|c| c.path.clone()).collect();
    assert_eq!(got_conflicts, oracle_conflicts);

    // Batch F1 regressions (H10, M17):
    // H10: unlinking an open upper file must keep its quota charged until the final handle closes.
    let mut q_stack = BranchStack::from_frozen_base(BaseLayer::new(), 1024);
    q_stack
        .create_file("q.bin", 0o644, &[0xAA; 1024])
        .expect("fill 1024 quota");
    let h1 = q_stack.open_handle("q.bin").expect("open h1");
    let h2 = q_stack.open_handle("q.bin").expect("open h2");
    q_stack.unlink("q.bin").expect("unlink open q.bin");
    assert_eq!(q_stack.used_upper_bytes(), 1024);
    assert!(matches!(
        q_stack.create_file("over.bin", 0o644, &[0xBB; 1]),
        Err(BranchError::QuotaExceeded { .. })
    ));
    assert_eq!(q_stack.read_handle(h1, 1024).unwrap().len(), 1024);
    assert_eq!(q_stack.read_handle(h2, 1024).unwrap().len(), 1024);
    q_stack.close_handle(h1).expect("close h1");
    assert_eq!(q_stack.used_upper_bytes(), 1024);
    q_stack.close_handle(h2).expect("close h2");
    assert_eq!(q_stack.used_upper_bytes(), 0);
    q_stack
        .create_file("fresh.bin", 0o644, &[0xCC; 1024])
        .expect("reclaimed quota allows fresh 1024-byte file");

    // M17: three_way_merge prunes file/dir collisions from clean_left/clean_right and sorts conflicts.
    let base_c = BaseLayer::new();
    let mut left_c = BranchStack::from_frozen_base(base_c.clone(), 4096);
    let mut right_c = BranchStack::from_frozen_base(base_c, 4096);
    left_c.create_file("pkg/mod.rs", 0o644, b"L").unwrap();
    left_c.create_file("z.txt", 0o644, b"ZL").unwrap();
    right_c.create_file("pkg", 0o644, b"R").unwrap();
    right_c.create_file("z.txt", 0o644, b"ZR").unwrap();
    let res_c = three_way_merge(&left_c, &right_c);
    assert!(!res_c.clean_left_paths.contains(&"pkg/mod.rs".to_string()));
    assert!(!res_c.clean_right_paths.contains(&"pkg".to_string()));
    let c_paths: Vec<&str> = res_c.conflicts.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(c_paths, vec!["pkg", "pkg/mod.rs", "z.txt"]);
}

#[test]
fn fos_awys_fos_ispp_funded_seal_handoff_compaction_crash_and_e2e_harness() {
    // `fos-awys`: close writer region & drop seal reply -> recover exact root by seal_id, 0 duplicate pub, 0 writer work!
    let mut s = BranchStack::from_frozen_base(sample_base(), 8192);
    s.create_file("deliver/artifact.bin", 0o644, b"READY")
        .unwrap();
    assert!(matches!(
        s.freeze_and_seal("seal-underfunded", 4, false),
        Err(BranchError::InsufficientSealBudget { .. })
    ));
    assert!(matches!(
        s.freeze_and_seal("", 64, false),
        Err(BranchError::SealNotFound(_))
    ));
    assert!(
        !s.is_frozen(),
        "empty seal_id refusal must not freeze branch"
    );
    let lost_reply = s.freeze_and_seal("seal-funded-9", 64, true).unwrap();
    assert!(lost_reply.is_none());
    assert!(s.is_frozen());
    assert_eq!(s.writer_region_live_work(), 0);
    assert!(matches!(
        s.create_file("deliver/late.bin", 0o644, b"NO"),
        Err(BranchError::BranchFrozen(_))
    ));
    let recovered = s.recover_seal_by_id("seal-funded-9").unwrap();
    let retried = s
        .freeze_and_seal("seal-funded-9", 64, false)
        .unwrap()
        .unwrap();
    assert_eq!(recovered.phase, SealPhase::DurableSnapshot);
    assert_eq!(recovered.root_digest, retried.root_digest);
    assert_eq!(retried.publication_count, 1);

    // `fos-ispp`: interrupt compaction after preparing new layers -> recover Witness-selected stack & all snapshot digests!
    let mut s_cmp = BranchStack::from_frozen_base(sample_base(), 16384);
    s_cmp.create_file("s/one.txt", 0o644, b"ONE").unwrap();
    let sn1 = s_cmp.snapshot("snap-one");
    s_cmp.create_file("s/two.txt", 0o644, b"TWO").unwrap();
    let sn2 = s_cmp.snapshot("snap-two");
    let rec_stack = s_cmp.compact(true).unwrap();
    assert_eq!(s_cmp.staged_compaction_layers(), 0);
    assert_eq!(s_cmp.verify_all_snapshots().unwrap(), 2);
    assert_eq!(rec_stack.snapshots[0].root_digest, sn1.root_digest);
    assert_eq!(rec_stack.snapshots[1].root_digest, sn2.root_digest);

    // Batch N31 (F3/F4):
    // (a) Interrupted compaction MUST preserve uncommitted-to-snapshot upper mutations,
    //     frozen/sealed state, and seal records (never unfreezing or wiping live state).
    s_cmp
        .create_file("s/post_snap.txt", 0o644, b"POST")
        .unwrap();
    let _ = s_cmp.compact(true).unwrap();
    assert_eq!(s_cmp.read_file("s/post_snap.txt").unwrap(), b"POST");
    let _ = s.compact(true).unwrap();
    assert!(
        s.is_frozen(),
        "compact(true) must never unfreeze a frozen branch"
    );
    assert_eq!(
        s.recover_seal_by_id("seal-funded-9").unwrap().root_digest,
        recovered.root_digest
    );
    assert!(matches!(
        s.create_file("deliver/after_compact.bin", 0o644, b"NO"),
        Err(BranchError::BranchFrozen(_))
    ));

    // (b) Length-prefixed namespace digests prevent delimiter-injection second preimages.
    let mut b1 = BaseLayer::new();
    b1.add_file("a", 1, 0o644, b"1");
    b1.add_file("b", 2, 0o644, b"2");
    let fake_path = format!("a|420|{}\nb", depotd::blake3_hex(b"1"));
    let mut b2 = BaseLayer::new();
    b2.add_file(&fake_path, 1, 0o644, b"2");
    assert_ne!(
        b1.digest(),
        b2.digest(),
        "length-prefixed BaseLayer::digest must resist delimiter-injection collisions"
    );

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
        .arg(repo_root.join("scripts/test_sto08_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sto08_e2e.py");
    assert!(
        out.status.success(),
        "test_sto08_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
