//! Integration tests for `RUN.02 G3` (`fos-81ogv`: `fos-bzo5`, `fos-rlps`, `fos-rviv`, `fos-3l7v`, `fos-lhhz`).
#![forbid(unsafe_code)]

use fos_utils::sha256::sha256_hex;
use fos_utils::ssh::{ForwardRequest, SshCap, SshClientSession, SshError, SshKeyKind, SshServerKind};
use fos_utils::utils::{ALL_UTILITIES, run_utility};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_bzo5_cp_tree_preserves_symlink_identity_and_rm_quarantines_outside_branch() {
    let root = env::temp_dir().join(format!("fos-run02-bzo5-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let src = root.join("src_tree");
    let dst = root.join("dst_tree");
    let quarantine = root.join("quarantine");
    fs::create_dir_all(src.join("sub")).expect("mkdir src");
    fs::write(src.join("sub/data.txt"), "hello-fos-utils\n").expect("write data");
    symlink("sub/data.txt", src.join("link.txt")).expect("create symlink");

    // Dry-run must not create destination
    let dry = run_utility(
        "cp",
        &[
            "-RP".into(),
            "--dry-run".into(),
            "--json".into(),
            src.display().to_string(),
            dst.display().to_string(),
        ],
        None,
    );
    assert_eq!(dry.exit_code, 0);
    assert!(dry.stdout.contains("\"dry_run\":true"));
    assert!(!dst.exists(), "dry-run must not mutate filesystem");

    // Real copy preserves symlink target & contents
    let cp = run_utility(
        "cp",
        &[
            "-RP".into(),
            src.display().to_string(),
            dst.display().to_string(),
        ],
        None,
    );
    assert_eq!(cp.exit_code, 0, "cp failed: {}", cp.stderr);
    let dst_link = dst.join("link.txt");
    assert!(
        fs::symlink_metadata(&dst_link)
            .expect("meta")
            .file_type()
            .is_symlink(),
        "copied link must remain a symlink"
    );
    assert_eq!(
        fs::read_link(&dst_link).expect("read_link"),
        PathBuf::from("sub/data.txt")
    );
    assert_eq!(
        fs::read_to_string(dst.join("sub/data.txt")).expect("read copied file"),
        "hello-fos-utils\n"
    );

    // `rm` outside a workspace branch moves to quarantine instead of unlinking!
    let target_file = dst.join("sub/data.txt");
    let rm = run_utility(
        "rm",
        &[
            "--quarantine".into(),
            quarantine.display().to_string(),
            target_file.display().to_string(),
        ],
        None,
    );
    assert_eq!(rm.exit_code, 0, "rm quarantine failed: {}", rm.stderr);
    assert!(!target_file.exists());
    assert_eq!(
        fs::read_to_string(quarantine.join("data.txt")).expect("quarantined copy"),
        "hello-fos-utils\n"
    );

    // Regression: quarantining a second file with the same basename MUST NOT overwrite the first!
    let second_file = root.join("data.txt");
    fs::write(&second_file, "second-copy\n").expect("write second");
    let rm2 = run_utility(
        "rm",
        &[
            "--quarantine".into(),
            quarantine.display().to_string(),
            second_file.display().to_string(),
        ],
        None,
    );
    assert_eq!(rm2.exit_code, 0, "second quarantine failed: {}", rm2.stderr);
    assert_eq!(
        fs::read_to_string(quarantine.join("data.txt")).expect("first kept"),
        "hello-fos-utils\n"
    );
    assert_eq!(
        fs::read_to_string(quarantine.join("data.txt.1")).expect("second suffixed"),
        "second-copy\n"
    );

    // Regression: `cp -R` copying a directory into itself (including a deeply nested nonexistent
    // descendant!) and `rm` on `/`, `.`, or `..` MUST fail closed!
    let self_cp = run_utility(
        "cp",
        &[
            "-R".into(),
            src.display().to_string(),
            src.join("nested").display().to_string(),
        ],
        None,
    );
    assert_ne!(self_cp.exit_code, 0, "cp -R into itself must fail closed");
    let deep_self_cp = run_utility(
        "cp",
        &[
            "-R".into(),
            src.display().to_string(),
            src.join("a/b/c").display().to_string(),
        ],
        None,
    );
    assert_ne!(
        deep_self_cp.exit_code, 0,
        "cp -R into nonexistent descendant of itself must fail closed"
    );
    assert!(!src.join("a").exists(), "cp -R self-copy must not create partial dirs");
    for forbidden in ["/", ".", ".."] {
        let rm_bad = run_utility(
            "rm",
            &["--branch".into(), "-rf".into(), forbidden.into()],
            None,
        );
        assert_eq!(rm_bad.exit_code, 2, "rm must refuse `{forbidden}`");
    }
    let bad_mv = run_utility(
        "mv",
        &[
            "--dry-run".into(),
            root.join("does-not-exist").display().to_string(),
            root.join("dst-missing").display().to_string(),
        ],
        None,
    );
    assert_ne!(bad_mv.exit_code, 0, "mv --dry-run on missing source must fail");

    // Regression: `find -name "*.txt"` glob matching and fail-closed missing args
    let f_glob = run_utility(
        "find",
        &[src.display().to_string(), "-name".into(), "*.txt".into()],
        None,
    );
    assert_eq!(f_glob.exit_code, 0);
    assert!(f_glob.stdout.contains("data.txt") && f_glob.stdout.contains("link.txt"));
    assert_eq!(
        run_utility("find", &[src.display().to_string(), "-name".into()], None).exit_code,
        2
    );
    assert_eq!(
        run_utility(
            "find",
            &[src.display().to_string(), "-type".into(), "bogus".into()],
            None
        )
        .exit_code,
        2
    );

    // Regression: `ls` on a single regular file & multiple directories, `du` on multiple targets,
    // `cp`/`mv` into an existing directory, `rm` atomic pre-validation (no partial mutation),
    // quarantine-inside-target refusal, and `--` end-of-options with `--dry-run` filename!
    let reg_file = root.join("solo.txt");
    fs::write(&reg_file, "abcde").expect("write solo");
    let ls_file = run_utility("ls", &[reg_file.display().to_string()], None);
    assert_eq!(ls_file.exit_code, 0, "ls on regular file must succeed: {}", ls_file.stderr);
    assert_eq!(ls_file.stdout.trim(), reg_file.display().to_string());

    let dir_a = root.join("dir_a");
    let dir_b = root.join("dir_b");
    fs::create_dir_all(&dir_a).expect("mkdir dir_a");
    fs::create_dir_all(&dir_b).expect("mkdir dir_b");
    fs::write(dir_a.join("a.txt"), "123").expect("write a");
    fs::write(dir_b.join("b.txt"), "123456").expect("write b");
    let ls_multi = run_utility(
        "ls",
        &[dir_a.display().to_string(), dir_b.display().to_string()],
        None,
    );
    assert_eq!(ls_multi.exit_code, 0);
    assert!(ls_multi.stdout.contains("a.txt") && ls_multi.stdout.contains("b.txt"));

    let du_multi = run_utility(
        "du",
        &["-sb".into(), dir_a.display().to_string(), dir_b.display().to_string()],
        None,
    );
    assert_eq!(du_multi.exit_code, 0);
    assert!(du_multi.stdout.contains(&format!("3\t{}", dir_a.display())));
    assert!(du_multi.stdout.contains(&format!("6\t{}", dir_b.display())));

    // `cp file existing_dir` and `mv file existing_dir` place into existing_dir/<basename>
    let cp_into = run_utility(
        "cp",
        &[reg_file.display().to_string(), dir_a.display().to_string()],
        None,
    );
    assert_eq!(cp_into.exit_code, 0, "cp into existing dir failed: {}", cp_into.stderr);
    assert_eq!(fs::read_to_string(dir_a.join("solo.txt")).expect("copied"), "abcde");

    let mv_src = root.join("mover.txt");
    fs::write(&mv_src, "moved").expect("write mover");
    let mv_into = run_utility(
        "mv",
        &[mv_src.display().to_string(), dir_b.display().to_string()],
        None,
    );
    assert_eq!(mv_into.exit_code, 0, "mv into existing dir failed: {}", mv_into.stderr);
    assert!(!mv_src.exists());
    assert_eq!(fs::read_to_string(dir_b.join("mover.txt")).expect("moved"), "moved");

    // `rm` pre-validates all targets before mutating any earlier target
    let keep_victim = root.join("keep_victim.txt");
    fs::write(&keep_victim, "do-not-touch").expect("write victim");
    let rm_partial_unsafe = run_utility(
        "rm",
        &[
            "--quarantine".into(),
            quarantine.display().to_string(),
            keep_victim.display().to_string(),
            "/".into(),
        ],
        None,
    );
    assert_eq!(rm_partial_unsafe.exit_code, 2);
    assert!(keep_victim.exists(), "rm must not mutate earlier target when later target is unsafe");
    let rm_partial_dir = run_utility(
        "rm",
        &[
            "--branch".into(),
            keep_victim.display().to_string(),
            dir_a.display().to_string(),
        ],
        None,
    );
    assert_eq!(rm_partial_dir.exit_code, 1);
    assert!(keep_victim.exists(), "rm must not unlink earlier target when later target is a dir without -r");

    // Quarantine directory inside target directory must be refused
    let rm_self_q = run_utility(
        "rm",
        &[
            "-r".into(),
            "--quarantine".into(),
            dir_a.join("q_inside").display().to_string(),
            dir_a.display().to_string(),
        ],
        None,
    );
    assert_eq!(rm_self_q.exit_code, 2);
    assert!(dir_a.exists());

    // Regressions: `mv --dry-run` fails closed on move-into-self, dir/non-dir mismatch,
    // and missing parent; `rm` pre-validates duplicate/overlapping targets and non-dir quarantine.
    let mv_into_self = run_utility(
        "mv",
        &[
            "--dry-run".into(),
            dir_a.display().to_string(),
            dir_a.join("nested").display().to_string(),
        ],
        None,
    );
    assert_eq!(mv_into_self.exit_code, 1, "mv --dry-run dir into itself must fail closed");
    let mv_dir_over_file = run_utility(
        "mv",
        &[
            "--dry-run".into(),
            dir_a.display().to_string(),
            keep_victim.display().to_string(),
        ],
        None,
    );
    assert_eq!(
        mv_dir_over_file.exit_code, 1,
        "mv --dry-run dir over regular file must fail closed"
    );
    let mv_missing_parent = run_utility(
        "mv",
        &[
            "--dry-run".into(),
            keep_victim.display().to_string(),
            root.join("no_such_parent/target.txt").display().to_string(),
        ],
        None,
    );
    assert_eq!(
        mv_missing_parent.exit_code, 1,
        "mv --dry-run into nonexistent parent dir must fail closed"
    );
    let rm_dup = run_utility(
        "rm",
        &[
            "--branch".into(),
            keep_victim.display().to_string(),
            keep_victim.display().to_string(),
        ],
        None,
    );
    assert_eq!(rm_dup.exit_code, 1, "duplicate rm target without -f must fail atomically");
    assert!(keep_victim.exists(), "duplicate rm target must not partially unlink target");
    let rm_overlap = run_utility(
        "rm",
        &[
            "--branch".into(),
            "-r".into(),
            dir_a.display().to_string(),
            dir_a.join("a.txt").display().to_string(),
        ],
        None,
    );
    assert_eq!(rm_overlap.exit_code, 1, "overlapping parent+child rm must fail atomically");
    assert!(dir_a.join("a.txt").exists(), "overlapping rm must not mutate disk");
    let rm_bad_qdir = run_utility(
        "rm",
        &[
            "--dry-run".into(),
            "--quarantine".into(),
            keep_victim.display().to_string(),
            reg_file.display().to_string(),
        ],
        None,
    );
    assert_eq!(
        rm_bad_qdir.exit_code, 1,
        "rm --dry-run with non-directory quarantine path must fail closed"
    );
    assert!(reg_file.exists());

    // Regressions: pre_canonicalize_path with `..` under nonexistent dir, mv --dry-run edge
    // cases (non-empty dir, trailing slash, dot source), rm quarantine nested non-dir/empty,
    // hard-link self-copy preservation, and option-value preservation for `--dry-run`/`--json`.
    let cp_dotdot_self = run_utility(
        "cp",
        &[
            "--dry-run".into(),
            "-R".into(),
            dir_a.display().to_string(),
            dir_a.join("no_such/../nested").display().to_string(),
        ],
        None,
    );
    assert_eq!(
        cp_dotdot_self.exit_code, 1,
        "cp -R into nonexistent/../nested inside self must fail closed"
    );
    let rm_dotdot_q = run_utility(
        "rm",
        &[
            "--dry-run".into(),
            "-r".into(),
            "--quarantine".into(),
            dir_a.join("no_such/../q").display().to_string(),
            dir_a.display().to_string(),
        ],
        None,
    );
    assert_eq!(
        rm_dotdot_q.exit_code, 2,
        "rm --quarantine with nonexistent/../q inside target must fail closed"
    );
    let nonempty_dst_parent = root.join("mv_nonempty_parent");
    let nonempty_dst_dir = nonempty_dst_parent.join("dir_a");
    fs::create_dir_all(&nonempty_dst_dir).expect("mkdir nonempty dst");
    fs::write(nonempty_dst_dir.join("occupant.txt"), "stay").expect("write occupant");
    assert_eq!(
        run_utility(
            "mv",
            &[
                "--dry-run".into(),
                dir_a.display().to_string(),
                nonempty_dst_parent.display().to_string(),
            ],
            None,
        )
        .exit_code,
        1,
        "mv --dry-run over non-empty directory must fail closed"
    );
    assert_eq!(
        run_utility(
            "mv",
            &[
                "--dry-run".into(),
                keep_victim.display().to_string(),
                format!("{}/", root.join("no_such_dir").display()),
            ],
            None,
        )
        .exit_code,
        1,
        "mv --dry-run regular file to trailing-slash path must fail closed"
    );
    assert_eq!(
        run_utility(
            "mv",
            &[
                "--dry-run".into(),
                dir_a.join(".").display().to_string(),
                root.join("renamed_dot").display().to_string(),
            ],
            None,
        )
        .exit_code,
        1,
        "mv --dry-run with `/.` source must fail closed"
    );
    assert_eq!(
        run_utility(
            "rm",
            &[
                "--dry-run".into(),
                "--quarantine".into(),
                keep_victim.join("nested").display().to_string(),
                reg_file.display().to_string(),
            ],
            None,
        )
        .exit_code,
        1,
        "rm --dry-run with non-directory quarantine ancestor must fail closed"
    );
    assert_eq!(
        run_utility(
            "rm",
            &[
                "--dry-run".into(),
                "--quarantine".into(),
                String::new(),
                reg_file.display().to_string(),
            ],
            None,
        )
        .exit_code,
        2,
        "rm --quarantine empty path must fail closed"
    );
    let hl_orig = root.join("hl_orig.txt");
    let hl_link = root.join("hl_link.txt");
    fs::write(&hl_orig, "precious-data").expect("write hl_orig");
    assert_eq!(
        run_utility(
            "ln",
            &[hl_orig.display().to_string(), hl_link.display().to_string()],
            None,
        )
        .exit_code,
        0
    );
    assert_eq!(
        run_utility(
            "cp",
            &[hl_orig.display().to_string(), hl_link.display().to_string()],
            None,
        )
        .exit_code,
        1,
        "cp onto hard link to same inode must fail instead of truncating"
    );
    assert_eq!(
        fs::read_to_string(&hl_orig).expect("read hl_orig"),
        "precious-data"
    );
    // Regressions: `cp` rejects non-regular files (FIFO deadlock prevention) on both source and
    // destination, `cp` rejects trailing-slash non-directory destinations even in `--dry-run`,
    // and `du` deduplicates hard-linked files by `(dev, ino)` instead of double-counting.
    let cp_trailing_missing = run_utility(
        "cp",
        &[
            "--dry-run".into(),
            hl_orig.display().to_string(),
            format!("{}/", root.join("no_such_cp_dir").display()),
        ],
        None,
    );
    assert_eq!(
        cp_trailing_missing.exit_code, 1,
        "cp --dry-run regular file to nonexistent trailing-slash path must fail closed"
    );
    let cp_trailing_file = run_utility(
        "cp",
        &[
            "--dry-run".into(),
            hl_orig.display().to_string(),
            format!("{}/", keep_victim.display()),
        ],
        None,
    );
    assert_eq!(
        cp_trailing_file.exit_code, 1,
        "cp --dry-run regular file to existing-file trailing-slash path must fail closed"
    );
    let cp_link_trailing = run_utility(
        "cp",
        &[
            "-P".into(),
            "--dry-run".into(),
            src.join("link.txt").display().to_string(),
            format!("{}/", root.join("no_such_link_dir").display()),
        ],
        None,
    );
    assert_eq!(
        cp_link_trailing.exit_code, 1,
        "cp -P --dry-run symlink to nonexistent trailing-slash path must fail closed"
    );

    let fifo_path = root.join("test.fifo");
    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("invoke mkfifo");
    assert!(mkfifo_status.success(), "mkfifo must create named pipe");
    let cp_from_fifo = run_utility(
        "cp",
        &[
            fifo_path.display().to_string(),
            root.join("fifo_copy.txt").display().to_string(),
        ],
        None,
    );
    assert_eq!(
        cp_from_fifo.exit_code, 1,
        "cp from FIFO must fail closed instead of blocking forever"
    );
    let cp_to_fifo = run_utility(
        "cp",
        &[hl_orig.display().to_string(), fifo_path.display().to_string()],
        None,
    );
    assert_eq!(
        cp_to_fifo.exit_code, 1,
        "cp onto FIFO destination must fail closed instead of blocking forever"
    );

    let du_hl_dir = root.join("du_hardlinks");
    fs::create_dir_all(&du_hl_dir).expect("mkdir du_hardlinks");
    let du_a = du_hl_dir.join("a.bin");
    let du_b = du_hl_dir.join("b.bin");
    fs::write(&du_a, vec![0x5Au8; 100]).expect("write du_a");
    fs::hard_link(&du_a, &du_b).expect("hard_link du_b");
    let du_dir_out = run_utility("du", &["-sb".into(), du_hl_dir.display().to_string()], None);
    assert_eq!(du_dir_out.exit_code, 0);
    assert_eq!(
        du_dir_out.stdout.trim(),
        format!("100\t{}", du_hl_dir.display()),
        "du must deduplicate hard links inside a directory"
    );
    let du_args_out = run_utility(
        "du",
        &[
            "-sb".into(),
            du_a.display().to_string(),
            du_b.display().to_string(),
        ],
        None,
    );
    assert_eq!(du_args_out.exit_code, 0);
    assert_eq!(
        du_args_out.stdout,
        format!("100\t{}\n0\t{}\n", du_a.display(), du_b.display()),
        "du must deduplicate hard links across multiple target arguments"
    );

    let find_dir = root.join("find_val_case");
    fs::create_dir_all(&find_dir).expect("mkdir find_val_case");
    fs::write(find_dir.join("--dry-run"), "x").expect("write --dry-run file");
    let find_val = run_utility(
        "find",
        &[
            find_dir.display().to_string(),
            "-name".into(),
            "--dry-run".into(),
        ],
        None,
    );
    assert_eq!(find_val.exit_code, 0, "find -name --dry-run must not strip pattern");
    assert!(find_val.stdout.contains("--dry-run"));
    let limit_json_val = run_utility("ls", &["--limit".into(), "--json".into()], None);
    assert_eq!(limit_json_val.exit_code, 2);
    assert!(
        !limit_json_val.stdout.starts_with('{'),
        "ls --limit --json must treat --json as invalid --limit value, not enable JSON"
    );

    // `--` end-of-options allows removing a literal `--dry-run`-named file inside `--branch`
    let dash_dir = root.join("dash_case");
    fs::create_dir_all(&dash_dir).expect("mkdir dash_case");
    let dash_file = dash_dir.join("--dry-run");
    fs::write(&dash_file, "literal").expect("write dash file");
    let stat_dash = run_utility("stat", &["--".into(), dash_file.display().to_string()], None);
    assert_eq!(stat_dash.exit_code, 0);
    // Relative or dash-prefixed operand after `--` must not trigger dry-run mode
    let rm_dash = run_utility(
        "rm",
        &["--branch".into(), "--".into(), dash_file.display().to_string()],
        None,
    );
    assert_eq!(rm_dash.exit_code, 0);
    assert!(!dash_file.exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fos_rlps_extended_option_boundaries_and_sha256_vectors() {
    // NIST SHA-256 standard test vectors
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // head -n 0 boundary
    let h0 = run_utility("head", &["-n".into(), "0".into()], Some("a\nb\nc\n"));
    assert_eq!(h0.exit_code, 0);
    assert_eq!(h0.stdout, "");

    // tail -n +2 boundary and later -n N override clearing from_start
    let t2 = run_utility("tail", &["-n".into(), "+2".into()], Some("a\nb\nc\n"));
    assert_eq!(t2.exit_code, 0);
    assert_eq!(t2.stdout, "b\nc\n");
    let t_override = run_utility(
        "tail",
        &["-n".into(), "+1".into(), "-n".into(), "1".into()],
        Some("a\nb\nc\n"),
    );
    assert_eq!(t_override.exit_code, 0);
    assert_eq!(t_override.stdout, "c\n");

    // sort -n -r -u boundary
    let s = run_utility(
        "sort",
        &["-nru".into()],
        Some("10\n2\n-5\n2\n100\n"),
    );
    assert_eq!(s.exit_code, 0);
    assert_eq!(s.stdout, "100\n10\n2\n-5\n");

    // cut -d: -f1,3
    let c = run_utility(
        "cut",
        &["-d:".into(), "-f1,3".into()],
        Some("root:x:0:0\nagent:x:1000:1000\n"),
    );
    assert_eq!(c.exit_code, 0);
    assert_eq!(c.stdout, "root:0\nagent:1000\n");

    // Regression: `cut` open-ended/huge ranges (no OOM), multi-char `-d` refusal,
    // `cat -` / `sha256sum -`, `wc -lc`, `sort -n` with `+`, and `ssh --principal` missing value!
    let c_open = run_utility("cut", &["-d:".into(), "-f2-".into()], Some("a:b:c\nno_delim\n"));
    assert_eq!(c_open.exit_code, 0);
    assert_eq!(c_open.stdout, "b:c\nno_delim\n");
    let c_huge = run_utility("cut", &["-d:".into(), "-f1-999999999999".into()], Some("x:y\n"));
    assert_eq!(c_huge.exit_code, 0);
    assert_eq!(c_huge.stdout, "x:y\n");
    assert_eq!(
        run_utility("cut", &["-d::".into(), "-f1".into()], Some("a:b\n")).exit_code,
        2
    );
    let cat_dash = run_utility("cat", &["-".into()], Some("stdin-ok\n"));
    assert_eq!(cat_dash.exit_code, 0);
    assert_eq!(cat_dash.stdout, "stdin-ok\n");
    let sha_dash = run_utility("sha256sum", &["-".into()], Some("abc"));
    assert_eq!(sha_dash.exit_code, 0);
    assert!(sha_dash.stdout.starts_with("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -"));
    let wc_lc = run_utility("wc", &["-lc".into()], Some("hi\n"));
    assert_eq!(wc_lc.exit_code, 0);
    assert_eq!(wc_lc.stdout, "1 3\n");
    let sort_plus = run_utility("sort", &["-n".into()], Some("+10\n2\n-1\n"));
    assert_eq!(sort_plus.exit_code, 0);
    assert_eq!(sort_plus.stdout, "-1\n2\n+10\n");
    assert_eq!(run_utility("ssh", &["--principal".into()], None).exit_code, 2);
    // Regression: `-` stdin operand works on head/tail/uniq/cut/grep, and huge `tr` ranges fail closed!
    assert_eq!(
        run_utility("head", &["-n".into(), "1".into(), "-".into()], Some("a\nb\n")).stdout,
        "a\n"
    );
    assert_eq!(
        run_utility("tail", &["-n".into(), "1".into(), "-".into()], Some("a\nb\n")).stdout,
        "b\n"
    );
    assert_eq!(
        run_utility("uniq", &["-".into()], Some("x\nx\ny\n")).stdout,
        "x\ny\n"
    );
    assert_eq!(
        run_utility("cut", &["-d:".into(), "-f1".into(), "-".into()], Some("a:b\n")).stdout,
        "a\n"
    );
    assert_eq!(
        run_utility("grep", &["hi".into(), "-".into()], Some("no\nhi there\n")).stdout,
        "hi there\n"
    );
    assert_eq!(
        run_utility("tr", &["\0-\u{10FFFF}".into(), "x".into()], Some("abc")).exit_code,
        2
    );

    // Regression: `--` end-of-options must prevent stealing literal `--json`/`--dry-run` patterns,
    // `--limit --` must fail closed, `cat -n --json` must preserve numbering, `tr` must reject
    // reversed ranges and support `--` for literal `-`, and `grep`/`wc` handle multi-file & combined flags.
    let grep_lit_json = run_utility(
        "grep",
        &["--".into(), "--json".into()],
        Some("alpha\n--json line\nomega\n"),
    );
    assert_eq!(grep_lit_json.exit_code, 0);
    assert_eq!(grep_lit_json.stdout, "--json line\n");

    let grep_json_lit_dry = run_utility(
        "grep",
        &["--json".into(), "--".into(), "--dry-run".into()],
        Some("skip\nuse --dry-run now\n"),
    );
    assert_eq!(grep_json_lit_dry.exit_code, 0);
    assert!(grep_json_lit_dry.stdout.contains("\"ok\":true"));
    assert!(grep_json_lit_dry.stdout.contains("\"dry_run\":false"));
    assert!(grep_json_lit_dry.stdout.contains("use --dry-run now"));

    let grep_vn = run_utility("grep", &["-vn".into(), "skip".into()], Some("skip\nkeep\n"));
    assert_eq!(grep_vn.exit_code, 0);
    assert_eq!(grep_vn.stdout, "2:keep\n");

    assert_eq!(
        run_utility("grep", &["--limit".into(), "--".into(), "foo".into()], Some("foo\n")).exit_code,
        2
    );

    let cat_n_json = run_utility("cat", &["-n".into(), "--json".into()], Some("one\ntwo\n"));
    assert_eq!(cat_n_json.exit_code, 0);
    assert!(cat_n_json.stdout.contains("1\\tone") && cat_n_json.stdout.contains("2\\ttwo"));

    let tr_dash = run_utility("tr", &["-d".into(), "--".into(), "-".into()], Some("a-b-c"));
    assert_eq!(tr_dash.exit_code, 0);
    assert_eq!(tr_dash.stdout, "abc");
    assert_eq!(run_utility("tr", &["z-a".into(), "x".into()], Some("abc")).exit_code, 2);
    assert_eq!(run_utility("tr", &["-d".into(), "a".into(), "b".into()], Some("abc")).exit_code, 2);

    let root = env::temp_dir().join(format!("fos-run02-rlps-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir rlps");
    let f1 = root.join("f1.txt");
    let f2 = root.join("f2.txt");
    fs::write(&f1, "hit\nmiss\n").expect("write f1");
    fs::write(&f2, "miss\nhit\n").expect("write f2");
    let grep_multi = run_utility(
        "grep",
        &["-n".into(), "hit".into(), f1.display().to_string(), f2.display().to_string()],
        None,
    );
    assert_eq!(grep_multi.exit_code, 0);
    assert_eq!(
        grep_multi.stdout,
        format!("{}:1:hit\n{}:2:hit\n", f1.display(), f2.display())
    );
    let wc_multi = run_utility(
        "wc",
        &["-l".into(), f1.display().to_string(), f2.display().to_string()],
        None,
    );
    assert_eq!(wc_multi.exit_code, 0);
    assert_eq!(
        wc_multi.stdout,
        format!("2 {}\n2 {}\n4 total\n", f1.display(), f2.display())
    );
    // Regression: cp file onto itself MUST fail closed without truncating the file!
    let self_cp = run_utility("cp", &[f1.display().to_string(), f1.display().to_string()], None);
    assert_eq!(self_cp.exit_code, 1);
    assert_eq!(fs::read_to_string(&f1).expect("f1 preserved"), "hit\nmiss\n");
    // Regression: sha256sum - - consumes stdin only once (second - sees empty EOF)!
    let sha_dup_stdin = run_utility("sha256sum", &["-".into(), "-".into()], Some("abc"));
    assert_eq!(sha_dup_stdin.exit_code, 0);
    let sha_lines: Vec<&str> = sha_dup_stdin.stdout.lines().collect();
    assert_eq!(sha_lines.len(), 2);
    assert_ne!(sha_lines[0], sha_lines[1]);
    assert!(sha_lines[1].starts_with("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

    // Fresh-eyes regressions:
    // 1. POSIX rm must refuse trailing `.` and `..` segments (e.g. `dir/.`, `dir/./`, `dir/..`)
    //    without deleting the enclosing directory.
    let keep_dir = root.join("keep_dir");
    fs::create_dir_all(&keep_dir).expect("mkdir keep_dir");
    let keep_file = keep_dir.join("marker.txt");
    fs::write(&keep_file, "safe\n").expect("write marker");
    for bad_rm in [
        format!("{}/.", keep_dir.display()),
        format!("{}/./", keep_dir.display()),
        format!("{}/..", keep_dir.display()),
    ] {
        let rm_out = run_utility("rm", &["-rf".into(), bad_rm.clone()], None);
        assert_eq!(rm_out.exit_code, 2, "rm -rf {bad_rm} must be refused");
        assert!(keep_file.exists(), "rm -rf {bad_rm} deleted protected file");
    }

    // 2. POSIX/GNU tr: duplicate characters in SET1 take the LAST occurrence in SET2.
    let tr_dup = run_utility("tr", &["aa".into(), "xy".into()], Some("a"));
    assert_eq!(tr_dup.exit_code, 0);
    assert_eq!(tr_dup.stdout, "y");
    let tr_dup2 = run_utility("tr", &["aba".into(), "xyz".into()], Some("ab"));
    assert_eq!(tr_dup2.exit_code, 0);
    assert_eq!(tr_dup2.stdout, "zy");

    // 3. wc must succeed on binary / non-UTF-8 files (lines, ASCII-whitespace words, exact bytes).
    let bin_file = root.join("binary.dat");
    fs::write(&bin_file, b"\xff\xfe hello\nworld\x80\n").expect("write binary.dat");
    let wc_bin = run_utility("wc", &[bin_file.display().to_string()], None);
    assert_eq!(wc_bin.exit_code, 0, "wc failed on binary file: {}", wc_bin.stderr);
    assert_eq!(wc_bin.stdout, format!("2 3 16 {}\n", bin_file.display()));
    let wc_bin_c = run_utility("wc", &["-c".into(), bin_file.display().to_string()], None);
    assert_eq!(wc_bin_c.exit_code, 0);
    assert_eq!(wc_bin_c.stdout, format!("16 {}\n", bin_file.display()));

    // 4. sort -n must preserve relative order of overflowing integers instead of turning them into 0.
    let sort_big = run_utility(
        "sort",
        &["-n".into()],
        Some("99999999999999999999999999999999999999999\n1\n-99999999999999999999999999999999999999999\n-1\n0\n"),
    );
    assert_eq!(sort_big.exit_code, 0);
    assert_eq!(
        sort_big.stdout,
        "-99999999999999999999999999999999999999999\n-1\n0\n1\n99999999999999999999999999999999999999999\n"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fos_rviv_malformed_robot_request_returns_parseable_envelope_with_stderr_diagnostics() {
    for &util in ALL_UTILITIES {
        let out = run_utility(
            util,
            &["--json".into(), "--malformed-robot-request".into()],
            Some(""),
        );
        assert_eq!(out.exit_code, 2, "{util} must return exit 2 on malformed robot flag");
        assert!(
            out.stdout.starts_with('{')
                && out.stdout.contains("\"ok\":false")
                && out.stdout.contains("\"schema_version\":\"1.0\"")
                && out.stdout.contains("\"USAGE_ERROR\""),
            "{util} stdout must be parseable Appendix D failure envelope: {}",
            out.stdout
        );
        assert!(
            out.stderr.contains(util) && !out.stderr.trim().is_empty(),
            "{util} diagnostics must be confined to stderr"
        );
    }
}

#[test]
fn fos_3l7v_ssh_client_logs_into_both_servers_and_refuses_ungranted_port_forwarding() {
    let mut login_only = BTreeSet::new();
    login_only.insert(SshCap::LoginShell);
    login_only.insert(SshCap::ExecTyped);

    let ed_key = SshKeyKind::Ed25519 {
        fingerprint: "SHA256:test-ed25519".into(),
    };
    let sk_no_presence = SshKeyKind::SkEd25519 {
        fingerprint: "SHA256:test-sk".into(),
        user_presence: false,
    };

    // Password auth & sk-* without live presence fail closed
    assert_eq!(
        SshClientSession::connect(
            SshServerKind::FosSshd,
            "alice",
            &SshKeyKind::PasswordRejected,
            None,
            login_only.clone(),
            false
        )
        .unwrap_err(),
        SshError::PasswordAuthForbidden
    );
    assert_eq!(
        SshClientSession::connect(
            SshServerKind::OpenSshReference,
            "alice",
            &sk_no_presence,
            None,
            login_only.clone(),
            false
        )
        .unwrap_err(),
        SshError::PresenceRequiredForSecurityKey
    );

    // Log into BOTH reference servers without forwarding authority -> port forward refused on each!
    for server in [SshServerKind::FosSshd, SshServerKind::OpenSshReference] {
        let mut sess = SshClientSession::connect(
            server,
            "alice",
            &ed_key,
            None,
            login_only.clone(),
            true,
        )
        .expect("public-key login must succeed");
        assert_eq!(sess.open_multiplexed_channel(), Ok(2));
        let fwd_err = sess
            .request_forward(&ForwardRequest::Local {
                bind_port: 9000,
                target_host: "127.0.0.1".into(),
                target_port: 80,
            })
            .unwrap_err();
        assert_eq!(
            fwd_err,
            SshError::ForwardingCapabilityRequired { kind: "local" }
        );
        assert_eq!(sess.active_forwards, 0);
        sess.cancel_and_close();
        assert!(sess.closed);
    }

    // Regression: open_multiplexed_channel fails closed when control_master is disabled.
    let mut no_mux = SshClientSession::connect(
        SshServerKind::FosSshd,
        "alice",
        &ed_key,
        None,
        login_only.clone(),
        false,
    )
    .expect("non-multiplexed login succeeds");
    assert_eq!(
        no_mux.open_multiplexed_channel(),
        Err(SshError::InvalidRequest(
            "control_master multiplexing is disabled"
        ))
    );
    assert_eq!(no_mux.active_channels, 1);

    // Regression: empty principal, empty key fingerprint, and zero forward port fail closed!
    assert_eq!(
        SshClientSession::connect(SshServerKind::FosSshd, "", &ed_key, None, login_only.clone(), false)
            .unwrap_err(),
        SshError::InvalidRequest("empty principal")
    );
    assert_eq!(
        SshClientSession::connect(
            SshServerKind::FosSshd,
            "alice",
            &SshKeyKind::Ed25519 { fingerprint: String::new() },
            None,
            login_only,
            false,
        )
        .unwrap_err(),
        SshError::InvalidRequest("empty key fingerprint")
    );
    assert_eq!(
        run_utility("ssh", &["-L".into(), "0".into(), "--allow-forward".into()], None).exit_code,
        2
    );
}

#[test]
fn fos_utils_ssh_cli_refuses_without_claiming_connection() {
    for server in ["fos-sshd", "openssh"] {
        // Plain mode must refuse (exit 15 = unsupported) and never print `connected=`.
        let text = run_utility(
            "ssh",
            &[
                "--server".into(),
                server.into(),
                "--principal".into(),
                "alice".into(),
            ],
            None,
        );
        assert_eq!(
            text.exit_code, 15,
            "ssh ({server}) must refuse with exit 15 (unsupported)"
        );
        assert!(
            text.stdout.is_empty() && !text.stdout.contains("connected="),
            "ssh ({server}) must not print a fake connection banner: {:?}",
            text.stdout
        );
        assert!(
            text.stderr.contains("no connection was made"),
            "ssh ({server}) stderr must state that no connection was made: {:?}",
            text.stderr
        );

        // JSON robot mode must emit a parseable Appendix D refusal envelope with ok:false.
        let robot = run_utility(
            "ssh",
            &[
                "--json".into(),
                "--server".into(),
                server.into(),
                "--principal".into(),
                "alice".into(),
            ],
            None,
        );
        assert_eq!(robot.exit_code, 15);
        assert!(
            robot.stdout.starts_with('{')
                && robot.stdout.contains("\"ok\":false")
                && robot
                    .stdout
                    .contains("\"code\":\"SSH_TRANSPORT_UNAVAILABLE\"")
                && robot.stdout.contains("no connection was made")
                && !robot.stdout.contains("connected="),
            "ssh --json ({server}) must return typed refusal envelope: {:?}",
            robot.stdout
        );
        assert!(robot.stderr.contains("no connection was made"));

        // Port-forwarding flags (with or without --allow-forward) must also refuse as
        // unimplemented transport rather than claiming a login or open forward.
        let fwd = run_utility(
            "ssh",
            &[
                "--json".into(),
                "--server".into(),
                server.into(),
                "--principal".into(),
                "alice".into(),
                "-L".into(),
                "9000".into(),
                "--allow-forward".into(),
            ],
            None,
        );
        assert_eq!(fwd.exit_code, 15);
        assert!(
            fwd.stdout.contains("\"ok\":false")
                && fwd
                    .stdout
                    .contains("\"code\":\"SSH_TRANSPORT_UNAVAILABLE\"")
                && !fwd.stdout.contains("connected="),
            "ssh -L --allow-forward ({server}) must refuse without claiming a connection: {:?}",
            fwd.stdout
        );
    }

    // Usage errors still fail closed with exit 2 / USAGE_ERROR before transport refusal.
    let bad_server = run_utility(
        "ssh",
        &["--json".into(), "--server".into(), "bogus".into()],
        None,
    );
    assert_eq!(bad_server.exit_code, 2);
    assert!(
        bad_server.stdout.contains("\"ok\":false")
            && bad_server.stdout.contains("\"code\":\"USAGE_ERROR\"")
    );
}

#[test]
fn fos_utils_item2_honesty_truncation_dry_run_stat_and_stdout_write_failure() {
    use std::io::Write as _;
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;

    let root = env::temp_dir().join(format!("fos-run02-item2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir item2 root");

    // 1. Plain-mode `--limit` truncation must disclose truncation on stderr instead of cutting silently.
    let ls_dir = root.join("ls_dir");
    fs::create_dir_all(&ls_dir).expect("mkdir ls_dir");
    for name in ["a.txt", "b.txt", "c.txt"] {
        fs::write(ls_dir.join(name), format!("{name}\n")).expect("write file");
    }
    let cut_ls = run_utility(
        "ls",
        &["--limit".into(), "1".into(), ls_dir.display().to_string()],
        None,
    );
    assert_eq!(cut_ls.exit_code, 0);
    assert_eq!(cut_ls.stdout, "a.txt\n");
    assert!(
        cut_ls
            .stderr
            .contains("output truncated to 1 of 3 rows (--limit)"),
        "plain --limit must disclose truncation on stderr, got: {:?}",
        cut_ls.stderr
    );

    // Untruncated `--limit` must leave stderr empty.
    let full_ls = run_utility(
        "ls",
        &["--limit".into(), "5".into(), ls_dir.display().to_string()],
        None,
    );
    assert_eq!(full_ls.exit_code, 0);
    assert!(full_ls.stderr.is_empty());

    // Utilities that previously ignored `--limit` (`stat`, `wc`, `sha256sum`, `du`) must honor it.
    let f1 = ls_dir.join("a.txt").display().to_string();
    let f2 = ls_dir.join("b.txt").display().to_string();
    let limit_cases: &[(&str, &[&str])] = &[
        ("stat", &[f1.as_str(), f2.as_str()]),
        ("wc", &["-l", f1.as_str(), f2.as_str()]),
        ("sha256sum", &[f1.as_str(), f2.as_str()]),
        ("du", &[f1.as_str(), f2.as_str()]),
    ];
    for &(util, extra) in limit_cases {
        let mut args = vec!["--json".to_string(), "--limit".to_string(), "1".to_string()];
        args.extend(extra.iter().map(|s| (*s).to_string()));
        let r = run_utility(util, &args, None);
        assert_eq!(r.exit_code, 0, "{util} failed: {}", r.stderr);
        assert!(
            r.stdout.contains("\"truncated\":true"),
            "{util} must honor --limit and mark truncated:true: {}",
            r.stdout
        );
    }

    // 2. `mkdir --dry-run` must validate missing parent, existing path, and non-dir ancestor.
    let missing_parent_sub = root.join("no_such_parent/sub");
    let mk_bad_parent = run_utility(
        "mkdir",
        &["--dry-run".into(), missing_parent_sub.display().to_string()],
        None,
    );
    assert_eq!(
        mk_bad_parent.exit_code, 1,
        "mkdir --dry-run with missing parent must fail"
    );

    let mk_exists = run_utility(
        "mkdir",
        &["--dry-run".into(), ls_dir.display().to_string()],
        None,
    );
    assert_eq!(
        mk_exists.exit_code, 1,
        "mkdir --dry-run on existing dir without -p must fail"
    );

    let file_ancestor_sub = ls_dir.join("a.txt/sub");
    let mk_file_anc = run_utility(
        "mkdir",
        &[
            "-p".into(),
            "--dry-run".into(),
            file_ancestor_sub.display().to_string(),
        ],
        None,
    );
    assert_eq!(
        mk_file_anc.exit_code, 1,
        "mkdir -p --dry-run under regular file must fail"
    );

    let valid_new_dir = root.join("planned_dir");
    let mk_ok = run_utility(
        "mkdir",
        &["--dry-run".into(), valid_new_dir.display().to_string()],
        None,
    );
    assert_eq!(mk_ok.exit_code, 0);
    assert!(
        !valid_new_dir.exists(),
        "mkdir --dry-run must not create dir"
    );

    // 3. `ln --dry-run` must validate missing hard-link source, dir hard-link, existing dst, missing parent.
    let missing_src = root.join("does_not_exist");
    let link_dst = root.join("new_link");
    assert_eq!(
        run_utility(
            "ln",
            &[
                "--dry-run".into(),
                missing_src.display().to_string(),
                link_dst.display().to_string(),
            ],
            None,
        )
        .exit_code,
        1,
        "hard-link ln --dry-run on missing source must fail"
    );
    assert_eq!(
        run_utility(
            "ln",
            &[
                "--dry-run".into(),
                ls_dir.display().to_string(),
                link_dst.display().to_string(),
            ],
            None,
        )
        .exit_code,
        1,
        "hard-link ln --dry-run on directory must fail"
    );
    assert_eq!(
        run_utility(
            "ln",
            &["-s".into(), "--dry-run".into(), "target".into(), f1.clone(),],
            None,
        )
        .exit_code,
        1,
        "ln -s --dry-run onto existing destination must fail"
    );
    assert_eq!(
        run_utility(
            "ln",
            &[
                "-s".into(),
                "--dry-run".into(),
                "target".into(),
                missing_parent_sub.display().to_string(),
            ],
            None,
        )
        .exit_code,
        1,
        "ln -s --dry-run with missing parent must fail"
    );
    let ln_ok = run_utility(
        "ln",
        &[
            "-s".into(),
            "--dry-run".into(),
            "target".into(),
            link_dst.display().to_string(),
        ],
        None,
    );
    assert_eq!(ln_ok.exit_code, 0);
    assert!(!link_dst.exists(), "ln --dry-run must not create link");

    // 4. `stat` and `find -type f` must not misclassify Unix domain sockets as regular files.
    let sock_dir = PathBuf::from(format!("/tmp/fos-u-sock-{}", std::process::id()));
    let _ = fs::remove_dir_all(&sock_dir);
    fs::create_dir_all(&sock_dir).expect("mkdir sock_dir");
    let sock_path = sock_dir.join("s.sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind unix socket");
    let stat_sock = run_utility("stat", &[sock_path.display().to_string()], None);
    assert_eq!(stat_sock.exit_code, 0);
    assert!(
        stat_sock.stdout.contains("kind=socket") && !stat_sock.stdout.contains("kind=file"),
        "stat must classify Unix socket accurately, got: {:?}",
        stat_sock.stdout
    );
    let find_files = run_utility(
        "find",
        &[sock_dir.display().to_string(), "-type".into(), "f".into()],
        None,
    );
    assert_eq!(find_files.exit_code, 0);
    assert!(
        !find_files.stdout.contains("s.sock"),
        "find -type f must not list Unix sockets as regular files: {:?}",
        find_files.stdout
    );
    let _ = fs::remove_dir_all(&sock_dir);

    // 5. Failed stdout write/flush must exit non-zero cleanly (never silent exit 0 or panic 101).
    let bin = env!("CARGO_BIN_EXE_fos-utils");
    for payload in [b"a".as_slice(), b"a\n".as_slice()] {
        let (pipe_r, pipe_w) = std::io::pipe().expect("create pipe");
        drop(pipe_r);
        let mut child = Command::new(bin)
            .args(["tr", "a", "b"])
            .stdin(Stdio::piped())
            .stdout(Stdio::from(pipe_w))
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fos-utils with closed stdout pipe");
        child
            .stdin
            .as_mut()
            .expect("child stdin")
            .write_all(payload)
            .expect("write stdin");
        drop(child.stdin.take());
        let out = child.wait_with_output().expect("wait fos-utils");
        let err_text = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(1),
            "broken stdout pipe must exit 1 (not 0 or panic 101), stderr={err_text:?}"
        );
        assert!(
            err_text.contains("stdout write failed"),
            "expected stdout write failure diagnostic, got: {err_text:?}"
        );
    }
    if let Ok(full_dev) = fs::OpenOptions::new().write(true).open("/dev/full") {
        let mut child = Command::new(bin)
            .args(["tr", "a", "b"])
            .stdin(Stdio::piped())
            .stdout(Stdio::from(full_dev))
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fos-utils with /dev/full stdout");
        child
            .stdin
            .as_mut()
            .expect("child stdin")
            .write_all(b"a")
            .expect("write stdin");
        drop(child.stdin.take());
        let out = child.wait_with_output().expect("wait fos-utils /dev/full");
        let err_text = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(1),
            "/dev/full stdout must exit 1 (not 0 or panic 101), stderr={err_text:?}"
        );
        assert!(
            err_text.contains("stdout write failed"),
            "expected /dev/full stdout write failure diagnostic, got: {err_text:?}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fos_lhhz_python_e2e_harness_passes() {
    let bin = env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-utils").to_string());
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
        .arg(repo_root.join("scripts/test_run02_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_run02_e2e.py");
    assert!(
        out.status.success(),
        "test_run02_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn run02_ykkdu_point7_refuses_unused_dry_run_and_limit() {
    let root = env::temp_dir().join(format!("fos-run02-ykkdu-pt7-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir root");
    let f1 = root.join("alpha.txt");
    let f2 = root.join("beta.txt");
    fs::write(&f1, "line1\nline2\n").expect("write f1");
    fs::write(&f2, "other\n").expect("write f2");
    let f1_s = f1.display().to_string();
    let root_s = root.display().to_string();

    let mutators = ["cp", "mv", "rm", "mkdir", "ln"];

    // 1. Every non-mutating utility (16 of 21) refuses `--dry-run` in both plain and `--json` mode.
    let mut refused_dry_run = 0usize;
    for &util in ALL_UTILITIES {
        if mutators.contains(&util) {
            continue;
        }
        refused_dry_run += 1;
        let plain = run_utility(util, &["--dry-run".into()], Some("hello\n"));
        assert_eq!(
            plain.exit_code, 2,
            "{util} --dry-run must exit 2, got out={:?} err={:?}",
            plain.stdout, plain.stderr
        );
        assert!(
            plain.stdout.is_empty(),
            "{util} --dry-run plain stdout must be empty, got {:?}",
            plain.stdout
        );
        assert!(
            plain.stderr.contains("--dry-run") && plain.stderr.contains(util),
            "{util} --dry-run stderr must name flag and utility: {:?}",
            plain.stderr
        );

        let j = run_utility(
            util,
            &["--json".into(), "--dry-run".into()],
            Some("hello\n"),
        );
        assert_eq!(
            j.exit_code, 2,
            "{util} --json --dry-run must exit 2, got out={:?} err={:?}",
            j.stdout, j.stderr
        );
        assert!(
            j.stdout.contains("\"ok\":false") && j.stdout.contains("\"USAGE_ERROR\""),
            "{util} --json --dry-run must emit USAGE_ERROR envelope: {:?}",
            j.stdout
        );
        assert!(
            j.stderr.contains("--dry-run"),
            "{util} --json --dry-run stderr must name --dry-run: {:?}",
            j.stderr
        );
    }
    assert_eq!(refused_dry_run, 16);

    // Control: option values and `--`-escaped literals named `--dry-run` are NOT rejected.
    let literal_file = root.join("--dry-run");
    fs::write(&literal_file, "literal\n").expect("write --dry-run file");
    let find_lit = run_utility(
        "find",
        &[root_s.clone(), "-name".into(), "--dry-run".into()],
        None,
    );
    assert_eq!(find_lit.exit_code, 0, "find -name --dry-run must pass: {:?}", find_lit.stderr);
    assert!(find_lit.stdout.contains("--dry-run"));
    let grep_lit = run_utility(
        "grep",
        &["--json".into(), "--".into(), "--dry-run".into()],
        Some("keep --dry-run line\n"),
    );
    assert_eq!(grep_lit.exit_code, 0, "grep -- --dry-run must pass: {:?}", grep_lit.stderr);

    // 2. `tr` and `ssh` never use `--limit` and refuse it in both plain and `--json` mode.
    for (util, base_args) in [
        ("tr", vec!["a".to_string(), "b".to_string()]),
        (
            "ssh",
            vec![
                "--server".to_string(),
                "fos-sshd".to_string(),
                "--principal".to_string(),
                "alice".to_string(),
            ],
        ),
    ] {
        let mut plain_args = vec!["--limit".to_string(), "1".to_string()];
        plain_args.extend(base_args.iter().cloned());
        let plain = run_utility(util, &plain_args, Some("aaa\n"));
        assert_eq!(
            plain.exit_code, 2,
            "{util} --limit 1 must exit 2, got rc={} out={:?} err={:?}",
            plain.exit_code, plain.stdout, plain.stderr
        );
        assert!(plain.stdout.is_empty());
        assert!(
            plain.stderr.contains("--limit") && plain.stderr.contains(util),
            "{util} --limit 1 stderr: {:?}",
            plain.stderr
        );

        let mut json_args = vec!["--json".to_string(), "--limit".to_string(), "1".to_string()];
        json_args.extend(base_args);
        let j = run_utility(util, &json_args, Some("aaa\n"));
        assert_eq!(
            j.exit_code, 2,
            "{util} --json --limit 1 must exit 2, got rc={} out={:?} err={:?}",
            j.exit_code, j.stdout, j.stderr
        );
        assert!(
            j.stdout.contains("\"ok\":false") && j.stdout.contains("\"USAGE_ERROR\""),
            "{util} --json --limit 1 stdout: {:?}",
            j.stdout
        );
    }

    // 3. Mutating utilities ignore `--limit` in plain mode (no output rows), so plain `--limit`
    //    must fail closed with exit 2 and ZERO disk mutation, while `--json --limit 1` works.
    let cp_dst = root.join("cp_dst.txt");
    let cp_plain = run_utility(
        "cp",
        &[
            "--limit".into(),
            "1".into(),
            f1_s.clone(),
            cp_dst.display().to_string(),
        ],
        None,
    );
    assert_eq!(cp_plain.exit_code, 2, "plain cp --limit must exit 2");
    assert!(cp_plain.stderr.contains("--limit"));
    assert!(!cp_dst.exists(), "plain cp --limit must not copy file");

    let mv_dst = root.join("mv_dst.txt");
    let mv_plain = run_utility(
        "mv",
        &[
            "--limit".into(),
            "1".into(),
            f2.display().to_string(),
            mv_dst.display().to_string(),
        ],
        None,
    );
    assert_eq!(mv_plain.exit_code, 2, "plain mv --limit must exit 2");
    assert!(f2.exists() && !mv_dst.exists(), "plain mv --limit must not move file");

    let rm_plain = run_utility(
        "rm",
        &["--limit".into(), "1".into(), "--branch".into(), f2.display().to_string()],
        None,
    );
    assert_eq!(rm_plain.exit_code, 2, "plain rm --limit must exit 2");
    assert!(f2.exists(), "plain rm --limit must not unlink file");

    let mk_dir = root.join("new_dir");
    let mk_plain = run_utility(
        "mkdir",
        &["--limit".into(), "1".into(), mk_dir.display().to_string()],
        None,
    );
    assert_eq!(mk_plain.exit_code, 2, "plain mkdir --limit must exit 2");
    assert!(!mk_dir.exists(), "plain mkdir --limit must not create dir");

    let ln_dst = root.join("new_link");
    let ln_plain = run_utility(
        "ln",
        &[
            "-s".into(),
            "--limit".into(),
            "1".into(),
            f1_s.clone(),
            ln_dst.display().to_string(),
        ],
        None,
    );
    assert_eq!(ln_plain.exit_code, 2, "plain ln --limit must exit 2");
    assert!(!ln_dst.exists(), "plain ln --limit must not create symlink");

    // Mutating utilities WITH `--json --limit 1` succeed and bound rows cleanly.
    let mk_dir_a = root.join("json_dir_a");
    let mk_dir_b = root.join("json_dir_b");
    let mk_json = run_utility(
        "mkdir",
        &[
            "--json".into(),
            "--dry-run".into(),
            "--limit".into(),
            "1".into(),
            mk_dir_a.display().to_string(),
            mk_dir_b.display().to_string(),
        ],
        None,
    );
    assert_eq!(mk_json.exit_code, 0, "mkdir --json --dry-run --limit 1 failed: {:?}", mk_json.stderr);
    assert!(
        mk_json.stdout.contains("\"dry_run\":true") && mk_json.stdout.contains("\"truncated\":true"),
        "mkdir --json --dry-run --limit 1 stdout: {:?}",
        mk_json.stdout
    );
    assert!(!mk_dir_a.exists() && !mk_dir_b.exists());

    // 4. Read-only utilities that honor `--limit` still accept `--limit 1` cleanly.
    let ls_ok = run_utility("ls", &["--limit".into(), "1".into(), root_s.clone()], None);
    assert_eq!(ls_ok.exit_code, 0, "ls --limit 1 failed: {:?}", ls_ok.stderr);
    let cat_ok = run_utility("cat", &["--limit".into(), "1".into(), f1_s], None);
    assert_eq!(cat_ok.exit_code, 0, "cat --limit 1 failed: {:?}", cat_ok.stderr);

    // 5. Unknown utility with `--dry-run` still reports UNKNOWN_UTILITY (exit 2).
    let bogus = run_utility("not-a-util", &["--json".into(), "--dry-run".into()], None);
    assert_eq!(bogus.exit_code, 2);
    assert!(
        bogus.stdout.contains("\"UNKNOWN_UTILITY\""),
        "unknown utility must report UNKNOWN_UTILITY, got {:?}",
        bogus.stdout
    );

    // 6. Duplicate `--limit`, duplicate `--quarantine`, and contradictory `--branch --quarantine`
    //    must fail closed (exit 2) with zero filesystem mutation.
    let dup_limit = run_utility(
        "ls",
        &["--limit".into(), "1".into(), "--limit".into(), "2".into(), root_s.clone()],
        None,
    );
    assert_eq!(dup_limit.exit_code, 2, "duplicate --limit must exit 2");
    assert!(dup_limit.stderr.contains("duplicate --limit"));

    let qdir_a = root.join("q_a");
    let qdir_b = root.join("q_b");
    let dup_q = run_utility(
        "rm",
        &[
            "--quarantine".into(),
            qdir_a.display().to_string(),
            "--quarantine".into(),
            qdir_b.display().to_string(),
            f2.display().to_string(),
        ],
        None,
    );
    assert_eq!(dup_q.exit_code, 2, "duplicate --quarantine must exit 2");
    assert!(f2.exists(), "duplicate --quarantine must not move or delete file");

    let conflict_rm = run_utility(
        "rm",
        &[
            "--branch".into(),
            "--quarantine".into(),
            qdir_a.display().to_string(),
            f2.display().to_string(),
        ],
        None,
    );
    assert_eq!(
        conflict_rm.exit_code, 2,
        "combining --branch and --quarantine must exit 2 instead of unlinking"
    );
    assert!(
        f2.exists(),
        "combining --branch and --quarantine must leave target file intact"
    );

    let _ = fs::remove_dir_all(&root);
}
