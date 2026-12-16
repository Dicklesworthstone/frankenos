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

    // tail -n +2 boundary
    let t2 = run_utility("tail", &["-n".into(), "+2".into()], Some("a\nb\nc\n"));
    assert_eq!(t2.exit_code, 0);
    assert_eq!(t2.stdout, "b\nc\n");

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
