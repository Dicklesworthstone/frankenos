//! Integration tests for `RUN.01 G3` (`fos-2bgmd`: `fos-b9yp`, `fos-owp7`, `fos-jqm8`, `fos-46tm`).
#![forbid(unsafe_code)]

use fos_sh::completion::{
    LineEditor, complete_line, load_nerve_dir, verify_completion_no_substitution,
};
use fos_sh::exec::ShellState;
use fos_sh::job_region::{
    JobBudget, JobError, JobRegion, ReversibilityClass, SIGINT_EXIT_CODE, StageSpec,
};
use fos_sh::parser::{ParseError, parse_script};
use fos_sh::run_run01_self_test;
use std::path::PathBuf;

#[test]
fn run01_nested_substitutions_and_quoted_delimiters_match_posix() {
    let mut sh = ShellState::new();
    let script = r#"printf '<%s>\n' "alpha $(printf '%s' 'b | c; d')" "" "outer $(printf '%s' "mid $(printf '%s' 'inner | ) x')")""#;
    let res = sh.eval_script(script).expect("nested subst should parse");
    assert_eq!(res.exit_code, 0);
    assert_eq!(
        res.stdout,
        "<alpha b | c; d>\n<>\n<outer mid inner | ) x>\n"
    );

    // Pipefail & [[ ... ]] & local scoping
    let ext_script = r#"
        set -o pipefail
        f() { local x=inner; [[ $x == inner ]] && echo "$x"; }
        x=outer
        f
        echo "$x"
        false | true
    "#;
    let ext = sh.eval_script(ext_script).expect("extensions should parse");
    assert_eq!(ext.stdout, "inner\nouter\n");
    assert_eq!(ext.exit_code, 1, "pipefail must propagate left-stage failure");
    assert!(ext.last_region_quiescent);

    // Negative controls: malformed quotes/substitutions fail closed
    assert!(matches!(
        parse_script("echo 'unterminated"),
        Err(ParseError::UnterminatedSingleQuote { pos: 5 })
    ));
    assert!(matches!(
        parse_script("echo $(echo 'oops)"),
        Err(ParseError::UnterminatedSingleQuote { pos: 12 })
    ));
    assert!(matches!(
        parse_script("echo \"$(printf 'ok'"),
        Err(ParseError::UnterminatedSubstitution { .. })
    ));

    // Fresh-eyes regressions:
    // 1. Unquoted leading IFS whitespace before a quoted part must NOT emit a bogus empty field.
    let mut sh2 = ShellState::new();
    let ws = sh2
        .eval_script(r#"X=" a"; printf '<%s>' $X"b""#)
        .expect("leading IFS before quote");
    assert_eq!(ws.stdout, "<ab>");

    // 2. Boolean precedence (! binds tighter than && and ||) and fail-closed integer comparisons.
    let cond = sh2
        .eval_script(
            r#"
            [[ ! a == b && c == d ]] && echo BAD_PREC
            [[ foo -eq bar ]] && echo BAD_EQ
            [[ foo -lt 1 ]] && echo BAD_LT
            [[ 2 -lt 10 && ! 5 -eq 6 ]] && echo OK_COND
            "#,
        )
        .expect("cond precedence and numeric validation");
    assert_eq!(cond.stdout, "OK_COND\n");

    // 3. Pure assignment resets $? to 0; assignment with failing CmdSubst propagates exit code.
    let asgn = sh2
        .eval_script("false; a=1; echo $?; b=$(false); echo $?")
        .expect("assignment exit status");
    assert_eq!(asgn.stdout, "0\n1\n");

    // 4. Failing stderr redirection (2>unwritable) must fail closed (exit 1), never silently succeed.
    let redir_err = sh2
        .eval_script("echo hi 2>/nonexistent-fos-sh-dir-xyz/err.log")
        .expect("redir failure");
    assert_eq!(redir_err.exit_code, 1);

    // 5. Multi-byte UTF-8 escape inside $(...) parses without splitting UTF-8 code points.
    let utf8_sub = sh2
        .eval_script("echo $(printf '%s' \\é)")
        .expect("utf8 escape inside subst");
    assert_eq!(utf8_sub.stdout, "é\n");

    // 6. Multi-byte UTF-8 after `\` and `%` in `printf` MUST NOT panic on char boundaries!
    let utf8_printf = sh2
        .eval_script(r#"printf '\é|%é'"#)
        .expect("utf8 printf escapes");
    assert_eq!(utf8_printf.exit_code, 0);
    assert_eq!(utf8_printf.stdout, "\\é|%é");

    // 7. Repeated temp env assignments (`X=1 X=2 cmd`) MUST unwind in reverse order to original X.
    let scoped = sh2
        .eval_script("X=orig; X=1 X=2 true; echo $X")
        .expect("reverse restore_vars");
    assert_eq!(scoped.stdout, "orig\n");

    // 8. `[` without closing `]` MUST fail closed with exit 2 (never silently succeed).
    let missing_bracket = sh2
        .eval_script("[ a = a")
        .expect("missing bracket eval");
    assert_eq!(missing_bracket.exit_code, 2);

    // 9. `for` with invalid identifier and overly nested `$(...)` fail closed cleanly.
    assert!(parse_script("for 123bad in a b; do echo a; done").is_err());
    let deep_subst = format!("echo {}x{}", "$(".repeat(70), ")".repeat(70));
    assert!(parse_script(&deep_subst).is_err());
}

#[test]
fn run01_pipeline_admission_failure_retires_stages_pipes_and_reservations() {
    let mut region = JobRegion::new(
        42,
        JobBudget {
            max_stages: 4,
            max_pipes: 4,
            max_memory_bytes: 200,
            cancel_cleanup_steps: 16,
        },
    );
    let plan = vec![
        StageSpec {
            name: "producer".into(),
            memory_bytes: 80,
            reversibility: ReversibilityClass::R0Read,
            warden_approved: true,
            blocked_reader: false,
            dry_run: false,
        },
        StageSpec {
            name: "filter".into(),
            memory_bytes: 80,
            reversibility: ReversibilityClass::R1Reversible,
            warden_approved: true,
            blocked_reader: false,
            dry_run: false,
        },
        StageSpec {
            name: "sink".into(),
            memory_bytes: 80, // total 240 > 200 -> fails mid-pipeline!
            reversibility: ReversibilityClass::R0Read,
            warden_approved: true,
            blocked_reader: false,
            dry_run: false,
        },
    ];
    let err = region.start_pipeline(&plan).unwrap_err();
    assert!(matches!(
        err,
        JobError::MemoryBudgetExceeded { stage: 2, .. }
    ));
    assert!(region.assert_quiescent().is_ok());
    // Re-entering a Closed JobRegion MUST be refused (no resurrection of a retired region).
    assert!(matches!(
        region.start_pipeline(&plan[..1]),
        Err(JobError::NotQuiescent { .. })
    ));
    assert_eq!(region.active_stages(), 0);
    assert_eq!(region.open_pipes(), 0);
    assert_eq!(region.active_reservations(), 0);
    assert_eq!(region.reserved_bytes(), 0);

    // R3 command without Warden approval must fail closed and drain earlier stages
    let mut warden_region = JobRegion::new(
        43,
        JobBudget {
            max_stages: 4,
            max_pipes: 4,
            max_memory_bytes: 1024,
            cancel_cleanup_steps: 16,
        },
    );
    let r3_plan = vec![
        StageSpec {
            name: "read".into(),
            memory_bytes: 64,
            reversibility: ReversibilityClass::R0Read,
            warden_approved: true,
            blocked_reader: false,
            dry_run: false,
        },
        StageSpec {
            name: "wipe-disk".into(),
            memory_bytes: 64,
            reversibility: ReversibilityClass::R3Irreversible,
            warden_approved: false,
            blocked_reader: false,
            dry_run: false,
        },
    ];
    assert!(matches!(
        warden_region.start_pipeline(&r3_plan),
        Err(JobError::WardenApprovalRequired { stage: 1, .. })
    ));
    assert!(warden_region.assert_quiescent().is_ok());
    assert!(matches!(
        warden_region.reject_disown(),
        Err(JobError::DisownForbiddenUsePersistRegion)
    ));
}

#[test]
fn run01_nerve_completion_quotes_whitespace_and_blocks_substitutions() {
    let nerve_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nerve");
    let specs = load_nerve_dir(&nerve_dir).expect("nerve/ schemas must load");
    assert!(
        specs.iter().any(|m| m.service == "Lease" && m.method == "acquire"),
        "expected Lease.acquire in nerve/ schemas"
    );

    let sub_cands = complete_line("fos lease rev", &specs, &[]);
    assert!(sub_cands.iter().any(|c| c.display == "revoke"));
    let flag_cands = complete_line("fos lease acquire --dry", &specs, &[]);
    assert!(flag_cands.iter().any(|c| c.display == "--dry-run"));

    // Completing a filename with spaces, quotes, and $(...) MUST stay 1 arg with 0 substitutions!
    let dangerous_name = "team report $(echo PWNED) 'v2'.txt";
    let cands = complete_line("printf '<%s>' team", &specs, &[dangerous_name]);
    assert_eq!(cands.len(), 1);
    let mut editor = LineEditor::new("printf '<%s>' team");
    let accepted = editor.accept_completion(&cands[0]);
    let argc = verify_completion_no_substitution(&accepted).expect("must have zero substitutions");
    assert_eq!(argc, 3, "argv must be [printf, '<%s>', <single file arg>]");

    let mut sh = ShellState::new();
    let res = sh.eval_script(&accepted).expect("quoted line must run");
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout, format!("<{dangerous_name}>"));

    // Atlas history secret redaction (including quoted values containing spaces)
    let canary = "SECRET_CANARY_RUN01_98765";
    let mut hist = LineEditor::new(&format!("API_KEY={canary} fos lease list"));
    let stored = hist.commit_history(&[canary]);
    assert!(!stored.contains(canary));
    assert!(stored.contains("API_KEY=[REDACTED]"));

    let mut quoted_hist = LineEditor::new(r#"TOKEN="multi word secret value" fos lease list"#);
    let stored_quoted = quoted_hist.commit_history(&[]);
    assert!(!stored_quoted.contains("multi"));
    assert!(!stored_quoted.contains("secret"));
    assert_eq!(stored_quoted, "TOKEN=[REDACTED] fos lease list");

    // Regression: secret assignments glued to shell separators (`;`, `&&`) and shorter-before-longer
    // extra_secrets MUST still redact completely with zero secret residue!
    let mut glued = LineEditor::new(r#"FOO=1;API_KEY=leak_one&&TOKEN="two words" echo ok"#);
    let stored_glued = glued.commit_history(&[]);
    assert!(!stored_glued.contains("leak_one"));
    assert!(!stored_glued.contains("two"));
    assert_eq!(stored_glued, "FOO=1;API_KEY=[REDACTED]&&TOKEN=[REDACTED] echo ok");
    let mut ordered = LineEditor::new("echo TOK_LONG_TAIL_99");
    let stored_ordered = ordered.commit_history(&["TOK", "TOK_LONG_TAIL_99"]);
    assert_eq!(stored_ordered, "echo [REDACTED]");

    // verify_completion_no_substitution MUST catch nested $(...) inside double quotes,
    // assignments, and redirections!
    assert!(verify_completion_no_substitution(r#"echo "$(echo PWNED)""#).is_err());
    assert!(verify_completion_no_substitution(r#"FOO="$(echo PWNED)" echo ok"#).is_err());
    assert!(verify_completion_no_substitution(r#"echo ok > "$(echo PWNED)""#).is_err());
}

#[test]
fn run01_interrupt_blocked_reader_drains_job_region_with_sigint_status() {
    let mut region = JobRegion::new(
        99,
        JobBudget {
            max_stages: 4,
            max_pipes: 4,
            max_memory_bytes: 1024,
            cancel_cleanup_steps: 32,
        },
    );
    let plan = vec![
        StageSpec {
            name: "slow_writer".into(),
            memory_bytes: 128,
            reversibility: ReversibilityClass::R0Read,
            warden_approved: true,
            blocked_reader: false,
            dry_run: false,
        },
        StageSpec {
            name: "blocked_reader".into(),
            memory_bytes: 128,
            reversibility: ReversibilityClass::R0Read,
            warden_approved: true,
            blocked_reader: true,
            dry_run: false,
        },
    ];
    region.start_pipeline(&plan).expect("pipeline should start");
    let outcome = region.finish_pipeline(true, &[0, 0], true);
    assert_eq!(outcome.exit_code, SIGINT_EXIT_CODE);
    assert_eq!(outcome.exit_code, 130);
    assert!(outcome.interrupted);
    assert!(outcome.quiescent);
    assert_eq!(outcome.stages_retired, 2);
    assert_eq!(outcome.pipes_closed, 1);
    assert_eq!(outcome.reservations_retired, 2);
    assert!(region.assert_quiescent().is_ok());
    // Re-entering a Closed JobRegion MUST be refused (no resurrection of a retired region).
    assert!(matches!(
        region.start_pipeline(&plan[..1]),
        Err(JobError::NotQuiescent { .. })
    ));

    let nerve_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nerve");
    let self_test = run_run01_self_test(Some(&nerve_dir), "CANARY_SELF_TEST_46TM");
    assert!(self_test.contains("\"all_passed\":true"));
    assert!(!self_test.contains("CANARY_SELF_TEST_46TM"));
}

#[test]
fn fos_x1v6_python_e2e_harness_passes() {
    let bin = std::env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-sh").to_string());
    let repo_root = std::env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .expect("repo root")
                .to_path_buf()
        });
    let out = std::process::Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_run01_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .arg("--nerve-dir")
        .arg(repo_root.join("nerve"))
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_run01_e2e.py");
    assert!(
        out.status.success(),
        "test_run01_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Reality Check §8 interactive REPL + standard ext4 persistence + reboot + service recovery +
    // permanently dead predecessor authority proof!
    verify_interactive_repl_ext4_and_service_demo(&bin);
}

fn verify_interactive_repl_ext4_and_service_demo(fos_sh_bin: &str) {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let img_path = PathBuf::from(format!(
        "/tmp/fos-sh-demo-{}.ext4",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&img_path);
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cleanup = Cleanup(img_path.clone());

    // Boot #1: interactive REPL with --root-image --init-root --prompt
    // Exercises ALL SIX LINES of Reality Check §8 + confined zones + real ELF64 exec!
    let mut boot1 = Command::new(fos_sh_bin)
        .args(["--root-image", img_path.to_str().unwrap(), "--init-root", "--prompt"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn boot1 fos-sh REPL");
    {
        let stdin = boot1.stdin.as_mut().expect("stdin");
        stdin
            .write_all(
                b"cat /etc/os-release\n\
                  cd /home/agent\n\
                  pwd\n\
                  echo hello > /home/agent/test.txt\n\
                  cat test.txt\n\
                  ls -l /home/agent\n\
                  fos situation\n\
                  OLD=$(fos service token example)\n\
                  echo OLD_TOKEN=$OLD\n\
                  fos service restart example\n\
                  fos service check-auth example $OLD || echo DEAD_AUTH_CONFIRMED\n\
                  fos zone create dev --image debian:stable\n\
                  fos zone create rozone --image alpine:3.20 --ro\n\
                  fos zone exec dev -- sh -c 'echo zone_hello > /home/agent/in_zone.txt'\n\
                  fos zone exec dev -- /bin/busybox ls /home/agent\n\
                  fos zone exec dev -- /bin/busybox cat /etc/os-release\n\
                  fos zone exec dev -- cat ../../etc/os-release || echo ZONE_ESCAPE_REFUSED\n\
                  fos zone exec dev -- fos service fault example || echo ZONE_HOST_CTRL_REFUSED\n\
                  fos zone exec rozone -- sh -c 'echo nope > /home/agent/pwn.txt' || echo RO_ZONE_WRITE_REFUSED\n\
                  fos situation\n\
                  exit 0\n",
            )
            .expect("write boot1 session");
    }
    let out1 = boot1.wait_with_output().expect("wait boot1");
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(
        out1.status.success(),
        "boot1 REPL failed:\nstdout:\n{stdout1}\nstderr:\n{stderr1}"
    );
    assert!(stdout1.contains("FrankenOS:/$ "), "missing REPL prompt: {stdout1}");
    assert!(stdout1.contains("NAME=\"FrankenOS\""), "missing /etc/os-release: {stdout1}");
    assert!(stdout1.contains("/home/agent\n"), "cd/pwd failed: {stdout1}");
    assert!(stdout1.contains("hello\n"), "cat test.txt failed: {stdout1}");
    assert!(stdout1.contains("fsck=valid"), "fos situation missing ext4 fsck=valid: {stdout1}");
    assert!(
        stdout1.contains("restarted=example old_region=3 new_region=4 gen=2 retired_token=svc:example:r3:g1:live active_token=svc:example:r4:g2:live"),
        "fos service restart output mismatch: {stdout1}"
    );
    assert!(
        stdout1.contains("REVOKED_AUTHORITY example svc:example:r3:g1:live")
            && stdout1.contains("DEAD_AUTH_CONFIRMED"),
        "old service authority must be dead immediately: {stdout1}"
    );
    assert!(
        stdout1.contains("created=dev image=debian:stable root=/zones/dev rights=rw region=100 gen=1 token=zone:dev:r100:g1:live"),
        "fos zone create dev mismatch: {stdout1}"
    );
    assert!(stdout1.contains("in_zone.txt\n"), "fos zone exec dev -- /bin/busybox ls failed: {stdout1}");
    assert!(stdout1.contains("ZONE=\"dev\""), "zone /etc/os-release mismatch: {stdout1}");
    assert!(stdout1.contains("ZONE_ESCAPE_REFUSED"), "zone escape must fail closed: {stdout1}\n{stderr1}");
    assert!(stdout1.contains("ZONE_HOST_CTRL_REFUSED"), "zone host control plane must fail closed: {stdout1}\n{stderr1}");
    assert!(stdout1.contains("RO_ZONE_WRITE_REFUSED"), "ro zone write must fail closed: {stdout1}\n{stderr1}");
    assert!(stdout1.contains("zones_open=2/2"), "fos situation missing zones_open=2/2: {stdout1}");

    // On Linux x86_64 hosts, also install and execute a REAL unmodified static x86_64 ELF64 binary
    // directly from `/zones/dev/bin/elf_cat` inside the persistent ext4 root image!
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let elf_path = PathBuf::from(format!("/tmp/fos-sh-elf-cat-{}.elf", std::process::id()));
        let _elf_cleanup = Cleanup(elf_path.clone());
        let elf_bytes = build_minimal_x86_64_cat_elf();
        std::fs::write(&elf_path, &elf_bytes).expect("write real static x86_64 ELF");
        let elf_cmd = format!(
            "fos zone install-elf dev /bin/elf_cat {}\n\
             fos zone exec dev -- /bin/elf_cat /etc/os-release\n\
             fos zone status dev\n",
            elf_path.display()
        );
        let mut elf_run = Command::new(fos_sh_bin)
            .args(["--root-image", img_path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn elf zone exec");
        elf_run
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(elf_cmd.as_bytes())
            .expect("write elf cmd");
        let elf_out = elf_run.wait_with_output().expect("wait elf exec");
        let elf_stdout = String::from_utf8_lossy(&elf_out.stdout);
        let elf_stderr = String::from_utf8_lossy(&elf_out.stderr);
        assert!(
            elf_out.status.success(),
            "real ELF64 exec inside zone failed:\nstdout:\n{elf_stdout}\nstderr:\n{elf_stderr}"
        );
        assert!(elf_stdout.contains("NAME=\"FrankenOS Zone\""), "ELF cat output missing: {elf_stdout}");
        assert!(elf_stdout.contains("ZONE=\"dev\""), "ELF cat did not read zone os-release: {elf_stdout}");
        assert!(elf_stdout.contains("last_exec_mode=elf_binary"), "expected elf_binary exec mode: {elf_stdout}");
    }

    // Boot #2 (simulated reboot — brand-new fos-sh process opening the SAME ext4 disk image!):
    let mut boot2 = Command::new(fos_sh_bin)
        .args(["--root-image", img_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn boot2 fos-sh");
    {
        let stdin = boot2.stdin.as_mut().expect("stdin");
        stdin
            .write_all(
                b"cat /home/agent/test.txt\n\
                  [ -f /home/agent/test.txt ] && echo FILE_SURVIVED_REBOOT\n\
                  fos zone exec dev -- /bin/busybox cat /home/agent/in_zone.txt\n\
                  ZTOK=$(fos zone token dev)\n\
                  fos zone check-auth dev $ZTOK && echo ZONE_AUTH_LIVE\n\
                  fos zone destroy dev\n\
                  fos zone check-auth dev $ZTOK || echo ZONE_AUTH_DEAD\n\
                  fos zone exec dev -- /bin/busybox ls /home/agent || echo CLOSED_ZONE_EXEC_REFUSED\n\
                  fos service check-auth example svc:example:r3:g1:live || echo GEN1_STILL_DEAD\n\
                  fos service check-auth example svc:example:r4:g2:live && echo GEN2_LIVE\n\
                  fos service fault example\n\
                  fos service check-auth example svc:example:r4:g2:live || echo GEN2_DEAD_AFTER_FAULT\n\
                  fos service restart example\n\
                  fos service check-auth example svc:example:r5:g3:live && echo GEN3_RECOVERED\n\
                  cp /home/agent/test.txt /home/agent/copy.txt\n\
                  mv /home/agent/copy.txt /etc/copied.txt\n\
                  head -n 1 /etc/copied.txt\n\
                  rm /etc/copied.txt\n\
                  fos fsck\n",
            )
            .expect("write boot2 session");
    }
    let out2 = boot2.wait_with_output().expect("wait boot2");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        out2.status.success(),
        "boot2 REPL failed:\nstdout:\n{stdout2}\nstderr:\n{stderr2}"
    );
    assert!(stdout2.contains("hello\n"), "test.txt did not survive reboot: {stdout2}");
    assert!(stdout2.contains("FILE_SURVIVED_REBOOT"), "test -f failed: {stdout2}");
    assert!(stdout2.contains("zone_hello\n"), "zone file did not survive reboot: {stdout2}");
    assert!(stdout2.contains("ZONE_AUTH_LIVE"), "zone token must survive reboot: {stdout2}");
    assert!(stdout2.contains("ZONE_AUTH_DEAD"), "destroyed zone token must be permanently revoked: {stdout2}");
    assert!(stdout2.contains("CLOSED_ZONE_EXEC_REFUSED"), "destroyed zone must refuse exec: {stdout2}");
    assert!(stdout2.contains("GEN1_STILL_DEAD"), "gen1 authority must stay dead across reboot: {stdout2}");
    assert!(stdout2.contains("GEN2_LIVE"), "gen2 authority must survive reboot: {stdout2}");
    assert!(stdout2.contains("GEN2_DEAD_AFTER_FAULT"), "gen2 authority must die on fault: {stdout2}");
    assert!(stdout2.contains("GEN3_RECOVERED"), "gen3 recovery failed: {stdout2}");
    assert!(stdout2.contains("ext4_fsck=valid"), "post-demo fos fsck failed: {stdout2}");

    // Verify real Linux `e2fsck -fn` accepts the ext4 image mutated by the interactive REPL!
    for e2fsck_path in ["/sbin/e2fsck", "/usr/sbin/e2fsck", "e2fsck"] {
        if let Ok(check) = Command::new(e2fsck_path)
            .args(["-f", "-n"])
            .arg(&img_path)
            .output()
        {
            assert!(
                check.status.success(),
                "{e2fsck_path} -fn rejected fos-sh ext4 root image:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&check.stdout),
                String::from_utf8_lossy(&check.stderr)
            );
            break;
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn build_minimal_x86_64_cat_elf() -> Vec<u8> {
    // Minimal real static Linux x86_64 ELF64 binary: openat(AT_FDCWD, argv[1], O_RDONLY),
    // read(fd, 0x402000, 128), write(1, 0x402000, n), close(fd), exit_group(0).
    let code: &[u8] = &[
        0x48, 0x8B, 0x74, 0x24, 0x10, // mov rsi, [rsp + 16] (argv[1])
        0xB8, 0x01, 0x01, 0x00, 0x00, // mov eax, 257 (SYS_openat)
        0x48, 0xC7, 0xC7, 0x9C, 0xFF, 0xFF, 0xFF, // mov rdi, -100 (AT_FDCWD)
        0x31, 0xD2, // xor edx, edx (O_RDONLY)
        0x45, 0x31, 0xD2, // xor r10d, r10d
        0x0F, 0x05, // syscall
        0x49, 0x89, 0xC4, // mov r12, rax (fd)
        0x31, 0xC0, // xor eax, eax (SYS_read)
        0x4C, 0x89, 0xE7, // mov rdi, r12
        0xBE, 0x00, 0x20, 0x40, 0x00, // mov esi, 0x402000
        0xBA, 0x80, 0x00, 0x00, 0x00, // mov edx, 128
        0x0F, 0x05, // syscall
        0x49, 0x89, 0xC5, // mov r13, rax (n)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_write)
        0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1 (stdout)
        0xBE, 0x00, 0x20, 0x40, 0x00, // mov esi, 0x402000
        0x4C, 0x89, 0xEA, // mov rdx, r13
        0x0F, 0x05, // syscall
        0xB8, 0x03, 0x00, 0x00, 0x00, // mov eax, 3 (SYS_close)
        0x4C, 0x89, 0xE7, // mov rdi, r12
        0x0F, 0x05, // syscall
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
        0x31, 0xFF, // xor edi, edi
        0x0F, 0x05, // syscall
    ];
    let mut img = vec![0u8; 0x3000];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&4u16.to_le_bytes());
    let mut ph = |idx: usize, ty: u32, fl: u32, off: u64, va: u64, fs: u64, ms: u64, al: u64| {
        let o = 64 + idx * 56;
        img[o..o + 4].copy_from_slice(&ty.to_le_bytes());
        img[o + 4..o + 8].copy_from_slice(&fl.to_le_bytes());
        img[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
        img[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
        img[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
        img[o + 32..o + 40].copy_from_slice(&fs.to_le_bytes());
        img[o + 40..o + 48].copy_from_slice(&ms.to_le_bytes());
        img[o + 48..o + 56].copy_from_slice(&al.to_le_bytes());
    };
    ph(0, 1, 4, 0x0000, 0x40_0000, 0x1000, 0x1000, 0x1000);
    ph(1, 1, 5, 0x1000, 0x40_1000, code.len() as u64, code.len() as u64, 0x1000);
    ph(2, 1, 6, 0x2000, 0x40_2000, 1, 0x1000, 0x1000);
    ph(3, 0x6474_E551, 6, 0, 0, 0, 0, 16);
    img[0x1000..0x1000 + code.len()].copy_from_slice(code);
    img
}
