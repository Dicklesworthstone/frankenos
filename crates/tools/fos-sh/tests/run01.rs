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
    assert_eq!(
        ext.exit_code, 1,
        "pipefail must propagate left-stage failure"
    );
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
    let missing_bracket = sh2.eval_script("[ a = a").expect("missing bracket eval");
    assert_eq!(missing_bracket.exit_code, 2);

    // 9. `for` with invalid identifier and overly nested `$(...)` fail closed cleanly.
    assert!(parse_script("for 123bad in a b; do echo a; done").is_err());
    let deep_subst = format!("echo {}x{}", "$(".repeat(70), ")".repeat(70));
    assert!(parse_script(&deep_subst).is_err());

    // 10. `2>>` appends stderr across commands; malformed `2>&1foo` fails parse instead of spawning `&`.
    let err_append = sh2
        .eval_script(
            "cat /no-such-a 2>>/tmp/err_append.log; cat /no-such-b 2>>/tmp/err_append.log; cat /tmp/err_append.log",
        )
        .expect("2>> stderr append");
    assert_eq!(err_append.exit_code, 0);
    assert!(
        err_append.stdout.contains("/no-such-a") && err_append.stdout.contains("/no-such-b"),
        "2>> must preserve both stderr lines: {:?}",
        err_append.stdout
    );
    assert!(parse_script("echo hi 2>&1foo").is_err());

    // 11. Braced special parameters `${?}`, `${#}`, `${1}`, `${@}` expand like `$?`, `$#`, `$1`, `$@`,
    // while empty `${}` and invalid `${bad name}` fail closed at parse time.
    let braced = sh2
        .eval_script("f() { false; echo \"${?}:${#}:${1}:${@}\"; }; f alpha beta")
        .expect("braced special params");
    assert_eq!(braced.stdout, "1:2:alpha:alpha beta\n");
    assert!(parse_script("echo ${}").is_err());
    assert!(parse_script("echo ${bad name}").is_err());

    // 12. Batch N30 (SH6): malformed `2>&` followed by multi-byte UTF-8 fails cleanly (no panic).
    assert!(parse_script("echo hi 2>&ééééé").is_err());

    // 13. Wave F15d: POSIX `test`/`[` & typed `[[ ... ]]` semantics, bounded negation,
    //     redirect ordering (`2>&1 >/dev/null`), `set -e` in loops, top-level `return`,
    //     `exit` wrapping, `$(...)` job counter non-doubling, and history redaction.
    let cond_fix = sh2
        .eval_script(
            r#"
            [ "!" = "admin" ] && echo BAD_BANG
            [ -z "||" ] && echo BAD_OR
            V="||"; [[ "$V" == "||" ]] && echo OK_OR_VAL
            [[ "!" == "admin" ]] && echo BAD_DB_BANG
            [[ -z "&&" ]] && echo BAD_DB_AND
            "#,
        )
        .expect("posix test and typed double-bracket");
    assert_eq!(cond_fix.stdout, "OK_OR_VAL\n");
    let deep_bang_test = format!("[ {}a ]", "! ".repeat(100));
    assert_eq!(
        sh2.eval_script(&deep_bang_test)
            .expect("deep bang test")
            .exit_code,
        2
    );
    let deep_bang_db = format!("[[ {}a ]]", "! ".repeat(100));
    assert!(parse_script(&deep_bang_db).is_err());

    // `2>&1 >/dev/null` sends stderr to stdout and discards stdout (POSIX left-to-right).
    let redir_ord = sh2
        .eval_script("cat /no-such-fos-sh-redir-ord 2>&1 >/dev/null")
        .expect("redir order");
    assert!(
        redir_ord.stdout.contains("/no-such-fos-sh-redir-ord"),
        "expected stderr captured on stdout, got stdout={:?} stderr={:?}",
        redir_ord.stdout,
        redir_ord.stderr
    );
    assert!(redir_ord.stderr.is_empty());

    // `set -e` aborts `for`/`while` loops; top-level `return` returns 2 without wedging REPL.
    let mut sh_loop = ShellState::new();
    let loop_e = sh_loop
        .eval_script("set -e; for x in a b c; do echo $x; false; done; echo AFTER")
        .expect("set -e in for");
    assert_eq!(loop_e.stdout, "a\n");
    assert_ne!(loop_e.exit_code, 0);
    let mut sh_ret = ShellState::new();
    let top_ret = sh_ret.eval_script("return 5").expect("top-level return");
    assert_eq!(top_ret.exit_code, 2);
    let after_ret = sh_ret.eval_script("echo ALIVE").expect("post-return eval");
    assert_eq!(after_ret.exit_code, 0);
    assert_eq!(after_ret.stdout, "ALIVE\n");

    // `exit -1` wraps mod 256 to 255; non-numeric `exit bogus` exits 2.
    let mut sh_exit1 = ShellState::new();
    assert_eq!(
        sh_exit1.eval_script("exit -1").expect("exit -1").exit_code,
        255
    );
    let mut sh_exit2 = ShellState::new();
    assert_eq!(
        sh_exit2
            .eval_script("exit bogus")
            .expect("exit bogus")
            .exit_code,
        2
    );

    // 70 consecutive `$(...)` substitutions do NOT exponentially double `job_regions_closed`.
    let mut sh_subst = ShellState::new();
    let many_subst = "x=$(echo a); ".repeat(70) + "echo $x";
    let many_res = sh_subst.eval_script(&many_subst).expect("70 cmd substs");
    assert_eq!(many_res.exit_code, 0);
    assert_eq!(many_res.stdout, "a\n");
    assert!(many_res.job_regions_closed < 1000);

    // History redaction catches prefix keywords, leading redirs, `$(...)`, `sh -c`, and split Basic auth.
    use fos_sh::completion::redact_history_entry;
    for (raw, leaked) in [
        (
            "if fos secret unlock TopSecretPass; then echo ok; fi",
            "TopSecretPass",
        ),
        (">log fos secret unlock TopSecretPass2", "TopSecretPass2"),
        ("echo $(fos secret unlock TopSecretPass3)", "TopSecretPass3"),
        ("sh -c 'fos secret unlock TopSecretPass4'", "TopSecretPass4"),
        ("curl -H Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ] {
        let scrubbed = redact_history_entry(raw, &[]);
        assert!(
            !scrubbed.contains(leaked),
            "history redaction leaked `{leaked}` from `{raw}` -> `{scrubbed}`"
        );
    }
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

    // Batch N30 (SH7): re-entering an already-populated Open JobRegion MUST fail closed
    // instead of duplicating stage/pipe IDs or bypassing `max_stages`.
    let mut active_region = JobRegion::new(
        44,
        JobBudget {
            max_stages: 2,
            max_pipes: 2,
            max_memory_bytes: 1024,
            cancel_cleanup_steps: 16,
        },
    );
    active_region
        .start_pipeline(&plan[..2])
        .expect("initial pipeline start");
    assert!(matches!(
        active_region.start_pipeline(&plan[..1]),
        Err(JobError::NotQuiescent {
            active_stages: 2,
            open_pipes: 1,
            ..
        })
    ));
    active_region.cancel_and_drain();
    assert!(active_region.assert_quiescent().is_ok());
}

#[test]
fn run01_nerve_completion_quotes_whitespace_and_blocks_substitutions() {
    let nerve_dir = std::env::var("FOS_REPO_ROOT")
        .map(|r| PathBuf::from(r).join("nerve"))
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nerve"));
    let specs = load_nerve_dir(&nerve_dir).expect("nerve/ schemas must load");
    assert!(
        specs
            .iter()
            .any(|m| m.service == "Lease" && m.method == "acquire"),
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
    assert_eq!(
        stored_glued,
        "FOO=1;API_KEY=[REDACTED]&&TOKEN=[REDACTED] echo ok"
    );
    let mut ordered = LineEditor::new("echo TOK_LONG_TAIL_99");
    let stored_ordered = ordered.commit_history(&["TOK", "TOK_LONG_TAIL_99"]);
    assert_eq!(stored_ordered, "echo [REDACTED]");

    // Batch N8 regression: space-separated secret CLI flags (--token, --password, --api-key,
    // --session-mac, Bearer) MUST be redacted while non-secret TTL flags (--key-ttl) stay visible!
    let mut cli_flags = LineEditor::new(
        r#"fos lease revoke --approval-token s3cr3t_tok --session-mac deadbeef --key-ttl 30m; curl -H Bearer jwt_val_99"#,
    );
    let stored_flags = cli_flags.commit_history(&[]);
    assert!(!stored_flags.contains("s3cr3t_tok"));
    assert!(!stored_flags.contains("deadbeef"));
    assert!(!stored_flags.contains("jwt_val_99"));
    assert!(stored_flags.contains("--approval-token [REDACTED]"));
    assert!(stored_flags.contains("--session-mac [REDACTED]"));
    assert!(stored_flags.contains("--key-ttl 30m"));
    assert!(stored_flags.contains("Bearer [REDACTED]"));

    // Unquoted backslash-escaped whitespace in secrets MUST NOT split and leak tail bytes!
    let mut esc_hist = LineEditor::new(
        r#"API_KEY=part1\ leak_tail fos lease revoke --approval-token tok1\ tok_tail"#,
    );
    let stored_esc = esc_hist.commit_history(&[]);
    assert!(!stored_esc.contains("part1"));
    assert!(!stored_esc.contains("leak_tail"));
    assert!(!stored_esc.contains("tok1"));
    assert!(!stored_esc.contains("tok_tail"));
    assert!(stored_esc.contains("API_KEY=[REDACTED]"));
    assert!(stored_esc.contains("--approval-token [REDACTED]"));

    // verify_completion_no_substitution MUST catch nested $(...) inside double quotes,
    // assignments, and redirections!
    assert!(verify_completion_no_substitution(r#"echo "$(echo PWNED)""#).is_err());

    // Batch N30 (SH4): positional `fos secret`/`fos crash` credentials, `PASSPHRASE=`,
    // `--passphrase`, and quoted `Authorization: Bearer`/`Basic` headers MUST be redacted!
    let mut pos_hist = LineEditor::new(
        "fos secret unlock my_vault_pw --actor op; fos secret add db_prod s3cr3t_val; fos secret rotate db_prod r0t_val; fos crash unlock-vault vkey_123; fos crash seal-core cr-1 vkey_456; PASSPHRASE=pw_env curl -H \"Authorization: Bearer jwt_q99\" -H 'Authorization: Basic dXNlcjpwYXNz' --passphrase cli_pw",
    );
    let stored_pos = pos_hist.commit_history(&[]);
    for leaked in [
        "my_vault_pw",
        "s3cr3t_val",
        "r0t_val",
        "vkey_123",
        "vkey_456",
        "pw_env",
        "jwt_q99",
        "dXNlcjpwYXNz",
        "cli_pw",
    ] {
        assert!(
            !stored_pos.contains(leaked),
            "secret `{leaked}` leaked into history: {stored_pos}"
        );
    }
    assert!(stored_pos.contains("fos secret add db_prod [REDACTED]"));
    assert!(stored_pos.contains("fos secret rotate db_prod [REDACTED]"));
    assert!(stored_pos.contains("fos crash seal-core cr-1 [REDACTED]"));
    assert!(stored_pos.contains("PASSPHRASE=[REDACTED]"));
    assert!(stored_pos.contains("--passphrase [REDACTED]"));
    // A secret that comes through a pipe (fos-zckc7.21).
    let mut piped = LineEditor::new(
        "echo pw_piped more | fos secret unlock; printf '%s' v_piped | cat | fos secret rotate db --expected-version 3; echo t_piped | fos service check-auth web; echo shown | wc -c; echo also || fos secret unlock",
    );
    assert_eq!(
        piped.commit_history(&[]),
        "echo [REDACTED] | fos secret unlock; printf [REDACTED] | cat | fos secret rotate db --expected-version 3; echo [REDACTED] | fos service check-auth web; echo shown | wc -c; echo also || fos secret unlock"
    );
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

    let nerve_dir = std::env::var("FOS_REPO_ROOT")
        .map(|r| PathBuf::from(r).join("nerve"))
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nerve"));
    let self_test = run_run01_self_test(Some(&nerve_dir), "CANARY_SELF_TEST_46TM");
    assert!(self_test.contains("\"all_passed\":true"));
    assert!(!self_test.contains("CANARY_SELF_TEST_46TM"));
}

#[test]
fn fos_x1v6_python_e2e_harness_passes() {
    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-sh").to_string());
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

    // Live multi-process `fos-sh --ffsd-self-test --ffsd <ffsd>`: exercises real spawned
    // `ffsd serve` ext4 daemon, cross-shell STO.07 watches, STO.14 path-lease writer fencing,
    // confined zone jail enforcement, reboot persistence, and `e2fsck -fn`!
    let ffsd_manifest = repo_root.join("crates/services/ffsd/Cargo.toml");
    if ffsd_manifest.is_file() {
        let ffsd_bin = if let Some(explicit) = std::env::var_os("FOS_FFSD_BIN") {
            PathBuf::from(explicit)
        } else {
            let target_dir = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| repo_root.join("crates/services/ffsd/target"));
            let ffsd_bin = target_dir.join("debug/ffsd");
            let build = std::process::Command::new("cargo")
                .args(["build", "--manifest-path"])
                .arg(&ffsd_manifest)
                .args(["--locked", "--offline", "-j", "1"])
                .env("CARGO_TARGET_DIR", &target_dir)
                .current_dir(&repo_root)
                .output()
                .expect("build ffsd for --ffsd-self-test");
            assert!(
                build.status.success(),
                "cargo build ffsd failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&build.stdout),
                String::from_utf8_lossy(&build.stderr)
            );
            ffsd_bin
        };
        let ffsd_out = std::process::Command::new(&bin)
            .args(["--ffsd-self-test", "--ffsd"])
            .arg(&ffsd_bin)
            .current_dir(&repo_root)
            .output()
            .expect("invoke fos-sh --ffsd-self-test");
        let ffsd_stdout = String::from_utf8_lossy(&ffsd_out.stdout);
        let ffsd_stderr = String::from_utf8_lossy(&ffsd_out.stderr);
        assert!(
            ffsd_out.status.success() && ffsd_stdout.contains("\"all_passed\":true"),
            "fos-sh --ffsd-self-test failed (rc={:?}):\nstdout:\n{ffsd_stdout}\nstderr:\n{ffsd_stderr}",
            ffsd_out.status.code()
        );
    }
}

fn verify_interactive_repl_ext4_and_service_demo(fos_sh_bin: &str) {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let img_path = PathBuf::from(format!("/tmp/fos-sh-demo-{}.ext4", std::process::id()));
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
        .args([
            "--root-image",
            img_path.to_str().unwrap(),
            "--init-root",
            "--prompt",
        ])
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
                  echo $OLD | fos service check-auth example || echo DEAD_AUTH_CONFIRMED\n\
                  fos zone create dev --image debian:stable || echo IMAGE_WITHOUT_PLANE_REFUSED\n\
                  fos zone create dev\n\
                  fos zone create rozone --ro\n\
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
    assert!(
        stdout1.contains("FrankenOS:/$ "),
        "missing REPL prompt: {stdout1}"
    );
    assert!(
        stdout1.contains("NAME=\"FrankenOS\""),
        "missing /etc/os-release: {stdout1}"
    );
    assert!(
        stdout1.contains("/home/agent\n"),
        "cd/pwd failed: {stdout1}"
    );
    assert!(
        stdout1.contains("hello\n"),
        "cat test.txt failed: {stdout1}"
    );
    assert!(
        stdout1.contains("fsck=valid"),
        "fos situation missing ext4 fsck=valid: {stdout1}"
    );
    assert!(
        stdout1.contains("restarted=example old_region=3 new_region=4 gen=2 retired_token=svc:example:r3:g1:live active_token=svc:example:r4:g2:live"),
        "fos service restart output mismatch: {stdout1}"
    );
    assert!(
        stdout1.contains("REVOKED_AUTHORITY example\n") && stdout1.contains("DEAD_AUTH_CONFIRMED"),
        "old service authority must be dead immediately: {stdout1}"
    );
    assert!(
        stdout1.contains("IMAGE_WITHOUT_PLANE_REFUSED")
            && stdout1.contains("created=dev image=frankenos:minimal root=/zones/dev rights=rw region=100 gen=1 token=zone:dev:r100:g1:live"),
        "fos zone create dev mismatch: {stdout1}"
    );
    assert!(
        stdout1.contains("in_zone.txt\n"),
        "fos zone exec dev -- /bin/busybox ls failed: {stdout1}"
    );
    assert!(
        stdout1.contains("ZONE=\"dev\""),
        "zone /etc/os-release mismatch: {stdout1}"
    );
    assert!(
        stdout1.contains("ZONE_ESCAPE_REFUSED"),
        "zone escape must fail closed: {stdout1}\n{stderr1}"
    );
    assert!(
        stdout1.contains("ZONE_HOST_CTRL_REFUSED"),
        "zone host control plane must fail closed: {stdout1}\n{stderr1}"
    );
    assert!(
        stdout1.contains("RO_ZONE_WRITE_REFUSED"),
        "ro zone write must fail closed: {stdout1}\n{stderr1}"
    );
    assert!(
        stdout1.contains("zones_open=2/2"),
        "fos situation missing zones_open=2/2: {stdout1}"
    );

    // A real static program, installed in the zone. It would print the file, with all rights of
    // the user, so the shell does not start it (`fos-jump3`).
    {
        let elf_path = PathBuf::from(format!("/tmp/fos-sh-elf-cat-{}.elf", std::process::id()));
        let _elf_cleanup = Cleanup(elf_path.clone());
        let elf_bytes = build_minimal_x86_64_cat_elf();
        std::fs::write(&elf_path, &elf_bytes).expect("write real static x86_64 ELF");
        let elf_cmd = format!(
            "fos zone install-elf dev /bin/elf_cat {}\n\
             fos zone exec dev -- /bin/elf_cat /etc/os-release || echo PROGRAM_REFUSED=$?\n\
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
            "installing a program in the zone failed:\nstdout:\n{elf_stdout}\nstderr:\n{elf_stderr}"
        );
        let host_runs_it = cfg!(all(target_os = "linux", target_arch = "x86_64"));
        let reason = if host_runs_it {
            "CONFINEMENT_UNAVAILABLE: /bin/elf_cat "
        } else {
            "UNSUPPORTED_HOST_ELF_EXEC: /bin/elf_cat "
        };
        assert!(
            elf_stdout.contains("PROGRAM_REFUSED=15") && elf_stderr.contains(reason),
            "the program was not refused:\nstdout:\n{elf_stdout}\nstderr:\n{elf_stderr}"
        );
        assert!(
            !elf_stdout.contains("FrankenOS Zone") && !elf_stdout.contains("elf_binary"),
            "the program ran: {elf_stdout}"
        );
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
                  echo $ZTOK | fos zone check-auth dev && echo ZONE_AUTH_LIVE\n\
                  fos zone destroy dev\n\
                  echo $ZTOK | fos zone check-auth dev || echo ZONE_AUTH_DEAD\n\
                  fos zone exec dev -- /bin/busybox ls /home/agent || echo CLOSED_ZONE_EXEC_REFUSED\n\
                  echo svc:example:r3:g1:live | fos service check-auth example || echo GEN1_STILL_DEAD\n\
                  echo svc:example:r4:g2:live | fos service check-auth example && echo GEN2_LIVE\n\
                  fos service fault example\n\
                  echo svc:example:r4:g2:live | fos service check-auth example || echo GEN2_DEAD_AFTER_FAULT\n\
                  fos service restart example\n\
                  echo svc:example:r5:g3:live | fos service check-auth example && echo GEN3_RECOVERED\n\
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
    assert!(
        stdout2.contains("hello\n"),
        "test.txt did not survive reboot: {stdout2}"
    );
    assert!(
        stdout2.contains("FILE_SURVIVED_REBOOT"),
        "test -f failed: {stdout2}"
    );
    assert!(
        stdout2.contains("zone_hello\n"),
        "zone file did not survive reboot: {stdout2}"
    );
    assert!(
        stdout2.contains("ZONE_AUTH_LIVE"),
        "zone token must survive reboot: {stdout2}"
    );
    assert!(
        stdout2.contains("ZONE_AUTH_DEAD"),
        "destroyed zone token must be permanently revoked: {stdout2}"
    );
    assert!(
        stdout2.contains("CLOSED_ZONE_EXEC_REFUSED"),
        "destroyed zone must refuse exec: {stdout2}"
    );
    assert!(
        stdout2.contains("GEN1_STILL_DEAD"),
        "gen1 authority must stay dead across reboot: {stdout2}"
    );
    assert!(
        stdout2.contains("GEN2_LIVE"),
        "gen2 authority must survive reboot: {stdout2}"
    );
    assert!(
        stdout2.contains("GEN2_DEAD_AFTER_FAULT"),
        "gen2 authority must die on fault: {stdout2}"
    );
    assert!(
        stdout2.contains("GEN3_RECOVERED"),
        "gen3 recovery failed: {stdout2}"
    );
    assert!(
        stdout2.contains("ext4_fsck=valid"),
        "post-demo fos fsck failed: {stdout2}"
    );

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

    verify_ffsd_unix_socket_backend();
}

/// Exercise `ShellState::with_ffsd_root` (`FfsdClient` + `Ext4Backend::FfsdSocket`) against a
/// real Unix-domain-socket `ffsd serve` protocol server across mount-gen 1 -> restart -> gen 2,
/// proving file/service/zone persistence, `STALE_MOUNT_GEN` fencing, `ACTIVATION_CANCELLED`
/// client isolation, and Linux `e2fsck -fn` cleanliness (`STO.05` + `RUN.01`).
fn verify_ffsd_unix_socket_backend() {
    use fos_sh::ext4_volume::{DEFAULT_VOLUME_BLOCKS, EntryKind, Ext4Volume};
    use fos_sh::ffsd_client::{FfsdClient, decode_hex, encode_hex};
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir =
        PathBuf::from("/tmp").join(format!("fos-sh-ffsd-unit-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let img = dir.join("root.ext4");
    {
        let mut vol =
            Ext4Volume::create_file(&img, DEFAULT_VOLUME_BLOCKS, "FrankenOS").expect("create ext4");
        vol.mkdir_p("/etc").expect("mkdir /etc");
        vol.mkdir_p("/home/agent").expect("mkdir /home/agent");
        vol.write_file("/etc/os-release", b"NAME=\"FrankenOS\"\nID=frankenos\n")
            .expect("write os-release");
    }

    fn start_socket_server(
        img: PathBuf,
        sock: PathBuf,
        mount_gen: u64,
    ) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind ffsd test sock");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut vol = Ext4Volume::open_file(&img).expect("open ext4");
            let mut durable_seq = 0u64;
            let mut cancelled: BTreeSet<String> = BTreeSet::new();
            let mut seen_ops: BTreeMap<String, (String, String)> = BTreeMap::new();
            for conn in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = conn else {
                    break;
                };
                let Ok(clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(clone);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let Ok(req) = parse_json(line.trim()) else {
                    continue;
                };
                let op = req.get("op").and_then(JsonVal::as_str).unwrap_or("");
                let client_id = req.get("client_id").and_then(JsonVal::as_str).unwrap_or("");
                let req_gen = req
                    .get("mount_gen")
                    .and_then(JsonVal::as_i64)
                    .map(|g| g as u64);
                let reply = if let Some(g) = req_gen
                    && g != mount_gen
                {
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("code", JsonVal::s("STALE_MOUNT_GEN")),
                        ("message", JsonVal::s("stale mount generation")),
                        ("mount_gen", JsonVal::Int(mount_gen as i64)),
                        ("durable_seq", JsonVal::Int(durable_seq as i64)),
                    ])
                    .to_json_string()
                } else if cancelled.contains(client_id) {
                    JsonVal::obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        ("code", JsonVal::s("ACTIVATION_CANCELLED")),
                        ("message", JsonVal::s("client activation cancelled")),
                        ("mount_gen", JsonVal::Int(mount_gen as i64)),
                        ("durable_seq", JsonVal::Int(durable_seq as i64)),
                    ])
                    .to_json_string()
                } else {
                    let op_id = req.get("op_id").and_then(JsonVal::as_str);
                    let path = req.get("path").and_then(JsonVal::as_str).unwrap_or("/");
                    let dst = req.get("dst").and_then(JsonVal::as_str).unwrap_or("");
                    let parents = req
                        .get("parents")
                        .and_then(JsonVal::as_bool)
                        .unwrap_or(false);
                    let data_hex = req.get("data_hex").and_then(JsonVal::as_str).unwrap_or("");
                    let fp = format!("{op}|{path}|{dst}|{parents}|{data_hex}");
                    let mutating =
                        matches!(op, "mkdir" | "write" | "append" | "rm" | "rmdir" | "mv");
                    let dedup_key = op_id.map(|oid| format!("{client_id}:{oid}"));
                    if mutating
                        && let Some(ref dk) = dedup_key
                        && let Some((saved_fp, cached)) = seen_ops.get(dk)
                    {
                        if saved_fp == &fp {
                            cached.clone()
                        } else {
                            JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(false)),
                                ("code", JsonVal::s("IDEMPOTENCY_CONFLICT")),
                                ("message", JsonVal::s("conflicting op_id")),
                                ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                ("durable_seq", JsonVal::Int(durable_seq as i64)),
                            ])
                            .to_json_string()
                        }
                    } else {
                        let resp = match op {
                            "ping" => JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(true)),
                                ("op", JsonVal::s("ping")),
                                ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ("blocks", JsonVal::Int(i64::from(DEFAULT_VOLUME_BLOCKS))),
                            ]),
                            "mkdir" => {
                                let res = if parents {
                                    vol.mkdir_p(path)
                                } else {
                                    vol.mkdir(path)
                                };
                                match res {
                                    Ok(ino) => {
                                        durable_seq += 1;
                                        JsonVal::obj(vec![
                                            ("ok", JsonVal::Bool(true)),
                                            ("op", JsonVal::s("mkdir")),
                                            ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                            ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                            ("ino", JsonVal::Int(ino as i64)),
                                        ])
                                    }
                                    Err(e) => JsonVal::obj(vec![
                                        ("ok", JsonVal::Bool(false)),
                                        ("code", JsonVal::s("FS_ERROR")),
                                        ("message", JsonVal::s(&e)),
                                        ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                        ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ]),
                                }
                            }
                            "write" | "append" => {
                                let bytes = decode_hex(data_hex).unwrap_or_default();
                                let res = if op == "append" {
                                    vol.append_file(path, &bytes)
                                } else {
                                    vol.write_file(path, &bytes)
                                };
                                match res {
                                    Ok(ino) => {
                                        durable_seq += 1;
                                        JsonVal::obj(vec![
                                            ("ok", JsonVal::Bool(true)),
                                            ("op", JsonVal::s(op)),
                                            ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                            ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                            ("ino", JsonVal::Int(ino as i64)),
                                            ("bytes", JsonVal::Int(bytes.len() as i64)),
                                        ])
                                    }
                                    Err(e) => JsonVal::obj(vec![
                                        ("ok", JsonVal::Bool(false)),
                                        ("code", JsonVal::s("FS_ERROR")),
                                        ("message", JsonVal::s(&e)),
                                        ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                        ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ]),
                                }
                            }
                            "cat" => match vol.read_file(path) {
                                Ok(bytes) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(true)),
                                    ("op", JsonVal::s("cat")),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ("bytes", JsonVal::Int(bytes.len() as i64)),
                                    ("data_hex", JsonVal::s(&encode_hex(&bytes))),
                                ]),
                                Err(e) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("code", JsonVal::s("FS_ERROR")),
                                    ("message", JsonVal::s(&e)),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ]),
                            },
                            "ls" => match vol.list_dir(path) {
                                Ok(entries) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(true)),
                                    ("op", JsonVal::s("ls")),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    (
                                        "entries",
                                        JsonVal::Arr(
                                            entries
                                                .into_iter()
                                                .map(|e| {
                                                    JsonVal::obj(vec![
                                                        ("ino", JsonVal::Int(e.ino as i64)),
                                                        (
                                                            "kind",
                                                            JsonVal::s(match e.kind {
                                                                EntryKind::Directory => "dir",
                                                                EntryKind::File => "file",
                                                            }),
                                                        ),
                                                        ("name", JsonVal::s(&e.name)),
                                                    ])
                                                })
                                                .collect(),
                                        ),
                                    ),
                                ]),
                                Err(e) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("code", JsonVal::s("FS_ERROR")),
                                    ("message", JsonVal::s(&e)),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ]),
                            },
                            "stat" => match vol.stat(path) {
                                Ok(st) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(true)),
                                    ("op", JsonVal::s("stat")),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ("ino", JsonVal::Int(st.ino as i64)),
                                    (
                                        "kind",
                                        JsonVal::s(match st.kind {
                                            EntryKind::Directory => "dir",
                                            EntryKind::File => "file",
                                        }),
                                    ),
                                    ("mode", JsonVal::Int(i64::from(st.mode))),
                                    ("size", JsonVal::Int(st.size as i64)),
                                    ("links", JsonVal::Int(i64::from(st.links))),
                                    ("blocks_512", JsonVal::Int(st.blocks_512 as i64)),
                                    ("extents", JsonVal::Int(i64::from(st.extent_count))),
                                ]),
                                Err(e) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("code", JsonVal::s("FS_ERROR")),
                                    ("message", JsonVal::s(&e)),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ]),
                            },
                            "rm" => match vol.unlink(path) {
                                Ok(()) => {
                                    durable_seq += 1;
                                    JsonVal::obj(vec![
                                        ("ok", JsonVal::Bool(true)),
                                        ("op", JsonVal::s("rm")),
                                        ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                        ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ])
                                }
                                Err(e) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("code", JsonVal::s("FS_ERROR")),
                                    ("message", JsonVal::s(&e)),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ]),
                            },
                            "rmdir" => match vol.rmdir(path) {
                                Ok(()) => {
                                    durable_seq += 1;
                                    JsonVal::obj(vec![
                                        ("ok", JsonVal::Bool(true)),
                                        ("op", JsonVal::s("rmdir")),
                                        ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                        ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ])
                                }
                                Err(e) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("code", JsonVal::s("FS_ERROR")),
                                    ("message", JsonVal::s(&e)),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ]),
                            },
                            "mv" => match vol.rename(path, dst) {
                                Ok(()) => {
                                    durable_seq += 1;
                                    JsonVal::obj(vec![
                                        ("ok", JsonVal::Bool(true)),
                                        ("op", JsonVal::s("mv")),
                                        ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                        ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ])
                                }
                                Err(e) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("code", JsonVal::s("FS_ERROR")),
                                    ("message", JsonVal::s(&e)),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ]),
                            },
                            "check" => match vol.fsck_validate() {
                                Ok(rep) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(true)),
                                    ("op", JsonVal::s("check")),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ("valid", JsonVal::Bool(rep.valid)),
                                    ("label", JsonVal::s(&rep.volume_name)),
                                    ("blocks", JsonVal::Int(rep.block_count as i64)),
                                    ("inodes", JsonVal::Int(rep.inode_count as i64)),
                                    ("free_blocks", JsonVal::Int(rep.free_blocks as i64)),
                                    ("free_inodes", JsonVal::Int(rep.free_inodes as i64)),
                                    ("used_dirs", JsonVal::Int(i64::from(rep.used_dirs))),
                                    ("files", JsonVal::Int(rep.reachable_files as i64)),
                                    ("dirs", JsonVal::Int(rep.reachable_dirs as i64)),
                                ]),
                                Err(e) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("code", JsonVal::s("FS_ERROR")),
                                    ("message", JsonVal::s(&e)),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ]),
                            },
                            "fsync" => match vol.fsck_validate() {
                                Ok(rep) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(true)),
                                    ("op", JsonVal::s("fsync")),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ("valid", JsonVal::Bool(rep.valid)),
                                    ("free_blocks", JsonVal::Int(rep.free_blocks as i64)),
                                    ("free_inodes", JsonVal::Int(rep.free_inodes as i64)),
                                    ("files", JsonVal::Int(rep.reachable_files as i64)),
                                    ("dirs", JsonVal::Int(rep.reachable_dirs as i64)),
                                ]),
                                Err(e) => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(false)),
                                    ("code", JsonVal::s("FS_ERROR")),
                                    ("message", JsonVal::s(&e)),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ]),
                            },
                            "cancel_client" => {
                                let tgt = req
                                    .get("target_client")
                                    .and_then(JsonVal::as_str)
                                    .unwrap_or(client_id);
                                cancelled.insert(tgt.to_string());
                                JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(true)),
                                    ("op", JsonVal::s("cancel_client")),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                    ("cancelled_client", JsonVal::s(tgt)),
                                ])
                            }
                            "shutdown" => {
                                stop_bg.store(true, Ordering::Relaxed);
                                JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(true)),
                                    ("op", JsonVal::s("shutdown")),
                                    ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(durable_seq as i64)),
                                ])
                            }
                            _ => JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(false)),
                                ("code", JsonVal::s("UNKNOWN_OP")),
                                ("message", JsonVal::s("unknown op")),
                                ("mount_gen", JsonVal::Int(mount_gen as i64)),
                                ("durable_seq", JsonVal::Int(durable_seq as i64)),
                            ]),
                        };
                        let encoded = resp.to_json_string();
                        if mutating
                            && resp.get("ok").and_then(JsonVal::as_bool) == Some(true)
                            && let Some(dk) = dedup_key
                        {
                            seen_ops.insert(dk, (fp, encoded.clone()));
                        }
                        encoded
                    }
                };
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.write_all(b"\n");
                let _ = stream.flush();
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
            }
            let _ = std::fs::remove_file(&sock);
        });
        (stop, handle)
    }

    // Gen 1 session
    let sock1 = dir.join("g1.sock");
    let (_, h1) = start_socket_server(img.clone(), sock1.clone(), 1);
    let mut sh1 = ShellState::with_ffsd_root(sock1.clone(), "agent-a".into(), Some(1))
        .expect("connect gen 1");
    let r = sh1
        .eval_script("cat /etc/os-release && echo hello > /home/agent/test.txt && echo world >> /home/agent/test.txt && mkdir -p /home/agent/d && cp /home/agent/test.txt /home/agent/d/c && mv /home/agent/d/c /home/agent/d/m && ls -l /home/agent/d && find /home/agent -type f | sort && rm /home/agent/d/m && rmdir /home/agent/d && fos situation && fos fsck && fos sync && fos service restart example && fos zone create dev && fos zone exec dev -- cat /etc/os-release")
        .expect("eval gen 1");
    assert_eq!(r.exit_code, 0, "gen-1 script stderr: {}", r.stderr);
    assert!(r.stdout.contains("NAME=\"FrankenOS\""));
    assert!(r.stdout.contains("root_fs=ffsd(unix:"));
    assert!(
        r.stdout
            .contains("ext4_fsck=valid backend=ffsd mount_gen=1")
    );
    assert!(r.stdout.contains("ext4_sync=ok backend=ffsd mount_gen=1"));
    assert!(r.stdout.contains("ZONE=\"dev\""));

    // Batch N30 (SH9): reconnecting in the same PID with the same client_id MUST NOT reset
    // `op_seq` to 1 and collide on `op_id` (`IDEMPOTENCY_CONFLICT`).
    let mut sh1_reconnect = ShellState::with_ffsd_root(sock1.clone(), "agent-a".into(), Some(1))
        .expect("reconnect gen 1");
    let r_reconn = sh1_reconnect
        .eval_script("echo fresh > /home/agent/reconnected.txt && cat /home/agent/reconnected.txt")
        .expect("eval reconnect write");
    assert_eq!(
        r_reconn.exit_code, 0,
        "reconnect write failed: {}",
        r_reconn.stderr
    );
    assert_eq!(r_reconn.stdout, "fresh\n");

    // Escape refusal inside confined zone over ffsd (files, watches, and path leases)
    let esc = sh1
        .eval_script("fos zone exec dev -- cat /../../etc/os-release")
        .expect("escape test");
    assert_ne!(esc.exit_code, 0);
    assert!(esc.stderr.contains("PERMISSION_DENIED"));
    let esc_watch = sh1
        .eval_script("fos zone exec dev -- fos watch register /../../etc")
        .expect("watch escape test");
    assert_ne!(esc_watch.exit_code, 0);
    assert!(esc_watch.stderr.contains("PERMISSION_DENIED"));
    let esc_lease = sh1
        .eval_script("fos zone exec dev -- fos fs-lease acquire /../../etc")
        .expect("lease escape test");
    assert_ne!(esc_lease.exit_code, 0);
    assert!(esc_lease.stderr.contains("PERMISSION_DENIED"));

    // Fail-closed controls for `fos watch` & `fos fs-lease` without ffsd and `fos mcp serve` inside eval_script.
    let mut plain_sh = ShellState::new();
    let no_ffsd = plain_sh
        .eval_script("fos watch register /home/agent")
        .expect("no-ffsd watch");
    assert_eq!(no_ffsd.exit_code, 7);
    assert!(no_ffsd.stderr.contains("requires live --ffsd-sock backend"));
    let no_ffsd_lease = plain_sh
        .eval_script("fos fs-lease acquire /home/agent")
        .expect("no-ffsd lease");
    assert_eq!(no_ffsd_lease.exit_code, 7);
    assert!(
        no_ffsd_lease
            .stderr
            .contains("requires live --ffsd-sock backend")
    );
    let buffered_mcp = plain_sh
        .eval_script("fos mcp serve --profile /tmp/nope")
        .expect("buffered mcp");
    assert_eq!(buffered_mcp.exit_code, 2);
    assert!(buffered_mcp.stderr.contains("requires raw stdio transport"));

    // Activation cancellation isolates agent-a without disrupting agent-b
    let mut sh_b = ShellState::with_ffsd_root(sock1.clone(), "agent-b".into(), Some(1))
        .expect("connect agent-b");
    sh_b.ffsd_client()
        .expect("client")
        .cancel_client("agent-a")
        .expect("cancel agent-a");
    let blocked = sh1
        .eval_script("echo bad > /home/agent/blocked.txt")
        .expect("blocked eval");
    assert_ne!(blocked.exit_code, 0);
    assert!(blocked.stderr.contains("ACTIVATION_CANCELLED"));
    let peer_ok = sh_b
        .eval_script("echo ok > /home/agent/peer.txt")
        .expect("peer write");
    assert_eq!(peer_ok.exit_code, 0);

    sh_b.ffsd_client()
        .expect("client")
        .shutdown()
        .expect("stop g1");
    h1.join().expect("join g1");

    // Gen 2 restart: stale mount_gen=1 refused; fresh gen=2 preserves files, services, and zones!
    let sock2 = dir.join("g2.sock");
    let (_, h2) = start_socket_server(img.clone(), sock2.clone(), 2);
    let stale_err = ShellState::with_ffsd_root(sock2.clone(), "stale".into(), Some(1))
        .expect_err("stale mount_gen=1 must fail closed");
    assert!(stale_err.contains("STALE_MOUNT_GEN"));

    // Protocol-confused server replying with wrong `op` on connect() must fail closed.
    {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let bad_sock = dir.join("bad_op.sock");
        let listener = UnixListener::bind(&bad_sock).expect("bind bad_op.sock");
        let h_bad = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut line = String::new();
                if let Ok(cloned) = conn.try_clone() {
                    let _ = BufReader::new(cloned).read_line(&mut line);
                }
                let _ = conn.write_all(
                    b"{\"ok\":true,\"op\":\"stat\",\"mount_gen\":2,\"durable_seq\":0,\"blocks\":64}\n",
                );
            }
        });
        let wrong_op = FfsdClient::connect(bad_sock, "probe".into(), Some(2))
            .expect_err("wrong op on connect must fail closed");
        h_bad.join().expect("join bad_op thread");
        assert!(
            wrong_op.contains("PROTOCOL_MISMATCH"),
            "expected PROTOCOL_MISMATCH on wrong connect op, got {wrong_op}"
        );
    }

    let mut sh2 = ShellState::with_ffsd_root(sock2.clone(), "agent-reboot".into(), Some(2))
        .expect("connect gen 2");
    let post = sh2
        .eval_script("cat /home/agent/test.txt && cat /home/agent/peer.txt && ! [ -e /home/agent/blocked.txt ] && fos zone exec dev -- cat /etc/os-release && fos fsck")
        .expect("post reboot");
    assert_eq!(post.exit_code, 0, "post-reboot stderr: {}", post.stderr);
    assert!(post.stdout.contains("hello\nworld\nok\n"));
    assert!(post.stdout.contains("ZONE=\"dev\""));
    assert!(post.stdout.contains("mount_gen=2"));

    FfsdClient::connect(sock2, "stop".into(), Some(2))
        .expect("connect stop")
        .0
        .shutdown()
        .expect("shutdown g2");
    h2.join().expect("join g2");

    for e2fsck_path in ["/sbin/e2fsck", "/usr/sbin/e2fsck", "e2fsck"] {
        if let Ok(check) = std::process::Command::new(e2fsck_path)
            .arg("-fn")
            .arg(&img)
            .output()
        {
            assert!(
                check.status.success(),
                "{e2fsck_path} -fn rejected ffsd-socket ext4 image:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&check.stdout),
                String::from_utf8_lossy(&check.stderr)
            );
            break;
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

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
    ph(
        1,
        1,
        5,
        0x1000,
        0x40_1000,
        code.len() as u64,
        code.len() as u64,
        0x1000,
    );
    ph(2, 1, 6, 0x2000, 0x40_2000, 1, 0x1000, 0x1000);
    ph(3, 0x6474_E551, 6, 0, 0, 0, 0, 16);
    img[0x1000..0x1000 + code.len()].copy_from_slice(code);
    img
}

#[test]
fn fos_sh_ext4_volume_corrupt_inode_extent_and_append_fail_closed() {
    use fos_sh::ext4_volume::{
        BLOCK_SIZE, EXT4_INODE_SIZE, Ext4Volume, FIRST_DATA_BLOCK_NUM, INODE_TABLE_START_BLOCK,
    };

    let tmp_path = std::env::temp_dir().join(format!(
        "fos-sh-ext4-corrupt-{}-{}.img",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut vol = Ext4Volume::create_file(&tmp_path, 64, "sh-guard").expect("create ext4");
    let ino = vol
        .write_file("/hello.txt", b"original-payload")
        .expect("write");
    vol.append_file("/created_by_append.txt", b"fresh")
        .expect("append missing file");
    assert_eq!(
        vol.read_file("/created_by_append.txt").expect("read fresh"),
        b"fresh"
    );
    let base_bytes = std::fs::read(&tmp_path).expect("read image bytes");
    let _ = std::fs::remove_file(&tmp_path);

    let inode_off =
        (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * EXT4_INODE_SIZE;

    // 1. Corrupt directory entry inode `0x10_0000` fails closed instead of panicking.
    let mut bad_dir_ino = base_bytes.clone();
    let root_blk_off = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
    bad_dir_ino[root_blk_off + 24..root_blk_off + 28]
        .copy_from_slice(&0x0010_0000u32.to_le_bytes());
    let v_bad_dir = Ext4Volume::open_bytes(&bad_dir_ino).expect("open bytes");
    assert!(v_bad_dir.read_file("/hello.txt").is_err());

    // 2. Out-of-range extent physical starts and unwritten extents fail closed.
    for bad_phys in [999_999u32, 0u32, u32::MAX] {
        let mut bad_ext = base_bytes.clone();
        bad_ext[inode_off + 0x3C..inode_off + 0x40].copy_from_slice(&bad_phys.to_le_bytes());
        let v_ext = Ext4Volume::open_bytes(&bad_ext).expect("open bytes");
        assert!(v_ext.read_file("/hello.txt").is_err());
    }
    let mut bad_unwritten = base_bytes.clone();
    bad_unwritten[inode_off + 0x38..inode_off + 0x3A].copy_from_slice(&0x8001u16.to_le_bytes());
    let v_unwritten = Ext4Volume::open_bytes(&bad_unwritten).expect("open bytes");
    assert!(v_unwritten.read_file("/hello.txt").is_err());

    // 3. `append_file` on corrupt regular file fails closed instead of overwriting.
    let mut bad_magic = base_bytes.clone();
    bad_magic[inode_off + 0x28..inode_off + 0x2A].copy_from_slice(&0xDEADu16.to_le_bytes());
    let mut v_corrupt = Ext4Volume::open_bytes(&bad_magic).expect("open bytes");
    assert!(v_corrupt.append_file("/hello.txt", b"-appended").is_err());
    assert!(v_corrupt.read_file("/hello.txt").is_err());

    // 3b. Corrupt `inode.size = u32::MAX` (4 GiB) MUST fail closed instead of OOM-aborting.
    let mut bad_size = base_bytes.clone();
    bad_size[inode_off + 0x04..inode_off + 0x08].copy_from_slice(&u32::MAX.to_le_bytes());
    let v_bad_size = Ext4Volume::open_bytes(&bad_size).expect("open bad_size");
    assert!(v_bad_size.read_file("/hello.txt").is_err());

    // 3c. Corrupt `rec_len = 0` in directory block MUST fail closed on insert and unlink.
    let mut bad_reclen = base_bytes;
    bad_reclen[root_blk_off + 4..root_blk_off + 6].copy_from_slice(&0u16.to_le_bytes());
    let mut v_bad_rec = Ext4Volume::open_bytes(&bad_reclen).expect("open bad_reclen");
    assert!(v_bad_rec.write_file("/new_in_corrupt.txt", b"x").is_err());
    assert!(v_bad_rec.unlink("/hello.txt").is_err());

    // 4. `rename` regressions: nonexistent self-rename fails closed; ENOSPC on destination
    //    directory growth leaves source intact and volume fsck-clean (no orphaned inode/blocks).
    let mut v_ren = Ext4Volume::format_memory(32, "sh-ren").expect("format 32-blk");
    assert!(v_ren.rename("/missing.txt", "/missing.txt").is_err());
    v_ren.mkdir("/full_dst").expect("mkdir full_dst");
    v_ren.write_file("/src.txt", b"keep-me").expect("write src");
    // Fill /full_dst's single 4 KiB dir block (16 x 252-byte records = 4032 + 24 = 4056 bytes,
    // leaving only 40 bytes) and exhaust all remaining free data blocks so growing /full_dst hits ENOSPC.
    for idx in 0..16 {
        let long = format!("/full_dst/{:02}_{}", idx, "x".repeat(240));
        v_ren.write_file(&long, b"").expect("fill dst dir");
    }
    let free_blks = v_ren.fsck_validate().expect("fsck pre").free_blocks as usize;
    if free_blks > 0 {
        let filler = vec![0x5Au8; free_blks * BLOCK_SIZE];
        v_ren
            .write_file("/filler.bin", &filler)
            .expect("consume free blocks");
    }
    assert_eq!(v_ren.fsck_validate().expect("fsck full").free_blocks, 0);
    let long_dst = format!("/full_dst/overflow_{}", "y".repeat(235));
    assert!(
        v_ren.rename("/src.txt", &long_dst).is_err(),
        "rename into full dir with 0 free blocks must fail"
    );
    assert_eq!(
        v_ren
            .read_file("/src.txt")
            .expect("src must survive ENOSPC rename"),
        b"keep-me"
    );
    assert!(
        v_ren
            .fsck_validate()
            .expect("fsck post-ENOSPC rename")
            .valid
    );
    // In-place overwrite rename on 0-free-block full volume succeeds cleanly.
    let existing_target = format!("/full_dst/{:02}_{}", 0, "x".repeat(240));
    v_ren
        .rename("/src.txt", &existing_target)
        .expect("in-place overwrite rename");
    assert_eq!(
        v_ren.read_file(&existing_target).expect("read overwritten"),
        b"keep-me"
    );
    assert!(v_ren.fsck_validate().expect("fsck overwrite rename").valid);

    // 5. Cross-parent directory `rename` when `.` has `rec_len = 24` (placing `..` at
    //    offset 24 instead of hardcoded 12) MUST update `..` at offset 24 without
    //    clobbering bytes 12..16 inside `.` padding.
    let mut dir_vol = Ext4Volume::format_memory(64, "sh-dotdot").expect("format");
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
    dir_bytes[cb_off + 4..cb_off + 6].copy_from_slice(&24u16.to_le_bytes());
    dir_bytes[cb_off + 12..cb_off + 16].copy_from_slice(&0x5555_5555u32.to_le_bytes());
    dir_bytes[cb_off + 16..cb_off + 24].fill(0);
    dir_bytes[cb_off + 24..cb_off + 28].copy_from_slice(&dir_a.to_le_bytes());
    dir_bytes[cb_off + 28..cb_off + 30].copy_from_slice(&((BLOCK_SIZE - 24) as u16).to_le_bytes());
    dir_bytes[cb_off + 30] = 2;
    dir_bytes[cb_off + 31] = 2;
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
        0x5555_5555
    );
    assert_eq!(
        u32::from_le_bytes(post_bytes[cb_off + 24..cb_off + 28].try_into().unwrap()),
        dir_b
    );

    // 6. Batch N8 ext4_volume parity regressions:
    // (a) Sparse ext4 file (hole at logical_block 0, extent at logical_block 1) preserves zero hole.
    let mut sparse_vol = Ext4Volume::format_memory(64, "sh-sparse").expect("format sparse");
    let s_ino = sparse_vol
        .write_file("/sparse.bin", b"SH-SPARSE-16BYTE")
        .expect("write sparse");
    let mut s_bytes = sparse_vol.to_bytes();
    let s_ioff =
        (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((s_ino as usize) - 1) * EXT4_INODE_SIZE;
    s_bytes[s_ioff + 0x04..s_ioff + 0x08]
        .copy_from_slice(&((BLOCK_SIZE + 16) as u32).to_le_bytes());
    s_bytes[s_ioff + 0x34..s_ioff + 0x38].copy_from_slice(&1u32.to_le_bytes());
    let v_sparse = Ext4Volume::open_bytes(&s_bytes).expect("open sparse");
    let sparse_data = v_sparse.read_file("/sparse.bin").expect("read sparse");
    assert_eq!(sparse_data.len(), BLOCK_SIZE + 16);
    assert!(sparse_data[..BLOCK_SIZE].iter().all(|&b| b == 0));
    assert_eq!(&sparse_data[BLOCK_SIZE..], b"SH-SPARSE-16BYTE");

    // (b) Unsorted/overlapping extents fail closed.
    let mut overlap_bytes = s_bytes.clone();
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
    assert!(v_overlap.read_file("/sparse.bin").is_err());

    // (c) `open_bytes` rejects unsupported incompat flags and mismatched BGDT layout.
    let mut bad_incompat = sparse_vol.to_bytes();
    bad_incompat[1024 + 0x60..1024 + 0x64].copy_from_slice(&0x0001_0042u32.to_le_bytes());
    assert!(Ext4Volume::open_bytes(&bad_incompat).is_err());
    let mut bad_bgdt = sparse_vol.to_bytes();
    bad_bgdt[BLOCK_SIZE + 0x08..BLOCK_SIZE + 0x0C].copy_from_slice(&99u32.to_le_bytes());
    assert!(Ext4Volume::open_bytes(&bad_bgdt).is_err());

    // (d) `fsck_validate` rejects duplicate directory entry names, and same-inode `rename`
    //     does not free the live inode!
    let mut dup_vol = Ext4Volume::format_memory(64, "sh-dup").expect("format dup");
    dup_vol.write_file("/alpha", b"1").expect("alpha");
    dup_vol.write_file("/beta", b"2").expect("beta");
    let r_off = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
    let mut dup_bytes = dup_vol.to_bytes();
    dup_bytes[r_off + 40 + 6] = 5;
    dup_bytes[r_off + 40 + 8..r_off + 40 + 13].copy_from_slice(b"alpha");
    assert!(
        Ext4Volume::open_bytes(&dup_bytes)
            .expect("open dup")
            .fsck_validate()
            .is_err()
    );
    let mut same_bytes = dup_vol.to_bytes();
    let alpha_ino = u32::from_le_bytes(same_bytes[r_off + 24..r_off + 28].try_into().unwrap());
    same_bytes[r_off + 40..r_off + 44].copy_from_slice(&alpha_ino.to_le_bytes());
    let mut v_same = Ext4Volume::open_bytes(&same_bytes).expect("open same");
    v_same.rename("/alpha", "/beta").expect("same-inode rename");
    assert_eq!(v_same.read_file("/alpha").expect("alpha"), b"1");
    assert_eq!(v_same.read_file("/beta").expect("beta"), b"1");

    // (e) Batch N30 (SH8): missing `EXT4_FEATURE_INCOMPAT_EXTENTS`, cleared `EXT4_EXTENTS_FL`,
    //     non-zero `i_size_high`, and spoofed dir-entry `file_type` pointing to a directory
    //     or reserved inode `< 11` MUST all fail closed!
    let mut no_extents_sb = dup_vol.to_bytes();
    no_extents_sb[1024 + 0x60..1024 + 0x64].copy_from_slice(&0x0002u32.to_le_bytes());
    assert!(Ext4Volume::open_bytes(&no_extents_sb).is_err());

    let mut no_ext_fl = sparse_vol.to_bytes();
    no_ext_fl[s_ioff + 0x20..s_ioff + 0x24].copy_from_slice(&0u32.to_le_bytes());
    let v_no_ext = Ext4Volume::open_bytes(&no_ext_fl).expect("open no_ext_fl");
    assert!(v_no_ext.read_file("/sparse.bin").is_err());

    let mut hi_size = sparse_vol.to_bytes();
    hi_size[s_ioff + 0x6C..s_ioff + 0x70].copy_from_slice(&1u32.to_le_bytes());
    let v_hi = Ext4Volume::open_bytes(&hi_size).expect("open hi_size");
    assert!(v_hi.read_file("/sparse.bin").is_err());

    // Spoof directory entry `/alpha` to claim `EXT4_FT_REG_FILE` while pointing at root inode 2.
    let mut spoof_root = dup_vol.to_bytes();
    spoof_root[r_off + 24..r_off + 28].copy_from_slice(&2u32.to_le_bytes());
    spoof_root[r_off + 24 + 7] = 1; // EXT4_FT_REG_FILE
    let mut v_spoof = Ext4Volume::open_bytes(&spoof_root).expect("open spoof_root");
    assert!(v_spoof.write_file("/alpha", b"clobber").is_err());
    assert!(v_spoof.unlink("/alpha").is_err());
    assert!(v_spoof.rename("/alpha", "/gamma").is_err());
}

#[test]
fn plane_client_json_parser_linear_on_large_strings_and_strict_surrogates() {
    use fos_sh::plane_client::{JsonVal, parse_json};

    // 1. 512 KiB JSON string must parse in linear O(N) time (formerly O(N^2) tail rescan).
    let payload = "a".repeat(524_288);
    let raw = format!(r#"{{"data":"{payload}"}}"#);
    let t0 = std::time::Instant::now();
    let parsed = parse_json(&raw).expect("parse 512 KiB json string");
    let elapsed = t0.elapsed();
    assert_eq!(
        parsed.get("data").and_then(JsonVal::as_str),
        Some(payload.as_str())
    );
    assert!(
        elapsed.as_secs() < 5,
        "512 KiB json string parse took {elapsed:?} (quadratic regression?)"
    );

    // 2. Valid UTF-16 surrogate pair decodes cleanly; unpaired surrogates, raw control bytes,
    //    and non-RFC-8259 numbers (leading zeros, trailing dots, empty exponents) fail closed.
    let emoji = parse_json(r#""hi \uD83D\uDE00""#).expect("decode surrogate pair");
    assert_eq!(emoji.as_str(), Some("hi 😀"));
    assert!(parse_json(r#""\uD83D""#).is_err());
    assert!(parse_json(r#""\uDE00""#).is_err());
    assert!(parse_json("\"raw\nnewline\"").is_err());
    assert!(parse_json("01").is_err());
    assert!(parse_json("-01").is_err());
    assert!(parse_json("1.").is_err());
    assert!(parse_json("1e").is_err());
    assert!(parse_json("1e+").is_err());
    assert_eq!(parse_json("0"), Ok(JsonVal::Int(0)));
    assert_eq!(parse_json("-0"), Ok(JsonVal::Int(0)));
    assert_eq!(parse_json("1.5e-2"), Ok(JsonVal::Str("1.5e-2".into())));
}
