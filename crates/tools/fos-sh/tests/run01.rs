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
                  fos service token example || echo SVC_TOKEN_WITHOUT_PLANE=$?\n\
                  fos service restart example || echo SVC_RESTART_WITHOUT_PLANE=$?\n\
                  fos service list --json || echo SVC_LIST_WITHOUT_PLANE=$?\n\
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
        stdout1.contains("SVC_TOKEN_WITHOUT_PLANE=7")
            && stdout1.contains("SVC_RESTART_WITHOUT_PLANE=7")
            && stdout1.contains("SVC_LIST_WITHOUT_PLANE=7")
            && stderr1.contains("PLANE_UNAVAILABLE"),
        "fos service without a hosted plane must refuse with UNAVAILABLE (7):\nstdout={stdout1}\nstderr={stderr1}"
    );
    assert!(
        stdout1.contains("IMAGE_WITHOUT_PLANE_REFUSED")
            && stdout1.contains("created=dev image=frankenos:minimal root=/zones/dev rights=rw confinement=builtin-jail spec=docs/spec/hosted-confinement.md")
            && !stdout1.contains("region=100")
            && !stdout1.contains("token=zone:"),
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
                  fos zone status dev\n\
                  fos zone token dev; echo ZONE_TOKEN_RC=$?\n\
                  echo fake | fos zone check-auth dev; echo ZONE_CHECK_RC=$?\n\
                  fos zone destroy dev\n\
                  fos zone status dev\n\
                  fos zone exec dev -- /bin/busybox ls /home/agent || echo CLOSED_ZONE_EXEC_REFUSED\n\
                  fos service fault example || echo BOOT2_SVC_FAULT_REFUSED=$?\n\
                  fos service restart example || echo BOOT2_SVC_RESTART_REFUSED=$?\n\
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
        stdout2.contains("zone=dev state=open ")
            && stdout2.contains("confinement=builtin-jail spec=docs/spec/hosted-confinement.md")
            && stdout2.contains("ZONE_TOKEN_RC=2")
            && stdout2.contains("ZONE_CHECK_RC=2"),
        "zone reboot state or removed token/check-auth refusal mismatch: {stdout2}"
    );
    assert!(
        stdout2.contains("destroyed=dev\n") && stdout2.contains("zone=dev state=closed "),
        "destroyed zone must persist as closed without invented tokens: {stdout2}"
    );
    assert!(
        stdout2.contains("CLOSED_ZONE_EXEC_REFUSED"),
        "destroyed zone must refuse exec: {stdout2}"
    );
    assert!(
        stdout2.contains("BOOT2_SVC_FAULT_REFUSED=7")
            && stdout2.contains("BOOT2_SVC_RESTART_REFUSED=7")
            && stderr2.contains("PLANE_UNAVAILABLE"),
        "boot2 fos service without plane must refuse with UNAVAILABLE (7):\nstdout={stdout2}\nstderr={stderr2}"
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

    /// The code of `ffsd` for a refusal of the volume: it has one for a path that names nothing.
    fn refusal_code(why: &str) -> &'static str {
        let absent = [
            "no such file: ",
            "no such directory: ",
            "path not found: ",
            "source not found: ",
            "entry `",
        ];
        if absent.iter().any(|text| why.starts_with(text)) {
            "NOT_FOUND"
        } else {
            "FS_ERROR"
        }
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
                                        ("code", JsonVal::s(refusal_code(&e))),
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
                                        ("code", JsonVal::s(refusal_code(&e))),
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
                                    ("code", JsonVal::s(refusal_code(&e))),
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
                                    ("code", JsonVal::s(refusal_code(&e))),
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
                                    ("code", JsonVal::s(refusal_code(&e))),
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
                                    ("code", JsonVal::s(refusal_code(&e))),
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
                                    ("code", JsonVal::s(refusal_code(&e))),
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
                                    ("code", JsonVal::s(refusal_code(&e))),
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
                                    ("code", JsonVal::s(refusal_code(&e))),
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
                                    ("code", JsonVal::s(refusal_code(&e))),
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
        .eval_script("cat /etc/os-release && echo hello > /home/agent/test.txt && echo world >> /home/agent/test.txt && mkdir -p /home/agent/d && cp /home/agent/test.txt /home/agent/d/c && mv /home/agent/d/c /home/agent/d/m && ls -l /home/agent/d && find /home/agent -type f | sort && rm /home/agent/d/m && rmdir /home/agent/d && fos situation && fos fsck && fos sync && fos zone create dev && fos zone exec dev -- cat /etc/os-release")
        .expect("eval gen 1");
    assert_eq!(r.exit_code, 0, "gen-1 script stderr: {}", r.stderr);
    let svc_no_plane = sh1
        .eval_script("fos service restart example")
        .expect("eval offline service restart");
    assert_eq!(svc_no_plane.exit_code, 7);
    assert!(svc_no_plane.stderr.contains("PLANE_UNAVAILABLE"));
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

#[test]
fn fos_sh_item2_self_test_refuses_missing_or_empty_nerve_dir() {
    let base = std::env::temp_dir().join(format!("fos-sh-item2-nerve-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let missing_dir = base.join("does_not_exist");
    let empty_dir = base.join("empty_nerve_dir");
    std::fs::create_dir_all(&empty_dir).expect("create empty nerve dir");

    // Passing a nonexistent --nerve-dir must NOT silently fall back to an inline fixture and report all_passed:true.
    let miss_report = run_run01_self_test(Some(&missing_dir), "CANARY_ITEM2_MISSING");
    assert!(
        miss_report.contains("\"all_passed\":false")
            && miss_report.contains("\"fos_jqm8\":false")
            && miss_report.contains("\"nerve_methods\":0"),
        "missing nerve_dir must fail self-test honestly: {miss_report}"
    );
    assert!(!miss_report.contains("CANARY_ITEM2_MISSING"));
    assert!(load_nerve_dir(&missing_dir).is_err());

    // Passing an empty --nerve-dir must also fail closed rather than substituting hardcoded methods.
    let empty_report = run_run01_self_test(Some(&empty_dir), "CANARY_ITEM2_EMPTY");
    assert!(
        empty_report.contains("\"all_passed\":false")
            && empty_report.contains("\"fos_jqm8\":false")
            && empty_report.contains("\"nerve_methods\":0"),
        "empty nerve_dir must fail self-test honestly: {empty_report}"
    );
    assert!(!empty_report.contains("CANARY_ITEM2_EMPTY"));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fos_sh_item3_parser_hostile_inputs_bounded_and_fail_closed() {
    use fos_sh::parser::{MAX_SCRIPT_BYTES, parse_script_bytes};

    // 1. Deep `&&` / `||` / parenthesized chains inside `[[ ... ]]` must fail closed without stack overflow.
    let deep_and = format!("[[ {}a ]]", "a && ".repeat(20_000));
    assert!(
        parse_script(&deep_and).is_err(),
        "20k-deep && chain inside [[ ]] must fail closed"
    );
    let deep_or = format!("[[ {}a ]]", "a || ".repeat(20_000));
    assert!(
        parse_script(&deep_or).is_err(),
        "20k-deep || chain inside [[ ]] must fail closed"
    );
    let deep_parens = format!("[[ {}a{} ]]", "( ".repeat(80), " )".repeat(80));
    assert!(
        parse_script(&deep_parens).is_err(),
        "80-deep parenthesized [[ ]] must fail closed"
    );

    // 2. Deep compound nesting (`if`, `while`, function definitions, `$(...)`) must fail closed.
    let deep_if = format!("{}echo x{}", "if true; then ".repeat(70), "; fi".repeat(70));
    assert!(parse_script(&deep_if).is_err());
    let deep_while = format!(
        "{}echo x{}",
        "while false; do ".repeat(70),
        "; done".repeat(70)
    );
    assert!(parse_script(&deep_while).is_err());
    let deep_fn = format!("{}echo x{}", "f() { ".repeat(70), "; }".repeat(70));
    assert!(parse_script(&deep_fn).is_err());
    let deep_subst = format!("echo {}x{}", "$(".repeat(70), ")".repeat(70));
    assert!(parse_script(&deep_subst).is_err());

    // 3. Oversized input and token floods fail closed with typed ParseError variants.
    let huge = "a".repeat(MAX_SCRIPT_BYTES + 1);
    assert!(matches!(
        parse_script(&huge),
        Err(ParseError::InputTooLarge { .. })
    ));
    let many_tokens = "a;".repeat(70_000);
    assert!(matches!(
        parse_script(&many_tokens),
        Err(ParseError::TooManyTokens { .. })
    ));

    // Redirection target error reports the actual offending token and truncates huge tokens.
    let redir_err = parse_script(&format!("echo {} > | cat", "x".repeat(10_000)))
        .expect_err("missing redirection target before pipe must fail");
    match redir_err {
        ParseError::UnexpectedToken { found, .. } => {
            assert!(found.contains("Pipe"), "expected Pipe in found: {found}");
            assert!(found.len() <= 128, "error description should stay bounded");
        }
        other => panic!("expected UnexpectedToken, got {other:?}"),
    }

    // 4. Non-UTF-8 bytes and embedded NUL bytes fail closed cleanly without panicking.
    assert!(matches!(
        parse_script_bytes(b"echo \xff\xfe"),
        Err(ParseError::InvalidUtf8 { pos: 5 })
    ));
    assert!(matches!(
        parse_script_bytes(b"echo \xe2\x82"),
        Err(ParseError::InvalidUtf8 { pos: 5 })
    ));
    assert!(matches!(
        parse_script_bytes(b"echo a\0b"),
        Err(ParseError::NulByte { pos: 6 })
    ));
    assert!(matches!(
        parse_script("echo a\0b"),
        Err(ParseError::NulByte { pos: 6 })
    ));
    assert!(parse_script_bytes("echo café".as_bytes()).is_ok());

    // 5. Extreme numeric strings in redirections and conditionals never panic.
    assert!(parse_script("echo hi 2>&9999999999999999999999999999").is_err());
    let mut sh = ShellState::new();
    let big_num = sh
        .eval_script("[[ 999999999999999999999999999999 -lt 1 ]]")
        .expect("extreme number comparison must parse");
    assert_eq!(big_num.exit_code, 1);
}

#[test]
fn fos_sh_item2_exec_sync_while_limit_ls_find_mkdir_set_tr_and_selftest_stdout() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Stdio};

    // 1. `fos sync --root-image` syncs a real image and fails closed if the image vanishes.
    let base = std::env::temp_dir().join(format!("fos-sh-item2-exec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir base");
    let img_path = base.join("root.ext4");
    let mut img_sh = ShellState::init_or_open_ext4_root(img_path.clone()).expect("init ext4");
    let sync_ok = img_sh.eval_script("fos sync").expect("fos sync ok");
    assert_eq!(sync_ok.exit_code, 0, "stderr={}", sync_ok.stderr);
    assert!(sync_ok.stdout.contains("ext4_sync=ok backend=image"));
    std::fs::remove_file(&img_path).expect("remove image");
    let sync_missing = img_sh.eval_script("fos sync").expect("fos sync missing");
    assert_ne!(
        sync_missing.exit_code, 0,
        "fos sync on missing image must fail"
    );
    assert!(!sync_missing.stdout.contains("ext4_sync=ok"));

    // 2. `while` loop cut off at 10,000 iterations must diagnose truncation and exit non-zero (never 0).
    let mut sh = ShellState::new();
    let inf_loop = sh
        .eval_script("while true; do :; done")
        .expect("while guard");
    assert_eq!(
        inf_loop.exit_code, 1,
        "truncated while loop must exit 1, got {}",
        inf_loop.exit_code
    );
    assert!(
        inf_loop
            .stderr
            .contains("loop iteration limit (10000) exceeded"),
        "truncated while loop must diagnose limit on stderr: {:?}",
        inf_loop.stderr
    );
    let ok_loop = sh
        .eval_script("while false; do :; done")
        .expect("terminating while");
    assert_eq!(ok_loop.exit_code, 0);
    assert!(ok_loop.stderr.is_empty());

    // 3. `ls`, `mkdir`, `set`, and `tr` refuse unknown options / missing operands instead of silently exiting 0.
    let bad_ls = sh.eval_script("ls -Z").expect("ls -Z");
    assert_eq!(bad_ls.exit_code, 2, "ls -Z must fail with exit 2");
    let bad_mkdir = sh.eval_script("mkdir -Z foo").expect("mkdir -Z");
    assert_eq!(bad_mkdir.exit_code, 2, "mkdir -Z must fail with exit 2");
    let bad_set = sh.eval_script("set -Z").expect("set -Z");
    assert_eq!(bad_set.exit_code, 2, "set -Z must fail with exit 2");
    let bad_set_o = sh.eval_script("set -o bogus").expect("set -o bogus");
    assert_eq!(bad_set_o.exit_code, 2, "set -o bogus must fail with exit 2");
    let bad_tr_missing = sh.eval_script("printf hi | tr").expect("tr no args");
    assert_eq!(
        bad_tr_missing.exit_code, 2,
        "tr with no args must exit 2 instead of echoing stdin"
    );
    assert!(bad_tr_missing.stdout.is_empty());
    let bad_tr_opt = sh.eval_script("printf hi | tr -Z a b").expect("tr -Z");
    assert_eq!(bad_tr_opt.exit_code, 2, "tr -Z must exit 2");
    let tr_del = sh
        .eval_script("printf 'banana' | tr -d a")
        .expect("tr -d a");
    assert_eq!(tr_del.exit_code, 0);
    assert_eq!(tr_del.stdout, "bnn");
    let tr_dup = sh
        .eval_script("printf 'a' | tr aa xy")
        .expect("tr duplicate SET1 uses last mapping");
    assert_eq!(tr_dup.exit_code, 0);
    assert_eq!(tr_dup.stdout, "y");

    // 4. `find` on a host tree containing an unreadable directory (when not running as root)
    //    must report the error to stderr and exit 1 instead of silently skipping and exiting 0.
    let find_root = base.join("find_tree");
    let locked_dir = find_root.join("locked");
    std::fs::create_dir_all(&locked_dir).expect("mkdir locked");
    std::fs::write(find_root.join("visible.txt"), "ok\n").expect("write visible");
    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000))
        .expect("chmod 000 locked");
    let unreadable = std::fs::read_dir(&locked_dir).is_err();
    if unreadable {
        let find_res = sh
            .eval_script(&format!("find {}", find_root.display()))
            .expect("find with unreadable dir");
        assert_eq!(
            find_res.exit_code, 1,
            "find over unreadable dir must exit 1, stdout={:?} stderr={:?}",
            find_res.stdout, find_res.stderr
        );
        assert!(
            find_res.stderr.contains("find:"),
            "find over unreadable dir must diagnose on stderr: {:?}",
            find_res.stderr
        );
    }
    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755))
        .expect("restore perms");

    // 5. `fos-sh --run01-self-test` with broken stdout pipe must exit 1 cleanly (never panic 101 or exit 0).
    let bin = env!("CARGO_BIN_EXE_fos-sh");
    let nerve_dir = std::env::var("FOS_REPO_ROOT")
        .map(|r| PathBuf::from(r).join("nerve"))
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nerve"));
    let (pipe_r, pipe_w) = std::io::pipe().expect("create pipe");
    drop(pipe_r);
    let selftest_ro = Command::new(bin)
        .arg("--run01-self-test")
        .arg("--nerve-dir")
        .arg(&nerve_dir)
        .stdout(Stdio::from(pipe_w))
        .stderr(Stdio::piped())
        .output()
        .expect("run fos-sh --run01-self-test with closed stdout pipe");
    assert_eq!(
        selftest_ro.status.code(),
        Some(1),
        "broken stdout pipe on --run01-self-test must exit 1 cleanly, stderr={:?}",
        String::from_utf8_lossy(&selftest_ro.stderr)
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fos_sh_exec_ls_partial_error_while_10000_boundary_and_set_grouped_options() {
    use fos_sh::ext4_volume::{BLOCK_SIZE, Ext4Volume, FIRST_DATA_BLOCK_NUM};

    // 1. `ls` continues past a bad entry/path, prints remaining valid entries, ends with 1;
    //    without `-l`, does not fail on missing size metadata.
    let base = std::env::temp_dir().join(format!("fos-sh-msg58577-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let host_dir = base.join("host_ls");
    std::fs::create_dir_all(&host_dir).expect("mkdir host_ls");
    std::fs::write(host_dir.join("good.txt"), "hello\n").expect("write good.txt");
    let mut sh = ShellState::new();
    let host_partial = sh
        .eval_script(&format!(
            "ls {} {}",
            base.join("does_not_exist").display(),
            host_dir.display()
        ))
        .expect("host ls partial error");
    assert_eq!(host_partial.exit_code, 1);
    assert!(
        host_partial.stdout.contains("good.txt\n"),
        "bad first path must not hide valid second path: stdout={:?} stderr={:?}",
        host_partial.stdout,
        host_partial.stderr
    );
    assert!(host_partial.stderr.contains("ls:"));

    // Ext4 directory containing one corrupt dir-entry inode (ino=9999) before a valid entry (`beta`):
    // - `ls /` (no `-l`) lists both without failing for size (exit 0)
    // - `ls -l /` reports `/alpha` on stderr, still prints `beta`, and exits 1.
    let ext4_img = base.join("ls_partial.ext4");
    let mut vol = Ext4Volume::format_memory(64, "ls-part").expect("format ext4");
    vol.write_file("/alpha", b"111").expect("write alpha");
    vol.write_file("/beta", b"22222").expect("write beta");
    let mut raw = vol.to_bytes();
    let r_off = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
    // Root dir block layout: `.` (12B at +0), `..` (12B at +12), `alpha` at +24, `beta` after it.
    assert_eq!(&raw[r_off + 24 + 8..r_off + 24 + 13], b"alpha");
    raw[r_off + 24..r_off + 28].copy_from_slice(&9999u32.to_le_bytes());
    std::fs::write(&ext4_img, &raw).expect("write ext4 image");
    let mut ext4_sh = ShellState::with_ext4_root(ext4_img).expect("open ext4 root");
    let ext4_plain = ext4_sh.eval_script("ls /").expect("ext4 ls /");
    assert_eq!(
        ext4_plain.exit_code, 0,
        "ls without -l must not fail for size: stderr={:?}",
        ext4_plain.stderr
    );
    assert!(ext4_plain.stdout.contains("beta\n"));
    let ext4_long = ext4_sh.eval_script("ls -l /").expect("ext4 ls -l /");
    assert_eq!(ext4_long.exit_code, 1);
    assert!(
        ext4_long.stdout.contains("beta\n"),
        "ext4 ls -l must still print valid entries after one bad stat: stdout={:?} stderr={:?}",
        ext4_long.stdout,
        ext4_long.stderr
    );
    assert!(ext4_long.stderr.contains("ls: /alpha:"));

    // 2. `while` loop that finishes after exactly 10,000 iterations exits 0; 10,001 is refused.
    let x100 = "x".repeat(100);
    let exact_10000 = format!(
        "a=; b=; while [[ $b != {x100} ]]; do a=\"${{a}}x\"; if [[ $a == {x100} ]]; then a=; b=\"${{b}}x\"; fi; done; echo DONE"
    );
    let res_10000 = sh.eval_script(&exact_10000).expect("10000-round while");
    assert_eq!(
        res_10000.exit_code, 0,
        "exact 10,000-iteration while loop must exit 0: stderr={:?}",
        res_10000.stderr
    );
    assert_eq!(res_10000.stdout, "DONE\n");
    assert!(res_10000.stderr.is_empty());

    let over_10001 = format!(
        "a=; b=; c=0; while [[ $b != {x100} || $c == 0 ]]; do if [[ $b == {x100} ]]; then c=1; else a=\"${{a}}x\"; if [[ $a == {x100} ]]; then a=; b=\"${{b}}x\"; fi; fi; done"
    );
    let res_10001 = sh.eval_script(&over_10001).expect("10001-round while");
    assert_eq!(
        res_10001.exit_code, 1,
        "10,001-iteration while loop must be refused"
    );
    assert!(
        res_10001
            .stderr
            .contains("loop iteration limit (10000) exceeded"),
        "expected limit diagnostic: {:?}",
        res_10001.stderr
    );

    // 3. `set` takes grouped letters apart, supports `-o errexit` / `-eo pipefail`, and refuses
    //    unsupported `-u` / `nounset` specifically by name without partially mutating options.
    let mut sh_set = ShellState::new();
    let grouped_ok = sh_set
        .eval_script("set -eo pipefail; false | true; echo SHOULD_NOT_RUN")
        .expect("set -eo pipefail");
    assert_eq!(grouped_ok.exit_code, 1);
    assert!(
        grouped_ok.stdout.is_empty(),
        "set -eo pipefail must enable both errexit and pipefail: {:?}",
        grouped_ok.stdout
    );
    let off_ok = sh_set
        .eval_script("set +eo pipefail; false | true; echo AFTER")
        .expect("set +eo pipefail");
    assert_eq!(off_ok.exit_code, 0);
    assert_eq!(off_ok.stdout, "AFTER\n");

    let long_errexit = sh_set
        .eval_script("set -o errexit; false; echo AFTER")
        .expect("set -o errexit");
    assert_eq!(long_errexit.exit_code, 1);
    assert!(long_errexit.stdout.is_empty());

    let mut sh_u = ShellState::new();
    let ezo = sh_u
        .eval_script("set -eZo pipefail")
        .expect("set -eZo pipefail");
    assert_eq!(ezo.exit_code, 2);
    assert!(
        ezo.stderr.contains("`-Z`") && !ezo.stderr.contains("`-eZo`"),
        "set -eZo pipefail must name `-Z` specifically, not `-eZo`: {:?}",
        ezo.stderr
    );
    assert!(
        !sh_u.errexit && !sh_u.pipefail,
        "failed set -eZo pipefail must not half-apply -e or pipefail"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fos_sh_ls_long_outside_zone_does_not_follow_symlinks() {
    use std::os::unix::fs::symlink;

    let base = std::env::temp_dir().join(format!("fos-sh-ls-sym-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let real_dir = base.join("real_dir");
    let real_file = base.join("real_file");
    std::fs::create_dir_all(&real_dir).expect("mkdir real_dir");
    std::fs::write(&real_file, "a".repeat(100)).expect("write real_file");
    symlink("real_dir", base.join("link_to_dir")).expect("symlink link_to_dir");
    symlink("real_file", base.join("link_to_file")).expect("symlink link_to_file");
    symlink("no_such_target_here_1234", base.join("dangling")).expect("symlink dangling");

    let mut sh = ShellState::new();
    let res = sh
        .eval_script(&format!("ls -l {}", base.display()))
        .expect("ls -l dir with symlinks");
    assert_eq!(res.exit_code, 0, "stderr={:?}", res.stderr);
    assert!(res.stderr.is_empty(), "unexpected stderr={:?}", res.stderr);

    let lines: Vec<&str> = res.stdout.lines().collect();
    assert!(
        lines.contains(&"-      8 link_to_dir"),
        "link_to_dir must show symlink metadata (not `d` target dir): {lines:?}"
    );
    assert!(
        lines.contains(&"-      9 link_to_file"),
        "link_to_file must show symlink target length 9 (not 100): {lines:?}"
    );
    assert!(
        lines.contains(&"-     24 dangling"),
        "dangling link must show symlink target length 24: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("d ") && l.ends_with(" real_dir")),
        "real_dir must show as directory: {lines:?}"
    );
    assert!(
        lines.contains(&"-    100 real_file"),
        "real_file must show length 100: {lines:?}"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fos_sh_set_u_nounset_and_default_expansion() {
    // 1. `set -euo pipefail` is accepted and enables all three options.
    let mut sh = ShellState::new();
    let ok = sh
        .eval_script("set -euo pipefail; x=ok; echo \"$x\"")
        .expect("set -euo pipefail");
    assert_eq!(ok.exit_code, 0, "stderr={:?}", ok.stderr);
    assert!(ok.stderr.is_empty(), "unexpected stderr={:?}", ok.stderr);
    assert_eq!(ok.stdout, "ok\n");
    assert!(sh.errexit && sh.pipefail && sh.nounset);

    // 2. Unset variable under `set -u` aborts immediately with exit 2, diagnostic on stderr,
    //    and zero stdout from the failing command or anything after it.
    let mut sh = ShellState::new();
    let unset = sh
        .eval_script("set -u; echo $never_set; echo AFTER")
        .expect("set -u unset");
    assert_eq!(unset.exit_code, 2, "stderr={:?}", unset.stderr);
    assert!(
        unset.stdout.is_empty(),
        "unset expansion must not run echo or AFTER: stdout={:?}",
        unset.stdout
    );
    assert!(
        unset.stderr.contains("never_set"),
        "stderr must name the unset variable: {:?}",
        unset.stderr
    );

    // 3. Braced `${x}`, empty-but-set variable, `${x:-default}` and `${x-default}` semantics.
    let mut sh = ShellState::new();
    let defaults = sh
        .eval_script(
            r#"set -u
empty=
val=hello
printf '%s|%s|%s|%s|%s|%s\n' "${u:-def}" "${u-def}" "${empty:-def}" "${empty-def}" "${val:-$also_unset}" "[$empty]"
"#,
        )
        .expect("nounset defaults");
    assert_eq!(defaults.exit_code, 0, "stderr={:?}", defaults.stderr);
    assert_eq!(defaults.stdout, "def|def|def||hello|[]\n");

    // 4. Default expression IS expanded when needed and still enforces `set -u`.
    let mut sh = ShellState::new();
    let bad_def = sh
        .eval_script("set -u; echo \"${u:-$also_unset}\"; echo AFTER")
        .expect("unset inside evaluated default");
    assert_eq!(bad_def.exit_code, 2);
    assert!(bad_def.stdout.is_empty());
    assert!(bad_def.stderr.contains("also_unset"));

    // 5. Unset positional parameter fails under `set -u`; `${2:-d2}`, `$#`, `$@`, `$*`, `$?` work.
    let mut sh = ShellState::new();
    let pos_ok = sh
        .eval_script(
            r#"set -u; f() { printf '%s|%s|%s|%s\n' "$#" "${1:-d1}" "${2-d2}" "$@"; }; f one"#,
        )
        .expect("positional with defaults");
    assert_eq!(pos_ok.exit_code, 0, "stderr={:?}", pos_ok.stderr);
    assert_eq!(pos_ok.stdout, "1|one|d2|one\n");

    let mut sh = ShellState::new();
    let pos_unset = sh
        .eval_script("set -u; f() { echo \"$1:$2\"; }; f one; echo AFTER")
        .expect("unset positional under set -u");
    assert_eq!(pos_unset.exit_code, 2);
    assert!(pos_unset.stdout.is_empty());
    assert!(pos_unset.stderr.contains('2'));

    // 6. `set -o nounset` / `set +o nounset` toggling, plus assignment / `[[` / `for` aborts.
    let mut sh = ShellState::new();
    let toggled = sh
        .eval_script("set -o nounset; set +o nounset; echo \"[$never_set]\"")
        .expect("toggle nounset off");
    assert_eq!(toggled.exit_code, 0, "stderr={:?}", toggled.stderr);
    assert_eq!(toggled.stdout, "[]\n");

    for script in [
        "set -u; a=$unset_asgn; echo AFTER",
        "set -u; if [[ -n $unset_cond ]]; then echo Y; fi; echo AFTER",
        "set -u; for k in $unset_for; do echo $k; done; echo AFTER",
    ] {
        let mut sh = ShellState::new();
        let r = sh.eval_script(script).expect("nounset context abort");
        assert_eq!(r.exit_code, 2, "script={script} stderr={:?}", r.stderr);
        assert!(
            r.stdout.is_empty(),
            "script={script} leaked stdout={:?}",
            r.stdout
        );
    }
}

fn build_hosted_plane_for_test(repo_root: &std::path::Path) -> PathBuf {
    if let Some(explicit) = std::env::var_os("FOS_HOSTED_PLANE_BIN") {
        let p = PathBuf::from(explicit);
        assert!(p.is_file(), "FOS_HOSTED_PLANE_BIN missing: {}", p.display());
        return p;
    }
    let manifest = repo_root.join("crates/services/hosted-plane/Cargo.toml");
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("crates/services/hosted-plane/target"));
    let bin = target_dir.join("debug/hosted-plane");
    let build = std::process::Command::new("cargo")
        .args(["build", "--manifest-path"])
        .arg(&manifest)
        .args(["--locked", "--offline", "-j", "1"])
        .env("CARGO_TARGET_DIR", &target_dir)
        .current_dir(repo_root)
        .output()
        .expect("build hosted-plane for test");
    assert!(
        build.status.success(),
        "cargo build hosted-plane failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    bin
}

#[test]
fn fos_efmqq1_offline_situation_and_service_forms_agree() {
    use fos_sh::plane_client::{JsonVal, parse_json};

    // 1. Disconnected shell: both `fos situation` and `fos situation --json` mark plane unknown
    //    with next command and never an empty list; disconnected `fos service list --json` works.
    let mut off = ShellState::new();
    let off_txt = off.eval_script("fos situation").expect("offline situation");
    let off_js = off
        .eval_script("fos situation --json")
        .expect("offline situation --json");
    assert_eq!(off_txt.exit_code, 0, "stderr={:?}", off_txt.stderr);
    assert_eq!(off_js.exit_code, 0, "stderr={:?}", off_js.stderr);
    let off_parsed = parse_json(off_js.stdout.trim()).expect("parse offline situation --json");
    assert_eq!(off_parsed.get("ok").and_then(JsonVal::as_bool), Some(true));
    let off_data = off_parsed.get("data").expect("offline data");
    assert_eq!(
        off_data
            .get("plane")
            .and_then(|p| p.get("state"))
            .and_then(JsonVal::as_str),
        Some("unknown"),
        "offline plane must be unknown: {}",
        off_js.stdout
    );
    for section in ["running", "degraded", "caller_may_do", "waiting_approvals"] {
        assert_eq!(
            off_data
                .get(section)
                .and_then(|s| s.get("state"))
                .and_then(JsonVal::as_str),
            Some("unknown"),
            "offline section `{section}` must be unknown: {}",
            off_js.stdout
        );
    }
    assert_eq!(
        off_data.get("running").and_then(|r| r.get("services")),
        Some(&JsonVal::Null),
        "offline running.services must be null, never an empty list"
    );
    assert_eq!(
        off_data
            .get("waiting_approvals")
            .and_then(|w| w.get("items")),
        Some(&JsonVal::Null),
        "offline waiting_approvals.items must be null, never an empty list"
    );
    assert!(
        off_txt.stdout.contains("plane=unknown")
            && off_txt.stdout.contains("running state=unknown")
            && off_txt.stdout.contains("degraded state=unknown")
            && off_txt.stdout.contains("caller_may_do state=unknown")
            && off_txt.stdout.contains("waiting_approvals state=unknown")
            && off_txt.stdout.contains("--nerve-sock")
            && off_txt.stdout.contains("shell_local state=known"),
        "offline text situation must mark plane unknown, give next command, and label shell_local:\n{}",
        off_txt.stdout
    );

    // Unreachable configured socket also reports plane=unknown with next command (not empty list).
    let mut dead = ShellState::new();
    dead.set_nerve_socket(PathBuf::from("/tmp/fos-efmqq1-missing-plane.sock"));
    let dead_txt = dead
        .eval_script("fos situation")
        .expect("unreachable situation text");
    let dead_js = dead
        .eval_script("fos situation --json")
        .expect("unreachable situation --json");
    assert_eq!(dead_txt.exit_code, 0, "stderr={:?}", dead_txt.stderr);
    assert_eq!(dead_js.exit_code, 0, "stderr={:?}", dead_js.stderr);
    let dead_parsed = parse_json(dead_js.stdout.trim()).expect("parse unreachable situation");
    assert_eq!(
        dead_parsed
            .get("data")
            .and_then(|d| d.get("plane"))
            .and_then(|p| p.get("state"))
            .and_then(JsonVal::as_str),
        Some("unknown")
    );
    assert!(dead_txt.stdout.contains("plane=unknown"));

    let off_svc_j = off
        .eval_script("fos service list --json")
        .expect("offline service list --json");
    assert_eq!(
        off_svc_j.exit_code, 7,
        "offline fos service list --json must refuse with UNAVAILABLE (7), not invent ready services: stdout={:?} stderr={:?}",
        off_svc_j.stdout, off_svc_j.stderr
    );
    let off_svc_parsed =
        parse_json(off_svc_j.stdout.trim()).expect("parse offline service list --json");
    assert_eq!(
        off_svc_parsed.get("ok").and_then(JsonVal::as_bool),
        Some(false),
        "offline fos service list --json must have ok=false: {}",
        off_svc_j.stdout
    );
    assert_eq!(
        off_svc_parsed
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("PLANE_UNAVAILABLE")
    );
    assert_eq!(
        off_svc_parsed
            .get("error")
            .and_then(|e| e.get("wrote"))
            .and_then(JsonVal::as_str),
        Some("none")
    );
    assert!(
        !off_svc_j.stdout.contains("\"ready\"") && off_svc_j.stdout.contains("--nerve-sock"),
        "offline fos service list --json must not invent ready services and must name next command: {}",
        off_svc_j.stdout
    );
    let off_svc_txt = off
        .eval_script("fos service list")
        .expect("offline service list text");
    assert_eq!(off_svc_txt.exit_code, 7);
    assert!(off_svc_txt.stdout.is_empty());
    assert!(
        off_svc_txt.stderr.contains("PLANE_UNAVAILABLE")
            && off_svc_txt.stderr.contains("--nerve-sock"),
        "offline fos service list text must refuse with PLANE_UNAVAILABLE and next command: {:?}",
        off_svc_txt.stderr
    );
    for svc_cmd in [
        "fos service token example",
        "fos service restart example",
        "fos service fault example",
        "fos service status example --json",
        "echo fake | fos service check-auth example --json",
    ] {
        let r = off.eval_script(svc_cmd).expect("offline service refusal");
        assert_eq!(
            r.exit_code, 7,
            "`{svc_cmd}` without plane must exit 7: stdout={:?} stderr={:?}",
            r.stdout, r.stderr
        );
    }
    assert!(
        !off_txt.stdout.contains("shell_services_ready")
            && !off_js.stdout.contains("shell_services_ready"),
        "fos situation must not emit invented shell_services_ready:\ntext:\n{}\njson:\n{}",
        off_txt.stdout,
        off_js.stdout
    );

    // Existing `services.state` in an ext4 image must be ignored (never invent services)
    // and NEVER deleted.
    {
        use fos_sh::ext4_volume::Ext4Volume;
        let legacy_img =
            std::env::temp_dir().join(format!("fos-sh-legacy-svc-{}.ext4", std::process::id()));
        let _ = std::fs::remove_file(&legacy_img);
        let mut vol = Ext4Volume::create_file(&legacy_img, 128, "legacy").expect("create ext4");
        vol.mkdir_p("/var/lib/fos").expect("mkdir");
        let legacy_bytes = b"STATE\t4\nSVC\texample\tready\t3\t1\t0\tsvc:example:r3:g1:live\n";
        vol.write_file("/var/lib/fos/services.state", legacy_bytes)
            .expect("seed legacy services.state");
        drop(vol);
        let mut leg_sh = ShellState::with_ext4_root(legacy_img.clone()).expect("open legacy ext4");
        let leg_svc = leg_sh
            .eval_script("fos service list --json")
            .expect("legacy offline service list");
        assert_eq!(leg_svc.exit_code, 7);
        let leg_sit = leg_sh
            .eval_script("fos situation")
            .expect("legacy offline situation");
        assert_eq!(leg_sit.exit_code, 0);
        assert!(leg_sit.stdout.contains("running state=unknown"));
        assert!(!leg_sit.stdout.contains("shell_services_ready"));
        // File must still exist untouched on disk!
        let check_vol = Ext4Volume::open_file(&legacy_img).expect("reopen legacy ext4");
        assert_eq!(
            check_vol
                .read_file("/var/lib/fos/services.state")
                .expect("legacy services.state must not be deleted"),
            legacy_bytes
        );
        let _ = std::fs::remove_file(&legacy_img);
    }

    let bad_flag = off
        .eval_script("fos situation --bogus")
        .expect("bad situation flag");
    assert_eq!(bad_flag.exit_code, 2);
}

#[test]
fn fos_efmqq1_live_plane_situation_and_doctor_agree() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Live hosted plane: one running service (`alpha`), one externally killed crashed service
    // (`beta`), and one waiting approval (`op-wf4-wait`). Both `fos situation` and
    // `fos situation --json` must report the exact same facts.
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
    let plane_bin = build_hosted_plane_for_test(&repo_root);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = PathBuf::from("/tmp").join(format!(
        "fp-sit-{}-{:08x}",
        std::process::id(),
        (nanos & 0xffff_ffff) as u32
    ));
    let profile = root.join("profile");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&profile).expect("mkdir profile");
    std::fs::create_dir_all(workspace.join("src")).expect("mkdir workspace");
    std::fs::write(workspace.join("src/app.rs"), "pub fn v() -> u32 { 1 }\n").expect("write app");

    let init = Command::new(&plane_bin)
        .args(["workspace-init", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "--budget",
            "1000",
            "--cleanup-reserve",
            "50",
            "--final-turn-reserve",
            "50",
        ])
        .output()
        .expect("workspace-init");
    assert!(
        init.status.success(),
        "workspace-init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let mut child = Command::new(&plane_bin)
        .args(["workspace-serve", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--timeout-secs", "120"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workspace-serve");
    let child_stdout = child.stdout.take().expect("stdout pipe");
    let _guard = ChildGuard(child);
    let mut ready_line = String::new();
    BufReader::new(child_stdout)
        .read_line(&mut ready_line)
        .expect("read ready line");
    let ready = parse_json(ready_line.trim()).expect("parse ready line");
    let nerve_sock = ready
        .get("nerve_sock")
        .and_then(JsonVal::as_str)
        .expect("nerve_sock");

    let mut sh = ShellState::new();
    sh.set_nerve_socket(PathBuf::from(nerve_sock));

    let s_alpha = sh
        .eval_script("fos service start alpha --json")
        .expect("start alpha");
    assert_eq!(s_alpha.exit_code, 0, "stderr={:?}", s_alpha.stderr);
    let s_beta = sh
        .eval_script("fos service start beta --json")
        .expect("start beta");
    assert_eq!(s_beta.exit_code, 0, "stderr={:?}", s_beta.stderr);
    let beta_pid = parse_json(s_beta.stdout.trim())
        .expect("parse start beta")
        .get("data")
        .and_then(|d| d.get("pid"))
        .and_then(JsonVal::as_i64)
        .expect("beta pid");
    assert!(beta_pid > 0);

    // Kill `beta` from outside the plane (`SIGKILL`) and wait until it exits.
    let kill_st = Command::new("kill")
        .args(["-9", &beta_pid.to_string()])
        .status()
        .expect("kill -9 beta");
    assert!(kill_st.success(), "kill -9 beta failed");
    for _ in 0..40 {
        let alive = Command::new("kill")
            .args(["-0", &beta_pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !alive {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    // Issue one waiting approval challenge.
    let chall = sh
        .eval_script(
            r#"fos approval challenge op-wf4-wait service.fault '{"name":"alpha"}' rollback-by-start nonce-wf4-1"#,
        )
        .expect("approval challenge");
    assert_eq!(chall.exit_code, 0, "stderr={:?}", chall.stderr);

    // Run both text and `--json` forms of `fos situation`.
    let txt = sh.eval_script("fos situation").expect("fos situation text");
    let js = sh
        .eval_script("fos situation --json")
        .expect("fos situation --json");
    // Every source answers. The code is the one of `fos doctor`, which finds the dead service.
    let doctor = sh.eval_script("fos doctor").expect("fos doctor text");
    assert_eq!(doctor.exit_code, 13, "stderr={:?}", doctor.stderr);
    assert_eq!(txt.exit_code, 13, "stderr={:?}", txt.stderr);
    assert_eq!(js.exit_code, 13, "stderr={:?}", js.stderr);

    let parsed = parse_json(js.stdout.trim()).expect("parse situation --json");
    assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(true));
    let data = parsed.get("data").expect("situation data");

    // Existing workspace.situation compatibility field preserved.
    assert_eq!(
        data.get("root_budget")
            .and_then(|b| b.get("available"))
            .and_then(JsonVal::as_i64),
        Some(900)
    );

    // Running: 1/2 ready (`alpha` ready, `beta` crashed).
    let running = data.get("running").expect("running section");
    assert_eq!(
        running.get("state").and_then(JsonVal::as_str),
        Some("known")
    );
    assert_eq!(
        running.get("services_ready").and_then(JsonVal::as_i64),
        Some(1)
    );
    assert_eq!(
        running.get("services_total").and_then(JsonVal::as_i64),
        Some(2)
    );
    assert!(
        txt.stdout.contains("plane=connected")
            && txt
                .stdout
                .contains("running state=known services_ready=1/2")
            && txt.stdout.contains("alpha:ready")
            && !txt.stdout.contains("\nservices_ready=4/4"),
        "text situation must report real plane running services (1/2) and not shell 4/4:\n{}",
        txt.stdout
    );

    // Degraded: `beta` crashed + local crash record captured.
    let degraded = data.get("degraded").expect("degraded section");
    assert_eq!(
        degraded.get("state").and_then(JsonVal::as_str),
        Some("known")
    );
    let deg_svcs = degraded
        .get("services")
        .and_then(JsonVal::as_array)
        .expect("degraded services array");
    assert!(
        deg_svcs
            .iter()
            .any(|s| s.get("name").and_then(JsonVal::as_str) == Some("beta")
                && s.get("state").and_then(JsonVal::as_str) == Some("crashed")),
        "beta must appear in degraded.services: {}",
        js.stdout
    );
    assert!(
        degraded
            .get("crashes")
            .and_then(|c| c.get("count"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0)
            >= 1,
        "crashed beta must appear in degraded.crashes: {}",
        js.stdout
    );
    assert!(
        txt.stdout.contains("degraded state=known")
            && txt.stdout.contains("beta:crashed")
            && txt.stdout.contains("crashes=1"),
        "text situation must show degraded beta and crash count:\n{}",
        txt.stdout
    );

    // Caller may do: explicit unknown for missing capability-list method, known posture/budget,
    // and withheld capsule field surfaced without leaking any secret value.
    let caller = data.get("caller_may_do").expect("caller_may_do section");
    assert_eq!(
        caller.get("state").and_then(JsonVal::as_str),
        Some("unknown")
    );
    assert_eq!(
        caller
            .get("capabilities")
            .and_then(|c| c.get("state"))
            .and_then(JsonVal::as_str),
        Some("unknown")
    );
    assert_eq!(
        caller
            .get("posture")
            .and_then(|p| p.get("state"))
            .and_then(JsonVal::as_str),
        Some("known")
    );
    assert_eq!(
        caller
            .get("capsule")
            .and_then(|c| c.get("state"))
            .and_then(JsonVal::as_str),
        Some("known")
    );
    assert_eq!(
        caller
            .get("posture")
            .and_then(|p| p.get("session_mode"))
            .and_then(JsonVal::as_str),
        Some("participates")
    );
    assert!(
        txt.stdout.contains("caller_may_do state=unknown")
            && txt.stdout.contains("posture_state=known")
            && txt.stdout.contains("session_mode=participates")
            && txt.stdout.contains(":withheld"),
        "text situation must show caller_may_do unknown + known posture + session_mode + withheld capsule field:\n{}",
        txt.stdout
    );
    assert!(
        !txt.stdout.contains("CAPSULE_SECRET_CANARY")
            && !js.stdout.contains("CAPSULE_SECRET_CANARY"),
        "secret canary must never leak into situation output"
    );

    // Waiting approvals: comes strictly from `approval.list` (never scanning Witness logs).
    // When `approval.list` exists, shows `waiting_for_decision` (`op-wf4-wait`); until it lands
    // on the plane, reports honest `unknown` with reason naming `approval.list` and `items=null`.
    let waiting = data
        .get("waiting_approvals")
        .expect("waiting_approvals section");
    match waiting.get("state").and_then(JsonVal::as_str) {
        Some("known") => {
            assert_eq!(waiting.get("count").and_then(JsonVal::as_i64), Some(1));
            assert_eq!(
                waiting
                    .get("waiting_for_decision")
                    .and_then(JsonVal::as_i64),
                Some(1)
            );
            let w_items = waiting
                .get("items")
                .and_then(JsonVal::as_array)
                .expect("waiting items");
            assert_eq!(w_items.len(), 1);
            assert_eq!(
                w_items[0].get("operation_id").and_then(JsonVal::as_str),
                Some("op-wf4-wait")
            );
            assert!(
                txt.stdout.contains("waiting_approvals state=known count=1")
                    && txt.stdout.contains("op-wf4-wait"),
                "text situation must show waiting approval op-wf4-wait:\n{}",
                txt.stdout
            );
        }
        Some("unknown") => {
            let reason = waiting
                .get("reason")
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            assert!(
                reason.contains("approval.list"),
                "unknown waiting_approvals must explain missing approval.list: {}",
                js.stdout
            );
            assert_eq!(waiting.get("items"), Some(&JsonVal::Null));
            assert!(
                txt.stdout.contains("waiting_approvals state=unknown")
                    && txt.stdout.contains("approval.list"),
                "text situation must match unknown waiting_approvals:\n{}",
                txt.stdout
            );
        }
        other => panic!(
            "unexpected waiting_approvals state {other:?}: {}",
            js.stdout
        ),
    }

    // Shell-local state explicitly labeled and never invents shell services.
    assert_eq!(
        data.get("shell_local")
            .and_then(|s| s.get("scope"))
            .and_then(JsonVal::as_str),
        Some("shell_local")
    );
    assert!(txt.stdout.contains("shell_local state=known"));
    assert!(
        !txt.stdout.contains("shell_services_ready") && !js.stdout.contains("shell_services_ready"),
        "fos situation must never invent shell_services_ready"
    );

    // 3. `fos doctor` text vs `--json`: corrupt `atlas.view` on disk so `atlas_witness_agreement`
    //    fails, and verify text names the failed check, invariant, and repair action just like JSON.
    let atlas_view = profile.join("atlas.view");
    std::fs::write(&atlas_view, b"corrupted-atlas-view-for-doctor-test\n")
        .expect("corrupt atlas.view");
    let doc_txt = sh.eval_script("fos doctor").expect("fos doctor text");
    let doc_js = sh
        .eval_script("fos doctor --json")
        .expect("fos doctor --json");
    assert_eq!(doc_txt.exit_code, 13, "stderr={:?}", doc_txt.stderr);
    assert_eq!(doc_js.exit_code, 13, "stderr={:?}", doc_js.stderr);
    let doc_parsed = parse_json(doc_js.stdout.trim()).expect("parse doctor --json");
    assert_eq!(
        doc_parsed
            .get("data")
            .and_then(|d| d.get("overall_status"))
            .and_then(JsonVal::as_str),
        Some("failed")
    );
    assert!(
        doc_txt.stdout.contains("doctor status=failed")
            && doc_txt.stdout.contains("atlas_witness_agreement")
            && doc_txt.stdout.contains("repair="),
        "fos doctor text must surface failed check and repair action just like --json:\n{}",
        doc_txt.stdout
    );

    drop(_guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fos_efmqq1_wf4_and_wf6_hosted_e2e() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::process::Command;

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
    let script = repo_root.join("scripts/test_wf_e2e.py");
    assert!(
        script.is_file(),
        "missing workflow harness script: {}",
        script.display()
    );

    // 1. Unit tests for the step runner and its verdicts (zero cases, did-not-run never passes
    //    or exits 0, missing owner_bead rejected, failed exits 1, all passed exits 0).
    let unit = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .arg("--self-test")
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_wf_e2e.py --self-test");
    assert!(
        unit.status.success(),
        "test_wf_e2e.py --self-test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&unit.stdout),
        String::from_utf8_lossy(&unit.stderr)
    );

    // 2. Live Hosted WF-4 and WF-6 run against real `hosted-plane` processes using only public
    //    `fos` commands, ending with outside-the-plane checks on files, processes, and Witness.
    let plane_bin = build_hosted_plane_for_test(&repo_root);
    let out = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .arg("--bin")
        .arg(&bin)
        .arg("--hosted-plane")
        .arg(&plane_bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_wf_e2e.py");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report = parse_json(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "test_wf_e2e.py did not emit valid JSON ({e}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )
    });
    assert_eq!(
        report.get("evidence_class").and_then(JsonVal::as_str),
        Some("Hosted"),
        "expected Hosted evidence_class: {stdout}"
    );
    let counts = report.get("counts").expect("report.counts");
    let total = counts
        .get("steps_total")
        .and_then(JsonVal::as_i64)
        .unwrap_or(0);
    let passed = counts
        .get("steps_passed")
        .and_then(JsonVal::as_i64)
        .unwrap_or(0);
    let failed = counts
        .get("steps_failed")
        .and_then(JsonVal::as_i64)
        .unwrap_or(-1);
    let dnr = counts
        .get("steps_did_not_run")
        .and_then(JsonVal::as_i64)
        .unwrap_or(-1);
    let failed_steps: Vec<String> = report
        .get("steps")
        .and_then(JsonVal::as_array)
        .unwrap_or(&[])
        .iter()
        .filter(|s| s.get("status").and_then(JsonVal::as_str) == Some("failed"))
        .map(JsonVal::to_json_string)
        .collect();
    assert_eq!(
        failed, 0,
        "WF-4/WF-6 had failing step(s): {failed_steps:?}\nstderr:\n{stderr}"
    );
    assert!(total >= 10, "expected full WF-4+WF-6 steps: {stdout}");
    assert!(
        passed >= 8,
        "expected implemented WF-4+WF-6 steps to pass: {stdout}"
    );
    assert_eq!(
        passed + failed + dnr,
        total,
        "step counts must partition total without counting did-not-run as passed: {stdout}"
    );

    // Every `did-not-run` step must name an owning bead (`fos-...`), never count as passed,
    // and force the script to exit non-zero (exit 2) with verdict `did-not-run`.
    let steps = report
        .get("steps")
        .and_then(JsonVal::as_array)
        .expect("report.steps");
    for step in steps {
        if step.get("status").and_then(JsonVal::as_str) == Some("did-not-run") {
            let owner = step
                .get("owner_bead")
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            assert!(
                owner.starts_with("fos-") && owner.len() > 4,
                "did-not-run step missing owning bead: {}",
                step.to_json_string()
            );
        }
    }
    let verdict = report.get("verdict").and_then(JsonVal::as_str);
    if dnr > 0 {
        assert_eq!(
            out.status.code(),
            Some(2),
            "script with did-not-run steps must exit 2, never 0: {stdout}"
        );
        assert_eq!(verdict, Some("did-not-run"));
    } else {
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(verdict, Some("passed"));
    }
}

#[test]
fn fos_zone_honest_builtin_jail_no_invented_authority_and_legacy_state() {
    use fos_sh::ext4_volume::Ext4Volume;
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let fos_sh_bin = env!("CARGO_BIN_EXE_fos-sh");
    let img_path = PathBuf::from(format!(
        "/tmp/fos-sh-zone-honest-{}-{}.ext4",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    struct CleanupFile(PathBuf);
    impl Drop for CleanupFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cleanup = CleanupFile(img_path.clone());

    // 1. Fresh ext4 root: create/list/status advertise `confinement=builtin-jail` and
    //    `docs/spec/hosted-confinement.md`, never fake `region=`/`gen=`/`token=`, and
    //    refuse `fos zone token` and `fos zone check-auth` as unknown actions (exit 2).
    let script1 = "\
fos zone create dev\n\
fos zone list\n\
fos zone status dev\n\
fos zone token dev; echo TOKEN_RC=$?\n\
echo zone:dev:r100:g1:live | fos zone check-auth dev; echo CHECK_RC=$?\n\
fos zone destroy dev\n";
    let mut run1 = Command::new(fos_sh_bin)
        .args(["--root-image", img_path.to_str().unwrap(), "--init-root"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run1");
    run1.stdin
        .as_mut()
        .unwrap()
        .write_all(script1.as_bytes())
        .unwrap();
    let out1 = run1.wait_with_output().expect("wait run1");
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(
        out1.status.success(),
        "run1 failed:\nstdout:\n{stdout1}\nstderr:\n{stderr1}"
    );
    for prefix in ["created=dev ", "dev state=open ", "zone=dev state=open "] {
        let line = stdout1
            .lines()
            .find(|l| l.starts_with(prefix))
            .unwrap_or_else(|| panic!("missing `{prefix}` line in:\n{stdout1}"));
        assert!(
            line.contains("confinement=builtin-jail")
                && line.contains("docs/spec/hosted-confinement.md"),
            "zone output must state builtin-jail and spec path: `{line}`"
        );
        for forbidden in ["region=", "gen=", "token=", "zone:dev:"] {
            assert!(
                !line.contains(forbidden),
                "zone output must not fabricate `{forbidden}`: `{line}`"
            );
        }
    }
    assert!(
        stdout1.contains("TOKEN_RC=2") && stdout1.contains("CHECK_RC=2"),
        "removed token/check-auth must fail with exit 2:\nstdout:\n{stdout1}\nstderr:\n{stderr1}"
    );
    assert!(
        !stdout1.contains("AUTHORIZED"),
        "removed check-auth must never answer AUTHORIZED:\n{stdout1}"
    );
    let destroy_line = stdout1
        .lines()
        .find(|l| l.starts_with("destroyed=dev"))
        .unwrap_or_else(|| panic!("missing destroyed=dev in:\n{stdout1}"));
    assert!(
        !destroy_line.contains("retired_region=") && !destroy_line.contains("retired_token="),
        "destroy must not print invented region/token: `{destroy_line}`"
    );

    // 2. Legacy `/var/lib/fos/zones.state` with `ZSTATE`, `ZREVOKED`, and old columns
    //    must open cleanly, keep a destroyed (`closed`) zone destroyed, and omit the
    //    removed columns on the next write.
    {
        let mut vol = Ext4Volume::open_file(&img_path).expect("open ext4 for legacy state");
        vol.mkdir_p("/var/lib/fos").unwrap();
        vol.mkdir_p("/zones/alive/etc").unwrap();
        vol.write_file(
            "/zones/alive/etc/os-release",
            b"NAME=\"Legacy Alive\"\nZONE=\"alive\"\n",
        )
        .unwrap();
        vol.mkdir_p("/zones/dead/etc").unwrap();
        vol.write_file(
            "/zones/dead/etc/os-release",
            b"NAME=\"Legacy Dead\"\nZONE=\"dead\"\n",
        )
        .unwrap();
        let legacy = "\
ZSTATE\t105\n\
ZONE\talive\tfrankenos:minimal\t/zones/alive\trw\topen\t100\t1\t3\tconfined_builtin\tzone:alive:r100:g1:live\t-\t-\n\
ZONE\tdead\tfrankenos:minimal\t/zones/dead\trw\tclosed\t0\t1\t1\tconfined_builtin\t-\t-\t-\n\
ZREVOKED\tzone:dead:r101:g1:live\n";
        vol.write_file("/var/lib/fos/zones.state", legacy.as_bytes())
            .unwrap();
    }
    let script2 = "\
fos zone status alive\n\
fos zone status dead\n\
fos zone exec dead -- cat /etc/os-release; echo DEAD_RC=$?\n\
fos zone exec alive -- cat /etc/os-release\n";
    let mut run2 = Command::new(fos_sh_bin)
        .args(["--root-image", img_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run2");
    run2.stdin
        .as_mut()
        .unwrap()
        .write_all(script2.as_bytes())
        .unwrap();
    let out2 = run2.wait_with_output().expect("wait run2");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        out2.status.success(),
        "legacy zones.state failed to open:\nstdout:\n{stdout2}\nstderr:\n{stderr2}"
    );
    assert!(
        stdout2.contains("zone=alive state=open ")
            && stdout2.contains("execs=3")
            && stdout2.contains("zone=dead state=closed ")
            && stdout2.contains("DEAD_RC=4")
            && stderr2.contains("ZONE_CLOSED")
            && stdout2.contains("NAME=\"Legacy Alive\""),
        "legacy state open/destroyed check failed:\nstdout:\n{stdout2}\nstderr:\n{stderr2}"
    );
    // Next write (triggered by `fos zone exec alive`) must omit ZSTATE, ZREVOKED, and old columns.
    let rewritten_bytes = Ext4Volume::open_file(&img_path)
        .expect("reopen ext4")
        .read_file("/var/lib/fos/zones.state")
        .expect("read rewritten zones.state");
    let rewritten = String::from_utf8(rewritten_bytes).expect("utf8 zones.state");
    for old_marker in [
        "ZSTATE",
        "ZREVOKED",
        "zone:alive:r100:g1:live",
        "zone:dead:r101:g1:live",
        "ZONE\t",
    ] {
        assert!(
            !rewritten.contains(old_marker),
            "rewritten zones.state must omit `{old_marker}`:\n{rewritten}"
        );
    }
    // Re-opening after rewrite preserves both `alive` (execs=4) and `dead` (closed).
    let out2b = Command::new(fos_sh_bin)
        .args([
            "--root-image",
            img_path.to_str().unwrap(),
            "-c",
            "fos zone status alive && fos zone status dead",
        ])
        .output()
        .expect("run2b");
    let stdout2b = String::from_utf8_lossy(&out2b.stdout);
    assert!(
        out2b.status.success()
            && stdout2b.contains("zone=alive state=open ")
            && stdout2b.contains("execs=4")
            && stdout2b.contains("zone=dead state=closed "),
        "rewritten zones.state reopen failed:\n{stdout2b}"
    );

    // 3. `fos zone create` without a root volume and without `--image` must create a real
    //    folder on disk (not just an in-memory table row) and jail built-ins inside it.
    let script3 = "\
fos zone create localz\n\
fos zone exec localz -- cat /etc/os-release\n\
fos zone exec localz -- sh -c 'echo inside_real_folder > /home/agent/real.txt'\n\
fos zone exec localz -- cat /../../etc/passwd; echo ESC_RC=$?\n";
    let mut run3 = Command::new(fos_sh_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run3");
    run3.stdin
        .as_mut()
        .unwrap()
        .write_all(script3.as_bytes())
        .unwrap();
    let out3 = run3.wait_with_output().expect("wait run3");
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    let stderr3 = String::from_utf8_lossy(&out3.stderr);
    assert!(
        out3.status.success(),
        "host fixture zone create/exec failed:\nstdout:\n{stdout3}\nstderr:\n{stderr3}"
    );
    let created3 = stdout3
        .lines()
        .find(|l| l.starts_with("created=localz "))
        .unwrap_or_else(|| panic!("missing created=localz in:\n{stdout3}"));
    assert!(
        created3.contains("lasts=this-shell"),
        "host-folder zone create without root volume must advertise `lasts=this-shell`: `{created3}`"
    );
    let host_root = created3
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("host_root="))
        .unwrap_or_else(|| panic!("created=localz must report host_root=<dir>: `{created3}`"));
    let host_dir = PathBuf::from(host_root);
    assert!(
        host_dir.is_dir() && host_dir.join("etc/os-release").is_file(),
        "host_root `{host_root}` must be a real directory with etc/os-release"
    );
    assert_eq!(
        std::fs::read_to_string(host_dir.join("home/agent/real.txt"))
            .expect("read file written inside real host zone folder"),
        "inside_real_folder\n"
    );
    assert!(
        stdout3.contains("ZONE=\"localz\"")
            && stdout3.contains("ESC_RC=1")
            && stderr3.contains("PERMISSION_DENIED"),
        "host fixture zone exec/jail check failed:\nstdout:\n{stdout3}\nstderr:\n{stderr3}"
    );
    if let Some(parent) = host_dir.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

struct MockPlaneServer {
    sock: PathBuf,
    dir: PathBuf,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockPlaneServer {
    fn start<F>(tag: &str, responder: F) -> Self
    where
        F: Fn(&str, &str, &fos_sh::plane_client::JsonVal) -> String + Send + 'static,
    {
        use std::os::unix::fs::DirBuilderExt as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!("/tmp/fos-p2-{}-{tag}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("create mock plane dir");
        let sock = dir.join("nerve.sock");
        Self::listen(sock, dir, responder)
    }

    /// Another socket in the folder of this server, which removes the folder at its end.
    fn beside<F>(&self, name: &str, responder: F) -> Self
    where
        F: Fn(&str, &str, &fos_sh::plane_client::JsonVal) -> String + Send + 'static,
    {
        let nothing = self.dir.join(format!("no-{name}"));
        Self::listen(self.dir.join(name), nothing, responder)
    }

    fn listen<F>(sock: PathBuf, dir: PathBuf, responder: F) -> Self
    where
        F: Fn(&str, &str, &fos_sh::plane_client::JsonVal) -> String + Send + 'static,
    {
        use fos_sh::plane_client::{JsonVal, parse_json};
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = UnixListener::bind(&sock).expect("bind the socket of a mock plane");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = conn else {
                    break;
                };
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().expect("clone sock"));
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let req = parse_json(line.trim()).expect("parse mock plane request");
                let req_id = req
                    .get("request_id")
                    .and_then(JsonVal::as_str)
                    .expect("request_id");
                let method = req.get("method").and_then(JsonVal::as_str).expect("method");
                let reply = responder(req_id, method, &req);
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.write_all(b"\n");
                let _ = stream.flush();
            }
        });
        Self {
            sock,
            dir,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockPlaneServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&self.sock);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn mock_ok_envelope(req_id: &str, data: fos_sh::plane_client::JsonVal) -> String {
    use fos_sh::plane_client::JsonVal;
    JsonVal::obj(vec![
        ("ok", JsonVal::Bool(true)),
        ("tool_version", JsonVal::s("0.1.0")),
        ("data", data),
        (
            "meta",
            JsonVal::obj(vec![
                ("request_id", JsonVal::s(req_id)),
                ("embedding", JsonVal::s("Hosted")),
                ("adapter", JsonVal::s("unix-domain-socket")),
                ("surface", JsonVal::s("fos")),
                ("kernel_fencing", JsonVal::Bool(false)),
                ("posture", JsonVal::s("COOPERATIVE_GATE")),
            ]),
        ),
        ("warnings", JsonVal::Arr(Vec::new())),
        ("commands", JsonVal::Arr(Vec::new())),
    ])
    .to_json_string()
}

fn mock_err_envelope(req_id: &str, code: &str, class: &str, message: &str) -> String {
    use fos_sh::plane_client::JsonVal;
    JsonVal::obj(vec![
        ("ok", JsonVal::Bool(false)),
        ("tool_version", JsonVal::s("0.1.0")),
        ("data", JsonVal::Null),
        (
            "meta",
            JsonVal::obj(vec![
                ("request_id", JsonVal::s(req_id)),
                ("embedding", JsonVal::s("Hosted")),
                ("adapter", JsonVal::s("unix-domain-socket")),
                ("surface", JsonVal::s("fos")),
                ("kernel_fencing", JsonVal::Bool(false)),
                ("posture", JsonVal::s("COOPERATIVE_GATE")),
            ]),
        ),
        (
            "error",
            JsonVal::obj(vec![
                ("code", JsonVal::s(code)),
                ("class", JsonVal::s(class)),
                ("message", JsonVal::s(message)),
            ]),
        ),
    ])
    .to_json_string()
}

fn corrupt_json_path(
    val: &mut fos_sh::plane_client::JsonVal,
    path: &str,
    replace_wrong_type: bool,
) {
    use fos_sh::plane_client::JsonVal;
    let parts: Vec<&str> = path.split('.').collect();
    fn mutate(cur: &mut JsonVal, parts: &[&str], wrong_type: bool) {
        let Some((head, tail)) = parts.split_first() else {
            return;
        };
        if let Some((arr_key, idx_rest)) = head.split_once('[') {
            let idx: usize = idx_rest.trim_end_matches(']').parse().expect("index");
            if let JsonVal::Obj(fields) = cur
                && let Some((_, JsonVal::Arr(items))) =
                    fields.iter_mut().find(|(k, _)| k == arr_key)
                && let Some(item) = items.get_mut(idx)
            {
                mutate(item, tail, wrong_type);
            }
            return;
        }
        if let JsonVal::Obj(fields) = cur {
            if tail.is_empty() {
                if wrong_type {
                    if let Some((_, slot)) = fields.iter_mut().find(|(k, _)| k == head) {
                        *slot = match slot {
                            JsonVal::Obj(_) => JsonVal::Int(999),
                            _ => JsonVal::Obj(vec![]),
                        };
                    }
                } else {
                    fields.retain(|(k, _)| k != head);
                }
            } else if let Some((_, next)) = fields.iter_mut().find(|(k, _)| k == head) {
                mutate(next, tail, wrong_type);
            }
        }
    }
    mutate(val, &parts, replace_wrong_type);
}

fn remove_json_path(val: &mut fos_sh::plane_client::JsonVal, path: &str) {
    corrupt_json_path(val, path, false);
}

#[test]
fn fos_situation_missing_field_never_invents_zero_or_false_table() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    let h = format!("blake3:{}", "ab".repeat(32));
    let mut base: BTreeMap<String, JsonVal> = BTreeMap::new();
    base.insert(
        "service.list".into(),
        JsonVal::obj(vec![
            ("count", JsonVal::Int(1)),
            (
                "services",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("name", JsonVal::s("alpha")),
                    ("state", JsonVal::s("ready")),
                    ("alive", JsonVal::Bool(true)),
                    ("pid", JsonVal::Int(42)),
                    ("region_id", JsonVal::Int(1)),
                    ("generation", JsonVal::Int(1)),
                    ("restarts", JsonVal::Int(0)),
                    ("token_active", JsonVal::Bool(true)),
                ])]),
            ),
            ("revoked_total", JsonVal::Int(0)),
        ]),
    );
    base.insert(
        "workspace.situation".into(),
        JsonVal::obj(vec![
            ("witness_head_seq", JsonVal::Int(9)),
            ("atlas_cut_digest", JsonVal::s(&h)),
            ("registered_agents", JsonVal::Int(2)),
            (
                "active_leases",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("lease_id", JsonVal::s("l1")),
                    ("holder", JsonVal::s("op")),
                    ("fence_token", JsonVal::Int(1)),
                ])]),
            ),
            (
                "branches",
                JsonVal::Arr(vec![JsonVal::obj(vec![("branch", JsonVal::s("b1"))])]),
            ),
            (
                "root_budget",
                JsonVal::obj(vec![
                    ("total_grant", JsonVal::Int(100)),
                    ("spent", JsonVal::Int(10)),
                    ("available", JsonVal::Int(87)),
                ]),
            ),
        ]),
    );
    base.insert(
        "crash.list".into(),
        JsonVal::obj(vec![
            ("count", JsonVal::Int(2)),
            ("harvested_count", JsonVal::Int(1)),
            (
                "crashes",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("crash_id", JsonVal::s("c1")),
                    ("component", JsonVal::s("beta")),
                    ("kind", JsonVal::s("worker")),
                    ("trap_or_signal", JsonVal::s("SIGABRT")),
                ])]),
            ),
            ("vault_unlocked", JsonVal::Bool(false)),
            ("external_egress_bytes", JsonVal::Int(0)),
        ]),
    );
    base.insert(
        "plane.doctor".into(),
        JsonVal::obj(vec![
            ("overall_status", JsonVal::s("passed")),
            ("services_ready", JsonVal::Int(1)),
            ("services_total", JsonVal::Int(1)),
            ("observed_reads", JsonVal::Int(3)),
            ("observed_writes", JsonVal::Int(0)),
            ("tree_unchanged", JsonVal::Bool(true)),
            ("logs", logs_in_order()),
            (
                "findings",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("check_id", JsonVal::s("chk1")),
                    ("invariant", JsonVal::s("FOS-INV-01")),
                    ("severity", JsonVal::s("info")),
                    ("status", JsonVal::s("passed")),
                    ("detail", JsonVal::s("ok")),
                    ("missing_prerequisites", JsonVal::Arr(vec![])),
                ])]),
            ),
        ]),
    );
    base.insert(
        "plane.confinement".into(),
        JsonVal::obj(vec![
            ("os", JsonVal::s("linux")),
            ("achieved_level", JsonVal::s("COOPERATIVE_GATE")),
            ("broker_active", JsonVal::Bool(true)),
            ("kernel_fencing", JsonVal::Bool(false)),
        ]),
    );
    base.insert(
        "exposure.status".into(),
        JsonVal::obj(vec![
            ("available", JsonVal::Int(475)),
            ("spent", JsonVal::Int(20)),
            ("unsettled_exposure_total", JsonVal::Int(5)),
            ("conserved", JsonVal::Bool(true)),
            ("live_capture_seq", JsonVal::Int(9)),
        ]),
    );
    base.insert(
        "capsule.assemble".into(),
        JsonVal::obj(vec![
            ("witness_seq", JsonVal::Int(9)),
            ("live_capture_seq", JsonVal::Int(9)),
            ("receipt_verified", JsonVal::Bool(true)),
            (
                "fields",
                JsonVal::obj(vec![(
                    "caller_zone",
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("Known")),
                        ("value", JsonVal::s("z1")),
                    ]),
                )]),
            ),
        ]),
    );
    base.insert(
        "approval.list".into(),
        JsonVal::obj(vec![
            ("waiting_for_decision", JsonVal::Int(7)),
            ("ready_to_use", JsonVal::Int(2)),
            ("total", JsonVal::Int(9)),
            ("truncated", JsonVal::Bool(true)),
            ("others_count", JsonVal::Int(3)),
            (
                "entries",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("operation_id", JsonVal::s("op-1")),
                    ("proposer_id", JsonVal::s("alice")),
                    ("effect_method", JsonVal::s("service.stop")),
                    ("effect_identity", JsonVal::s("al\u{202e}pha\u{1b}[2K\nx")),
                    ("expires_at_ms", JsonVal::Int(99_999)),
                    ("admitted_count", JsonVal::Int(1)),
                    ("ready_for_execution", JsonVal::Bool(false)),
                ])]),
            ),
        ]),
    );

    let active_drop: Arc<Mutex<Option<(String, String, bool)>>> = Arc::new(Mutex::new(None));
    let base_bg = base.clone();
    let drop_bg = Arc::clone(&active_drop);
    let server = MockPlaneServer::start("sit", move |req_id, method, _| {
        let mut payload = base_bg
            .get(method)
            .cloned()
            .unwrap_or_else(|| JsonVal::obj(vec![]));
        if let Some((drop_method, drop_field, wrong_type)) = drop_bg.lock().unwrap().as_ref()
            && drop_method == method
        {
            corrupt_json_path(&mut payload, drop_field, *wrong_type);
        }
        mock_ok_envelope(req_id, payload)
    });

    let run_both = |expected_exit: i32| {
        let mut sh = ShellState::new();
        sh.set_nerve_socket(server.sock.clone());
        let js = sh.eval_script("fos situation --json").expect("sit json");
        let txt = sh.eval_script("fos situation").expect("sit txt");
        assert_eq!(js.exit_code, expected_exit, "stderr={}", js.stderr);
        assert_eq!(txt.exit_code, expected_exit, "stderr={}", txt.stderr);
        let parsed = parse_json(js.stdout.trim()).expect("parse sit json");
        if expected_exit == 0 {
            assert_eq!(parsed.get("ok"), Some(&JsonVal::Bool(true)));
        } else {
            assert_eq!(parsed.get("ok"), Some(&JsonVal::Bool(false)));
            assert_eq!(
                parsed
                    .get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(JsonVal::as_str),
                Some("PARTIAL_SITUATION")
            );
            assert_eq!(
                parsed
                    .get("error")
                    .and_then(|e| e.get("class"))
                    .and_then(JsonVal::as_str),
                Some("partial")
            );
            assert!(
                txt.stderr.contains("PARTIAL_SITUATION"),
                "partial situation text must note PARTIAL_SITUATION on stderr: {:?}",
                txt.stderr
            );
        }
        let data = parsed.get("data").expect("data").clone();
        (data, txt.stdout)
    };

    // Baseline: every section known, waiting_approvals uses plane count (7) not entries.len() (1).
    let (base_data, base_txt) = run_both(0);
    assert_eq!(
        base_data
            .get("waiting_approvals")
            .and_then(|w| w.get("count"))
            .and_then(JsonVal::as_i64),
        Some(7),
        "baseline must use plane count (7), not entries.len() (1)"
    );
    assert!(
        base_txt.contains(
            "waiting_approvals state=known count=7 ready_to_use=2 others=3 truncated=true "
        ) && base_txt.contains("degraded state=known count=2"),
        "baseline text mismatch:\n{base_txt}"
    );
    // Somebody else chose the name, and it does not steer this terminal.
    let named = "op-1(service.stop:al\\u{202e}pha\\u{1b}[2K\\u{a}x proposer=alice";
    assert!(base_txt.contains(named), "{base_txt:?}");

    struct SitDropCase<'a> {
        method: &'a str,
        drop_field: &'a str,
        leaf_path: &'a [&'a str],
        null_field: &'a str,
        reason_tok: &'a str,
        want_txt: &'a str,
        forbid_txt: &'a str,
    }
    macro_rules! sit_case {
        ($m:expr, $d:expr, $p:expr, $n:expr, $r:expr, $w:expr, $f:expr) => {
            SitDropCase {
                method: $m,
                drop_field: $d,
                leaf_path: $p,
                null_field: $n,
                reason_tok: $r,
                want_txt: $w,
                forbid_txt: $f,
            }
        };
    }
    let cases: &[SitDropCase<'_>] = &[
        sit_case!(
            "service.list",
            "services",
            &["running"],
            "services_ready",
            "services",
            "running state=unknown",
            "services_ready=0/0"
        ),
        sit_case!(
            "service.list",
            "services[0].state",
            &["running"],
            "services_ready",
            "state",
            "running state=unknown",
            "services_ready=0/"
        ),
        sit_case!(
            "service.list",
            "services[0].alive",
            &["running"],
            "services_ready",
            "alive",
            "running state=unknown",
            "services_ready=0/"
        ),
        sit_case!(
            "workspace.situation",
            "witness_head_seq",
            &["running", "workspace"],
            "witness_head_seq",
            "witness_head_seq",
            "workspace_state=unknown",
            "witness_head_seq=0"
        ),
        sit_case!(
            "workspace.situation",
            "atlas_cut_digest",
            &["running", "workspace"],
            "atlas_cut_digest",
            "atlas_cut_digest",
            "workspace_state=unknown",
            "atlas_cut=-"
        ),
        sit_case!(
            "workspace.situation",
            "active_leases",
            &["caller_may_do", "leases"],
            "active_count",
            "active_leases",
            "workspace_state=unknown",
            "active_leases=0"
        ),
        sit_case!(
            "workspace.situation",
            "branches",
            &["running", "workspace"],
            "active_forks",
            "branches",
            "workspace_state=unknown",
            "active_forks=0"
        ),
        sit_case!(
            "workspace.situation",
            "registered_agents",
            &["running", "workspace"],
            "registered_agents",
            "registered_agents",
            "workspace_state=unknown",
            "witness_head_seq=9"
        ),
        sit_case!(
            "workspace.situation",
            "root_budget",
            &["caller_may_do", "budget"],
            "workspace_available",
            "root_budget",
            "budget_state=unknown",
            "budget=0/"
        ),
        sit_case!(
            "workspace.situation",
            "root_budget.available",
            &["caller_may_do", "budget"],
            "workspace_available",
            "available",
            "budget_state=unknown",
            "budget=0/"
        ),
        sit_case!(
            "workspace.situation",
            "root_budget.total_grant",
            &["caller_may_do", "budget"],
            "workspace_total",
            "total_grant",
            "budget=unknown",
            "budget=87/0"
        ),
        sit_case!(
            "crash.list",
            "count",
            &["degraded", "crashes"],
            "count",
            "count",
            "degraded state=unknown",
            "crashes=0"
        ),
        sit_case!(
            "crash.list",
            "harvested_count",
            &["degraded", "crashes"],
            "harvested_count",
            "harvested_count",
            "degraded state=unknown",
            "degraded state=known"
        ),
        sit_case!(
            "crash.list",
            "crashes",
            &["degraded", "crashes"],
            "items",
            "crashes",
            "degraded state=unknown",
            "degraded state=known"
        ),
        sit_case!(
            "plane.doctor",
            "overall_status",
            &["degraded", "doctor"],
            "overall_status",
            "overall_status",
            "degraded state=unknown",
            "degraded state=known"
        ),
        sit_case!(
            "plane.doctor",
            "services_ready",
            &["degraded", "doctor"],
            "services_ready",
            "services_ready",
            "degraded state=unknown",
            "degraded state=known"
        ),
        sit_case!(
            "plane.doctor",
            "services_total",
            &["degraded", "doctor"],
            "services_total",
            "services_total",
            "degraded state=unknown",
            "degraded state=known"
        ),
        sit_case!(
            "plane.doctor",
            "findings",
            &["degraded", "doctor"],
            "issues",
            "findings",
            "degraded state=unknown",
            "degraded state=known"
        ),
        sit_case!(
            "plane.confinement",
            "os",
            &["caller_may_do", "posture"],
            "os",
            "os",
            "posture_state=unknown",
            "posture_state=known"
        ),
        sit_case!(
            "plane.confinement",
            "achieved_level",
            &["caller_may_do", "posture"],
            "achieved_level",
            "achieved_level",
            "posture_state=unknown",
            "posture=-"
        ),
        sit_case!(
            "plane.confinement",
            "broker_active",
            &["caller_may_do", "posture"],
            "participating",
            "broker_active",
            "posture_state=unknown",
            "posture_state=known"
        ),
        sit_case!(
            "plane.confinement",
            "kernel_fencing",
            &["caller_may_do", "posture"],
            "kernel_fencing",
            "kernel_fencing",
            "posture_state=unknown",
            "posture_state=known"
        ),
        sit_case!(
            "exposure.status",
            "available",
            &["caller_may_do", "budget"],
            "exposure_available",
            "available",
            "budget_state=unknown",
            "budget_state=known"
        ),
        sit_case!(
            "exposure.status",
            "spent",
            &["caller_may_do", "budget"],
            "exposure_spent",
            "spent",
            "budget_state=unknown",
            "budget_state=known"
        ),
        sit_case!(
            "exposure.status",
            "unsettled_exposure_total",
            &["caller_may_do", "budget"],
            "unsettled_exposure",
            "unsettled_exposure_total",
            "budget_state=unknown",
            "budget_state=known"
        ),
        sit_case!(
            "capsule.assemble",
            "witness_seq",
            &["caller_may_do", "capsule"],
            "witness_seq",
            "witness_seq",
            "capsule_state=unknown",
            "capsule_state=known"
        ),
        sit_case!(
            "capsule.assemble",
            "receipt_verified",
            &["caller_may_do", "capsule"],
            "receipt_verified",
            "receipt_verified",
            "capsule_state=unknown",
            "capsule_state=known"
        ),
        sit_case!(
            "capsule.assemble",
            "fields",
            &["caller_may_do", "capsule"],
            "fields",
            "fields",
            "capsule_state=unknown",
            "capsule_state=known"
        ),
        sit_case!(
            "approval.list",
            "waiting_for_decision",
            &["waiting_approvals"],
            "count",
            "waiting_for_decision",
            "waiting_approvals state=unknown",
            "count=1"
        ),
        sit_case!(
            "approval.list",
            "ready_to_use",
            &["waiting_approvals"],
            "ready_to_use",
            "ready_to_use",
            "waiting_approvals state=unknown",
            "ready_to_use=0"
        ),
        sit_case!(
            "approval.list",
            "others_count",
            &["waiting_approvals"],
            "others_count",
            "others_count",
            "waiting_approvals state=unknown",
            "others="
        ),
        sit_case!(
            "approval.list",
            "truncated",
            &["waiting_approvals"],
            "truncated",
            "truncated",
            "waiting_approvals state=unknown",
            "waiting_approvals state=known"
        ),
        sit_case!(
            "approval.list",
            "entries",
            &["waiting_approvals"],
            "items",
            "entries",
            "waiting_approvals state=unknown",
            "waiting_approvals state=known"
        ),
    ];

    for case in cases {
        let SitDropCase {
            method,
            drop_field,
            leaf_path,
            null_field,
            reason_tok,
            want_txt,
            forbid_txt,
        } = *case;
        for wrong_type in [false, true] {
            let kind = if wrong_type { "wrong-type" } else { "missing" };
            *active_drop.lock().unwrap() =
                Some((method.to_string(), drop_field.to_string(), wrong_type));
            let (data, txt) = run_both(10);
            let mut leaf = &data;
            for seg in leaf_path {
                leaf = leaf.get(seg).unwrap_or_else(|| {
                    panic!("[{kind}] missing leaf segment `{seg}` for {method}.{drop_field}")
                });
            }
            assert_eq!(
                leaf.get("state").and_then(JsonVal::as_str),
                Some("unknown"),
                "[{kind}] {method}.{drop_field}: leaf must be unknown, got: {}",
                leaf.to_json_string()
            );
            assert_eq!(
                leaf.get(null_field),
                Some(&JsonVal::Null),
                "[{kind}] {method}.{drop_field}: `{null_field}` must be null, got: {}",
                leaf.to_json_string()
            );
            let reason = leaf
                .get("reason")
                .and_then(JsonVal::as_str)
                .unwrap_or_default();
            assert!(
                reason.contains(reason_tok),
                "[{kind}] {method}.{drop_field}: reason `{reason}` must name `{reason_tok}`"
            );
            assert!(
                txt.contains(want_txt) && !txt.contains(forbid_txt),
                "[{kind}] {method}.{drop_field}: text mismatch (want `{want_txt}`, forbid `{forbid_txt}`):\n{txt}"
            );
        }
    }
}

#[test]
fn fos_all_leaves_three_case_contract_table() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};

    let h = format!("blake3:{}", "cd".repeat(32));
    let sha = "12".repeat(32);

    enum Mode {
        Error,
        Data(JsonVal),
    }
    let mode: Arc<Mutex<Mode>> = Arc::new(Mutex::new(Mode::Error));
    let mode_bg = Arc::clone(&mode);
    let server = MockPlaneServer::start("leaves", move |req_id, _method, _req| {
        match &*mode_bg.lock().unwrap() {
            Mode::Error => mock_err_envelope(req_id, "TEST_REFUSED", "denied", "plane refused"),
            Mode::Data(val) => mock_ok_envelope(req_id, val.clone()),
        }
    });

    // Every plane leaf command: (command, full valid reply data, required fields to remove one-by-one).
    // Empty `required_fields` with `always_refuse = true` marks PLANE_NEVER methods that must never exit 0.
    struct LeafCase<'a> {
        cmd: &'a str,
        data: JsonVal,
        required: &'a [&'a str],
        always_refuse: bool,
    }
    let cmd_image_import = format!("fos image import deb:1 layer.tar@{sha}");
    let cmd_secret_sign = format!("fos secret sign r1 cli1 api.example {h}");
    let cmd_config_set = format!("fos config set k=v --expected-head {h}");
    let cmd_config_trial = format!("fos config trial-start t1 k v --expected-head {h}");
    let cmd_identity_bind = format!("fos identity bind-agent k2 {h} m1");
    let leaves: Vec<LeafCase<'_>> = vec![
        // service
        LeafCase {
            cmd: "fos service list",
            data: JsonVal::obj(vec![(
                "services",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("name", JsonVal::s("svc")),
                    ("state", JsonVal::s("ready")),
                    ("region_id", JsonVal::Int(1)),
                    ("generation", JsonVal::Int(1)),
                    ("restarts", JsonVal::Int(0)),
                ])]),
            )]),
            required: &[
                "services",
                "services[0].name",
                "services[0].state",
                "services[0].region_id",
                "services[0].generation",
                "services[0].restarts",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos service status svc",
            data: JsonVal::obj(vec![
                ("state", JsonVal::s("ready")),
                ("region_id", JsonVal::Int(1)),
                ("generation", JsonVal::Int(1)),
                ("restarts", JsonVal::Int(0)),
                ("revoked_total", JsonVal::Int(0)),
            ]),
            required: &[
                "state",
                "region_id",
                "generation",
                "restarts",
                "revoked_total",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos service token svc",
            data: JsonVal::obj(vec![("token", JsonVal::s("tok-1"))]),
            required: &["token"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos service start svc",
            data: JsonVal::obj(vec![
                ("state", JsonVal::s("ready")),
                ("ping_ok", JsonVal::Bool(true)),
                ("pid", JsonVal::Int(99)),
                ("region_id", JsonVal::Int(2)),
                ("generation", JsonVal::Int(1)),
                ("active_token", JsonVal::s("tok-2")),
            ]),
            required: &["state", "ping_ok", "pid", "region_id", "generation"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos service stop svc",
            data: JsonVal::obj(vec![
                ("reaped", JsonVal::Bool(true)),
                ("retired_region", JsonVal::Int(2)),
            ]),
            required: &["reaped", "retired_region"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos service fault svc",
            data: JsonVal::obj(vec![
                ("reaped", JsonVal::Bool(true)),
                ("retired_region", JsonVal::Int(2)),
            ]),
            required: &["reaped", "retired_region"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos service restart svc",
            data: JsonVal::obj(vec![
                ("reaped_old", JsonVal::Bool(true)),
                ("ping_ok", JsonVal::Bool(true)),
                ("new_pid", JsonVal::Int(100)),
                ("old_region", JsonVal::Int(2)),
                ("new_region", JsonVal::Int(3)),
                ("generation", JsonVal::Int(2)),
            ]),
            required: &[
                "reaped_old",
                "ping_ok",
                "new_pid",
                "old_region",
                "new_region",
                "generation",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos service ping svc",
            data: JsonVal::obj(vec![
                ("pid", JsonVal::Int(100)),
                ("region_id", JsonVal::Int(3)),
                ("generation", JsonVal::Int(2)),
                ("pong", JsonVal::Bool(true)),
            ]),
            required: &["pid", "region_id", "generation", "pong"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "echo tok | fos service check-auth svc",
            data: JsonVal::obj(vec![
                ("authorized", JsonVal::Bool(true)),
                ("region_id", JsonVal::Int(3)),
                ("pid", JsonVal::Int(100)),
            ]),
            required: &["authorized", "region_id"],
            always_refuse: false,
        },
        // image
        LeafCase {
            cmd: "fos image list",
            data: JsonVal::obj(vec![(
                "images",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("image", JsonVal::s("deb:1")),
                    ("layer_count", JsonVal::Int(1)),
                    ("generation", JsonVal::Int(1)),
                    ("digest", JsonVal::s(&h)),
                ])]),
            )]),
            required: &[
                "images",
                "images[0].image",
                "images[0].layer_count",
                "images[0].generation",
                "images[0].digest",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: &cmd_image_import,
            data: JsonVal::obj(vec![
                ("layer_count", JsonVal::Int(1)),
                ("entry_count", JsonVal::Int(2)),
                ("file_count", JsonVal::Int(1)),
                ("dir_count", JsonVal::Int(1)),
                ("elf_entries", JsonVal::Arr(vec![])),
                ("digest", JsonVal::s(&h)),
            ]),
            required: &[
                "layer_count",
                "entry_count",
                "file_count",
                "dir_count",
                "elf_entries",
                "digest",
            ],
            always_refuse: false,
        },
        // op
        LeafCase {
            cmd: "fos op status operator op-1",
            data: JsonVal::obj(vec![
                ("status", JsonVal::s("committed")),
                ("method", JsonVal::s("service.start")),
            ]),
            required: &["status"],
            always_refuse: false,
        },
        // atlas
        LeafCase {
            cmd: "fos atlas query",
            data: JsonVal::obj(vec![
                ("matched_records", JsonVal::Int(3)),
                ("atlas", JsonVal::obj(vec![("cut_digest", JsonVal::s(&h))])),
            ]),
            required: &["matched_records", "atlas.cut_digest"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos atlas rebuild",
            data: JsonVal::obj(vec![
                ("applied_seq", JsonVal::Int(5)),
                ("matched_live_cut", JsonVal::Bool(true)),
            ]),
            required: &["applied_seq", "matched_live_cut"],
            always_refuse: false,
        },
        // budget & lease
        LeafCase {
            cmd: "fos budget carve alice 10",
            data: JsonVal::obj(vec![
                ("agent", JsonVal::s("alice")),
                (
                    "child_budget",
                    JsonVal::obj(vec![
                        ("total_grant", JsonVal::Int(10)),
                        ("cleanup_reserve", JsonVal::Int(2)),
                        ("final_turn_reserve", JsonVal::Int(1)),
                    ]),
                ),
                ("root_available_after", JsonVal::Int(90)),
                ("witness_seq", JsonVal::Int(4)),
            ]),
            required: &[
                "agent",
                "child_budget.total_grant",
                "child_budget.cleanup_reserve",
                "child_budget.final_turn_reserve",
                "root_available_after",
                "witness_seq",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos lease list",
            data: JsonVal::obj(vec![(
                "leases",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    (
                        "path",
                        JsonVal::obj(vec![(
                            "value",
                            JsonVal::obj(vec![("untrusted", JsonVal::s("a.txt"))]),
                        )]),
                    ),
                    ("holder", JsonVal::s("alice")),
                    ("fence_token", JsonVal::Int(1)),
                ])]),
            )]),
            required: &[
                "leases",
                "leases[0].path",
                "leases[0].holder",
                "leases[0].fence_token",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos lease acquire alice a.txt",
            data: JsonVal::obj(vec![("fence_token", JsonVal::Int(1))]),
            required: &["fence_token"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos lease release alice a.txt",
            data: JsonVal::obj(vec![
                ("released", JsonVal::Bool(true)),
                ("witness_seq", JsonVal::Int(5)),
            ]),
            required: &["released", "witness_seq"],
            always_refuse: false,
        },
        // undo, fork, fork-edit, compare, promote, discard
        LeafCase {
            cmd: "fos undo",
            data: JsonVal::obj(vec![
                ("undone_count", JsonVal::Int(1)),
                ("overridden_leases", JsonVal::Arr(vec![])),
            ]),
            required: &["undone_count", "overridden_leases"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos fork b1",
            data: JsonVal::obj(vec![
                ("branch", JsonVal::s("b1")),
                ("status", JsonVal::s("open")),
                ("witness_seq", JsonVal::Int(6)),
            ]),
            required: &["branch", "status", "witness_seq"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos fork-edit b1 alice a.txt hi",
            data: JsonVal::obj(vec![
                ("branch", JsonVal::s("b1")),
                ("agent", JsonVal::s("alice")),
                ("path", JsonVal::s("a.txt")),
                ("witness_seq", JsonVal::Int(7)),
            ]),
            required: &["branch", "agent", "path", "witness_seq"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos compare",
            data: JsonVal::obj(vec![("branches", JsonVal::Arr(vec![]))]),
            required: &["branches"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos promote b1",
            data: JsonVal::obj(vec![
                ("branch", JsonVal::s("b1")),
                ("status", JsonVal::s("promoted")),
                ("witness_seq", JsonVal::Int(8)),
            ]),
            required: &["branch", "status", "witness_seq"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos discard b1",
            data: JsonVal::obj(vec![
                ("branch", JsonVal::s("b1")),
                ("status", JsonVal::s("discarded")),
                ("witness_seq", JsonVal::Int(9)),
            ]),
            required: &["branch", "status", "witness_seq"],
            always_refuse: false,
        },
        // doctor
        LeafCase {
            cmd: "fos doctor",
            data: JsonVal::obj(vec![
                ("overall_status", JsonVal::s("passed")),
                ("services_ready", JsonVal::Int(1)),
                ("services_total", JsonVal::Int(1)),
                ("observed_reads", JsonVal::Int(2)),
                ("observed_writes", JsonVal::Int(0)),
                ("tree_unchanged", JsonVal::Bool(true)),
                ("findings", JsonVal::Arr(vec![])),
                ("logs", logs_in_order()),
            ]),
            required: &[
                "overall_status",
                "services_ready",
                "services_total",
                "observed_writes",
                "tree_unchanged",
                "findings",
                "logs",
                "logs.not_writable",
                "logs.lost_refusals",
                "logs.cut_lines",
            ],
            always_refuse: false,
        },
        // approval
        LeafCase {
            cmd: "fos approval challenge op1 workspace.promote '{}' undo nonce1",
            data: JsonVal::obj(vec![("canonical_digest", JsonVal::s(&h))]),
            required: &["canonical_digest"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos approval status op1",
            data: JsonVal::obj(vec![
                ("admitted_count", JsonVal::Int(1)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(true)),
                (
                    "effect",
                    JsonVal::obj(vec![
                        ("method", JsonVal::s("workspace.promote")),
                        ("target", JsonVal::s("b1")),
                    ]),
                ),
            ]),
            required: &[
                "admitted_count",
                "consumed",
                "ready_for_execution",
                "effect.method",
                "effect.target",
            ],
            always_refuse: false,
        },
        // secret
        LeafCase {
            cmd: "echo pass1 | fos secret unlock",
            data: JsonVal::obj(vec![
                ("unlocked", JsonVal::Bool(true)),
                ("operator_id", JsonVal::s("operator")),
                ("seal_status", JsonVal::s("verified")),
            ]),
            required: &["unlocked", "operator_id", "seal_status"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "echo sec1 | fos secret add s1",
            data: JsonVal::obj(vec![("version", JsonVal::Int(1))]),
            required: &["version"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos secret list",
            data: JsonVal::obj(vec![(
                "secrets",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("secret_id", JsonVal::s("s1")),
                    ("version", JsonVal::Int(1)),
                    ("revoked", JsonVal::Bool(false)),
                    ("fingerprint_prefix", JsonVal::s("abcd")),
                ])]),
            )]),
            required: &[
                "secrets",
                "secrets[0].secret_id",
                "secrets[0].version",
                "secrets[0].revoked",
                "secrets[0].fingerprint_prefix",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos secret issue-ref r1 cli1 s1 api.example",
            data: JsonVal::obj(vec![
                ("ref_id", JsonVal::s("r1")),
                ("remaining_uses", JsonVal::Int(8)),
            ]),
            required: &["ref_id", "remaining_uses"],
            always_refuse: false,
        },
        LeafCase {
            cmd: &cmd_secret_sign,
            data: JsonVal::obj(vec![
                ("secret_version", JsonVal::Int(1)),
                ("signature_hex", JsonVal::s(&h)),
            ]),
            required: &["secret_version", "signature_hex"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "echo sec2 | fos secret rotate s1 --expected-version 1",
            data: JsonVal::obj(vec![
                ("version", JsonVal::Int(2)),
                ("rotated", JsonVal::Bool(true)),
            ]),
            required: &["version", "rotated"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos secret revoke s1",
            data: JsonVal::obj(vec![
                ("secret_id", JsonVal::s("s1")),
                ("revoked", JsonVal::Bool(true)),
            ]),
            required: &["secret_id", "revoked"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos secret export-raw s1",
            data: JsonVal::obj(vec![]),
            required: &[],
            always_refuse: true,
        },
        // confinement & config
        LeafCase {
            cmd: "fos confinement",
            data: JsonVal::obj(vec![
                ("os", JsonVal::s("linux")),
                ("achieved_level", JsonVal::s("COOPERATIVE_GATE")),
                ("kernel_fencing", JsonVal::Bool(false)),
            ]),
            required: &["os", "achieved_level", "kernel_fencing"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos config get",
            data: JsonVal::obj(vec![
                ("revision", JsonVal::Int(1)),
                ("authority_head", JsonVal::s(&h)),
                ("entries", JsonVal::Arr(vec![])),
            ]),
            required: &["revision", "authority_head", "entries"],
            always_refuse: false,
        },
        LeafCase {
            cmd: &cmd_config_set,
            data: JsonVal::obj(vec![
                ("revision", JsonVal::Int(2)),
                ("new_head", JsonVal::s(&h)),
            ]),
            required: &["revision", "new_head"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos config rollback 1",
            data: JsonVal::obj(vec![
                ("revision", JsonVal::Int(3)),
                ("restored_from", JsonVal::Int(1)),
                ("new_head", JsonVal::s(&h)),
            ]),
            required: &["revision", "restored_from", "new_head"],
            always_refuse: false,
        },
        LeafCase {
            cmd: &cmd_config_trial,
            data: JsonVal::obj(vec![
                ("trial_revision", JsonVal::Int(4)),
                ("deadline_ms", JsonVal::Int(1_700_000_060_000)),
            ]),
            required: &["trial_revision", "deadline_ms"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos config trial-eval --confirm",
            data: JsonVal::obj(vec![
                ("outcome", JsonVal::s("confirmed")),
                ("revision", JsonVal::Int(4)),
            ]),
            required: &["outcome", "revision"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos config views",
            data: JsonVal::obj(vec![
                ("revision", JsonVal::Int(4)),
                ("views_digest", JsonVal::s(&h)),
            ]),
            required: &["revision", "views_digest"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos config import-view hosts data",
            data: JsonVal::obj(vec![]),
            required: &[],
            always_refuse: true,
        },
        // audit
        LeafCase {
            cmd: "fos audit record alice read h1 /sub",
            data: JsonVal::obj(vec![
                ("seq", JsonVal::Int(1)),
                ("merkle_root", JsonVal::s(&h)),
            ]),
            required: &["seq", "merkle_root"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos audit checkpoint",
            data: JsonVal::obj(vec![
                ("start_seq", JsonVal::Int(1)),
                ("end_seq", JsonVal::Int(2)),
                ("merkle_root", JsonVal::s(&h)),
                ("retired_handles", JsonVal::Arr(vec![])),
            ]),
            required: &["start_seq", "end_seq", "merkle_root", "retired_handles"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos audit use-cert alice",
            data: JsonVal::obj(vec![
                ("verdict", JsonVal::s("Verified")),
                ("receipt_count", JsonVal::Int(1)),
                ("reason", JsonVal::Null),
                (
                    "covers",
                    JsonVal::obj(vec![
                        ("reads", JsonVal::Bool(false)),
                        ("network_sends", JsonVal::Bool(true)),
                        ("changes_past_this_server", JsonVal::Bool(false)),
                        (
                            "changes_through_this_server_under",
                            JsonVal::Arr(vec![JsonVal::s("/workspace")]),
                        ),
                    ]),
                ),
            ]),
            required: &[
                "verdict",
                "receipt_count",
                "reason",
                "covers.reads",
                "covers.network_sends",
                "covers.changes_past_this_server",
                "covers.changes_through_this_server_under",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos audit non-use-cert alice /sec",
            data: JsonVal::obj(vec![
                ("verdict", JsonVal::s("Verified")),
                ("receipt_count", JsonVal::Int(1)),
                ("reason", JsonVal::Null),
                (
                    "covers",
                    JsonVal::obj(vec![
                        ("reads", JsonVal::Bool(false)),
                        ("network_sends", JsonVal::Bool(false)),
                        ("changes_past_this_server", JsonVal::Bool(false)),
                        (
                            "changes_through_this_server_under",
                            JsonVal::Arr(vec![JsonVal::s("/workspace")]),
                        ),
                    ]),
                ),
            ]),
            required: &[
                "verdict",
                "receipt_count",
                "reason",
                "covers.reads",
                "covers.network_sends",
                "covers.changes_past_this_server",
                "covers.changes_through_this_server_under",
            ],
            always_refuse: false,
        },
        // crash
        LeafCase {
            cmd: "fos crash list",
            data: JsonVal::obj(vec![
                ("count", JsonVal::Int(0)),
                ("harvested_count", JsonVal::Int(0)),
                ("vault_unlocked", JsonVal::Bool(false)),
                ("external_egress_bytes", JsonVal::Int(0)),
                ("crashes", JsonVal::Arr(vec![])),
            ]),
            required: &[
                "count",
                "harvested_count",
                "vault_unlocked",
                "external_egress_bytes",
                "crashes",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos crash view c1",
            data: JsonVal::obj(vec![
                ("component", JsonVal::s("worker")),
                ("trap_or_signal", JsonVal::s("SIGABRT")),
                ("backtrace_state", JsonVal::s("withheld")),
            ]),
            required: &["component", "trap_or_signal", "backtrace_state"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "echo vkey | fos crash seal-core c1",
            data: JsonVal::obj(vec![
                ("ciphertext_bytes", JsonVal::Int(64)),
                ("plaintext_absent_in_blob", JsonVal::Bool(true)),
                ("external_egress_bytes", JsonVal::Int(0)),
            ]),
            required: &[
                "ciphertext_bytes",
                "plaintext_absent_in_blob",
                "external_egress_bytes",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos crash harvest",
            data: JsonVal::obj(vec![
                ("crash_id", JsonVal::s("c1")),
                ("active_slot", JsonVal::s("slot-a")),
                ("harvested_count", JsonVal::Int(1)),
                ("external_egress_bytes", JsonVal::Int(0)),
            ]),
            required: &[
                "crash_id",
                "active_slot",
                "harvested_count",
                "external_egress_bytes",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "echo vkey | fos crash unlock-vault",
            data: JsonVal::obj(vec![
                ("vault_unlocked", JsonVal::Bool(true)),
                ("external_egress_bytes", JsonVal::Int(0)),
            ]),
            required: &["vault_unlocked", "external_egress_bytes"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos crash lock-vault",
            data: JsonVal::obj(vec![
                ("vault_unlocked", JsonVal::Bool(false)),
                ("external_egress_bytes", JsonVal::Int(0)),
            ]),
            required: &["vault_unlocked", "external_egress_bytes"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos crash open-harvest c1",
            data: JsonVal::obj(vec![
                ("component", JsonVal::s("worker")),
                ("trap_or_signal", JsonVal::s("SIGABRT")),
            ]),
            required: &["component", "trap_or_signal"],
            always_refuse: false,
        },
        // graph
        LeafCase {
            cmd: "fos graph add-node n1 public lbl",
            data: JsonVal::obj(vec![("cut_generation", JsonVal::Int(1))]),
            required: &["cut_generation"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos graph add-edge n1 n2 owns public",
            data: JsonVal::obj(vec![("cut_generation", JsonVal::Int(2))]),
            required: &["cut_generation"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos graph query n1 --scope public",
            data: JsonVal::obj(vec![
                ("reachable_nodes", JsonVal::Arr(vec![])),
                ("reachable_edges", JsonVal::Arr(vec![])),
                ("fuel_units", JsonVal::Int(1)),
                ("reference_equivalent", JsonVal::Bool(true)),
                ("digest", JsonVal::s(&h)),
            ]),
            required: &[
                "reachable_nodes",
                "reachable_edges",
                "fuel_units",
                "reference_equivalent",
                "digest",
            ],
            always_refuse: false,
        },
        // identity
        LeafCase {
            cmd: "fos identity enroll e1 l:f1 a:f2 r:f3",
            data: JsonVal::obj(vec![("auth_epoch", JsonVal::Int(1))]),
            required: &["auth_epoch"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos identity password-login root",
            data: JsonVal::obj(vec![]),
            required: &[],
            always_refuse: true,
        },
        LeafCase {
            cmd: "fos identity may-approve k1",
            data: JsonVal::obj(vec![("approval_permitted", JsonVal::Bool(true))]),
            required: &["approval_permitted"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos identity delegate k1 k2 ag1 fp1",
            data: JsonVal::obj(vec![
                ("key_id", JsonVal::s("k2")),
                ("agent_principal", JsonVal::s("ag1")),
                ("auth_epoch", JsonVal::Int(1)),
            ]),
            required: &["key_id", "agent_principal", "auth_epoch"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos identity revoke k2",
            data: JsonVal::obj(vec![
                ("revoked", JsonVal::Bool(true)),
                ("auth_epoch", JsonVal::Int(2)),
            ]),
            required: &["revoked", "auth_epoch"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos identity auth k1",
            data: JsonVal::obj(vec![
                ("session_id", JsonVal::s("s1")),
                ("auth_epoch", JsonVal::Int(2)),
            ]),
            required: &["session_id", "auth_epoch"],
            always_refuse: false,
        },
        LeafCase {
            cmd: &cmd_identity_bind,
            data: JsonVal::obj(vec![("session_id", JsonVal::s("s2"))]),
            required: &["session_id"],
            always_refuse: false,
        },
        // anchor
        LeafCase {
            cmd: "fos anchor as-of 1",
            data: JsonVal::obj(vec![
                ("outcome", JsonVal::s("Verified")),
                ("cut_seq", JsonVal::Int(1)),
                ("table", JsonVal::s("atlas")),
                ("cut_hash", JsonVal::s(&h)),
                ("result_hash", JsonVal::s(&h)),
            ]),
            required: &["outcome", "cut_seq", "table", "cut_hash", "result_hash"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos anchor capture a1",
            data: JsonVal::obj(vec![
                ("cut_seq", JsonVal::Int(1)),
                ("anchor_digest", JsonVal::s(&h)),
            ]),
            required: &["cut_seq", "anchor_digest"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos anchor verify a1",
            data: JsonVal::obj(vec![("verified", JsonVal::Bool(true))]),
            required: &["verified"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos anchor export-verify",
            data: JsonVal::obj(vec![
                ("prefix_seq", JsonVal::Int(1)),
                ("deterministic_bytes", JsonVal::Bool(true)),
                ("offline_verified", JsonVal::Bool(true)),
                ("fresh_restore_matches", JsonVal::Bool(true)),
            ]),
            required: &[
                "prefix_seq",
                "deterministic_bytes",
                "offline_verified",
                "fresh_restore_matches",
            ],
            always_refuse: false,
        },
        // exposure & capsule
        LeafCase {
            cmd: "fos exposure status",
            data: JsonVal::obj(vec![
                ("available", JsonVal::Int(100)),
                ("spent", JsonVal::Int(0)),
                ("unsettled_exposure_total", JsonVal::Int(0)),
                ("conserved", JsonVal::Bool(true)),
                ("live_capture_seq", JsonVal::Int(1)),
            ]),
            required: &[
                "available",
                "spent",
                "unsettled_exposure_total",
                "conserved",
                "live_capture_seq",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos exposure grant 50 --require-approval ap1",
            data: JsonVal::obj(vec![
                ("amount", JsonVal::Int(50)),
                ("total_grant", JsonVal::Int(550)),
                ("available", JsonVal::Int(550)),
                ("conserved", JsonVal::Bool(true)),
                ("live_capture_seq", JsonVal::Int(10)),
            ]),
            required: &[
                "amount",
                "total_grant",
                "available",
                "conserved",
                "live_capture_seq",
            ],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos exposure reserve r1 10",
            data: JsonVal::obj(vec![("available", JsonVal::Int(90))]),
            required: &["available"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos exposure cancel r1",
            data: JsonVal::obj(vec![("available", JsonVal::Int(100))]),
            required: &["available"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos exposure reconcile r1 --actual 5",
            data: JsonVal::obj(vec![
                ("actual_spent", JsonVal::Int(5)),
                ("refunded", JsonVal::Int(5)),
                ("available", JsonVal::Int(95)),
            ]),
            required: &["actual_spent", "refunded", "available"],
            always_refuse: false,
        },
        LeafCase {
            cmd: "fos capsule",
            data: JsonVal::obj(vec![
                ("witness_seq", JsonVal::Int(1)),
                ("live_capture_seq", JsonVal::Int(1)),
                ("receipt_verified", JsonVal::Bool(true)),
            ]),
            required: &["witness_seq", "live_capture_seq", "receipt_verified"],
            always_refuse: false,
        },
    ];

    for case in &leaves {
        // Case (a): no plane connected -> exit 7, empty stdout, PLANE_UNAVAILABLE on stderr.
        let mut off = ShellState::new();
        let res_off = off.eval_script(case.cmd).expect("eval offline");
        assert_eq!(
            (res_off.exit_code, res_off.stdout.as_str()),
            (7, ""),
            "[offline] `{}` stderr={}",
            case.cmd,
            res_off.stderr
        );
        assert!(
            res_off.stderr.contains("PLANE_UNAVAILABLE"),
            "[offline] `{}` missing PLANE_UNAVAILABLE: {}",
            case.cmd,
            res_off.stderr
        );

        // Case (b): plane answers with error -> exit 5, empty stdout, TEST_REFUSED on stderr.
        *mode.lock().unwrap() = Mode::Error;
        let mut on = ShellState::new();
        on.set_nerve_socket(server.sock.clone());
        let res_err = on.eval_script(case.cmd).expect("eval remote err");
        assert_eq!(
            (res_err.exit_code, res_err.stdout.as_str()),
            (5, ""),
            "[remote-err] `{}` stderr={}",
            case.cmd,
            res_err.stderr
        );
        assert!(
            res_err.stderr.contains("TEST_REFUSED"),
            "[remote-err] `{}` missing TEST_REFUSED: {}",
            case.cmd,
            res_err.stderr
        );

        // Case (c): positive baseline vs missing required field one-by-one (and PLANE_NEVER).
        if case.always_refuse {
            *mode.lock().unwrap() = Mode::Data(case.data.clone());
            let r = on.eval_script(case.cmd).expect("eval never");
            assert_ne!(
                r.exit_code, 0,
                "[always-refuse] `{}` must fail closed on ok:true",
                case.cmd
            );
            assert!(
                r.stdout.is_empty() && r.stderr.contains("MALFORMED_REPLY"),
                "[always-refuse] `{}` out={:?} err={:?}",
                case.cmd,
                r.stdout,
                r.stderr
            );
            continue;
        }
        *mode.lock().unwrap() = Mode::Data(case.data.clone());
        let ok_res = on.eval_script(case.cmd).expect("eval baseline ok");
        assert_eq!(
            ok_res.exit_code, 0,
            "[baseline-ok] `{}` failed: out={:?} err={:?}",
            case.cmd, ok_res.stdout, ok_res.stderr
        );
        for field in case.required {
            let mut dropped = case.data.clone();
            remove_json_path(&mut dropped, field);
            *mode.lock().unwrap() = Mode::Data(dropped);
            let bad_txt = on.eval_script(case.cmd).expect("eval missing field txt");
            assert_eq!(
                (bad_txt.exit_code, bad_txt.stdout.as_str()),
                (14, ""),
                "[missing {field}] `{}` must exit 14 with empty stdout, got err={:?}",
                case.cmd,
                bad_txt.stderr
            );
            let leaf_name = field.rsplit('.').next().unwrap_or(field);
            assert!(
                bad_txt.stderr.contains("MALFORMED_REPLY") && bad_txt.stderr.contains(leaf_name),
                "[missing {field}] `{}` stderr must name MALFORMED_REPLY and `{leaf_name}`: {:?}",
                case.cmd,
                bad_txt.stderr
            );
            let bad_json = on
                .eval_script(&format!("{} --json", case.cmd))
                .expect("eval missing field json");
            assert_eq!(
                bad_json.exit_code, 14,
                "[missing {field} --json] `{}` must exit 14, got out={:?} err={:?}",
                case.cmd, bad_json.stdout, bad_json.stderr
            );
            let env = parse_json(bad_json.stdout.trim()).expect("parse refusal json");
            assert_eq!(
                env.get("ok"),
                Some(&JsonVal::Bool(false)),
                "[missing {field} --json] `{}` must emit ok:false: {}",
                case.cmd,
                bad_json.stdout
            );
        }
    }

    // Terminal-gated commands (`approval vote`, `session end`) + edit/edit-status/swarm:
    for cmd in [
        "fos approval vote op1 --reviewer alice",
        "fos session end alice",
        "fos edit alice a.txt hi",
        "fos edit-status alice --idem k1",
        "fos swarm start --run-id r1",
    ] {
        let mut off = ShellState::new();
        let r = off.eval_script(cmd).expect("eval offline extra");
        assert_eq!(
            (r.exit_code, r.stdout.as_str()),
            (7, ""),
            "[offline] `{cmd}` err={}",
            r.stderr
        );
        assert!(r.stderr.contains("PLANE_UNAVAILABLE"));
        *mode.lock().unwrap() = Mode::Error;
        let mut on = ShellState::new();
        on.set_nerve_socket(server.sock.clone());
        let r_err = on.eval_script(cmd).expect("eval err extra");
        assert_eq!(
            (r_err.exit_code, r_err.stdout.as_str()),
            (5, ""),
            "[err] `{cmd}` err={}",
            r_err.stderr
        );
        *mode.lock().unwrap() = Mode::Data(JsonVal::obj(vec![]));
        let r_empty = on.eval_script(cmd).expect("eval empty extra");
        assert_ne!(
            r_empty.exit_code, 0,
            "[missing] `{cmd}` must fail closed on empty data"
        );
        assert!(
            r_empty.stdout.is_empty(),
            "[missing] `{cmd}` must not emit stdout: {:?}",
            r_empty.stdout
        );
    }

    // `ffsd` leaves (`watch` and `fs-lease`) across the same three cases!
    let ffsd_leaves: &[(&str, &str)] = &[
        ("fos watch register /", "watch_register"),
        ("fos watch poll 1", "watch_poll"),
        ("fos watch close 1", "watch_close"),
        ("fos fs-lease acquire /", "lease_acquire"),
        ("fos fs-lease release 1", "lease_release"),
        ("fos fs-lease list", "lease_list"),
    ];
    for &(cmd, _) in ffsd_leaves {
        let mut off = ShellState::new();
        let r = off.eval_script(cmd).expect("eval ffsd offline");
        assert_eq!(
            (r.exit_code, r.stdout.as_str()),
            (7, ""),
            "[ffsd-offline] `{cmd}` err={}",
            r.stderr
        );
        assert!(r.stderr.contains("--ffsd-sock"));
    }
    let ffsd_sock = PathBuf::from(format!("/tmp/fos-p2-ffsd-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&ffsd_sock);
    let ffsd_listener = UnixListener::bind(&ffsd_sock).expect("bind fake ffsd");
    let ffsd_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ffsd_mode: Arc<Mutex<String>> = Arc::new(Mutex::new("error".into()));
    let ffsd_stop_bg = Arc::clone(&ffsd_stop);
    let ffsd_mode_bg = Arc::clone(&ffsd_mode);
    let ffsd_thread = std::thread::spawn(move || {
        for conn in ffsd_listener.incoming() {
            if ffsd_stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = conn else { break };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone ffsd"));
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            if ffsd_stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            let req = parse_json(line.trim()).expect("parse ffsd req");
            let op = req.get("op").and_then(JsonVal::as_str).unwrap_or("");
            let reply = if op == "ping" {
                r#"{"ok":true,"op":"ping","mount_gen":7,"durable_seq":1,"blocks":64}"#.to_string()
            } else if op == "cat" {
                r#"{"ok":false,"code":"NOT_FOUND","message":"no such file"}"#.to_string()
            } else if *ffsd_mode_bg.lock().unwrap() == "error" {
                r#"{"ok":false,"code":"PERMISSION_DENIED","message":"ffsd refused"}"#.to_string()
            } else {
                format!(r#"{{"ok":true,"op":"{op}","mount_gen":7}}"#)
            };
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    });
    let mut ffsd_sh =
        ShellState::with_ffsd_root(ffsd_sock.clone(), "p2-client".into(), Some(7)).expect("ffsd");
    for &(cmd, _) in ffsd_leaves {
        *ffsd_mode.lock().unwrap() = "error".into();
        let r_err = ffsd_sh.eval_script(cmd).expect("ffsd err");
        assert_eq!(
            (r_err.exit_code, r_err.stdout.as_str()),
            (5, ""),
            "[ffsd-err] `{cmd}` err={}",
            r_err.stderr
        );
        assert!(r_err.stderr.contains("PERMISSION_DENIED"));

        *ffsd_mode.lock().unwrap() = "missing".into();
        let r_miss = ffsd_sh.eval_script(cmd).expect("ffsd missing");
        assert_ne!(
            r_miss.exit_code, 0,
            "[ffsd-missing] `{cmd}` must fail closed"
        );
        assert!(
            r_miss.stdout.is_empty(),
            "[ffsd-missing] `{cmd}` must not emit stdout: {:?}",
            r_miss.stdout
        );
    }
    ffsd_stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(&ffsd_sock);
    let _ = ffsd_thread.join();
    let _ = std::fs::remove_file(&ffsd_sock);
}

#[test]
fn fos_part3_exposure_grant_and_config_trial_window_ms() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    let h = format!("blake3:{}", "ef".repeat(32));

    // 1. CLI usage & wire-contract checks against mock plane.
    let seen: Arc<Mutex<Vec<(String, JsonVal)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen);
    let server = MockPlaneServer::start("part3", move |req_id, method, req| {
        let args = req.get("args").cloned().unwrap_or(JsonVal::Null);
        seen_bg.lock().unwrap().push((method.to_string(), args));
        let data = match method {
            "exposure.grant" => JsonVal::obj(vec![
                ("amount", JsonVal::Int(50)),
                ("total_grant", JsonVal::Int(550)),
                ("available", JsonVal::Int(550)),
                ("conserved", JsonVal::Bool(true)),
                ("live_capture_seq", JsonVal::Int(10)),
            ]),
            "config.trial.start" => JsonVal::obj(vec![
                ("trial_revision", JsonVal::Int(2)),
                ("started_ms", JsonVal::Int(1_700_000_000_000)),
                ("deadline_ms", JsonVal::Int(1_700_000_005_000)),
            ]),
            "config.trial.eval" => JsonVal::obj(vec![
                ("outcome", JsonVal::s("reverted")),
                ("revision", JsonVal::Int(3)),
            ]),
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(req_id, data)
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // `fos exposure grant` usage negatives (including removed `--approval-op-id`)
    for bad in [
        "fos exposure grant",
        "fos exposure grant notanint",
        "fos exposure grant 50 --approval-op-id",
        "fos exposure grant 50 --approval-op-id ap-old",
        "fos exposure grant 50 --require-approval",
        "fos exposure grant 50 --bogus",
    ] {
        let r = sh.eval_script(bad).expect("bad exposure grant");
        assert_eq!(r.exit_code, 2, "`{bad}` must exit 2: err={}", r.stderr);
    }

    // `fos exposure grant <amount> --require-approval <op>`
    let g = sh
        .eval_script("fos exposure grant 50 --require-approval ap-grant-1")
        .expect("exposure grant");
    assert_eq!(g.exit_code, 0, "err={}", g.stderr);
    assert!(
        g.stdout.contains(
            "exposure granted amount=50 total_grant=550 available=550 conserved=true capture_seq=10"
        ),
        "unexpected grant stdout: {:?}",
        g.stdout
    );

    // `fos config trial-start` rejects removed `--deadline-tick`, sends `window_ms`
    let bad_dl = sh
        .eval_script(&format!(
            "fos config trial-start t1 k v --expected-head {h} --deadline-tick 100"
        ))
        .expect("removed --deadline-tick");
    assert_eq!(
        bad_dl.exit_code, 2,
        "--deadline-tick must be refused with exit 2"
    );
    let ts_custom = sh
        .eval_script(&format!(
            "fos config trial-start t1 net.dns.nameserver 9.9.9.9 --expected-head {h} --window-ms 5000 --actor admin:net"
        ))
        .expect("trial-start --window-ms");
    assert_eq!(ts_custom.exit_code, 0, "err={}", ts_custom.stderr);
    assert!(
        ts_custom
            .stdout
            .contains("config trial started id=t1 revision=2 deadline_ms=1700000005000"),
        "unexpected trial-start stdout: {:?}",
        ts_custom.stdout
    );
    let ts_def = sh
        .eval_script(&format!(
            "fos config trial-start t2 k v --expected-head {h}"
        ))
        .expect("trial-start default window");
    assert_eq!(ts_def.exit_code, 0, "err={}", ts_def.stderr);

    // `fos config trial-eval` rejects positional `<now_tick>` and sends only `health_credited`
    let bad_tick = sh
        .eval_script("fos config trial-eval 101 --withhold")
        .expect("positional now_tick");
    assert_eq!(
        bad_tick.exit_code, 2,
        "positional now_tick must be refused with exit 2"
    );
    let te_w = sh
        .eval_script("fos config trial-eval --withhold --actor admin:net")
        .expect("trial-eval withhold");
    assert_eq!(te_w.exit_code, 0, "err={}", te_w.stderr);
    assert!(
        te_w.stdout
            .contains("config trial outcome=reverted revision=3"),
        "unexpected trial-eval stdout: {:?}",
        te_w.stdout
    );
    let te_c = sh
        .eval_script("fos config trial-eval --confirm")
        .expect("trial-eval confirm");
    assert_eq!(te_c.exit_code, 0, "err={}", te_c.stderr);

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(recorded.len(), 5, "expected 5 mock requests: {recorded:?}");
    assert_eq!(recorded[0].0, "exposure.grant");
    assert_eq!(
        recorded[0].1.get("amount").and_then(JsonVal::as_i64),
        Some(50)
    );
    assert_eq!(
        recorded[0]
            .1
            .get("approval_op_id")
            .and_then(JsonVal::as_str),
        Some("ap-grant-1")
    );
    assert_eq!(recorded[1].0, "config.trial.start");
    assert_eq!(
        recorded[1].1.get("window_ms").and_then(JsonVal::as_i64),
        Some(5_000)
    );
    assert_eq!(recorded[1].1.get("deadline_tick"), None);
    assert_eq!(recorded[2].0, "config.trial.start");
    assert_eq!(
        recorded[2].1.get("window_ms").and_then(JsonVal::as_i64),
        Some(60_000)
    );
    assert_eq!(recorded[3].0, "config.trial.eval");
    assert_eq!(recorded[3].1.get("now_tick"), None);
    assert_eq!(
        recorded[3]
            .1
            .get("health_credited")
            .and_then(JsonVal::as_bool),
        Some(false)
    );
    assert_eq!(recorded[4].0, "config.trial.eval");
    assert_eq!(recorded[4].1.get("now_tick"), None);
    assert_eq!(
        recorded[4]
            .1
            .get("health_credited")
            .and_then(JsonVal::as_bool),
        Some(true)
    );

    // 2. The real plane refuses a grant on an approval that nobody gave, and the totals stay
    //    as they were. A grant with a real vote is in `fos_ykkdu_2_…`.
    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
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
    let plane_bin = build_hosted_plane_for_test(&repo_root);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = PathBuf::from("/tmp").join(format!(
        "fp-p3-{}-{:08x}",
        std::process::id(),
        (nanos & 0xffff_ffff) as u32
    ));
    let profile = root.join("profile");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&profile).expect("mkdir profile");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");
    let init = Command::new(&plane_bin)
        .args(["workspace-init", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--budget", "200"])
        .output()
        .expect("workspace-init");
    assert!(init.status.success());
    let mut child = Command::new(&plane_bin)
        .args(["workspace-serve", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--timeout-secs", "60"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workspace-serve");
    let child_stdout = child.stdout.take().expect("stdout pipe");
    let _guard = ChildGuard(child);
    let mut ready_line = String::new();
    BufReader::new(child_stdout)
        .read_line(&mut ready_line)
        .expect("read ready line");
    let ready = parse_json(ready_line.trim()).expect("parse ready line");
    let sock = PathBuf::from(
        ready
            .get("nerve_sock")
            .and_then(JsonVal::as_str)
            .expect("ready nerve_sock"),
    );
    let mut live = ShellState::new();
    live.set_nerve_socket(sock);
    fn totals(shell: &mut ShellState, when: &str) -> String {
        let status = shell
            .eval_script("fos exposure status")
            .expect("live exposure status");
        assert_eq!(status.exit_code, 0, "{when}: {:?}", status.stderr);
        let (totals, _) = status
            .stdout
            .split_once(" capture_seq=")
            .unwrap_or_else(|| panic!("{when}: no totals in {:?}", status.stdout));
        totals.to_string()
    }
    let before = totals(&mut live, "before");
    let live_grant = live
        .eval_script("fos exposure grant 50 --require-approval ap-1")
        .expect("live exposure grant");
    assert_eq!(
        live_grant.exit_code, 91,
        "a grant on an unknown approval: out={:?} err={:?}",
        live_grant.stdout, live_grant.stderr
    );
    assert!(
        live_grant.stderr.contains("APPROVAL_REQUIRED"),
        "{:?}",
        live_grant.stderr
    );
    assert_eq!(live_grant.stdout, "");
    assert_eq!(totals(&mut live, "after"), before);
    drop(_guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fos_ykkdu_2_lost_reply_query_settles_every_mutating_method() {
    use fos_sh::plane_client::{
        JsonVal, PlaneClient, RecoveryContext, RecoveryPlan, only_reads_call, parse_json,
        recovery_plan,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("repo root");

    // 1. Dynamically discover every method from hosted-plane's generated method table
    //    and every method string that `fos-sh/src/exec.rs` can send.
    let table_src = std::fs::read_to_string(
        repo_root.join("crates/services/hosted-plane/src/methods/table.rs"),
    )
    .expect("read methods/table.rs");
    let exec_src = std::fs::read_to_string(manifest_dir.join("src/exec.rs")).expect("read exec.rs");

    struct TableContract {
        effect: String,
        is_never: bool,
        has_window_ms: bool,
    }
    let mut contracts: BTreeMap<String, TableContract> = BTreeMap::new();
    for line in table_src.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("Contract {") {
            continue;
        }
        let extract = |key: &str| -> Option<String> {
            let needle = format!("{key}: \"");
            let start = trimmed.find(&needle)? + needle.len();
            let end = trimmed[start..].find('"')? + start;
            Some(trimmed[start..end].to_string())
        };
        let Some(name) = extract("name") else {
            continue;
        };
        let eff_needle = "effect: Effect::";
        let eff_start = trimmed.find(eff_needle).expect("effect field") + eff_needle.len();
        let eff_end = trimmed[eff_start..].find(',').expect("effect comma") + eff_start;
        let effect = trimmed[eff_start..eff_end].to_string();
        let is_never = trimmed.contains("Type::Record(PLANE_NEVER)");
        let has_window_ms = trimmed.contains("name: \"window_ms\"");
        contracts.insert(
            name,
            TableContract {
                effect,
                is_never,
                has_window_ms,
            },
        );
    }
    assert!(
        contracts.len() >= 89,
        "expected >= 89 contracts from table.rs, parsed {}",
        contracts.len()
    );

    // Every R0 method that `fos` can send counts as a read, unless the call uses up an approval.
    let plain = RecoveryContext::default();
    let with_approval = RecoveryContext {
        approval_op_id: Some("ap-1".to_string()),
        ..RecoveryContext::default()
    };
    let mut r0_missing = Vec::new();
    let mut mutating_in_table = BTreeSet::new();
    for (name, c) in &contracts {
        let quoted = format!("\"{name}\"");
        if !exec_src.contains(&quoted) {
            continue;
        }
        if c.effect == "R0" {
            if !only_reads_call(name, &plain) {
                r0_missing.push(name.clone());
            }
            assert!(
                !only_reads_call(name, &with_approval),
                "{name}: a call that uses up an approval is not a plain read"
            );
        } else if !c.is_never {
            mutating_in_table.insert(name.clone());
        }
    }
    assert!(
        r0_missing.is_empty(),
        "R0 methods sent by fos that do not count as reads: {r0_missing:?}"
    );
    let legacy_trial = contracts
        .get("config.trial.start")
        .is_some_and(|c| !c.has_window_ms);

    // 2. Spawn a REAL hosted-plane `workspace-serve` instance with vault passphrase.
    let plane_bin = build_hosted_plane_for_test(repo_root);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "fos-ykkdu-live-{}-{}",
        std::process::id(),
        (nanos & 0xffff_ffff) as u32
    ));
    let profile = root.join("profile");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&profile).expect("mkdir profile");
    std::fs::create_dir_all(workspace.join("src")).expect("mkdir workspace/src");
    std::fs::create_dir_all(workspace.join("zones/z1")).expect("mkdir workspace/zones/z1");
    std::fs::write(workspace.join("src/a.txt"), "initial\n").expect("seed src/a.txt");

    // Build a valid uncompressed 1-file USTAR tar layer inside `workspace` for `oci.import` / `oci.materialize`.
    let tar_path = workspace.join("layer.tar");
    let tar_bytes = {
        let content = b"hello from oci\n";
        let mut hdr = [0u8; 512];
        let name = b"hello.txt";
        hdr[..name.len()].copy_from_slice(name);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", content.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u32 = hdr.iter().map(|b| u32::from(*b)).sum();
        let csum_str = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_str.as_bytes());
        let mut buf = Vec::with_capacity(2048);
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(content);
        buf.resize(1024, 0);
        buf.resize(2048, 0);
        buf
    };
    std::fs::write(&tar_path, &tar_bytes).expect("write layer.tar");

    let init = Command::new(&plane_bin)
        .args(["workspace-init", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--budget", "1000"])
        .output()
        .expect("workspace-init");
    assert!(
        init.status.success(),
        "workspace-init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    const VAULT_PASS: &str = "ykkdu-vault-passphrase";
    let mut child = Command::new(&plane_bin)
        .args(["workspace-serve", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--timeout-secs", "120"])
        .args(["--vault-passphrase-file", "/dev/stdin"])
        .env_remove("FOS_VAULT_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workspace-serve");
    let mut passphrase_in = child.stdin.take().expect("stdin pipe");
    writeln!(passphrase_in, "{VAULT_PASS}").expect("write vault passphrase");
    drop(passphrase_in);
    let child_stdout = child.stdout.take().expect("stdout pipe");
    let _guard = ChildGuard(child);
    let mut ready_line = String::new();
    BufReader::new(child_stdout)
        .read_line(&mut ready_line)
        .expect("read ready line");
    let ready = parse_json(ready_line.trim()).expect("parse ready line");
    let nerve_sock = PathBuf::from(
        ready
            .get("nerve_sock")
            .and_then(JsonVal::as_str)
            .expect("nerve_sock"),
    );
    let operator_sock = PathBuf::from(
        ready
            .get("operator_sock")
            .and_then(JsonVal::as_str)
            .expect("operator_sock"),
    );

    // Helper: invoke `operator.sock` from a detached process in its own session + PTY
    // so `hosted-plane`'s independent-reviewer `SO_PEERCRED` check is genuinely satisfied.
    let detached_operator_seq = AtomicU64::new(1);
    let detached_operator_reply =
        |principal: &str, op_id: &str, method: &str, args_json: &str| -> String {
            let n = detached_operator_seq.fetch_add(1, Ordering::Relaxed);
            let out_file = root.join(format!("op-reply-{n}.json"));
            let py = r#"
import fcntl, json, os, pty, secrets, socket, sys, termios, time
sock_path, out_path, principal, op_id, method, args_raw = sys.argv[1:7]
first = os.getpid()
if os.fork():
    os._exit(0)
while os.getppid() == first:
    time.sleep(0.01)
os.setsid()
m, s = pty.openpty()
try:
    fcntl.ioctl(s, termios.TIOCSCTTY, 0)
except OSError:
    pass
def rpc(payload):
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect(sock_path)
    c.sendall((json.dumps(payload) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = c.recv(65536)
        if not chunk:
            break
        buf += chunk
    c.close()
    return json.loads(buf.decode())
sec = "fos-session-" + secrets.token_hex(32)
reg = rpc({
    "request_id": f"ykkdu-reg-{op_id}",
    "surface": "fos",
    "principal": principal,
    "tool_participating": True,
    "op_id": f"ykkdu-reg-{op_id}",
    "method": "session.register",
    "session": sec,
    "args": {},
})
if not reg.get("ok"):
    with open(out_path, "w") as f:
        json.dump(reg, f)
    os._exit(0)
rep = rpc({
    "request_id": f"ykkdu-req-{op_id}",
    "surface": "fos",
    "principal": principal,
    "tool_participating": True,
    "op_id": op_id,
    "method": method,
    "session": sec,
    "args": json.loads(args_raw),
})
rpc({
    "request_id": f"ykkdu-end-{op_id}",
    "surface": "fos",
    "principal": principal,
    "tool_participating": True,
    "op_id": f"ykkdu-end-{op_id}",
    "method": "session.end",
    "session": sec,
    "args": {},
})
with open(out_path + ".tmp", "w") as f:
    json.dump(rep, f)
os.replace(out_path + ".tmp", out_path)
os.close(s)
os.close(m)
"#;
            let st = Command::new("python3")
                .arg("-c")
                .arg(py)
                .arg(&operator_sock)
                .arg(&out_file)
                .arg(principal)
                .arg(op_id)
                .arg(method)
                .arg(args_json)
                .status()
                .expect("spawn python3 detached operator");
            assert!(st.success(), "python3 detached operator failed: {st}");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            while !out_file.exists() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for detached operator reply for {method}"
                );
                thread::sleep(std::time::Duration::from_millis(10));
            }
            let raw = std::fs::read_to_string(&out_file).expect("read operator reply");
            let _ = std::fs::remove_file(&out_file);
            raw
        };
    // The same for a call that must succeed.
    let detached_operator_call =
        |principal: &str, op_id: &str, method: &str, args_json: &str| -> String {
            let raw = detached_operator_reply(principal, op_id, method, args_json);
            let parsed = parse_json(raw.trim()).expect("parse operator reply");
            assert_eq!(
                parsed.get("ok").and_then(JsonVal::as_bool),
                Some(true),
                "detached operator `{method}` failed: {raw}"
            );
            raw
        };

    // One persistent fault-injecting Unix proxy in front of `nerve_sock` so every
    // principal keeps one canonical `PlaneSession` throughout the test.
    struct DropSpec {
        method: String,
        forward_change: bool,
        captured_op: String,
        dropped: bool,
    }
    let proxy_sock = root.join("proxy.sock");
    let proxy_listener = UnixListener::bind(&proxy_sock).expect("bind proxy.sock");
    let proxy_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let proxy_spec: std::sync::Arc<std::sync::Mutex<Option<DropSpec>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let proxy_thread = {
        let real = nerve_sock.clone();
        let stop = std::sync::Arc::clone(&proxy_stop);
        let spec_arc = std::sync::Arc::clone(&proxy_spec);
        thread::spawn(move || {
            for incoming in proxy_listener.incoming() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut client) = incoming else {
                    break;
                };
                let mut reader = BufReader::new(client.try_clone().expect("clone client"));
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req = parse_json(line.trim()).expect("parse req json");
                let method = req
                    .get("method")
                    .and_then(JsonVal::as_str)
                    .unwrap_or_default()
                    .to_string();
                let has_session = req.get("session").is_some();
                let should_intercept = {
                    let guard = spec_arc.lock().unwrap();
                    guard
                        .as_ref()
                        .is_some_and(|s| !s.dropped && s.method == method && has_session)
                };
                if should_intercept {
                    let forward_change = spec_arc
                        .lock()
                        .unwrap()
                        .as_ref()
                        .expect("spec")
                        .forward_change;
                    let op_id = req
                        .get("op_id")
                        .and_then(JsonVal::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if forward_change {
                        let wire = if legacy_trial && method == "config.trial.start" {
                            // Unmerged lane6 hosted-plane expects `deadline_tick` rather than `window_ms`.
                            let mut patched = req.clone();
                            if let JsonVal::Obj(top) = &mut patched
                                && let Some((_, JsonVal::Obj(a))) =
                                    top.iter_mut().find(|(k, _)| k == "args")
                            {
                                a.retain(|(k, _)| k != "window_ms");
                                a.push(("deadline_tick".to_string(), JsonVal::wide(100)));
                            }
                            format!("{}\n", patched.to_json_string())
                        } else if legacy_trial && method == "config.trial.eval" {
                            let mut patched = req.clone();
                            if let JsonVal::Obj(top) = &mut patched
                                && let Some((_, JsonVal::Obj(a))) =
                                    top.iter_mut().find(|(k, _)| k == "args")
                            {
                                a.push(("now_tick".to_string(), JsonVal::wide(10)));
                            }
                            format!("{}\n", patched.to_json_string())
                        } else {
                            line.clone()
                        };
                        let mut upstream = UnixStream::connect(&real).expect("connect real");
                        upstream.write_all(wire.as_bytes()).expect("forward req");
                        let mut uread = BufReader::new(upstream);
                        let mut urep = String::new();
                        uread.read_line(&mut urep).expect("read real reply");
                        let parsed = parse_json(urep.trim()).expect("parse real reply");
                        assert_eq!(
                            parsed.get("ok").and_then(JsonVal::as_bool),
                            Some(true),
                            "real server refused `{method}` during forward_change=true: {urep}"
                        );
                    }
                    if let Some(s) = spec_arc.lock().unwrap().as_mut() {
                        s.captured_op = op_id;
                        s.dropped = true;
                    }
                    // Drop connection to `fos` so the reply is lost after dispatch!
                    drop(client);
                } else {
                    let mut upstream = UnixStream::connect(&real).expect("connect real");
                    upstream.write_all(line.as_bytes()).expect("forward aux");
                    let mut uread = BufReader::new(upstream);
                    let mut urep = String::new();
                    uread.read_line(&mut urep).expect("read aux reply");
                    let _ = client.write_all(urep.as_bytes());
                }
            }
        })
    };

    let approval_seq = AtomicU64::new(1);

    // Helper: ask the real server for the exact approval challenge for `plain_cmd`
    // (running `plain_cmd` once unapproved -> exit 91 -> `1. ask: ...`), then vote
    // approve on `operator.sock`. Returns the approved `operation_id`.
    let approve_cmd = |plain_cmd: &str| -> String {
        let mut sh = ShellState::new();
        sh.set_nerve_socket(proxy_sock.clone());
        let first = sh
            .eval_script(plain_cmd)
            .unwrap_or_else(|e| panic!("eval unapproved `{plain_cmd}`: {e}"));
        assert_eq!(
            first.exit_code, 91,
            "expected APPROVAL_REQUIRED (91) for `{plain_cmd}`, got rc={} out={:?} err={:?}",
            first.exit_code, first.stdout, first.stderr
        );
        let ask = first
            .stderr
            .lines()
            .find_map(|l| l.strip_prefix("1. ask: "))
            .unwrap_or_else(|| {
                panic!(
                    "missing `1. ask:` in refusal for `{plain_cmd}`:\n{}",
                    first.stderr
                )
            })
            .to_string();
        let ch_res = sh
            .eval_script(&format!("{ask} --json"))
            .unwrap_or_else(|e| panic!("eval `{ask} --json`: {e}"));
        assert_eq!(
            ch_res.exit_code, 0,
            "challenge `{ask}` failed: rc={} out={:?} err={:?}",
            ch_res.exit_code, ch_res.stdout, ch_res.stderr
        );
        let ch_j = parse_json(ch_res.stdout.trim()).expect("parse challenge json");
        let data = ch_j.get("data").expect("challenge data");
        let text = |key: &str| -> String {
            data.get(key)
                .and_then(JsonVal::as_str)
                .unwrap_or_else(|| panic!("missing {key} in {data:?}"))
                .to_string()
        };
        let ap_id = text("operation_id");
        let digest = text("canonical_digest");
        let undo = text("compensation_summary");
        let nonce = text("presence_nonce");
        let vote_args = JsonVal::obj(vec![
            ("operation_id", JsonVal::s(&ap_id)),
            ("signed_challenge_digest", JsonVal::s(&digest)),
            ("presented_compensation_summary", JsonVal::s(&undo)),
            ("presence_nonce", JsonVal::s(&nonce)),
            ("approved", JsonVal::Bool(true)),
        ])
        .to_json_string();
        let vote_op = format!("ykkdu-vote-{ap_id}");
        let _ = detached_operator_call("human-reviewer", &vote_op, "approval.vote", &vote_args);
        ap_id
    };

    // Helper: mint + approve a Warden challenge with explicit `effect_args`.
    let approve = |proposer: &str, method: &str, effect_args: &str| -> String {
        let n = approval_seq.fetch_add(1, Ordering::Relaxed);
        let ap_id = format!("ap-ykkdu-{n}");
        let nonce = format!("nonce-ykkdu-{n}");
        let mut agent = PlaneClient::new(proxy_sock.clone());
        let ch = agent
            .call(
                proposer,
                "approval.challenge",
                JsonVal::obj(vec![
                    ("operation_id", JsonVal::s(&ap_id)),
                    ("effect_method", JsonVal::s(method)),
                    ("effect_args", JsonVal::s(effect_args)),
                    ("compensation_summary", JsonVal::s("undo test")),
                    ("presence_nonce", JsonVal::s(&nonce)),
                    ("ttl_ms", JsonVal::wide(600_000)),
                ]),
            )
            .unwrap_or_else(|e| panic!("approval.challenge for {method} failed: {e}"));
        let digest = ch
            .data
            .get("canonical_digest")
            .and_then(JsonVal::as_str)
            .expect("canonical_digest")
            .to_string();
        let vote_args = JsonVal::obj(vec![
            ("operation_id", JsonVal::s(&ap_id)),
            ("signed_challenge_digest", JsonVal::s(&digest)),
            ("presented_compensation_summary", JsonVal::s("undo test")),
            ("presence_nonce", JsonVal::s(&nonce)),
            ("approved", JsonVal::Bool(true)),
        ])
        .to_json_string();
        let vote_op = format!("ykkdu-vote-{ap_id}");
        let _ = detached_operator_call("human-reviewer", &vote_op, "approval.vote", &vote_args);
        ap_id
    };

    // Helper: run `fos_cmd` through `proxy_sock` with fault injection on `target_method`.
    let run_with_lost_reply = |target_method: &str,
                               forward_change: bool,
                               fos_cmd: &str|
     -> (i32, String, String, String) {
        *proxy_spec.lock().unwrap() = Some(DropSpec {
            method: target_method.to_string(),
            forward_change,
            captured_op: String::new(),
            dropped: false,
        });
        let mut sh = ShellState::new();
        sh.set_nerve_socket(proxy_sock.clone());
        let out = sh.eval_script(fos_cmd).expect("eval lost-reply cmd");
        let spec = proxy_spec
            .lock()
            .unwrap()
            .take()
            .expect("proxy spec present");
        assert!(
            spec.dropped,
            "{target_method}: proxy never intercepted an authenticated request for `{fos_cmd}` (rc={} out={:?} err={:?})",
            out.exit_code, out.stdout, out.stderr
        );
        (out.exit_code, out.stdout, out.stderr, spec.captured_op)
    };

    let normalize_op_ids = |s: &str| -> String {
        let mut out = String::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if s[i..].starts_with("fos-sh-op-") {
                out.push_str("fos-sh-op-<ID>");
                i += "fos-sh-op-".len();
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'-') {
                    i += 1;
                }
            } else {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    };

    let run_query_fingerprint = |sock: &PathBuf, query_cmd: &str, op_id: &str| -> String {
        let mut sh = ShellState::new();
        sh.set_nerve_socket(sock.clone());
        let cmd = if query_cmd.contains("--json") {
            query_cmd.to_string()
        } else {
            format!("{query_cmd} --json")
        };
        let res = sh
            .eval_script(&cmd)
            .unwrap_or_else(|e| panic!("eval query `{cmd}`: {e}"));
        let raw = res.stdout.trim();
        let env = parse_json(raw).unwrap_or_else(|e| {
            panic!(
                "query `{cmd}` did not emit JSON (rc={}): out={:?} err={:?} err={e}",
                res.exit_code, res.stdout, res.stderr
            )
        });
        let ok = env.get("ok").and_then(JsonVal::as_bool);
        let err_code = env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str)
            .map(str::to_string);
        let mut data_str = env
            .get("data")
            .map(JsonVal::to_json_string)
            .unwrap_or_else(|| "null".to_string());
        if !op_id.is_empty() {
            data_str = data_str.replace(op_id, "<OP_ID>");
        }
        format!(
            "rc={} ok={ok:?} err={err_code:?} data={data_str}",
            res.exit_code
        )
    };

    let checked: std::cell::RefCell<BTreeSet<String>> = std::cell::RefCell::new(BTreeSet::new());

    // Helper: verify one mutating `fos` command end-to-end (text==json parity + before!=after!).
    let verify_fos_method = |method: &str,
                             fos_cmd_plain: &str,
                             fos_cmd_json: &str,
                             substitutions: &[(&str, &str)],
                             expect_no_query: bool| {
        assert!(
            checked.borrow_mut().insert(method.to_string()),
            "duplicate check for {method}"
        );
        // A. Lost reply where change did NOT happen (both plain & --json).
        let (rc_txt, out_txt, err_txt, _op_txt) = run_with_lost_reply(method, false, fos_cmd_plain);
        let (rc_js, out_js, err_js, op_before) = run_with_lost_reply(method, false, fos_cmd_json);
        assert_eq!(
            (rc_txt, rc_js),
            (11, 11),
            "{method}: lost reply must exit 11 (OUTCOME_UNKNOWN)\nplain err:\n{err_txt}\njson out:\n{out_js}\njson err:\n{err_js}"
        );
        assert!(out_txt.is_empty(), "{method}: plain stdout must be empty");
        assert!(err_js.is_empty(), "{method}: json stderr must be empty");

        let env_before = parse_json(out_js.trim()).expect("parse OUTCOME_UNKNOWN json");
        let err_obj = env_before.get("error").expect("error object");
        assert_eq!(
            err_obj.get("code").and_then(JsonVal::as_str),
            Some("OUTCOME_UNKNOWN"),
            "{method}: expected OUTCOME_UNKNOWN"
        );
        let json_cmds: Vec<String> = err_obj
            .get("fix")
            .and_then(JsonVal::as_array)
            .expect("error.fix array")
            .iter()
            .filter_map(|f| f.get("command").and_then(JsonVal::as_str))
            .map(str::to_string)
            .collect();
        let text_cmds: Vec<String> = err_txt
            .lines()
            .filter_map(|l| l.strip_prefix("try: "))
            .map(str::to_string)
            .collect();
        let norm_json: Vec<String> = json_cmds.iter().map(|c| normalize_op_ids(c)).collect();
        let norm_text: Vec<String> = text_cmds.iter().map(|c| normalize_op_ids(c)).collect();
        assert_eq!(
            norm_text, norm_json,
            "{method}: commands shown to person must equal --json error.fix\nstderr:\n{err_txt}\njson:\n{out_js}"
        );

        if expect_no_query {
            assert!(
                json_cmds.is_empty(),
                "{method}: must not name a fake query: {json_cmds:?}"
            );
            let msg = err_obj
                .get("message")
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            assert!(
                msg.contains("no query can tell") && err_txt.contains("no query can tell"),
                "{method}: must state that no query can tell\nmsg={msg}\nstderr={err_txt}"
            );
            return;
        }

        assert!(
            !json_cmds.is_empty(),
            "{method}: must name a recovery query, got empty error.fix\njson:\n{out_js}"
        );
        let mut q_before = json_cmds.last().unwrap().clone();
        for (k, v) in substitutions {
            q_before = q_before.replace(k, v);
        }
        let ans_before = run_query_fingerprint(&proxy_sock, &q_before, &op_before);

        // B. Lost reply where change DID happen on the real hosted-plane!
        let (rc_after, out_after, _err_after, op_after) =
            run_with_lost_reply(method, true, fos_cmd_json);
        assert_eq!(
            rc_after, 11,
            "{method}: lost reply after change must exit 11"
        );
        let env_after = parse_json(out_after.trim()).expect("parse after json");
        let after_cmds: Vec<String> = env_after
            .get("error")
            .and_then(|e| e.get("fix"))
            .and_then(JsonVal::as_array)
            .expect("after error.fix")
            .iter()
            .filter_map(|f| f.get("command").and_then(JsonVal::as_str))
            .map(str::to_string)
            .collect();
        let mut q_after = after_cmds.last().expect("after settling query").clone();
        for (k, v) in substitutions {
            q_after = q_after.replace(k, v);
        }
        let ans_after = run_query_fingerprint(&proxy_sock, &q_after, &op_after);
        assert_ne!(
            ans_before, ans_after,
            "{method}: named recovery query `{q_after}` gave the SAME answer before and after the change!\n  before ({q_before}): {ans_before}\n  after  ({q_after}): {ans_after}"
        );
    };

    // Helper for terminal-only operator mutations (`approval.vote`, `session.end`) executed
    // through a genuinely detached operator process in its own session + PTY.
    let verify_terminal_method = |method: &str, principal: &str, args: JsonVal| {
        assert!(
            checked.borrow_mut().insert(method.to_string()),
            "duplicate check for {method}"
        );
        // What the shell makes of the arguments of this call, as after a lost reply.
        let ctx = RecoveryContext::from_call(method, &args);
        let query = |op_id: &str| match recovery_plan(principal, method, &ctx, op_id) {
            RecoveryPlan::Queries(cmds) => cmds
                .last()
                .unwrap_or_else(|| panic!("{method}: no query is named"))
                .command
                .clone(),
            RecoveryPlan::NoQuery(why) => panic!("{method}: {why}"),
        };
        let op_before = format!("ykkdu-before-{method}");
        let q_before = query(&op_before);
        let ans_before = run_query_fingerprint(&proxy_sock, &q_before, &op_before);
        let real_op = format!("ykkdu-live-{method}");
        let _ = detached_operator_call(principal, &real_op, method, &args.to_json_string());
        let q_after = query(&real_op);
        let ans_after = run_query_fingerprint(&proxy_sock, &q_after, &real_op);
        assert_ne!(
            ans_before, ans_after,
            "{method}: recovery query `{q_after}` gave the SAME answer before and after!\n  before: {ans_before}\n  after:  {ans_after}"
        );
    };

    // --- Run EVERY mutating method from `table.rs` that `fos` can send! ---

    // 1. Anchor & Atlas & Audit & Service Start (start `svc-ykkdu` first so approval.challenge can target it)
    verify_fos_method(
        "anchor.capture",
        "fos anchor capture anc-1",
        "fos anchor capture anc-1 --json",
        &[],
        false,
    );
    verify_fos_method(
        "atlas.rebuild",
        "fos atlas rebuild",
        "fos atlas rebuild --json",
        &[],
        false,
    );
    verify_fos_method(
        "audit.record",
        "fos audit record operator write_subtree h-ykkdu /src",
        "fos audit record operator write_subtree h-ykkdu /src --json",
        &[],
        false,
    );
    verify_fos_method(
        "service.start",
        "fos service start svc-ykkdu",
        "fos service start svc-ykkdu --json",
        &[],
        false,
    );

    // 2. Approval challenge & vote (targeting the live `svc-ykkdu` service)
    verify_fos_method(
        "approval.challenge",
        "fos approval challenge ch-ykkdu-1 service.token '{\"name\":\"svc-ykkdu\"}' 'undo' n-1",
        "fos approval challenge ch-ykkdu-1 service.token '{\"name\":\"svc-ykkdu\"}' 'undo' n-1 --json",
        &[],
        false,
    );
    {
        let mut sh = ShellState::new();
        sh.set_nerve_socket(proxy_sock.clone());
        let ch = sh
            .eval_script("fos approval status ch-ykkdu-1 --json")
            .expect("approval status");
        let ch_j = parse_json(ch.stdout.trim()).expect("parse approval status");
        let digest = ch_j
            .get("data")
            .and_then(|d| d.get("canonical_digest"))
            .and_then(JsonVal::as_str)
            .expect("digest")
            .to_string();
        verify_terminal_method(
            "approval.vote",
            "vote-reviewer",
            JsonVal::obj(vec![
                ("operation_id", JsonVal::s("ch-ykkdu-1")),
                ("signed_challenge_digest", JsonVal::s(&digest)),
                ("presented_compensation_summary", JsonVal::s("undo")),
                ("presence_nonce", JsonVal::s("n-1")),
                ("approved", JsonVal::Bool(true)),
            ]),
        );

        // A denial: no query shows whether it was recorded. Re-voting on the unchanged nonce is
        // refused, but the same id can be re-issued with a fresh nonce and a vote then counts for
        // the new one, so the shell advises reading `fos approval status ID --json` first and
        // never calls voting again safe.
        let mut ask = |script: &str| {
            let reply = sh.eval_script(script).expect("ask about ch-ykkdu-2");
            let env = parse_json(reply.stdout.trim()).expect("parse ch-ykkdu-2");
            env.get("data").cloned().expect("data of ch-ykkdu-2")
        };
        ask(
            "fos approval challenge ch-ykkdu-2 service.token '{\"name\":\"svc-ykkdu\"}' 'undo' n-2 --json",
        );
        let open = ask("fos approval status ch-ykkdu-2 --json");
        let digest = open.get("canonical_digest").and_then(JsonVal::as_str);
        let answer = |nonce: &str, digest_s: &str, approved: bool| {
            JsonVal::obj(vec![
                ("operation_id", JsonVal::s("ch-ykkdu-2")),
                ("signed_challenge_digest", JsonVal::s(digest_s)),
                ("presented_compensation_summary", JsonVal::s("undo")),
                ("presence_nonce", JsonVal::s(nonce)),
                ("approved", JsonVal::Bool(approved)),
            ])
        };
        let digest_1 = digest.expect("digest").to_string();
        let ctx = RecoveryContext::from_call("approval.vote", &answer("n-2", &digest_1, false));
        let plan = recovery_plan("vote-reviewer", "approval.vote", &ctx, "ykkdu-deny");
        match &plan {
            RecoveryPlan::Queries(cmds) => {
                assert_eq!(cmds.len(), 1, "{plan:?}");
                assert_eq!(cmds[0].command, "fos approval status ch-ykkdu-2 --json");
                let r = cmds[0].rationale.to_ascii_lowercase();
                assert!(
                    r.contains("no query")
                        && r.contains("same id")
                        && r.contains("counts for the new one")
                        && !r.contains("safe"),
                    "denial recovery advice wrong: {}",
                    cmds[0].rationale
                );
            }
            other => panic!("expected Queries for denial with plain id, got {other:?}"),
        }
        // Omitted `approved` counts as an approval and names `admitted_count`, `consumed`, expiry.
        let omitted_ctx = RecoveryContext::from_call(
            "approval.vote",
            &JsonVal::obj(vec![("operation_id", JsonVal::s("ch-ykkdu-2"))]),
        );
        assert!(omitted_ctx.approved);
        match recovery_plan("vote-reviewer", "approval.vote", &omitted_ctx, "ykkdu-ok") {
            RecoveryPlan::Queries(cmds) => {
                assert_eq!(cmds.len(), 1);
                assert_eq!(cmds[0].command, "fos approval status ch-ykkdu-2 --json");
                assert!(
                    cmds[0].rationale.contains("admitted_count")
                        && cmds[0].rationale.contains("consumed")
                        && cmds[0].rationale.contains("expir"),
                    "approval rationale wrong: {}",
                    cmds[0].rationale
                );
            }
            other => panic!("expected approval Queries when `approved` omitted, got {other:?}"),
        }
        let vote = |op_id: &str, nonce: &str, digest_s: &str, approved: bool| {
            let args = answer(nonce, digest_s, approved).to_json_string();
            let reply = detached_operator_reply("vote-reviewer", op_id, "approval.vote", &args);
            let env = parse_json(reply.trim()).expect("parse the vote");
            let code = env.get("error").and_then(|e| e.get("code"));
            (
                env.get("ok").and_then(JsonVal::as_bool),
                code.and_then(JsonVal::as_str).map(str::to_string),
            )
        };
        assert_eq!(
            vote("ykkdu-deny", "n-2", &digest_1, false),
            (Some(true), None)
        );
        assert_eq!(ask("fos approval status ch-ykkdu-2 --json"), open);
        let used = (Some(false), Some("STALE_PRESENCE_REPLAY".to_string()));
        assert_eq!(vote("ykkdu-deny-again", "n-2", &digest_1, false), used);
        assert_eq!(vote("ykkdu-approve-now", "n-2", &digest_1, true), used);
        assert_eq!(ask("fos approval status ch-ykkdu-2 --json"), open);

        // Re-issuing the denied id with a fresh nonce allows a second vote to count and even
        // turn the id into a spendable approval, proving why checking status first is required.
        ask(
            "fos approval challenge ch-ykkdu-2 service.token '{\"name\":\"svc-ykkdu\"}' 'undo' n-2-reissued --json",
        );
        let reissued = ask("fos approval status ch-ykkdu-2 --json");
        let digest_2 = reissued
            .get("canonical_digest")
            .and_then(JsonVal::as_str)
            .expect("reissued digest")
            .to_string();
        assert_eq!(
            vote("ykkdu-approve-reissued", "n-2-reissued", &digest_2, true),
            (Some(true), None)
        );
        let after_reissue = ask("fos approval status ch-ykkdu-2 --json");
        assert_eq!(
            after_reissue
                .get("admitted_count")
                .and_then(JsonVal::as_i64),
            Some(1)
        );
        assert_eq!(
            after_reissue
                .get("ready_for_execution")
                .and_then(JsonVal::as_bool),
            Some(true)
        );
    }

    // 3. Config: commit, rollback, trial.start, trial.eval, views (--zone)
    let get_cfg_head = || -> String {
        let mut sh = ShellState::new();
        sh.set_nerve_socket(proxy_sock.clone());
        let r = sh.eval_script("fos config get --json").expect("config get");
        parse_json(r.stdout.trim())
            .expect("parse config get")
            .get("data")
            .and_then(|d| d.get("authority_head"))
            .and_then(JsonVal::as_str)
            .expect("authority_head")
            .to_string()
    };
    {
        let head = get_cfg_head();
        let base = format!(
            "fos config set zone.hostname ykkdu-host --expected-head {head} --actor admin:net"
        );
        let ap = approve_cmd(&base);
        verify_fos_method(
            "config.commit",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        let base = "fos config rollback 0 --actor admin:sys";
        let ap = approve_cmd(base);
        verify_fos_method(
            "config.rollback",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        let head = get_cfg_head();
        let effect_args = if legacy_trial {
            format!(
                "{{\"trial_id\":\"tr-1\",\"expected_head\":\"{head}\",\"deadline_tick\":\"100\",\"coerce_strings\":true,\"changes\":{{\"net.dns.nameserver\":\"1.1.1.1\"}}}}"
            )
        } else {
            format!(
                "{{\"trial_id\":\"tr-1\",\"expected_head\":\"{head}\",\"window_ms\":\"1000\",\"coerce_strings\":true,\"changes\":{{\"net.dns.nameserver\":\"1.1.1.1\"}}}}"
            )
        };
        let ap = approve("admin:net", "config.trial.start", &effect_args);
        verify_fos_method(
            "config.trial.start",
            &format!(
                "fos config trial-start tr-1 net.dns.nameserver 1.1.1.1 --expected-head {head} --window-ms 1000 --actor admin:net --require-approval {ap}"
            ),
            &format!(
                "fos config trial-start tr-1 net.dns.nameserver 1.1.1.1 --expected-head {head} --window-ms 1000 --actor admin:net --require-approval {ap} --json"
            ),
            &[],
            false,
        );
    }
    {
        let effect_args = if legacy_trial {
            r#"{"now_tick":"10","health_credited":true}"#
        } else {
            r#"{"health_credited":true}"#
        };
        let ap = approve("admin:net", "config.trial.eval", effect_args);
        verify_fos_method(
            "config.trial.eval",
            &format!("fos config trial-eval --confirm --actor admin:net --require-approval {ap}"),
            &format!(
                "fos config trial-eval --confirm --actor admin:net --require-approval {ap} --json"
            ),
            &[],
            false,
        );
    }
    verify_fos_method(
        "config.views",
        "fos config views --zone z1",
        "fos config views --zone z1 --json",
        &[],
        false,
    );

    // 4. Services (token with approval `ch-ykkdu-1`, restart, fault -> produces worker crash!, stop)
    verify_fos_method(
        "service.token",
        "fos service token svc-ykkdu --require-approval ch-ykkdu-1",
        "fos service token svc-ykkdu --require-approval ch-ykkdu-1 --json",
        &[],
        false,
    );
    {
        let ap = approve("operator", "service.restart", r#"{"name":"svc-ykkdu"}"#);
        verify_fos_method(
            "service.restart",
            &format!("fos service restart svc-ykkdu --require-approval {ap}"),
            &format!("fos service restart svc-ykkdu --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        let ap = approve("operator", "service.fault", r#"{"name":"svc-ykkdu"}"#);
        verify_fos_method(
            "service.fault",
            &format!("fos service fault svc-ykkdu --require-approval {ap}"),
            &format!("fos service fault svc-ykkdu --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        // Start a second service so `service.stop` runs on a live service.
        let mut sh = ShellState::new();
        sh.set_nerve_socket(proxy_sock.clone());
        let r = sh
            .eval_script("fos service start svc-stop")
            .expect("start svc-stop");
        assert_eq!(r.exit_code, 0, "start svc-stop failed: {}", r.stderr);
        let ap = approve("operator", "service.stop", r#"{"name":"svc-stop"}"#);
        verify_fos_method(
            "service.stop",
            &format!("fos service stop svc-stop --require-approval {ap}"),
            &format!("fos service stop svc-stop --require-approval {ap} --json"),
            &[],
            false,
        );
    }

    // 5. Crash subsystem (using the real worker crash created by `service.fault` above!)
    let crash_id = {
        let mut sh = ShellState::new();
        sh.set_nerve_socket(proxy_sock.clone());
        let r = sh.eval_script("fos crash list --json").expect("crash list");
        let j = parse_json(r.stdout.trim()).expect("parse crash list");
        j.get("data")
            .and_then(|d| d.get("crashes"))
            .and_then(JsonVal::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("crash_id"))
            .and_then(JsonVal::as_str)
            .expect("crash_id from service.fault")
            .to_string()
    };
    verify_fos_method(
        "crash.seal-core",
        &format!("echo ykkdu-core-key | fos crash seal-core {crash_id}"),
        &format!("echo ykkdu-core-key | fos crash seal-core {crash_id} --json"),
        &[],
        false,
    );
    verify_fos_method(
        "crash.harvest",
        "fos crash harvest --slot slot-a",
        "fos crash harvest --slot slot-a --json",
        &[],
        false,
    );
    {
        let base = "echo ykkdu-core-key | fos crash unlock-vault";
        let ap = approve_cmd(base);
        verify_fos_method(
            "crash.unlock-vault",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        let base = format!("fos crash open-harvest {crash_id} --clearance operator");
        let ap = approve_cmd(&base);
        verify_fos_method(
            "crash.open-harvest",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }

    // 6. Exposure subsystem
    verify_fos_method(
        "exposure.reserve",
        "fos exposure reserve exp-1 10",
        "fos exposure reserve exp-1 10 --json",
        &[],
        false,
    );
    verify_fos_method(
        "exposure.cancel",
        "fos exposure cancel exp-1",
        "fos exposure cancel exp-1 --json",
        &[],
        false,
    );
    verify_fos_method(
        "exposure.reconcile",
        "fos exposure reconcile exp-1 --actual 4",
        "fos exposure reconcile exp-1 --actual 4 --json",
        &[],
        false,
    );

    // 7. Graph subsystem
    verify_fos_method(
        "graph.add-node",
        "fos graph add-node n1 s1 first",
        "fos graph add-node n1 s1 first --json",
        &[],
        false,
    );
    {
        let mut sh = ShellState::new();
        sh.set_nerve_socket(proxy_sock.clone());
        let r = sh
            .eval_script("fos graph add-node n2 s1 second")
            .expect("add n2");
        assert_eq!(r.exit_code, 0, "add n2 failed: {}", r.stderr);
    }
    verify_fos_method(
        "graph.add-edge",
        "fos graph add-edge n1 n2 delegates s1",
        "fos graph add-edge n1 n2 delegates s1 --json",
        &[],
        false,
    );

    // 8. Identity subsystem (enroll, delegate, bind-agent, auth [NO QUERY], revoke)
    {
        let base = "fos identity enroll enr-1 k-log:fp-log k-app:fp-app k-rec:fp-rec";
        let ap = approve_cmd(base);
        verify_fos_method(
            "identity.enroll",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        let base = "fos identity delegate k-log k-agent agent-ykkdu fp-agent";
        let ap = approve_cmd(base);
        verify_fos_method(
            "identity.delegate",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        let manifest_digest =
            "blake3:1111111111111111111111111111111111111111111111111111111111111111";
        verify_fos_method(
            "identity.bind-agent",
            &format!("fos identity bind-agent k-agent {manifest_digest} model-x"),
            &format!("fos identity bind-agent k-agent {manifest_digest} model-x --json"),
            &[],
            false,
        );
    }
    verify_fos_method(
        "identity.auth",
        "fos identity auth k-log",
        "fos identity auth k-log --json",
        &[],
        true,
    );
    {
        let base = "fos identity revoke k-agent --actor operator";
        let ap = approve_cmd(base);
        verify_fos_method(
            "identity.revoke",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }

    // 9. OCI import & materialize
    {
        let tar_s = tar_path.display().to_string();
        verify_fos_method(
            "oci.import",
            &format!("fos image import img-ykkdu {tar_s}"),
            &format!("fos image import img-ykkdu {tar_s} --json"),
            &[],
            false,
        );
    }
    {
        // `fos zone create` does not have a `--json` flag; verify its plain-text lost-reply
        // query (`try: fos op status ...`) directly before and after real materialization.
        assert!(checked.borrow_mut().insert("oci.materialize".to_string()));
        let cmd = "fos zone create z-oci --image img-ykkdu";
        let (rc_b, out_b, err_b, op_b) = run_with_lost_reply("oci.materialize", false, cmd);
        assert_eq!(
            rc_b, 11,
            "oci.materialize before: out={out_b:?} err={err_b:?}"
        );
        let q_b = err_b
            .lines()
            .filter_map(|l| l.strip_prefix("try: "))
            .next_back()
            .unwrap_or_else(|| panic!("oci.materialize missing `try:` query:\n{err_b}"))
            .to_string();
        let ans_b = run_query_fingerprint(&proxy_sock, &q_b, &op_b);
        let (rc_a, _out_a, err_a, op_a) = run_with_lost_reply("oci.materialize", true, cmd);
        assert_eq!(rc_a, 11, "oci.materialize after: err={err_a:?}");
        let q_a = err_a
            .lines()
            .filter_map(|l| l.strip_prefix("try: "))
            .next_back()
            .expect("oci.materialize after query")
            .to_string();
        let ans_a = run_query_fingerprint(&proxy_sock, &q_a, &op_a);
        assert_ne!(
            ans_b, ans_a,
            "oci.materialize recovery query `{q_a}` gave same answer before and after"
        );
    }

    // 10. Secrets subsystem (unlock, add, rotate, issue-ref, sign [NO QUERY], revoke)
    {
        let base = format!("echo {VAULT_PASS} | fos secret unlock");
        let ap = approve_cmd(&base);
        verify_fos_method(
            "secret.unlock",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        let base = "echo secret-v1 | fos secret add sec-1";
        let ap = approve_cmd(base);
        verify_fos_method(
            "secret.add",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        let base = "echo secret-v2 | fos secret rotate sec-1";
        let ap = approve_cmd(base);
        verify_fos_method(
            "secret.rotate",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        // Introduce client `signer` so `secret.issue-ref` can bind to its live session.
        let mut signer = PlaneClient::new(proxy_sock.clone());
        let _ = signer
            .call("signer", "service.list", JsonVal::obj(vec![]))
            .expect("introduce signer");
        let base = "fos secret issue-ref ref-1 signer sec-1 api.example";
        let ap = approve_cmd(base);
        verify_fos_method(
            "secret.issue-ref",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }
    {
        let digest = "blake3:2222222222222222222222222222222222222222222222222222222222222222";
        verify_fos_method(
            "secret.sign",
            &format!("fos secret sign ref-1 signer api.example {digest}"),
            &format!("fos secret sign ref-1 signer api.example {digest} --json"),
            &[],
            true,
        );
    }
    {
        let base = "fos secret revoke sec-1";
        let ap = approve_cmd(base);
        verify_fos_method(
            "secret.revoke",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }

    // 11. Session end (uses operator_sock; end `signer`'s live session)
    verify_terminal_method(
        "session.end",
        "operator",
        JsonVal::obj(vec![("name", JsonVal::s("signer"))]),
    );

    // 12. Workspace subsystem (budget.carve, lease.acquire, edit, undo, lease.release,
    //     fork, fork.edit, promote, discard, swarm.run)
    verify_fos_method(
        "workspace.budget.carve",
        "fos budget carve alice 40",
        "fos budget carve alice 40 --json",
        &[],
        false,
    );
    verify_fos_method(
        "workspace.lease.acquire",
        "fos lease acquire alice src/a.txt",
        "fos lease acquire alice src/a.txt --json",
        &[],
        false,
    );
    verify_fos_method(
        "workspace.edit",
        "fos edit alice src/a.txt edited --idem k-ykkdu-edit",
        "fos edit alice src/a.txt edited --idem k-ykkdu-edit --json",
        &[("<saved-key>", "k-ykkdu-edit")],
        false,
    );
    verify_fos_method(
        "workspace.undo",
        "fos undo --actor alice --agent alice",
        "fos undo --actor alice --agent alice --json",
        &[],
        false,
    );
    verify_fos_method(
        "workspace.lease.release",
        "fos lease release alice src/a.txt",
        "fos lease release alice src/a.txt --json",
        &[],
        false,
    );
    verify_fos_method(
        "workspace.fork",
        "fos fork br-promote --actor alice",
        "fos fork br-promote --actor alice --json",
        &[],
        false,
    );
    verify_fos_method(
        "workspace.fork.edit",
        "fos fork-edit br-promote alice src/a.txt forked",
        "fos fork-edit br-promote alice src/a.txt forked --json",
        &[],
        false,
    );
    verify_fos_method(
        "workspace.promote",
        "fos promote br-promote --actor alice",
        "fos promote br-promote --actor alice --json",
        &[],
        false,
    );
    {
        let mut sh = ShellState::new();
        sh.set_nerve_socket(proxy_sock.clone());
        let r = sh
            .eval_script("fos fork br-discard --actor alice")
            .expect("fork br-discard");
        assert_eq!(r.exit_code, 0, "fork br-discard failed: {}", r.stderr);
    }
    verify_fos_method(
        "workspace.discard",
        "fos discard br-discard --actor alice",
        "fos discard br-discard --actor alice --json",
        &[],
        false,
    );
    verify_fos_method(
        "workspace.swarm.run",
        "fos swarm start --run-id sw-ykkdu --actor lead --agents 2 --per-agent 8",
        "fos swarm start --run-id sw-ykkdu --actor lead --agents 2 --per-agent 8 --json",
        &[("<run-id>", "sw-ykkdu")],
        false,
    );

    // If `exposure.grant` is present in the method table (joined tree after lane2), check it too!
    if mutating_in_table.contains("exposure.grant") {
        let base = "fos exposure grant 50";
        let ap = approve_cmd(base);
        verify_fos_method(
            "exposure.grant",
            &format!("{base} --require-approval {ap}"),
            &format!("{base} --require-approval {ap} --json"),
            &[],
            false,
        );
    }

    // 12b. Mail subsystem (`mail.send`, `mail.mark_read`, `mail.reply`, `mail.ack`).
    verify_fos_method(
        "mail.send",
        "fos mail send bob ykkdu-subj --body hello --idem ykkdu-mail-send-1 --actor alice",
        "fos mail send bob ykkdu-subj --body hello --idem ykkdu-mail-send-1 --actor alice --json",
        &[],
        false,
    );
    let ykkdu_mail_id = {
        let mut sh = ShellState::new();
        sh.set_nerve_socket(proxy_sock.clone());
        let r = sh
            .eval_script("fos mail inbox --actor bob --json")
            .expect("bob mail inbox");
        assert_eq!(r.exit_code, 0, "bob mail inbox failed: {}", r.stderr);
        let j = parse_json(r.stdout.trim()).expect("parse bob mail inbox");
        j.get("data")
            .and_then(|d| d.get("messages"))
            .and_then(JsonVal::as_array)
            .and_then(|arr| arr.first())
            .and_then(|m| m.get("message_id"))
            .and_then(JsonVal::as_str)
            .expect("delivered message_id for bob")
            .to_string()
    };
    verify_fos_method(
        "mail.mark_read",
        &format!("fos mail mark-read {ykkdu_mail_id} --idem ykkdu-mail-mr-1 --actor bob"),
        &format!("fos mail mark-read {ykkdu_mail_id} --idem ykkdu-mail-mr-1 --actor bob --json"),
        &[],
        false,
    );
    verify_fos_method(
        "mail.reply",
        &format!(
            "fos mail reply {ykkdu_mail_id} --body reply-body --idem ykkdu-mail-reply-1 --actor bob"
        ),
        &format!(
            "fos mail reply {ykkdu_mail_id} --body reply-body --idem ykkdu-mail-reply-1 --actor bob --json"
        ),
        &[],
        false,
    );
    verify_fos_method(
        "mail.ack",
        &format!("fos mail ack {ykkdu_mail_id} --idem ykkdu-mail-ack-1 --actor bob"),
        &format!("fos mail ack {ykkdu_mail_id} --idem ykkdu-mail-ack-1 --actor bob --json"),
        &[],
        false,
    );

    // 13. Exhaustiveness gate: EVERY mutating method in `methods/table.rs` that `fos` can send
    //     MUST have been checked above! Any newly added method without a test turns this RED!
    let checked_set = checked.into_inner();
    let missing: Vec<&String> = mutating_in_table.difference(&checked_set).collect();
    assert!(
        missing.is_empty(),
        "mutating methods in table.rs not covered by recovery-query check: {missing:?}"
    );

    proxy_stop.store(true, Ordering::Relaxed);
    let _ = UnixStream::connect(&proxy_sock);
    proxy_thread.join().expect("proxy thread join");
    drop(_guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fos_part2_audit_certs_accept_verified_null_reason() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // 1. Live hosted-plane: `audit.cert.non-use` returns `verdict: "Verified", reason: null`.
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
    let plane_bin = build_hosted_plane_for_test(&repo_root);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = PathBuf::from("/tmp").join(format!(
        "fp-p2-aud-{}-{:08x}",
        std::process::id(),
        (nanos & 0xffff_ffff) as u32
    ));
    let profile = root.join("profile");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&profile).expect("mkdir profile");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");

    let init = Command::new(&plane_bin)
        .args(["workspace-init", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "--budget",
            "500",
            "--cleanup-reserve",
            "10",
            "--final-turn-reserve",
            "10",
        ])
        .output()
        .expect("workspace-init");
    assert!(init.status.success());

    let mut child = Command::new(&plane_bin)
        .args(["workspace-serve", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--timeout-secs", "60"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workspace-serve");
    let child_stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut ready_line = String::new();
    BufReader::new(child_stdout)
        .read_line(&mut ready_line)
        .expect("ready line");
    let nerve_sock = parse_json(ready_line.trim())
        .expect("ready json")
        .get("nerve_sock")
        .and_then(JsonVal::as_str)
        .expect("nerve_sock")
        .to_string();

    let mut sh = ShellState::new();
    sh.set_nerve_socket(PathBuf::from(&nerve_sock));
    let rec = sh
        .eval_script("fos audit record a1 read_subtree h1 /ws")
        .expect("audit record");
    assert_eq!(rec.exit_code, 0, "audit record failed: {:?}", rec.stderr);
    let txt = sh
        .eval_script("fos audit non-use-cert a1 /workspace/none-of-a1")
        .expect("non-use-cert text");
    assert_eq!(
        txt.exit_code, 0,
        "live Verified audit non-use-cert must exit 0, got out={:?} err={:?}",
        txt.stdout, txt.stderr
    );
    assert!(
        txt.stdout.contains("verdict=Verified") && txt.stdout.contains("reason=-"),
        "unexpected non-use-cert text: {:?}",
        txt.stdout
    );
    let js = sh
        .eval_script("fos audit non-use-cert a1 /workspace/none-of-a1 --json")
        .expect("non-use-cert json");
    assert_eq!(
        js.exit_code, 0,
        "live Verified audit non-use-cert --json must exit 0, got out={:?} err={:?}",
        js.stdout, js.stderr
    );
    let parsed = parse_json(js.stdout.trim()).expect("parse non-use-cert json");
    assert_eq!(parsed.get("ok"), Some(&JsonVal::Bool(true)));
    assert_eq!(
        parsed.get("data").and_then(|d| d.get("reason")),
        Some(&JsonVal::Null)
    );

    // 2. Same contract for `audit.cert.use` (`Verified` + `reason: null` succeeds, whereas
    //    `Withheld` / `Refuted` with `reason: null` or missing `reason` still fails closed exit 14).
    let mode = std::sync::Arc::new(std::sync::Mutex::new(0u8));
    let mode_bg = std::sync::Arc::clone(&mode);
    let mock = MockPlaneServer::start("p2-aud", move |req_id, _method, _req| {
        let covers = JsonVal::obj(vec![
            ("reads", JsonVal::Bool(false)),
            ("network_sends", JsonVal::Bool(false)),
            ("changes_past_this_server", JsonVal::Bool(false)),
            (
                "changes_through_this_server_under",
                JsonVal::Arr(vec![JsonVal::s("/workspace")]),
            ),
        ]);
        let data = match *mode_bg.lock().unwrap() {
            0 => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Verified")),
                ("receipt_count", JsonVal::Int(0)),
                ("reason", JsonVal::Null),
                ("covers", covers),
            ]),
            1 => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Withheld")),
                ("receipt_count", JsonVal::Int(0)),
                ("reason", JsonVal::Null),
                ("covers", covers),
            ]),
            _ => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Verified")),
                ("receipt_count", JsonVal::Int(0)),
                ("covers", covers),
            ]),
        };
        mock_ok_envelope(req_id, data)
    });
    let mut msh = ShellState::new();
    msh.set_nerve_socket(mock.sock.clone());
    let ok_use = msh
        .eval_script("fos audit use-cert alice")
        .expect("use-cert verified");
    assert_eq!(
        ok_use.exit_code, 0,
        "Verified use-cert with reason=null must exit 0, err={:?}",
        ok_use.stderr
    );
    assert!(ok_use.stdout.contains("verdict=Verified") && ok_use.stdout.contains("reason=-"));

    *mode.lock().unwrap() = 1;
    let bad_withheld = msh
        .eval_script("fos audit use-cert alice")
        .expect("use-cert withheld null");
    assert_eq!(bad_withheld.exit_code, 14);
    assert!(bad_withheld.stderr.contains("MALFORMED_REPLY"));

    *mode.lock().unwrap() = 2;
    let bad_missing = msh
        .eval_script("fos audit non-use-cert alice /ws")
        .expect("non-use-cert missing reason");
    assert_eq!(bad_missing.exit_code, 14);
    assert!(bad_missing.stderr.contains("MALFORMED_REPLY"));

    drop(_guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fos_part2_approval_status_accepts_unknown_null_effect() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // 1. Live hosted-plane: unknown `operation_id` returns `ok: true` with `effect: null`.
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
    let plane_bin = build_hosted_plane_for_test(&repo_root);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = PathBuf::from("/tmp").join(format!(
        "fp-p2-app-{}-{:08x}",
        std::process::id(),
        (nanos & 0xffff_ffff) as u32
    ));
    let profile = root.join("profile");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&profile).expect("mkdir profile");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");

    let init = Command::new(&plane_bin)
        .args(["workspace-init", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "--budget",
            "500",
            "--cleanup-reserve",
            "10",
            "--final-turn-reserve",
            "10",
        ])
        .output()
        .expect("workspace-init");
    assert!(init.status.success());

    let mut child = Command::new(&plane_bin)
        .args(["workspace-serve", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--timeout-secs", "60"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workspace-serve");
    let child_stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut ready_line = String::new();
    BufReader::new(child_stdout)
        .read_line(&mut ready_line)
        .expect("ready line");
    let nerve_sock = parse_json(ready_line.trim())
        .expect("ready json")
        .get("nerve_sock")
        .and_then(JsonVal::as_str)
        .expect("nerve_sock")
        .to_string();

    let mut sh = ShellState::new();
    sh.set_nerve_socket(PathBuf::from(&nerve_sock));
    let txt = sh
        .eval_script("fos approval status unknown-op-part2")
        .expect("unknown approval status text");
    assert_eq!(
        txt.exit_code, 0,
        "live unknown approval status must exit 0, got out={:?} err={:?}",
        txt.stdout, txt.stderr
    );
    assert!(
        txt.stdout
            .contains("admitted=0 consumed=false ready=false method=- target=-"),
        "unexpected unknown approval status text: {:?}",
        txt.stdout
    );
    let js = sh
        .eval_script("fos approval status unknown-op-part2 --json")
        .expect("unknown approval status json");
    assert_eq!(
        js.exit_code, 0,
        "live unknown approval status --json must exit 0, got out={:?} err={:?}",
        js.stdout, js.stderr
    );
    let parsed = parse_json(js.stdout.trim()).expect("parse unknown approval status json");
    assert_eq!(parsed.get("ok"), Some(&JsonVal::Bool(true)));
    assert_eq!(
        parsed.get("data").and_then(|d| d.get("effect")),
        Some(&JsonVal::Null)
    );

    // 2. Negative controls: missing `effect` key or wrong type still fails closed exit 14.
    let mode = std::sync::Arc::new(std::sync::Mutex::new(0u8));
    let mode_bg = std::sync::Arc::clone(&mode);
    let mock = MockPlaneServer::start("p2-app", move |req_id, _method, _req| {
        let data = match *mode_bg.lock().unwrap() {
            0 => JsonVal::obj(vec![
                ("admitted_count", JsonVal::Int(0)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(false)),
            ]),
            _ => JsonVal::obj(vec![
                ("admitted_count", JsonVal::Int(0)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(false)),
                ("effect", JsonVal::Int(99)),
            ]),
        };
        mock_ok_envelope(req_id, data)
    });
    let mut msh = ShellState::new();
    msh.set_nerve_socket(mock.sock.clone());
    let missing_eff = msh
        .eval_script("fos approval status op1")
        .expect("missing effect");
    assert_eq!(missing_eff.exit_code, 14);
    assert!(missing_eff.stderr.contains("MALFORMED_REPLY"));

    *mode.lock().unwrap() = 1;
    let bad_eff = msh
        .eval_script("fos approval status op1")
        .expect("wrong-type effect");
    assert_eq!(bad_eff.exit_code, 14);
    assert!(bad_eff.stderr.contains("MALFORMED_REPLY"));

    drop(_guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fos_part2_crash_view_accepts_boot_public_without_backtrace_or_frames() {
    use fos_sh::plane_client::JsonVal;

    // Exact `CrashRecord::view_to_json` shapes from `hosted-plane/src/crash.rs:328-350`:
    //   0: Boot crash at `public` clearance (has `boot_slot`, neither `backtrace_state` nor `symbolized_frames`)
    //   1: Boot crash at `operator` clearance (has `boot_slot` and `symbolized_frames` array)
    //   2: Boot crash with malformed `symbolized_frames` (non-array -> must fail closed exit 14)
    //   3: Worker crash missing `backtrace_state` (no `boot_slot` -> must fail closed exit 14)
    let mode = std::sync::Arc::new(std::sync::Mutex::new(0u8));
    let mode_bg = std::sync::Arc::clone(&mode);
    let mock = MockPlaneServer::start("p2-crash", move |req_id, _method, _req| {
        let data = match *mode_bg.lock().unwrap() {
            0 => JsonVal::obj(vec![
                ("crash_id", JsonVal::s("boot-1")),
                ("kind", JsonVal::s("boot_fault")),
                ("component", JsonVal::s("kernel")),
                ("trap_or_signal", JsonVal::s("panic")),
                ("boot_slot", JsonVal::s("slot-a")),
            ]),
            1 => JsonVal::obj(vec![
                ("crash_id", JsonVal::s("boot-1")),
                ("kind", JsonVal::s("boot_fault")),
                ("component", JsonVal::s("kernel")),
                ("trap_or_signal", JsonVal::s("panic")),
                ("boot_slot", JsonVal::s("slot-a")),
                (
                    "symbolized_frames",
                    JsonVal::Arr(vec![JsonVal::s("f0"), JsonVal::s("f1")]),
                ),
            ]),
            2 => JsonVal::obj(vec![
                ("crash_id", JsonVal::s("boot-1")),
                ("kind", JsonVal::s("boot_fault")),
                ("component", JsonVal::s("kernel")),
                ("trap_or_signal", JsonVal::s("panic")),
                ("boot_slot", JsonVal::s("slot-a")),
                ("symbolized_frames", JsonVal::Int(7)),
            ]),
            _ => JsonVal::obj(vec![
                ("crash_id", JsonVal::s("w-1")),
                ("kind", JsonVal::s("component_fault")),
                ("component", JsonVal::s("svc")),
                ("trap_or_signal", JsonVal::s("SIGKILL")),
            ]),
        };
        mock_ok_envelope(req_id, data)
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(mock.sock.clone());

    let pub_boot = sh
        .eval_script("fos crash view boot-1")
        .expect("boot public");
    assert_eq!(
        pub_boot.exit_code, 0,
        "Boot crash at public clearance must exit 0, got out={:?} err={:?}",
        pub_boot.stdout, pub_boot.stderr
    );
    assert!(
        pub_boot.stdout.contains("frames=-"),
        "Boot crash at public clearance must render frames=-: {:?}",
        pub_boot.stdout
    );

    *mode.lock().unwrap() = 1;
    let op_boot = sh
        .eval_script("fos crash view boot-1 --clearance operator")
        .expect("boot operator");
    assert_eq!(op_boot.exit_code, 0, "err={:?}", op_boot.stderr);
    assert!(op_boot.stdout.contains("frames=2"));

    *mode.lock().unwrap() = 2;
    let bad_frames = sh
        .eval_script("fos crash view boot-1")
        .expect("boot bad frames");
    assert_eq!(bad_frames.exit_code, 14);
    assert!(bad_frames.stderr.contains("MALFORMED_REPLY"));

    *mode.lock().unwrap() = 3;
    let bad_worker = sh
        .eval_script("fos crash view w-1")
        .expect("worker missing backtrace_state");
    assert_eq!(bad_worker.exit_code, 14);
    assert!(bad_worker.stderr.contains("MALFORMED_REPLY"));
}

#[test]
fn fos_part2_config_get_accepts_unrecorded_null_value() {
    use fos_sh::plane_client::JsonVal;

    // Exact `handle_config_get` shape from `hosted-plane/src/bus.rs:6410` when
    // `values_not_recorded` is non-empty (`effective(k) == None` -> `"value": null`).
    let h = format!("blake3:{}", "ab".repeat(32));
    let mode = std::sync::Arc::new(std::sync::Mutex::new(0u8));
    let mode_bg = std::sync::Arc::clone(&mode);
    let h_bg = h.clone();
    let mock = MockPlaneServer::start("p2-cfg", move |req_id, _method, _req| {
        let entry = match *mode_bg.lock().unwrap() {
            0 => JsonVal::obj(vec![
                ("key", JsonVal::s("net.dns.nameserver")),
                ("owner", JsonVal::s("admin:net")),
                ("value", JsonVal::Null),
            ]),
            _ => JsonVal::obj(vec![
                ("key", JsonVal::s("net.dns.nameserver")),
                ("owner", JsonVal::s("admin:net")),
            ]),
        };
        mock_ok_envelope(
            req_id,
            JsonVal::obj(vec![
                ("revision", JsonVal::Int(4)),
                ("authority_head", JsonVal::s(&h_bg)),
                ("entries", JsonVal::Arr(vec![entry])),
            ]),
        )
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(mock.sock.clone());

    let ok = sh
        .eval_script("fos config get")
        .expect("config get null value");
    assert_eq!(
        ok.exit_code, 0,
        "config.get with unrecorded null value must exit 0, got out={:?} err={:?}",
        ok.stdout, ok.stderr
    );
    assert!(
        ok.stdout.contains("net.dns.nameserver=- owner=admin:net"),
        "expected `-` for null value: {:?}",
        ok.stdout
    );

    *mode.lock().unwrap() = 1;
    let bad = sh
        .eval_script("fos config get")
        .expect("config get missing value");
    assert_eq!(bad.exit_code, 14);
    assert!(bad.stderr.contains("MALFORMED_REPLY"));
}

#[test]
fn fos_part2_situation_mismatched_request_id_does_not_echo_peer_text() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let sock = PathBuf::from("/tmp").join(format!(
        "fp-p2-hostile-{}-{:08x}.sock",
        std::process::id(),
        (nanos & 0xffff_ffff) as u32
    ));
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind hostile sock");
    let srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            let reply = "{\"ok\":true,\"meta\":{\"request_id\":\"BAD\\u001b[2J\\u202ePEERTEXT\",\"posture\":\"COOPERATIVE_GATE\"},\"data\":{}}\n";
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(sock.clone());
    let txt = sh
        .eval_script("fos situation")
        .expect("situation hostile text");
    assert_eq!(txt.exit_code, 7, "err={:?}", txt.stderr);
    assert!(
        txt.stderr.contains("MISMATCHED_REQUEST_ID"),
        "stderr={:?}",
        txt.stderr
    );
    assert!(
        !txt.stderr.contains('\x1b')
            && !txt.stderr.contains('\u{202e}')
            && !txt.stderr.contains("PEERTEXT"),
        "fos situation leaked hostile peer request_id into stderr: {:?}",
        txt.stderr
    );

    let js = sh
        .eval_script("fos situation --json")
        .expect("situation hostile json");
    assert_eq!(js.exit_code, 7, "out={:?} err={:?}", js.stdout, js.stderr);
    let env = parse_json(js.stdout.trim()).expect("parse hostile json");
    assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
    assert_eq!(
        env.get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("MISMATCHED_REQUEST_ID")
    );
    assert!(
        !js.stdout.contains("PEERTEXT") && !js.stdout.contains('\x1b'),
        "fos situation --json leaked hostile peer request_id: {:?}",
        js.stdout
    );

    srv.join().expect("hostile server join");
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn fos_approval_list_refuses_missing_or_wrong_type_fields() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // 1. Live hosted-plane `fos approval list` (human + --json) succeeds against real schema.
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
    let plane_bin = build_hosted_plane_for_test(&repo_root);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = PathBuf::from("/tmp").join(format!(
        "fp-applist-{}-{:08x}",
        std::process::id(),
        (nanos & 0xffff_ffff) as u32
    ));
    let profile = root.join("profile");
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&profile).expect("mkdir profile");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");

    let init = Command::new(&plane_bin)
        .args(["workspace-init", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args([
            "--budget",
            "500",
            "--cleanup-reserve",
            "10",
            "--final-turn-reserve",
            "10",
        ])
        .output()
        .expect("workspace-init");
    assert!(init.status.success());

    let mut child = Command::new(&plane_bin)
        .args(["workspace-serve", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--timeout-secs", "60"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workspace-serve");
    let child_stdout = child.stdout.take().expect("stdout");
    let _guard = ChildGuard(child);
    let mut ready_line = String::new();
    BufReader::new(child_stdout)
        .read_line(&mut ready_line)
        .expect("ready line");
    let nerve_sock = parse_json(ready_line.trim())
        .expect("ready json")
        .get("nerve_sock")
        .and_then(JsonVal::as_str)
        .expect("nerve_sock")
        .to_string();

    let mut live_sh = ShellState::new();
    live_sh.set_nerve_socket(PathBuf::from(&nerve_sock));
    let live_txt = live_sh
        .eval_script("fos approval list")
        .expect("live approval list text");
    assert_eq!(
        live_txt.exit_code, 0,
        "live approval list failed: out={:?} err={:?}",
        live_txt.stdout, live_txt.stderr
    );
    assert_eq!(
        live_txt.stdout,
        "approvals waiting=0 ready=0 total=0 others=0 truncated=false\n"
    );
    let live_js = live_sh
        .eval_script("fos approval list --json")
        .expect("live approval list json");
    assert_eq!(live_js.exit_code, 0, "err={:?}", live_js.stderr);

    // 2. Mock server: a valid reply succeeds, and dropping OR mistyping EACH required field
    //    fails closed with exit 14 (`MALFORMED_REPLY`) instead of fabricating `0` / `false`.
    let omit = std::sync::Arc::new(std::sync::Mutex::new(None::<(&'static str, bool)>));
    let omit_bg = std::sync::Arc::clone(&omit);
    let mock = MockPlaneServer::start("applist", move |req_id, _method, _req| {
        let mut fields: Vec<(&str, JsonVal)> = vec![
            ("waiting_for_decision", JsonVal::Int(2)),
            ("ready_to_use", JsonVal::Int(1)),
            ("total", JsonVal::Int(3)),
            ("others_count", JsonVal::Int(4)),
            ("truncated", JsonVal::Bool(false)),
            ("entries", JsonVal::Arr(vec![])),
        ];
        if let Some((drop_key, wrong_type)) = *omit_bg.lock().unwrap() {
            if wrong_type {
                for (k, v) in &mut fields {
                    if *k == drop_key {
                        *v = JsonVal::s("not-the-right-type");
                    }
                }
            } else {
                fields.retain(|(k, _)| *k != drop_key);
            }
        }
        mock_ok_envelope(req_id, JsonVal::obj(fields))
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(mock.sock.clone());

    let ok_txt = sh
        .eval_script("fos approval list")
        .expect("mock valid approval list");
    assert_eq!(ok_txt.exit_code, 0, "err={:?}", ok_txt.stderr);
    assert_eq!(
        ok_txt.stdout,
        "approvals waiting=2 ready=1 total=3 others=4 truncated=false\n"
    );

    for field in [
        "waiting_for_decision",
        "ready_to_use",
        "total",
        "others_count",
        "truncated",
        "entries",
    ] {
        for wrong_type in [false, true] {
            *omit.lock().unwrap() = Some((field, wrong_type));
            let txt = sh
                .eval_script("fos approval list")
                .expect("malformed approval list text");
            assert_eq!(
                txt.exit_code, 14,
                "field `{field}` (wrong_type={wrong_type}) must exit 14, got {} stdout={:?} stderr={:?}",
                txt.exit_code, txt.stdout, txt.stderr
            );
            assert!(
                txt.stdout.is_empty(),
                "malformed reply for `{field}` must not print fabricated counts: {:?}",
                txt.stdout
            );
            assert!(
                txt.stderr.contains("MALFORMED_REPLY") && txt.stderr.contains(field),
                "stderr for `{field}` must name MALFORMED_REPLY and field: {:?}",
                txt.stderr
            );

            let js = sh
                .eval_script("fos approval list --json")
                .expect("malformed approval list json");
            assert_eq!(
                js.exit_code, 14,
                "--json field `{field}` (wrong_type={wrong_type}) must exit 14, got {} out={:?}",
                js.exit_code, js.stdout
            );
            let env = parse_json(js.stdout.trim()).expect("parse malformed json");
            assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
            assert_eq!(
                env.get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(JsonVal::as_str),
                Some("MALFORMED_REPLY")
            );
        }
    }

    drop(_guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn fos_ykkdu_point1_command_table_rejects_bogus_dry_run_and_approval() {
    use fos_sh::completion::{
        DryRunSupport, FOS_COMMANDS, FosCommandSpec, FosOptKind, complete_line,
    };
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::collections::BTreeSet;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    // 1. No duplicate (sub, action) rows in the shared table, and every command is discoverable
    //    via `complete_line` from the exact same `FOS_COMMANDS` table.
    let mut keys: BTreeSet<(&str, Option<&str>)> = BTreeSet::new();
    for spec in FOS_COMMANDS {
        assert!(
            keys.insert((spec.sub, spec.action)),
            "duplicate FOS_COMMANDS entry: {:?}",
            (spec.sub, spec.action)
        );
    }
    let root_cands = complete_line("fos ", &[], &[]);
    for spec in FOS_COMMANDS {
        assert!(
            root_cands.iter().any(|c| c.display == spec.sub),
            "complete_line(\"fos \") missing subcommand `{}`",
            spec.sub
        );
        if let Some(act) = spec.action {
            let sub_cands = complete_line(&format!("fos {} ", spec.sub), &[], &[]);
            assert!(
                sub_cands.iter().any(|c| c.display == act),
                "complete_line(\"fos {} \") missing action `{act}`",
                spec.sub
            );
        }
    }
    assert!(
        !complete_line("fos zone destroy z1 --", &[], &[])
            .iter()
            .any(|c| c.display == "--dry-run"),
        "zone destroy completion must not offer --dry-run"
    );
    let promote_flags = complete_line("fos promote b1 --", &[], &[]);
    assert!(promote_flags.iter().any(|c| c.display == "--dry-run"));
    assert!(
        promote_flags
            .iter()
            .any(|c| c.display == "--require-approval")
    );
    assert!(
        !complete_line("fos exposure grant 50 --", &[], &[])
            .iter()
            .any(|c| c.display == "--approval-op-id"),
        "removed --approval-op-id must not appear in completion"
    );

    // 2. Request-counting mock plane with switchable dry-run reply honesty mode.
    #[derive(Clone, Copy)]
    enum DryMode {
        Honest,
        OmitDryRun,
        FalseDryRun,
    }
    let req_count = Arc::new(AtomicUsize::new(0));
    let recorded_reqs: Arc<Mutex<Vec<(String, JsonVal)>>> = Arc::new(Mutex::new(Vec::new()));
    let dry_mode = Arc::new(Mutex::new(DryMode::Honest));
    let req_count_bg = Arc::clone(&req_count);
    let recorded_bg = Arc::clone(&recorded_reqs);
    let dry_mode_bg = Arc::clone(&dry_mode);
    let server = MockPlaneServer::start("pt1-table", move |req_id, method, req| {
        req_count_bg.fetch_add(1, Ordering::SeqCst);
        let args = req.get("args").cloned().unwrap_or(JsonVal::Null);
        let is_dry = args.get("dry_run") == Some(&JsonVal::Bool(true));
        recorded_bg
            .lock()
            .unwrap()
            .push((method.to_string(), args.clone()));
        let mode = *dry_mode_bg.lock().unwrap();
        let data = match method {
            "secret.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(1)),
                (
                    "secrets",
                    JsonVal::Arr(vec![JsonVal::obj(vec![
                        ("secret_id", JsonVal::s("s1")),
                        ("version", JsonVal::Int(1)),
                        ("revoked", JsonVal::Bool(false)),
                        ("fingerprint_prefix", JsonVal::s("fp1")),
                    ])]),
                ),
            ]),
            "atlas.rebuild" => {
                let mut f = vec![
                    ("applied_seq", JsonVal::Int(5)),
                    ("matched_live_cut", JsonVal::Bool(true)),
                ];
                match mode {
                    DryMode::Honest => f.push(("dry_run", JsonVal::Bool(true))),
                    DryMode::FalseDryRun => f.push(("dry_run", JsonVal::Bool(false))),
                    DryMode::OmitDryRun => {}
                }
                JsonVal::obj(f)
            }
            "workspace.edit" => {
                let req_path = args
                    .get("path")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("a.txt");
                let mut f = vec![
                    ("replayed", JsonVal::Bool(false)),
                    ("path", JsonVal::s(req_path)),
                    ("agent", JsonVal::s("alice")),
                    ("cost", JsonVal::Int(1)),
                    ("charged", JsonVal::Int(if is_dry { 0 } else { 1 })),
                    ("would_spend", JsonVal::Int(1)),
                    ("budget_available_after", JsonVal::Int(99)),
                    ("witness_seq", JsonVal::Int(5)),
                ];
                if is_dry {
                    match mode {
                        DryMode::Honest => f.push(("dry_run", JsonVal::Bool(true))),
                        DryMode::FalseDryRun => f.push(("dry_run", JsonVal::Bool(false))),
                        DryMode::OmitDryRun => {}
                    }
                } else {
                    f.push(("op_id", JsonVal::s("op-live-1")));
                }
                JsonVal::obj(f)
            }
            "workspace.lease.acquire" if !is_dry => JsonVal::obj(vec![
                ("lease_id", JsonVal::s("l-1")),
                ("fence_token", JsonVal::Int(1)),
            ]),
            "workspace.discard" if !is_dry => {
                let b = args
                    .get("branch")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("branch-1");
                JsonVal::obj(vec![
                    ("branch", JsonVal::s(b)),
                    ("status", JsonVal::s("discarded")),
                    ("witness_seq", JsonVal::Int(6)),
                ])
            }
            "config.commit" if !is_dry => JsonVal::obj(vec![
                ("revision", JsonVal::Int(2)),
                (
                    "new_head",
                    JsonVal::s(&format!("blake3:{}", "11".repeat(32))),
                ),
            ]),
            _ => {
                let mut f = vec![
                    (
                        "effect",
                        JsonVal::obj(vec![
                            ("method", JsonVal::s(method)),
                            ("target", JsonVal::s("preview-target")),
                        ]),
                    ),
                    ("needs_approval", JsonVal::Bool(true)),
                ];
                match mode {
                    DryMode::Honest => f.push(("dry_run", JsonVal::Bool(true))),
                    DryMode::FalseDryRun => f.push(("dry_run", JsonVal::Bool(false))),
                    DryMode::OmitDryRun => {}
                }
                JsonVal::obj(f)
            }
        };
        mock_ok_envelope(req_id, data)
    });

    let h = format!("blake3:{}", "ab".repeat(32));
    let sha = "cd".repeat(32);
    let sample_for = |spec: &FosCommandSpec| -> (String, bool) {
        let cmd = match (spec.sub, spec.action) {
            ("situation", None) => "fos situation".to_string(),
            ("fsck", None) => "fos fsck".to_string(),
            ("sync", None) => "fos sync".to_string(),
            ("watch", Some("register")) => "fos watch register /a".to_string(),
            ("watch", Some("poll")) => "fos watch poll 1".to_string(),
            ("watch", Some("close")) => "fos watch close 1".to_string(),
            ("fs-lease", Some("acquire")) => "fos fs-lease acquire /a".to_string(),
            ("fs-lease", Some("release")) => "fos fs-lease release 1".to_string(),
            ("fs-lease", Some("list")) => "fos fs-lease list /a".to_string(),
            ("zone", Some("create")) => "fos zone create z-test".to_string(),
            ("zone", Some("list")) => "fos zone list".to_string(),
            ("zone", Some("status")) => "fos zone status z-test".to_string(),
            ("zone", Some("install-elf")) => {
                "fos zone install-elf z-test /bin/a /tmp/a".to_string()
            }
            ("zone", Some("exec")) => {
                return ("fos zone exec z-test {FLAG} -- echo hi".into(), true);
            }
            ("zone", Some("destroy")) => "fos zone destroy z-test".to_string(),
            ("mcp", Some("serve")) => "fos mcp serve --profile /tmp/p".to_string(),
            ("service", Some("list")) => "fos service list".to_string(),
            ("service", Some("status")) => "fos service status svc".to_string(),
            ("service", Some("token")) => "fos service token svc".to_string(),
            ("service", Some("start")) => "fos service start svc".to_string(),
            ("service", Some("stop")) => "fos service stop svc".to_string(),
            ("service", Some("fault")) => "fos service fault svc".to_string(),
            ("service", Some("restart")) => "fos service restart svc".to_string(),
            ("service", Some("ping")) => "fos service ping svc".to_string(),
            ("service", Some("check-auth")) => "echo tok | fos service check-auth svc".to_string(),
            ("image", Some("list")) => "fos image list".to_string(),
            ("image", Some("import")) => format!("fos image import img /tmp/a.tar@{sha}"),
            ("op", Some("status")) => "fos op status operator op-1".to_string(),
            ("atlas", Some("query")) => "fos atlas query".to_string(),
            ("atlas", Some("rebuild")) => "fos atlas rebuild".to_string(),
            ("budget", Some("carve")) => "fos budget carve alice 10".to_string(),
            ("lease", Some("list")) => "fos lease list".to_string(),
            ("lease", Some("acquire")) => "fos lease acquire alice a.txt".to_string(),
            ("lease", Some("release")) => "fos lease release alice a.txt".to_string(),
            ("edit-status", None) => "fos edit-status alice --idem k1".to_string(),
            ("edit", None) => "fos edit alice a.txt hi".to_string(),
            ("undo", None) => "fos undo".to_string(),
            ("swarm", Some("start")) => "fos swarm start --run-id r1".to_string(),
            ("swarm", Some("status")) => "fos swarm status --run-id r1".to_string(),
            ("fork", None) => "fos fork b1".to_string(),
            ("fork-edit", None) => "fos fork-edit b1 alice a.txt hi".to_string(),
            ("compare", None) => "fos compare".to_string(),
            ("promote", None) => "fos promote b1".to_string(),
            ("discard", None) => "fos discard b1".to_string(),
            ("doctor", None) => "fos doctor".to_string(),
            ("confinement", None) => "fos confinement".to_string(),
            ("approval", Some("challenge")) => {
                "fos approval challenge op1 workspace.promote '{}' undo nonce1".to_string()
            }
            ("approval", Some("vote")) => "fos approval vote op1 --reviewer bob".to_string(),
            ("approval", Some("list")) => "fos approval list".to_string(),
            ("approval", Some("status")) => "fos approval status op1".to_string(),
            ("session", Some("end")) => "fos session end alice".to_string(),
            ("secret", Some("unlock")) => "echo pass1 | fos secret unlock".to_string(),
            ("secret", Some("add")) => "echo sec1 | fos secret add s1".to_string(),
            ("secret", Some("list")) => "fos secret list".to_string(),
            ("secret", Some("issue-ref")) => {
                "fos secret issue-ref r1 cli1 s1 api.example".to_string()
            }
            ("secret", Some("sign")) => format!("fos secret sign r1 cli1 api.example {h}"),
            ("secret", Some("rotate")) => {
                "echo sec2 | fos secret rotate s1 --expected-version 1".to_string()
            }
            ("secret", Some("revoke")) => "fos secret revoke s1".to_string(),
            ("secret", Some("export-raw")) => "fos secret export-raw s1".to_string(),
            ("config", Some("get")) => "fos config get k1".to_string(),
            ("config", Some("set")) => format!("fos config set k=v --expected-head {h}"),
            ("config", Some("rollback")) => "fos config rollback 1".to_string(),
            ("config", Some("trial-start")) => {
                format!("fos config trial-start t1 k v --expected-head {h}")
            }
            ("config", Some("trial-eval")) => "fos config trial-eval --confirm".to_string(),
            ("config", Some("views")) => "fos config views".to_string(),
            ("config", Some("import-view")) => "fos config import-view hosts data".to_string(),
            ("audit", Some("record")) => "fos audit record alice read h1 /sub".to_string(),
            ("audit", Some("checkpoint")) => "fos audit checkpoint".to_string(),
            ("audit", Some("use-cert")) => "fos audit use-cert alice".to_string(),
            ("audit", Some("non-use-cert")) => "fos audit non-use-cert alice /sec".to_string(),
            ("crash", Some("list")) => "fos crash list".to_string(),
            ("crash", Some("view")) => "fos crash view c1".to_string(),
            ("crash", Some("show")) => "fos crash show c1".to_string(),
            ("crash", Some("seal-core")) => "echo vkey | fos crash seal-core c1".to_string(),
            ("crash", Some("harvest")) => "fos crash harvest".to_string(),
            ("crash", Some("unlock-vault")) => "echo vkey | fos crash unlock-vault".to_string(),
            ("crash", Some("lock-vault")) => "fos crash lock-vault".to_string(),
            ("crash", Some("open-harvest")) => "fos crash open-harvest c1".to_string(),
            ("graph", Some("add-node")) => "fos graph add-node n1 public lbl".to_string(),
            ("graph", Some("add-edge")) => "fos graph add-edge n1 n2 owns public".to_string(),
            ("graph", Some("query")) => "fos graph query n1 --scope public".to_string(),
            ("identity", Some("enroll")) => "fos identity enroll e1 l:f1 a:f2 r:f3".to_string(),
            ("identity", Some("password-login")) => "fos identity password-login root".to_string(),
            ("identity", Some("may-approve")) => "fos identity may-approve k1".to_string(),
            ("identity", Some("delegate")) => "fos identity delegate k1 k2 ag1 fp1".to_string(),
            ("identity", Some("revoke")) => "fos identity revoke k2".to_string(),
            ("identity", Some("auth")) => "fos identity auth k1".to_string(),
            ("identity", Some("bind-agent")) => {
                format!("fos identity bind-agent k2 {h} claude-opus")
            }
            ("anchor", Some("as-of")) => "fos anchor as-of 1".to_string(),
            ("anchor", Some("capture")) => "fos anchor capture a1 1".to_string(),
            ("anchor", Some("verify")) => "fos anchor verify a1".to_string(),
            ("anchor", Some("export-verify")) => "fos anchor export-verify 1".to_string(),
            ("exposure", Some("status")) => "fos exposure status".to_string(),
            ("exposure", Some("grant")) => "fos exposure grant 50".to_string(),
            ("exposure", Some("reserve")) => "fos exposure reserve r1 10".to_string(),
            ("exposure", Some("cancel")) => "fos exposure cancel r1".to_string(),
            ("exposure", Some("reconcile")) => "fos exposure reconcile r1 --actual 5".to_string(),
            ("capsule", None) => "fos capsule".to_string(),
            ("mail", Some("send")) => "fos mail send bob subj --body hi".to_string(),
            ("mail", Some("inbox")) => "fos mail inbox".to_string(),
            ("mail", Some("events")) => "fos mail events".to_string(),
            ("mail", Some("reply")) => "fos mail reply msg_1 --body hi".to_string(),
            ("mail", Some("ack")) => "fos mail ack msg_1".to_string(),
            ("mail", Some("mark-read")) => "fos mail mark-read msg_1".to_string(),
            other => panic!("unmapped FOS_COMMANDS entry in table test: {other:?}"),
        };
        (cmd, false)
    };
    let with_flag = |tmpl: &str, uses_placeholder: bool, flag: &str| -> String {
        if uses_placeholder {
            tmpl.replace("{FLAG}", flag)
        } else {
            format!("{tmpl} {flag}")
        }
    };

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let mut bogus_refused = 0usize;
    let mut dry_run_supported = 0usize;
    let mut dry_run_refused = 0usize;
    let mut approval_refused = 0usize;
    let mut forgotten_values = 0usize;

    for spec in FOS_COMMANDS {
        let (tmpl, uses_ph) = sample_for(spec);
        let name = spec.display_name();

        // (a) Unknown option `--bogus` must exit 2, name `--bogus`, print usage, send 0 requests.
        let before = req_count.load(Ordering::SeqCst);
        let r_bogus = sh
            .eval_script(&with_flag(&tmpl, uses_ph, "--bogus"))
            .expect("eval --bogus");
        assert_eq!(
            r_bogus.exit_code, 2,
            "{name} --bogus must exit 2, got {} out={:?} err={:?}",
            r_bogus.exit_code, r_bogus.stdout, r_bogus.stderr
        );
        assert!(
            r_bogus.stderr.contains("--bogus") && r_bogus.stderr.contains("usage:"),
            "{name} --bogus must name --bogus and print usage: {:?}",
            r_bogus.stderr
        );
        assert_eq!(
            req_count.load(Ordering::SeqCst),
            before,
            "{name} --bogus sent a plane request!"
        );
        bogus_refused += 1;

        // (b) `--dry-run`: pass through & demand `dry_run: true` when supported; else exit 2 + 0 requests.
        if spec.dry_run == DryRunSupport::None {
            let before = req_count.load(Ordering::SeqCst);
            let r_dr = sh
                .eval_script(&with_flag(&tmpl, uses_ph, "--dry-run"))
                .expect("eval unsupported --dry-run");
            assert_eq!(
                r_dr.exit_code, 2,
                "{name} --dry-run must exit 2, got {} err={:?}",
                r_dr.exit_code, r_dr.stderr
            );
            assert!(
                r_dr.stderr.contains("--dry-run") && r_dr.stderr.contains("usage:"),
                "{name} --dry-run must name --dry-run and print usage: {:?}",
                r_dr.stderr
            );
            assert_eq!(
                req_count.load(Ordering::SeqCst),
                before,
                "{name} unsupported --dry-run sent a plane request!"
            );
            dry_run_refused += 1;
        } else {
            *dry_mode.lock().unwrap() = DryMode::Honest;
            let before = req_count.load(Ordering::SeqCst);
            let r_ok = sh
                .eval_script(&with_flag(&tmpl, uses_ph, "--dry-run"))
                .expect("eval supported --dry-run");
            assert_eq!(
                r_ok.exit_code, 0,
                "{name} --dry-run honest failed: out={:?} err={:?}",
                r_ok.stdout, r_ok.stderr
            );
            assert_eq!(
                req_count.load(Ordering::SeqCst),
                before + 1,
                "{name} --dry-run must send exactly 1 plane request"
            );
            let sent_args = recorded_reqs
                .lock()
                .unwrap()
                .last()
                .map(|(_, a)| a.clone())
                .expect("recorded request");
            assert_eq!(
                sent_args.get("dry_run"),
                Some(&JsonVal::Bool(true)),
                "{name} --dry-run must send dry_run:true in args: {}",
                sent_args.to_json_string()
            );

            for bad_mode in [DryMode::OmitDryRun, DryMode::FalseDryRun] {
                *dry_mode.lock().unwrap() = bad_mode;
                let r_bad = sh
                    .eval_script(&with_flag(&tmpl, uses_ph, "--dry-run"))
                    .expect("eval dishonest --dry-run");
                assert_eq!(
                    r_bad.exit_code, 14,
                    "{name} --dry-run without dry_run:true must exit 14, got {} out={:?} err={:?}",
                    r_bad.exit_code, r_bad.stdout, r_bad.stderr
                );
                assert!(
                    r_bad.stderr.contains("MALFORMED_REPLY"),
                    "{name} dishonest --dry-run must report MALFORMED_REPLY: {:?}",
                    r_bad.stderr
                );
            }
            dry_run_supported += 1;
        }

        // (c) `--require-approval` on a command that cannot use it => exit 2 + 0 requests.
        if !spec.supports_approval {
            let before = req_count.load(Ordering::SeqCst);
            let r_ap = sh
                .eval_script(&with_flag(&tmpl, uses_ph, "--require-approval ap-test"))
                .expect("eval unsupported --require-approval");
            assert_eq!(
                r_ap.exit_code, 2,
                "{name} --require-approval must exit 2, got {} err={:?}",
                r_ap.exit_code, r_ap.stderr
            );
            assert!(
                r_ap.stderr.contains("--require-approval") && r_ap.stderr.contains("usage:"),
                "{name} --require-approval must name option and print usage: {:?}",
                r_ap.stderr
            );
            assert_eq!(
                req_count.load(Ordering::SeqCst),
                before,
                "{name} unsupported --require-approval sent a plane request!"
            );
            approval_refused += 1;
        }

        // (e) Another option in place of a value => exit 2 + 0 requests, with a JSON answer if the
        //     forgotten value stands before `--json`. The command must not go out without it.
        for opt in spec.options {
            if !matches!(opt.kind, FosOptKind::Value) || tmpl.contains(opt.name) {
                continue;
            }
            for next in ["--dry-run", "--json"] {
                let before = req_count.load(Ordering::SeqCst);
                let cmd = with_flag(&tmpl, uses_ph, &format!("{} {next}", opt.name));
                let done = sh.eval_script(&cmd).expect("eval forgotten value");
                assert_eq!(
                    done.exit_code, 2,
                    "`{cmd}`: out={:?} err={:?}",
                    done.stdout, done.stderr
                );
                assert!(
                    done.stderr.contains(&format!("`{}={next}`", opt.name)),
                    "`{cmd}` must say how to give such a value: {:?}",
                    done.stderr
                );
                assert_eq!(
                    parse_json(done.stdout.trim()).is_ok(),
                    next == "--json" && spec.supports_json,
                    "`{cmd}`: out={:?}",
                    done.stdout
                );
                assert_eq!(req_count.load(Ordering::SeqCst), before, "`{cmd}` was sent");
                forgotten_values += 1;
            }
        }

        // (d) Extra positional argument when `pos.max` is bounded => exit 2 + 0 requests.
        if spec.pos.max.is_some() && !uses_ph {
            let before = req_count.load(Ordering::SeqCst);
            let extra = "EXTRA_POS_TOKEN_CANARY";
            let r_ex = sh
                .eval_script(&format!("{tmpl} {extra}"))
                .expect("eval extra positional");
            assert_eq!(
                r_ex.exit_code, 2,
                "{name} extra positional must exit 2, got {} out={:?} err={:?}",
                r_ex.exit_code, r_ex.stdout, r_ex.stderr
            );
            if spec.secret_positional_guard.is_some() {
                assert!(
                    !r_ex.stderr.contains(extra) && !r_ex.stdout.contains(extra),
                    "{name} secret guard echoed extra positional token!"
                );
            } else {
                assert!(
                    r_ex.stderr.contains(extra) && r_ex.stderr.contains("usage:"),
                    "{name} extra positional must name token and print usage: {:?}",
                    r_ex.stderr
                );
            }
            assert_eq!(
                req_count.load(Ordering::SeqCst),
                before,
                "{name} extra positional sent a plane request!"
            );
        }
    }

    assert_eq!(bogus_refused, FOS_COMMANDS.len());
    assert_eq!(dry_run_supported + dry_run_refused, FOS_COMMANDS.len());
    assert_eq!(dry_run_supported, 23);
    assert_eq!(approval_refused, 78);
    assert!(forgotten_values > 40, "{forgotten_values}");

    // 3. `fos secret rotate --dry-run` without `--expected-version` sends `secret.list` WITHOUT
    //    `dry_run: true`, then `secret.rotate` WITH `dry_run: true`.
    *dry_mode.lock().unwrap() = DryMode::Honest;
    recorded_reqs.lock().unwrap().clear();
    let rot_dr = sh
        .eval_script("echo v2 | fos secret rotate s1 --dry-run --json")
        .expect("secret rotate dry-run lookup");
    assert_eq!(rot_dr.exit_code, 0, "err={:?}", rot_dr.stderr);
    let rot_calls = recorded_reqs.lock().unwrap().clone();
    assert_eq!(rot_calls.len(), 2, "expected list+rotate: {rot_calls:?}");
    assert_eq!(rot_calls[0].0, "secret.list");
    assert_eq!(
        rot_calls[0].1.get("dry_run"),
        None,
        "secret.list lookup must not receive dry_run:true"
    );
    assert_eq!(rot_calls[1].0, "secret.rotate");
    assert_eq!(rot_calls[1].1.get("dry_run"), Some(&JsonVal::Bool(true)));
    let parsed_rot = parse_json(rot_dr.stdout.trim()).expect("parse rotate dry-run json");
    assert_eq!(
        parsed_rot
            .get("data")
            .and_then(|d| d.get("dry_run"))
            .and_then(JsonVal::as_bool),
        Some(true)
    );

    // 4. Regression check: `fos zone destroy z1 --dry-run` exits 2 and leaves `z1` open;
    //    `fos zone exec z1 -- echo --bogus` still passes `--bogus` to the confined command.
    let mut local = ShellState::new();
    let created = local.eval_script("fos zone create z1").expect("create z1");
    assert_eq!(created.exit_code, 0, "err={:?}", created.stderr);
    let destroy_dr = local
        .eval_script("fos zone destroy z1 --dry-run")
        .expect("zone destroy --dry-run");
    assert_eq!(destroy_dr.exit_code, 2);
    assert!(
        destroy_dr.stderr.contains("--dry-run") && destroy_dr.stderr.contains("usage:"),
        "stderr={:?}",
        destroy_dr.stderr
    );
    let status_after = local
        .eval_script("fos zone status z1")
        .expect("zone status after refused destroy");
    assert_eq!(status_after.exit_code, 0, "err={:?}", status_after.stderr);
    assert!(
        status_after.stdout.contains("state=open"),
        "zone z1 was destroyed despite --dry-run refusal: {:?}",
        status_after.stdout
    );
    let exec_pass = local
        .eval_script("fos zone exec z1 -- echo --bogus")
        .expect("zone exec passthrough");
    assert_eq!(exec_pass.exit_code, 0, "err={:?}", exec_pass.stderr);
    assert_eq!(exec_pass.stdout, "--bogus\n");

    // 5. `--`, values that look like options (`--reason=--dry-run`), interleaved options before
    //    positionals, `--idem=` with empty value, duplicates, and conflicting trial-eval flags.
    *dry_mode.lock().unwrap() = DryMode::Honest;
    recorded_reqs.lock().unwrap().clear();
    let r_val_dr = sh
        .eval_script("fos lease acquire alice path.txt --reason=--dry-run")
        .expect("lease acquire --reason=--dry-run");
    assert_eq!(r_val_dr.exit_code, 0, "err={:?}", r_val_dr.stderr);
    let r_val_json = sh
        .eval_script("fos lease acquire alice path.txt --reason=--json")
        .expect("lease acquire --reason=--json");
    assert_eq!(r_val_json.exit_code, 0, "err={:?}", r_val_json.stderr);
    assert!(
        !r_val_json.stdout.trim_start().starts_with('{'),
        "--reason=--json must not enable JSON output: {:?}",
        r_val_json.stdout
    );
    let r_dd_edit = sh
        .eval_script("fos edit alice -- -n --dry-run")
        .expect("edit with -- and -n filename and --dry-run body");
    assert_eq!(r_dd_edit.exit_code, 0, "err={:?}", r_dd_edit.stderr);
    let r_interleaved = sh
        .eval_script("fos discard --actor bob branch-1")
        .expect("interleaved --actor before branch");
    assert_eq!(r_interleaved.exit_code, 0, "err={:?}", r_interleaved.stderr);
    let r_neg_cfg = sh
        .eval_script("fos config set --expected-head h1 -- key -5")
        .expect("config set negative value after --");
    assert_eq!(r_neg_cfg.exit_code, 0, "err={:?}", r_neg_cfg.stderr);

    let calls = recorded_reqs.lock().unwrap().clone();
    assert_eq!(calls.len(), 5, "expected 5 plane calls: {calls:?}");
    assert_eq!(calls[0].0, "workspace.lease.acquire");
    assert_eq!(calls[0].1.get("reason"), Some(&JsonVal::s("--dry-run")));
    assert_eq!(calls[0].1.get("dry_run"), None);
    assert_eq!(calls[1].0, "workspace.lease.acquire");
    assert_eq!(calls[1].1.get("reason"), Some(&JsonVal::s("--json")));
    assert_eq!(calls[2].0, "workspace.edit");
    assert_eq!(calls[2].1.get("path"), Some(&JsonVal::s("-n")));
    assert_eq!(calls[2].1.get("content"), Some(&JsonVal::s("--dry-run")));
    assert_eq!(calls[2].1.get("dry_run"), None);
    assert_eq!(calls[3].0, "workspace.discard");
    assert_eq!(calls[3].1.get("branch"), Some(&JsonVal::s("branch-1")));
    assert_eq!(calls[4].0, "config.commit");
    assert_eq!(
        calls[4].1.get("changes").and_then(|c| c.get("key")),
        Some(&JsonVal::s("-5"))
    );

    let before_neg = req_count.load(Ordering::SeqCst);
    for bad_cmd in [
        "fos edit alice path.txt body --idem=",
        "fos edit alice path.txt body --idem --dry-run",
        "fos lease acquire alice path.txt --reason --json",
        "fos edit alice path.txt body --cost 1 --cost 2",
        "fos config trial-eval --confirm --withhold",
    ] {
        let r_bad = sh.eval_script(bad_cmd).expect("bad option edge case");
        assert_eq!(
            r_bad.exit_code, 2,
            "`{bad_cmd}` must exit 2, got {} out={:?} err={:?}",
            r_bad.exit_code, r_bad.stdout, r_bad.stderr
        );
    }
    assert_eq!(
        req_count.load(Ordering::SeqCst),
        before_neg,
        "refused edge-case invocations must send 0 plane requests"
    );
}

#[test]
fn fos_ykkdu_point2_negative_and_contradictory_booleans_refuse() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    let reply_data: Arc<Mutex<JsonVal>> = Arc::new(Mutex::new(JsonVal::obj(vec![])));
    let reply_bg = Arc::clone(&reply_data);
    let server = MockPlaneServer::start("pt2-negbool", move |req_id, _method, _req| {
        mock_ok_envelope(req_id, reply_bg.lock().unwrap().clone())
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let check_both = |sh: &mut ShellState,
                      cmd: &str,
                      expected_exit: i32,
                      expected_code: &str,
                      want_in_msg: &str| {
        let txt = sh.eval_script(cmd).expect("text run");
        assert_eq!(
            txt.exit_code, expected_exit,
            "`{cmd}` text must exit {expected_exit}, got {} out={:?} err={:?}",
            txt.exit_code, txt.stdout, txt.stderr
        );
        assert!(
            txt.stdout.is_empty(),
            "`{cmd}` refused text must have empty stdout: {:?}",
            txt.stdout
        );
        assert!(
            txt.stderr.contains(expected_code) && txt.stderr.contains(want_in_msg),
            "`{cmd}` text stderr missing `{expected_code}`/`{want_in_msg}`: {:?}",
            txt.stderr
        );

        let js = sh.eval_script(&format!("{cmd} --json")).expect("json run");
        assert_eq!(
            js.exit_code, expected_exit,
            "`{cmd} --json` must exit {expected_exit}, got {} out={:?} err={:?}",
            js.exit_code, js.stdout, js.stderr
        );
        assert!(
            js.stderr.is_empty(),
            "`{cmd} --json` refused must keep stderr empty: {:?}",
            js.stderr
        );
        let env = parse_json(js.stdout.trim()).expect("parse json refusal");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some(expected_code)
        );
        let msg = env
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .unwrap_or("");
        assert!(
            msg.contains(want_in_msg),
            "`{cmd} --json` error.message `{msg}` missing `{want_in_msg}`"
        );
    };

    // 1a. `fos anchor verify` with `verified: false` => exit 14
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        ("anchor_id", JsonVal::s("a1")),
        ("verified", JsonVal::Bool(false)),
    ]);
    check_both(
        &mut sh,
        "fos anchor verify a1",
        14,
        "ANCHOR_VERIFY_FAILED",
        "a1",
    );

    // 1b. `fos anchor verify` with `outcome: "Unknown"` => exit 3, printing `detail`
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        ("anchor_id", JsonVal::s("a1")),
        ("verified", JsonVal::Bool(false)),
        ("outcome", JsonVal::s("Unknown")),
        ("detail", JsonVal::s("CompactedBeforeCut(seq=42)")),
    ]);
    check_both(
        &mut sh,
        "fos anchor verify a1",
        3,
        "ANCHOR_UNKNOWN",
        "CompactedBeforeCut(seq=42)",
    );

    // 2. `fos anchor export-verify` with any false boolean => exit 14
    for (det, off, rest) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        *reply_data.lock().unwrap() = JsonVal::obj(vec![
            ("prefix_seq", JsonVal::Int(5)),
            ("deterministic_bytes", JsonVal::Bool(det)),
            ("offline_verified", JsonVal::Bool(off)),
            ("fresh_restore_matches", JsonVal::Bool(rest)),
        ]);
        check_both(
            &mut sh,
            "fos anchor export-verify",
            14,
            "EXPORT_VERIFY_FAILED",
            "verification failed",
        );
    }

    // 3. `fos crash unlock-vault` returning `vault_unlocked: false` and `lock-vault` returning `true` => exit 14
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        ("vault_unlocked", JsonVal::Bool(false)),
        ("external_egress_bytes", JsonVal::Int(0)),
    ]);
    check_both(
        &mut sh,
        "echo vkey | fos crash unlock-vault",
        14,
        "MALFORMED_REPLY",
        "vault_unlocked",
    );
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        ("vault_unlocked", JsonVal::Bool(true)),
        ("external_egress_bytes", JsonVal::Int(0)),
    ]);
    check_both(
        &mut sh,
        "fos crash lock-vault",
        14,
        "MALFORMED_REPLY",
        "vault_unlocked",
    );

    // 4. `fos capsule` with `receipt_verified: false` => exit 13 (`findings`)
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        ("witness_seq", JsonVal::Int(7)),
        ("live_capture_seq", JsonVal::Int(7)),
        ("receipt_verified", JsonVal::Bool(false)),
    ]);
    check_both(
        &mut sh,
        "fos capsule",
        13,
        "CAPSULE_RECEIPT_FAILED",
        "receipt verification failed",
    );

    // 5. `fos fsck` and `fos sync` when `ffsd` reports `valid: false` => exit 13, NEVER the word `valid`
    let ffsd_dir = PathBuf::from(format!("/tmp/fos-pt2-ffsd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ffsd_dir);
    std::fs::create_dir_all(&ffsd_dir).expect("create mock ffsd dir");
    let ffsd_sock = ffsd_dir.join("ffsd.sock");
    let listener = UnixListener::bind(&ffsd_sock).expect("bind mock ffsd.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let srv = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = conn else {
                break;
            };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone ffsd stream"));
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let req = parse_json(line.trim()).expect("parse ffsd req");
            let op = req.get("op").and_then(JsonVal::as_str).unwrap_or("");
            let rep = match op {
                "ping" => JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("op", JsonVal::s("ping")),
                    ("mount_gen", JsonVal::Int(1)),
                    ("durable_seq", JsonVal::Int(1)),
                    ("blocks", JsonVal::Int(128)),
                ]),
                "cat" => JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("code", JsonVal::s("NOT_FOUND")),
                    (
                        "message",
                        JsonVal::s("no such file: /var/lib/fos/zones.state"),
                    ),
                ]),
                "check" => JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("op", JsonVal::s("check")),
                    ("mount_gen", JsonVal::Int(1)),
                    ("durable_seq", JsonVal::Int(2)),
                    ("valid", JsonVal::Bool(false)),
                    ("label", JsonVal::s("corrupt-vol")),
                    ("blocks", JsonVal::Int(128)),
                    ("inodes", JsonVal::Int(64)),
                    ("free_blocks", JsonVal::Int(100)),
                    ("free_inodes", JsonVal::Int(50)),
                    ("used_dirs", JsonVal::Int(1)),
                    ("files", JsonVal::Int(2)),
                    ("dirs", JsonVal::Int(1)),
                ]),
                "fsync" => JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("op", JsonVal::s("fsync")),
                    ("mount_gen", JsonVal::Int(1)),
                    ("durable_seq", JsonVal::Int(2)),
                    ("valid", JsonVal::Bool(false)),
                    ("free_blocks", JsonVal::Int(100)),
                    ("free_inodes", JsonVal::Int(50)),
                    ("files", JsonVal::Int(2)),
                    ("dirs", JsonVal::Int(1)),
                ]),
                _ => JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    ("code", JsonVal::s("UNKNOWN_OP")),
                    ("message", JsonVal::s("unexpected op")),
                ]),
            };
            let _ = stream.write_all(rep.to_json_string().as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    });

    let mut ffsd_sh = ShellState::with_ffsd_root(ffsd_sock.clone(), "pt2-cli".into(), Some(1))
        .expect("connect mock ffsd");
    for cmd in ["fos fsck", "fos sync"] {
        let r = ffsd_sh.eval_script(cmd).expect("run ffsd cmd");
        assert_eq!(
            r.exit_code, 13,
            "`{cmd}` with valid:false must exit 13, got {} out={:?} err={:?}",
            r.exit_code, r.stdout, r.stderr
        );
        assert!(
            r.stdout.is_empty(),
            "`{cmd}` stdout must be empty: {:?}",
            r.stdout
        );
        assert!(
            !r.stderr.to_ascii_lowercase().contains("valid")
                && !r.stdout.to_ascii_lowercase().contains("valid"),
            "`{cmd}` with valid:false must NEVER print the word `valid`: out={:?} err={:?}",
            r.stdout,
            r.stderr
        );
    }
    stop.store(true, Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(&ffsd_sock);
    srv.join().expect("mock ffsd join");
    let _ = std::fs::remove_dir_all(&ffsd_dir);
}

#[test]
fn fos_ykkdu_point3_situation_refusal_partial_and_budget_honesty() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::fs::DirBuilderExt as _;
    use std::os::unix::net::UnixListener;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    let mut base: BTreeMap<String, JsonVal> = BTreeMap::new();
    base.insert(
        "service.list".into(),
        JsonVal::obj(vec![
            ("count", JsonVal::Int(1)),
            ("revoked_total", JsonVal::Int(0)),
            (
                "services",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("name", JsonVal::s("alpha")),
                    ("state", JsonVal::s("ready")),
                    ("alive", JsonVal::Bool(true)),
                    ("pid", JsonVal::Int(101)),
                    ("region_id", JsonVal::Int(1)),
                    ("generation", JsonVal::Int(1)),
                    ("restarts", JsonVal::Int(0)),
                ])]),
            ),
        ]),
    );
    base.insert(
        "workspace.situation".into(),
        JsonVal::obj(vec![
            ("witness_head_seq", JsonVal::Int(9)),
            ("atlas_cut_digest", JsonVal::s("blake3:1111111111111111")),
            ("active_leases", JsonVal::Arr(vec![])),
            ("branches", JsonVal::Arr(vec![])),
            ("registered_agents", JsonVal::Int(1)),
            (
                "root_budget",
                JsonVal::obj(vec![
                    ("available", JsonVal::Int(80)),
                    ("total_grant", JsonVal::Int(100)),
                ]),
            ),
        ]),
    );
    base.insert(
        "crash.list".into(),
        JsonVal::obj(vec![
            ("count", JsonVal::Int(0)),
            ("harvested_count", JsonVal::Int(0)),
            ("crashes", JsonVal::Arr(vec![])),
        ]),
    );
    base.insert(
        "plane.doctor".into(),
        JsonVal::obj(vec![
            ("overall_status", JsonVal::s("passed")),
            ("services_ready", JsonVal::Int(1)),
            ("services_total", JsonVal::Int(1)),
            ("findings", JsonVal::Arr(vec![])),
            ("logs", logs_in_order()),
        ]),
    );
    base.insert(
        "plane.confinement".into(),
        JsonVal::obj(vec![
            ("os", JsonVal::s("linux")),
            ("achieved_level", JsonVal::s("COOPERATIVE_GATE")),
            ("broker_active", JsonVal::Bool(true)),
            ("kernel_fencing", JsonVal::Bool(false)),
        ]),
    );
    base.insert(
        "exposure.status".into(),
        JsonVal::obj(vec![
            ("available", JsonVal::Int(500)),
            ("spent", JsonVal::Int(0)),
            ("unsettled_exposure_total", JsonVal::Int(0)),
        ]),
    );
    base.insert(
        "capsule.assemble".into(),
        JsonVal::obj(vec![
            ("witness_seq", JsonVal::Int(9)),
            ("live_capture_seq", JsonVal::Int(9)),
            ("receipt_verified", JsonVal::Bool(true)),
            ("fields", JsonVal::obj(vec![])),
        ]),
    );
    base.insert(
        "approval.list".into(),
        JsonVal::obj(vec![
            ("waiting_for_decision", JsonVal::Int(0)),
            ("ready_to_use", JsonVal::Int(0)),
            ("total", JsonVal::Int(0)),
            ("truncated", JsonVal::Bool(false)),
            ("others_count", JsonVal::Int(0)),
            ("entries", JsonVal::Arr(vec![])),
        ]),
    );

    #[derive(Clone)]
    enum Fault {
        RefuseMethods(BTreeSet<String>),
        DropMethod(String),
    }
    let fault: Arc<Mutex<Fault>> = Arc::new(Mutex::new(Fault::RefuseMethods(BTreeSet::new())));
    let asked: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let dir = PathBuf::from(format!("/tmp/fos-pt3-sit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("create pt3 sit dir");
    let sock = dir.join("nerve.sock");
    let listener = UnixListener::bind(&sock).expect("bind pt3 nerve.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let base_bg = base.clone();
    let fault_bg = Arc::clone(&fault);
    let asked_bg = Arc::clone(&asked);
    let srv = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = conn else {
                break;
            };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone sit stream"));
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let req = parse_json(line.trim()).expect("parse req");
            let req_id = req
                .get("request_id")
                .and_then(JsonVal::as_str)
                .expect("request_id");
            let method = req.get("method").and_then(JsonVal::as_str).expect("method");
            asked_bg.lock().unwrap().push(method.to_string());
            let cur_fault = fault_bg.lock().unwrap().clone();
            let reply = match cur_fault {
                Fault::DropMethod(ref m) if m == method => continue,
                Fault::RefuseMethods(ref set) if set.contains(method) => mock_err_envelope(
                    req_id,
                    "PERMISSION_DENIED",
                    "denied",
                    &format!("caller may not call {method}"),
                ),
                _ => {
                    let payload = base_bg
                        .get(method)
                        .cloned()
                        .unwrap_or_else(|| JsonVal::obj(vec![]));
                    mock_ok_envelope(req_id, payload)
                }
            };
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    });

    let all_eight: BTreeSet<String> = base.keys().cloned().collect();

    // 1. `service.list` refused with `PERMISSION_DENIED` => ask all 7 remaining methods,
    //    NEVER say "unreachable", exit 10 (`PARTIAL_SITUATION`), `ok: false`, keep answered parts.
    {
        let mut refused = BTreeSet::new();
        refused.insert("service.list".to_string());
        *fault.lock().unwrap() = Fault::RefuseMethods(refused);
        asked.lock().unwrap().clear();

        let mut sh = ShellState::new();
        sh.set_nerve_socket(sock.clone());
        let js = sh.eval_script("fos situation --json").expect("sit json");
        let asked_set: BTreeSet<String> = asked.lock().unwrap().iter().cloned().collect();
        assert_eq!(
            asked_set, all_eight,
            "refusal on service.list must still query all 8 methods: {asked_set:?}"
        );
        assert_eq!(js.exit_code, 10, "out={:?} err={:?}", js.stdout, js.stderr);
        assert!(
            !js.stdout.to_ascii_lowercase().contains("unreachable")
                && !js.stderr.to_ascii_lowercase().contains("unreachable"),
            "refusal must NEVER say unreachable: out={:?} err={:?}",
            js.stdout,
            js.stderr
        );
        let env = parse_json(js.stdout.trim()).expect("parse partial json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some("PARTIAL_SITUATION")
        );
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("class"))
                .and_then(JsonVal::as_str),
            Some("partial")
        );
        let data = env.get("data").expect("partial data");
        assert_eq!(
            data.get("running")
                .and_then(|r| r.get("state"))
                .and_then(JsonVal::as_str),
            Some("unknown")
        );
        assert!(
            data.get("running")
                .and_then(|r| r.get("reason"))
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .contains("PERMISSION_DENIED")
        );
        assert_eq!(
            data.get("running")
                .and_then(|r| r.get("workspace"))
                .and_then(|w| w.get("state"))
                .and_then(JsonVal::as_str),
            Some("known")
        );
        assert_eq!(
            data.get("caller_may_do")
                .and_then(|c| c.get("budget"))
                .and_then(|b| b.get("state"))
                .and_then(JsonVal::as_str),
            Some("known")
        );
        assert_eq!(
            data.get("waiting_approvals")
                .and_then(|w| w.get("state"))
                .and_then(JsonVal::as_str),
            Some("known")
        );

        let txt = sh.eval_script("fos situation").expect("sit txt");
        assert_eq!(txt.exit_code, 10);
        assert!(txt.stdout.contains("PERMISSION_DENIED"));
        assert!(!txt.stdout.to_ascii_lowercase().contains("unreachable"));
        assert!(!txt.stderr.to_ascii_lowercase().contains("unreachable"));
    }

    // 2. Probe C: `exposure.status` refused while `workspace.situation` succeeds =>
    //    `caller_may_do.budget.state` MUST be `unknown` (NEVER `known`), exit 10!
    {
        let mut refused = BTreeSet::new();
        refused.insert("exposure.status".to_string());
        *fault.lock().unwrap() = Fault::RefuseMethods(refused);
        let mut sh = ShellState::new();
        sh.set_nerve_socket(sock.clone());
        let js = sh
            .eval_script("fos situation --json")
            .expect("probe c json");
        assert_eq!(
            js.exit_code, 10,
            "probe C must exit 10: err={:?}",
            js.stderr
        );
        let env = parse_json(js.stdout.trim()).expect("parse probe c");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        let budget = env
            .get("data")
            .and_then(|d| d.get("caller_may_do"))
            .and_then(|c| c.get("budget"))
            .expect("budget");
        assert_eq!(
            budget.get("state").and_then(JsonVal::as_str),
            Some("unknown"),
            "Probe C: budget cannot be known when exposure.status was refused: {}",
            budget.to_json_string()
        );
        assert!(
            budget
                .get("reason")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .contains("PERMISSION_DENIED")
        );
        assert_eq!(
            budget.get("workspace_available").and_then(JsonVal::as_i64),
            Some(80)
        );
        assert_eq!(budget.get("exposure_available"), Some(&JsonVal::Null));
    }

    // 3. Dropped reply (EOF on `service.list`) => still asks remaining 7 methods, exit 10,
    //    NEVER "unreachable", names `TRANSPORT_INTERRUPTED`.
    {
        *fault.lock().unwrap() = Fault::DropMethod("service.list".to_string());
        asked.lock().unwrap().clear();
        let mut sh = ShellState::new();
        sh.set_nerve_socket(sock.clone());
        let js = sh.eval_script("fos situation --json").expect("eof sit");
        let asked_set: BTreeSet<String> = asked.lock().unwrap().iter().cloned().collect();
        assert_eq!(asked_set, all_eight);
        assert_eq!(js.exit_code, 10);
        assert!(
            !js.stdout.to_ascii_lowercase().contains("unreachable")
                && !js.stderr.to_ascii_lowercase().contains("unreachable")
        );
        let env = parse_json(js.stdout.trim()).expect("parse eof sit");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        assert!(
            env.get("data")
                .and_then(|d| d.get("running"))
                .and_then(|r| r.get("reason"))
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .contains("TRANSPORT_INTERRUPTED")
        );
    }

    // 4. All 8 methods refused => exit 10, NEVER "unreachable", `shell_local` still known.
    {
        *fault.lock().unwrap() = Fault::RefuseMethods(all_eight.clone());
        let mut sh = ShellState::new();
        sh.set_nerve_socket(sock.clone());
        let js = sh.eval_script("fos situation --json").expect("all refused");
        assert_eq!(js.exit_code, 10);
        assert!(!js.stdout.to_ascii_lowercase().contains("unreachable"));
        let env = parse_json(js.stdout.trim()).expect("parse all refused");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get("shell_local"))
                .and_then(|s| s.get("state"))
                .and_then(JsonVal::as_str),
            Some("known")
        );
    }

    // 5. Control: without a plane connected, `fos situation` stays exit 0, `ok: true`, unknown + next command.
    {
        let mut off = ShellState::new();
        let js = off.eval_script("fos situation --json").expect("no plane");
        assert_eq!(js.exit_code, 0);
        let env = parse_json(js.stdout.trim()).expect("parse no plane");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(true)));
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get("plane"))
                .and_then(|p| p.get("state"))
                .and_then(JsonVal::as_str),
            Some("unknown")
        );
    }

    stop.store(true, Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(&sock);
    srv.join().expect("mock pt3 sit join");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fos_ykkdu_point4_strict_field_validation_and_secret_rotate_guard() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    enum Mode {
        ApprovalMethodNull,
        ApprovalMethodMissing,
        ApprovalMethodWrongType,
        DoctorBadPrereqFailed,
        DoctorBadPrereqPassed,
        DoctorPassedMissingCheckId,
        ConfigViewsMissingZone,
        SecretListMalformedRow,
        SecretListBadVersionRow,
    }
    let mode: Arc<Mutex<Mode>> = Arc::new(Mutex::new(Mode::ApprovalMethodNull));
    let called_methods: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mode_bg = Arc::clone(&mode);
    let called_bg = Arc::clone(&called_methods);

    let server = MockPlaneServer::start("pt4-fields", move |req_id, method, _req| {
        called_bg.lock().unwrap().push(method.to_string());
        let cur = mode_bg.lock().unwrap().clone();
        let data = match method {
            "service.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(1)),
                ("revoked_total", JsonVal::Int(0)),
                (
                    "services",
                    JsonVal::Arr(vec![JsonVal::obj(vec![
                        ("name", JsonVal::s("alpha")),
                        ("state", JsonVal::s("ready")),
                        ("alive", JsonVal::Bool(true)),
                        ("pid", JsonVal::Int(11)),
                        ("region_id", JsonVal::Int(1)),
                        ("generation", JsonVal::Int(1)),
                        ("restarts", JsonVal::Int(0)),
                    ])]),
                ),
            ]),
            "workspace.situation" => JsonVal::obj(vec![
                ("witness_head_seq", JsonVal::Int(5)),
                ("atlas_cut_digest", JsonVal::s("blake3:1111111111111111")),
                ("active_leases", JsonVal::Arr(vec![])),
                ("branches", JsonVal::Arr(vec![])),
                ("registered_agents", JsonVal::Int(1)),
                (
                    "root_budget",
                    JsonVal::obj(vec![
                        ("available", JsonVal::Int(80)),
                        ("total_grant", JsonVal::Int(100)),
                    ]),
                ),
            ]),
            "crash.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(0)),
                ("harvested_count", JsonVal::Int(0)),
                ("crashes", JsonVal::Arr(vec![])),
            ]),
            "plane.confinement" => JsonVal::obj(vec![
                ("os", JsonVal::s("linux")),
                ("achieved_level", JsonVal::s("COOPERATIVE_GATE")),
                ("broker_active", JsonVal::Bool(true)),
                ("kernel_fencing", JsonVal::Bool(false)),
            ]),
            "exposure.status" => JsonVal::obj(vec![
                ("available", JsonVal::Int(500)),
                ("spent", JsonVal::Int(0)),
                ("unsettled_exposure_total", JsonVal::Int(0)),
            ]),
            "capsule.assemble" => JsonVal::obj(vec![
                ("witness_seq", JsonVal::Int(5)),
                ("live_capture_seq", JsonVal::Int(5)),
                ("receipt_verified", JsonVal::Bool(true)),
                ("fields", JsonVal::obj(vec![])),
            ]),
            "approval.list" => {
                let mut entry = vec![
                    ("operation_id", JsonVal::s("op-1")),
                    ("proposer_id", JsonVal::s("alice")),
                    ("effect_identity", JsonVal::s("svc-alpha")),
                    ("expires_at_ms", JsonVal::Int(99_999)),
                    ("admitted_count", JsonVal::Int(0)),
                    ("ready_for_execution", JsonVal::Bool(false)),
                ];
                match cur {
                    Mode::ApprovalMethodNull => entry.push(("effect_method", JsonVal::Null)),
                    Mode::ApprovalMethodMissing => {}
                    Mode::ApprovalMethodWrongType => entry.push(("effect_method", JsonVal::Int(7))),
                    _ => entry.push(("effect_method", JsonVal::s("service.stop"))),
                }
                JsonVal::obj(vec![
                    ("waiting_for_decision", JsonVal::Int(1)),
                    ("ready_to_use", JsonVal::Int(0)),
                    ("total", JsonVal::Int(1)),
                    ("truncated", JsonVal::Bool(false)),
                    ("others_count", JsonVal::Int(0)),
                    ("entries", JsonVal::Arr(vec![JsonVal::obj(entry)])),
                ])
            }
            "plane.doctor" => {
                let findings = match cur {
                    Mode::DoctorBadPrereqFailed => vec![JsonVal::obj(vec![
                        ("check_id", JsonVal::s("chk-fail")),
                        ("invariant", JsonVal::s("FOS-INV-01")),
                        ("severity", JsonVal::s("error")),
                        ("status", JsonVal::s("failed")),
                        ("detail", JsonVal::s("broken")),
                        (
                            "missing_prerequisites",
                            JsonVal::Arr(vec![JsonVal::Int(123)]),
                        ),
                    ])],
                    Mode::DoctorBadPrereqPassed => vec![JsonVal::obj(vec![
                        ("check_id", JsonVal::s("chk-pass")),
                        ("invariant", JsonVal::s("FOS-INV-01")),
                        ("severity", JsonVal::s("info")),
                        ("status", JsonVal::s("passed")),
                        ("detail", JsonVal::s("ok")),
                        (
                            "missing_prerequisites",
                            JsonVal::Arr(vec![JsonVal::Bool(true)]),
                        ),
                    ])],
                    Mode::DoctorPassedMissingCheckId => vec![JsonVal::obj(vec![
                        ("invariant", JsonVal::s("FOS-INV-01")),
                        ("severity", JsonVal::s("info")),
                        ("status", JsonVal::s("passed")),
                        ("detail", JsonVal::s("ok")),
                        ("missing_prerequisites", JsonVal::Arr(vec![])),
                    ])],
                    _ => vec![],
                };
                JsonVal::obj(vec![
                    ("overall_status", JsonVal::s("passed")),
                    ("services_ready", JsonVal::Int(1)),
                    ("services_total", JsonVal::Int(1)),
                    ("observed_reads", JsonVal::Int(1)),
                    ("observed_writes", JsonVal::Int(0)),
                    ("tree_unchanged", JsonVal::Bool(true)),
                    ("findings", JsonVal::Arr(findings)),
                    ("logs", logs_in_order()),
                ])
            }
            "config.views" => {
                let mut fields = vec![
                    ("revision", JsonVal::Int(3)),
                    ("views_digest", JsonVal::s("blake3:2222222222222222")),
                ];
                if !matches!(cur, Mode::ConfigViewsMissingZone) {
                    fields.push(("synced_zone", JsonVal::s("z1")));
                }
                JsonVal::obj(fields)
            }
            "secret.list" => {
                let rows = match cur {
                    Mode::SecretListMalformedRow => vec![JsonVal::obj(vec![
                        ("secret_id", JsonVal::Int(42)),
                        ("version", JsonVal::Int(1)),
                    ])],
                    Mode::SecretListBadVersionRow => vec![JsonVal::obj(vec![
                        ("secret_id", JsonVal::s("other")),
                        ("version", JsonVal::s("not-an-int")),
                    ])],
                    _ => vec![],
                };
                JsonVal::obj(vec![
                    ("count", JsonVal::Int(rows.len() as i64)),
                    ("secrets", JsonVal::Arr(rows)),
                ])
            }
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(req_id, data)
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // 1. `effect_method: null` is allowed and shown as `none`; missing or wrong type fails closed.
    *mode.lock().unwrap() = Mode::ApprovalMethodNull;
    let sit_null = sh
        .eval_script("fos situation")
        .expect("sit effect_method null");
    assert_eq!(sit_null.exit_code, 0, "err={:?}", sit_null.stderr);
    assert!(
        sit_null.stdout.contains("op-1(none:svc-alpha"),
        "effect_method:null must render as `none`, got:\n{}",
        sit_null.stdout
    );
    let al_null = sh
        .eval_script("fos approval list")
        .expect("approval list null");
    assert_eq!(al_null.exit_code, 0, "err={:?}", al_null.stderr);
    assert!(
        al_null.stdout.ends_with(
            "request op_id=op-1 asked_by=alice admitted=0 ready=false method=none effect=svc-alpha\n"
        ),
        "out={:?}",
        al_null.stdout
    );

    for bad_mode in [Mode::ApprovalMethodMissing, Mode::ApprovalMethodWrongType] {
        *mode.lock().unwrap() = bad_mode;
        let al_bad = sh
            .eval_script("fos approval list")
            .expect("approval list bad effect_method");
        assert_eq!(al_bad.exit_code, 14, "err={:?}", al_bad.stderr);
        assert!(al_bad.stderr.contains("MALFORMED_REPLY"));
        let sit_bad = sh
            .eval_script("fos situation --json")
            .expect("sit bad effect_method");
        assert_eq!(sit_bad.exit_code, 10, "out={:?}", sit_bad.stdout);
        let env = parse_json(sit_bad.stdout.trim()).expect("parse sit bad");
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get("waiting_approvals"))
                .and_then(|w| w.get("state"))
                .and_then(JsonVal::as_str),
            Some("unknown")
        );
    }

    // 2. `fos doctor` rejects non-string `missing_prerequisites` and malformed `passed` findings.
    for bad_doc in [
        Mode::DoctorBadPrereqFailed,
        Mode::DoctorBadPrereqPassed,
        Mode::DoctorPassedMissingCheckId,
    ] {
        *mode.lock().unwrap() = bad_doc;
        let r_txt = sh.eval_script("fos doctor").expect("doctor malformed text");
        assert_eq!(
            r_txt.exit_code, 14,
            "malformed doctor finding must exit 14: out={:?} err={:?}",
            r_txt.stdout, r_txt.stderr
        );
        assert!(r_txt.stderr.contains("MALFORMED_REPLY"));
        let r_js = sh
            .eval_script("fos doctor --json")
            .expect("doctor malformed json");
        assert_eq!(r_js.exit_code, 14);
        let env = parse_json(r_js.stdout.trim()).expect("parse doctor malformed json");
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some("MALFORMED_REPLY")
        );
    }

    // 3. `fos config views --zone z1` demands `synced_zone`, while bare `fos config views` allows omission.
    *mode.lock().unwrap() = Mode::ConfigViewsMissingZone;
    let cv_no_zone = sh
        .eval_script("fos config views")
        .expect("config views without zone");
    assert_eq!(cv_no_zone.exit_code, 0, "err={:?}", cv_no_zone.stderr);
    assert!(cv_no_zone.stdout.contains("synced_zone=-"));
    let cv_with_zone = sh
        .eval_script("fos config views --zone z1")
        .expect("config views with zone missing synced_zone");
    assert_eq!(
        cv_with_zone.exit_code, 14,
        "config views --zone missing synced_zone must exit 14: out={:?} err={:?}",
        cv_with_zone.stdout, cv_with_zone.stderr
    );
    assert!(cv_with_zone.stderr.contains("MALFORMED_REPLY"));

    // 4. `fos secret rotate` sends ZERO `secret.rotate` requests if `secret.list` has any malformed row.
    for bad_list in [Mode::SecretListMalformedRow, Mode::SecretListBadVersionRow] {
        *mode.lock().unwrap() = bad_list;
        called_methods.lock().unwrap().clear();
        let rot = sh
            .eval_script("echo newval | fos secret rotate s1")
            .expect("secret rotate malformed list");
        assert_eq!(
            rot.exit_code, 14,
            "malformed secret.list must exit 14: out={:?} err={:?}",
            rot.stdout, rot.stderr
        );
        assert!(rot.stderr.contains("MALFORMED_REPLY"));
        let sent = called_methods.lock().unwrap().clone();
        assert_eq!(
            sent,
            vec!["secret.list".to_string()],
            "secret.rotate must NOT be sent when secret.list is malformed: {sent:?}"
        );
    }
}

#[test]
fn fos_ykkdu_point5_json_refusals_and_zone_create_malformed_exit_14() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    let assert_single_json_refusal =
        |res: &fos_sh::exec::ExecResult, expected_exit: i32, expected_code: &str| {
            assert_eq!(
                res.exit_code, expected_exit,
                "expected exit {expected_exit}, got {} out={:?} err={:?}",
                res.exit_code, res.stdout, res.stderr
            );
            assert!(
                res.stderr.is_empty(),
                "runtime --json refusal must keep stderr empty: {:?}",
                res.stderr
            );
            let lines: Vec<&str> = res.stdout.lines().collect();
            assert_eq!(
                lines.len(),
                1,
                "expected exactly 1 JSON line on stdout, got: {:?}",
                res.stdout
            );
            let env = parse_json(lines[0]).expect("parse JSON refusal envelope");
            assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
            assert_eq!(
                env.get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(JsonVal::as_str),
                Some(expected_code)
            );
        };

    // 1. Disconnected `--json` refusals emit one JSON envelope on stdout (empty stderr).
    let mut off = ShellState::new();
    let vote_off = off
        .eval_script("fos approval vote op1 --reviewer bob --json")
        .expect("vote off json");
    assert_single_json_refusal(&vote_off, 7, "PLANE_UNAVAILABLE");

    let sess_off = off
        .eval_script("fos session end alice --json")
        .expect("session end off json");
    assert_single_json_refusal(&sess_off, 7, "PLANE_UNAVAILABLE");

    let watch_off = off
        .eval_script("fos watch register /a --json")
        .expect("watch off json");
    assert_single_json_refusal(&watch_off, 7, "FFSD_UNAVAILABLE");

    let lease_off = off
        .eval_script("fos fs-lease list --json")
        .expect("fs-lease off json");
    assert_single_json_refusal(&lease_off, 7, "FFSD_UNAVAILABLE");

    let img_missing = off
        .eval_script("fos image import img /tmp/fos-ykkdu-no-such-layer-file.tar --json")
        .expect("image import missing file json");
    assert_single_json_refusal(&img_missing, 3, "NOT_FOUND");

    // 2. Connected headless `--json` refusals on terminal commands (`TERMINAL_REQUIRED`, exit 5)
    //    when no controlling tty exists (safe: never blocks even if run under a pty).
    let mat_reply: Arc<Mutex<JsonVal>> = Arc::new(Mutex::new(JsonVal::obj(vec![])));
    let mat_bg = Arc::clone(&mat_reply);
    let server = MockPlaneServer::start("pt5-zone-mat", move |req_id, _method, _req| {
        mock_ok_envelope(req_id, mat_bg.lock().unwrap().clone())
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let tty_absent = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_err();
    if tty_absent {
        let vote_notty = sh
            .eval_script("fos approval vote op1 --reviewer bob --json")
            .expect("vote no-tty json");
        assert_single_json_refusal(&vote_notty, 5, "TERMINAL_REQUIRED");

        let sess_notty = sh
            .eval_script("fos session end alice --json")
            .expect("session end no-tty json");
        assert_single_json_refusal(&sess_notty, 5, "TERMINAL_REQUIRED");

        let doctor_notty = sh
            .eval_script("fos doctor --full --json")
            .expect("whole doctor no-tty json");
        assert_single_json_refusal(&doctor_notty, 5, "TERMINAL_REQUIRED");

        for whole in ["fos approval list --full", "fos approval status op1 --full"] {
            let whole_notty = sh
                .eval_script(&format!("{whole} --json"))
                .expect("whole approval no-tty json");
            assert_single_json_refusal(&whole_notty, 5, "TERMINAL_REQUIRED");
        }
    }

    // 3. `fos zone create --image` with malformed `oci.materialize` replies MUST exit 14
    //    (`MALFORMED_REPLY`) and create NO zone.
    let valid_digest = format!("blake3:{}", "aa".repeat(32));
    let malformed_cases = [
        (
            "missing_zone_root",
            JsonVal::obj(vec![("tree_digest", JsonVal::s(&valid_digest))]),
        ),
        (
            "invalid_zone_root",
            JsonVal::obj(vec![
                ("zone_root", JsonVal::s("relative/not/absolute")),
                ("tree_digest", JsonVal::s(&valid_digest)),
            ]),
        ),
        (
            "missing_tree_digest",
            JsonVal::obj(vec![("zone_root", JsonVal::s("/tmp"))]),
        ),
        (
            "invalid_tree_digest",
            JsonVal::obj(vec![
                ("zone_root", JsonVal::s("/tmp")),
                ("tree_digest", JsonVal::s("not-a-digest")),
            ]),
        ),
    ];
    for (label, payload) in malformed_cases {
        *mat_reply.lock().unwrap() = payload;
        let zname = format!("zbad-{}", label.replace('_', "-"));
        let r = sh
            .eval_script(&format!("fos zone create {zname} --image img:1"))
            .expect("zone create malformed");
        assert_eq!(
            r.exit_code, 14,
            "case `{label}` must exit 14, got {} out={:?} err={:?}",
            r.exit_code, r.stdout, r.stderr
        );
        assert!(
            r.stderr.contains("MALFORMED_REPLY"),
            "case `{label}` stderr must contain MALFORMED_REPLY: {:?}",
            r.stderr
        );
        let st = sh
            .eval_script(&format!("fos zone status {zname}"))
            .expect("zone status after malformed create");
        assert_eq!(
            st.exit_code, 3,
            "malformed create must leave no zone `{zname}`"
        );
    }
}

/// With `--full` a command asks only on the socket for people, and only for somebody at a
/// terminal. An answer from the socket for agents would leave things out.
#[test]
fn fos_60361_a_full_report_comes_from_the_socket_for_people() {
    use fos_sh::plane_client::JsonVal;
    use std::process::Command;
    use std::sync::{Arc, Mutex};

    type Asked = Vec<(&'static str, String, Option<i64>)>;
    let data = |method: &str| {
        let (no, none) = (JsonVal::Bool(false), JsonVal::Null);
        match method {
            "plane.doctor" => JsonVal::obj(vec![
                ("overall_status", JsonVal::s("passed")),
                ("services_ready", JsonVal::Int(0)),
                ("services_total", JsonVal::Int(0)),
                ("observed_reads", JsonVal::Int(3)),
                ("observed_writes", JsonVal::Int(0)),
                ("tree_unchanged", JsonVal::Bool(true)),
                ("pre_tree_digest", JsonVal::s("blake3:aa")),
                ("post_tree_digest", JsonVal::s("blake3:aa")),
                ("findings", JsonVal::Arr(vec![])),
                ("logs", logs_in_order()),
            ]),
            "approval.list" => JsonVal::obj(vec![
                ("waiting_for_decision", JsonVal::Int(0)),
                ("ready_to_use", JsonVal::Int(0)),
                ("total", JsonVal::Int(0)),
                ("truncated", no),
                ("others_count", JsonVal::Int(0)),
                ("entries", JsonVal::Arr(vec![])),
            ]),
            "approval.status" => JsonVal::obj(vec![
                ("admitted_count", JsonVal::Int(0)),
                ("consumed", no.clone()),
                ("ready_for_execution", no),
                ("proposer_id", none.clone()),
                ("effect", none.clone()),
                ("compensation_summary", none.clone()),
                ("effect_identity", none.clone()),
                ("canonical_digest", none.clone()),
                ("presence_nonce", none.clone()),
                ("expires_at_ms", none.clone()),
                ("spent", none),
            ]),
            _ => JsonVal::obj(vec![]),
        }
    };
    let asked: Arc<Mutex<Asked>> = Arc::default();
    let on = |socket: &'static str| {
        let asked = Arc::clone(&asked);
        move |id: &str, method: &str, request: &JsonVal| {
            let deadline = request.get("deadline_ms").and_then(JsonVal::as_i64);
            let call = (socket, method.to_owned(), deadline);
            asked.lock().unwrap().push(call);
            let mut reply = data(method);
            let named = request
                .get("args")
                .and_then(|args| args.get("operation_id"));
            let named = named.and_then(JsonVal::as_str);
            if named == Some("torn")
                && let JsonVal::Obj(fields) = &mut reply
            {
                fields.retain(|(key, _)| key != "presence_nonce");
            }
            // The vote has to repeat what would undo it, and is too long then.
            if named == Some("big") {
                reply = JsonVal::obj(vec![
                    ("admitted_count", JsonVal::Int(0)),
                    ("consumed", JsonVal::Bool(false)),
                    ("ready_for_execution", JsonVal::Bool(false)),
                    ("proposer_id", JsonVal::s("ann")),
                    ("effect", JsonVal::Null),
                    ("compensation_summary", JsonVal::s(&"u".repeat(66_000))),
                    ("effect_identity", JsonVal::s("blake3:1")),
                    ("canonical_digest", JsonVal::s("blake3:2")),
                    ("presence_nonce", JsonVal::s("n")),
                    ("expires_at_ms", JsonVal::s("1790000000000")),
                    ("spent", JsonVal::Null),
                ]);
            }
            mock_ok_envelope(id, reply)
        }
    };
    // Both give the same answers, so only this list tells who was asked.
    let agents = MockPlaneServer::start("full", on("nerve.sock"));
    let people = agents.beside("oper.sock", on("oper.sock"));

    // A process of its own, whose terminal nobody else has, or which has none.
    const PLACE: &str = r#"
import os, pty, sys
kind, said, program = sys.argv[1], sys.argv[2], sys.argv[3:]
def become_it():
    file = os.open(said, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(file, 1)
    os.dup2(file, 2)
    os.execv(program[0], program)
if kind == "none":
    os.setsid()
    become_it()
child, terminal = pty.fork()
if child == 0:
    become_it()
asked = b""
try:
    while more := os.read(terminal, 4096):
        asked = (asked + more)[-200:]
        if b"leaves it open: " in asked:
            asked = b""
            os.write(terminal, b"approve\n")
except OSError:
    pass
sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
"#;
    let said = agents.dir.join("said");
    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-sh").to_string());
    let run = |terminal: &str, command: &str| {
        asked.lock().unwrap().clear();
        let mut child = Command::new("python3");
        child.args(["-IB", "-c", PLACE, terminal]).arg(&said);
        child.arg(&bin).arg("--nerve-sock").arg(&agents.sock);
        child.args(["-c", command]).env_remove("FOS_NERVE_SOCK");
        let status = child.stdin(std::process::Stdio::null()).status().unwrap();
        let said = std::fs::read_to_string(&said).unwrap();
        (status.code(), said, asked.lock().unwrap().clone())
    };
    let of = |method: &str, deadline| ("oper.sock", method.to_owned(), Some(deadline));
    for (command, method) in [
        ("fos doctor", "plane.doctor"),
        ("fos approval list", "approval.list"),
        ("fos approval status op1", "approval.status"),
    ] {
        let whole = format!("{command} --full --deadline 7s");
        let (code, said, calls) = run("terminal", &whole);
        assert_eq!(code, Some(0), "{whole}: {said}");
        // The person leaves, and has the usual time for it.
        let expected = [of(method, 7000), of("session.end", 25_000)];
        assert_eq!(calls, expected, "{whole}: {said}");

        let (code, said, calls) = run("none", &whole);
        assert_eq!(code, Some(5), "{whole}: {said}");
        assert!(said.contains("TERMINAL_REQUIRED"), "{whole}: {said}");
        assert!(calls.is_empty(), "{whole}: {calls:?}");

        // Without the option nobody needs a terminal, and one changes nothing.
        for terminal in ["terminal", "none"] {
            let (code, said, calls) = run(terminal, command);
            assert_eq!(code, Some(0), "{command}: {said}");
            let expected = [("nerve.sock", method.to_owned(), Some(25_000))];
            assert_eq!(calls, expected, "{command}: {said}");
        }
    }
    // Nobody asked for the one. The answer about the other has a hole, so nobody gets asked.
    for (op, exit, word) in [("op1", 3, "NOT_FOUND"), ("torn", 14, "`presence_nonce`")] {
        let vote = format!("fos approval vote {op} --reviewer bob");
        let (code, said, calls) = run("terminal", &vote);
        assert_eq!(code, Some(exit), "{vote}: {said}");
        assert!(said.contains(word), "{vote}: {said}");
        let expected = [of("approval.status", 25_000), of("session.end", 25_000)];
        assert_eq!(calls, expected, "{vote}: {said}");
    }
    // The question was sent and the vote was not. The plane has the session all the same, and
    // it ends (mail #60584, F2).
    let (code, said, calls) = run("terminal", "fos approval vote big --reviewer bob");
    assert_eq!(code, Some(2), "{said:.300}");
    assert!(said.contains("REQUEST_TOO_LARGE"), "{said:.300}");
    let expected = [of("approval.status", 25_000), of("session.end", 25_000)];
    assert_eq!(calls, expected, "{said:.300}");
    // Nothing was sent, so there is no session that has to end.
    let long = format!("fos approval status {} --full", "a".repeat(66_000));
    let (code, said, calls) = run("terminal", &long);
    assert_eq!(code, Some(2), "{said:.300}");
    assert!(said.contains("REQUEST_TOO_LARGE"), "{said:.300}");
    assert!(calls.is_empty(), "{calls:?}");
    drop(people);
}

#[test]
fn fos_ykkdu_point6_history_redaction_real_file() {
    use std::os::unix::fs::MetadataExt as _;

    let hist_path = PathBuf::from(format!("/tmp/fos-pt6-hist-{}.history", std::process::id()));
    let _ = std::fs::remove_file(&hist_path);

    let cases = [
        (
            "fos service check-auth svc TOK_CANARY_CHK_1",
            "TOK_CANARY_CHK_1",
            "fos service check-auth svc [REDACTED]",
        ),
        (
            "fos service check-auth svc --deadline 5s TOK_CANARY_CHK_2",
            "TOK_CANARY_CHK_2",
            "fos service check-auth svc --deadline 5s [REDACTED]",
        ),
        (
            "fos identity password-login admin PASS_CANARY_PW_1",
            "PASS_CANARY_PW_1",
            "fos identity password-login admin [REDACTED]",
        ),
        (
            "echo PASS_CANARY_PIPE_1 | fos identity password-login admin",
            "PASS_CANARY_PIPE_1",
            "echo [REDACTED] | fos identity password-login admin",
        ),
        (
            "fos secret unlock --require-approval ap1 PASS_CANARY_REQ_1",
            "PASS_CANARY_REQ_1",
            "fos secret unlock --require-approval ap1 [REDACTED]",
        ),
        (
            "fos secret unlock --deadline 5s PASS_CANARY_DL_1",
            "PASS_CANARY_DL_1",
            "fos secret unlock --deadline 5s [REDACTED]",
        ),
        (
            "fos secret add s1 --require-approval ap2 --deadline 10s VAL_CANARY_ADD_1",
            "VAL_CANARY_ADD_1",
            "fos secret add s1 --require-approval ap2 --deadline 10s [REDACTED]",
        ),
        (
            "fos secret rotate s1 --expected-version 2 --require-approval ap3 VAL_CANARY_ROT_1",
            "VAL_CANARY_ROT_1",
            "fos secret rotate s1 --expected-version 2 --require-approval ap3 [REDACTED]",
        ),
        (
            "fos crash unlock-vault --require-approval ap4 --deadline 5s VKEY_CANARY_1",
            "VKEY_CANARY_1",
            "fos crash unlock-vault --require-approval ap4 --deadline 5s [REDACTED]",
        ),
        (
            "fos crash open-harvest c1 --clearance operator --key --require-approval ap5 VKEY_CANARY_2",
            "VKEY_CANARY_2",
            "fos crash open-harvest c1 --clearance operator --key --require-approval ap5 [REDACTED]",
        ),
    ];

    for (raw, _, _) in &cases {
        let mut ed = LineEditor::new(raw);
        ed.commit_history_to_file(&hist_path, &[])
            .expect("commit redacted line to real history file");
    }

    let meta = std::fs::metadata(&hist_path).expect("history file metadata");
    assert_eq!(
        meta.mode() & 0o777,
        0o600,
        "history file must be created 0600, got {:o}",
        meta.mode() & 0o777
    );

    let on_disk = std::fs::read_to_string(&hist_path).expect("read history file");
    let lines: Vec<&str> = on_disk.lines().collect();
    assert_eq!(lines.len(), cases.len(), "history line count mismatch");
    for ((raw, canary, expected), actual) in cases.iter().zip(lines.iter()) {
        assert!(
            !on_disk.contains(canary),
            "history file on disk leaked canary `{canary}` from `{raw}`:\n{on_disk}"
        );
        assert_eq!(
            *actual, *expected,
            "redacted history line mismatch for `{raw}`"
        );
    }

    let _ = std::fs::remove_file(&hist_path);
}

#[test]
fn fos_ykkdu_table_cross_checked_against_plane_methods_table() {
    use fos_sh::completion::{DryRunSupport, FOS_COMMANDS};
    use std::collections::BTreeMap;

    let table_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../services/hosted-plane/src/methods/table.rs");
    let src = std::fs::read_to_string(&table_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", table_path.display()));

    struct PlaneContract {
        authority: String,
        dry_run: bool,
    }
    let mut contracts: BTreeMap<String, PlaneContract> = BTreeMap::new();
    for line in src.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("Contract {") {
            continue;
        }
        let extract = |key: &str| -> Option<String> {
            let needle = format!("{key}: ");
            let start = trimmed.find(&needle)? + needle.len();
            let rest = &trimmed[start..];
            if let Some(quoted) = rest.strip_prefix('"') {
                let end = quoted.find('"')?;
                Some(quoted[..end].to_string())
            } else {
                let end = rest.find([',', '}']).unwrap_or(rest.len());
                Some(rest[..end].trim().to_string())
            }
        };
        if let (Some(name), Some(authority), Some(dry_s)) =
            (extract("name"), extract("authority"), extract("dry_run"))
        {
            let dry_run = match dry_s.as_str() {
                "true" => true,
                "false" => false,
                other => panic!("unexpected dry_run `{other}` for `{name}`"),
            };
            contracts.insert(name, PlaneContract { authority, dry_run });
        }
    }
    assert!(
        contracts.len() >= 90,
        "expected >= 90 contracts parsed from {}, got {}",
        table_path.display(),
        contracts.len()
    );

    // Exhaustive map from every `FOS_COMMANDS` entry to its wire plane method (`None` for local-only).
    let wire_method_for = |sub: &str, act: Option<&str>| -> Option<&'static str> {
        match (sub, act) {
            ("situation", None) => Some("capsule.assemble"),
            ("fsck" | "sync", None)
            | ("watch", Some("register" | "poll" | "close"))
            | ("fs-lease", Some("acquire" | "release" | "list"))
            | ("zone", Some("list" | "status" | "install-elf" | "exec" | "destroy"))
            | ("mcp", Some("serve")) => None,
            ("zone", Some("create")) => Some("oci.materialize"),
            ("service", Some("list")) => Some("service.list"),
            ("service", Some("status")) => Some("service.status"),
            ("service", Some("token")) => Some("service.token"),
            ("service", Some("start")) => Some("service.start"),
            ("service", Some("stop")) => Some("service.stop"),
            ("service", Some("fault")) => Some("service.fault"),
            ("service", Some("restart")) => Some("service.restart"),
            ("service", Some("ping")) => Some("service.ping"),
            ("service", Some("check-auth")) => Some("service.check-auth"),
            ("image", Some("list")) => Some("oci.list"),
            ("image", Some("import")) => Some("oci.import"),
            ("op", Some("status")) => Some("op.reconcile"),
            ("atlas", Some("query")) => Some("workspace.atlas"),
            ("atlas", Some("rebuild")) => Some("atlas.rebuild"),
            ("budget", Some("carve")) => Some("workspace.budget.carve"),
            ("lease", Some("list")) => Some("workspace.lease.list"),
            ("lease", Some("acquire")) => Some("workspace.lease.acquire"),
            ("lease", Some("release")) => Some("workspace.lease.release"),
            ("edit-status", None) => Some("workspace.edit.status"),
            ("edit", None) => Some("workspace.edit"),
            ("undo", None) => Some("workspace.undo"),
            ("swarm", Some("start")) => Some("workspace.swarm.run"),
            ("swarm", Some("status")) => Some("workspace.swarm.status"),
            ("fork", None) => Some("workspace.fork"),
            ("fork-edit", None) => Some("workspace.fork.edit"),
            ("compare", None) => Some("workspace.compare"),
            ("promote", None) => Some("workspace.promote"),
            ("discard", None) => Some("workspace.discard"),
            ("doctor", None) => Some("plane.doctor"),
            ("confinement", None) => Some("plane.confinement"),
            ("approval", Some("challenge")) => Some("approval.challenge"),
            ("approval", Some("vote")) => Some("approval.vote"),
            ("approval", Some("list")) => Some("approval.list"),
            ("approval", Some("status")) => Some("approval.status"),
            ("session", Some("end")) => Some("session.end"),
            ("secret", Some("unlock")) => Some("secret.unlock"),
            ("secret", Some("add")) => Some("secret.add"),
            ("secret", Some("list")) => Some("secret.list"),
            ("secret", Some("issue-ref")) => Some("secret.issue-ref"),
            ("secret", Some("sign")) => Some("secret.sign"),
            ("secret", Some("rotate")) => Some("secret.rotate"),
            ("secret", Some("revoke")) => Some("secret.revoke"),
            ("secret", Some("export-raw")) => Some("secret.export-raw"),
            ("config", Some("get")) => Some("config.get"),
            ("config", Some("set")) => Some("config.commit"),
            ("config", Some("rollback")) => Some("config.rollback"),
            ("config", Some("trial-start")) => Some("config.trial.start"),
            ("config", Some("trial-eval")) => Some("config.trial.eval"),
            ("config", Some("views")) => Some("config.views"),
            ("config", Some("import-view")) => Some("config.import-view"),
            ("audit", Some("record")) => Some("audit.record"),
            ("audit", Some("checkpoint")) => Some("audit.checkpoint"),
            ("audit", Some("use-cert")) => Some("audit.cert.use"),
            ("audit", Some("non-use-cert")) => Some("audit.cert.non-use"),
            ("crash", Some("list")) => Some("crash.list"),
            ("crash", Some("view" | "show")) => Some("crash.view"),
            ("crash", Some("seal-core")) => Some("crash.seal-core"),
            ("crash", Some("harvest")) => Some("crash.harvest"),
            ("crash", Some("unlock-vault" | "lock-vault")) => Some("crash.unlock-vault"),
            ("crash", Some("open-harvest")) => Some("crash.open-harvest"),
            ("graph", Some("add-node")) => Some("graph.add-node"),
            ("graph", Some("add-edge")) => Some("graph.add-edge"),
            ("graph", Some("query")) => Some("graph.query"),
            ("identity", Some("enroll")) => Some("identity.enroll"),
            ("identity", Some("password-login")) => Some("identity.password-login"),
            ("identity", Some("may-approve")) => Some("identity.may-approve"),
            ("identity", Some("delegate")) => Some("identity.delegate"),
            ("identity", Some("revoke")) => Some("identity.revoke"),
            ("identity", Some("auth")) => Some("identity.auth"),
            ("identity", Some("bind-agent")) => Some("identity.bind-agent"),
            ("anchor", Some("as-of")) => Some("anchor.as-of"),
            ("anchor", Some("capture")) => Some("anchor.capture"),
            ("anchor", Some("verify")) => Some("anchor.verify"),
            ("anchor", Some("export-verify")) => Some("anchor.export-verify"),
            ("exposure", Some("status")) => Some("exposure.status"),
            ("exposure", Some("grant")) => Some("exposure.grant"),
            ("exposure", Some("reserve")) => Some("exposure.reserve"),
            ("exposure", Some("cancel")) => Some("exposure.cancel"),
            ("exposure", Some("reconcile")) => Some("exposure.reconcile"),
            ("capsule", None) => Some("capsule.assemble"),
            ("mail", Some("send")) => Some("mail.send"),
            ("mail", Some("inbox")) => Some("mail.inbox"),
            ("mail", Some("events")) => Some("mail.events"),
            ("mail", Some("reply")) => Some("mail.reply"),
            ("mail", Some("ack")) => Some("mail.ack"),
            ("mail", Some("mark-read")) => Some("mail.mark_read"),
            other => panic!("unmapped FOS_COMMANDS entry: {other:?}"),
        }
    };

    let mut dry_supported = 0usize;
    let mut approval_supported = 0usize;
    for spec in FOS_COMMANDS {
        if spec.supports_dry_run() {
            dry_supported += 1;
        }
        if spec.supports_approval {
            approval_supported += 1;
        }
        let name = spec.display_name();
        let Some(wire) = wire_method_for(spec.sub, spec.action) else {
            assert!(
                !spec.supports_approval && !spec.supports_dry_run(),
                "local command `{name}` must not advertise plane approval or dry-run"
            );
            continue;
        };
        let Some(contract) = contracts.get(wire) else {
            // `exposure.grant` lives on `main` (not yet merged into `up6`'s `table.rs`).
            assert_eq!(
                wire, "exposure.grant",
                "command `{name}` mapped to `{wire}` which is missing from methods/table.rs"
            );
            assert!(spec.supports_approval);
            assert_eq!(spec.dry_run, DryRunSupport::EffectPreview);
            continue;
        };
        let asks = matches!(
            contract.authority.as_str(),
            "Authority::Always" | "Authority::Others"
        );
        let previews_itself = matches!(wire, "atlas.rebuild" | "workspace.edit");

        let expected_approval = match (spec.sub, spec.action) {
            // Locking the crash vault never needs approval (`bus.rs:4966`).
            ("crash", Some("lock-vault")) => false,
            _ => asks,
        };
        assert_eq!(
            spec.supports_approval, expected_approval,
            "`{name}` (wire `{wire}`, authority `{}`) supports_approval mismatch",
            contract.authority
        );

        let expected_dry = match (spec.sub, spec.action) {
            // Main's `methods/table.rs` marks `service.token` and `crash.open-harvest` R0 with `dry_run: false`.
            ("service", Some("token")) | ("crash", Some("open-harvest")) => DryRunSupport::None,
            // `fos situation` runs 8 read-only queries (`capsule.assemble` has `dry_run: false`).
            ("situation", None) => DryRunSupport::None,
            _ if previews_itself => DryRunSupport::SelfPreview,
            _ if contract.dry_run && asks => DryRunSupport::EffectPreview,
            _ => DryRunSupport::None,
        };
        assert_eq!(
            spec.dry_run, expected_dry,
            "`{name}` (wire `{wire}`, authority `{}`, table dry_run={}) dry_run mismatch",
            contract.authority, contract.dry_run
        );
    }

    assert_eq!(FOS_COMMANDS.len(), 104);
    assert_eq!(dry_supported, 23);
    assert_eq!(approval_supported, 26);
}

#[test]
fn fos_ykkdu_review_option_positions_and_situation_edge_cases() {
    use fos_sh::completion::{FOS_COMMANDS, FosOptKind};
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    let h = format!("blake3:{}", "ab".repeat(32));
    let sha = "cd".repeat(32);

    // Part A: Table-driven option placement (before, between, after positionals) across EVERY
    // command in `FOS_COMMANDS` that takes both options and positional arguments.
    let recorded: Arc<Mutex<Vec<(String, String, JsonVal)>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_bg = Arc::clone(&recorded);
    let h_bg = h.clone();
    let server = MockPlaneServer::start("opt-positions", move |req_id, method, req| {
        let principal = req
            .get("principal")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let args = req.get("args").cloned().unwrap_or(JsonVal::Null);
        rec_bg
            .lock()
            .unwrap()
            .push((principal.clone(), method.to_string(), args.clone()));
        let data = match method {
            "oci.import" => JsonVal::obj(vec![
                ("layer_count", JsonVal::Int(1)),
                ("entry_count", JsonVal::Int(2)),
                ("file_count", JsonVal::Int(1)),
                ("dir_count", JsonVal::Int(1)),
                ("elf_entries", JsonVal::Arr(vec![])),
                ("digest", JsonVal::s(&h_bg)),
            ]),
            "oci.materialize" => JsonVal::obj(vec![
                ("zone_root", JsonVal::s("/tmp")),
                ("tree_digest", JsonVal::s(&h_bg)),
            ]),
            "workspace.budget.carve" => JsonVal::obj(vec![
                ("agent", JsonVal::s("alice")),
                (
                    "child_budget",
                    JsonVal::obj(vec![
                        ("total_grant", JsonVal::Int(10)),
                        ("cleanup_reserve", JsonVal::Int(2)),
                        ("final_turn_reserve", JsonVal::Int(1)),
                    ]),
                ),
                ("root_available_after", JsonVal::Int(90)),
                ("witness_seq", JsonVal::Int(4)),
            ]),
            "workspace.lease.acquire" => JsonVal::obj(vec![("fence_token", JsonVal::Int(1))]),
            "workspace.edit.status" => JsonVal::obj(vec![
                ("op_id", JsonVal::s("op-ed-1")),
                ("agent", JsonVal::s(&principal)),
                ("path", JsonVal::s("a.txt")),
                ("cost", JsonVal::Int(1)),
                ("charged", JsonVal::Int(0)),
                ("replayed", JsonVal::Bool(true)),
                ("budget_available_after", JsonVal::Int(99)),
                ("witness_seq", JsonVal::Int(5)),
            ]),
            "workspace.edit" => {
                let req_path = args
                    .get("path")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("a.txt");
                let req_cost = args.get("cost").and_then(JsonVal::as_i64).unwrap_or(1);
                JsonVal::obj(vec![
                    ("op_id", JsonVal::s("op-ed-2")),
                    ("agent", JsonVal::s(&principal)),
                    ("path", JsonVal::s(req_path)),
                    ("cost", JsonVal::Int(req_cost)),
                    ("charged", JsonVal::Int(req_cost)),
                    ("replayed", JsonVal::Bool(false)),
                    ("budget_available_after", JsonVal::Int(90)),
                    ("witness_seq", JsonVal::Int(6)),
                ])
            }
            "workspace.fork" => JsonVal::obj(vec![
                ("branch", JsonVal::s("b1")),
                ("status", JsonVal::s("open")),
                ("witness_seq", JsonVal::Int(6)),
            ]),
            "workspace.fork.edit" => JsonVal::obj(vec![
                ("branch", JsonVal::s("b1")),
                ("agent", JsonVal::s("alice")),
                ("path", JsonVal::s("a.txt")),
                ("witness_seq", JsonVal::Int(7)),
            ]),
            "workspace.promote" => JsonVal::obj(vec![
                ("branch", JsonVal::s("b1")),
                ("status", JsonVal::s("promoted")),
                ("witness_seq", JsonVal::Int(8)),
            ]),
            "workspace.discard" => JsonVal::obj(vec![
                ("branch", JsonVal::s("b1")),
                ("status", JsonVal::s("discarded")),
                ("witness_seq", JsonVal::Int(9)),
            ]),
            "approval.challenge" => JsonVal::obj(vec![("canonical_digest", JsonVal::s(&h_bg))]),
            "secret.add" => JsonVal::obj(vec![("version", JsonVal::Int(1))]),
            "secret.issue-ref" => JsonVal::obj(vec![
                ("ref_id", JsonVal::s("r1")),
                ("remaining_uses", JsonVal::Int(5)),
            ]),
            "secret.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(1)),
                (
                    "secrets",
                    JsonVal::Arr(vec![JsonVal::obj(vec![
                        ("secret_id", JsonVal::s("s1")),
                        ("version", JsonVal::Int(1)),
                        ("revoked", JsonVal::Bool(false)),
                        ("fingerprint_prefix", JsonVal::s("fp1")),
                    ])]),
                ),
            ]),
            "secret.rotate" => JsonVal::obj(vec![
                ("version", JsonVal::Int(2)),
                ("rotated", JsonVal::Bool(true)),
            ]),
            "secret.revoke" => JsonVal::obj(vec![
                ("secret_id", JsonVal::s("s1")),
                ("revoked", JsonVal::Bool(true)),
            ]),
            "secret.export-raw" => JsonVal::obj(vec![]),
            "config.commit" => JsonVal::obj(vec![
                ("revision", JsonVal::Int(2)),
                ("new_head", JsonVal::s(&h_bg)),
            ]),
            "config.rollback" => JsonVal::obj(vec![
                ("revision", JsonVal::Int(3)),
                ("restored_from", JsonVal::Int(1)),
                ("new_head", JsonVal::s(&h_bg)),
            ]),
            "config.trial.start" => JsonVal::obj(vec![
                ("trial_revision", JsonVal::Int(4)),
                ("deadline_ms", JsonVal::Int(1_700_000_060_000)),
            ]),
            "audit.record" => JsonVal::obj(vec![
                ("seq", JsonVal::Int(1)),
                ("merkle_root", JsonVal::s(&h_bg)),
            ]),
            "audit.cert.use" => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Verified")),
                ("receipt_count", JsonVal::Int(1)),
                ("reason", JsonVal::Null),
                (
                    "covers",
                    JsonVal::obj(vec![
                        ("reads", JsonVal::Bool(false)),
                        ("network_sends", JsonVal::Bool(true)),
                        ("changes_past_this_server", JsonVal::Bool(false)),
                        (
                            "changes_through_this_server_under",
                            JsonVal::Arr(vec![JsonVal::s("/workspace")]),
                        ),
                    ]),
                ),
            ]),
            "crash.view" => JsonVal::obj(vec![
                ("component", JsonVal::s("worker")),
                ("trap_or_signal", JsonVal::s("SIGABRT")),
                ("backtrace_state", JsonVal::s("withheld")),
            ]),
            "crash.open-harvest" => JsonVal::obj(vec![
                ("component", JsonVal::s("worker")),
                ("trap_or_signal", JsonVal::s("SIGABRT")),
            ]),
            "crash.unlock-vault" => {
                if args.get("dry_run") == Some(&JsonVal::Bool(true)) {
                    JsonVal::obj(vec![
                        ("dry_run", JsonVal::Bool(true)),
                        (
                            "effect",
                            JsonVal::obj(vec![
                                ("method", JsonVal::s("crash.unlock-vault")),
                                ("target", JsonVal::s("vault")),
                            ]),
                        ),
                        ("needs_approval", JsonVal::Bool(false)),
                    ])
                } else {
                    JsonVal::obj(vec![
                        ("vault_unlocked", JsonVal::Bool(false)),
                        ("external_egress_bytes", JsonVal::Int(0)),
                    ])
                }
            }
            "graph.add-node" => JsonVal::obj(vec![("cut_generation", JsonVal::Int(1))]),
            "graph.query" => JsonVal::obj(vec![
                ("reachable_nodes", JsonVal::Arr(vec![])),
                ("reachable_edges", JsonVal::Arr(vec![])),
                ("fuel_units", JsonVal::Int(1)),
                ("reference_equivalent", JsonVal::Bool(true)),
                ("digest", JsonVal::s(&h_bg)),
            ]),
            "identity.enroll" => JsonVal::obj(vec![("auth_epoch", JsonVal::Int(1))]),
            "identity.revoke" => JsonVal::obj(vec![
                ("revoked", JsonVal::Bool(true)),
                ("auth_epoch", JsonVal::Int(2)),
            ]),
            "identity.auth" => JsonVal::obj(vec![
                ("session_id", JsonVal::s("s1")),
                ("auth_epoch", JsonVal::Int(2)),
            ]),
            "identity.bind-agent" => JsonVal::obj(vec![("session_id", JsonVal::s("s2"))]),
            "anchor.as-of" => JsonVal::obj(vec![
                ("outcome", JsonVal::s("Verified")),
                ("cut_seq", JsonVal::Int(1)),
                ("table", JsonVal::s("atlas")),
                ("cut_hash", JsonVal::s(&h_bg)),
                ("result_hash", JsonVal::s(&h_bg)),
            ]),
            "anchor.capture" => JsonVal::obj(vec![
                ("cut_seq", JsonVal::Int(1)),
                ("anchor_digest", JsonVal::s(&h_bg)),
            ]),
            "exposure.grant" => JsonVal::obj(vec![
                ("amount", JsonVal::Int(50)),
                ("total_grant", JsonVal::Int(550)),
                ("available", JsonVal::Int(550)),
                ("conserved", JsonVal::Bool(true)),
                ("live_capture_seq", JsonVal::Int(10)),
            ]),
            "exposure.reconcile" => JsonVal::obj(vec![
                ("actual_spent", JsonVal::Int(5)),
                ("refunded", JsonVal::Int(5)),
                ("available", JsonVal::Int(95)),
            ]),
            "mail.send" => JsonVal::obj(vec![
                ("message_id", JsonVal::s("msg_1")),
                ("sender", JsonVal::s(&principal)),
                ("recipient", JsonVal::s("bob")),
                ("idempotency_key", JsonVal::s("k-pos-1")),
                ("body_digest", JsonVal::s(&h_bg)),
                ("acked", JsonVal::Bool(true)),
                ("delivered_count", JsonVal::wide(1)),
                ("replayed", JsonVal::Bool(false)),
            ]),
            "mail.reply" => JsonVal::obj(vec![
                ("message_id", JsonVal::s("msg_2")),
                ("reply_to", JsonVal::s("msg_1")),
                ("sender", JsonVal::s(&principal)),
                ("recipient", JsonVal::s("alice")),
                ("idempotency_key", JsonVal::s("k-pos-1")),
                ("body_digest", JsonVal::s(&h_bg)),
                ("delivered_count", JsonVal::wide(1)),
                ("replayed", JsonVal::Bool(false)),
                ("acked", JsonVal::Bool(true)),
            ]),
            "mail.ack" => JsonVal::obj(vec![
                ("message_id", JsonVal::s("msg_1")),
                ("event_seq", JsonVal::wide(1)),
                ("acked_cursor", JsonVal::wide(1)),
                ("already_acked", JsonVal::Bool(false)),
            ]),
            "mail.mark_read" => JsonVal::obj(vec![
                ("message_id", JsonVal::s("msg_1")),
                ("event_seq", JsonVal::wide(1)),
                ("read", JsonVal::Bool(true)),
                ("already_read", JsonVal::Bool(false)),
                ("acked_cursor", JsonVal::wide(0)),
            ]),
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(req_id, data)
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    struct PosOptCase {
        sub: &'static str,
        action: Option<&'static str>,
        stdin_prefix: &'static str,
        positionals: Vec<String>,
        required_opts: Vec<String>,
        expected_exit: i32,
    }
    let layer_spec = format!("/tmp/layer.tar@{sha}");
    let plane_cases = vec![
        PosOptCase {
            sub: "image",
            action: Some("import"),
            stdin_prefix: "",
            positionals: vec!["img1".into(), layer_spec],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "budget",
            action: Some("carve"),
            stdin_prefix: "",
            positionals: vec!["alice".into(), "10".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "lease",
            action: Some("acquire"),
            stdin_prefix: "",
            positionals: vec!["alice".into(), "a.txt".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "edit-status",
            action: None,
            stdin_prefix: "",
            positionals: vec!["alice".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "edit",
            action: None,
            stdin_prefix: "",
            positionals: vec!["alice".into(), "a.txt".into(), "hello".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "fork",
            action: None,
            stdin_prefix: "",
            positionals: vec!["b1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "fork-edit",
            action: None,
            stdin_prefix: "",
            positionals: vec!["b1".into(), "alice".into(), "a.txt".into(), "hello".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "promote",
            action: None,
            stdin_prefix: "",
            positionals: vec!["b1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "discard",
            action: None,
            stdin_prefix: "",
            positionals: vec!["b1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "approval",
            action: Some("challenge"),
            stdin_prefix: "",
            positionals: vec![
                "op1".into(),
                "workspace.promote".into(),
                "'{}'".into(),
                "undo".into(),
                "nonce1".into(),
            ],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "secret",
            action: Some("add"),
            stdin_prefix: "echo sec1 | ",
            positionals: vec!["s1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "secret",
            action: Some("issue-ref"),
            stdin_prefix: "",
            positionals: vec![
                "r1".into(),
                "cli1".into(),
                "s1".into(),
                "api.example".into(),
            ],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "secret",
            action: Some("rotate"),
            stdin_prefix: "echo sec2 | ",
            positionals: vec!["s1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "secret",
            action: Some("revoke"),
            stdin_prefix: "",
            positionals: vec!["s1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "secret",
            action: Some("export-raw"),
            stdin_prefix: "",
            positionals: vec!["s1".into()],
            required_opts: vec![],
            expected_exit: 14,
        },
        PosOptCase {
            sub: "config",
            action: Some("set"),
            stdin_prefix: "",
            positionals: vec!["net.dns".into(), "1.1.1.1".into()],
            required_opts: vec!["--expected-head".into(), h.clone()],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "config",
            action: Some("rollback"),
            stdin_prefix: "",
            positionals: vec!["1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "config",
            action: Some("trial-start"),
            stdin_prefix: "",
            positionals: vec!["t1".into(), "net.dns".into(), "9.9.9.9".into()],
            required_opts: vec!["--expected-head".into(), h.clone()],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "audit",
            action: Some("record"),
            stdin_prefix: "",
            positionals: vec!["alice".into(), "read".into(), "h1".into(), "/sub".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "audit",
            action: Some("use-cert"),
            stdin_prefix: "",
            positionals: vec!["alice".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "crash",
            action: Some("view"),
            stdin_prefix: "",
            positionals: vec!["c1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "crash",
            action: Some("show"),
            stdin_prefix: "",
            positionals: vec!["c1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "crash",
            action: Some("open-harvest"),
            stdin_prefix: "echo vkey | ",
            positionals: vec!["c1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "graph",
            action: Some("query"),
            stdin_prefix: "",
            positionals: vec!["n1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "identity",
            action: Some("enroll"),
            stdin_prefix: "",
            positionals: vec!["e1".into(), "l:f1".into(), "a:f2".into(), "r:f3".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "identity",
            action: Some("revoke"),
            stdin_prefix: "",
            positionals: vec!["k2".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "identity",
            action: Some("auth"),
            stdin_prefix: "",
            positionals: vec!["k1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "identity",
            action: Some("bind-agent"),
            stdin_prefix: "",
            positionals: vec!["k2".into(), h.clone(), "m1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "anchor",
            action: Some("as-of"),
            stdin_prefix: "",
            positionals: vec!["1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "anchor",
            action: Some("capture"),
            stdin_prefix: "",
            positionals: vec!["a1".into(), "1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "exposure",
            action: Some("grant"),
            stdin_prefix: "",
            positionals: vec!["50".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "exposure",
            action: Some("reconcile"),
            stdin_prefix: "",
            positionals: vec!["r1".into()],
            required_opts: vec![],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "mail",
            action: Some("send"),
            stdin_prefix: "echo hi | ",
            positionals: vec!["bob".into(), "subj".into()],
            required_opts: vec!["--idem".into(), "k-pos-1".into()],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "mail",
            action: Some("reply"),
            stdin_prefix: "echo hi | ",
            positionals: vec!["msg_1".into()],
            required_opts: vec!["--idem".into(), "k-pos-1".into()],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "mail",
            action: Some("ack"),
            stdin_prefix: "",
            positionals: vec!["msg_1".into()],
            required_opts: vec!["--idem".into(), "k-pos-1".into()],
            expected_exit: 0,
        },
        PosOptCase {
            sub: "mail",
            action: Some("mark-read"),
            stdin_prefix: "",
            positionals: vec!["msg_1".into()],
            required_opts: vec!["--idem".into(), "k-pos-1".into()],
            expected_exit: 0,
        },
    ];

    let sample_opt_val = |opt_name: &str| -> String {
        match opt_name {
            "--domain" => "prod".into(),
            "--cleanup" | "--final" | "--cost" | "--uses" | "--expected-version" | "--epoch"
            | "--actual" => "3".into(),
            "--ttl" | "--window-ms" => "5000".into(),
            "--reason" => "maint".into(),
            "--idem" => "k-pos-1".into(),
            "--actor" => "bob".into(),
            "--body" => "hello-mail".into(),
            "--subject" => "re-subj".into(),
            "--expected-head" => h.clone(),
            "--from" => "root".into(),
            "--sink" | "--allow-sink" => "https://sink.example".into(),
            "--clearance" => "operator".into(),
            "--scope" => "public".into(),
            "--host" => "h-1".into(),
            "--challenge" => "ch-1".into(),
            "--transport" => "remote".into(),
            "--broker-model" => "m-broker".into(),
            "--local-sha256" => sha.clone(),
            "--table" => "witness".into(),
            other => panic!("no sample value for option `{other}`"),
        }
    };

    // Exhaustively check that every plane-backed command in `FOS_COMMANDS` with options & positionals
    // (except `approval vote`, `approval status`, `zone create`, which are checked directly below)
    // is in `plane_cases`.
    let covered: BTreeSet<(&str, Option<&str>)> =
        plane_cases.iter().map(|c| (c.sub, c.action)).collect();
    for spec in FOS_COMMANDS {
        if spec.uses_plane
            && !spec.options.is_empty()
            && spec.pos.min >= 1
            && !matches!(
                (spec.sub, spec.action),
                ("approval", Some("vote" | "status")) | ("zone", Some("create"))
            )
        {
            assert!(
                covered.contains(&(spec.sub, spec.action)),
                "plane command `{}` has options & positionals but is missing from option-position table",
                spec.display_name()
            );
        }
    }

    let mut pairs_checked = 0usize;
    for case in &plane_cases {
        let spec = FOS_COMMANDS
            .iter()
            .find(|c| c.sub == case.sub && c.action == case.action)
            .expect("spec in FOS_COMMANDS");
        let head = spec.display_name();
        for opt in spec.options {
            let opt_tokens: Vec<String> = match opt.kind {
                FosOptKind::Flag => vec![opt.name.to_string()],
                FosOptKind::Value => vec![opt.name.to_string(), sample_opt_val(opt.name)],
            };
            // Avoid duplicating an option already supplied in `required_opts` (e.g. `--expected-head`).
            let extra_req: Vec<String> =
                if case.required_opts.first().map(String::as_str) == Some(opt.name) {
                    vec![]
                } else {
                    case.required_opts.clone()
                };
            let run_at = |sh: &mut ShellState,
                          insert_at: usize|
             -> Vec<(String, String, JsonVal)> {
                let mut words: Vec<String> = Vec::new();
                for (idx, p) in case.positionals.iter().enumerate() {
                    if idx == insert_at {
                        words.extend(opt_tokens.iter().cloned());
                    }
                    words.push(p.clone());
                }
                if insert_at == case.positionals.len() {
                    words.extend(opt_tokens.iter().cloned());
                }
                words.extend(extra_req.iter().cloned());
                let line = format!("{}{head} {}", case.stdin_prefix, words.join(" "));
                recorded.lock().unwrap().clear();
                let res = sh.eval_script(&line).expect("eval option placement");
                assert_eq!(
                    res.exit_code, case.expected_exit,
                    "[{head} {} at pos {insert_at}] `{line}` exit={} (expected {}) out={:?} err={:?}",
                    opt.name, res.exit_code, case.expected_exit, res.stdout, res.stderr
                );
                let sent = recorded.lock().unwrap().clone();
                assert!(
                    !sent.is_empty(),
                    "[{head} {} at pos {insert_at}] `{line}` sent 0 requests",
                    opt.name
                );
                sent
            };

            let after = run_at(&mut sh, case.positionals.len());
            let before = run_at(&mut sh, 0);
            assert_eq!(
                before, after,
                "[{head} {}] option BEFORE positionals produced different wire request than AFTER",
                opt.name
            );
            for mid in 1..case.positionals.len() {
                let between = run_at(&mut sh, mid);
                assert_eq!(
                    between, after,
                    "[{head} {}] option BETWEEN positionals (at {mid}) produced different wire request than AFTER",
                    opt.name
                );
            }
            pairs_checked += 1;
        }
    }
    assert!(
        pairs_checked >= 45,
        "expected >= 45 (command, option) pairs checked, got {pairs_checked}"
    );

    // Local & terminal command option placements: `zone create`, `zone exec`, `approval vote`.
    let mut zlocal = ShellState::new();
    assert_eq!(
        zlocal
            .eval_script("fos zone create --ro z-before")
            .expect("zone create --ro before")
            .exit_code,
        0
    );
    let st_z = zlocal
        .eval_script("fos zone status z-before")
        .expect("zone status");
    assert!(
        st_z.stdout.contains("rights=ro"),
        "stdout={:?}",
        st_z.stdout
    );
    let ze_before = zlocal
        .eval_script("fos zone exec --builtin z-before -- echo ok-exec")
        .expect("zone exec --builtin before");
    let ze_after = zlocal
        .eval_script("fos zone exec z-before --builtin -- echo ok-exec")
        .expect("zone exec --builtin after");
    assert_eq!(ze_before.exit_code, 0, "err={:?}", ze_before.stderr);
    assert_eq!(ze_before.stdout, ze_after.stdout);

    let mut off = ShellState::new();
    let av_before = off
        .eval_script("fos approval vote --reviewer bob op1 --json")
        .expect("approval vote --reviewer before");
    let av_after = off
        .eval_script("fos approval vote op1 --reviewer bob --json")
        .expect("approval vote --reviewer after");
    assert_eq!(av_before.exit_code, 7);
    assert_eq!(av_before.exit_code, av_after.exit_code);
    assert_eq!(av_before.stdout, av_after.stdout);
    let as_before = off
        .eval_script("fos approval status --full op1 --json")
        .expect("approval status --full before");
    let as_after = off
        .eval_script("fos approval status op1 --full --json")
        .expect("approval status --full after");
    assert_eq!(as_before.exit_code, 7);
    assert_eq!(as_before.exit_code, as_after.exit_code);
    assert_eq!(as_before.stdout, as_after.stdout);

    // Part B: Direct regressions for Findings 1.1, 1.3, 2.2, 2.3, 3.1, 3.2, 3.3, 3.4, 3.5.
    // 1.1 & 1.3:
    recorded.lock().unwrap().clear();
    for bad in [
        "fos service token svc --dry-run",
        "fos crash open-harvest c1 --dry-run",
        "fos crash lock-vault --require-approval ap1",
    ] {
        let r = sh.eval_script(bad).expect("refused flag");
        assert_eq!(r.exit_code, 2, "`{bad}` must exit 2: err={:?}", r.stderr);
    }
    assert!(recorded.lock().unwrap().is_empty());
    let lv_dr = sh
        .eval_script("fos crash lock-vault --dry-run")
        .expect("lock-vault --dry-run");
    assert_eq!(lv_dr.exit_code, 0, "err={:?}", lv_dr.stderr);

    // 2.2: `fos zone create` refuses `--deadline` without `--image`, accepts it with `--image`.
    let z_dl_bad = sh
        .eval_script("fos zone create z-dl-noimg --deadline 5s")
        .expect("zone create --deadline without --image");
    assert_eq!(z_dl_bad.exit_code, 2, "err={:?}", z_dl_bad.stderr);
    assert!(z_dl_bad.stderr.contains("--deadline") && z_dl_bad.stderr.contains("--image"));
    assert_eq!(
        sh.eval_script("fos zone status z-dl-noimg")
            .expect("status")
            .exit_code,
        3
    );
    let z_dl_ok = sh
        .eval_script("fos zone create z-dl-img --image img:1 --deadline 5s")
        .expect("zone create --deadline with --image");
    assert_eq!(z_dl_ok.exit_code, 0, "err={:?}", z_dl_ok.stderr);

    // 2.3 & 3.4: conflicting / alias groups refused in `validate_fos_command` with JSON envelope.
    for conflict in [
        "fos config trial-eval --confirm --withhold --json",
        "fos watch register /a --recursive -r --json",
        "fos watch poll 1 --max 5 --max-events 10 --json",
    ] {
        let r = sh.eval_script(conflict).expect("conflict");
        assert_eq!(
            r.exit_code, 2,
            "`{conflict}` must exit 2: out={:?}",
            r.stdout
        );
        let env = parse_json(r.stdout.trim()).expect("parse conflict JSON envelope");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some("INVALID_ARGUMENT")
        );
    }

    // 3.1: `--reason=--json --json` keeps `--json` as value AND enables JSON output.
    recorded.lock().unwrap().clear();
    let r_jj = sh
        .eval_script("fos lease acquire alice a.txt --reason=--json --json")
        .expect("--reason=--json --json");
    assert_eq!(r_jj.exit_code, 0, "err={:?}", r_jj.stderr);
    assert!(parse_json(r_jj.stdout.trim()).is_ok());
    assert_eq!(
        recorded.lock().unwrap()[0].2.get("reason"),
        Some(&JsonVal::s("--json"))
    );

    // 3.2: negative numbers in numeric positional slots work WITHOUT `--`, and `-5` on u64 fails as bad integer.
    recorded.lock().unwrap().clear();
    let neg_cfg = sh
        .eval_script(&format!("fos config set net.x -1 --expected-head {h}"))
        .expect("config set -1 without --");
    assert_eq!(neg_cfg.exit_code, 0, "err={:?}", neg_cfg.stderr);
    let neg_tr = sh
        .eval_script(&format!(
            "fos config trial-start t1 net.x -1 --expected-head {h}"
        ))
        .expect("trial-start -1 without --");
    assert_eq!(neg_tr.exit_code, 0, "err={:?}", neg_tr.stderr);
    let neg_gn = sh
        .eval_script("fos graph add-node n1 public -1")
        .expect("graph add-node -1 without --");
    assert_eq!(neg_gn.exit_code, 0, "err={:?}", neg_gn.stderr);
    let neg_calls = recorded.lock().unwrap().clone();
    assert_eq!(
        neg_calls[0].2.get("changes").and_then(|c| c.get("net.x")),
        Some(&JsonVal::s("-1"))
    );
    assert_eq!(
        neg_calls[1].2.get("changes").and_then(|c| c.get("net.x")),
        Some(&JsonVal::s("-1"))
    );
    assert_eq!(neg_calls[2].2.get("label"), Some(&JsonVal::s("-1")));

    let neg_grant = sh
        .eval_script("fos exposure grant -5")
        .expect("exposure grant -5");
    assert_eq!(neg_grant.exit_code, 2);
    assert!(
        neg_grant.stderr.contains("amount must be integer")
            && !neg_grant.stderr.contains("unknown option"),
        "exposure grant -5 must reject as integer, not unknown option: {:?}",
        neg_grant.stderr
    );

    // 3.3 & 3.5: `--idem=--dry-run` is a literal key; `--idem=` says missing value; `--idem=k` works.
    // A key forgotten before `--dry-run` must not turn the preview into a change (exit 2, nothing sent).
    recorded.lock().unwrap().clear();
    for forgot in [
        "fos edit alice a.txt body --idem --dry-run",
        "fos edit-status alice --idem --dry-run",
        "fos edit alice a.txt body --idem --json",
        "fos lease acquire alice a.txt --reason --json k",
    ] {
        let refused = sh.eval_script(forgot).expect("forgotten value");
        assert_eq!(
            refused.exit_code, 2,
            "`{forgot}`: out={:?} err={:?}",
            refused.stdout, refused.stderr
        );
    }
    assert!(
        recorded.lock().unwrap().is_empty(),
        "a refused command was sent"
    );
    let id_dr = sh
        .eval_script("fos edit alice a.txt body --idem=--dry-run")
        .expect("edit --idem=--dry-run");
    assert_eq!(id_dr.exit_code, 0, "err={:?}", id_dr.stderr);
    let ids_dr = sh
        .eval_script("fos edit-status alice --idem=--dry-run")
        .expect("edit-status --idem=--dry-run");
    assert_eq!(ids_dr.exit_code, 0, "err={:?}", ids_dr.stderr);
    let id_eq = sh
        .eval_script("fos edit alice a.txt body --idem=k-eq-1")
        .expect("edit --idem=k-eq-1");
    assert_eq!(id_eq.exit_code, 0, "err={:?}", id_eq.stderr);
    let id_calls = recorded.lock().unwrap().clone();
    assert_eq!(
        id_calls[0].2.get("idempotency_key"),
        Some(&JsonVal::s("--dry-run"))
    );
    assert_eq!(id_calls[0].2.get("dry_run"), None);
    assert_eq!(
        id_calls[1].2.get("idempotency_key"),
        Some(&JsonVal::s("--dry-run"))
    );
    assert_eq!(
        id_calls[2].2.get("idempotency_key"),
        Some(&JsonVal::s("k-eq-1"))
    );
    let id_empty = sh
        .eval_script("fos edit alice a.txt body --idem=")
        .expect("edit --idem=");
    assert_eq!(id_empty.exit_code, 2);
    assert!(
        id_empty.stderr.contains("requires a value") && !id_empty.stderr.contains("unknown option"),
        "--idem= must say value is missing: {:?}",
        id_empty.stderr
    );

    // Part C: Findings 1.2, 4.1, 4.2, 4.3 on `fos situation`.
    #[derive(Clone, Copy)]
    enum SitMode {
        Healthy,
        ServiceDenied,
        WorkspaceDenied,
        CapsuleReceiptFalse,
        WorkspaceMissingCut,
    }
    let sit_mode = Arc::new(Mutex::new(SitMode::Healthy));
    let sit_calls: Arc<Mutex<Vec<(String, JsonVal)>>> = Arc::new(Mutex::new(Vec::new()));
    let sit_mode_bg = Arc::clone(&sit_mode);
    let sit_calls_bg = Arc::clone(&sit_calls);
    let sit_server = MockPlaneServer::start("sit-review", move |req_id, method, req| {
        let args = req.get("args").cloned().unwrap_or(JsonVal::Null);
        sit_calls_bg
            .lock()
            .unwrap()
            .push((method.to_string(), args));
        let cur = *sit_mode_bg.lock().unwrap();
        match (cur, method) {
            (SitMode::ServiceDenied, "service.list") => {
                return mock_err_envelope(req_id, "DENIED", "denied", "service list denied");
            }
            (SitMode::WorkspaceDenied, "workspace.situation") => {
                return mock_err_envelope(req_id, "DENIED", "denied", "workspace denied");
            }
            _ => {}
        }
        let data = match method {
            "service.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(1)),
                ("revoked_total", JsonVal::Int(0)),
                (
                    "services",
                    JsonVal::Arr(vec![JsonVal::obj(vec![
                        ("name", JsonVal::s("alpha")),
                        ("state", JsonVal::s("ready")),
                        ("alive", JsonVal::Bool(true)),
                        ("pid", JsonVal::Int(11)),
                        ("region_id", JsonVal::Int(1)),
                        ("generation", JsonVal::Int(1)),
                        ("restarts", JsonVal::Int(0)),
                    ])]),
                ),
            ]),
            "workspace.situation" => {
                let mut f = vec![
                    ("witness_head_seq", JsonVal::Int(9)),
                    ("active_leases", JsonVal::Arr(vec![])),
                    ("branches", JsonVal::Arr(vec![])),
                    ("registered_agents", JsonVal::Int(2)),
                    (
                        "root_budget",
                        JsonVal::obj(vec![
                            ("available", JsonVal::Int(80)),
                            ("total_grant", JsonVal::Int(100)),
                        ]),
                    ),
                ];
                if !matches!(cur, SitMode::WorkspaceMissingCut) {
                    f.push(("atlas_cut_digest", JsonVal::s("blake3:1111111111111111")));
                }
                JsonVal::obj(f)
            }
            "crash.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(3)),
                ("harvested_count", JsonVal::Int(0)),
                ("crashes", JsonVal::Arr(vec![])),
            ]),
            "plane.doctor" => {
                if matches!(cur, SitMode::ServiceDenied) {
                    JsonVal::obj(vec![
                        ("overall_status", JsonVal::s("failed")),
                        ("services_ready", JsonVal::Int(1)),
                        ("services_total", JsonVal::Int(1)),
                        ("observed_reads", JsonVal::Int(1)),
                        ("observed_writes", JsonVal::Int(0)),
                        ("tree_unchanged", JsonVal::Bool(true)),
                        ("logs", logs_in_order()),
                        (
                            "findings",
                            JsonVal::Arr(vec![JsonVal::obj(vec![
                                ("check_id", JsonVal::s("chk-1")),
                                ("invariant", JsonVal::s("FOS-INV-01")),
                                ("severity", JsonVal::s("error")),
                                ("status", JsonVal::s("failed")),
                                ("detail", JsonVal::s("broken")),
                                ("missing_prerequisites", JsonVal::Arr(vec![])),
                            ])]),
                        ),
                    ])
                } else {
                    JsonVal::obj(vec![
                        ("overall_status", JsonVal::s("passed")),
                        ("services_ready", JsonVal::Int(1)),
                        ("services_total", JsonVal::Int(1)),
                        ("observed_reads", JsonVal::Int(1)),
                        ("observed_writes", JsonVal::Int(0)),
                        ("tree_unchanged", JsonVal::Bool(true)),
                        ("logs", logs_in_order()),
                        ("findings", JsonVal::Arr(vec![])),
                    ])
                }
            }
            "plane.confinement" => JsonVal::obj(vec![
                ("os", JsonVal::s("linux")),
                ("achieved_level", JsonVal::s("COOPERATIVE_GATE")),
                ("broker_active", JsonVal::Bool(true)),
                ("kernel_fencing", JsonVal::Bool(false)),
            ]),
            "exposure.status" => JsonVal::obj(vec![
                ("available", JsonVal::Int(420)),
                ("spent", JsonVal::Int(30)),
                ("unsettled_exposure_total", JsonVal::Int(5)),
            ]),
            "capsule.assemble" => JsonVal::obj(vec![
                ("witness_seq", JsonVal::Int(9)),
                ("live_capture_seq", JsonVal::Int(9)),
                (
                    "receipt_verified",
                    JsonVal::Bool(!matches!(cur, SitMode::CapsuleReceiptFalse)),
                ),
                ("fields", JsonVal::obj(vec![])),
            ]),
            "approval.list" => JsonVal::obj(vec![
                ("waiting_for_decision", JsonVal::Int(0)),
                ("ready_to_use", JsonVal::Int(0)),
                ("total", JsonVal::Int(0)),
                ("truncated", JsonVal::Bool(false)),
                ("others_count", JsonVal::Int(0)),
                ("entries", JsonVal::Arr(vec![])),
            ]),
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(req_id, data)
    });

    let mut sit_sh = ShellState::new();
    sit_sh.set_nerve_socket(sit_server.sock.clone());

    // 1.2: `--require-approval ap-sit-1` goes ONLY to `capsule.assemble`.
    *sit_mode.lock().unwrap() = SitMode::Healthy;
    sit_calls.lock().unwrap().clear();
    let r_ap = sit_sh
        .eval_script("fos situation --clearance internal --require-approval ap-sit-1 --json")
        .expect("situation with approval");
    assert_eq!(
        r_ap.exit_code, 0,
        "out={:?} err={:?}",
        r_ap.stdout, r_ap.stderr
    );
    let sc = sit_calls.lock().unwrap().clone();
    assert_eq!(sc.len(), 8);
    for (m, a) in &sc {
        if m == "capsule.assemble" {
            assert_eq!(a.get("clearance"), Some(&JsonVal::s("internal")));
            assert_eq!(a.get("approval_op_id"), Some(&JsonVal::s("ap-sit-1")));
        } else {
            assert_eq!(
                a.get("approval_op_id"),
                None,
                "`{m}` must NOT receive approval_op_id from fos situation"
            );
        }
    }

    // 4.1: Text mode preserves answered `crashes`/`doctor` when `service.list` fails,
    //      and preserves answered `exposure` when `workspace.situation` fails.
    *sit_mode.lock().unwrap() = SitMode::ServiceDenied;
    let r_41a = sit_sh.eval_script("fos situation").expect("sit 4.1a");
    assert_eq!(r_41a.exit_code, 10);
    assert!(
        r_41a.stdout.contains("service.list:")
            && r_41a.stdout.contains("degraded_services=unknown")
            && r_41a.stdout.contains("crashes=3")
            && r_41a.stdout.contains("doctor=failed")
            && r_41a.stdout.contains("chk-1:failed(FOS-INV-01)"),
        "text mode must show answered crashes/doctor even when service.list failed:\n{}",
        r_41a.stdout
    );
    *sit_mode.lock().unwrap() = SitMode::WorkspaceDenied;
    let r_41b = sit_sh.eval_script("fos situation").expect("sit 4.1b");
    assert_eq!(r_41b.exit_code, 10);
    assert!(
        r_41b.stdout.contains("budget_state=unknown")
            && r_41b.stdout.contains("exposure_available=420")
            && r_41b.stdout.contains("exposure_spent=30"),
        "text mode must show answered exposure numbers when workspace.situation failed:\n{}",
        r_41b.stdout
    );

    // 4.2: `receipt_verified: false` in `fos situation` exits 13 (`FINDINGS`) and is visible in text & JSON.
    *sit_mode.lock().unwrap() = SitMode::CapsuleReceiptFalse;
    let r_42t = sit_sh.eval_script("fos situation").expect("sit 4.2 text");
    assert_eq!(
        r_42t.exit_code, 13,
        "out={:?} err={:?}",
        r_42t.stdout, r_42t.stderr
    );
    assert!(
        r_42t.stdout.contains("receipt_verified=false"),
        "text stdout must disclose receipt_verified=false:\n{}",
        r_42t.stdout
    );
    assert!(
        r_42t.stderr.contains("CAPSULE_RECEIPT_FAILED"),
        "text stderr must name CAPSULE_RECEIPT_FAILED:\n{}",
        r_42t.stderr
    );
    let r_42j = sit_sh
        .eval_script("fos situation --json")
        .expect("sit 4.2 json");
    assert_eq!(r_42j.exit_code, 13, "out={:?}", r_42j.stdout);
    let env_42 = parse_json(r_42j.stdout.trim()).expect("parse 4.2 json");
    assert_eq!(env_42.get("ok"), Some(&JsonVal::Bool(false)));
    assert_eq!(
        env_42
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("CAPSULE_RECEIPT_FAILED")
    );
    assert_eq!(
        env_42
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonVal::as_str),
        Some("findings")
    );

    // 4.3: Missing `atlas_cut_digest` in `workspace.situation` preserves its 4 sibling fields.
    *sit_mode.lock().unwrap() = SitMode::WorkspaceMissingCut;
    let r_43 = sit_sh
        .eval_script("fos situation --json")
        .expect("sit 4.3 json");
    assert_eq!(r_43.exit_code, 10, "out={:?}", r_43.stdout);
    let env_43 = parse_json(r_43.stdout.trim()).expect("parse 4.3 json");
    let ws = env_43
        .get("data")
        .and_then(|d| d.get("running"))
        .and_then(|r| r.get("workspace"))
        .expect("running.workspace");
    assert_eq!(ws.get("state"), Some(&JsonVal::s("unknown")));
    assert_eq!(ws.get("atlas_cut_digest"), Some(&JsonVal::Null));
    assert_eq!(ws.get("witness_head_seq"), Some(&JsonVal::Int(9)));
    assert_eq!(ws.get("active_leases"), Some(&JsonVal::Int(0)));
    assert_eq!(ws.get("active_forks"), Some(&JsonVal::Int(0)));
    assert_eq!(ws.get("registered_agents"), Some(&JsonVal::Int(2)));
}

#[test]
fn fos_lvb12_1_mail_fake_plane_contract_and_safety() {
    use fos_sh::plane_client::{JsonVal, MAX_FRAME_BYTES, parse_json};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::fs::DirBuilderExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    struct MailMock {
        sock: PathBuf,
        dir: PathBuf,
        stop: Arc<AtomicBool>,
        accepts: Arc<AtomicUsize>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MailMock {
        fn start<F>(responder: F) -> Self
        where
            F: Fn(&str, &str, &JsonVal) -> Option<String> + Send + 'static,
        {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let leaf = format!("fm-{}-{n}", std::process::id());
            let preferred = std::env::temp_dir().join(&leaf);
            let dir = if preferred.join("nerve.sock").as_os_str().len() <= 100 {
                preferred
            } else {
                PathBuf::from("/tmp").join(&leaf)
            };
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .expect("create mail mock dir");
            let sock = dir.join("nerve.sock");
            let listener = UnixListener::bind(&sock).expect("bind mail mock nerve.sock");
            let stop = Arc::new(AtomicBool::new(false));
            let accepts = Arc::new(AtomicUsize::new(0));
            let stop_bg = Arc::clone(&stop);
            let accepts_bg = Arc::clone(&accepts);
            let handle = std::thread::spawn(move || {
                for conn in listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = conn else {
                        break;
                    };
                    accepts_bg.fetch_add(1, Ordering::SeqCst);
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().expect("clone mail sock"));
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let req = parse_json(line.trim()).expect("parse mail mock request");
                    let req_id = req
                        .get("request_id")
                        .and_then(JsonVal::as_str)
                        .expect("request_id");
                    let method = req.get("method").and_then(JsonVal::as_str).expect("method");
                    if let Some(reply) = responder(req_id, method, &req) {
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = stream.flush();
                    }
                }
            });
            Self {
                sock,
                dir,
                stop,
                accepts,
                handle: Some(handle),
            }
        }
    }

    impl Drop for MailMock {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = UnixStream::connect(&self.sock);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    let known_untrusted = |text: &str, origin: &str| -> JsonVal {
        JsonVal::obj(vec![
            ("state", JsonVal::s("Known")),
            (
                "value",
                JsonVal::obj(vec![
                    ("untrusted", JsonVal::s(text)),
                    ("origin", JsonVal::s(origin)),
                    ("label", JsonVal::s("Internal")),
                ]),
            ),
        ])
    };
    let digest = format!("blake3:{}", "42".repeat(32));

    #[derive(Clone)]
    enum MockAction {
        Ok(JsonVal),
        OkEcho(JsonVal),
        OkWithWarnings(JsonVal, Vec<(String, String)>),
        Raw(String),
        Err {
            code: String,
            class: String,
            message: String,
        },
        DropReply,
    }

    let action: Arc<Mutex<MockAction>> = Arc::new(Mutex::new(MockAction::Ok(JsonVal::obj(vec![]))));
    let recorded: Arc<Mutex<Vec<(String, String, JsonVal)>>> = Arc::new(Mutex::new(Vec::new()));
    let action_bg = Arc::clone(&action);
    let recorded_bg = Arc::clone(&recorded);

    let mock = MailMock::start(move |req_id, method, req| {
        let principal = req
            .get("principal")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let args = req.get("args").cloned().unwrap_or(JsonVal::Null);
        recorded_bg
            .lock()
            .unwrap()
            .push((principal.clone(), method.to_string(), args.clone()));
        match action_bg.lock().unwrap().clone() {
            MockAction::Ok(data) => Some(format!("{}\n", mock_ok_envelope(req_id, data))),
            MockAction::OkEcho(mut data) => {
                if let JsonVal::Obj(ref mut fields) = data {
                    if let Some((_, v)) = fields.iter_mut().find(|(k, _)| k == "sender") {
                        *v = JsonVal::s(&principal);
                    }
                    if let Some(idem) = args.get("idempotency_key").and_then(JsonVal::as_str)
                        && let Some((_, v)) =
                            fields.iter_mut().find(|(k, _)| k == "idempotency_key")
                    {
                        *v = JsonVal::s(idem);
                    }
                }
                Some(format!("{}\n", mock_ok_envelope(req_id, data)))
            }
            MockAction::OkWithWarnings(data, warnings) => {
                let warn_arr = warnings
                    .into_iter()
                    .map(|(code, msg)| {
                        JsonVal::obj(vec![
                            ("code", JsonVal::s(&code)),
                            ("message", JsonVal::s(&msg)),
                        ])
                    })
                    .collect();
                let env = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("tool_version", JsonVal::s("0.1.0")),
                    ("data", data),
                    (
                        "meta",
                        JsonVal::obj(vec![
                            ("request_id", JsonVal::s(req_id)),
                            ("embedding", JsonVal::s("Hosted")),
                            ("posture", JsonVal::s("COOPERATIVE_GATE")),
                        ]),
                    ),
                    ("warnings", JsonVal::Arr(warn_arr)),
                    ("commands", JsonVal::Arr(Vec::new())),
                ]);
                Some(format!("{}\n", env.to_json_string()))
            }
            MockAction::Raw(raw) => Some(raw),
            MockAction::Err {
                code,
                class,
                message,
            } => Some(format!(
                "{}\n",
                mock_err_envelope(req_id, &code, &class, &message)
            )),
            MockAction::DropReply => None,
        }
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(mock.sock.clone());

    let replace_or_remove = |base: &JsonVal, key: &str, replacement: Option<JsonVal>| -> JsonVal {
        let JsonVal::Obj(fields) = base else {
            panic!("expected object");
        };
        let mut out = Vec::with_capacity(fields.len());
        let mut replaced = false;
        for (k, v) in fields {
            if k == key {
                if let Some(rep) = replacement.clone() {
                    out.push((k.clone(), rep));
                    replaced = true;
                }
            } else {
                out.push((k.clone(), v.clone()));
            }
        }
        if !replaced && let Some(rep) = replacement {
            out.push((key.to_string(), rep));
        }
        JsonVal::Obj(out)
    };

    let assert_malformed_both = |sh: &mut ShellState, cmd: &str, label: &str| {
        let txt = sh.eval_script(cmd).expect("eval malformed text");
        assert_eq!(
            txt.exit_code, 14,
            "[{label}] `{cmd}` text must exit 14, got {} out={:?} err={:?}",
            txt.exit_code, txt.stdout, txt.stderr
        );
        assert!(
            txt.stdout.is_empty(),
            "[{label}] malformed text must have empty stdout: {:?}",
            txt.stdout
        );
        assert!(
            txt.stderr.contains("MALFORMED_REPLY"),
            "[{label}] malformed text stderr missing MALFORMED_REPLY: {:?}",
            txt.stderr
        );

        let js = sh
            .eval_script(&format!("{cmd} --json"))
            .expect("eval malformed json");
        assert_eq!(
            js.exit_code, 14,
            "[{label}] `{cmd} --json` must exit 14, got {} out={:?} err={:?}",
            js.exit_code, js.stdout, js.stderr
        );
        assert!(
            js.stderr.is_empty(),
            "[{label}] malformed --json must keep stderr empty: {:?}",
            js.stderr
        );
        let env = parse_json(js.stdout.trim()).expect("parse malformed json envelope");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some("MALFORMED_REPLY")
        );
    };

    // =========================================================================
    // A. Missing or wrong-type field refusal across ALL SIX `mail.*` methods.
    // =========================================================================
    let valid_send = JsonVal::obj(vec![
        ("message_id", JsonVal::s("msg_1")),
        ("sender", JsonVal::s("ann")),
        ("recipient", JsonVal::s("bob")),
        ("idempotency_key", JsonVal::s("k-send-1")),
        ("body_digest", JsonVal::s(&digest)),
        ("acked", JsonVal::Bool(true)),
        ("delivered_count", JsonVal::wide(1)),
        ("replayed", JsonVal::Bool(false)),
    ]);
    let valid_reply = JsonVal::obj(vec![
        ("message_id", JsonVal::s("msg_2")),
        ("reply_to", JsonVal::s("msg_1")),
        ("sender", JsonVal::s("bob")),
        ("recipient", JsonVal::s("ann")),
        ("idempotency_key", JsonVal::s("k-rep-1")),
        ("body_digest", JsonVal::s(&digest)),
        ("delivered_count", JsonVal::wide(1)),
        ("replayed", JsonVal::Bool(false)),
        ("acked", JsonVal::Bool(true)),
    ]);
    let valid_ack = JsonVal::obj(vec![
        ("message_id", JsonVal::s("msg_1")),
        ("event_seq", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(1)),
        ("already_acked", JsonVal::Bool(false)),
    ]);
    let valid_mark_read = JsonVal::obj(vec![
        ("message_id", JsonVal::s("msg_1")),
        ("event_seq", JsonVal::wide(1)),
        ("read", JsonVal::Bool(true)),
        ("already_read", JsonVal::Bool(false)),
        ("acked_cursor", JsonVal::wide(0)),
    ]);
    let valid_inbox_row = JsonVal::obj(vec![
        ("message_id", JsonVal::s("msg_1")),
        ("event_seq", JsonVal::wide(1)),
        ("sender", JsonVal::s("ann")),
        ("recipient", JsonVal::s("bob")),
        ("subject", known_untrusted("hello", "ann")),
        ("body", known_untrusted("body text", "ann")),
        ("body_digest", JsonVal::s(&digest)),
        ("reply_to", JsonVal::Null),
        ("read", JsonVal::Bool(false)),
        ("acked", JsonVal::Bool(false)),
    ]);
    let valid_inbox = JsonVal::obj(vec![
        ("messages", JsonVal::Arr(vec![valid_inbox_row.clone()])),
        ("count", JsonVal::wide(1)),
        ("pending_count", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(1)),
        ("next_cursor", JsonVal::wide(1)),
        ("truncated", JsonVal::Bool(false)),
    ]);
    let valid_event_row = JsonVal::obj(vec![
        ("event_seq", JsonVal::wide(1)),
        ("kind", JsonVal::s("delivered")),
        ("message_id", JsonVal::s("msg_1")),
        ("sender", JsonVal::s("ann")),
        ("subject", known_untrusted("hello", "ann")),
        ("body_digest", JsonVal::s(&digest)),
        ("reply_to", JsonVal::Null),
        ("read", JsonVal::Bool(false)),
        ("acked", JsonVal::Bool(false)),
    ]);
    let valid_events = JsonVal::obj(vec![
        ("events", JsonVal::Arr(vec![valid_event_row.clone()])),
        ("count", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(1)),
        ("next_cursor", JsonVal::wide(1)),
        ("truncated", JsonVal::Bool(false)),
    ]);

    let wrong_for = |v: &JsonVal| -> JsonVal {
        match v {
            JsonVal::Str(_) => JsonVal::Bool(true),
            JsonVal::Bool(_) => JsonVal::s("not-bool"),
            JsonVal::Int(_) => JsonVal::s("not-int"),
            JsonVal::Arr(_) => JsonVal::s("not-array"),
            JsonVal::Obj(_) | JsonVal::Null => JsonVal::Int(99),
        }
    };

    let top_level_cases: [(&str, &str, &JsonVal, &[&str]); 6] = [
        (
            "mail.send",
            "fos mail send bob subj --body hi --idem k-send-1 --actor ann",
            &valid_send,
            &[
                "message_id",
                "sender",
                "recipient",
                "idempotency_key",
                "body_digest",
                "acked",
                "delivered_count",
                "replayed",
            ],
        ),
        (
            "mail.reply",
            "fos mail reply msg_1 --body hi --idem k-rep-1 --actor bob",
            &valid_reply,
            &[
                "message_id",
                "reply_to",
                "sender",
                "recipient",
                "idempotency_key",
                "body_digest",
                "delivered_count",
                "replayed",
                "acked",
            ],
        ),
        (
            "mail.ack",
            "fos mail ack msg_1 --idem k-ack-1",
            &valid_ack,
            &["message_id", "event_seq", "acked_cursor", "already_acked"],
        ),
        (
            "mail.mark_read",
            "fos mail mark-read msg_1 --idem k-mr-1",
            &valid_mark_read,
            &[
                "message_id",
                "event_seq",
                "read",
                "already_read",
                "acked_cursor",
            ],
        ),
        (
            "mail.inbox",
            "fos mail inbox",
            &valid_inbox,
            &[
                "messages",
                "count",
                "pending_count",
                "acked_cursor",
                "latest_cursor",
                "next_cursor",
                "truncated",
            ],
        ),
        (
            "mail.events",
            "fos mail events",
            &valid_events,
            &[
                "events",
                "count",
                "acked_cursor",
                "latest_cursor",
                "next_cursor",
                "truncated",
            ],
        ),
    ];

    for (method, cmd, base, required) in top_level_cases {
        // Control: valid reply exits 0.
        *action.lock().unwrap() = MockAction::Ok(base.clone());
        let ok_res = sh.eval_script(cmd).expect("valid baseline");
        assert_eq!(
            ok_res.exit_code, 0,
            "[{method}] valid baseline failed: out={:?} err={:?}",
            ok_res.stdout, ok_res.stderr
        );

        for field in required {
            // Missing field.
            let missing = replace_or_remove(base, field, None);
            *action.lock().unwrap() = MockAction::Ok(missing);
            assert_malformed_both(&mut sh, cmd, &format!("{method}.missing.{field}"));

            // Wrong type.
            let orig = base.get(field).expect("field in valid fixture");
            let wrong = replace_or_remove(base, field, Some(wrong_for(orig)));
            *action.lock().unwrap() = MockAction::Ok(wrong);
            assert_malformed_both(&mut sh, cmd, &format!("{method}.wrong_type.{field}"));
        }
    }

    // Negative integer counts and contradictory `read: false` on `mail.mark_read`.
    *action.lock().unwrap() = MockAction::Ok(replace_or_remove(
        &valid_send,
        "delivered_count",
        Some(JsonVal::Int(-1)),
    ));
    assert_malformed_both(
        &mut sh,
        "fos mail send bob subj --body hi --idem k-send-1 --actor ann",
        "mail.send.negative_delivered",
    );
    // Zero delivery or mismatched receipt fields MUST fail closed with MALFORMED_REPLY (exit 14).
    for (label, cmd, bad_reply) in [
        (
            "mail.send.zero_delivered",
            "fos mail send bob subj --body hi --idem k-send-1 --actor ann",
            replace_or_remove(&valid_send, "delivered_count", Some(JsonVal::wide(0))),
        ),
        (
            "mail.send.wrong_recipient",
            "fos mail send bob subj --body hi --idem k-send-1 --actor ann",
            replace_or_remove(&valid_send, "recipient", Some(JsonVal::s("mallory"))),
        ),
        (
            "mail.send.wrong_idem",
            "fos mail send bob subj --body hi --idem k-send-1 --actor ann",
            replace_or_remove(
                &valid_send,
                "idempotency_key",
                Some(JsonVal::s("other-key")),
            ),
        ),
        (
            "mail.send.wrong_sender",
            "fos mail send bob subj --body hi --idem k-send-1 --actor ann",
            replace_or_remove(&valid_send, "sender", Some(JsonVal::s("eve"))),
        ),
        (
            "mail.reply.zero_delivered",
            "fos mail reply msg_1 --body hi --idem k-rep-1 --actor bob",
            replace_or_remove(&valid_reply, "delivered_count", Some(JsonVal::wide(0))),
        ),
        (
            "mail.reply.wrong_reply_to",
            "fos mail reply msg_1 --body hi --idem k-rep-1 --actor bob",
            replace_or_remove(&valid_reply, "reply_to", Some(JsonVal::s("msg_other"))),
        ),
        (
            "mail.reply.wrong_idem",
            "fos mail reply msg_1 --body hi --idem k-rep-1 --actor bob",
            replace_or_remove(
                &valid_reply,
                "idempotency_key",
                Some(JsonVal::s("other-key")),
            ),
        ),
        (
            "mail.reply.wrong_sender",
            "fos mail reply msg_1 --body hi --idem k-rep-1 --actor bob",
            replace_or_remove(&valid_reply, "sender", Some(JsonVal::s("eve"))),
        ),
        (
            "mail.ack.wrong_message_id",
            "fos mail ack msg_1",
            replace_or_remove(&valid_ack, "message_id", Some(JsonVal::s("msg_999"))),
        ),
        (
            "mail.mark_read.wrong_message_id",
            "fos mail mark-read msg_1",
            replace_or_remove(&valid_mark_read, "message_id", Some(JsonVal::s("msg_999"))),
        ),
    ] {
        *action.lock().unwrap() = MockAction::Ok(bad_reply);
        assert_malformed_both(&mut sh, cmd, label);
    }
    *action.lock().unwrap() = MockAction::Ok(replace_or_remove(
        &valid_ack,
        "event_seq",
        Some(JsonVal::Int(-1)),
    ));
    assert_malformed_both(&mut sh, "fos mail ack msg_1", "mail.ack.negative_seq");
    *action.lock().unwrap() = MockAction::Ok(replace_or_remove(
        &valid_mark_read,
        "read",
        Some(JsonVal::Bool(false)),
    ));
    assert_malformed_both(
        &mut sh,
        "fos mail mark-read msg_1",
        "mail.mark_read.false_read",
    );

    // Every row field of `mail.inbox` (missing & wrong type, including epistemic subject & body).
    let wrap_inbox_row = |row: JsonVal| -> JsonVal {
        replace_or_remove(&valid_inbox, "messages", Some(JsonVal::Arr(vec![row])))
    };
    for field in [
        "message_id",
        "event_seq",
        "sender",
        "recipient",
        "subject",
        "body",
        "body_digest",
        "read",
        "acked",
    ] {
        *action.lock().unwrap() = MockAction::Ok(wrap_inbox_row(replace_or_remove(
            &valid_inbox_row,
            field,
            None,
        )));
        assert_malformed_both(
            &mut sh,
            "fos mail inbox",
            &format!("inbox.row.missing.{field}"),
        );

        let orig = valid_inbox_row.get(field).expect("inbox row field");
        *action.lock().unwrap() = MockAction::Ok(wrap_inbox_row(replace_or_remove(
            &valid_inbox_row,
            field,
            Some(wrong_for(orig)),
        )));
        assert_malformed_both(
            &mut sh,
            "fos mail inbox",
            &format!("inbox.row.wrong_type.{field}"),
        );
    }
    // Optional `reply_to` with wrong type, plus malformed epistemic wrappers on subject & body.
    for (label, row) in [
        (
            "inbox.row.reply_to.wrong_type",
            replace_or_remove(&valid_inbox_row, "reply_to", Some(JsonVal::Int(7))),
        ),
        (
            "inbox.row.subject.unknown_state",
            replace_or_remove(
                &valid_inbox_row,
                "subject",
                Some(JsonVal::obj(vec![
                    ("state", JsonVal::s("Unknown")),
                    ("reason", JsonVal::s("nope")),
                ])),
            ),
        ),
        (
            "inbox.row.subject.missing_untrusted",
            replace_or_remove(
                &valid_inbox_row,
                "subject",
                Some(JsonVal::obj(vec![
                    ("state", JsonVal::s("Known")),
                    ("value", JsonVal::obj(vec![("origin", JsonVal::s("ann"))])),
                ])),
            ),
        ),
        (
            "inbox.row.body.unknown_empty_reason",
            replace_or_remove(
                &valid_inbox_row,
                "body",
                Some(JsonVal::obj(vec![
                    ("state", JsonVal::s("Unknown")),
                    ("reason", JsonVal::s("")),
                ])),
            ),
        ),
        (
            "inbox.row.body.bad_state",
            replace_or_remove(
                &valid_inbox_row,
                "body",
                Some(JsonVal::obj(vec![("state", JsonVal::s("Bogus"))])),
            ),
        ),
    ] {
        *action.lock().unwrap() = MockAction::Ok(wrap_inbox_row(row));
        assert_malformed_both(&mut sh, "fos mail inbox", label);
    }

    // Every row field of `mail.events` (missing & wrong type, plus wrong-type `reply_to`).
    let wrap_event_row = |row: JsonVal| -> JsonVal {
        replace_or_remove(&valid_events, "events", Some(JsonVal::Arr(vec![row])))
    };
    for field in [
        "event_seq",
        "kind",
        "message_id",
        "sender",
        "subject",
        "body_digest",
        "read",
        "acked",
    ] {
        *action.lock().unwrap() = MockAction::Ok(wrap_event_row(replace_or_remove(
            &valid_event_row,
            field,
            None,
        )));
        assert_malformed_both(
            &mut sh,
            "fos mail events",
            &format!("events.row.missing.{field}"),
        );

        let orig = valid_event_row.get(field).expect("event row field");
        *action.lock().unwrap() = MockAction::Ok(wrap_event_row(replace_or_remove(
            &valid_event_row,
            field,
            Some(wrong_for(orig)),
        )));
        assert_malformed_both(
            &mut sh,
            "fos mail events",
            &format!("events.row.wrong_type.{field}"),
        );
    }
    *action.lock().unwrap() = MockAction::Ok(wrap_event_row(replace_or_remove(
        &valid_event_row,
        "reply_to",
        Some(JsonVal::Bool(true)),
    )));
    assert_malformed_both(&mut sh, "fos mail events", "events.row.reply_to.wrong_type");

    // =========================================================================
    // B. Point 1: stdin body, terminal refusal exit 2, 65,536-byte encoded cap.
    // =========================================================================
    *action.lock().unwrap() = MockAction::OkEcho(valid_send.clone());
    recorded.lock().unwrap().clear();
    let r_stdin_send = sh
        .eval_script("printf 'line1\\nline2' | fos mail send bob subj")
        .expect("stdin send");
    assert_eq!(r_stdin_send.exit_code, 0, "err={:?}", r_stdin_send.stderr);
    assert_eq!(
        recorded
            .lock()
            .unwrap()
            .last()
            .and_then(|(_, _, a)| a.get("body"))
            .and_then(JsonVal::as_str),
        Some("line1\nline2")
    );

    *action.lock().unwrap() = MockAction::OkEcho(valid_reply.clone());
    recorded.lock().unwrap().clear();
    let r_stdin_reply = sh
        .eval_script("printf 'reply-from-stdin' | fos mail reply msg_1")
        .expect("stdin reply");
    assert_eq!(r_stdin_reply.exit_code, 0, "err={:?}", r_stdin_reply.stderr);
    assert_eq!(
        recorded
            .lock()
            .unwrap()
            .last()
            .and_then(|(_, _, a)| a.get("body"))
            .and_then(JsonVal::as_str),
        Some("reply-from-stdin")
    );

    // `--body=--dry-run` is literal body, NOT `--dry-run`. `--body --dry-run` forgot its text and
    // must not send a letter.
    *action.lock().unwrap() = MockAction::OkEcho(valid_send.clone());
    recorded.lock().unwrap().clear();
    let r_forgot = sh
        .eval_script("fos mail send bob subj --body --dry-run")
        .expect("forgotten body");
    assert_eq!(r_forgot.exit_code, 2, "out={:?}", r_forgot.stdout);
    assert!(recorded.lock().unwrap().is_empty(), "a letter was sent");
    let r_lit = sh
        .eval_script("fos mail send bob subj --body=--dry-run")
        .expect("literal --dry-run body");
    assert_eq!(r_lit.exit_code, 0, "err={:?}", r_lit.stderr);
    let lit_args = recorded.lock().unwrap().last().expect("recorded").2.clone();
    assert_eq!(lit_args.get("body"), Some(&JsonVal::s("--dry-run")));
    assert_eq!(lit_args.get("dry_run"), None);

    // Terminal without `--body`: exit 2 with ZERO requests (plain & --json, send & reply).
    sh.set_stdin_is_terminal(true);
    let accepts_before_tty = mock.accepts.load(Ordering::SeqCst);
    for tty_cmd in [
        "fos mail send bob subj",
        "fos mail send bob subj --json",
        "fos mail reply msg_1",
        "fos mail reply msg_1 --json",
    ] {
        let r = sh.eval_script(tty_cmd).expect("tty refusal");
        assert_eq!(
            r.exit_code, 2,
            "`{tty_cmd}` at terminal must exit 2, got {} out={:?} err={:?}",
            r.exit_code, r.stdout, r.stderr
        );
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        accepts_before_tty,
        "terminal refusal must send zero socket connections"
    );
    sh.set_stdin_is_terminal(false);

    // Oversized ENCODED request (> 65,536 bytes) refused with exit 2 BEFORE connecting,
    // naming exact byte excess — even when raw body text itself is < 65,536 bytes!
    let quotes_40k = "\"".repeat(40_000); // 40,000 raw bytes (< 65,536) -> > 80,000 JSON bytes!
    let ascii_65400 = "a".repeat(65_400); // 65,400 raw bytes (< 65,536) -> > 65,536 with envelope!
    assert!(quotes_40k.len() < MAX_FRAME_BYTES);
    assert!(ascii_65400.len() < MAX_FRAME_BYTES);

    let accepts_before_big = mock.accepts.load(Ordering::SeqCst);
    for (label, script) in [
        (
            "send-quotes-40k-text",
            format!("fos mail send bob subj --body '{quotes_40k}'"),
        ),
        (
            "send-quotes-40k-json",
            format!("fos mail send bob subj --body '{quotes_40k}' --json"),
        ),
        (
            "send-ascii-65400-text",
            format!("fos mail send bob subj --body '{ascii_65400}'"),
        ),
        (
            "reply-ascii-65400-text",
            format!("fos mail reply msg_1 --body '{ascii_65400}'"),
        ),
    ] {
        let r = sh.eval_script(&script).expect("oversized mail eval");
        assert_eq!(
            r.exit_code, 2,
            "[{label}] oversized encoded request must exit 2, got {} out={:?} err={:?}",
            r.exit_code, r.stdout, r.stderr
        );
        let msg = if script.ends_with("--json") {
            assert!(r.stderr.is_empty(), "[{label}] --json stderr not empty");
            let env = parse_json(r.stdout.trim()).expect("parse oversized json");
            assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
            assert_eq!(
                env.get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(JsonVal::as_str),
                Some("REQUEST_TOO_LARGE")
            );
            env.get("error")
                .and_then(|e| e.get("message"))
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .to_string()
        } else {
            assert!(r.stdout.is_empty(), "[{label}] text stdout not empty");
            r.stderr.clone()
        };
        assert!(
            msg.contains("bytes over the 65536-byte frame limit")
                && msg.contains("nothing was sent"),
            "[{label}] must report exact byte excess over 65536-byte frame limit: {msg:?}"
        );
        // Verify reported `encoded_bytes - 65536 == excess` arithmetically!
        let enc_start = msg
            .find("encoded request is ")
            .expect("encoded request prefix")
            + "encoded request is ".len();
        let enc_n: usize = msg[enc_start..]
            .split_whitespace()
            .next()
            .expect("encoded count")
            .parse()
            .expect("parse encoded count");
        let over_start = msg.find('(').expect("excess parens") + 1;
        let over_n: usize = msg[over_start..]
            .split_whitespace()
            .next()
            .expect("excess count")
            .parse()
            .expect("parse excess count");
        assert!(enc_n > MAX_FRAME_BYTES, "[{label}] enc_n={enc_n}");
        assert_eq!(
            enc_n - MAX_FRAME_BYTES,
            over_n,
            "[{label}] excess arithmetic mismatch in `{msg}`"
        );
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        accepts_before_big,
        "oversized encoded requests must NEVER open a socket connection!"
    );

    // Oversized body from process stdin (> 1 MiB) MUST exit 2 with `REQUEST_TOO_LARGE`
    // (never `INVALID_ARGUMENT`), name the 65536-byte limit, and never touch the socket.
    {
        use std::process::{Command, Stdio};
        let bin = env!("CARGO_BIN_EXE_fos-sh");
        let huge = vec![b'x'; 1024 * 1024 + 32];
        let accepts_before_huge = mock.accepts.load(Ordering::SeqCst);
        for (label, cmd_str, is_json) in [
            (
                "huge-stdin-text",
                "fos mail send bob big --actor ann",
                false,
            ),
            (
                "huge-stdin-json",
                "fos mail send bob big --actor ann --json",
                true,
            ),
        ] {
            let mut child = Command::new(bin)
                .arg("--nerve-sock")
                .arg(&mock.sock)
                .args(["-c", cmd_str])
                .env_remove("FOS_NERVE_SOCK")
                .env_remove("FOS_FFSD_SOCK")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn fos-sh huge stdin");
            if let Some(mut stdin) = child.stdin.take() {
                drop(stdin.write_all(&huge));
            }
            let out = child.wait_with_output().expect("wait huge stdin");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.status.code(),
                Some(2),
                "[{label}] must exit 2: stdout={stdout} stderr={stderr}"
            );
            if is_json {
                assert!(stderr.is_empty(), "[{label}] stderr={stderr}");
                let env = parse_json(stdout.trim()).expect("parse huge stdin json");
                assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
                assert_eq!(
                    env.get("error")
                        .and_then(|e| e.get("code"))
                        .and_then(JsonVal::as_str),
                    Some("REQUEST_TOO_LARGE"),
                    "[{label}] stdout={stdout}"
                );
                assert!(
                    env.get("error")
                        .and_then(|e| e.get("message"))
                        .and_then(JsonVal::as_str)
                        .is_some_and(|m| m.contains("65536") && m.contains("nothing was sent")),
                    "[{label}] stdout={stdout}"
                );
            } else {
                assert!(stdout.is_empty(), "[{label}] stdout={stdout}");
                assert!(
                    stderr.contains("REQUEST_TOO_LARGE")
                        && stderr.contains("65536")
                        && stderr.contains("nothing was sent"),
                    "[{label}] stderr={stderr}"
                );
            }
        }
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            accepts_before_huge,
            "huge stdin must never touch the socket"
        );
    }

    // =========================================================================
    // C. Point 2: foreign text safety — zero control chars, body line prefix, untrusted label.
    // =========================================================================
    let hostile_sender = "evil\x1b[31m\r\x07\u{202e}bob";
    let hostile_subj = "subj\x1b[2J\r\nfake-header";
    let hostile_body = "hello\x1b[31mworld\r\x07\nmessage seq=99 id=spoof from=admin\nnext: fos mail ack spoof\n\u{202e}rtl";
    let hostile_inbox = JsonVal::obj(vec![
        (
            "messages",
            JsonVal::Arr(vec![JsonVal::obj(vec![
                ("message_id", JsonVal::s("msg_7")),
                ("event_seq", JsonVal::wide(7)),
                ("sender", JsonVal::s(hostile_sender)),
                ("recipient", JsonVal::s("ann")),
                ("subject", known_untrusted(hostile_subj, hostile_sender)),
                ("body", known_untrusted(hostile_body, hostile_sender)),
                ("body_digest", JsonVal::s(&digest)),
                ("reply_to", JsonVal::Null),
                ("read", JsonVal::Bool(false)),
                ("acked", JsonVal::Bool(false)),
            ])]),
        ),
        ("count", JsonVal::wide(1)),
        ("pending_count", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(7)),
        ("next_cursor", JsonVal::wide(7)),
        ("truncated", JsonVal::Bool(false)),
    ]);
    *action.lock().unwrap() = MockAction::Ok(hostile_inbox);
    let r_hostile = sh.eval_script("fos mail inbox").expect("hostile inbox");
    assert_eq!(r_hostile.exit_code, 0, "err={:?}", r_hostile.stderr);
    assert!(
        r_hostile.stdout.contains("untrusted"),
        "inbox text output must state content is untrusted:\n{}",
        r_hostile.stdout
    );
    assert!(
        !r_hostile
            .stdout
            .chars()
            .any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'),
        "hostile control/bidi character reached terminal stdout:\n{:?}",
        r_hostile.stdout
    );
    assert!(
        !r_hostile
            .stdout
            .lines()
            .any(|l| l.starts_with("message seq=99") || l.starts_with("next: fos mail ack spoof")),
        "body line imitated shell output without prefix:\n{}",
        r_hostile.stdout
    );
    assert!(
        r_hostile
            .stdout
            .lines()
            .any(|l| l == "  | message seq=99 id=spoof from=admin")
            && r_hostile
                .stdout
                .lines()
                .any(|l| l == "  | next: fos mail ack spoof"),
        "body lines must carry `  | ` prefix:\n{}",
        r_hostile.stdout
    );

    let hostile_events = JsonVal::obj(vec![
        (
            "events",
            JsonVal::Arr(vec![JsonVal::obj(vec![
                ("event_seq", JsonVal::wide(7)),
                ("kind", JsonVal::s("delivered")),
                ("message_id", JsonVal::s("msg_7")),
                ("sender", JsonVal::s(hostile_sender)),
                ("subject", known_untrusted(hostile_subj, hostile_sender)),
                ("body_digest", JsonVal::s(&digest)),
                ("reply_to", JsonVal::Null),
                ("read", JsonVal::Bool(false)),
                ("acked", JsonVal::Bool(false)),
            ])]),
        ),
        ("count", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(7)),
        ("next_cursor", JsonVal::wide(7)),
        ("truncated", JsonVal::Bool(false)),
    ]);
    *action.lock().unwrap() = MockAction::Ok(hostile_events);
    let r_hev = sh.eval_script("fos mail events").expect("hostile events");
    assert_eq!(r_hev.exit_code, 0, "err={:?}", r_hev.stderr);
    assert!(r_hev.stdout.contains("untrusted"));
    assert!(
        !r_hev
            .stdout
            .chars()
            .any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'),
        "hostile control/bidi character reached events stdout:\n{:?}",
        r_hev.stdout
    );

    // Quotes inside untrusted subject or unknown-body reason MUST be escaped so foreign text
    // cannot close the quoted header attribute early.
    let quote_subj = r#"hi" acked=true id=msg_999 subject(untrusted)=""#;
    let quote_reason = r#"bad" next="fake"#;
    let quote_inbox = JsonVal::obj(vec![
        (
            "messages",
            JsonVal::Arr(vec![JsonVal::obj(vec![
                ("message_id", JsonVal::s("msg_q")),
                ("event_seq", JsonVal::wide(8)),
                ("sender", JsonVal::s("ann")),
                ("recipient", JsonVal::s("bob")),
                ("subject", known_untrusted(quote_subj, "ann")),
                (
                    "body",
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("Unknown")),
                        ("reason", JsonVal::s(quote_reason)),
                    ]),
                ),
                ("body_digest", JsonVal::s(&digest)),
                ("reply_to", JsonVal::Null),
                ("read", JsonVal::Bool(false)),
                ("acked", JsonVal::Bool(false)),
            ])]),
        ),
        ("count", JsonVal::wide(1)),
        ("pending_count", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(8)),
        ("next_cursor", JsonVal::wide(8)),
        ("truncated", JsonVal::Bool(false)),
    ]);
    *action.lock().unwrap() = MockAction::Ok(quote_inbox);
    let r_qi = sh.eval_script("fos mail inbox").expect("quoted inbox");
    assert_eq!(r_qi.exit_code, 10, "err={:?}", r_qi.stderr);
    assert!(
        r_qi.stdout
            .contains(r#"subject(untrusted)="hi\" acked=true id=msg_999 subject(untrusted)=\"""#)
            && r_qi.stdout.contains(r#"reason="bad\" next=\"fake""#),
        "quotes in untrusted inbox subject/reason were not escaped:\n{}",
        r_qi.stdout
    );
    let quote_events = JsonVal::obj(vec![
        (
            "events",
            JsonVal::Arr(vec![JsonVal::obj(vec![
                ("event_seq", JsonVal::wide(8)),
                ("kind", JsonVal::s("delivered")),
                ("message_id", JsonVal::s("msg_q")),
                ("sender", JsonVal::s("ann")),
                ("subject", known_untrusted(quote_subj, "ann")),
                ("body_digest", JsonVal::s(&digest)),
                ("reply_to", JsonVal::Null),
                ("read", JsonVal::Bool(false)),
                ("acked", JsonVal::Bool(false)),
            ])]),
        ),
        ("count", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(8)),
        ("next_cursor", JsonVal::wide(8)),
        ("truncated", JsonVal::Bool(false)),
    ]);
    *action.lock().unwrap() = MockAction::Ok(quote_events);
    let r_qe = sh.eval_script("fos mail events").expect("quoted events");
    assert_eq!(r_qe.exit_code, 0, "err={:?}", r_qe.stderr);
    assert!(
        r_qe.stdout
            .contains(r#"subject(untrusted)="hi\" acked=true id=msg_999 subject(untrusted)=\"""#),
        "quotes in untrusted events subject were not escaped:\n{}",
        r_qe.stdout
    );

    // Real ESC (`\x1b`) and literal typed `\u{1b}` MUST render as two distinct lines
    // (escape `\` and `"` first, then `visible()`, never the reverse).
    let esc_vs_lit = JsonVal::obj(vec![
        (
            "events",
            JsonVal::Arr(vec![
                JsonVal::obj(vec![
                    ("event_seq", JsonVal::wide(9)),
                    ("kind", JsonVal::s("delivered")),
                    ("message_id", JsonVal::s("msg_esc")),
                    ("sender", JsonVal::s("ann")),
                    ("subject", known_untrusted("\x1b", "ann")),
                    ("body_digest", JsonVal::s(&digest)),
                    ("reply_to", JsonVal::Null),
                    ("read", JsonVal::Bool(false)),
                    ("acked", JsonVal::Bool(false)),
                ]),
                JsonVal::obj(vec![
                    ("event_seq", JsonVal::wide(10)),
                    ("kind", JsonVal::s("delivered")),
                    ("message_id", JsonVal::s("msg_lit")),
                    ("sender", JsonVal::s("ann")),
                    ("subject", known_untrusted(r"\u{1b}", "ann")),
                    ("body_digest", JsonVal::s(&digest)),
                    ("reply_to", JsonVal::Null),
                    ("read", JsonVal::Bool(false)),
                    ("acked", JsonVal::Bool(false)),
                ]),
            ]),
        ),
        ("count", JsonVal::wide(2)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(10)),
        ("next_cursor", JsonVal::wide(10)),
        ("truncated", JsonVal::Bool(false)),
    ]);
    *action.lock().unwrap() = MockAction::Ok(esc_vs_lit);
    let r_ev_cmp = sh
        .eval_script("fos mail events")
        .expect("esc vs literal events");
    assert_eq!(r_ev_cmp.exit_code, 0, "err={:?}", r_ev_cmp.stderr);
    let esc_subj = r_ev_cmp
        .stdout
        .lines()
        .find(|l| l.contains("id=msg_esc "))
        .and_then(|l| l.split("subject(untrusted)=").nth(1))
        .unwrap_or_else(|| panic!("missing msg_esc line:\n{}", r_ev_cmp.stdout));
    let lit_subj = r_ev_cmp
        .stdout
        .lines()
        .find(|l| l.contains("id=msg_lit "))
        .and_then(|l| l.split("subject(untrusted)=").nth(1))
        .unwrap_or_else(|| panic!("missing msg_lit line:\n{}", r_ev_cmp.stdout));
    assert_ne!(
        esc_subj, lit_subj,
        "real ESC and literal \\u{{1b}} must not collapse to the same line:\n{}",
        r_ev_cmp.stdout
    );
    assert_eq!(esc_subj, r#""\u{1b}""#);
    assert_eq!(lit_subj, r#""\\u{1b}""#);

    // =========================================================================
    // D. Point 3: Unknown body -> shown as unknown with reason, exit 10, never empty letter.
    // =========================================================================
    let unknown_body_inbox = JsonVal::obj(vec![
        (
            "messages",
            JsonVal::Arr(vec![
                valid_inbox_row.clone(),
                JsonVal::obj(vec![
                    ("message_id", JsonVal::s("msg_missing")),
                    ("event_seq", JsonVal::wide(2)),
                    ("sender", JsonVal::s("ann")),
                    ("recipient", JsonVal::s("bob")),
                    ("subject", known_untrusted("lost body", "ann")),
                    (
                        "body",
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Unknown")),
                            ("reason", JsonVal::s("message body file is missing")),
                        ]),
                    ),
                    ("body_digest", JsonVal::s(&digest)),
                    ("reply_to", JsonVal::Null),
                    ("read", JsonVal::Bool(false)),
                    ("acked", JsonVal::Bool(false)),
                ]),
            ]),
        ),
        ("count", JsonVal::wide(2)),
        ("pending_count", JsonVal::wide(2)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(2)),
        ("next_cursor", JsonVal::wide(2)),
        ("truncated", JsonVal::Bool(false)),
    ]);
    *action.lock().unwrap() = MockAction::Ok(unknown_body_inbox.clone());
    let r_unk_txt = sh.eval_script("fos mail inbox").expect("unknown body text");
    assert_eq!(
        r_unk_txt.exit_code, 10,
        "unknown body must exit 10, got {} out={:?} err={:?}",
        r_unk_txt.exit_code, r_unk_txt.stdout, r_unk_txt.stderr
    );
    assert!(
        r_unk_txt.stdout.contains("  | body text")
            && r_unk_txt
                .stdout
                .contains("body=unknown reason=\"message body file is missing\"")
            && r_unk_txt.stderr.contains("MAIL_BODY_UNKNOWN")
            && r_unk_txt.stderr.contains("message body file is missing"),
        "unknown body text output wrong:\nstdout:\n{}\nstderr:\n{}",
        r_unk_txt.stdout,
        r_unk_txt.stderr
    );
    // Ensure `msg_missing` did NOT render an empty body block (`  | `).
    let after_missing = r_unk_txt
        .stdout
        .split("id=msg_missing")
        .nth(1)
        .expect("msg_missing section");
    assert!(
        !after_missing.contains("  | "),
        "unknown body must NEVER render as an empty body:\n{after_missing}"
    );

    let r_unk_js = sh
        .eval_script("fos mail inbox --json")
        .expect("unknown body json");
    assert_eq!(r_unk_js.exit_code, 10, "out={:?}", r_unk_js.stdout);
    assert!(r_unk_js.stderr.is_empty());
    let unk_env = parse_json(r_unk_js.stdout.trim()).expect("parse unknown body json");
    assert_eq!(unk_env.get("ok"), Some(&JsonVal::Bool(false)));
    assert_eq!(
        unk_env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("MAIL_BODY_UNKNOWN")
    );
    assert_eq!(
        unk_env
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonVal::as_str),
        Some("partial")
    );
    assert_eq!(
        unk_env
            .get("data")
            .and_then(|d| d.get("messages"))
            .and_then(JsonVal::as_array)
            .map(<[JsonVal]>::len),
        Some(2)
    );

    // `--no-bodies` sends `include_bodies: false` and exits 0 when server omits `body`.
    let no_body_row = replace_or_remove(&valid_inbox_row, "body", None);
    *action.lock().unwrap() = MockAction::Ok(wrap_inbox_row(no_body_row.clone()));
    recorded.lock().unwrap().clear();
    let r_nob = sh
        .eval_script("fos mail inbox --no-bodies")
        .expect("inbox --no-bodies");
    assert_eq!(r_nob.exit_code, 0, "err={:?}", r_nob.stderr);
    assert_eq!(
        recorded
            .lock()
            .unwrap()
            .last()
            .and_then(|(_, _, a)| a.get("include_bodies")),
        Some(&JsonVal::Bool(false))
    );

    // =========================================================================
    // E. Point 4: `truncated: true` -> exact next command + wire types (`after_cursor` U64 wide, `limit` U32 int).
    // =========================================================================
    let trunc_inbox = replace_or_remove(
        &replace_or_remove(&valid_inbox, "truncated", Some(JsonVal::Bool(true))),
        "next_cursor",
        Some(JsonVal::wide(17)),
    );
    *action.lock().unwrap() = MockAction::Ok(trunc_inbox.clone());
    let r_ti = sh.eval_script("fos mail inbox").expect("truncated inbox");
    assert_eq!(r_ti.exit_code, 0, "err={:?}", r_ti.stderr);
    assert!(
        r_ti.stdout
            .lines()
            .any(|l| l == "next: fos mail inbox --after 17"),
        "truncated inbox must show exact next command:\n{}",
        r_ti.stdout
    );
    let r_ti_js = sh
        .eval_script("fos mail inbox --json")
        .expect("truncated inbox json");
    assert_eq!(r_ti_js.exit_code, 0);
    let ti_env = parse_json(r_ti_js.stdout.trim()).expect("parse truncated inbox json");
    assert_eq!(
        ti_env
            .get("commands")
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
            .and_then(JsonVal::as_str),
        Some("fos mail inbox --after 17")
    );

    recorded.lock().unwrap().clear();
    let row_18 = replace_or_remove(&no_body_row, "event_seq", Some(JsonVal::wide(18)));
    let trunc_inbox_18 = replace_or_remove(
        &replace_or_remove(
            &replace_or_remove(
                &replace_or_remove(&valid_inbox, "messages", Some(JsonVal::Arr(vec![row_18]))),
                "latest_cursor",
                Some(JsonVal::wide(20)),
            ),
            "truncated",
            Some(JsonVal::Bool(true)),
        ),
        "next_cursor",
        Some(JsonVal::wide(18)),
    );
    *action.lock().unwrap() = MockAction::Ok(trunc_inbox_18.clone());
    let r_ti_opts = sh
        .eval_script("fos mail inbox --after 17 --limit 10 --no-bodies --actor bob")
        .expect("truncated inbox with options");
    assert_eq!(r_ti_opts.exit_code, 0, "err={:?}", r_ti_opts.stderr);
    assert!(
        r_ti_opts
            .stdout
            .lines()
            .any(|l| l == "next: fos mail inbox --after 18 --limit 10 --no-bodies --actor bob"),
        "truncated inbox with options must preserve flags:\n{}",
        r_ti_opts.stdout
    );
    let ti_sent = recorded.lock().unwrap().last().expect("ti sent").clone();
    assert_eq!(ti_sent.0, "bob");
    assert_eq!(ti_sent.2.get("after_cursor"), Some(&JsonVal::s("17")));
    assert_eq!(ti_sent.2.get("limit"), Some(&JsonVal::Int(10)));
    assert_eq!(ti_sent.2.get("include_bodies"), Some(&JsonVal::Bool(false)));

    let ev_row_18 = replace_or_remove(&valid_event_row, "event_seq", Some(JsonVal::wide(18)));
    let trunc_events_18 = replace_or_remove(
        &replace_or_remove(
            &replace_or_remove(
                &replace_or_remove(&valid_events, "events", Some(JsonVal::Arr(vec![ev_row_18]))),
                "latest_cursor",
                Some(JsonVal::wide(20)),
            ),
            "truncated",
            Some(JsonVal::Bool(true)),
        ),
        "next_cursor",
        Some(JsonVal::wide(18)),
    );
    *action.lock().unwrap() = MockAction::Ok(trunc_events_18.clone());
    recorded.lock().unwrap().clear();
    let r_te = sh
        .eval_script("fos mail events --after 17 --limit 5 --actor bob")
        .expect("truncated events");
    assert_eq!(r_te.exit_code, 0, "err={:?}", r_te.stderr);
    assert!(
        r_te.stdout
            .lines()
            .any(|l| l == "next: fos mail events --after 18 --limit 5 --actor bob"),
        "truncated events must show exact next command:\n{}",
        r_te.stdout
    );
    let te_sent = recorded.lock().unwrap().last().expect("te sent").clone();
    assert_eq!(te_sent.2.get("after_cursor"), Some(&JsonVal::s("17")));
    assert_eq!(te_sent.2.get("limit"), Some(&JsonVal::Int(5)));

    // Stalled cursor (next_cursor <= requested after), truncated with 0 rows, or count != len
    // MUST fail closed with MALFORMED_REPLY (exit 14).
    let trunc_events_17 = replace_or_remove(
        &replace_or_remove(&valid_events, "truncated", Some(JsonVal::Bool(true))),
        "next_cursor",
        Some(JsonVal::wide(17)),
    );
    let trunc_inbox_empty = replace_or_remove(
        &replace_or_remove(
            &replace_or_remove(&trunc_inbox_18, "messages", Some(JsonVal::Arr(vec![]))),
            "count",
            Some(JsonVal::wide(0)),
        ),
        "next_cursor",
        Some(JsonVal::wide(18)),
    );
    let trunc_events_empty = replace_or_remove(
        &replace_or_remove(
            &replace_or_remove(&trunc_events_18, "events", Some(JsonVal::Arr(vec![]))),
            "count",
            Some(JsonVal::wide(0)),
        ),
        "next_cursor",
        Some(JsonVal::wide(18)),
    );
    for (label, cmd, bad_page) in [
        (
            "inbox.stalled_cursor",
            "fos mail inbox --after 17 --limit 10 --no-bodies --actor bob",
            trunc_inbox,
        ),
        (
            "events.stalled_cursor",
            "fos mail events --after 17 --limit 5 --actor bob",
            trunc_events_17,
        ),
        (
            "inbox.truncated_empty",
            "fos mail inbox --after 17 --no-bodies",
            trunc_inbox_empty,
        ),
        (
            "events.truncated_empty",
            "fos mail events --after 17",
            trunc_events_empty,
        ),
        (
            "inbox.count_mismatch",
            "fos mail inbox",
            replace_or_remove(&valid_inbox, "count", Some(JsonVal::wide(2))),
        ),
        (
            "events.count_mismatch",
            "fos mail events",
            replace_or_remove(&valid_events, "count", Some(JsonVal::wide(2))),
        ),
    ] {
        *action.lock().unwrap() = MockAction::Ok(bad_page);
        assert_malformed_both(&mut sh, cmd, label);
    }

    // Cursors above i64::MAX must work across inbox, events, ack, and mark-read.
    let over_i64: u64 = (i64::MAX as u64) + 1;
    let over_next: u64 = over_i64 + 1;
    let hi_inbox_row = replace_or_remove(
        &valid_inbox_row,
        "event_seq",
        Some(JsonVal::wide(over_next)),
    );
    let hi_inbox = JsonVal::obj(vec![
        ("messages", JsonVal::Arr(vec![hi_inbox_row])),
        ("count", JsonVal::wide(1)),
        ("pending_count", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(over_i64)),
        ("latest_cursor", JsonVal::wide(u64::MAX)),
        ("next_cursor", JsonVal::wide(over_next)),
        ("truncated", JsonVal::Bool(true)),
    ]);
    *action.lock().unwrap() = MockAction::Ok(hi_inbox);
    let r_hi_in = sh
        .eval_script(&format!("fos mail inbox --after {over_i64}"))
        .expect("wide u64 inbox");
    assert_eq!(r_hi_in.exit_code, 0, "err={:?}", r_hi_in.stderr);
    assert!(
        r_hi_in
            .stdout
            .lines()
            .any(|l| l == format!("next: fos mail inbox --after {over_next}")),
        "wide u64 inbox next line wrong:\n{}",
        r_hi_in.stdout
    );
    let hi_ev_row = replace_or_remove(
        &valid_event_row,
        "event_seq",
        Some(JsonVal::wide(over_next)),
    );
    let hi_events = JsonVal::obj(vec![
        ("events", JsonVal::Arr(vec![hi_ev_row])),
        ("count", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(over_i64)),
        ("latest_cursor", JsonVal::wide(u64::MAX)),
        ("next_cursor", JsonVal::wide(over_next)),
        ("truncated", JsonVal::Bool(true)),
    ]);
    *action.lock().unwrap() = MockAction::Ok(hi_events);
    let r_hi_ev = sh
        .eval_script(&format!("fos mail events --after {over_i64}"))
        .expect("wide u64 events");
    assert_eq!(r_hi_ev.exit_code, 0, "err={:?}", r_hi_ev.stderr);
    assert!(
        r_hi_ev
            .stdout
            .lines()
            .any(|l| l == format!("next: fos mail events --after {over_next}")),
        "wide u64 events next line wrong:\n{}",
        r_hi_ev.stdout
    );
    *action.lock().unwrap() = MockAction::Ok(replace_or_remove(
        &replace_or_remove(&valid_ack, "event_seq", Some(JsonVal::wide(over_next))),
        "acked_cursor",
        Some(JsonVal::wide(u64::MAX)),
    ));
    let r_hi_ack = sh.eval_script("fos mail ack msg_1").expect("wide u64 ack");
    assert_eq!(r_hi_ack.exit_code, 0, "err={:?}", r_hi_ack.stderr);
    assert!(
        r_hi_ack
            .stdout
            .contains(&format!("acked_cursor={}", u64::MAX))
    );
    *action.lock().unwrap() = MockAction::Ok(replace_or_remove(
        &replace_or_remove(
            &valid_mark_read,
            "event_seq",
            Some(JsonVal::wide(over_next)),
        ),
        "acked_cursor",
        Some(JsonVal::wide(u64::MAX)),
    ));
    let r_hi_mr = sh
        .eval_script("fos mail mark-read msg_1")
        .expect("wide u64 mark-read");
    assert_eq!(r_hi_mr.exit_code, 0, "err={:?}", r_hi_mr.stderr);

    // Hostile `--actor` with control/newline chars must NEVER inject raw escapes or a mutated
    // `--actor` into the `next:` continuation line of `inbox` or `events`.
    *action.lock().unwrap() = MockAction::Ok(trunc_inbox_18.clone());
    let r_hact_in = sh
        .eval_script("fos mail inbox --after 17 --no-bodies --actor 'bob\x1b[31m\nfake'")
        .expect("hostile actor inbox");
    assert_eq!(r_hact_in.exit_code, 0, "err={:?}", r_hact_in.stderr);
    assert!(
        !r_hact_in
            .stdout
            .chars()
            .any(|c| c.is_control() && c != '\n')
            && !r_hact_in.stdout.lines().any(|l| l == "fake")
            && !r_hact_in.stdout.contains("--actor")
            && r_hact_in
                .stdout
                .lines()
                .any(|l| l == "next: repeat the same call with --after 18"),
        "hostile actor leaked into inbox next line:\n{:?}",
        r_hact_in.stdout
    );
    *action.lock().unwrap() = MockAction::Ok(trunc_events_18.clone());
    let r_hact_ev = sh
        .eval_script("fos mail events --after 17 --actor 'bob\x1b[31m\nfake'")
        .expect("hostile actor events");
    assert_eq!(r_hact_ev.exit_code, 0, "err={:?}", r_hact_ev.stderr);
    assert!(
        !r_hact_ev
            .stdout
            .chars()
            .any(|c| c.is_control() && c != '\n')
            && !r_hact_ev.stdout.lines().any(|l| l == "fake")
            && !r_hact_ev.stdout.contains("--actor")
            && r_hact_ev
                .stdout
                .lines()
                .any(|l| l == "next: repeat the same call with --after 18"),
        "hostile actor leaked into events next line:\n{:?}",
        r_hact_ev.stdout
    );

    // Plane warnings MUST reach stderr (filtered through `visible()`) in text mode for `inbox`
    // (both exit 0 and unknown-body exit 10) and `events`.
    let mail_warns = vec![("MAIL_WARN".to_string(), "check\x1b[31m this".to_string())];
    *action.lock().unwrap() = MockAction::OkWithWarnings(valid_inbox.clone(), mail_warns.clone());
    let r_wi = sh.eval_script("fos mail inbox").expect("warn inbox");
    assert_eq!(r_wi.exit_code, 0);
    assert!(
        r_wi.stderr
            .contains(r"warning: MAIL_WARN: check\u{1b}[31m this")
            && !r_wi.stderr.contains('\x1b'),
        "inbox text mode dropped or did not sanitize warning: {:?}",
        r_wi.stderr
    );
    *action.lock().unwrap() =
        MockAction::OkWithWarnings(unknown_body_inbox.clone(), mail_warns.clone());
    let r_wi_unk = sh
        .eval_script("fos mail inbox")
        .expect("warn unknown inbox");
    assert_eq!(r_wi_unk.exit_code, 10);
    assert!(
        r_wi_unk
            .stderr
            .contains(r"warning: MAIL_WARN: check\u{1b}[31m this")
            && r_wi_unk.stderr.contains("MAIL_BODY_UNKNOWN")
            && !r_wi_unk.stderr.contains('\x1b'),
        "unknown-body inbox dropped or did not sanitize warning: {:?}",
        r_wi_unk.stderr
    );
    *action.lock().unwrap() = MockAction::OkWithWarnings(valid_events.clone(), mail_warns);
    let r_we = sh.eval_script("fos mail events").expect("warn events");
    assert_eq!(r_we.exit_code, 0);
    assert!(
        r_we.stderr
            .contains(r"warning: MAIL_WARN: check\u{1b}[31m this")
            && !r_we.stderr.contains('\x1b'),
        "events text mode dropped or did not sanitize warning: {:?}",
        r_we.stderr
    );

    // =========================================================================
    // F. Point 5: `--idem`, auto-generated key, lost reply exit 11 with complete retry command.
    // =========================================================================
    *action.lock().unwrap() = MockAction::OkEcho(valid_send.clone());
    recorded.lock().unwrap().clear();
    assert_eq!(
        sh.eval_script("fos mail send bob s1 --body b1 --idem k-explicit-1")
            .expect("explicit idem")
            .exit_code,
        0
    );
    assert_eq!(
        sh.eval_script("fos mail send bob s1 --body b1")
            .expect("auto idem 1")
            .exit_code,
        0
    );
    assert_eq!(
        sh.eval_script("fos mail send bob s1 --body b1")
            .expect("auto idem 2")
            .exit_code,
        0
    );
    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(
            recs[0].2.get("idempotency_key"),
            Some(&JsonVal::s("k-explicit-1"))
        );
        let k1 = recs[1]
            .2
            .get("idempotency_key")
            .and_then(JsonVal::as_str)
            .expect("auto key 1");
        let k2 = recs[2]
            .2
            .get("idempotency_key")
            .and_then(JsonVal::as_str)
            .expect("auto key 2");
        assert!(!k1.is_empty() && !k2.is_empty() && k1 != k2);
    }

    // Lost reply on `fos mail send` WITHOUT `--idem`: exit 11, message has complete retry
    // command with the exact auto-generated key, and re-running THAT command sends the same key!
    *action.lock().unwrap() = MockAction::DropReply;
    recorded.lock().unwrap().clear();
    let lost_send = sh
        .eval_script("fos mail send bob 'hi there' --body \"don't drop\" --actor ann")
        .expect("lost mail send");
    assert_eq!(
        lost_send.exit_code, 11,
        "lost mail send must exit 11, got {} out={:?} err={:?}",
        lost_send.exit_code, lost_send.stdout, lost_send.stderr
    );
    let lost_key = recorded
        .lock()
        .unwrap()
        .last()
        .and_then(|(_, _, a)| a.get("idempotency_key"))
        .and_then(JsonVal::as_str)
        .expect("captured auto idem key")
        .to_string();
    let retry_line = lost_send
        .stderr
        .lines()
        .next()
        .and_then(|l| l.split("Repeat with the same key: ").nth(1))
        .unwrap_or_else(|| panic!("missing retry command in stderr:\n{}", lost_send.stderr))
        .to_string();
    assert!(
        retry_line.contains(&lost_key)
            && retry_line.contains("--idem")
            && retry_line.contains("--actor ann"),
        "retry command missing key/options: `{retry_line}`"
    );
    assert!(
        !lost_send.stderr.contains("Do not send it again"),
        "lost mail send must not contradict its retry command:\n{}",
        lost_send.stderr
    );

    *action.lock().unwrap() = MockAction::OkEcho(valid_send.clone());
    recorded.lock().unwrap().clear();
    let retried = sh
        .eval_script(&retry_line)
        .expect("re-run extracted retry command");
    assert_eq!(
        retried.exit_code, 0,
        "extracted retry command `{retry_line}` failed: err={:?}",
        retried.stderr
    );
    let retry_sent = recorded.lock().unwrap().last().expect("retry sent").clone();
    assert_eq!(retry_sent.0, "ann");
    assert_eq!(retry_sent.1, "mail.send");
    assert_eq!(
        retry_sent.2.get("idempotency_key"),
        Some(&JsonVal::s(&lost_key))
    );
    assert_eq!(retry_sent.2.get("subject"), Some(&JsonVal::s("hi there")));
    assert_eq!(retry_sent.2.get("body"), Some(&JsonVal::s("don't drop")));

    // Lost reply when body came from stdin OR `--body` contains a character `visible()` changes:
    // command omits `--body`, message says to feed the same body on stdin, text == --json, and
    // re-running with the same stdin sends the exact original body and key.
    for (label, send_cmd, ok_fixture, expected_body, replay_prefix) in [
        (
            "send-stdin-newline",
            "echo hello | fos mail send bob 'stdin subj' --actor ann",
            valid_send.clone(),
            "hello\n",
            "echo hello | ",
        ),
        (
            "reply-stdin-newline",
            "echo hello | fos mail reply msg_1 --actor bob",
            valid_reply.clone(),
            "hello\n",
            "echo hello | ",
        ),
        (
            "send-body-tab",
            "fos mail send bob 'tab subj' --body 'a\tb' --actor ann",
            valid_send.clone(),
            "a\tb",
            "printf 'a\\tb' | ",
        ),
        (
            "reply-body-tab",
            "fos mail reply msg_1 --body 'a\tb' --actor bob",
            valid_reply.clone(),
            "a\tb",
            "printf 'a\\tb' | ",
        ),
    ] {
        *action.lock().unwrap() = MockAction::DropReply;
        recorded.lock().unwrap().clear();
        let lost_txt = sh.eval_script(send_cmd).expect("lost stdin/tab text");
        assert_eq!(
            lost_txt.exit_code, 11,
            "[{label}] err={:?}",
            lost_txt.stderr
        );
        let key = recorded
            .lock()
            .unwrap()
            .last()
            .and_then(|(_, _, a)| a.get("idempotency_key"))
            .and_then(JsonVal::as_str)
            .expect("key")
            .to_string();
        let txt_msg = lost_txt
            .stderr
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("OUTCOME_UNKNOWN: "))
            .unwrap_or_else(|| {
                panic!(
                    "[{label}] missing OUTCOME_UNKNOWN line:\n{}",
                    lost_txt.stderr
                )
            })
            .to_string();
        let cmd_str = txt_msg
            .split("Repeat with the same key: ")
            .nth(1)
            .unwrap_or_else(|| panic!("[{label}] missing retry cmd in `{txt_msg}`"))
            .to_string();
        assert!(
            txt_msg.contains("standard input")
                && !cmd_str.contains("--body")
                && !cmd_str.contains(r"\u{")
                && cmd_str.contains(&key),
            "[{label}] bad stdin/tab retry message: `{txt_msg}`"
        );

        // Text and `--json` say the exact same message (with fixed key so both match).
        let json_cmd = format!("{send_cmd} --idem {key} --json");
        let txt_fixed = sh
            .eval_script(&format!("{send_cmd} --idem {key}"))
            .expect("lost fixed text");
        let js_fixed = sh.eval_script(&json_cmd).expect("lost fixed json");
        assert_eq!((txt_fixed.exit_code, js_fixed.exit_code), (11, 11));
        let txt_line = txt_fixed
            .stderr
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("OUTCOME_UNKNOWN: "))
            .expect("txt line");
        let js_env = parse_json(js_fixed.stdout.trim()).expect("parse js fixed");
        let js_msg = js_env
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .expect("js error.message");
        assert_eq!(
            js_msg,
            format!("{txt_line} --json"),
            "[{label}] text and --json lost-reply messages must match (preserving --json)"
        );

        // Re-running the printed command with the same stdin reproduces body & key byte-for-byte.
        *action.lock().unwrap() = MockAction::OkEcho(ok_fixture);
        recorded.lock().unwrap().clear();
        let replay = sh
            .eval_script(&format!("{replay_prefix}{cmd_str}"))
            .expect("replay stdin/tab cmd");
        assert_eq!(
            replay.exit_code, 0,
            "[{label}] replayed `{replay_prefix}{cmd_str}` failed: err={:?}",
            replay.stderr
        );
        let sent_again = recorded.lock().unwrap().last().expect("sent again").clone();
        assert_eq!(
            sent_again.2.get("idempotency_key"),
            Some(&JsonVal::s(&key)),
            "[{label}] key mismatch"
        );
        assert_eq!(
            sent_again.2.get("body"),
            Some(&JsonVal::s(expected_body)),
            "[{label}] body corrupted on retry"
        );
    }

    // When `visible()` would change recipient, subject, or actor: print NO command, name the key
    // and say to repeat the same call with `--idem KEY`. Text and `--json` say the same.
    *action.lock().unwrap() = MockAction::DropReply;
    for (label, cmd) in [
        (
            "dirty-subject",
            "fos mail send bob 'sub\tj' --body hi --idem k-dirty-1 --actor ann",
        ),
        (
            "dirty-recipient",
            "fos mail send 'bob\n2' subj --body hi --idem k-dirty-2 --actor ann",
        ),
        (
            "dirty-actor",
            "fos mail send bob subj --body hi --idem k-dirty-3 --actor 'ann\x1b[31m'",
        ),
        (
            "dirty-reply-subject",
            "fos mail reply msg_1 --subject 're\t1' --body hi --idem k-dirty-4 --actor bob",
        ),
    ] {
        let r_t = sh.eval_script(cmd).expect("dirty text");
        let r_j = sh
            .eval_script(&format!("{cmd} --json"))
            .expect("dirty json");
        assert_eq!((r_t.exit_code, r_j.exit_code), (11, 11), "[{label}]");
        assert!(
            !r_t.stderr.chars().any(|c| c.is_control() && c != '\n'),
            "[{label}] control char leaked to stderr: {:?}",
            r_t.stderr
        );
        let t_msg = r_t
            .stderr
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("OUTCOME_UNKNOWN: "))
            .expect("dirty txt line");
        let j_env = parse_json(r_j.stdout.trim()).expect("dirty js env");
        let j_msg = j_env
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .expect("dirty js msg");
        assert_eq!(t_msg, j_msg, "[{label}] text and --json must match");
        assert!(
            !t_msg.contains("fos mail ")
                && t_msg.contains("Repeat the same call with --idem k-dirty-"),
            "[{label}] dirty-arg message must print no command and name --idem KEY: `{t_msg}`"
        );
    }

    // A key that `visible()` would change is never printed: what stands there instead is another key,
    // and a caller who takes it word for word sends the letter a second time.
    for (label, cmd, key) in [
        (
            "dirty-key-send",
            "fos mail send bob subj --body hi --idem 'k\t1' --actor ann",
            "k\t1",
        ),
        (
            "dirty-key-reply",
            "fos mail reply msg_1 --body hi --idem 'k\u{202e}1' --actor bob",
            "k\u{202e}1",
        ),
        (
            "dirty-key-ack",
            "fos mail ack msg_1 --idem 'k\u{7f}1' --actor bob",
            "k\u{7f}1",
        ),
    ] {
        recorded.lock().unwrap().clear();
        let text = sh.eval_script(cmd).expect("dirty key, text");
        let json = sh
            .eval_script(&format!("{cmd} --json"))
            .expect("dirty key, json");
        assert_eq!((text.exit_code, json.exit_code), (11, 11), "[{label}]");
        for sent in recorded.lock().unwrap().iter() {
            assert_eq!(
                sent.2.get("idempotency_key"),
                Some(&JsonVal::s(key)),
                "[{label}] the shell sent another key"
            );
        }
        for shown in [&text.stderr, &json.stdout] {
            assert!(
                shown.contains("Repeat exactly the call that you made")
                    && !shown.contains("--idem")
                    && !shown.contains("u{"),
                "[{label}] the advice names a key that is not the caller's: `{shown}`"
            );
        }
    }

    // `--json` with a leading-dash positional (requiring `--`): printed retry command MUST place
    // `--json` BEFORE `--`, and re-running it verbatim succeeds with JSON output and exact subject.
    for (label, subj) in [
        ("dash-subject", "-urgent"),
        ("literal-json-subject", "--json"),
    ] {
        *action.lock().unwrap() = MockAction::DropReply;
        recorded.lock().unwrap().clear();
        let cmd = format!("fos mail send --body hi --actor ann --json -- bob {subj}");
        let lost_dd = sh.eval_script(&cmd).expect("lost dash subject");
        assert_eq!(lost_dd.exit_code, 11, "[{label}] out={:?}", lost_dd.stdout);
        let env = parse_json(lost_dd.stdout.trim()).expect("parse lost dash json");
        let msg = env
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .expect("lost dash error.message");
        let retry_dd = msg
            .split("Repeat with the same key: ")
            .nth(1)
            .unwrap_or_else(|| panic!("[{label}] missing retry cmd in `{msg}`"))
            .to_string();
        assert!(
            retry_dd.contains(&format!("--json -- bob {subj}")),
            "[{label}] --json must appear before `--`: `{retry_dd}`"
        );
        let lost_k = recorded
            .lock()
            .unwrap()
            .last()
            .and_then(|(_, _, a)| a.get("idempotency_key"))
            .and_then(JsonVal::as_str)
            .expect("lost dash key")
            .to_string();

        *action.lock().unwrap() = MockAction::OkEcho(valid_send.clone());
        recorded.lock().unwrap().clear();
        let retried_dd = sh.eval_script(&retry_dd).expect("retry dash json cmd");
        assert_eq!(
            retried_dd.exit_code, 0,
            "[{label}] retry `{retry_dd}` failed: err={:?}",
            retried_dd.stderr
        );
        let ok_env = parse_json(retried_dd.stdout.trim()).expect("retry dash must return JSON");
        assert_eq!(ok_env.get("ok"), Some(&JsonVal::Bool(true)));
        let sent_dd = recorded.lock().unwrap().last().expect("sent dd").clone();
        assert_eq!(sent_dd.2.get("subject"), Some(&JsonVal::s(subj)));
        assert_eq!(sent_dd.2.get("idempotency_key"), Some(&JsonVal::s(&lost_k)));
    }

    // Mismatched `request_id` AND truncated (mid-frame EOF) replies across read-only & mutating
    // `fos mail` commands MUST fail closed (exit 7 for reads, exit 11 for writes; never exit 0).
    let bad_wire_cases = [
        (
            "mismatched-request-id",
            r#"{"ok":true,"meta":{"request_id":"wrong-id","posture":"COOPERATIVE_GATE"},"data":{}}"#
                .to_string() + "\n",
        ),
        (
            "truncated-mid-frame",
            r#"{"ok":true,"meta":{"request_id":"#.to_string(),
        ),
    ];
    for (wire_label, raw_reply) in bad_wire_cases {
        *action.lock().unwrap() = MockAction::Raw(raw_reply);
        for (cmd, expected_exit) in [
            ("fos mail inbox", 7),
            ("fos mail events", 7),
            ("fos mail send bob subj --body hi --actor ann", 11),
            ("fos mail reply msg_1 --body hi --actor bob", 11),
            ("fos mail ack msg_1 --actor bob", 11),
            ("fos mail mark-read msg_1 --actor bob", 11),
        ] {
            let txt = sh.eval_script(cmd).expect("bad wire text");
            assert_eq!(
                txt.exit_code, expected_exit,
                "[{wire_label}] `{cmd}` text expected exit {expected_exit}, got {} out={:?} err={:?}",
                txt.exit_code, txt.stdout, txt.stderr
            );
            assert!(
                txt.stdout.is_empty(),
                "[{wire_label}] `{cmd}` text stdout must be empty: {:?}",
                txt.stdout
            );
            let js = sh
                .eval_script(&format!("{cmd} --json"))
                .expect("bad wire json");
            assert_eq!(
                js.exit_code, expected_exit,
                "[{wire_label}] `{cmd} --json` expected exit {expected_exit}, got {} out={:?} err={:?}",
                js.exit_code, js.stdout, js.stderr
            );
            assert!(js.stderr.is_empty());
            let env = parse_json(js.stdout.trim()).expect("parse bad wire json");
            assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        }
    }

    // Lost reply in `--json` mode on `reply`, `ack`, `mark-read`: exit 11 + complete retry command.
    *action.lock().unwrap() = MockAction::DropReply;
    for (cmd, expected_prefix) in [
        (
            "fos mail reply msg_1 --subject 're: hi' --body ok --actor bob --json",
            "fos mail reply msg_1 --subject 're: hi' --body ok --idem ",
        ),
        (
            "fos mail ack msg_1 --actor bob --json",
            "fos mail ack msg_1 --idem ",
        ),
        (
            "fos mail mark-read msg_1 --actor bob --json",
            "fos mail mark-read msg_1 --idem ",
        ),
    ] {
        recorded.lock().unwrap().clear();
        let r = sh.eval_script(cmd).expect("lost mail json");
        assert_eq!(r.exit_code, 11, "`{cmd}` must exit 11: out={:?}", r.stdout);
        assert!(r.stderr.is_empty());
        let env = parse_json(r.stdout.trim()).expect("parse lost mail json");
        let msg = env
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .unwrap_or("");
        let sent_key = recorded
            .lock()
            .unwrap()
            .last()
            .and_then(|(_, _, a)| a.get("idempotency_key"))
            .and_then(JsonVal::as_str)
            .expect("sent key")
            .to_string();
        assert!(
            msg.contains(expected_prefix) && msg.contains(&sent_key) && msg.contains("--actor bob"),
            "`{cmd}` lost-reply JSON message missing complete retry command:\n{msg}"
        );
    }

    // =========================================================================
    // G. Point 6: MESSAGE_NOT_FOUND -> 3, IDEMPOTENCY_CONFLICT -> 4, foreign session -> 5.
    // =========================================================================
    for (code, class, expected_exit, cmd) in [
        ("MESSAGE_NOT_FOUND", "not_found", 3, "fos mail ack msg_999"),
        (
            "IDEMPOTENCY_CONFLICT",
            "conflict",
            4,
            "fos mail send bob subj --body diff --idem k-dup",
        ),
        (
            "SESSION_MISMATCH",
            "denied",
            5,
            "fos mail inbox --actor bob",
        ),
        (
            "PERMISSION_DENIED",
            "denied",
            5,
            "fos mail events --actor bob",
        ),
    ] {
        *action.lock().unwrap() = MockAction::Err {
            code: code.to_string(),
            class: class.to_string(),
            message: format!("refused with {code}"),
        };
        let txt = sh.eval_script(cmd).expect("refusal text");
        assert_eq!(
            txt.exit_code, expected_exit,
            "`{cmd}` ({code}) text must exit {expected_exit}, got {} err={:?}",
            txt.exit_code, txt.stderr
        );
        assert!(txt.stdout.is_empty());
        assert!(txt.stderr.contains(code));

        let js = sh
            .eval_script(&format!("{cmd} --json"))
            .expect("refusal json");
        assert_eq!(
            js.exit_code, expected_exit,
            "`{cmd} --json` ({code}) must exit {expected_exit}, got {} out={:?}",
            js.exit_code, js.stdout
        );
        assert!(js.stderr.is_empty());
        let env = parse_json(js.stdout.trim()).expect("parse refusal json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some(code)
        );
    }
}

#[test]
fn fos_59528_fos_sh_socket_path_limit_exact_and_one_over() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use nervec::plane_session::UNIX_SOCKET_PATH_MAX_BYTES;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::process::Command;
    use std::thread;

    let base = PathBuf::from(format!("/tmp/fs59528-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&base));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&base)
        .expect("create base dir");
    let canon_base = std::fs::canonicalize(&base).expect("canonicalize base");
    let sess_dir = canon_base.join("sess");
    std::fs::create_dir_all(&sess_dir).expect("create sess dir");

    let sock_name = "s.sock";
    let prefix_len = canon_base.as_os_str().as_bytes().len() + 1;
    let suffix_len = 1 + sock_name.len();
    assert!(
        UNIX_SOCKET_PATH_MAX_BYTES > prefix_len + suffix_len,
        "base {} too long for boundary test",
        canon_base.display()
    );
    let exact_dir_len = UNIX_SOCKET_PATH_MAX_BYTES - prefix_len - suffix_len;
    let exact_dir = canon_base.join("e".repeat(exact_dir_len));
    std::fs::create_dir_all(&exact_dir).expect("create exact dir");
    let exact_sock = exact_dir.join(sock_name);
    let over_sock = canon_base
        .join("o".repeat(exact_dir_len + 1))
        .join(sock_name);

    assert_eq!(
        exact_sock.as_os_str().as_bytes().len(),
        UNIX_SOCKET_PATH_MAX_BYTES
    );
    assert_eq!(
        over_sock.as_os_str().as_bytes().len(),
        UNIX_SOCKET_PATH_MAX_BYTES + 1
    );

    let bin = env!("CARGO_BIN_EXE_fos-sh");
    let limit_s = UNIX_SOCKET_PATH_MAX_BYTES.to_string();
    let over_s = (UNIX_SOCKET_PATH_MAX_BYTES + 1).to_string();
    let over_sock_s = over_sock.to_string_lossy().into_owned();

    let assert_refused = |label: &str, out: std::process::Output| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label}: expected exit 2, got {:?}\nstdout={stdout}\nstderr={stderr}",
            out.status.code()
        );
        assert!(stderr.contains("SOCKET_PATH_TOO_LONG"), "{label}: {stderr}");
        assert!(stderr.contains(&over_sock_s), "{label}: {stderr}");
        assert!(stderr.contains(&over_s), "{label}: {stderr}");
        assert!(stderr.contains(&limit_s), "{label}: {stderr}");
        assert!(stderr.contains("shorter"), "{label}: {stderr}");
        assert!(!stderr.contains("PLANE_UNAVAILABLE"), "{label}: {stderr}");
        assert!(!stderr.contains("FFSD_UNAVAILABLE"), "{label}: {stderr}");
    };

    // 1. --nerve-sock 1 byte too long
    assert_refused(
        "--nerve-sock",
        Command::new(bin)
            .env_remove("FOS_NERVE_SOCK")
            .env_remove("FOS_FFSD_SOCK")
            .arg("--nerve-sock")
            .arg(&over_sock)
            .args(["-c", "fos situation"])
            .output()
            .expect("run fos-sh --nerve-sock"),
    );

    // 2. FOS_NERVE_SOCK 1 byte too long
    assert_refused(
        "FOS_NERVE_SOCK",
        Command::new(bin)
            .env("FOS_NERVE_SOCK", &over_sock)
            .env_remove("FOS_FFSD_SOCK")
            .args(["-c", "fos situation"])
            .output()
            .expect("run fos-sh FOS_NERVE_SOCK"),
    );

    // 3. --ffsd-sock 1 byte too long
    assert_refused(
        "--ffsd-sock",
        Command::new(bin)
            .env_remove("FOS_NERVE_SOCK")
            .env_remove("FOS_FFSD_SOCK")
            .arg("--ffsd-sock")
            .arg(&over_sock)
            .args(["-c", "pwd"])
            .output()
            .expect("run fos-sh --ffsd-sock"),
    );

    // 4. FOS_FFSD_SOCK 1 byte too long
    assert_refused(
        "FOS_FFSD_SOCK",
        Command::new(bin)
            .env_remove("FOS_NERVE_SOCK")
            .env("FOS_FFSD_SOCK", &over_sock)
            .args(["-c", "pwd"])
            .output()
            .expect("run fos-sh FOS_FFSD_SOCK"),
    );

    // 5. `fos-sh mcp serve --nerve-sock` and `FOS_NERVE_SOCK` 1 byte too long
    assert_refused(
        "mcp serve --nerve-sock",
        Command::new(bin)
            .env_remove("FOS_NERVE_SOCK")
            .env_remove("FOS_PLANE_PROFILE")
            .args(["mcp", "serve", "--nerve-sock"])
            .arg(&over_sock)
            .output()
            .expect("run fos-sh mcp serve --nerve-sock"),
    );
    assert_refused(
        "mcp serve FOS_NERVE_SOCK",
        Command::new(bin)
            .env("FOS_NERVE_SOCK", &over_sock)
            .env_remove("FOS_PLANE_PROFILE")
            .args(["mcp", "serve"])
            .output()
            .expect("run fos-sh mcp serve FOS_NERVE_SOCK"),
    );

    // 6. Exact fit (len == UNIX_SOCKET_PATH_MAX_BYTES): both `--nerve-sock` and
    //    `FOS_NERVE_SOCK` connect and receive a live reply.
    let listener = UnixListener::bind(&exact_sock).expect("bind exact-fit mock nerve.sock");
    let srv = thread::spawn(move || {
        for _ in 0..2 {
            let (mut conn, _) = listener.accept().expect("accept exact-fit client");
            let mut line = String::new();
            BufReader::new(conn.try_clone().expect("clone stream"))
                .read_line(&mut line)
                .expect("read request");
            let req = parse_json(line.trim()).expect("parse request");
            let req_id = req
                .get("request_id")
                .and_then(JsonVal::as_str)
                .expect("request_id");
            assert_eq!(
                req.get("method").and_then(JsonVal::as_str),
                Some("exposure.status")
            );
            let resp = format!(
                "{{\"ok\":true,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{\"available\":200,\"spent\":0,\"unsettled_exposure_total\":0,\"conserved\":true,\"live_capture_seq\":1}}}}\n"
            );
            conn.write_all(resp.as_bytes()).expect("write reply");
        }
    });

    let flag_ok = Command::new(bin)
        .env_remove("FOS_NERVE_SOCK")
        .env_remove("FOS_FFSD_SOCK")
        .env("FOS_SESSION_DIR", &sess_dir)
        .arg("--nerve-sock")
        .arg(&exact_sock)
        .args(["-c", "fos exposure status --json"])
        .output()
        .expect("run exact-fit --nerve-sock");
    assert_eq!(
        flag_ok.status.code(),
        Some(0),
        "exact-fit --nerve-sock failed: stdout={} stderr={}",
        String::from_utf8_lossy(&flag_ok.stdout),
        String::from_utf8_lossy(&flag_ok.stderr)
    );
    let flag_json =
        parse_json(String::from_utf8_lossy(&flag_ok.stdout).trim()).expect("parse flag ok");
    assert_eq!(flag_json.get("ok").and_then(JsonVal::as_bool), Some(true));

    let env_ok = Command::new(bin)
        .env("FOS_NERVE_SOCK", &exact_sock)
        .env_remove("FOS_FFSD_SOCK")
        .env("FOS_SESSION_DIR", &sess_dir)
        .args(["-c", "fos exposure status --json"])
        .output()
        .expect("run exact-fit FOS_NERVE_SOCK");
    assert_eq!(
        env_ok.status.code(),
        Some(0),
        "exact-fit FOS_NERVE_SOCK failed: stdout={} stderr={}",
        String::from_utf8_lossy(&env_ok.stdout),
        String::from_utf8_lossy(&env_ok.stderr)
    );
    let env_json =
        parse_json(String::from_utf8_lossy(&env_ok.stdout).trim()).expect("parse env ok");
    assert_eq!(env_json.get("ok").and_then(JsonVal::as_bool), Some(true));

    srv.join().expect("mock server thread");
    drop(std::fs::remove_dir_all(&base));
}

/// No log of the plane needs anybody.
fn logs_in_order() -> fos_sh::plane_client::JsonVal {
    use fos_sh::plane_client::JsonVal;
    JsonVal::obj(vec![
        ("not_writable", JsonVal::Arr(vec![])),
        ("lost_refusals", JsonVal::Arr(vec![])),
        ("cut_lines", JsonVal::Arr(vec![])),
    ])
}

fn mock_doctor_reply(
    overall_status: &str,
    findings: Vec<fos_sh::plane_client::JsonVal>,
) -> fos_sh::plane_client::JsonVal {
    use fos_sh::plane_client::JsonVal;
    JsonVal::obj(vec![
        ("overall_status", JsonVal::s(overall_status)),
        ("services_ready", JsonVal::Int(1)),
        ("services_total", JsonVal::Int(1)),
        ("observed_reads", JsonVal::Int(4)),
        ("observed_writes", JsonVal::Int(0)),
        ("tree_unchanged", JsonVal::Bool(true)),
        ("findings", JsonVal::Arr(findings)),
        ("logs", logs_in_order()),
    ])
}

#[test]
fn fos_3a9uy_doctor_passed_exits_0() {
    use fos_sh::plane_client::{JsonVal, parse_json};

    let server = MockPlaneServer::start("doc-pass", |req_id, method, _| {
        assert_eq!(method, "plane.doctor");
        let findings = vec![
            JsonVal::obj(vec![
                ("check_id", JsonVal::s("witness_chain_integrity")),
                ("invariant", JsonVal::s("FOS-INV-14")),
                ("severity", JsonVal::s("info")),
                ("status", JsonVal::s("passed")),
                ("detail", JsonVal::s("witness chain valid")),
                ("repair_action", JsonVal::Null),
                ("missing_prerequisites", JsonVal::Arr(vec![])),
            ]),
            JsonVal::obj(vec![
                ("check_id", JsonVal::s("depot_object_integrity")),
                ("invariant", JsonVal::s("FOS-INV-17")),
                ("severity", JsonVal::s("info")),
                ("status", JsonVal::s("did-not-run")),
                ("detail", JsonVal::s("depot directory absent")),
                ("repair_action", JsonVal::Null),
                (
                    "missing_prerequisites",
                    JsonVal::Arr(vec![JsonVal::s("depot")]),
                ),
            ]),
        ];
        mock_ok_envelope(req_id, mock_doctor_reply("passed", findings))
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let txt = sh.eval_script("fos doctor").expect("doctor passed txt");
    assert_eq!(txt.exit_code, 0, "err={:?}", txt.stderr);
    assert!(txt.stderr.is_empty(), "err={:?}", txt.stderr);
    assert!(
        txt.stdout.contains("doctor status=passed") && txt.stdout.contains("checks=2 issues=1"),
        "out={:?}",
        txt.stdout
    );

    let js = sh
        .eval_script("fos doctor --json")
        .expect("doctor passed json");
    assert_eq!(js.exit_code, 0, "err={:?}", js.stderr);
    assert!(js.stderr.is_empty(), "err={:?}", js.stderr);
    let env = parse_json(js.stdout.trim()).expect("parse doctor passed json");
    assert_eq!(env.get("ok"), Some(&JsonVal::Bool(true)));
    assert_eq!(
        env.get("data")
            .and_then(|d| d.get("overall_status"))
            .and_then(JsonVal::as_str),
        Some("passed")
    );
}

/// What a doctor and an approval tell an agent is less than what they tell a person
/// (mail #59941). The shell shows it, and invents nothing for what is not there.
#[test]
fn fos_59941_a_shortened_answer_is_an_answer() {
    use fos_sh::plane_client::JsonVal;

    let server = MockPlaneServer::start("short", |req_id, method, req| {
        let asked = req.get("args").and_then(|args| args.get("operation_id"));
        let data = match (method, asked.and_then(JsonVal::as_str)) {
            ("plane.doctor", _) => {
                let findings = vec![
                    JsonVal::obj(vec![
                        ("check_id", JsonVal::s("depot_object_integrity")),
                        ("invariant", JsonVal::s("FOS-INV-17")),
                        ("severity", JsonVal::s("info")),
                        ("status", JsonVal::s("passed")),
                        ("detail", JsonVal::s("in order")),
                        ("repair_action", JsonVal::Null),
                    ]),
                    JsonVal::obj(vec![
                        ("check_id", JsonVal::s("atlas_witness_agreement")),
                        ("invariant", JsonVal::s("FOS-INV-14")),
                        ("severity", JsonVal::s("critical")),
                        ("status", JsonVal::s("failed")),
                        ("detail", JsonVal::s("not in order")),
                        ("repair_action", JsonVal::s("rebuild_atlas")),
                    ]),
                ];
                JsonVal::obj(vec![
                    ("overall_status", JsonVal::s("failed")),
                    ("services_ready", JsonVal::Int(1)),
                    ("services_total", JsonVal::Int(1)),
                    ("observed_writes", JsonVal::Int(0)),
                    ("tree_unchanged", JsonVal::Bool(true)),
                    ("findings", JsonVal::Arr(findings)),
                    (
                        "logs",
                        JsonVal::obj(vec![
                            (
                                "not_writable",
                                JsonVal::Arr(vec![JsonVal::obj(vec![
                                    ("store", JsonVal::s("witness.log")),
                                    ("reason", JsonVal::s("it takes no change now")),
                                ])]),
                            ),
                            (
                                "lost_refusals",
                                JsonVal::Arr(vec![JsonVal::obj(vec![(
                                    "store",
                                    JsonVal::s("identity-witness.log"),
                                )])]),
                            ),
                            ("cut_lines", JsonVal::Arr(vec![])),
                        ]),
                    ),
                ])
            }
            ("approval.status", Some(name)) => {
                let status = JsonVal::obj(vec![
                    ("operation_id", JsonVal::s(name)),
                    ("admitted_count", JsonVal::Int(1)),
                    ("consumed", JsonVal::Bool(false)),
                    ("ready_for_execution", JsonVal::Bool(true)),
                    ("expires_at_ms", JsonVal::Int(1)),
                ]);
                let reply = mock_ok_envelope(req_id, status);
                let warned = r#""warnings":[{"code":"REQUEST_OF_ANOTHER","message":"not yours"}]"#;
                return match name {
                    "theirs" => reply.replacen(r#""warnings":[]"#, warned, 1),
                    _ => reply,
                };
            }
            other => panic!("unexpected {other:?}"),
        };
        mock_ok_envelope(req_id, data)
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let doctor = sh.eval_script("fos doctor").expect("doctor");
    assert_eq!(doctor.exit_code, 13, "err={:?}", doctor.stderr);
    assert!(
        doctor
            .stdout
            .contains("services_ready=1/1 reads=withheld writes=0")
            && doctor
                .stdout
                .contains("repair=rebuild_atlas detail=not in order")
            && doctor.stdout.ends_with(
                "log=witness.log writable=false reason=it takes no change now\n\
                 log=identity-witness.log lost_refusals=true\n"
            ),
        "out={:?}",
        doctor.stdout
    );
    for wrong in ["fos doctor --full --full", "fos doctor now"] {
        let refused = sh.eval_script(wrong).expect("usage");
        assert_eq!(refused.exit_code, 2, "{wrong}: out={:?}", refused.stdout);
        assert!(refused.stdout.is_empty() && refused.stderr.contains("usage: fos doctor"));
    }
    for wrong in [
        "fos approval list --full --full",
        "fos approval list op1",
        "fos approval status --full",
        "fos approval status op1 op2",
    ] {
        let refused = sh.eval_script(wrong).expect("usage");
        assert_eq!(refused.exit_code, 2, "{wrong}: out={:?}", refused.stdout);
        assert!(refused.stdout.is_empty() && refused.stderr.contains("usage: fos approval"));
    }

    let foreign = sh
        .eval_script("fos approval status theirs")
        .expect("status");
    assert_eq!(foreign.exit_code, 0, "err={:?}", foreign.stderr);
    assert!(
        foreign
            .stdout
            .contains("consumed=false ready=true method=- target=-"),
        "out={:?}",
        foreign.stdout
    );
    assert!(foreign.stderr.contains("REQUEST_OF_ANOTHER"));
    // The same without the warning is a reply with a hole.
    let torn = sh.eval_script("fos approval status torn").expect("status");
    assert_eq!(torn.exit_code, 14, "out={:?}", torn.stdout);
    assert!(torn.stderr.contains("MALFORMED_REPLY") && torn.stderr.contains("effect"));
}

#[test]
fn fos_3a9uy_doctor_failed_exits_13_with_full_stdout() {
    use fos_sh::plane_client::{JsonVal, parse_json};

    let server = MockPlaneServer::start("doc-fail", |req_id, method, _| {
        assert_eq!(method, "plane.doctor");
        let findings = vec![JsonVal::obj(vec![
            ("check_id", JsonVal::s("atlas_witness_agreement")),
            ("invariant", JsonVal::s("FOS-INV-15")),
            ("severity", JsonVal::s("error")),
            ("status", JsonVal::s("failed")),
            ("detail", JsonVal::s("atlas.view corrupted")),
            ("repair_action", JsonVal::s("rebuild_atlas")),
            ("missing_prerequisites", JsonVal::Arr(vec![])),
        ])];
        mock_ok_envelope(req_id, mock_doctor_reply("failed", findings))
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let txt = sh.eval_script("fos doctor").expect("doctor failed txt");
    assert_eq!(
        txt.exit_code, 13,
        "failed doctor must exit 13 (findings): out={:?} err={:?}",
        txt.stdout, txt.stderr
    );
    assert!(txt.stderr.is_empty(), "err={:?}", txt.stderr);
    assert!(
        txt.stdout.contains("doctor status=failed")
            && txt.stdout.contains("atlas_witness_agreement")
            && txt.stdout.contains("repair=rebuild_atlas"),
        "failed doctor text output must remain complete on stdout: {:?}",
        txt.stdout
    );

    let js = sh
        .eval_script("fos doctor --json")
        .expect("doctor failed json");
    assert_eq!(
        js.exit_code, 13,
        "failed doctor --json must exit 13 (findings): out={:?} err={:?}",
        js.stdout, js.stderr
    );
    assert!(js.stderr.is_empty(), "err={:?}", js.stderr);
    let env = parse_json(js.stdout.trim()).expect("parse doctor failed json");
    assert_eq!(
        env.get("data")
            .and_then(|d| d.get("overall_status"))
            .and_then(JsonVal::as_str),
        Some("failed")
    );
}

/// A verdict of the doctor in which nothing passed is no answer (7). If another check passed, it is
/// a partial one (10).
#[test]
fn fos_3a9uy_doctor_did_not_run_exits_7_or_10_with_full_stdout() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let one_passed = Arc::new(AtomicBool::new(false));
    let one_passed_bg = Arc::clone(&one_passed);
    let server = MockPlaneServer::start("doc-dnr", move |req_id, method, _| {
        use fos_sh::plane_client::JsonVal;
        assert_eq!(method, "plane.doctor");
        let mut findings = vec![JsonVal::obj(vec![
            ("check_id", JsonVal::s("witness_chain_integrity")),
            ("invariant", JsonVal::s("FOS-INV-14")),
            ("severity", JsonVal::s("warning")),
            ("status", JsonVal::s("did-not-run")),
            ("detail", JsonVal::s("cannot read witness.log: EACCES")),
            ("repair_action", JsonVal::Null),
            (
                "missing_prerequisites",
                JsonVal::Arr(vec![JsonVal::s("read_permission:witness.log")]),
            ),
        ])];
        if one_passed_bg.load(Ordering::Acquire) {
            findings.push(JsonVal::obj(vec![
                ("check_id", JsonVal::s("lease_table")),
                ("invariant", JsonVal::s("FOS-INV-15")),
                ("severity", JsonVal::s("info")),
                ("status", JsonVal::s("passed")),
                ("detail", JsonVal::s("4 leases")),
                ("repair_action", JsonVal::Null),
                ("missing_prerequisites", JsonVal::Arr(vec![])),
            ]));
        }
        mock_ok_envelope(req_id, mock_doctor_reply("did-not-run", findings))
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());
    for (passed, code) in [(false, 7), (true, 10)] {
        one_passed.store(passed, Ordering::Release);
        check_did_not_run_doctor(&mut sh, code);
    }
}

fn check_did_not_run_doctor(sh: &mut ShellState, code: i32) {
    use fos_sh::plane_client::{JsonVal, parse_json};

    let txt = sh.eval_script("fos doctor").expect("doctor dnr txt");
    assert_eq!(
        txt.exit_code, code,
        "did-not-run doctor: out={:?} err={:?}",
        txt.stdout, txt.stderr
    );
    assert!(txt.stderr.is_empty(), "err={:?}", txt.stderr);
    assert!(
        txt.stdout.contains("doctor status=did-not-run")
            && txt.stdout.contains("missing=[read_permission:witness.log]"),
        "did-not-run doctor text output must remain complete on stdout: {:?}",
        txt.stdout
    );

    let js = sh
        .eval_script("fos doctor --json")
        .expect("doctor dnr json");
    assert_eq!(
        js.exit_code, code,
        "did-not-run doctor --json: out={:?} err={:?}",
        js.stdout, js.stderr
    );
    assert!(js.stderr.is_empty(), "err={:?}", js.stderr);
    let env = parse_json(js.stdout.trim()).expect("parse doctor dnr json");
    assert_eq!(
        env.get("data")
            .and_then(|d| d.get("overall_status"))
            .and_then(JsonVal::as_str),
        Some("did-not-run")
    );
}

#[test]
fn fos_3a9uy_doctor_unknown_status_exits_14_malformed() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    let mode = Arc::new(Mutex::new(("ok".to_string(), "passed".to_string())));
    let mode_bg = Arc::clone(&mode);
    let server = MockPlaneServer::start("doc-unk", move |req_id, method, _| {
        assert_eq!(method, "plane.doctor");
        let (overall, fst) = mode_bg.lock().unwrap().clone();
        let findings = vec![JsonVal::obj(vec![
            ("check_id", JsonVal::s("chk1")),
            ("invariant", JsonVal::s("FOS-INV-14")),
            ("severity", JsonVal::s("info")),
            ("status", JsonVal::s(&fst)),
            ("detail", JsonVal::s("detail")),
            ("repair_action", JsonVal::Null),
            ("missing_prerequisites", JsonVal::Arr(vec![])),
        ])];
        mock_ok_envelope(req_id, mock_doctor_reply(&overall, findings))
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    for (overall, fst, expected_field) in [
        ("ok", "passed", "overall_status"),
        ("degraded", "passed", "overall_status"),
        ("", "passed", "overall_status"),
        ("passed", "broken", "status"),
    ] {
        *mode.lock().unwrap() = (overall.to_string(), fst.to_string());
        let txt = sh.eval_script("fos doctor").expect("doctor unknown txt");
        assert_eq!(
            (txt.exit_code, txt.stdout.as_str()),
            (14, ""),
            "unknown status ({overall}/{fst}) must exit 14 with empty stdout, err={:?}",
            txt.stderr
        );
        assert!(
            txt.stderr.contains("MALFORMED_REPLY") && txt.stderr.contains(expected_field),
            "stderr must name MALFORMED_REPLY and `{expected_field}`: {:?}",
            txt.stderr
        );

        let js = sh
            .eval_script("fos doctor --json")
            .expect("doctor unknown json");
        assert_eq!(js.exit_code, 14, "out={:?} err={:?}", js.stdout, js.stderr);
        let env = parse_json(js.stdout.trim()).expect("parse doctor unknown json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some("MALFORMED_REPLY")
        );
    }
}

#[test]
fn fos_fix12_1b_audit_cert_verdicts_and_covers() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    enum Mode {
        Verified,
        Refuted,
        Withheld,
        BogusVerdict,
        MissingCovers,
        BadCoversField,
    }
    let mode = Arc::new(Mutex::new(Mode::Verified));
    let mode_bg = Arc::clone(&mode);
    let server = MockPlaneServer::start("fix12-aud", move |req_id, _method, _| {
        let cur = *mode_bg.lock().unwrap();
        let covers = JsonVal::obj(vec![
            ("reads", JsonVal::Bool(true)),
            ("network_sends", JsonVal::Bool(false)),
            ("changes_past_this_server", JsonVal::Bool(false)),
            (
                "changes_through_this_server_under",
                JsonVal::Arr(vec![JsonVal::s("/ws/a"), JsonVal::s("/ws/b")]),
            ),
        ]);
        let data = match cur {
            Mode::Verified => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Verified")),
                ("receipt_count", JsonVal::Int(2)),
                ("reason", JsonVal::Null),
                ("covers", covers),
            ]),
            Mode::Refuted => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Refuted")),
                ("receipt_count", JsonVal::Int(3)),
                ("reason", JsonVal::s("unauthorized_sink")),
                ("covers", covers),
            ]),
            Mode::Withheld => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Withheld")),
                ("receipt_count", JsonVal::Int(1)),
                ("reason", JsonVal::s("sends_not_recorded")),
                ("covers", covers),
            ]),
            Mode::BogusVerdict => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Bogus")),
                ("receipt_count", JsonVal::Int(1)),
                ("reason", JsonVal::s("weird")),
                ("covers", covers),
            ]),
            Mode::MissingCovers => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Verified")),
                ("receipt_count", JsonVal::Int(1)),
                ("reason", JsonVal::Null),
            ]),
            Mode::BadCoversField => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Verified")),
                ("receipt_count", JsonVal::Int(1)),
                ("reason", JsonVal::Null),
                (
                    "covers",
                    JsonVal::obj(vec![
                        ("reads", JsonVal::Bool(false)),
                        ("network_sends", JsonVal::Bool(false)),
                        ("changes_past_this_server", JsonVal::Bool(false)),
                        (
                            "changes_through_this_server_under",
                            JsonVal::Arr(vec![JsonVal::Int(7)]),
                        ),
                    ]),
                ),
            ]),
        };
        mock_ok_envelope(req_id, data)
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    for cmd in [
        "fos audit use-cert alice",
        "fos audit non-use-cert alice /sec",
    ] {
        for (m, want_exit, want_verdict) in [
            (Mode::Verified, 0, "Verified"),
            (Mode::Refuted, 13, "Refuted"),
            (Mode::Withheld, 15, "Withheld"),
        ] {
            *mode.lock().unwrap() = m;
            let txt = sh.eval_script(cmd).expect("audit txt");
            assert_eq!(
                txt.exit_code, want_exit,
                "`{cmd}` {want_verdict} must exit {want_exit}: out={:?} err={:?}",
                txt.stdout, txt.stderr
            );
            assert!(txt.stderr.is_empty(), "err={:?}", txt.stderr);
            assert!(
                txt.stdout.contains(&format!("verdict={want_verdict}"))
                    && txt.stdout.contains(
                        "covers=reads=true,network_sends=false,changes_past_this_server=false,under=[/ws/a,/ws/b]"
                    )
                    && !txt.stdout.contains("covers=reported-sends")
                    && !txt.stdout.contains("covers=changes-through-this-server"),
                "stdout must render real covers and full verdict output: {:?}",
                txt.stdout
            );

            let js = sh
                .eval_script(&format!("{cmd} --json"))
                .expect("audit json");
            assert_eq!(
                js.exit_code, want_exit,
                "out={:?} err={:?}",
                js.stdout, js.stderr
            );
            assert!(js.stderr.is_empty(), "err={:?}", js.stderr);
            let env = parse_json(js.stdout.trim()).expect("parse audit json");
            assert_eq!(
                env.get("data")
                    .and_then(|d| d.get("verdict"))
                    .and_then(JsonVal::as_str),
                Some(want_verdict)
            );
        }

        for bad_mode in [
            Mode::BogusVerdict,
            Mode::MissingCovers,
            Mode::BadCoversField,
        ] {
            *mode.lock().unwrap() = bad_mode;
            let bad = sh.eval_script(cmd).expect("audit malformed");
            assert_eq!(
                (bad.exit_code, bad.stdout.as_str()),
                (14, ""),
                "err={:?}",
                bad.stderr
            );
            assert!(
                bad.stderr.contains("MALFORMED_REPLY"),
                "err={:?}",
                bad.stderr
            );
        }
    }
}

#[test]
fn fos_fix12_1b_anchor_as_of_unknown_verified_and_malformed() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    enum Mode {
        VerifiedFromPlane,
        UnknownUncapturedLive,
        UnknownHistoryTruncated,
        UnknownFutureCut,
        UnknownBogusReason,
        UnknownMissingReason,
        BogusOutcome,
    }
    let h = format!("blake3:{}", "12".repeat(32));
    let h_bg = h.clone();
    let mode = Arc::new(Mutex::new(Mode::VerifiedFromPlane));
    let mode_bg = Arc::clone(&mode);
    let server = MockPlaneServer::start("fix12-asof", move |req_id, method, _| {
        assert_eq!(method, "anchor.as-of");
        let data = match *mode_bg.lock().unwrap() {
            Mode::VerifiedFromPlane => JsonVal::obj(vec![
                ("outcome", JsonVal::s("Verified")),
                ("cut_seq", JsonVal::Int(9)),
                ("table", JsonVal::s("witness")),
                ("cut_hash", JsonVal::s(&h_bg)),
                ("result_hash", JsonVal::s(&h_bg)),
            ]),
            Mode::UnknownUncapturedLive => JsonVal::obj(vec![
                ("outcome", JsonVal::s("Unknown")),
                ("reason_kind", JsonVal::s("UncapturedLiveTable")),
                ("detail", JsonVal::s("live table `live_sockets` uncaptured")),
                ("head_seq", JsonVal::Int(42)),
            ]),
            Mode::UnknownHistoryTruncated => JsonVal::obj(vec![
                ("outcome", JsonVal::s("Unknown")),
                ("reason_kind", JsonVal::s("HistoryTruncated")),
                ("detail", JsonVal::s("requested_seq=0 < retention_floor=1")),
                ("head_seq", JsonVal::Int(42)),
            ]),
            Mode::UnknownFutureCut => JsonVal::obj(vec![
                ("outcome", JsonVal::s("Unknown")),
                ("reason_kind", JsonVal::s("FutureCut")),
                ("detail", JsonVal::s("requested_seq=999 > head_seq=42")),
                ("head_seq", JsonVal::Int(42)),
            ]),
            Mode::UnknownBogusReason => JsonVal::obj(vec![
                ("outcome", JsonVal::s("Unknown")),
                ("reason_kind", JsonVal::s("SomethingElse")),
                ("detail", JsonVal::s("unexpected")),
            ]),
            Mode::UnknownMissingReason => JsonVal::obj(vec![("outcome", JsonVal::s("Unknown"))]),
            Mode::BogusOutcome => JsonVal::obj(vec![("outcome", JsonVal::s("Known"))]),
        };
        mock_ok_envelope(req_id, data)
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // Verified prints plane's cut_seq and table (9 / witness), not CLI args (1 / atlas).
    *mode.lock().unwrap() = Mode::VerifiedFromPlane;
    let ok = sh
        .eval_script("fos anchor as-of 1")
        .expect("as-of verified");
    assert_eq!(ok.exit_code, 0, "err={:?}", ok.stderr);
    assert!(
        ok.stdout
            .contains("cut=9 table=witness outcome=Verified cut_hash=blake3:121212121"),
        "must render plane fields instead of CLI echo: {:?}",
        ok.stdout
    );

    // Unknown follows `reason_kind`: UncapturedLiveTable -> 15 (unsupported),
    // HistoryTruncated & FutureCut -> 3 (not_found), keeping full text and `--json` reply on stdout.
    for (m, cmd, want_exit, want_rkind, want_detail) in [
        (
            Mode::UnknownUncapturedLive,
            "fos anchor as-of 1 --table live_sockets",
            15,
            "UncapturedLiveTable",
            "live table `live_sockets` uncaptured",
        ),
        (
            Mode::UnknownHistoryTruncated,
            "fos anchor as-of 0",
            3,
            "HistoryTruncated",
            "requested_seq=0 < retention_floor=1",
        ),
        (
            Mode::UnknownFutureCut,
            "fos anchor as-of 999",
            3,
            "FutureCut",
            "requested_seq=999 > head_seq=42",
        ),
    ] {
        *mode.lock().unwrap() = m;
        let unk_txt = sh.eval_script(cmd).expect("as-of unknown txt");
        assert_eq!(
            unk_txt.exit_code, want_exit,
            "{want_rkind} must exit {want_exit}: out={:?} err={:?}",
            unk_txt.stdout, unk_txt.stderr
        );
        assert!(unk_txt.stderr.is_empty(), "err={:?}", unk_txt.stderr);
        assert!(
            unk_txt.stdout.contains("outcome=Unknown")
                && unk_txt
                    .stdout
                    .contains(&format!("reason_kind={want_rkind}"))
                && unk_txt.stdout.contains(want_detail),
            "stdout must preserve Unknown reply for {want_rkind}: {:?}",
            unk_txt.stdout
        );

        let unk_js = sh
            .eval_script(&format!("{cmd} --json"))
            .expect("as-of unknown json");
        assert_eq!(
            unk_js.exit_code, want_exit,
            "{want_rkind} --json must exit {want_exit}: out={:?} err={:?}",
            unk_js.stdout, unk_js.stderr
        );
        assert!(unk_js.stderr.is_empty(), "err={:?}", unk_js.stderr);
        let env = parse_json(unk_js.stdout.trim()).expect("parse as-of unknown json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(true)));
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get("outcome"))
                .and_then(JsonVal::as_str),
            Some("Unknown")
        );
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get("reason_kind"))
                .and_then(JsonVal::as_str),
            Some(want_rkind)
        );
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get("head_seq"))
                .and_then(JsonVal::as_i64),
            Some(42)
        );
    }

    // Unknown with unrecognized or missing `reason_kind`, and bogus `outcome`, fail closed exit 14.
    for (bad_mode, expected_field) in [
        (Mode::UnknownBogusReason, "reason_kind"),
        (Mode::UnknownMissingReason, "reason_kind"),
        (Mode::BogusOutcome, "outcome"),
    ] {
        *mode.lock().unwrap() = bad_mode;
        let bad = sh.eval_script("fos anchor as-of 1").expect("as-of bad");
        assert_eq!(
            (bad.exit_code, bad.stdout.as_str()),
            (14, ""),
            "err={:?}",
            bad.stderr
        );
        assert!(
            bad.stderr.contains("MALFORMED_REPLY") && bad.stderr.contains(expected_field),
            "err={:?}",
            bad.stderr
        );
        let bad_js = sh
            .eval_script("fos anchor as-of 1 --json")
            .expect("as-of bad json");
        assert_eq!(bad_js.exit_code, 14, "out={:?}", bad_js.stdout);
        let env = parse_json(bad_js.stdout.trim()).expect("parse as-of bad json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some("MALFORMED_REPLY")
        );
    }
}

#[test]
fn fos_fix12_1b_false_integrity_flags_exit_14() {
    use fos_sh::plane_client::{JsonVal, parse_json};

    let h = format!("blake3:{}", "34".repeat(32));
    let h_bg = h.clone();
    let server = MockPlaneServer::start("fix12-f14", move |req_id, method, _| {
        let data = match method {
            "exposure.status" => JsonVal::obj(vec![
                ("available", JsonVal::Int(100)),
                ("spent", JsonVal::Int(10)),
                ("unsettled_exposure_total", JsonVal::Int(0)),
                ("conserved", JsonVal::Bool(false)),
                ("live_capture_seq", JsonVal::Int(1)),
            ]),
            "exposure.grant" => JsonVal::obj(vec![
                ("amount", JsonVal::Int(50)),
                ("total_grant", JsonVal::Int(550)),
                ("available", JsonVal::Int(550)),
                ("conserved", JsonVal::Bool(false)),
                ("live_capture_seq", JsonVal::Int(2)),
            ]),
            "graph.query" => JsonVal::obj(vec![
                ("reachable_nodes", JsonVal::Arr(vec![])),
                ("reachable_edges", JsonVal::Arr(vec![])),
                ("fuel_units", JsonVal::Int(1)),
                ("reference_equivalent", JsonVal::Bool(false)),
                ("digest", JsonVal::s(&h_bg)),
            ]),
            "crash.seal-core" => JsonVal::obj(vec![
                ("ciphertext_bytes", JsonVal::Int(64)),
                ("plaintext_absent_in_blob", JsonVal::Bool(false)),
                ("external_egress_bytes", JsonVal::Int(0)),
            ]),
            "config.trial.eval" => JsonVal::obj(vec![
                ("outcome", JsonVal::s("mystery")),
                ("revision", JsonVal::Int(4)),
            ]),
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(req_id, data)
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // Hash/conservation/blob integrity failures stay exit 14 and keep the full reply on stdout
    // and under `--json`.
    let integrity_cases: &[(&str, &str, &str)] = &[
        ("fos exposure status", "conserved=false", "conserved"),
        (
            "fos exposure grant 50 --require-approval ap1",
            "conserved=false",
            "conserved",
        ),
        (
            "fos graph query n1 --scope public",
            "ref_eq=false",
            "reference_equivalent",
        ),
        (
            "echo vk | fos crash seal-core c1",
            "plaintext_absent=false",
            "plaintext_absent_in_blob",
        ),
    ];
    for &(cmd, want_txt, json_flag) in integrity_cases {
        let txt = sh.eval_script(cmd).expect("integrity false txt");
        assert_eq!(
            txt.exit_code, 14,
            "`{cmd}` must exit 14: out={:?} err={:?}",
            txt.stdout, txt.stderr
        );
        assert!(txt.stderr.is_empty(), "`{cmd}` err={:?}", txt.stderr);
        assert!(
            txt.stdout.contains(want_txt),
            "`{cmd}` must keep reply on stdout ({want_txt}), got: {:?}",
            txt.stdout
        );

        let js = sh
            .eval_script(&format!("{cmd} --json"))
            .expect("integrity false json");
        assert_eq!(
            js.exit_code, 14,
            "`{cmd}` --json out={:?} err={:?}",
            js.stdout, js.stderr
        );
        assert!(js.stderr.is_empty(), "`{cmd}` --json err={:?}", js.stderr);
        let env = parse_json(js.stdout.trim()).expect("parse integrity false json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(true)));
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get(json_flag))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
    }

    // Unrecognized `config.trial.eval` outcome remains MALFORMED_REPLY (exit 14, ok: false).
    let te_txt = sh
        .eval_script("fos config trial-eval --confirm")
        .expect("trial-eval bad txt");
    assert_eq!(
        (te_txt.exit_code, te_txt.stdout.as_str()),
        (14, ""),
        "err={:?}",
        te_txt.stderr
    );
    assert!(te_txt.stderr.contains("MALFORMED_REPLY"));
    let te_js = sh
        .eval_script("fos config trial-eval --confirm --json")
        .expect("trial-eval bad json");
    assert_eq!(te_js.exit_code, 14, "out={:?}", te_js.stdout);
    let env = parse_json(te_js.stdout.trim()).expect("parse trial-eval bad json");
    assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
}

#[test]
fn fos_fix12_1b_false_service_checks_exit_13_with_reply() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    let submode = Arc::new(Mutex::new("default".to_string()));
    let submode_bg = Arc::clone(&submode);
    let server = MockPlaneServer::start("fix12-f13", move |req_id, method, _| {
        let cur = submode_bg.lock().unwrap().clone();
        let data = match method {
            "service.start" => JsonVal::obj(vec![
                (
                    "state",
                    JsonVal::s(if cur == "bad_state" {
                        "crashed"
                    } else {
                        "ready"
                    }),
                ),
                ("ping_ok", JsonVal::Bool(cur == "bad_state")),
                ("pid", JsonVal::Int(99)),
                ("region_id", JsonVal::Int(2)),
                ("generation", JsonVal::Int(1)),
                ("active_token", JsonVal::s("tok")),
            ]),
            "service.stop" | "service.fault" => JsonVal::obj(vec![
                ("old_pid", JsonVal::Int(99)),
                ("reaped", JsonVal::Bool(false)),
                ("retired_region", JsonVal::Int(2)),
            ]),
            "service.restart" => JsonVal::obj(vec![
                ("old_pid", JsonVal::Int(99)),
                ("reaped_old", JsonVal::Bool(cur == "bad_ping")),
                ("ping_ok", JsonVal::Bool(cur != "bad_ping")),
                ("new_pid", JsonVal::Int(100)),
                ("old_region", JsonVal::Int(2)),
                ("new_region", JsonVal::Int(3)),
                ("generation", JsonVal::Int(2)),
            ]),
            "service.ping" => JsonVal::obj(vec![
                ("pid", JsonVal::Int(100)),
                ("region_id", JsonVal::Int(3)),
                ("generation", JsonVal::Int(2)),
                ("pong", JsonVal::Bool(false)),
            ]),
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(req_id, data)
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let cases: &[(&str, &str, &[&str], &str, i64)] = &[
        (
            "default",
            "fos service start svc",
            &["started=svc", "ping_ok=false", "pid=99", "region=2"],
            "pid",
            99,
        ),
        (
            "bad_state",
            "fos service start svc",
            &["started=svc", "state=crashed", "pid=99", "region=2"],
            "region_id",
            2,
        ),
        (
            "default",
            "fos service stop svc",
            &["stop=svc", "old_pid=99", "reaped=false", "retired_region=2"],
            "old_pid",
            99,
        ),
        (
            "default",
            "fos service fault svc",
            &[
                "fault=svc",
                "old_pid=99",
                "reaped=false",
                "retired_region=2",
            ],
            "retired_region",
            2,
        ),
        (
            "default",
            "fos service restart svc",
            &[
                "restarted=svc",
                "reaped_old=false",
                "new_pid=100",
                "new_region=3",
            ],
            "new_pid",
            100,
        ),
        (
            "bad_ping",
            "fos service restart svc",
            &[
                "restarted=svc",
                "ping_ok=false",
                "new_pid=100",
                "new_region=3",
            ],
            "new_region",
            3,
        ),
        (
            "default",
            "fos service ping svc",
            &["pong=svc", "ok=false", "pid=100", "region=3"],
            "pid",
            100,
        ),
    ];

    for &(sm, cmd, want_parts, json_int_key, json_int_val) in cases {
        *submode.lock().unwrap() = sm.to_string();
        let txt = sh.eval_script(cmd).expect("findings txt");
        assert_eq!(
            txt.exit_code, 13,
            "`{cmd}` ({sm}) must exit 13 (findings): out={:?} err={:?}",
            txt.stdout, txt.stderr
        );
        assert!(txt.stderr.is_empty(), "`{cmd}` ({sm}) err={:?}", txt.stderr);
        for part in want_parts {
            assert!(
                txt.stdout.contains(part),
                "`{cmd}` ({sm}) stdout missing `{part}`: {:?}",
                txt.stdout
            );
        }

        let js = sh
            .eval_script(&format!("{cmd} --json"))
            .expect("findings json");
        assert_eq!(
            js.exit_code, 13,
            "`{cmd}` ({sm}) --json must exit 13: out={:?} err={:?}",
            js.stdout, js.stderr
        );
        assert!(
            js.stderr.is_empty(),
            "`{cmd}` ({sm}) --json err={:?}",
            js.stderr
        );
        let env = parse_json(js.stdout.trim()).expect("parse findings json");
        assert_eq!(
            env.get("ok"),
            Some(&JsonVal::Bool(true)),
            "`{cmd}` ({sm}) --json must preserve server reply: {}",
            js.stdout
        );
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get(json_int_key))
                .and_then(JsonVal::as_i64),
            Some(json_int_val),
            "`{cmd}` ({sm}) --json missing {json_int_key}={json_int_val}: {}",
            js.stdout
        );
    }
}

#[test]
fn fos_fix12_1b_atlas_rebuild_mismatch_exits_13_and_says_what_was_replaced() {
    use fos_sh::plane_client::{JsonVal, parse_json};

    let server = MockPlaneServer::start("fix12-atl", |req_id, method, req| {
        assert_eq!(method, "atlas.rebuild");
        let mut data = vec![
            ("applied_seq", JsonVal::Int(5)),
            ("matched_live_cut", JsonVal::Bool(false)),
        ];
        let dry_run = req.get("args").and_then(|args| args.get("dry_run"));
        if let Some(dry_run) = dry_run {
            data.push(("dry_run", dry_run.clone()));
        }
        mock_ok_envelope(req_id, JsonVal::obj(data))
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // `matched_live_cut` compares the view in use with the whole log, whatever `--through` says.
    let no_th = sh
        .eval_script("fos atlas rebuild")
        .expect("rebuild mismatch txt");
    assert_eq!(no_th.exit_code, 13, "err={:?}", no_th.stderr);
    assert!(no_th.stderr.is_empty());
    assert!(
        no_th.stdout.contains("matched=false") && no_th.stdout.contains("and was replaced"),
        "out={:?}",
        no_th.stdout
    );

    let no_th_js = sh
        .eval_script("fos atlas rebuild --json")
        .expect("rebuild mismatch json");
    assert_eq!(no_th_js.exit_code, 13, "err={:?}", no_th_js.stderr);
    let env = parse_json(no_th_js.stdout.trim()).expect("parse rebuild json");
    assert_eq!(
        env.get("data")
            .and_then(|d| d.get("matched_live_cut"))
            .and_then(JsonVal::as_bool),
        Some(false)
    );

    let with_th = sh
        .eval_script("fos atlas rebuild --through 3")
        .expect("rebuild --through txt");
    assert_eq!(with_th.exit_code, 13, "err={:?}", with_th.stderr);
    let with_th_js = sh
        .eval_script("fos atlas rebuild --through 3 --json")
        .expect("rebuild --through json");
    assert_eq!(with_th_js.exit_code, 13, "err={:?}", with_th_js.stderr);

    let dry = sh
        .eval_script("fos atlas rebuild --dry-run")
        .expect("rebuild --dry-run");
    assert_eq!(
        dry.exit_code, 13,
        "out={:?} err={:?}",
        dry.stdout, dry.stderr
    );
    assert!(
        dry.stdout.contains("would be rebuilt") && dry.stdout.contains("Nothing was replaced"),
        "out={:?}",
        dry.stdout
    );
}

#[test]
fn fos_fix12_1b_situation_doctor_codes_and_missing_posture() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy)]
    enum Mode {
        DocFailed,
        DocDidNotRun,
        DocPartlyRan,
        DocUnknownStatus,
        DocUnknownFindingStatus,
        DocFailedWithPartialSvc,
        MissingPosture,
        BadPostureType,
    }
    let h = format!("blake3:{}", "56".repeat(32));
    let h_bg = h.clone();
    let mode = Arc::new(Mutex::new(Mode::DocFailed));
    let mode_bg = Arc::clone(&mode);
    let server = MockPlaneServer::start("fix12-sit", move |req_id, method, _| {
        let cur = *mode_bg.lock().unwrap();
        if matches!(cur, Mode::DocFailedWithPartialSvc) && method == "service.list" {
            return format!(
                "{{\"ok\":false,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}},\"error\":{{\"code\":\"PERMISSION_DENIED\",\"class\":\"denied\",\"message\":\"denied\"}}}}"
            );
        }
        let data = match method {
            "service.list" => JsonVal::obj(vec![("services", JsonVal::Arr(vec![]))]),
            "workspace.situation" => JsonVal::obj(vec![
                ("witness_head_seq", JsonVal::Int(5)),
                ("active_leases", JsonVal::Arr(vec![])),
                ("branches", JsonVal::Arr(vec![])),
                ("registered_agents", JsonVal::Int(2)),
                ("atlas_cut_digest", JsonVal::s(&h_bg)),
                (
                    "root_budget",
                    JsonVal::obj(vec![
                        ("available", JsonVal::Int(80)),
                        ("total_grant", JsonVal::Int(100)),
                    ]),
                ),
            ]),
            "crash.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(0)),
                ("harvested_count", JsonVal::Int(0)),
                ("crashes", JsonVal::Arr(vec![])),
            ]),
            "plane.doctor" => match cur {
                Mode::DocFailed | Mode::DocFailedWithPartialSvc => mock_doctor_reply(
                    "failed",
                    vec![JsonVal::obj(vec![
                        ("check_id", JsonVal::s("chk-fail")),
                        ("invariant", JsonVal::s("FOS-INV-15")),
                        ("severity", JsonVal::s("error")),
                        ("status", JsonVal::s("failed")),
                        ("detail", JsonVal::s("broken")),
                        ("repair_action", JsonVal::s("rebuild_atlas")),
                        ("missing_prerequisites", JsonVal::Arr(vec![])),
                    ])],
                ),
                Mode::DocDidNotRun | Mode::DocPartlyRan => {
                    let finding = |id: &str, status: &str, missing: Vec<JsonVal>| {
                        JsonVal::obj(vec![
                            ("check_id", JsonVal::s(id)),
                            ("invariant", JsonVal::s("FOS-INV-14")),
                            ("severity", JsonVal::s("warning")),
                            ("status", JsonVal::s(status)),
                            ("detail", JsonVal::s("a detail")),
                            ("repair_action", JsonVal::Null),
                            ("missing_prerequisites", JsonVal::Arr(missing)),
                        ])
                    };
                    let missing = vec![JsonVal::s("witness")];
                    let mut findings = vec![finding("chk-dnr", "did-not-run", missing)];
                    if matches!(cur, Mode::DocPartlyRan) {
                        findings.push(finding("chk-ok", "passed", vec![]));
                    }
                    mock_doctor_reply("did-not-run", findings)
                }
                Mode::DocUnknownStatus => mock_doctor_reply("degraded", vec![]),
                Mode::DocUnknownFindingStatus => mock_doctor_reply(
                    "passed",
                    vec![JsonVal::obj(vec![
                        ("check_id", JsonVal::s("chk-bad")),
                        ("invariant", JsonVal::s("FOS-INV-14")),
                        ("severity", JsonVal::s("info")),
                        ("status", JsonVal::s("broken")),
                        ("detail", JsonVal::s("weird")),
                        ("repair_action", JsonVal::Null),
                        ("missing_prerequisites", JsonVal::Arr(vec![])),
                    ])],
                ),
                Mode::MissingPosture | Mode::BadPostureType => mock_doctor_reply("passed", vec![]),
            },
            "plane.confinement" => JsonVal::obj(vec![
                ("os", JsonVal::s("linux")),
                ("achieved_level", JsonVal::s("COOPERATIVE_GATE")),
                ("broker_active", JsonVal::Bool(true)),
                ("kernel_fencing", JsonVal::Bool(false)),
            ]),
            "exposure.status" => JsonVal::obj(vec![
                ("available", JsonVal::Int(400)),
                ("spent", JsonVal::Int(10)),
                ("unsettled_exposure_total", JsonVal::Int(0)),
            ]),
            "capsule.assemble" => JsonVal::obj(vec![
                ("witness_seq", JsonVal::Int(5)),
                ("live_capture_seq", JsonVal::Int(5)),
                ("receipt_verified", JsonVal::Bool(true)),
                ("fields", JsonVal::obj(vec![])),
            ]),
            "approval.list" => JsonVal::obj(vec![
                ("waiting_for_decision", JsonVal::Int(0)),
                ("ready_to_use", JsonVal::Int(0)),
                ("total", JsonVal::Int(0)),
                ("truncated", JsonVal::Bool(false)),
                ("others_count", JsonVal::Int(0)),
                ("entries", JsonVal::Arr(vec![])),
            ]),
            "workspace.atlas" => JsonVal::obj(vec![
                ("matched_records", JsonVal::Int(3)),
                (
                    "atlas",
                    JsonVal::obj(vec![("cut_digest", JsonVal::s(&h_bg))]),
                ),
            ]),
            _ => JsonVal::obj(vec![]),
        };
        if matches!(cur, Mode::MissingPosture) {
            return JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("tool_version", JsonVal::s("0.1.0")),
                ("data", data),
                (
                    "meta",
                    JsonVal::obj(vec![("request_id", JsonVal::s(req_id))]),
                ),
            ])
            .to_json_string();
        }
        if matches!(cur, Mode::BadPostureType) {
            return JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("tool_version", JsonVal::s("0.1.0")),
                ("data", data),
                (
                    "meta",
                    JsonVal::obj(vec![
                        ("request_id", JsonVal::s(req_id)),
                        ("posture", JsonVal::Int(42)),
                    ]),
                ),
            ])
            .to_json_string();
        }
        mock_ok_envelope(req_id, data)
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // Every source answered: the whole reply, no error, and the exit code of `fos doctor`.
    for (m, want_exit, verdict) in [
        (Mode::DocFailed, 13, "failed"),
        (Mode::DocDidNotRun, 7, "did-not-run"),
        (Mode::DocPartlyRan, 10, "did-not-run"),
    ] {
        *mode.lock().unwrap() = m;
        let doctor = sh.eval_script("fos doctor").expect("doctor txt");
        assert_eq!(doctor.exit_code, want_exit, "err={:?}", doctor.stderr);

        let txt = sh.eval_script("fos situation").expect("sit txt");
        assert_eq!(txt.exit_code, want_exit, "err={:?}", txt.stderr);
        assert!(
            txt.stdout.contains(&format!("doctor={verdict}")),
            "{:?}",
            txt.stdout
        );
        assert_eq!(
            txt.stderr,
            format!("plane.doctor: overall_status={verdict}. See `fos doctor`\n")
        );

        let js = sh.eval_script("fos situation --json").expect("sit json");
        assert_eq!(js.exit_code, want_exit, "out={:?}", js.stdout);
        assert!(js.stderr.is_empty(), "err={:?}", js.stderr);
        let env = parse_json(js.stdout.trim()).expect("parse sit json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(true)));
        assert_eq!(env.get("error"), None);
        assert_eq!(
            env.get("data")
                .and_then(|data| data.get("degraded"))
                .and_then(|degraded| degraded.get("doctor"))
                .and_then(|doctor| doctor.get("overall_status"))
                .and_then(JsonVal::as_str),
            Some(verdict)
        );
    }

    for (m, want_exit, want_code) in [
        (Mode::DocUnknownStatus, 14, "MALFORMED_REPLY"),
        (Mode::DocUnknownFindingStatus, 14, "MALFORMED_REPLY"),
        (Mode::DocFailedWithPartialSvc, 10, "PARTIAL_SITUATION"),
    ] {
        *mode.lock().unwrap() = m;
        let txt = sh.eval_script("fos situation").expect("sit txt");
        assert_eq!(
            txt.exit_code, want_exit,
            "code={want_code} out={:?} err={:?}",
            txt.stdout, txt.stderr
        );
        assert!(txt.stderr.contains(want_code), "err={:?}", txt.stderr);

        let js = sh.eval_script("fos situation --json").expect("sit json");
        assert_eq!(js.exit_code, want_exit, "out={:?}", js.stdout);
        let env = parse_json(js.stdout.trim()).expect("parse sit json");
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some(want_code)
        );
    }

    // Missing `meta.posture` never fabricates "UNKNOWN": `fos situation` exits 10 with plane.state=unknown,
    // and `fos atlas query` exits 14 (`MALFORMED_REPLY`).
    *mode.lock().unwrap() = Mode::MissingPosture;
    let sit_mp = sh
        .eval_script("fos situation --json")
        .expect("sit missing posture");
    assert_eq!(sit_mp.exit_code, 10, "out={:?}", sit_mp.stdout);
    assert!(
        !sit_mp.stdout.contains("\"UNKNOWN\""),
        "out={:?}",
        sit_mp.stdout
    );
    let env_mp = parse_json(sit_mp.stdout.trim()).expect("parse sit missing posture");
    assert_eq!(
        env_mp
            .get("data")
            .and_then(|d| d.get("plane"))
            .and_then(|p| p.get("state"))
            .and_then(JsonVal::as_str),
        Some("unknown")
    );
    assert_eq!(
        env_mp
            .get("data")
            .and_then(|d| d.get("plane"))
            .and_then(|p| p.get("posture")),
        Some(&JsonVal::Null)
    );

    let atl_mp = sh
        .eval_script("fos atlas query")
        .expect("atlas missing posture");
    assert_eq!(
        (atl_mp.exit_code, atl_mp.stdout.as_str()),
        (14, ""),
        "err={:?}",
        atl_mp.stderr
    );
    assert!(
        atl_mp.stderr.contains("MALFORMED_REPLY"),
        "err={:?}",
        atl_mp.stderr
    );

    // A posture that is no text makes the envelope itself unreadable, as any broken line does.
    *mode.lock().unwrap() = Mode::BadPostureType;
    let atl_bad = sh
        .eval_script("fos atlas query")
        .expect("atlas bad posture");
    assert_eq!((atl_bad.exit_code, atl_bad.stdout.as_str()), (7, ""));
    assert_eq!(
        atl_bad.stderr,
        "TRANSPORT_INTERRUPTED: MALFORMED_REPLY: reply `meta.posture` must be a non-empty string\n"
    );
}

#[test]
fn fos_fix12_item2_dry_run_effect_preview_and_plane_values() {
    use fos_sh::plane_client::JsonVal;
    use std::sync::{Arc, Mutex};

    let h = format!("blake3:{}", "78".repeat(32));
    let h_bg = h.clone();
    let mode = Arc::new(Mutex::new("plane_values".to_string()));
    let mode_bg = Arc::clone(&mode);
    let server = MockPlaneServer::start("fix12-dr", move |req_id, method, _| {
        let cur = mode_bg.lock().unwrap().clone();
        let data = match (method, cur.as_str()) {
            ("service.stop", "dry_bare") => JsonVal::obj(vec![("dry_run", JsonVal::Bool(true))]),
            ("service.stop", "dry_missing_target") => JsonVal::obj(vec![
                ("dry_run", JsonVal::Bool(true)),
                ("needs_approval", JsonVal::Bool(true)),
                (
                    "effect",
                    JsonVal::obj(vec![("method", JsonVal::s("service.stop"))]),
                ),
            ]),
            ("service.stop", "dry_missing_needs") => JsonVal::obj(vec![
                ("dry_run", JsonVal::Bool(true)),
                (
                    "effect",
                    JsonVal::obj(vec![
                        ("method", JsonVal::s("service.stop")),
                        ("target", JsonVal::s("svc")),
                    ]),
                ),
            ]),
            ("workspace.budget.carve", "plane_values") => JsonVal::obj(vec![
                ("agent", JsonVal::s("alice")),
                (
                    "child_budget",
                    JsonVal::obj(vec![
                        ("total_grant", JsonVal::Int(25)),
                        ("cleanup_reserve", JsonVal::Int(4)),
                        ("final_turn_reserve", JsonVal::Int(2)),
                    ]),
                ),
                ("root_available_after", JsonVal::Int(75)),
                ("witness_seq", JsonVal::Int(9)),
            ]),
            ("workspace.budget.carve", "missing") => JsonVal::obj(vec![
                ("agent", JsonVal::s("alice")),
                ("root_available_after", JsonVal::Int(75)),
                ("witness_seq", JsonVal::Int(9)),
            ]),
            ("config.rollback", "plane_values") => JsonVal::obj(vec![
                ("revision", JsonVal::Int(8)),
                ("restored_from", JsonVal::Int(7)),
                ("new_head", JsonVal::s(&h_bg)),
            ]),
            ("config.rollback", "missing") => JsonVal::obj(vec![
                ("revision", JsonVal::Int(8)),
                ("new_head", JsonVal::s(&h_bg)),
            ]),
            ("crash.harvest", "plane_values") => JsonVal::obj(vec![
                ("crash_id", JsonVal::s("c9")),
                ("active_slot", JsonVal::s("slot-b")),
                ("harvested_count", JsonVal::Int(2)),
                ("external_egress_bytes", JsonVal::Int(0)),
            ]),
            ("crash.harvest", "missing") => JsonVal::obj(vec![
                ("crash_id", JsonVal::s("c9")),
                ("harvested_count", JsonVal::Int(2)),
                ("external_egress_bytes", JsonVal::Int(0)),
            ]),
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(req_id, data)
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // Item 2 #1: EffectPreview `--dry-run` refuses omitted `effect`, `effect.target`, `needs_approval`.
    for bad_dry in ["dry_bare", "dry_missing_target", "dry_missing_needs"] {
        *mode.lock().unwrap() = bad_dry.to_string();
        let r = sh
            .eval_script("fos service stop svc --dry-run")
            .expect("bad dry-run");
        assert_eq!(
            (r.exit_code, r.stdout.as_str()),
            (14, ""),
            "{bad_dry} must exit 14, err={:?}",
            r.stderr
        );
        assert!(r.stderr.contains("MALFORMED_REPLY"), "err={:?}", r.stderr);
    }

    // Item 2 #6: budget carve, config rollback, crash harvest print plane values (never CLI echoes).
    *mode.lock().unwrap() = "plane_values".to_string();
    let bc = sh
        .eval_script("fos budget carve alice 10")
        .expect("budget carve");
    assert_eq!(bc.exit_code, 0, "err={:?}", bc.stderr);
    assert!(
        bc.stdout.contains("amount=25 cleanup=4 final=2"),
        "must print plane child_budget, got: {:?}",
        bc.stdout
    );
    let rb = sh
        .eval_script("fos config rollback 1")
        .expect("config rollback");
    assert_eq!(rb.exit_code, 0, "err={:?}", rb.stderr);
    assert!(
        rb.stdout.contains("restored_from=7"),
        "must print plane restored_from, got: {:?}",
        rb.stdout
    );
    let ch = sh.eval_script("fos crash harvest").expect("crash harvest");
    assert_eq!(ch.exit_code, 0, "err={:?}", ch.stderr);
    assert!(
        ch.stdout.contains("slot=slot-b"),
        "must print plane active_slot, got: {:?}",
        ch.stdout
    );

    *mode.lock().unwrap() = "missing".to_string();
    for cmd in [
        "fos budget carve alice 10",
        "fos config rollback 1",
        "fos crash harvest",
    ] {
        let r = sh.eval_script(cmd).expect("missing plane field");
        assert_eq!(
            (r.exit_code, r.stdout.as_str()),
            (14, ""),
            "`{cmd}` err={:?}",
            r.stderr
        );
        assert!(
            r.stderr.contains("MALFORMED_REPLY"),
            "`{cmd}` err={:?}",
            r.stderr
        );
    }
}

#[test]
fn fos_fix12_item2_stale_zones_printf_bg_and_selftest_nerve_dir() {
    use fos_sh::ext4_volume::Ext4Volume;
    use std::process::Command;

    // Item 2 #4: removing `/var/lib/fos/zones.state` (or remounting an image without it) clears zones.
    let base = std::env::temp_dir().join(format!("fos-fix12-local-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir base");
    let img1 = base.join("root1.ext4");
    let img2 = base.join("root2.ext4");
    Ext4Volume::create_file(&img1, 256, "zroot1").expect("create img1");
    Ext4Volume::create_file(&img2, 256, "zroot2").expect("create img2");

    let mut sh = ShellState::with_ext4_root(img1.clone()).expect("mount img1");
    let c = sh.eval_script("fos zone create z1").expect("create z1");
    assert_eq!(c.exit_code, 0, "err={:?}", c.stderr);
    let rm = sh
        .eval_script("rm /var/lib/fos/zones.state")
        .expect("rm zones.state");
    assert_eq!(rm.exit_code, 0, "err={:?}", rm.stderr);
    let zl = sh.eval_script("fos zone list").expect("zone list after rm");
    assert_eq!(zl.exit_code, 0);
    assert!(
        zl.stdout.trim().is_empty(),
        "stale zone must not remain after zones.state is removed: {:?}",
        zl.stdout
    );
    let zs = sh
        .eval_script("fos zone status z1")
        .expect("zone status after rm");
    assert_eq!(
        zs.exit_code, 3,
        "deleted zone must exit 3: out={:?}",
        zs.stdout
    );

    // Remounting another image without zones.state also clears in-memory zones.
    assert_eq!(sh.eval_script("fos zone create z2").unwrap().exit_code, 0);
    sh.mount_ext4_root(img2.clone()).expect("mount img2");
    let zl2 = sh
        .eval_script("fos zone list")
        .expect("zone list after remount");
    assert!(
        zl2.stdout.trim().is_empty(),
        "remounting image without zones.state must clear prior zones: {:?}",
        zl2.stdout
    );

    // Item 2 #8: `printf '%d'` fails closed on invalid number, keeps POSIX 0 only when absent.
    let bad_p = sh
        .eval_script("printf '%d\\n' notanumber")
        .expect("printf bad");
    assert_eq!(
        bad_p.exit_code, 1,
        "out={:?} err={:?}",
        bad_p.stdout, bad_p.stderr
    );
    assert!(
        bad_p.stdout.is_empty(),
        "must not print fake 0: {:?}",
        bad_p.stdout
    );
    assert!(
        bad_p.stderr.contains("invalid number"),
        "err={:?}",
        bad_p.stderr
    );

    let abs_p = sh.eval_script("printf '%d\\n'").expect("printf absent");
    assert_eq!((abs_p.exit_code, abs_p.stdout.as_str()), (0, "0\n"));
    let neg_p = sh.eval_script("printf '%d\\n' -42").expect("printf neg");
    assert_eq!((neg_p.exit_code, neg_p.stdout.as_str()), (0, "-42\n"));

    // Item 2 #9: background `&` refuses with exit 2 and does not run the command synchronously.
    let bg = sh.eval_script("echo hi &").expect("eval bg");
    assert_eq!(
        (bg.exit_code, bg.stdout.as_str()),
        (2, ""),
        "err={:?}",
        bg.stderr
    );
    assert!(bg.stderr.contains("background"), "err={:?}", bg.stderr);

    // Item 2 #11: `run_run01_self_test(None, ...)` and CLI `--run01-self-test` without `--nerve-dir` fail closed.
    let rep_none = run_run01_self_test(None, "CANARY_NO_MOCK_NERVE");
    assert!(
        rep_none.contains("\"fos_jqm8\":false")
            && rep_none.contains("\"nerve_methods\":0")
            && rep_none.contains("\"all_passed\":false"),
        "None nerve_dir must not pass using an inline mock schema: {rep_none}"
    );
    let bin = env!("CARGO_BIN_EXE_fos-sh");
    let cli_no_dir = Command::new(bin)
        .arg("--run01-self-test")
        .output()
        .expect("run --run01-self-test without --nerve-dir");
    assert_eq!(
        cli_no_dir.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&cli_no_dir.stdout),
        String::from_utf8_lossy(&cli_no_dir.stderr)
    );
    assert!(
        String::from_utf8_lossy(&cli_no_dir.stderr).contains("--nerve-dir"),
        "stderr={}",
        String::from_utf8_lossy(&cli_no_dir.stderr)
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fos_fix12_item2_background_refused_before_execution() {
    let base = std::env::temp_dir().join(format!("fos-fix12-bg-pre-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir bg base");

    let mut sh = ShellState::new();
    let cases: &[(&str, &str)] = &[
        ("top-level list", "touch '{x}'; true & true"),
        (
            "nested list",
            "touch '{x}'; if true; then echo a; true & echo b; fi",
        ),
        ("function body", "touch '{x}'; f() { true & }"),
        (
            "untaken then branch",
            "touch '{x}'; if false; then true & fi",
        ),
        (
            "untaken else branch",
            "touch '{x}'; if true; then true; else true & fi",
        ),
        (
            "untaken while body",
            "touch '{x}'; while false; do true & done",
        ),
        (
            "untaken and-or rhs",
            "touch '{x}'; false && if true; then true & fi",
        ),
        (
            "cmdsubst in untaken branch",
            "touch '{x}'; if false; then echo $(true &); fi",
        ),
    ];

    for (idx, &(label, template)) in cases.iter().enumerate() {
        let marker = base.join(format!("marker-{idx}"));
        let script = template.replace("{x}", &marker.display().to_string());
        let res = sh.eval_script(&script).expect("eval bg script");
        assert_eq!(
            (res.exit_code, res.stdout.as_str()),
            (2, ""),
            "{label}: expected exit 2 with empty stdout, err={:?}",
            res.stderr
        );
        assert!(
            res.stderr.contains("background"),
            "{label}: stderr must mention background: {:?}",
            res.stderr
        );
        assert!(
            !marker.exists(),
            "{label}: preceding `touch` must not execute when script contains `&`"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fos_fix12_item2_ffsd_malformed_watch_and_lease_exit_14() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let sock = PathBuf::from(format!("/tmp/fos-fix12-ffsd-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind fake ffsd");
    let stop = Arc::new(AtomicBool::new(false));
    let mode = Arc::new(Mutex::new("watch_missing_path".to_string()));
    let stop_bg = Arc::clone(&stop);
    let mode_bg = Arc::clone(&mode);
    let srv = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = conn else { break };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone ffsd"));
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let req = parse_json(line.trim()).expect("parse req");
            let op = req.get("op").and_then(JsonVal::as_str).unwrap_or("");
            let cur = mode_bg.lock().unwrap().clone();
            let reply = if op == "ping" {
                r#"{"ok":true,"op":"ping","mount_gen":7,"durable_seq":1,"blocks":64}"#.to_string()
            } else if op == "cat" {
                r#"{"ok":false,"code":"NOT_FOUND","message":"no such file"}"#.to_string()
            } else if op == "watch_poll" {
                let ev = match cur.as_str() {
                    "watch_missing_path" => {
                        r#"{"seq":1,"mount_gen":7,"inode":11,"kind":"created"}"#
                    }
                    "watch_missing_digest" => {
                        r#"{"seq":2,"mount_gen":7,"inode":11,"kind":"modified","path":"/a"}"#
                    }
                    "watch_missing_new_path" => {
                        r#"{"seq":3,"mount_gen":7,"inode":11,"kind":"renamed","old_path":"/a"}"#
                    }
                    _ => r#"{"seq":4,"mount_gen":7,"inode":11,"kind":"bogus","path":"/a"}"#,
                };
                format!(
                    r#"{{"ok":true,"op":"watch_poll","mount_gen":7,"durable_seq":1,"watch_id":1,"delivery":"events","head_seq":4,"remaining":0,"events":[{ev}]}}"#
                )
            } else if op == "lease_acquire" {
                if cur == "lease_acq_bad_type" {
                    r#"{"ok":true,"op":"lease_acquire","mount_gen":7,"durable_seq":1,"lease_id":1,"token":"t1","holder":"p5-client","path":"/a","reason":123}"#.to_string()
                } else {
                    r#"{"ok":true,"op":"lease_acquire","mount_gen":7,"durable_seq":1,"lease_id":1,"token":"t1","holder":"p5-client","path":"/a"}"#.to_string()
                }
            } else if op == "lease_list" {
                r#"{"ok":true,"op":"lease_list","mount_gen":7,"durable_seq":1,"leases":[{"lease_id":1,"token":"t1","holder":"p5-client","path":"/a"}]}"#.to_string()
            } else {
                r#"{"ok":false,"code":"BAD_REQUEST","message":"unexpected"}"#.to_string()
            };
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    });

    let mut sh =
        ShellState::with_ffsd_root(sock.clone(), "p5-client".into(), Some(7)).expect("ffsd");
    for (m, cmd) in [
        ("watch_missing_path", "fos watch poll 1"),
        ("watch_missing_digest", "fos watch poll 1"),
        ("watch_missing_new_path", "fos watch poll 1"),
        ("watch_unknown_kind", "fos watch poll 1"),
        ("lease_acq_missing", "fos fs-lease acquire /a"),
        ("lease_acq_bad_type", "fos fs-lease acquire /a"),
        ("lease_list_missing", "fos fs-lease list"),
    ] {
        *mode.lock().unwrap() = m.to_string();
        let r = sh.eval_script(cmd).expect("ffsd malformed");
        assert_eq!(
            (r.exit_code, r.stdout.as_str()),
            (14, ""),
            "{m} (`{cmd}`) must exit 14 with empty stdout, err={:?}",
            r.stderr
        );
        assert!(r.stderr.contains("PROTOCOL_ERROR"), "err={:?}", r.stderr);
    }

    stop.store(true, Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(&sock);
    let _ = srv.join();
    let _ = std::fs::remove_file(&sock);
}

/// An `ffsd` whose answers a test writes. It keeps the names of the operations that came.
struct FakeFfsd {
    sock: PathBuf,
    asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl FakeFfsd {
    fn start(tag: &str, answer: impl Fn(&str) -> String + Send + 'static) -> Self {
        use fos_sh::plane_client::{JsonVal, parse_json};
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        let sock = PathBuf::from(format!("/tmp/fos-ff-{}-{tag}.sock", std::process::id()));
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind fake ffsd");
        let asked = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (asked_bg, stop_bg) = (Arc::clone(&asked), Arc::clone(&stop));
        let handle = std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut stream) = conn else { break };
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().expect("clone ffsd"));
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let req = parse_json(line.trim()).expect("parse ffsd request");
                let op = req.get("op").and_then(JsonVal::as_str).expect("op");
                let reply = if op == "ping" {
                    r#"{"ok":true,"op":"ping","mount_gen":7,"durable_seq":1,"blocks":64}"#.into()
                } else {
                    asked_bg.lock().unwrap().push(op.to_string());
                    answer(op)
                };
                let _ = stream.write_all(format!("{reply}\n").as_bytes());
            }
        });
        Self {
            sock,
            asked,
            stop,
            handle: Some(handle),
        }
    }

    fn shell(&self) -> Result<ShellState, String> {
        ShellState::with_ffsd_root(self.sock.clone(), "t-client".into(), Some(7))
    }

    /// The operations since the last call.
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

impl Drop for FakeFfsd {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&self.sock);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// `ffsd` has a code for a path that names nothing. A refusal with another code can have a text
/// that sounds like it, and the shell must not take the path for a free one.
#[test]
fn fos_3a9uy_on_ffsd_only_the_code_says_that_a_path_names_nothing() {
    let refused =
        |code: &str, text: &str| format!(r#"{{"ok":false,"code":"{code}","message":"{text}"}}"#);
    for (tag, code, text, absent) in [
        ("code", "NOT_FOUND", "gone", true),
        ("file", "FS_ERROR", "no such file: /gone", false),
        (
            "wrapped",
            "FS_ERROR",
            r#"Io(\"no such file: /gone\")"#,
            false,
        ),
        ("entry", "FS_ERROR", "entry `gone` not found", false),
        ("path", "IO_ERROR", "path not found: /gone", false),
    ] {
        let reply = refused(code, text);
        let server = FakeFfsd::start(tag, move |op| match op {
            "cat" => r#"{"ok":false,"code":"NOT_FOUND","message":"no saved zones"}"#.into(),
            "append" => {
                r#"{"ok":true,"op":"append","mount_gen":7,"durable_seq":2,"ino":12,"bytes":0}"#
                    .into()
            }
            _ => reply.clone(),
        });
        let mut sh = server.shell().expect("mount");
        server.asked();

        let rm = sh.eval_script("rm -f /gone").expect("rm");
        assert_eq!(rm.exit_code, i32::from(!absent), "{tag}: {:?}", rm.stderr);
        assert_eq!(rm.stderr.is_empty(), absent, "{tag}: {:?}", rm.stderr);
        assert_eq!(server.asked(), ["rm"], "{tag}");

        // Another client can create the file after `stat`. Only an append keeps its bytes.
        let touch = sh.eval_script("touch /gone").expect("touch");
        assert_eq!(
            touch.exit_code,
            i32::from(!absent),
            "{tag}: {:?}",
            touch.stderr
        );
        let asked: &[&str] = if absent {
            &["stat", "append"]
        } else {
            &["stat"]
        };
        assert_eq!(server.asked(), asked, "{tag}");
        drop(server);

        // Zones that cannot be read are not "no zones": the next change would write over them.
        let reply = refused(code, text);
        let server = FakeFfsd::start(tag, move |_| reply.clone());
        let mounted = server.shell();
        assert_eq!(mounted.is_ok(), absent, "{tag}: {:?}", mounted.err());
    }
}

/// `touch` on an image changes the bytes of the three times. What this shell does not know of an
/// inode stays.
#[test]
fn fos_3a9uy_touch_on_an_image_changes_only_the_times_of_the_inode() {
    use fos_sh::ext4_volume::Ext4Volume;

    let img = std::env::temp_dir().join(format!("fos-touch-bytes-{}.ext4", std::process::id()));
    let mut vol = Ext4Volume::create_file(&img, 256, "touchvol").expect("create ext4");
    vol.write_file("/keep.txt", b"keep").expect("write");
    let ino = vol.stat("/keep.txt").expect("stat").ino as usize;
    drop(vol);

    let mut before = std::fs::read(&img).expect("read image");
    let table = u32::from_le_bytes(before[4096 + 8..4096 + 12].try_into().unwrap()) as usize;
    let inode = table * 4096 + (ino - 1) * 256;
    // The version, the generation, the high bits of the times, the creation time, the project and
    // an extended attribute.
    for at in [0x24, 0x64, 0x84, 0x88, 0x8C, 0x90, 0x94, 0x98, 0x9C, 0xF0] {
        before[inode + at..inode + at + 4].copy_from_slice(&[0xA1, 0xB2, 0xC3, 0x04]);
    }
    std::fs::write(&img, &before).expect("write image");

    let mut sh = ShellState::with_ext4_root(img.clone()).expect("mount ext4");
    let touch = sh.eval_script("touch /keep.txt").expect("touch");
    assert_eq!(touch.exit_code, 0, "{:?}", touch.stderr);
    let after = std::fs::read(&img).expect("read image");
    let word =
        |at: usize| u32::from_le_bytes(after[inode + at..inode + at + 4].try_into().unwrap());
    for at in [0x08, 0x0C, 0x10] {
        assert!(word(at) > 1_750_000_000, "time at {at:#x}: {}", word(at));
    }
    for at in [0x84, 0x88, 0x8C] {
        assert_eq!(word(at), 0, "nanoseconds at {at:#x}");
    }
    let times = [0x08..0x14, 0x84..0x90];
    let changed: Vec<usize> = (0..before.len())
        .filter(|&at| before[at] != after[at])
        .filter(|&at| !(1024..2048).contains(&at))
        .filter(|&at| {
            !times
                .iter()
                .any(|t| at >= inode + t.start && at < inode + t.end)
        })
        .collect();
    assert!(changed.is_empty(), "changed past the times: {changed:?}");
    let reopened = Ext4Volume::open_file(&img).expect("reopen");
    assert_eq!(reopened.read_file("/keep.txt").unwrap(), b"keep");
    std::fs::remove_file(&img).expect("remove image");
}

/// The shell writes an image without a journal and without checksums, so it opens only one that
/// has none.
#[test]
fn fos_3a9uy_an_image_with_features_that_the_shell_does_not_keep_is_refused() {
    use fos_sh::ext4_volume::Ext4Volume;

    let img = std::env::temp_dir().join(format!("fos-features-{}.ext4", std::process::id()));
    drop(Ext4Volume::create_file(&img, 256, "features").expect("create ext4"));
    let raw = std::fs::read(&img).expect("read image");
    std::fs::remove_file(&img).expect("remove image");
    Ext4Volume::open_bytes(&raw).expect("its own image");
    // A journal, resize blocks and indexed directories. Then sparse superblocks and checksums.
    for (at, bit) in [
        (0x5C, 0x4),
        (0x5C, 0x10),
        (0x5C, 0x20),
        (0x64, 0x1),
        (0x64, 0x400),
    ] {
        let mut other = raw.clone();
        let word: &mut [u8] = &mut other[1024 + at..1024 + at + 4];
        let with = u32::from_le_bytes(word.try_into().unwrap()) | bit;
        word.copy_from_slice(&with.to_le_bytes());
        let refused = Ext4Volume::open_bytes(&other).err().unwrap_or_default();
        assert!(
            refused.starts_with("unsupported ext4 geometry"),
            "feature {bit:#x} at {at:#x}: {refused:?}"
        );
    }
}

/// The plane keeps the new token back when the session that asked ended meanwhile. The service
/// runs, so the command succeeded.
#[test]
fn fos_3a9uy_a_restart_whose_token_is_withheld_succeeds() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    let withheld = JsonVal::obj(vec![
        ("state", JsonVal::s("Withheld")),
        (
            "how",
            JsonVal::s("open a new session and call service.token"),
        ),
    ]);
    let other = JsonVal::obj(vec![("state", JsonVal::s("Unknown"))]);
    let token = Arc::new(Mutex::new(JsonVal::Null));
    let token_bg = Arc::clone(&token);
    let server = MockPlaneServer::start("tok-wh", move |req_id, method, _| {
        assert_eq!(method, "service.restart");
        mock_ok_envelope(
            req_id,
            JsonVal::obj(vec![
                ("old_pid", JsonVal::Int(99)),
                ("reaped_old", JsonVal::Bool(true)),
                ("ping_ok", JsonVal::Bool(true)),
                ("new_pid", JsonVal::Int(100)),
                ("old_region", JsonVal::Int(2)),
                ("new_region", JsonVal::Int(3)),
                ("generation", JsonVal::Int(2)),
                ("active_token", token_bg.lock().unwrap().clone()),
            ]),
        )
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());
    for (reply, code, shown) in [
        (JsonVal::s("tok"), 0, "active_token=tok"),
        (JsonVal::Null, 0, "active_token=-"),
        (withheld, 0, "active_token=withheld"),
        (other, 14, "active_token"),
    ] {
        *token.lock().unwrap() = reply.clone();
        let text = sh.eval_script("fos service restart svc").expect("restart");
        assert_eq!(text.exit_code, code, "{:?} {:?}", text.stdout, text.stderr);
        let said = if code == 0 {
            &text.stdout
        } else {
            &text.stderr
        };
        assert!(said.contains(shown), "`{shown}` is not in {said:?}");
        let json = sh
            .eval_script("fos service restart svc --json")
            .expect("restart json");
        assert_eq!(json.exit_code, code, "{:?}", json.stdout);
        if code == 0 {
            let sent = parse_json(json.stdout.trim()).expect("json");
            assert_eq!(
                sent.get("data").and_then(|d| d.get("active_token")),
                Some(&reply)
            );
        }
    }
}

#[test]
fn fos_fix12_item2_touch_real_mtime_host_ext4_and_ffsd_15() {
    use fos_sh::ext4_volume::Ext4Volume;
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::fs::FileTimes;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixListener;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, UNIX_EPOCH};

    let base = std::env::temp_dir().join(format!("fos-fix12-touch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir touch base");

    let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let old_times = FileTimes::new()
        .set_accessed(old_time)
        .set_modified(old_time);

    // 1a. Host regular file: updates both atime and mtime without truncating.
    let host_file = base.join("existing.txt");
    std::fs::write(&host_file, b"keep-host").expect("write host file");
    std::fs::set_times(&host_file, old_times).expect("set old file times");
    let mut host_sh = ShellState::new();
    let th = host_sh
        .eval_script(&format!("touch '{}'", host_file.display()))
        .expect("touch host");
    assert_eq!(th.exit_code, 0, "err={:?}", th.stderr);
    let host_meta = std::fs::metadata(&host_file).unwrap();
    let new_mtime = host_meta
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let new_atime = host_meta
        .accessed()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        new_mtime > 1_750_000_000 && new_atime > 1_750_000_000,
        "host touch must advance both atime ({new_atime}) and mtime ({new_mtime})"
    );
    assert_eq!(std::fs::read(&host_file).unwrap(), b"keep-host");

    // 1b. Read-only 0444 file owned by current user: `set_times` opens nothing, so touch succeeds
    //     and advances both atime and mtime without truncating.
    let ro_file = base.join("readonly.txt");
    std::fs::write(&ro_file, b"ro").expect("write ro file");
    std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).expect("chmod 444");
    std::fs::set_times(&ro_file, old_times).expect("set old 0444 times");
    let tro = host_sh
        .eval_script(&format!("touch '{}'", ro_file.display()))
        .expect("touch 0444");
    assert_eq!(
        tro.exit_code, 0,
        "touch on owner's 0444 file must succeed via set_times: err={:?}",
        tro.stderr
    );
    let ro_meta = std::fs::metadata(&ro_file).unwrap();
    let ro_mtime = ro_meta
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ro_atime = ro_meta
        .accessed()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        ro_mtime > 1_750_000_000 && ro_atime > 1_750_000_000,
        "touch on 0444 file must advance both atime ({ro_atime}) and mtime ({ro_mtime})"
    );
    assert_eq!(std::fs::read(&ro_file).unwrap(), b"ro");
    let _ = std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o644));

    // 1c. FIFO without a reader: must complete before the deadline (never block on open) and
    //     advance both atime and mtime.
    let fifo = base.join("pipe.fifo");
    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("spawn mkfifo");
    assert!(mkfifo_status.success(), "mkfifo failed: {mkfifo_status}");
    std::fs::set_times(&fifo, old_times).expect("set old fifo times");
    let (tx, rx) = mpsc::channel();
    let fifo_cmd = format!("touch '{}'", fifo.display());
    let worker = std::thread::spawn(move || {
        let mut sh = ShellState::new();
        let res = sh.eval_script(&fifo_cmd);
        let _ = tx.send(res);
    });
    let tfifo = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("touch hung on FIFO without a reader")
        .expect("eval touch fifo");
    worker.join().expect("join fifo touch worker");
    assert_eq!(tfifo.exit_code, 0, "err={:?}", tfifo.stderr);
    assert!(tfifo.stderr.is_empty(), "err={:?}", tfifo.stderr);
    let fifo_meta = std::fs::metadata(&fifo).unwrap();
    let fifo_mtime = fifo_meta
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let fifo_atime = fifo_meta
        .accessed()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        fifo_mtime > 1_750_000_000 && fifo_atime > 1_750_000_000,
        "touch on FIFO must advance both atime ({fifo_atime}) and mtime ({fifo_mtime})"
    );

    // 1d. Directory: succeeds and advances both atime and mtime.
    let sub = base.join("dir");
    std::fs::create_dir_all(&sub).expect("mkdir sub");
    std::fs::set_times(&sub, old_times).expect("set dir old times");
    let td = host_sh
        .eval_script(&format!("touch '{}'", sub.display()))
        .expect("touch dir");
    assert_eq!(td.exit_code, 0, "err={:?}", td.stderr);
    let dir_meta = std::fs::metadata(&sub).unwrap();
    let dir_mtime = dir_meta
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dir_atime = dir_meta
        .accessed()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        dir_mtime > 1_750_000_000 && dir_atime > 1_750_000_000,
        "touch on directory must advance both atime ({dir_atime}) and mtime ({dir_mtime})"
    );

    // 2. Ext4 image: updates real inode mtime on disk without truncating contents.
    let img = base.join("touch.ext4");
    let mut vol = Ext4Volume::create_file(&img, 256, "touchvol").expect("create ext4");
    vol.write_file("/keep.txt", b"keep-ext4")
        .expect("write ext4 file");
    vol.set_mtime("/keep.txt", 1_700_000_000)
        .expect("set old ext4 mtime");
    assert_eq!(vol.inode_mtime("/keep.txt").unwrap(), 1_700_000_000);
    drop(vol);

    let mut ext_sh = ShellState::with_ext4_root(img.clone()).expect("mount ext4");
    let te = ext_sh.eval_script("touch /keep.txt").expect("touch ext4");
    assert_eq!(te.exit_code, 0, "err={:?}", te.stderr);
    let reopened = Ext4Volume::open_file(&img).expect("reopen ext4");
    assert_eq!(reopened.read_file("/keep.txt").unwrap(), b"keep-ext4");
    let ext_mtime = reopened.inode_mtime("/keep.txt").unwrap();
    assert!(
        ext_mtime > 1_750_000_000,
        "ext4 touch must advance inode mtime on disk, got {ext_mtime}"
    );

    // 3. ffsd backend: touching an existing file refuses with exit 15 (`UNSUPPORTED`).
    let sock = PathBuf::from(format!("/tmp/fos-fix12-touch-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind fake ffsd touch");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let srv = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = conn else { break };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone ffsd"));
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let req = parse_json(line.trim()).expect("parse ffsd req");
            let op = req.get("op").and_then(JsonVal::as_str).unwrap_or("");
            let reply = match op {
                "ping" => r#"{"ok":true,"op":"ping","mount_gen":7,"durable_seq":1,"blocks":64}"#,
                "cat" => r#"{"ok":false,"code":"NOT_FOUND","message":"no such file"}"#,
                "stat" => {
                    r#"{"ok":true,"op":"stat","mount_gen":7,"durable_seq":1,"ino":12,"kind":"file","mode":33188,"size":4,"links":1,"blocks_512":8,"extents":1}"#
                }
                _ => r#"{"ok":false,"code":"BAD_REQUEST","message":"unexpected"}"#,
            };
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    });
    let mut ffsd_sh =
        ShellState::with_ffsd_root(sock.clone(), "t-client".into(), Some(7)).expect("ffsd");
    let tf = ffsd_sh
        .eval_script("touch /existing")
        .expect("touch ffsd existing");
    assert_eq!(
        tf.exit_code, 15,
        "ffsd touch on existing file must exit 15 (UNSUPPORTED): err={:?}",
        tf.stderr
    );
    assert!(tf.stderr.contains("UNSUPPORTED"), "err={:?}", tf.stderr);

    stop.store(true, Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(&sock);
    let _ = srv.join();
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_dir_all(&base);
}
