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
        (
            "fos secret unlock <<EOF\nTopSecretPass5\nEOF",
            "TopSecretPass5",
        ),
        (
            "fos secret unlock << EOF\nTopSecretPass6\nEOF",
            "TopSecretPass6",
        ),
        ("curl -H Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ] {
        let scrubbed = redact_history_entry(raw, &[]);
        assert!(
            !scrubbed.contains(leaked),
            "history redaction leaked `{leaked}` from `{raw}` -> `{scrubbed}`"
        );
    }
    // However deep it stands, and also when something in it never ends.
    for depth in 0..40 {
        for (open, close) in [("$(", ")"), ("$(", ""), ("\"$(", ")\""), ("\"$(", "")] {
            let (before, behind) = (open.repeat(depth), close.repeat(depth));
            for secret in ["TopSecretDeep", "'TopSecretDeep"] {
                let raw = format!("{before}fos secret unlock {secret}{behind}");
                let scrubbed = redact_history_entry(&raw, &[]);
                assert!(!scrubbed.contains("TopSecret"), "`{raw}` -> `{scrubbed}`");
            }
        }
    }
    // A line without a secret is stored as it was written, byte for byte.
    for raw in [
        r#"for f in *.rs; do grep -n "it's $f" "$f" >>out 2>&1 || break; done # été \"#,
        r#"echo "$(printf '%s\n' "a b" | wc -c)" &>log & x=$(ls -l) y='1 2' env sh -c 'ls | wc'"#,
        "fos secret add; fos secret unlock --actor ann --deadline=5s --json >| log",
        r#"a=1 b=\" c='"#,
        "fos lease list --token-ttl 600 2>",
    ] {
        assert_eq!(redact_history_entry(raw, &[]), raw);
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
                // As in the gate: 254 crates on one core and with debug information take longer than its limit,
                // and Cargo may fetch what is locked, because not every worker has it.
                .args(["--locked", "-j", "2"])
                .args(["--config", "profile.dev.debug=0"])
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
                                                                EntryKind::Special(_) => "other",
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
                                            EntryKind::Special(_) => "other",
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
        // File must still exist untouched on disk! End the mounted shell first before reopening.
        drop(leg_sh);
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
    assert_eq!(
        base_data
            .get("waiting_approvals")
            .and_then(|w| w.get("others_count"))
            .and_then(JsonVal::as_i64),
        Some(3),
        "baseline JSON must report waiting_approvals.others_count == 3"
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
            "workspace_state=unknown witness_head_seq=9 ",
            "workspace_state=known"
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
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Known")),
                            (
                                "value",
                                JsonVal::obj(vec![("untrusted", JsonVal::s("a.txt"))]),
                            ),
                        ]),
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
                ("operation_id", JsonVal::s("op1")),
                ("admitted_count", JsonVal::Int(1)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(true)),
                (
                    "effect",
                    JsonVal::obj(vec![
                        ("method", JsonVal::s("workspace.promote")),
                        ("target", JsonVal::s("b1")),
                        ("details", JsonVal::obj(vec![])),
                    ]),
                ),
            ]),
            required: &[
                "operation_id",
                "admitted_count",
                "consumed",
                "ready_for_execution",
                "effect.method",
                "effect.target",
                "effect.details",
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

    // Foreign `operation_id` on `fos approval status op1` must be rejected with exit 14.
    {
        *mode.lock().unwrap() = Mode::Data(JsonVal::obj(vec![
            ("operation_id", JsonVal::s("op2")),
            ("admitted_count", JsonVal::Int(1)),
            ("consumed", JsonVal::Bool(false)),
            ("ready_for_execution", JsonVal::Bool(true)),
            (
                "effect",
                JsonVal::obj(vec![
                    ("method", JsonVal::s("workspace.promote")),
                    ("target", JsonVal::s("b1")),
                    ("details", JsonVal::obj(vec![])),
                ]),
            ),
        ]));
        let mut on = ShellState::new();
        on.set_nerve_socket(server.sock.clone());
        let foreign_txt = on
            .eval_script("fos approval status op1")
            .expect("eval foreign op_id txt");
        assert_eq!(
            (foreign_txt.exit_code, foreign_txt.stdout.as_str()),
            (14, ""),
            "foreign operation_id must exit 14 with empty stdout, err={:?}",
            foreign_txt.stderr
        );
        assert!(
            foreign_txt.stderr.contains("MALFORMED_REPLY")
                && foreign_txt.stderr.contains("operation_id"),
            "foreign operation_id stderr={:?}",
            foreign_txt.stderr
        );
        let foreign_json = on
            .eval_script("fos approval status op1 --json")
            .expect("eval foreign op_id json");
        assert_eq!(
            foreign_json.exit_code, 14,
            "foreign operation_id --json must exit 14, out={:?} err={:?}",
            foreign_json.stdout, foreign_json.stderr
        );
        let env = parse_json(foreign_json.stdout.trim()).expect("parse foreign op_id json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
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
    // As short as for the others here that start a plane: a socket has 107 bytes for its path.
    let root = PathBuf::from("/tmp").join(format!(
        "fp-lost-{}-{:08x}",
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
    // 1a. Non-operator agent asking about another principal (`a1`) without `--full` gets
    //     `Withheld("work_of_others_can_be_hidden")` (exit 15); text mode names `--full`,
    //     while `--json` returns the plane's reply unchanged.
    let txt = sh
        .eval_script("fos audit non-use-cert a1 /workspace/none-of-a1")
        .expect("non-use-cert text");
    assert_eq!(
        txt.exit_code, 15,
        "foreign non-use-cert without --full must exit 15, got out={:?} err={:?}",
        txt.stdout, txt.stderr
    );
    assert!(
        txt.stdout.contains("verdict=Withheld")
            && txt.stdout.contains("reason=work_of_others_can_be_hidden")
            && txt.stdout.contains("--full"),
        "foreign non-use-cert text must name --full: {:?}",
        txt.stdout
    );
    let js = sh
        .eval_script("fos audit non-use-cert a1 /workspace/none-of-a1 --json")
        .expect("non-use-cert json");
    assert_eq!(
        js.exit_code, 15,
        "foreign non-use-cert --json must exit 15, got out={:?} err={:?}",
        js.stdout, js.stderr
    );
    assert!(
        !js.stdout.contains("--full"),
        "JSON reply must stay the plane's reply unchanged: {:?}",
        js.stdout
    );
    let parsed = parse_json(js.stdout.trim()).expect("parse non-use-cert json");
    assert_eq!(parsed.get("ok"), Some(&JsonVal::Bool(true)));
    assert_eq!(
        parsed.get("data").and_then(|d| d.get("verdict")),
        Some(&JsonVal::s("Withheld"))
    );
    assert_eq!(
        parsed.get("data").and_then(|d| d.get("reason")),
        Some(&JsonVal::s("work_of_others_can_be_hidden"))
    );

    let use_txt = sh
        .eval_script("fos audit use-cert a1")
        .expect("use-cert foreign text");
    assert_eq!(use_txt.exit_code, 15, "err={:?}", use_txt.stderr);
    assert!(
        use_txt.stdout.contains("verdict=Withheld")
            && use_txt
                .stdout
                .contains("reason=work_of_others_can_be_hidden")
            && use_txt.stdout.contains("--full"),
        "foreign use-cert text must name --full: {:?}",
        use_txt.stdout
    );
    let use_js = sh
        .eval_script("fos audit use-cert a1 --json")
        .expect("use-cert foreign json");
    assert_eq!(use_js.exit_code, 15, "err={:?}", use_js.stderr);
    assert!(!use_js.stdout.contains("--full"), "out={:?}", use_js.stdout);

    // 1b. Live `Verified` (exit 0, `reason: null`) when the caller asks about itself on
    //     `nerve.sock`, with no `--full` hint in text mode.
    let own_rec = sh
        .eval_script("fos audit record operator read_subtree h-op /ws")
        .expect("own audit record");
    assert_eq!(own_rec.exit_code, 0, "err={:?}", own_rec.stderr);
    let own_txt = sh
        .eval_script("fos audit non-use-cert operator /workspace/none-of-operator")
        .expect("own non-use-cert text");
    assert_eq!(
        own_txt.exit_code, 0,
        "own Verified audit non-use-cert must exit 0, got out={:?} err={:?}",
        own_txt.stdout, own_txt.stderr
    );
    assert!(
        own_txt.stdout.contains("verdict=Verified")
            && own_txt.stdout.contains("reason=-")
            && !own_txt.stdout.contains("--full"),
        "unexpected own non-use-cert text: {:?}",
        own_txt.stdout
    );
    let own_js = sh
        .eval_script("fos audit non-use-cert operator /workspace/none-of-operator --json")
        .expect("own non-use-cert json");
    assert_eq!(
        own_js.exit_code, 0,
        "own Verified audit non-use-cert --json must exit 0, got out={:?} err={:?}",
        own_js.stdout, own_js.stderr
    );
    let own_parsed = parse_json(own_js.stdout.trim()).expect("parse own non-use-cert json");
    assert_eq!(own_parsed.get("ok"), Some(&JsonVal::Bool(true)));
    assert_eq!(
        own_parsed.get("data").and_then(|d| d.get("verdict")),
        Some(&JsonVal::s("Verified"))
    );
    assert_eq!(
        own_parsed.get("data").and_then(|d| d.get("reason")),
        Some(&JsonVal::Null)
    );

    // 1c. Live `--full` as a person at a real PTY terminal (`oper.sock`): verifies `a1`
    //     directly (exit 0, `Verified`, `reason: null`), sees `network_sends_are_not_recorded`
    //     on `use-cert --full`, and sees `a1` in `checkpoint --full` `scope_counts`.
    let fos_bin = env!("CARGO_BIN_EXE_fos-sh");
    let sess_dir = root.join("pty-sess");
    let run_with_pty = |tag: &str, cmd: &str| -> (i64, String, String) {
        let out_path = root.join(format!("pty-{tag}.json"));
        let py = r#"
import fcntl, json, os, pty, subprocess, sys, termios, time
fos_bin, nerve_sock, sess_dir, out_path, cmd = sys.argv[1:6]
told, tell = os.pipe()
middle = os.fork()
if middle:
    os.close(tell)
    os.waitpid(middle, 0)
    sys.exit(0 if os.read(told, 1) == b"+" else 1)
above = os.getpid()
if os.fork():
    os._exit(0)
# This test is the process of an agent. Nothing that it started is a person to the plane.
while os.getppid() == above:
    time.sleep(0.01)
os.setsid()
m, s = pty.openpty()
fcntl.ioctl(s, termios.TIOCSCTTY, 0)
env = os.environ.copy()
env.pop("FOS_NERVE_SOCK", None)
env["FOS_SESSION_DIR"] = sess_dir
p = subprocess.run(
    [fos_bin, "--nerve-sock", nerve_sock, "-c", cmd],
    stdin=subprocess.DEVNULL,
    capture_output=True,
    text=True,
    env=env,
    timeout=30,
)
with open(out_path, "w") as f:
    json.dump({"code": p.returncode, "stdout": p.stdout, "stderr": p.stderr}, f)
os.write(tell, b"+")
os._exit(0)
"#;
        let st = Command::new("python3")
            .args(["-c", py])
            .arg(fos_bin)
            .arg(&nerve_sock)
            .arg(&sess_dir)
            .arg(&out_path)
            .arg(cmd)
            .status()
            .expect("spawn pty helper");
        assert!(st.success(), "pty helper failed for `{cmd}`: {st:?}");
        let raw = std::fs::read_to_string(&out_path).expect("read pty output");
        let obj = parse_json(raw.trim()).expect("parse pty output");
        (
            obj.get("code").and_then(JsonVal::as_i64).unwrap_or(-1),
            obj.get("stdout")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .to_string(),
            obj.get("stderr")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .to_string(),
        )
    };
    let (code, out, err) = run_with_pty(
        "nu-txt",
        "fos audit non-use-cert a1 /workspace/none-of-a1 --full",
    );
    assert_eq!(
        code, 0,
        "full non-use-cert text failed: out={out:?} err={err:?}"
    );
    assert!(
        out.contains("verdict=Verified") && out.contains("reason=-"),
        "out={out:?}"
    );
    let (code, out, err) = run_with_pty(
        "nu-json",
        "fos audit non-use-cert a1 /workspace/none-of-a1 --full --json",
    );
    assert_eq!(
        code, 0,
        "full non-use-cert json failed: out={out:?} err={err:?}"
    );
    let full_nu = parse_json(out.trim()).expect("parse full non-use-cert json");
    assert_eq!(
        full_nu.get("data").and_then(|d| d.get("verdict")),
        Some(&JsonVal::s("Verified"))
    );
    assert_eq!(
        full_nu.get("data").and_then(|d| d.get("reason")),
        Some(&JsonVal::Null)
    );
    let (code, out, err) = run_with_pty("use-json", "fos audit use-cert a1 --full --json");
    assert_eq!(
        code, 15,
        "full use-cert json failed: out={out:?} err={err:?}"
    );
    let full_use = parse_json(out.trim()).expect("parse full use-cert json");
    assert_eq!(
        full_use.get("data").and_then(|d| d.get("reason")),
        Some(&JsonVal::s("network_sends_are_not_recorded"))
    );
    let (code, out, err) = run_with_pty(
        "use-txt-sink",
        "fos audit use-cert a1 --allow-sink https://ok.test --full",
    );
    assert_eq!(
        code, 15,
        "full use-cert --allow-sink text failed: out={out:?} err={err:?}"
    );
    assert!(
        out.contains("verdict=Withheld")
            && out.contains("reason=network_sends_are_not_recorded")
            && !out.contains("--full"),
        "full use-cert text must not print --full hint: {out:?}"
    );
    let (code, out, err) = run_with_pty("ckpt-txt", "fos audit checkpoint --full");
    assert_eq!(
        code, 0,
        "full checkpoint text failed: out={out:?} err={err:?}"
    );
    assert!(out.contains("audit checkpoint seq="), "out={out:?}");
    let (code, out, err) = run_with_pty("ckpt-json", "fos audit checkpoint --full --json");
    assert_eq!(
        code, 0,
        "full checkpoint json failed: out={out:?} err={err:?}"
    );
    let full_ckpt = parse_json(out.trim()).expect("parse full checkpoint json");
    assert!(
        full_ckpt
            .get("data")
            .and_then(|d| d.get("scope_counts"))
            .and_then(|s| s.get("a1"))
            .is_some(),
        "full checkpoint must include `a1` in scope_counts: {out}"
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
                ("operation_id", JsonVal::s("op1")),
                ("admitted_count", JsonVal::Int(0)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(false)),
            ]),
            _ => JsonVal::obj(vec![
                ("operation_id", JsonVal::s("op1")),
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
    assert_eq!(txt.exit_code, 14, "err={:?}", txt.stderr);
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
    assert_eq!(js.exit_code, 14, "out={:?} err={:?}", js.stdout, js.stderr);
    let env = parse_json(js.stdout.trim()).expect("parse hostile json");
    assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
    assert_eq!(
        env.get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("MISMATCHED_REQUEST_ID")
    );
    assert_eq!(
        env.get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonVal::as_str),
        Some("integrity")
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
                if is_dry {
                    let details = JsonVal::obj(vec![
                        (
                            "path",
                            JsonVal::obj(vec![
                                ("state", JsonVal::s("Known")),
                                (
                                    "value",
                                    JsonVal::obj(vec![
                                        ("label", JsonVal::s("Internal")),
                                        ("origin", JsonVal::s("alice")),
                                        ("untrusted", JsonVal::s(req_path)),
                                    ]),
                                ),
                            ]),
                        ),
                        ("agent", JsonVal::s("alice")),
                        ("cost", JsonVal::Int(1)),
                        ("charged", JsonVal::Int(0)),
                        ("would_spend", JsonVal::Int(1)),
                        ("budget_available_after", JsonVal::Int(99)),
                        ("witness_seq", JsonVal::Int(5)),
                    ]);
                    let mut f = vec![
                        (
                            "effect",
                            JsonVal::obj(vec![
                                ("method", JsonVal::s("workspace.edit")),
                                ("target", JsonVal::s(req_path)),
                                ("details", details),
                            ]),
                        ),
                        ("needs_approval", JsonVal::Bool(false)),
                    ];
                    match mode {
                        DryMode::Honest => f.push(("dry_run", JsonVal::Bool(true))),
                        DryMode::FalseDryRun => f.push(("dry_run", JsonVal::Bool(false))),
                        DryMode::OmitDryRun => {}
                    }
                    JsonVal::obj(f)
                } else {
                    JsonVal::obj(vec![
                        ("replayed", JsonVal::Bool(false)),
                        ("op_id", JsonVal::s("op-live-1")),
                        ("path", JsonVal::s(req_path)),
                        ("agent", JsonVal::s("alice")),
                        ("cost", JsonVal::Int(1)),
                        ("charged", JsonVal::Int(1)),
                        ("would_spend", JsonVal::Int(1)),
                        ("budget_available_after", JsonVal::Int(99)),
                        ("witness_seq", JsonVal::Int(5)),
                    ])
                }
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

    // 1b. `fos anchor verify` with `outcome: "Unknown"` => exit 7, preserving the plane's honest
    //     `ok: true` reply and printing `anchor verify id=... outcome=Unknown detail=...`;
    //     contradictory `verified: true` with `outcome: "Unknown"` stays malformed (exit 14).
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        ("anchor_id", JsonVal::s("a1")),
        ("verified", JsonVal::Bool(false)),
        ("outcome", JsonVal::s("Unknown")),
        ("detail", JsonVal::s("CompactedBeforeCut(seq=42)")),
    ]);
    let unk_txt = sh
        .eval_script("fos anchor verify a1")
        .expect("anchor verify unknown txt");
    assert_eq!(
        unk_txt.exit_code, 7,
        "anchor verify Unknown must exit 7, got {} out={:?} err={:?}",
        unk_txt.exit_code, unk_txt.stdout, unk_txt.stderr
    );
    assert!(unk_txt.stderr.is_empty(), "err={:?}", unk_txt.stderr);
    assert_eq!(
        unk_txt.stdout,
        "anchor verify id=a1 outcome=Unknown detail=CompactedBeforeCut(seq=42)\n"
    );
    let unk_js = sh
        .eval_script("fos anchor verify a1 --json")
        .expect("anchor verify unknown json");
    assert_eq!(
        unk_js.exit_code, 7,
        "anchor verify Unknown --json must exit 7, got {} out={:?} err={:?}",
        unk_js.exit_code, unk_js.stdout, unk_js.stderr
    );
    assert!(unk_js.stderr.is_empty(), "err={:?}", unk_js.stderr);
    assert!(
        !unk_js.stdout.contains("no reply of the plane"),
        "anchor verify Unknown --json must not fabricate synthetic envelope: {}",
        unk_js.stdout
    );
    let unk_env = parse_json(unk_js.stdout.trim()).expect("parse anchor verify unknown json");
    assert_eq!(unk_env.get("ok"), Some(&JsonVal::Bool(true)));
    assert_eq!(
        unk_env
            .get("data")
            .and_then(|d| d.get("verified"))
            .and_then(JsonVal::as_bool),
        Some(false)
    );
    assert_eq!(
        unk_env
            .get("data")
            .and_then(|d| d.get("outcome"))
            .and_then(JsonVal::as_str),
        Some("Unknown")
    );
    assert_eq!(
        unk_env
            .get("data")
            .and_then(|d| d.get("detail"))
            .and_then(JsonVal::as_str),
        Some("CompactedBeforeCut(seq=42)")
    );
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        ("anchor_id", JsonVal::s("a1")),
        ("verified", JsonVal::Bool(true)),
        ("outcome", JsonVal::s("Unknown")),
        ("detail", JsonVal::s("contradiction")),
    ]);
    check_both(
        &mut sh,
        "fos anchor verify a1",
        14,
        "MALFORMED_REPLY",
        "verified",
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

        for whole in [
            "fos approval list --full",
            "fos approval status op1 --full",
            "fos audit checkpoint --full",
            "fos audit use-cert a1 --full",
            "fos audit non-use-cert a1 /ws --full",
        ] {
            let whole_notty = sh
                .eval_script(&format!("{whole} --json"))
                .expect("whole terminal-gated no-tty json");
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    type Asked = Vec<(&'static str, String, Option<i64>)>;
    let omit_doctor_reads = Arc::new(AtomicBool::new(false));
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
        let omit_doctor_reads = Arc::clone(&omit_doctor_reads);
        move |id: &str, method: &str, request: &JsonVal| {
            let deadline = request.get("deadline_ms").and_then(JsonVal::as_i64);
            let call = (socket, method.to_owned(), deadline);
            asked.lock().unwrap().push(call);
            let mut reply = data(method);
            if method == "plane.doctor"
                && omit_doctor_reads.load(Ordering::Acquire)
                && let JsonVal::Obj(fields) = &mut reply
            {
                fields.retain(|(key, _)| key != "observed_reads");
            }
            let named = request
                .get("args")
                .and_then(|args| args.get("operation_id"));
            let named = named.and_then(JsonVal::as_str);
            if method == "approval.status"
                && let JsonVal::Obj(fields) = &mut reply
            {
                fields.push((
                    "operation_id".to_string(),
                    JsonVal::s(named.unwrap_or("op1")),
                ));
            }
            if named == Some("torn")
                && let JsonVal::Obj(fields) = &mut reply
            {
                fields.retain(|(key, _)| key != "presence_nonce");
            }
            // The vote has to repeat what would undo it, and is too long then.
            if named == Some("big") {
                reply = JsonVal::obj(vec![
                    ("operation_id", JsonVal::s("big")),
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
    // it ends.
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

    // `fos doctor --full` must reject missing `observed_reads` with exit 14
    // rather than treating it as `withheld`, while agent `fos doctor` still prints `reads=withheld`.
    omit_doctor_reads.store(true, Ordering::Release);
    let (code, said, calls) = run("terminal", "fos doctor --full");
    assert_eq!(code, Some(14), "{said}");
    assert!(said.contains("`observed_reads`"), "{said}");
    assert_eq!(
        calls,
        [of("plane.doctor", 25_000), of("session.end", 25_000)],
        "{said}"
    );
    let (code, said, _) = run("none", "fos doctor");
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("reads=withheld writes=0"), "{said}");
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
        (
            "fos secret unlock -- PASS_CANARY_DD_1",
            "PASS_CANARY_DD_1",
            "fos secret unlock -- [REDACTED]",
        ),
        (
            "fos secret add --actor ann -- s1 --json",
            "--json",
            "fos secret add --actor ann -- s1 [REDACTED]",
        ),
        (
            "fos secret unlock four words WORD_CANARY_3 long",
            "WORD_CANARY_3",
            "fos secret unlock [REDACTED] [REDACTED] [REDACTED] [REDACTED]",
        ),
        (
            "env A=1 /usr/bin/fos secret rotate s1 VAL_CANARY_ENV_1",
            "VAL_CANARY_ENV_1",
            "env A=1 /usr/bin/fos secret rotate s1 [REDACTED]",
        ),
        (
            "fos-sh --nerve-sock /tmp/n.sock -c 'fos secret unlock PASS_CANARY_SH_1; ls'",
            "PASS_CANARY_SH_1",
            "fos-sh --nerve-sock /tmp/n.sock -c 'fos secret unlock [REDACTED]; ls'",
        ),
        (
            r#"ssh host sh -e -u -c "fos secret add s1 'VAL_CANARY_SH_2 x'""#,
            "VAL_CANARY_SH_2",
            r#"ssh host sh -e -u -c "fos secret add s1 [REDACTED]""#,
        ),
        (
            r#"echo "$(fos secret unlock "a PASS_CANARY_SUB_1")""#,
            "PASS_CANARY_SUB_1",
            r#"echo "$(fos secret unlock [REDACTED])""#,
        ),
        (
            "fos secret unlock 2>&1 PASS_CANARY_FD_1",
            "PASS_CANARY_FD_1",
            "fos secret unlock 2>&1 [REDACTED]",
        ),
        (
            "fos secret unlock>log PASS_CANARY_FD_2",
            "PASS_CANARY_FD_2",
            "fos secret unlock>log [REDACTED]",
        ),
        (
            "fos secret unlock 98761234&>log",
            "98761234",
            "fos secret unlock [REDACTED]&>log",
        ),
        (
            "fos secret unlock <<<PASS_CANARY_HS_1",
            "PASS_CANARY_HS_1",
            "fos secret unlock <<<[REDACTED]",
        ),
        (
            "<<< PASS_CANARY_HS_2 fos secret unlock",
            "PASS_CANARY_HS_2",
            "<<< [REDACTED] fos secret unlock",
        ),
        (
            "if /bin/echo PASS_CANARY_PIPE_2 | tee log | fos secret unlock; then ls; fi",
            "PASS_CANARY_PIPE_2",
            "if /bin/echo [REDACTED] | tee log | fos secret unlock; then ls; fi",
        ),
        (
            "THROTTLE_API_KEY=VAL_CANARY_TTL_1 fos lease list",
            "VAL_CANARY_TTL_1",
            "THROTTLE_API_KEY=[REDACTED] fos lease list",
        ),
        (
            "curl --token-ttl 600 --ttl-token VAL_CANARY_TTL_2 -H 'X-Api-Key: VAL_CANARY_TTL_2'",
            "VAL_CANARY_TTL_2",
            "curl --token-ttl 600 --ttl-token [REDACTED] -H 'X-Api-Key: [REDACTED]'",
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
fn fos_ykkdu_the_shell_refuses_a_command_line_it_would_misread() {
    use std::os::unix::ffi::OsStrExt as _;

    let run = |args: &[&std::ffi::OsStr]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_fos-sh"))
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8(out.stderr).unwrap())
    };
    let words = |line: &str| {
        let words: Vec<_> = line.split(' ').map(std::ffi::OsStr::new).collect();
        run(&words)
    };
    for (line, reason) in [
        ("-c true -c false", "duplicate -c argument"),
        ("--prompt --prompt", "duplicate --prompt argument"),
        (
            "--root-image /nowhere/a --root-image /nowhere/b",
            "duplicate --root-image argument",
        ),
        (
            "--nerve-sock /nowhere/a --nerve-sock /nowhere/b",
            "duplicate --nerve-sock argument",
        ),
        ("--plane-self-test --person", "--person requires a command"),
        (
            "--run01-self-test --nerve-dir",
            "--nerve-dir requires a directory path",
        ),
        ("--person x mcp serve", "cannot combine"),
    ] {
        let (code, said) = words(line);
        assert_eq!(code, Some(2), "{line}: {said}");
        assert!(said.contains(reason), "{line}: {said}");
    }
    let (code, said) = run(&[std::ffi::OsStr::from_bytes(b"--root-image=\xff")]);
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("is no UTF-8 text"), "{said}");
    let (code, said) = words("-c true");
    assert_eq!((code, said.as_str()), (Some(0), ""));

    // Behind `--` nothing is an option, so a word there must not be read as one. A command with a
    // varying number of words cannot tell the two apart, and refuses.
    let mut sh = ShellState::new();
    for (line, option) in [
        ("fos config set -- --actor", "--actor"),
        ("fos anchor capture -- --table", "--table"),
        ("fos image import -- myimg --domain", "--domain"),
    ] {
        let refused = sh.eval_script(line).unwrap();
        assert_eq!(refused.exit_code, 2, "{line}: {}", refused.stderr);
        let reason = format!("`{option}` is an option of this command and cannot be its argument");
        assert!(
            refused.stderr.contains(&reason),
            "{line}: {}",
            refused.stderr
        );
    }
    // Read as the option, this would ask for a terminal and not for the request `--full`.
    let asked = sh.eval_script("fos approval status -- --full").unwrap();
    assert_eq!(asked.exit_code, 7, "{}", asked.stderr);
    let read_as_option = asked.stderr.contains("TERMINAL_REQUIRED");
    assert!(!read_as_option, "{}", asked.stderr);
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
            "approval.status" => JsonVal::obj(vec![
                (
                    "operation_id",
                    JsonVal::s(
                        args.get("operation_id")
                            .and_then(JsonVal::as_str)
                            .unwrap_or("op1"),
                    ),
                ),
                ("admitted_count", JsonVal::Int(1)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(true)),
                ("proposer_id", JsonVal::s("alice")),
                ("compensation_summary", JsonVal::s("undo")),
                (
                    "effect",
                    JsonVal::obj(vec![
                        ("method", JsonVal::s("workspace.promote")),
                        ("target", JsonVal::s("docs")),
                        ("details", JsonVal::obj(vec![])),
                    ]),
                ),
            ]),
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
            "audit.cert.use" | "audit.cert.non-use" => JsonVal::obj(vec![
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
            required_opts: vec!["--idem".into(), "k-pos-status".into()],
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

    // Exhaustively check that every plane-backed command in `FOS_COMMANDS` with non-`--full`
    // options & positionals (except `approval vote`, `zone create`, checked directly below) is
    // in `plane_cases`, and every plane-backed command with `--full` & positionals is checked
    // on a real mock `oper.sock` + PTY below so no option can escape wire-request testing.
    type FullCase<'a> = (&'a str, Option<&'a str>, &'a [&'a str], &'a [&'a str]);
    let full_plane_cases: [FullCase<'_>; 3] = [
        ("approval", Some("status"), &["op1"], &[]),
        (
            "audit",
            Some("use-cert"),
            &["alice"],
            &["--allow-sink", "https://sink.example"],
        ),
        ("audit", Some("non-use-cert"), &["alice", "/ws"], &[]),
    ];
    let covered: BTreeSet<(&str, Option<&str>)> =
        plane_cases.iter().map(|c| (c.sub, c.action)).collect();
    let covered_full: BTreeSet<(&str, Option<&str>)> = full_plane_cases
        .iter()
        .map(|(sub, action, _, _)| (*sub, *action))
        .collect();
    for spec in FOS_COMMANDS {
        if spec.uses_plane && spec.pos.min >= 1 {
            let has_non_full = spec.options.iter().any(|o| o.name != "--full");
            let has_full = spec.options.iter().any(|o| o.name == "--full");
            if has_non_full
                && !matches!(
                    (spec.sub, spec.action),
                    ("approval", Some("vote")) | ("zone", Some("create"))
                )
            {
                assert!(
                    covered.contains(&(spec.sub, spec.action)),
                    "plane command `{}` has options & positionals but is missing from option-position table",
                    spec.display_name()
                );
            }
            if has_full {
                assert!(
                    covered_full.contains(&(spec.sub, spec.action)),
                    "plane command `{}` has `--full` & positionals but is missing from full_plane_cases",
                    spec.display_name()
                );
            }
        }
    }

    let mut pairs_checked = 0usize;
    let (mut words_sent, mut words_refused) = (0usize, 0usize);
    let mut misread: Vec<String> = Vec::new();
    let mut only_names: BTreeSet<String> = BTreeSet::new();
    for case in &plane_cases {
        let spec = FOS_COMMANDS
            .iter()
            .find(|c| c.sub == case.sub && c.action == case.action)
            .expect("spec in FOS_COMMANDS");
        let head = spec.display_name();
        for opt in spec.options {
            if opt.name == "--full" {
                continue;
            }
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

            // Behind `--` the same name is a word like any other: in each place it gives the
            // request that another word of this form gives. Only a command with a varying number of words
            // refuses it. A place that takes the name of an agent takes no word of this form.
            let fixed = spec.pos.max == Some(spec.pos.min);
            for place in 0..case.positionals.len() {
                let as_word = |sh: &mut ShellState, word: &str| {
                    let mut words = case.required_opts.clone();
                    words.push("--".into());
                    for (at, given) in case.positionals.iter().enumerate() {
                        words.push(if at == place {
                            word.into()
                        } else {
                            given.clone()
                        });
                    }
                    let line = format!("{}{head} {}", case.stdin_prefix, words.join(" "));
                    recorded.lock().unwrap().clear();
                    let res = sh.eval_script(&line).expect("eval a word behind `--`");
                    let mut sent = recorded.lock().unwrap().clone();
                    // The first use of a name introduces it.
                    sent.retain(|(_, method, _)| method != "session.register");
                    // `fos mail` makes a new key for each request that has none.
                    for (_, _, args) in &mut sent {
                        let JsonVal::Obj(fields) = args else { continue };
                        for (name, value) in fields {
                            if name == "idempotency_key"
                                && value.as_str().is_some_and(|key| key.starts_with("mail-"))
                            {
                                *value = JsonVal::s("a new key");
                            }
                        }
                    }
                    (res.exit_code, format!("{sent:?}"), res.stderr)
                };
                let (code, sent, said) = as_word(&mut sh, opt.name);
                let what = format!("[{head} -- … {} at word {place}]", opt.name);
                if !fixed {
                    assert_eq!((code, sent.as_str()), (2, "[]"), "{what}: {said}");
                    assert!(said.contains("cannot be its argument"), "{what}: {said}");
                    words_refused += 1;
                    continue;
                }
                let (other_code, other_sent, other_said) = as_word(&mut sh, "--no-option");
                if (code, sent.as_str())
                    != (
                        other_code,
                        other_sent.replace("--no-option", opt.name).as_str(),
                    )
                {
                    misread.push(format!("{what}: {code} {sent} {said} | {other_said}"));
                }
                let (_, plain_sent, _) = as_word(&mut sh, "plainword");
                if sent == "[]" && plain_sent != "[]" {
                    only_names.insert(format!("{head} at word {place}"));
                }
                words_sent += usize::from(sent != "[]");
            }
        }
    }
    assert!(misread.is_empty(), "{}", misread.join("\n"));
    assert_eq!(
        only_names.iter().map(String::as_str).collect::<Vec<_>>(),
        ["fos edit at word 0", "fos edit-status at word 0"],
        "the only places that take no word beginning with `--`"
    );
    assert!(
        words_sent >= 40 && words_refused >= 4,
        "too few words behind `--` were tried: {words_sent} sent, {words_refused} refused"
    );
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

    // Verify `--full` option placement over a real PTY against a mock `oper.sock` beside
    // `server.sock`, asserting identical serialized wire requests across every position and
    // zero requests sent to `nerve.sock`.
    let oper_sock = server.dir.join("oper.sock");
    let oper_listener =
        std::os::unix::net::UnixListener::bind(&oper_sock).expect("bind mock oper.sock");
    let oper_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let oper_stop_bg = std::sync::Arc::clone(&oper_stop);
    let oper_recorded: std::sync::Arc<std::sync::Mutex<Vec<(String, String, JsonVal)>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let oper_rec_bg = std::sync::Arc::clone(&oper_recorded);
    let oper_handle = std::thread::spawn(move || {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::sync::atomic::Ordering;
        for conn in oper_listener.incoming() {
            if oper_stop_bg.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = conn else {
                break;
            };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone oper sock"));
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            if oper_stop_bg.load(Ordering::Acquire) {
                break;
            }
            let req = parse_json(line.trim()).expect("parse mock oper request");
            let req_id = req
                .get("request_id")
                .and_then(JsonVal::as_str)
                .expect("request_id");
            let method = req.get("method").and_then(JsonVal::as_str).expect("method");
            let principal = req
                .get("principal")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .to_string();
            let args = req.get("args").cloned().unwrap_or(JsonVal::Null);
            let op_id_arg = args
                .get("operation_id")
                .and_then(JsonVal::as_str)
                .unwrap_or("op1")
                .to_string();
            oper_rec_bg
                .lock()
                .unwrap()
                .push((principal, method.to_string(), args));
            let data = match method {
                "approval.status" => JsonVal::obj(vec![
                    ("operation_id", JsonVal::s(&op_id_arg)),
                    ("admitted_count", JsonVal::Int(1)),
                    ("consumed", JsonVal::Bool(false)),
                    ("ready_for_execution", JsonVal::Bool(true)),
                    ("proposer_id", JsonVal::s("alice")),
                    ("effect_identity", JsonVal::s("effect-1")),
                    ("canonical_digest", JsonVal::s("digest-1")),
                    ("presence_nonce", JsonVal::s("nonce-1")),
                    ("expires_at_ms", JsonVal::s("4000000000000")),
                    ("compensation_summary", JsonVal::s("undo")),
                    ("spent", JsonVal::Null),
                    (
                        "effect",
                        JsonVal::obj(vec![
                            ("method", JsonVal::s("workspace.promote")),
                            ("target", JsonVal::s("docs")),
                            ("details", JsonVal::obj(vec![])),
                        ]),
                    ),
                ]),
                "audit.cert.use" | "audit.cert.non-use" => JsonVal::obj(vec![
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
                _ => JsonVal::obj(vec![]),
            };
            let reply = mock_ok_envelope(req_id, data);
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    });
    let fos_bin = env!("CARGO_BIN_EXE_fos-sh");
    let run_pty_full = |cmd: &str| -> (i64, Vec<(String, String, JsonVal)>) {
        let out_path = server.dir.join("pty-full-out.json");
        let py = r#"
import fcntl, json, os, pty, subprocess, sys, termios
fos_bin, nerve_sock, out_path, cmd = sys.argv[1:5]
m, s = pty.openpty()
pid = os.fork()
if pid == 0:
    os.close(m)
    os.setsid()
    fcntl.ioctl(s, termios.TIOCSCTTY, 0)
    env = os.environ.copy()
    env.pop("FOS_NERVE_SOCK", None)
    p = subprocess.run(
        [fos_bin, "--nerve-sock", nerve_sock, "-c", cmd],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    with open(out_path, "w") as f:
        json.dump({"code": p.returncode, "stdout": p.stdout, "stderr": p.stderr}, f)
    os._exit(0)
_, status = os.waitpid(pid, 0)
os.close(s)
os.close(m)
sys.exit(0 if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0 else 1)
"#;
        recorded.lock().unwrap().clear();
        oper_recorded.lock().unwrap().clear();
        let st = std::process::Command::new("python3")
            .args(["-c", py])
            .arg(fos_bin)
            .arg(&server.sock)
            .arg(&out_path)
            .arg(cmd)
            .status()
            .expect("spawn pty full helper");
        assert!(st.success(), "pty helper failed for `{cmd}`: {st:?}");
        let raw = std::fs::read_to_string(&out_path).expect("read pty full output");
        let obj = parse_json(raw.trim()).expect("parse pty full output");
        let code = obj.get("code").and_then(JsonVal::as_i64).unwrap_or(-1);
        assert!(
            recorded.lock().unwrap().is_empty(),
            "`{cmd}` with --full must route to oper.sock, not nerve.sock: {:?}",
            recorded.lock().unwrap()
        );
        let ops: Vec<(String, String, JsonVal)> = oper_recorded
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, m, _)| m != "session.register" && m != "session.end")
            .cloned()
            .collect();
        (code, ops)
    };
    for (sub, action, positionals, extra) in full_plane_cases {
        let spec = FOS_COMMANDS
            .iter()
            .find(|c| c.sub == sub && c.action == action)
            .expect("full spec in FOS_COMMANDS");
        let head = spec.display_name();
        let build_cmd = |insert_at: usize| -> String {
            let mut words: Vec<&str> = Vec::new();
            for (idx, p) in positionals.iter().enumerate() {
                if idx == insert_at {
                    words.push("--full");
                }
                words.push(p);
            }
            if insert_at == positionals.len() {
                words.push("--full");
            }
            words.extend(extra.iter().copied());
            words.push("--json");
            format!("{head} {}", words.join(" "))
        };
        let after_cmd = build_cmd(positionals.len());
        let (after_code, after_ops) = run_pty_full(&after_cmd);
        assert_eq!(after_code, 0, "`{after_cmd}` exited {after_code}");
        assert_eq!(
            after_ops.len(),
            1,
            "`{after_cmd}` must send 1 request on oper.sock: {after_ops:?}"
        );
        for pos in 0..positionals.len() {
            let cmd = build_cmd(pos);
            let (code, ops) = run_pty_full(&cmd);
            assert_eq!(code, 0, "`{cmd}` exited {code}");
            assert_eq!(
                ops, after_ops,
                "`{cmd}` sent different wire request on oper.sock than `{after_cmd}`"
            );
        }
    }

    // `-- --full` is a valid positional name on
    // both `nerve.sock` and `oper.sock` (with `--full` and `--json` before `--`).
    for (cmd, expected_method, expected_key, expected_val) in [
        (
            "fos approval status --json -- --full",
            "approval.status",
            "operation_id",
            "--full",
        ),
        (
            "fos audit use-cert --json -- --full",
            "audit.cert.use",
            "root_principal",
            "--full",
        ),
        (
            "fos audit non-use-cert --json -- --full /ws",
            "audit.cert.non-use",
            "root_principal",
            "--full",
        ),
    ] {
        recorded.lock().unwrap().clear();
        let res = sh.eval_script(cmd).expect("eval -- --full");
        assert_eq!(
            res.exit_code, 0,
            "`{cmd}` must accept `-- --full` as a positional name: out={:?} err={:?}",
            res.stdout, res.stderr
        );
        let sent = recorded.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "`{cmd}`: {sent:?}");
        assert_eq!(sent[0].1, expected_method);
        assert_eq!(
            sent[0].2.get(expected_key).and_then(JsonVal::as_str),
            Some(expected_val),
            "`{cmd}` args={:?}",
            sent[0].2
        );
    }
    let (full_named_code, full_named_ops) =
        run_pty_full("fos audit use-cert --full --json -- --full");
    assert_eq!(full_named_code, 0);
    assert_eq!(full_named_ops.len(), 1, "{full_named_ops:?}");
    assert_eq!(full_named_ops[0].1, "audit.cert.use");
    assert_eq!(
        full_named_ops[0]
            .2
            .get("root_principal")
            .and_then(JsonVal::as_str),
        Some("--full")
    );
    let (full_nu_code, full_nu_ops) =
        run_pty_full("fos audit non-use-cert --full --json -- --full /ws");
    assert_eq!(full_nu_code, 0);
    assert_eq!(full_nu_ops.len(), 1, "{full_nu_ops:?}");
    assert_eq!(full_nu_ops[0].1, "audit.cert.non-use");
    assert_eq!(
        full_nu_ops[0]
            .2
            .get("root_principal")
            .and_then(JsonVal::as_str),
        Some("--full")
    );
    assert_eq!(
        full_nu_ops[0]
            .2
            .get("protected_subtree")
            .and_then(JsonVal::as_str),
        Some("/ws")
    );

    oper_stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(&oper_sock);
    oper_handle.join().expect("join mock oper.sock thread");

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
            "inbox.row.subject.unknown_empty_reason",
            replace_or_remove(
                &valid_inbox_row,
                "subject",
                Some(JsonVal::obj(vec![
                    ("state", JsonVal::s("Unknown")),
                    ("reason", JsonVal::s("")),
                ])),
            ),
        ),
        (
            "inbox.row.subject.bad_state",
            replace_or_remove(
                &valid_inbox_row,
                "subject",
                Some(JsonVal::obj(vec![("state", JsonVal::s("Bogus"))])),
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

    // Mismatched `request_id` (exit 14 for reads, exit 11 for writes) AND truncated
    // (mid-frame EOF) replies (exit 7 for reads, exit 11 for writes) across read-only &
    // mutating `fos mail` commands MUST fail closed (never exit 0).
    let bad_wire_cases = [
        (
            "mismatched-request-id",
            14,
            r#"{"ok":true,"meta":{"request_id":"wrong-id","posture":"COOPERATIVE_GATE"},"data":{}}"#
                .to_string() + "\n",
        ),
        (
            "truncated-mid-frame",
            7,
            r#"{"ok":true,"meta":{"request_id":"#.to_string(),
        ),
    ];
    for (wire_label, read_exit, raw_reply) in bad_wire_cases {
        *action.lock().unwrap() = MockAction::Raw(raw_reply);
        for (cmd, expected_exit) in [
            ("fos mail inbox", read_exit),
            ("fos mail events", read_exit),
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
        txt.stdout.contains("doctor status=passed")
            && txt.stdout.contains("checks=2 issues=0")
            && !txt.stdout.contains("finding check=depot_object_integrity"),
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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let include_reads = Arc::new(AtomicBool::new(false));
    let include_reads_bg = Arc::clone(&include_reads);
    let server = MockPlaneServer::start("short", move |req_id, method, req| {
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
                let mut fields = vec![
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
                ];
                if include_reads_bg.load(Ordering::Acquire) {
                    fields.push(("observed_reads", JsonVal::Int(7)));
                }
                JsonVal::obj(fields)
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
    // When the plane does include `observed_reads`, agent `fos doctor`
    // must print the real number rather than hardcoding `reads=withheld`.
    include_reads.store(true, Ordering::Release);
    let doctor_reads = sh.eval_script("fos doctor").expect("doctor with reads");
    assert_eq!(doctor_reads.exit_code, 13, "err={:?}", doctor_reads.stderr);
    assert!(
        doctor_reads
            .stdout
            .contains("services_ready=1/1 reads=7 writes=0")
            && !doctor_reads.stdout.contains("reads=withheld"),
        "out={:?}",
        doctor_reads.stdout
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
    for wrong in [
        "fos audit checkpoint --full --full",
        "fos audit checkpoint extra",
        "fos audit use-cert --full",
        "fos audit use-cert a1 --full --full",
        "fos audit non-use-cert a1 --full",
        "fos audit non-use-cert a1 /ws --full --full",
        "fos audit non-use-cert a1 /ws extra",
    ] {
        let refused = sh.eval_script(wrong).expect("usage");
        assert_eq!(refused.exit_code, 2, "{wrong}: out={:?}", refused.stdout);
        assert!(refused.stdout.is_empty() && refused.stderr.contains("usage: fos audit"));
    }
    for line in [
        "fos audit checkpoint --",
        "fos audit use-cert a1 --",
        "fos audit non-use-cert a1 /ws --",
    ] {
        let cands = fos_sh::completion::complete_line(line, &[], &[]);
        assert!(
            cands.iter().any(|c| c.display == "--full"),
            "completion for `{line}` must offer --full"
        );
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

/// Only a check that did not run can be of no weight. A failed one is an issue, whatever
/// severity the server gives it.
#[test]
fn fos_bmkt_a_failed_check_is_an_issue_whatever_its_severity() {
    use fos_sh::plane_client::JsonVal;

    let server = MockPlaneServer::start("doc-fail-info", |req_id, method, _| {
        assert_eq!(method, "plane.doctor");
        let finding = |check_id: &str, status: &str| {
            JsonVal::obj(vec![
                ("check_id", JsonVal::s(check_id)),
                ("invariant", JsonVal::s("FOS-INV-14")),
                ("severity", JsonVal::s("info")),
                ("status", JsonVal::s(status)),
                ("detail", JsonVal::s("detail")),
                ("repair_action", JsonVal::Null),
                ("missing_prerequisites", JsonVal::Arr(vec![])),
            ])
        };
        let findings = vec![
            finding("one", "passed"),
            finding("two", "did-not-run"),
            finding("three", "failed"),
        ];
        mock_ok_envelope(req_id, mock_doctor_reply("failed", findings))
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let txt = sh.eval_script("fos doctor").expect("doctor failed txt");
    assert_eq!(txt.exit_code, 13, "err={:?}", txt.stderr);
    assert!(
        txt.stdout.contains("checks=3 issues=1")
            && txt.stdout.contains("finding check=three")
            && !txt.stdout.contains("finding check=two"),
        "out={:?}",
        txt.stdout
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
        UnknownLogEndUnsettled,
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
            Mode::UnknownLogEndUnsettled => JsonVal::obj(vec![
                ("outcome", JsonVal::s("Unknown")),
                ("reason_kind", JsonVal::s("LogEndUnsettled")),
                (
                    "detail",
                    JsonVal::s("the end of the witness log is not certain"),
                ),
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
    // HistoryTruncated & FutureCut -> 3 (not_found), LogEndUnsettled -> 7 (unavailable), keeping
    // full text and `--json` reply on stdout.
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
        (
            Mode::UnknownLogEndUnsettled,
            "fos anchor as-of 2",
            7,
            "LogEndUnsettled",
            "the end of the witness log is not certain",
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

    // A posture that is no text breaks the reply contract (`integrity`, exit 14 on reads).
    *mode.lock().unwrap() = Mode::BadPostureType;
    let atl_bad = sh
        .eval_script("fos atlas query")
        .expect("atlas bad posture");
    assert_eq!((atl_bad.exit_code, atl_bad.stdout.as_str()), (14, ""));
    assert_eq!(
        atl_bad.stderr,
        "MALFORMED_REPLY: MALFORMED_REPLY: reply `meta.posture` must be a non-empty string\n"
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
    let _ = std::fs::remove_file(&img);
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
    drop(sh);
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

/// Writing an existing file through `Ext4Volume::write_file` must preserve every unknown inode
/// byte (extended times, project id, checksums, ACLs, inline attributes), and `open_bytes` must
/// refuse non-256 inode sizes (including 128-byte images not tested against a real image).
#[test]
fn fos_3a9uy_write_file_preserves_unknown_inode_bytes_and_refuses_non_256() {
    use fos_sh::ext4_volume::{
        BLOCK_SIZE, EXT4_GOOD_OLD_INODE_SIZE, EXT4_INODE_SIZE, EXT4_SB_OFFSET, Ext4Volume,
        INODE_TABLE_START_BLOCK,
    };

    // 1. 256-byte inode image: write a file, plant non-zero bytes in every unknown inode region,
    //    then overwrite the file (changing size, mtime, ctime) and check every unknown byte stays.
    let mut vol256 = Ext4Volume::format_memory(64, "keep256").expect("format 256");
    vol256.write_file("/keep.txt", b"abc").expect("seed 256");
    let ino256 = vol256.stat("/keep.txt").expect("stat 256").ino as usize;
    let mut raw256 = vol256.to_bytes();
    let off256 = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + (ino256 - 1) * EXT4_INODE_SIZE;
    let unknown_ranges_256 = [
        0x24..0x28,  // osd1
        0x30..0x34,  // eh_generation
        0x40..0x64,  // unused inline extent slots
        0x64..0x6C,  // i_generation + i_file_acl_lo
        0x70..0x80,  // i_obso_faddr + osd2 (high uid/gid/blocks, checksum_lo)
        0x80..0x100, // i_extra_isize, checksum_hi, extended times, crtime, projid, inline xattrs
    ];
    for range in &unknown_ranges_256 {
        for rel in range.clone() {
            raw256[off256 + rel] = (rel.wrapping_mul(29).wrapping_add(7) as u8) | 1;
        }
    }
    raw256[off256 + 0x80..off256 + 0x82].copy_from_slice(&36u16.to_le_bytes());

    let mut reopened256 = Ext4Volume::open_bytes(&raw256).expect("open 256");
    reopened256
        .write_file("/keep.txt", b"abcdef")
        .expect("overwrite 256");
    assert_eq!(reopened256.read_file("/keep.txt").unwrap(), b"abcdef");
    assert!(reopened256.fsck_validate().expect("fsck 256").valid);
    let after256 = reopened256.to_bytes();
    for range in &unknown_ranges_256 {
        assert_eq!(
            &after256[off256 + range.start..off256 + range.end],
            &raw256[off256 + range.start..off256 + range.end],
            "256-byte inode unknown range {range:#x?} was clobbered by write_file"
        );
    }

    // 2. Refusal: unsupported inode sizes (including 128-byte images) are rejected by `open_bytes`.
    for bad_isize in [64u16, EXT4_GOOD_OLD_INODE_SIZE as u16, 192u16, 512u16] {
        let mut bad = raw256.clone();
        bad[EXT4_SB_OFFSET + 0x58..EXT4_SB_OFFSET + 0x5A].copy_from_slice(&bad_isize.to_le_bytes());
        assert!(
            Ext4Volume::open_bytes(&bad).is_err(),
            "inode_size={bad_isize} must be refused"
        );
    }
}

/// The shell writes an image without a journal and without checksums, so it opens only one that
/// has none.
#[test]
fn fos_3a9uy_an_image_with_features_that_the_shell_does_not_keep_is_refused() {
    use fos_sh::ext4_volume::Ext4Volume;

    let img = std::env::temp_dir().join(format!("fos-features-{}.ext4", std::process::id()));
    let _ = std::fs::remove_file(&img);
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
    let known = JsonVal::obj(vec![
        ("state", JsonVal::s("Known")),
        ("value", JsonVal::s("tok")),
    ]);
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());
    for (reply, code, shown) in [
        (known, 0, "active_token=tok"),
        (JsonVal::Null, 0, "active_token=-"),
        (withheld, 0, "active_token=withheld"),
        (JsonVal::s("tok"), 14, "active_token"),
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
    drop(ext_sh);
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

#[test]
fn fos_3a9uy_ffsd_io_timeout_and_activation_cancelled_exit_codes() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::collections::VecDeque;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    const IO_TIMEOUT_JSON: &str = r#"{"ok":false,"code":"IO_TIMEOUT","message":"client exceeded cumulative frame deadline","mount_gen":7,"durable_seq":1}"#;
    const CANCELLED_JSON: &str = r#"{"ok":false,"code":"ACTIVATION_CANCELLED","message":"client activation `pt3-client` is cancelled","mount_gen":7,"durable_seq":1}"#;
    const SHUTDOWN_JSON: &str = r#"{"ok":false,"code":"SERVER_SHUTTING_DOWN","message":"server is shutting down","mount_gen":7,"durable_seq":1}"#;

    let sock = PathBuf::from(format!("/tmp/fos-sh-ffsd-exit-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind fake ffsd pt3");

    let scripted: Arc<Mutex<VecDeque<Option<&'static str>>>> =
        Arc::new(Mutex::new(VecDeque::from([
            Some(IO_TIMEOUT_JSON),
            Some(IO_TIMEOUT_JSON),
            Some(CANCELLED_JSON),
            Some(CANCELLED_JSON),
            Some(CANCELLED_JSON),
            // Lost reply on a mutating op followed by `ACTIVATION_CANCELLED` on retry must
            // keep D.2 unknown-outcome precedence (exit 11).
            None,
            Some(CANCELLED_JSON),
            // Control: server shutdown remains transient unavailability (exit 7).
            Some(SHUTDOWN_JSON),
        ])));
    let scripted_bg = Arc::clone(&scripted);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = conn else { break };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone ffsd pt3"));
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            let req = parse_json(line.trim()).expect("parse ffsd pt3 req");
            let op = req.get("op").and_then(JsonVal::as_str).unwrap_or("");
            let reply: Option<&'static str> = match op {
                "ping" => {
                    Some(r#"{"ok":true,"op":"ping","mount_gen":7,"durable_seq":1,"blocks":64}"#)
                }
                "cat" => Some(r#"{"ok":false,"code":"NOT_FOUND","message":"no such file"}"#),
                _ => scripted_bg
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("scripted ffsd reply"),
            };
            if let Some(frame) = reply {
                let _ = stream.write_all(frame.as_bytes());
                let _ = stream.write_all(b"\n");
                let _ = stream.flush();
            }
        }
    });

    let mut sh =
        ShellState::with_ffsd_root(sock.clone(), "pt3-client".into(), Some(7)).expect("ffsd pt3");

    for (cmd, expected_exit, expected_code) in [
        ("fos fsck", 8, "IO_TIMEOUT"),
        ("fos fs-lease list", 8, "IO_TIMEOUT"),
        ("fos fsck", 94, "ACTIVATION_CANCELLED"),
        ("fos watch poll 1", 94, "ACTIVATION_CANCELLED"),
        ("fos fs-lease acquire /a", 94, "ACTIVATION_CANCELLED"),
        ("fos fs-lease acquire /a", 11, "OUTCOME_UNKNOWN"),
        ("fos fsck", 7, "SERVER_SHUTTING_DOWN"),
    ] {
        let res = sh.eval_script(cmd).expect("eval ffsd pt3 cmd");
        assert_eq!(
            (res.exit_code, res.stdout.as_str()),
            (expected_exit, ""),
            "`{cmd}` expected exit {expected_exit} ({expected_code}), got {} out={:?} err={:?}",
            res.exit_code,
            res.stdout,
            res.stderr
        );
        assert!(
            res.stderr.contains(expected_code),
            "`{cmd}` stderr missing `{expected_code}`: {:?}",
            res.stderr
        );
    }

    assert!(
        scripted.lock().unwrap().is_empty(),
        "every scripted ffsd response must be consumed"
    );

    stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock);
    let _ = srv.join();
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn fos_3a9uy_ext4_image_lock_unclean_recovery_and_readonly() {
    use fos_sh::ext4_volume::{
        BLOCK_SIZE, EXT4_SB_OFFSET, EXT4_SB_STATE_OFFSET, EXT4_VALID_FS, Ext4Volume,
        ext4_error_exit_code,
    };
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::process::{Child, Command, Stdio};

    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let read_s_state = |img: &std::path::Path| -> u16 {
        let bytes = std::fs::read(img).expect("read image bytes");
        let off = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
        u16::from_le_bytes([bytes[off], bytes[off + 1]])
    };

    let base = std::env::temp_dir().join(format!("fos-sh-image-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir pt2 base");
    let img = base.join("root.ext4");
    let img_str = img.to_str().expect("utf8 img path");
    let bin = env!("CARGO_BIN_EXE_fos-sh");

    // Seed an initial clean ext4 image via a real `fos-sh` process.
    let init = Command::new(bin)
        .args([
            "--root-image",
            img_str,
            "--init-root",
            "-c",
            "echo seed > /seed.txt",
        ])
        .output()
        .expect("init ext4 image");
    assert_eq!(
        init.status.code(),
        Some(0),
        "init failed: stdout={} stderr={}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );
    assert_ne!(
        read_s_state(&img) & EXT4_VALID_FS,
        0,
        "cleanly closed writer must leave EXT4_VALID_FS set"
    );

    // Rule 2: a session that only reads must change zero bytes of the image.
    let bytes_before_ro = std::fs::read(&img).expect("read image before read-only session");
    let ro_sess = Command::new(bin)
        .args([
            "--root-image",
            img_str,
            "-c",
            "ls / && cat /seed.txt && fos fsck && fos sync",
        ])
        .output()
        .expect("read-only fos-sh session");
    assert_eq!(
        ro_sess.status.code(),
        Some(0),
        "read-only session failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ro_sess.stdout),
        String::from_utf8_lossy(&ro_sess.stderr)
    );
    let bytes_after_ro = std::fs::read(&img).expect("read image after read-only session");
    assert_eq!(
        bytes_before_ro, bytes_after_ro,
        "a session that writes nothing must change zero bytes of the ext4 image"
    );

    // Rule 1 & Rule 2 & Rule 4: while writer process 1 is alive (after its first write),
    // `EXT4_VALID_FS` is cleared on disk, no sidecar lock file exists, a second real `fos-sh`
    // process is refused with `IMAGE_BUSY` (exit 4), and read-only open is also refused with
    // `IMAGE_BUSY`. On clean close, `EXT4_VALID_FS` is restored.
    let mut writer1 = KillOnDrop(
        Command::new(bin)
            .args(["--root-image", img_str])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn writer 1"),
    );
    {
        let stdin = writer1.0.stdin.as_mut().expect("writer1 stdin");
        stdin
            .write_all(b"echo from-writer-1 > /w1.txt\necho WRITER_READY\n")
            .expect("write commands to writer1");
        stdin.flush().expect("flush writer1 stdin");
    }
    let mut out1 = BufReader::new(writer1.0.stdout.take().expect("writer1 stdout"));
    let mut ready_line = String::new();
    loop {
        ready_line.clear();
        let n = out1
            .read_line(&mut ready_line)
            .expect("read writer1 stdout");
        assert!(n > 0, "writer1 exited before WRITER_READY");
        if ready_line.trim() == "WRITER_READY" {
            break;
        }
    }

    // No sidecar lock file in `base`.
    let entries: Vec<String> = std::fs::read_dir(&base)
        .expect("read base dir")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["root.ext4".to_string()]);

    // `EXT4_VALID_FS` is cleared while the writer is alive after writing.
    assert_eq!(
        read_s_state(&img) & EXT4_VALID_FS,
        0,
        "writer must clear EXT4_VALID_FS before its first write"
    );

    // Second real process refused with `IMAGE_BUSY`, exit 4.
    let writer2 = Command::new(bin)
        .args(["--root-image", img_str, "-c", "echo second > /w2.txt"])
        .output()
        .expect("spawn writer 2");
    let stderr2 = String::from_utf8_lossy(&writer2.stderr);
    assert_eq!(
        writer2.status.code(),
        Some(4),
        "second concurrent writer must exit 4 (IMAGE_BUSY), got {:?} stderr={stderr2:?}",
        writer2.status.code()
    );
    assert!(
        stderr2.contains("IMAGE_BUSY"),
        "second writer stderr must name IMAGE_BUSY: {stderr2:?}"
    );

    // Rule 4: read-only open is also refused with `IMAGE_BUSY` while writer 1 lives.
    let ro_busy = Ext4Volume::open_file_read_only(&img)
        .err()
        .expect("read-only open must be refused while a writer lives");
    assert!(
        ro_busy.starts_with("IMAGE_BUSY:"),
        "expected IMAGE_BUSY for reader while writer lives, got {ro_busy:?}"
    );
    assert_eq!(ext4_error_exit_code(&ro_busy), Some(4));

    // Close writer 1 cleanly -> `EXT4_VALID_FS` restored.
    drop(writer1.0.stdin.take());
    let status1 = writer1.0.wait().expect("wait writer1");
    assert!(status1.success(), "writer1 must exit cleanly: {status1:?}");
    assert_ne!(
        read_s_state(&img) & EXT4_VALID_FS,
        0,
        "clean writer exit must restore EXT4_VALID_FS"
    );

    // Rule 4: read-only open takes a shared lock (two readers coexist, writer is blocked with
    // `IMAGE_BUSY`, writes are refused, and zero bytes change).
    let before_readers = std::fs::read(&img).expect("read before concurrent readers");
    let mut r1 = Ext4Volume::open_file_read_only(&img).expect("open reader 1");
    let r2 = Ext4Volume::open_file_read_only(&img).expect("open concurrent reader 2");
    assert_eq!(r1.read_file("/w1.txt").unwrap(), b"from-writer-1\n");
    assert_eq!(r2.read_file("/w1.txt").unwrap(), b"from-writer-1\n");
    assert!(
        r1.write_file("/ro-refused.txt", b"no").is_err(),
        "read-only volume must refuse writes"
    );
    let writer_while_readers = Command::new(bin)
        .args(["--root-image", img_str, "-c", "echo blocked > /b.txt"])
        .output()
        .expect("writer while readers active");
    assert_eq!(
        writer_while_readers.status.code(),
        Some(4),
        "writer must be refused while a reader holds shared lock: stderr={:?}",
        String::from_utf8_lossy(&writer_while_readers.stderr)
    );
    assert!(
        String::from_utf8_lossy(&writer_while_readers.stderr).contains("IMAGE_BUSY"),
        "stderr={:?}",
        String::from_utf8_lossy(&writer_while_readers.stderr)
    );
    drop(r1);
    drop(r2);
    assert_eq!(
        std::fs::read(&img).expect("read after readers"),
        before_readers,
        "read-only opens must change zero bytes"
    );

    // Rule 3a: child killed with SIGKILL while holding a dirty image that is structurally in
    // order -> lock disappears, `EXT4_VALID_FS` stays cleared, next writer validates via fsck,
    // opens, writes, and restores `EXT4_VALID_FS` on clean exit.
    let mut killed_ok = KillOnDrop(
        Command::new(bin)
            .args(["--root-image", img_str])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn killed-ok child"),
    );
    {
        let stdin = killed_ok.0.stdin.as_mut().expect("killed_ok stdin");
        stdin
            .write_all(b"echo before-kill > /k1.txt\necho KILL_OK_READY\n")
            .expect("write killed_ok");
        stdin.flush().expect("flush killed_ok");
    }
    let mut out_ok = BufReader::new(killed_ok.0.stdout.take().expect("killed_ok stdout"));
    loop {
        ready_line.clear();
        let n = out_ok.read_line(&mut ready_line).expect("read killed_ok");
        assert!(n > 0, "killed_ok exited early");
        if ready_line.trim() == "KILL_OK_READY" {
            break;
        }
    }
    killed_ok.0.kill().expect("SIGKILL killed_ok child");
    let _ = killed_ok.0.wait();
    assert_eq!(
        read_s_state(&img) & EXT4_VALID_FS,
        0,
        "SIGKILL must leave EXT4_VALID_FS cleared on disk"
    );

    let recover_ok = Command::new(bin)
        .args([
            "--root-image",
            img_str,
            "-c",
            "echo after-kill > /k2.txt && cat /k1.txt && cat /k2.txt",
        ])
        .output()
        .expect("recover valid unclean image");
    let recover_out = String::from_utf8_lossy(&recover_ok.stdout);
    let recover_err = String::from_utf8_lossy(&recover_ok.stderr);
    assert_eq!(
        recover_ok.status.code(),
        Some(0),
        "valid image after kill must open and recover: stdout={recover_out:?} stderr={recover_err:?}"
    );
    assert!(
        recover_out.contains("before-kill") && recover_out.contains("after-kill"),
        "stdout={recover_out:?}"
    );
    assert_ne!(
        read_s_state(&img) & EXT4_VALID_FS,
        0,
        "clean recovery session must restore EXT4_VALID_FS"
    );

    // Rule 3b: child killed with SIGKILL after writing, plus planted inconsistencies ->
    // next writer refuses with `IMAGE_UNCLEAN`, exit 14, names the finding count and the first
    // finding, and writes zero bytes.
    let mut killed_bad = KillOnDrop(
        Command::new(bin)
            .args(["--root-image", img_str])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn killed-bad child"),
    );
    {
        let stdin = killed_bad.0.stdin.as_mut().expect("killed_bad stdin");
        stdin
            .write_all(b"echo before-corrupt > /k3.txt\necho KILL_BAD_READY\n")
            .expect("write killed_bad");
        stdin.flush().expect("flush killed_bad");
    }
    let mut out_bad = BufReader::new(killed_bad.0.stdout.take().expect("killed_bad stdout"));
    loop {
        ready_line.clear();
        let n = out_bad.read_line(&mut ready_line).expect("read killed_bad");
        assert!(n > 0, "killed_bad exited early");
        if ready_line.trim() == "KILL_BAD_READY" {
            break;
        }
    }
    killed_bad.0.kill().expect("SIGKILL killed_bad child");
    let _ = killed_bad.0.wait();
    assert_eq!(
        read_s_state(&img) & EXT4_VALID_FS,
        0,
        "SIGKILL must leave EXT4_VALID_FS cleared before corruption check"
    );

    // Plant inconsistencies: skew `sb_free_blocks` (+1, triggering both sb-vs-BGDT and
    // sb-vs-actual mismatches) and set `bg_used_dirs_count_lo` to 99 -> 3 total findings.
    let mut corrupted = std::fs::read(&img).expect("read unclean image");
    let sb_fb_off = EXT4_SB_OFFSET + 0x0C;
    let cur_fb = u32::from_le_bytes(corrupted[sb_fb_off..sb_fb_off + 4].try_into().unwrap());
    corrupted[sb_fb_off..sb_fb_off + 4].copy_from_slice(&(cur_fb + 1).to_le_bytes());
    let bg_dirs_off = BLOCK_SIZE + 0x10;
    corrupted[bg_dirs_off..bg_dirs_off + 2].copy_from_slice(&99u16.to_le_bytes());
    std::fs::write(&img, &corrupted).expect("write planted inconsistent image");

    let refused = Command::new(bin)
        .args([
            "--root-image",
            img_str,
            "-c",
            "echo must-not-write > /no.txt",
        ])
        .output()
        .expect("run writer on unclean inconsistent image");
    let refused_err = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(
        refused.status.code(),
        Some(14),
        "inconsistent unclean image must exit 14 (IMAGE_UNCLEAN), got {:?} stderr={refused_err:?}",
        refused.status.code()
    );
    assert!(
        refused_err.contains("IMAGE_UNCLEAN")
            && refused_err.contains("3 findings")
            && refused_err.contains("superblock and BGDT free counters disagree"),
        "IMAGE_UNCLEAN refusal must include count and first finding: {refused_err:?}"
    );
    assert_eq!(
        std::fs::read(&img).expect("read image after IMAGE_UNCLEAN refusal"),
        corrupted,
        "IMAGE_UNCLEAN refusal must write zero bytes to the image"
    );

    let lib_err = Ext4Volume::open_file(&img)
        .err()
        .expect("Ext4Volume::open_file must also refuse inconsistent unclean image");
    assert!(
        lib_err.starts_with("IMAGE_UNCLEAN:")
            && lib_err.contains("3 findings")
            && lib_err.contains("superblock and BGDT free counters disagree"),
        "unexpected Ext4Volume::open_file error: {lib_err:?}"
    );
    assert_eq!(ext4_error_exit_code(&lib_err), Some(14));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fos_3a9uy_mail_inbox_and_events_unknown_subject_exits_10() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    let digest = format!("blake3:{}", "ab".repeat(32));
    let reply_data: Arc<Mutex<JsonVal>> = Arc::new(Mutex::new(JsonVal::obj(vec![])));
    let reply_bg = Arc::clone(&reply_data);
    let server = MockPlaneServer::start("mail-subject", move |req_id, _method, _req| {
        mock_ok_envelope(req_id, reply_bg.lock().unwrap().clone())
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let known_text = |text: &str, origin: &str| {
        JsonVal::obj(vec![
            ("state", JsonVal::s("Known")),
            (
                "value",
                JsonVal::obj(vec![
                    ("untrusted", JsonVal::s(text)),
                    ("origin", JsonVal::s(origin)),
                    ("label", JsonVal::s("untrusted")),
                ]),
            ),
        ])
    };
    let unknown_text = |reason: &str| {
        JsonVal::obj(vec![
            ("state", JsonVal::s("Unknown")),
            ("reason", JsonVal::s(reason)),
        ])
    };

    // 1. `fos mail inbox`: one normal letter + one letter with Unknown subject (truncated page)
    //    must keep both letters, show `subject=unknown reason="..."`, keep `next:`, and exit 10.
    let inbox_reason = "message `msg_big` subject (70000 encoded bytes) exceeds single-page reply budget (61440 bytes)";
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        (
            "messages",
            JsonVal::Arr(vec![
                JsonVal::obj(vec![
                    ("message_id", JsonVal::s("msg_good")),
                    ("event_seq", JsonVal::wide(1)),
                    ("sender", JsonVal::s("ann")),
                    ("recipient", JsonVal::s("bob")),
                    ("subject", known_text("hello bob", "ann")),
                    ("body", known_text("normal body", "ann")),
                    ("body_digest", JsonVal::s(&digest)),
                    ("reply_to", JsonVal::Null),
                    ("read", JsonVal::Bool(false)),
                    ("acked", JsonVal::Bool(false)),
                ]),
                JsonVal::obj(vec![
                    ("message_id", JsonVal::s("msg_big")),
                    ("event_seq", JsonVal::wide(2)),
                    ("sender", JsonVal::s("ann")),
                    ("recipient", JsonVal::s("bob")),
                    ("subject", unknown_text(inbox_reason)),
                    ("body", known_text("kept body", "ann")),
                    ("body_digest", JsonVal::s(&digest)),
                    ("reply_to", JsonVal::Null),
                    ("read", JsonVal::Bool(false)),
                    ("acked", JsonVal::Bool(false)),
                ]),
            ]),
        ),
        ("count", JsonVal::wide(2)),
        ("pending_count", JsonVal::wide(3)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(3)),
        ("next_cursor", JsonVal::wide(2)),
        ("truncated", JsonVal::Bool(true)),
    ]);

    let in_txt = sh
        .eval_script("fos mail inbox --actor bob")
        .expect("inbox unknown subject txt");
    assert_eq!(
        in_txt.exit_code, 10,
        "inbox unknown subject must exit 10: out={:?} err={:?}",
        in_txt.stdout, in_txt.stderr
    );
    assert!(
        in_txt.stdout.contains("id=msg_good")
            && in_txt.stdout.contains("subject(untrusted)=\"hello bob\"")
            && in_txt.stdout.contains("  | normal body")
            && in_txt.stdout.contains("id=msg_big")
            && in_txt
                .stdout
                .contains(&format!("subject=unknown reason=\"{inbox_reason}\""))
            && in_txt.stdout.contains("  | kept body")
            && in_txt
                .stdout
                .contains("next: fos mail inbox --after 2 --actor bob"),
        "inbox unknown subject stdout unexpected:\n{}",
        in_txt.stdout
    );
    let big_line = in_txt
        .stdout
        .lines()
        .find(|line| line.contains("id=msg_big"))
        .expect("msg_big line");
    assert!(
        !big_line.contains("subject(untrusted)="),
        "unknown subject must never render as empty known subject: {big_line}"
    );
    assert!(
        in_txt.stderr.contains("MAIL_SUBJECT_UNKNOWN") && in_txt.stderr.contains(inbox_reason),
        "inbox unknown subject stderr unexpected: {:?}",
        in_txt.stderr
    );

    let in_js = sh
        .eval_script("fos mail inbox --actor bob --json")
        .expect("inbox unknown subject json");
    assert_eq!(in_js.exit_code, 10, "out={:?}", in_js.stdout);
    assert!(in_js.stderr.is_empty(), "err={:?}", in_js.stderr);
    let in_env = parse_json(in_js.stdout.trim()).expect("parse inbox unknown subject json");
    assert_eq!(in_env.get("ok"), Some(&JsonVal::Bool(false)));
    assert_eq!(
        in_env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("MAIL_SUBJECT_UNKNOWN")
    );
    assert_eq!(
        in_env
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonVal::as_str),
        Some("partial")
    );
    assert_eq!(
        in_env
            .get("data")
            .and_then(|d| d.get("messages"))
            .and_then(JsonVal::as_array)
            .map(<[JsonVal]>::len),
        Some(2)
    );
    assert_eq!(
        in_env
            .get("commands")
            .and_then(JsonVal::as_array)
            .and_then(|arr| arr.first())
            .and_then(JsonVal::as_str),
        Some("fos mail inbox --after 2 --actor bob")
    );

    // 2. `fos mail inbox` with BOTH subject and body Unknown on the same letter keeps both reasons
    //    and exits 10 without rendering empty content.
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        (
            "messages",
            JsonVal::Arr(vec![JsonVal::obj(vec![
                ("message_id", JsonVal::s("msg_both")),
                ("event_seq", JsonVal::wide(3)),
                ("sender", JsonVal::s("ann")),
                ("recipient", JsonVal::s("bob")),
                ("subject", unknown_text("subject exceeds page budget")),
                ("body", unknown_text("body exceeds page budget")),
                ("body_digest", JsonVal::s(&digest)),
                ("reply_to", JsonVal::Null),
                ("read", JsonVal::Bool(false)),
                ("acked", JsonVal::Bool(false)),
            ])]),
        ),
        ("count", JsonVal::wide(1)),
        ("pending_count", JsonVal::wide(1)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(3)),
        ("next_cursor", JsonVal::wide(3)),
        ("truncated", JsonVal::Bool(false)),
    ]);
    let both_txt = sh
        .eval_script("fos mail inbox --actor bob")
        .expect("inbox both unknown");
    assert_eq!(both_txt.exit_code, 10, "err={:?}", both_txt.stderr);
    assert!(
        both_txt
            .stdout
            .contains("subject=unknown reason=\"subject exceeds page budget\"")
            && both_txt
                .stdout
                .contains("body=unknown reason=\"body exceeds page budget\"")
            && !both_txt.stdout.contains("  | ")
            && both_txt.stderr.contains("subject exceeds page budget")
            && both_txt.stderr.contains("body exceeds page budget"),
        "both unknown output unexpected:\nstdout:\n{}\nstderr:\n{}",
        both_txt.stdout,
        both_txt.stderr
    );

    // 3. `fos mail events`: one normal event + one event with Unknown subject keeps both events,
    //    renders `subject=unknown reason="..."`, and exits 10 in text and `--json`.
    let ev_reason = "event subject exceeds single-page reply budget";
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        (
            "events",
            JsonVal::Arr(vec![
                JsonVal::obj(vec![
                    ("event_seq", JsonVal::wide(1)),
                    ("kind", JsonVal::s("mail.sent")),
                    ("message_id", JsonVal::s("msg_ev_ok")),
                    ("sender", JsonVal::s("ann")),
                    ("subject", known_text("short subj", "ann")),
                    ("body_digest", JsonVal::s(&digest)),
                    ("reply_to", JsonVal::Null),
                    ("read", JsonVal::Bool(false)),
                    ("acked", JsonVal::Bool(false)),
                ]),
                JsonVal::obj(vec![
                    ("event_seq", JsonVal::wide(2)),
                    ("kind", JsonVal::s("mail.sent")),
                    ("message_id", JsonVal::s("msg_ev_big")),
                    ("sender", JsonVal::s("ann")),
                    ("subject", unknown_text(ev_reason)),
                    ("body_digest", JsonVal::s(&digest)),
                    ("reply_to", JsonVal::Null),
                    ("read", JsonVal::Bool(false)),
                    ("acked", JsonVal::Bool(false)),
                ]),
            ]),
        ),
        ("count", JsonVal::wide(2)),
        ("acked_cursor", JsonVal::wide(0)),
        ("latest_cursor", JsonVal::wide(2)),
        ("next_cursor", JsonVal::wide(2)),
        ("truncated", JsonVal::Bool(false)),
    ]);

    let ev_txt = sh
        .eval_script("fos mail events --actor bob")
        .expect("events unknown subject txt");
    assert_eq!(
        ev_txt.exit_code, 10,
        "events unknown subject must exit 10: out={:?} err={:?}",
        ev_txt.stdout, ev_txt.stderr
    );
    assert!(
        ev_txt.stdout.contains("id=msg_ev_ok")
            && ev_txt.stdout.contains("subject(untrusted)=\"short subj\"")
            && ev_txt.stdout.contains("id=msg_ev_big")
            && ev_txt
                .stdout
                .contains(&format!("subject=unknown reason=\"{ev_reason}\"")),
        "events unknown subject stdout unexpected:\n{}",
        ev_txt.stdout
    );
    let ev_big_line = ev_txt
        .stdout
        .lines()
        .find(|line| line.contains("id=msg_ev_big"))
        .expect("msg_ev_big line");
    assert!(
        !ev_big_line.contains("subject(untrusted)="),
        "{ev_big_line}"
    );
    assert!(
        ev_txt.stderr.contains("MAIL_SUBJECT_UNKNOWN") && ev_txt.stderr.contains(ev_reason),
        "events unknown subject stderr unexpected: {:?}",
        ev_txt.stderr
    );

    let ev_js = sh
        .eval_script("fos mail events --actor bob --json")
        .expect("events unknown subject json");
    assert_eq!(ev_js.exit_code, 10, "out={:?}", ev_js.stdout);
    assert!(ev_js.stderr.is_empty(), "err={:?}", ev_js.stderr);
    let ev_env = parse_json(ev_js.stdout.trim()).expect("parse events unknown subject json");
    assert_eq!(ev_env.get("ok"), Some(&JsonVal::Bool(false)));
    assert_eq!(
        ev_env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("MAIL_SUBJECT_UNKNOWN")
    );
    assert_eq!(
        ev_env
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonVal::as_str),
        Some("partial")
    );
    assert_eq!(
        ev_env
            .get("data")
            .and_then(|d| d.get("events"))
            .and_then(JsonVal::as_array)
            .map(<[JsonVal]>::len),
        Some(2)
    );

    // 4. Refusal controls: Unknown subject with empty reason or unrecognized state still fails
    //    closed with `MALFORMED_REPLY` (exit 14) on `fos mail events`.
    for bad_subject in [
        unknown_text(""),
        JsonVal::obj(vec![("state", JsonVal::s("Bogus"))]),
    ] {
        *reply_data.lock().unwrap() = JsonVal::obj(vec![
            (
                "events",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("event_seq", JsonVal::wide(1)),
                    ("kind", JsonVal::s("mail.sent")),
                    ("message_id", JsonVal::s("msg_bad")),
                    ("sender", JsonVal::s("ann")),
                    ("subject", bad_subject),
                    ("body_digest", JsonVal::s(&digest)),
                    ("reply_to", JsonVal::Null),
                    ("read", JsonVal::Bool(false)),
                    ("acked", JsonVal::Bool(false)),
                ])]),
            ),
            ("count", JsonVal::wide(1)),
            ("acked_cursor", JsonVal::wide(0)),
            ("latest_cursor", JsonVal::wide(1)),
            ("next_cursor", JsonVal::wide(1)),
            ("truncated", JsonVal::Bool(false)),
        ]);
        let bad = sh
            .eval_script("fos mail events --actor bob")
            .expect("events malformed subject");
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

#[test]
fn fos_3a9uy_anchor_verify_unknown_exits_7_and_preserves_envelope() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    let reply_data: Arc<Mutex<JsonVal>> = Arc::new(Mutex::new(JsonVal::obj(vec![])));
    let reply_bg = Arc::clone(&reply_data);
    let server = MockPlaneServer::start("anchor-unknown", move |req_id, _method, _req| {
        mock_ok_envelope(req_id, reply_bg.lock().unwrap().clone())
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // 1. Cross-session Unknown and HistoryTruncated Unknown both exit 7, print one honest line on
    //    stdout, and preserve the plane's real `ok: true` envelope under `--json`.
    let cross_session = "an earlier session captured this anchor, and this one sees other records. Capture a new one with anchor.capture";
    for (aid, detail_opt) in [
        ("anc-old", Some(cross_session)),
        (
            "anc-trunc",
            Some("HistoryTruncated { requested_seq: 1, retention_floor_seq: 5 }"),
        ),
        ("anc-bare", None),
    ] {
        let mut fields = vec![
            ("anchor_id", JsonVal::s(aid)),
            ("verified", JsonVal::Bool(false)),
            ("outcome", JsonVal::s("Unknown")),
        ];
        if let Some(d) = detail_opt {
            fields.push(("detail", JsonVal::s(d)));
        }
        *reply_data.lock().unwrap() = JsonVal::obj(fields);

        let txt = sh
            .eval_script(&format!("fos anchor verify {aid}"))
            .expect("verify unknown txt");
        assert_eq!(
            txt.exit_code, 7,
            "verify Unknown must exit 7: out={:?} err={:?}",
            txt.stdout, txt.stderr
        );
        assert!(txt.stderr.is_empty(), "err={:?}", txt.stderr);
        let expected_line = match detail_opt {
            Some(d) => format!("anchor verify id={aid} outcome=Unknown detail={d}\n"),
            None => format!("anchor verify id={aid} outcome=Unknown\n"),
        };
        assert_eq!(txt.stdout, expected_line);

        let js = sh
            .eval_script(&format!("fos anchor verify {aid} --json"))
            .expect("verify unknown json");
        assert_eq!(
            js.exit_code, 7,
            "verify Unknown --json must exit 7: out={:?} err={:?}",
            js.stdout, js.stderr
        );
        assert!(js.stderr.is_empty(), "err={:?}", js.stderr);
        assert!(
            !js.stdout.contains("no reply of the plane"),
            "must preserve plane envelope instead of synthesizing refusal: {}",
            js.stdout
        );
        let env = parse_json(js.stdout.trim()).expect("parse verify unknown json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(true)));
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get("verified"))
                .and_then(JsonVal::as_bool),
            Some(false)
        );
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get("outcome"))
                .and_then(JsonVal::as_str),
            Some("Unknown")
        );
        assert_eq!(
            env.get("data")
                .and_then(|d| d.get("detail"))
                .and_then(JsonVal::as_str),
            detail_opt
        );
    }

    // 2. Refusal controls: contradictory `verified: true` with `outcome: "Unknown"`, and an
    //    unrecognized `outcome`, fail closed with `MALFORMED_REPLY` (exit 14).
    for (bad_data, bad_field) in [
        (
            JsonVal::obj(vec![
                ("anchor_id", JsonVal::s("anc-bad")),
                ("verified", JsonVal::Bool(true)),
                ("outcome", JsonVal::s("Unknown")),
            ]),
            "verified",
        ),
        (
            JsonVal::obj(vec![
                ("anchor_id", JsonVal::s("anc-bad")),
                ("verified", JsonVal::Bool(false)),
                ("outcome", JsonVal::s("Maybe")),
            ]),
            "outcome",
        ),
    ] {
        *reply_data.lock().unwrap() = bad_data;
        let bad = sh
            .eval_script("fos anchor verify anc-bad")
            .expect("verify bad outcome");
        assert_eq!(
            (bad.exit_code, bad.stdout.as_str()),
            (14, ""),
            "err={:?}",
            bad.stderr
        );
        assert!(
            bad.stderr.contains("MALFORMED_REPLY") && bad.stderr.contains(bad_field),
            "err={:?}",
            bad.stderr
        );
    }

    // 3. Positive control: `verified: true` still exits 0.
    *reply_data.lock().unwrap() = JsonVal::obj(vec![
        ("anchor_id", JsonVal::s("anc-ok")),
        ("verified", JsonVal::Bool(true)),
    ]);
    let ok = sh
        .eval_script("fos anchor verify anc-ok")
        .expect("verify ok");
    assert_eq!(ok.exit_code, 0, "err={:?}", ok.stderr);
    assert_eq!(ok.stdout, "anchor verified id=anc-ok ok=true\n");
}

#[test]
fn fos_3a9uy_swarm_and_edit_status_malformed_receipt_exit_14_while_start_exits_11() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    let reply_data: Arc<Mutex<JsonVal>> = Arc::new(Mutex::new(JsonVal::obj(vec![])));
    let reply_bg = Arc::clone(&reply_data);
    let server = MockPlaneServer::start("bad-receipts", move |req_id, _method, _req| {
        mock_ok_envelope(req_id, reply_bg.lock().unwrap().clone())
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let valid_swarm = |actor: &str, replayed: bool, lease_conflict_verified: bool| {
        JsonVal::obj(vec![
            ("swarm_run_id", JsonVal::s("r1")),
            ("actor", JsonVal::s(actor)),
            ("op_id", JsonVal::s("op-swarm-r1-3")),
            ("agent_count", JsonVal::Int(2)),
            ("per_agent_budget", JsonVal::Int(8)),
            ("undone", JsonVal::Bool(false)),
            ("replayed", JsonVal::Bool(replayed)),
            ("fence_token_1", JsonVal::Int(1)),
            ("fence_token_2", JsonVal::Int(2)),
            ("before_witness_seq", JsonVal::Int(2)),
            ("witness_head_seq", JsonVal::Int(25)),
            (
                "lease_conflict_verified",
                JsonVal::Bool(lease_conflict_verified),
            ),
            (
                "files_written",
                JsonVal::Arr(vec![
                    JsonVal::s("swarm/r1/shared.txt"),
                    JsonVal::s("swarm/r1/agent-1.txt"),
                    JsonVal::s("swarm/r1/agent-2.txt"),
                ]),
            ),
        ])
    };
    let valid_edit_status = |agent: &str, replayed: bool, charged: i64| {
        JsonVal::obj(vec![
            ("op_id", JsonVal::s("op-edit-1")),
            ("agent", JsonVal::s(agent)),
            ("path", JsonVal::s("src/app.rs")),
            ("witness_seq", JsonVal::Int(5)),
            ("cost", JsonVal::Int(2)),
            ("charged", JsonVal::Int(charged)),
            ("budget_available_after", JsonVal::Int(98)),
            ("replayed", JsonVal::Bool(replayed)),
        ])
    };

    // 1. Read-only `fos swarm status` with contradictory receipts must exit 14 (`MALFORMED_REPLY`,
    //    class `integrity`, `retryable: false`, `wrote: "none"`), NOT 7 (`unavailable`).
    for bad_swarm in [
        valid_swarm("other", true, true),
        valid_swarm("lead", false, true),
        valid_swarm("lead", true, false),
    ] {
        *reply_data.lock().unwrap() = bad_swarm;
        let txt = sh
            .eval_script("fos swarm status --run-id r1 --actor lead")
            .expect("swarm status bad txt");
        assert_eq!(
            (txt.exit_code, txt.stdout.as_str()),
            (14, ""),
            "swarm status bad receipt must exit 14: err={:?}",
            txt.stderr
        );
        assert!(
            txt.stderr.contains("MALFORMED_REPLY"),
            "err={:?}",
            txt.stderr
        );

        let js = sh
            .eval_script("fos swarm status --run-id r1 --actor lead --json")
            .expect("swarm status bad json");
        assert_eq!(js.exit_code, 14, "out={:?} err={:?}", js.stdout, js.stderr);
        assert!(js.stderr.is_empty(), "err={:?}", js.stderr);
        let env = parse_json(js.stdout.trim()).expect("parse swarm status bad json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)));
        let err = env.get("error").expect("error object");
        assert_eq!(
            err.get("code").and_then(JsonVal::as_str),
            Some("MALFORMED_REPLY")
        );
        assert_eq!(
            err.get("class").and_then(JsonVal::as_str),
            Some("integrity")
        );
        assert_eq!(err.get("wrote").and_then(JsonVal::as_str), Some("none"));
        assert_eq!(err.get("retryable").and_then(JsonVal::as_bool), Some(false));
    }

    // 2. Read-only `fos edit-status` with contradictory receipts also exits 14 (`MALFORMED_REPLY`,
    //    not retryable).
    for bad_edit in [
        valid_edit_status("bob", true, 0),
        valid_edit_status("alice", false, 0),
        valid_edit_status("alice", true, 2),
    ] {
        *reply_data.lock().unwrap() = bad_edit;
        let txt = sh
            .eval_script("fos edit-status alice --idem k1")
            .expect("edit-status bad txt");
        assert_eq!(
            (txt.exit_code, txt.stdout.as_str()),
            (14, ""),
            "edit-status bad receipt must exit 14: err={:?}",
            txt.stderr
        );
        assert!(
            txt.stderr.contains("MALFORMED_REPLY"),
            "err={:?}",
            txt.stderr
        );

        let js = sh
            .eval_script("fos edit-status alice --idem k1 --json")
            .expect("edit-status bad json");
        assert_eq!(js.exit_code, 14, "out={:?} err={:?}", js.stdout, js.stderr);
        assert!(js.stderr.is_empty(), "err={:?}", js.stderr);
        let env = parse_json(js.stdout.trim()).expect("parse edit-status bad json");
        let err = env.get("error").expect("error object");
        assert_eq!(
            err.get("code").and_then(JsonVal::as_str),
            Some("MALFORMED_REPLY")
        );
        assert_eq!(
            err.get("class").and_then(JsonVal::as_str),
            Some("integrity")
        );
        assert_eq!(err.get("retryable").and_then(JsonVal::as_bool), Some(false));
    }

    // 3. Mutating `fos swarm start` with a contradictory receipt stays exit 11 (`OUTCOME_UNKNOWN`,
    //    `wrote: "unknown"`, `retryable: false`) because dispatch already occurred.
    *reply_data.lock().unwrap() = valid_swarm("other", false, true);
    let start_js = sh
        .eval_script("fos swarm start --run-id r1 --actor lead --agents 2 --per-agent 8 --json")
        .expect("swarm start bad json");
    assert_eq!(
        start_js.exit_code, 11,
        "mutating swarm start bad receipt must stay exit 11: out={:?} err={:?}",
        start_js.stdout, start_js.stderr
    );
    let start_env = parse_json(start_js.stdout.trim()).expect("parse swarm start bad json");
    let start_err = start_env.get("error").expect("error object");
    assert_eq!(
        start_err.get("code").and_then(JsonVal::as_str),
        Some("OUTCOME_UNKNOWN")
    );
    assert_eq!(
        start_err.get("wrote").and_then(JsonVal::as_str),
        Some("unknown")
    );
    assert_eq!(
        start_err.get("retryable").and_then(JsonVal::as_bool),
        Some(false)
    );

    // 4. Positive controls: consistent receipts exit 0 on both `fos swarm status` and
    //    `fos edit-status`.
    *reply_data.lock().unwrap() = valid_swarm("lead", true, true);
    let ok_sw = sh
        .eval_script("fos swarm status --run-id r1 --actor lead")
        .expect("swarm status ok");
    assert_eq!(ok_sw.exit_code, 0, "err={:?}", ok_sw.stderr);
    assert!(ok_sw.stdout.contains("swarm completed run_id=r1"));

    *reply_data.lock().unwrap() = valid_edit_status("alice", true, 0);
    let ok_ed = sh
        .eval_script("fos edit-status alice --idem k1")
        .expect("edit-status ok");
    assert_eq!(ok_ed.exit_code, 0, "err={:?}", ok_ed.stderr);
    assert!(ok_ed.stdout.contains("edit replayed op_id=op-edit-1"));
}

/// `create_file` uses `create_new(true)` (never replaces an existing or
/// held image), writes a cleared `EXT4_VALID_FS` from byte 0 until synced and closed, `--init-root`
/// keeps its lock with zero unlocked gap, and remounting the same file under any path spelling
/// (comparing dev+ino) reuses the held session instead of releasing the lock or failing `IMAGE_BUSY`.
#[test]
fn fos_3a9uy_create_file_never_replaces_and_remount_keeps_lock() {
    use fos_sh::ext4_volume::{EXT4_SB_OFFSET, EXT4_SB_STATE_OFFSET, EXT4_VALID_FS, Ext4Volume};

    let read_s_state = |img: &std::path::Path| -> u16 {
        let bytes = std::fs::read(img).expect("read image bytes");
        let off = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
        u16::from_le_bytes([bytes[off], bytes[off + 1]])
    };

    let base = std::env::temp_dir().join(format!("fos-sh-create-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir r2 base");

    // 1. `create_file` on an image held by another session is refused and changes zero bytes.
    let img = base.join("held.ext4");
    {
        let mut vol = Ext4Volume::create_file(&img, 64, "held").expect("create held");
        vol.write_file("/keep.txt", b"do-not-touch")
            .expect("seed keep");
    }
    let holder = ShellState::with_ext4_root(img.clone()).expect("mount holder");
    let before_held = std::fs::read(&img).expect("snapshot held");
    let err_held = Ext4Volume::create_file(&img, 64, "wipe")
        .err()
        .expect("create_file on held image must fail");
    assert!(err_held.contains("already exists"), "{err_held:?}");
    assert_eq!(
        std::fs::read(&img).expect("read held after refusal"),
        before_held,
        "create_file on held image must change zero bytes"
    );

    // 2. `create_file` on an existing closed image is also refused and changes zero bytes.
    drop(holder);
    let before_closed = std::fs::read(&img).expect("snapshot closed");
    let err_closed = Ext4Volume::create_file(&img, 64, "wipe2")
        .err()
        .expect("create_file on existing closed image must fail");
    assert!(err_closed.contains("already exists"), "{err_closed:?}");
    assert_eq!(
        std::fs::read(&img).expect("read closed after refusal"),
        before_closed,
        "create_file on existing closed image must change zero bytes"
    );

    // 3. `create_file` writes `EXT4_VALID_FS` cleared from byte 0 until cleanly closed.
    let fresh = base.join("fresh.ext4");
    {
        let vol = Ext4Volume::create_file(&fresh, 64, "fresh").expect("create fresh");
        assert_eq!(
            read_s_state(&fresh) & EXT4_VALID_FS,
            0,
            "freshly created image must carry cleared EXT4_VALID_FS while creator holds it"
        );
        drop(vol);
    }
    assert_ne!(
        read_s_state(&fresh) & EXT4_VALID_FS,
        0,
        "clean close of created image must set EXT4_VALID_FS"
    );

    // 4. `--init-root` creates and keeps the lock continuously; a second `--init-root` while it
    //    is open sees the existing file and is refused with `IMAGE_BUSY`, touching zero bytes.
    let init_img = base.join("init.ext4");
    let mut init_sh =
        ShellState::init_or_open_ext4_root(init_img.clone()).expect("init_or_open fresh");
    assert_eq!(
        read_s_state(&init_img) & EXT4_VALID_FS,
        0,
        "init_or_open_ext4_root must keep session open with EXT4_VALID_FS cleared"
    );
    let busy_ro = Ext4Volume::open_file_read_only(&init_img)
        .err()
        .expect("read-only open must be blocked while init_sh holds lock");
    assert!(busy_ro.starts_with("IMAGE_BUSY:"), "{busy_ro:?}");
    let before_second_init = std::fs::read(&init_img).expect("snapshot init_img");
    let second_init_err = ShellState::init_or_open_ext4_root(init_img.clone())
        .expect_err("second init_or_open while first holds lock must fail IMAGE_BUSY");
    assert!(
        second_init_err.starts_with("IMAGE_BUSY:"),
        "unexpected second init error: {second_init_err:?}"
    );
    assert_eq!(
        std::fs::read(&init_img).expect("read init_img after second init refusal"),
        before_second_init,
        "refused second init_or_open must change zero bytes"
    );
    let wrote = init_sh
        .eval_script("echo persisted > /kept.txt")
        .expect("write kept.txt");
    assert_eq!(wrote.exit_code, 0, "err={:?}", wrote.stderr);
    drop(init_sh);
    assert_ne!(read_s_state(&init_img) & EXT4_VALID_FS, 0);

    // Reopening existing image with `init_or_open_ext4_root` preserves `/kept.txt`.
    let mut sh = ShellState::init_or_open_ext4_root(init_img.clone()).expect("reopen existing");
    let cat = sh.eval_script("cat /kept.txt").expect("cat kept");
    assert_eq!(cat.exit_code, 0, "err={:?}", cat.stderr);
    assert_eq!(cat.stdout, "persisted\n");

    // 5. Remounting the same file via a differently spelled path (`dir/./init.ext4`) and via a
    //    symlink succeeds without self-`IMAGE_BUSY`, never drops and re-acquires the lock (dirtying
    //    the session first so dropping it would have set `EXT4_VALID_FS = 1` on disk!), and keeps
    //    holding the exclusive lock.
    let dirty_before_remount = sh
        .eval_script("echo dirty > /remount_dirty.txt")
        .expect("dirty before remount");
    assert_eq!(dirty_before_remount.exit_code, 0);
    assert_eq!(
        read_s_state(&init_img) & EXT4_VALID_FS,
        0,
        "image must have cleared EXT4_VALID_FS before same-file remount"
    );
    let dotted = base.join(".").join("init.ext4");
    sh.mount_ext4_root(dotted)
        .expect("remount via dotted path spelling must reuse held session");
    assert_eq!(
        read_s_state(&init_img) & EXT4_VALID_FS,
        0,
        "same-file remount must NOT drop/reopen the held session (which would restore EXT4_VALID_FS)"
    );
    let still_busy = Ext4Volume::open_file(&init_img)
        .err()
        .expect("lock must remain held across same-file remount");
    assert!(still_busy.starts_with("IMAGE_BUSY:"), "{still_busy:?}");

    #[cfg(unix)]
    {
        let alias = base.join("alias.ext4");
        std::os::unix::fs::symlink(&init_img, &alias).expect("symlink alias");
        sh.mount_ext4_root(alias)
            .expect("remount via symlink to same dev+ino must reuse held session");
        assert_eq!(
            read_s_state(&init_img) & EXT4_VALID_FS,
            0,
            "symlink same-file remount must NOT drop/reopen the held session"
        );
        let still_busy2 = Ext4Volume::open_file(&init_img)
            .err()
            .expect("lock must remain held across symlink remount");
        assert!(still_busy2.starts_with("IMAGE_BUSY:"), "{still_busy2:?}");
    }

    // 6. Real `fos-sh --root-image <path> --init-root` CLI wiring creates, bootstraps, and
    //    marks clean on exit.
    let cli_img = base.join("cli_init.ext4");
    let cli_out = std::process::Command::new(env!("CARGO_BIN_EXE_fos-sh"))
        .args([
            "--root-image",
            cli_img.to_str().expect("utf8 cli_img"),
            "--init-root",
            "-c",
            "cat /etc/os-release",
        ])
        .output()
        .expect("spawn fos-sh --init-root");
    assert_eq!(
        cli_out.status.code(),
        Some(0),
        "fos-sh --init-root failed: stderr={:?}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&cli_out.stdout).contains("ID=frankenos"),
        "stdout={:?}",
        String::from_utf8_lossy(&cli_out.stdout)
    );
    assert_ne!(
        read_s_state(&cli_img) & EXT4_VALID_FS,
        0,
        "clean exit of fos-sh --init-root must set EXT4_VALID_FS"
    );

    drop(sh);
    let _ = std::fs::remove_dir_all(&base);
}

/// ESC, CR, and bidi override marks in
/// `fos anchor verify` (`Unknown`, `Verified`, and `Refused`), `fos anchor as-of` (`Unknown` and
/// `Verified`), `fos anchor capture`, `ls` / `ls -l` (names and errors), `fos situation` stderr
/// and partial/error JSON, `fos mail send` lost-reply JSON/stderr, `IMAGE_UNCLEAN` entry names,
/// `fos fsck` / `fos situation` volume labels, `fos-sh --ffsd-sock`, `fos-sh mcp serve`, and the
/// `other =>` plane error arm pass through `visible()` once for terminal output while staying raw
/// (JSON-escaped, never double-escaped) in `--json` output.
#[test]
fn fos_3a9uy_terminal_escapes_filtered_once_in_text_and_raw_in_json() {
    use fos_sh::ext4_volume::{
        BLOCK_SIZE, EXT4_SB_OFFSET, EXT4_SB_STATE_OFFSET, Ext4Volume, FIRST_DATA_BLOCK_NUM,
    };
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::fs::DirBuilderExt as _;
    use std::os::unix::net::UnixListener;
    use std::process::Command;
    use std::sync::{Arc, Mutex};

    let has_raw_tricky = |s: &str| s.contains('\x1b') || s.contains('\r') || s.contains('\u{202e}');
    let bin = env!("CARGO_BIN_EXE_fos-sh");

    // 1. `fos anchor verify` (`Unknown`, `Verified`, `Refused`), `fos anchor as-of` (`Unknown`,
    //    `Verified`), `fos anchor capture`, `fos situation` partial error, and `fos mail send`
    //    lost-reply `OUTCOME_UNKNOWN`.
    let raw_aid = "anc\x1b\r\u{202e}1";
    let raw_detail = "bad\x1b[31m\r\u{202e}detail";
    let raw_table = "tbl\x1b\r\u{202e}x";
    let raw_hash = "h\x1b[31m\r\u{202e}0123456789abcdef";
    let mode = Arc::new(Mutex::new("verify_unknown".to_string()));
    let mode_bg = Arc::clone(&mode);
    let server = MockPlaneServer::start("anchor-escape", move |req_id, method, _req| {
        let cur = mode_bg.lock().unwrap().clone();
        match (method, cur.as_str()) {
            ("anchor.verify", "verify_unknown") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    ("anchor_id", JsonVal::s(raw_aid)),
                    ("verified", JsonVal::Bool(false)),
                    ("outcome", JsonVal::s("Unknown")),
                    ("detail", JsonVal::s(raw_detail)),
                ]),
            ),
            ("anchor.verify", "verify_refused") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    ("anchor_id", JsonVal::s(raw_aid)),
                    ("verified", JsonVal::Bool(false)),
                    ("detail", JsonVal::s(raw_detail)),
                ]),
            ),
            ("anchor.verify", "verify_ok") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    ("anchor_id", JsonVal::s(raw_aid)),
                    ("verified", JsonVal::Bool(true)),
                    ("outcome", JsonVal::s("Verified")),
                ]),
            ),
            ("anchor.as-of", "asof_unknown") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    ("outcome", JsonVal::s("Unknown")),
                    ("reason_kind", JsonVal::s("FutureCut")),
                    ("detail", JsonVal::s(raw_detail)),
                ]),
            ),
            ("anchor.as-of", "asof_verified") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    ("outcome", JsonVal::s("Verified")),
                    ("cut_seq", JsonVal::Int(1)),
                    ("table", JsonVal::s(raw_table)),
                    ("cut_hash", JsonVal::s(raw_hash)),
                    ("result_hash", JsonVal::s(raw_hash)),
                ]),
            ),
            ("anchor.capture", _) => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    ("cut_seq", JsonVal::Int(7)),
                    ("anchor_digest", JsonVal::s(raw_hash)),
                ]),
            ),
            ("mail.send", _) => JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                (
                    "meta",
                    JsonVal::obj(vec![("request_id", JsonVal::s(req_id))]),
                ),
                (
                    "error",
                    JsonVal::obj(vec![
                        ("code", JsonVal::s("ANY")),
                        ("class", JsonVal::s(raw_detail)),
                        ("message", JsonVal::s("bad class")),
                    ]),
                ),
            ])
            .to_json_string(),
            ("service.list", "situation_partial") => JsonVal::obj(vec![
                ("ok", JsonVal::Bool(false)),
                (
                    "meta",
                    JsonVal::obj(vec![("request_id", JsonVal::s(req_id))]),
                ),
                (
                    "error",
                    JsonVal::obj(vec![
                        ("code", JsonVal::s("SVC_ERR")),
                        ("class", JsonVal::s("denied")),
                        ("message", JsonVal::s(raw_detail)),
                    ]),
                ),
            ])
            .to_json_string(),
            ("plane.doctor", "doctor_unknown_overall") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    ("overall_status", JsonVal::s(raw_detail)),
                    ("services_ready", JsonVal::Int(1)),
                    ("services_total", JsonVal::Int(1)),
                    (
                        "logs",
                        JsonVal::obj(vec![
                            ("not_writable", JsonVal::Arr(Vec::new())),
                            ("lost_refusals", JsonVal::Arr(Vec::new())),
                            ("cut_lines", JsonVal::Arr(Vec::new())),
                        ]),
                    ),
                    ("findings", JsonVal::Arr(Vec::new())),
                ]),
            ),
            ("plane.doctor", "doctor_unknown_finding") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    ("overall_status", JsonVal::s("passed")),
                    ("services_ready", JsonVal::Int(1)),
                    ("services_total", JsonVal::Int(1)),
                    (
                        "logs",
                        JsonVal::obj(vec![
                            ("not_writable", JsonVal::Arr(Vec::new())),
                            ("lost_refusals", JsonVal::Arr(Vec::new())),
                            ("cut_lines", JsonVal::Arr(Vec::new())),
                        ]),
                    ),
                    (
                        "findings",
                        JsonVal::Arr(vec![JsonVal::obj(vec![
                            ("check_id", JsonVal::s("c1")),
                            ("status", JsonVal::s(raw_detail)),
                            ("invariant", JsonVal::s("FOS-INV-01")),
                            ("severity", JsonVal::s("high")),
                            ("detail", JsonVal::s("detail")),
                        ])]),
                    ),
                ]),
            ),
            ("service.stop", "dry_run_preview") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    ("dry_run", JsonVal::Bool(true)),
                    ("needs_approval", JsonVal::Bool(false)),
                    (
                        "effect",
                        JsonVal::obj(vec![
                            ("method", JsonVal::s(raw_aid)),
                            ("target", JsonVal::s(raw_detail)),
                        ]),
                    ),
                ]),
            ),
            ("mail.inbox", "mail_unknown_escape") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    (
                        "messages",
                        JsonVal::Arr(vec![JsonVal::obj(vec![
                            ("message_id", JsonVal::s(raw_aid)),
                            ("event_seq", JsonVal::wide(1)),
                            ("sender", JsonVal::s("ann")),
                            ("recipient", JsonVal::s("bob")),
                            (
                                "subject",
                                JsonVal::obj(vec![
                                    ("state", JsonVal::s("Unknown")),
                                    ("reason", JsonVal::s(raw_detail)),
                                ]),
                            ),
                            (
                                "body",
                                JsonVal::obj(vec![
                                    ("state", JsonVal::s("Unknown")),
                                    ("reason", JsonVal::s(raw_detail)),
                                ]),
                            ),
                            ("body_digest", JsonVal::s("blake3:deadbeef")),
                            ("reply_to", JsonVal::Null),
                            ("read", JsonVal::Bool(false)),
                            ("acked", JsonVal::Bool(false)),
                        ])]),
                    ),
                    ("count", JsonVal::wide(1)),
                    ("pending_count", JsonVal::wide(1)),
                    ("acked_cursor", JsonVal::wide(0)),
                    ("latest_cursor", JsonVal::wide(1)),
                    ("next_cursor", JsonVal::wide(1)),
                    ("truncated", JsonVal::Bool(false)),
                ]),
            ),
            ("mail.events", "mail_unknown_escape") => mock_ok_envelope(
                req_id,
                JsonVal::obj(vec![
                    (
                        "events",
                        JsonVal::Arr(vec![JsonVal::obj(vec![
                            ("event_seq", JsonVal::wide(1)),
                            ("kind", JsonVal::s("sent")),
                            ("message_id", JsonVal::s(raw_aid)),
                            ("sender", JsonVal::s("ann")),
                            (
                                "subject",
                                JsonVal::obj(vec![
                                    ("state", JsonVal::s("Unknown")),
                                    ("reason", JsonVal::s(raw_detail)),
                                ]),
                            ),
                            ("body_digest", JsonVal::s("blake3:deadbeef")),
                            ("reply_to", JsonVal::Null),
                            ("read", JsonVal::Bool(false)),
                            ("acked", JsonVal::Bool(false)),
                        ])]),
                    ),
                    ("count", JsonVal::wide(1)),
                    ("acked_cursor", JsonVal::wide(0)),
                    ("latest_cursor", JsonVal::wide(1)),
                    ("next_cursor", JsonVal::wide(1)),
                    ("truncated", JsonVal::Bool(false)),
                ]),
            ),
            (_, "situation_partial" | "doctor_unknown_overall" | "doctor_unknown_finding") => {
                JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(false)),
                    (
                        "meta",
                        JsonVal::obj(vec![("request_id", JsonVal::s(req_id))]),
                    ),
                    (
                        "error",
                        JsonVal::obj(vec![
                            ("code", JsonVal::s("DENIED")),
                            ("class", JsonVal::s("denied")),
                            ("message", JsonVal::s("no")),
                        ]),
                    ),
                ])
                .to_json_string()
            }
            _ => mock_ok_envelope(req_id, JsonVal::obj(vec![])),
        }
    });
    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // 1a. `fos anchor verify` (`Unknown`)
    let txt = sh
        .eval_script(&format!("fos anchor verify '{raw_aid}'"))
        .expect("anchor verify text");
    assert_eq!(
        txt.exit_code, 7,
        "out={:?} err={:?}",
        txt.stdout, txt.stderr
    );
    assert!(txt.stderr.is_empty(), "err={:?}", txt.stderr);
    assert!(
        !has_raw_tricky(&txt.stdout),
        "raw control/bidi leaked in anchor verify text: {:?}",
        txt.stdout
    );
    assert_eq!(
        txt.stdout,
        concat!(
            r"anchor verify id=anc\u{1b}\u{d}\u{202e}1 outcome=Unknown detail=bad\u{1b}[31m\u{d}\u{202e}detail",
            "\n"
        )
    );
    let js = sh
        .eval_script(&format!("fos anchor verify '{raw_aid}' --json"))
        .expect("anchor verify json");
    assert_eq!(js.exit_code, 7, "out={:?} err={:?}", js.stdout, js.stderr);
    assert!(js.stderr.is_empty(), "err={:?}", js.stderr);
    let env = parse_json(js.stdout.trim()).expect("parse anchor verify json");
    assert_eq!(
        env.get("data")
            .and_then(|d| d.get("detail"))
            .and_then(JsonVal::as_str),
        Some(raw_detail),
        "JSON detail must preserve raw plane text (JSON-escaped, not double-escaped)"
    );

    // 1b. `fos anchor verify` (`verified: false` -> `emit_shell_refusal`)
    *mode.lock().unwrap() = "verify_refused".to_string();
    let vref_txt = sh
        .eval_script(&format!("fos anchor verify '{raw_aid}'"))
        .expect("anchor verify refused txt");
    assert_eq!(vref_txt.exit_code, 14, "err={:?}", vref_txt.stderr);
    assert!(
        !has_raw_tricky(&vref_txt.stderr)
            && vref_txt
                .stderr
                .contains(r"bad\u{1b}[31m\u{d}\u{202e}detail"),
        "vref_txt stderr={:?}",
        vref_txt.stderr
    );
    let vref_js = sh
        .eval_script(&format!("fos anchor verify '{raw_aid}' --json"))
        .expect("anchor verify refused json");
    assert_eq!(vref_js.exit_code, 14, "out={:?}", vref_js.stdout);
    assert!(vref_js.stderr.is_empty());
    let vref_env = parse_json(vref_js.stdout.trim()).expect("parse vref json");
    let vref_msg = vref_env
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(JsonVal::as_str)
        .expect("vref error.message");
    assert!(
        vref_msg.contains(raw_detail)
            && vref_msg.contains(raw_aid)
            && !vref_msg.contains(r"\u{1b}"),
        "emit_shell_refusal --json must not double-escape: {vref_msg:?}"
    );

    // 1c. `fos anchor verify` (`verified: true`) must escape `aid` in text stdout.
    *mode.lock().unwrap() = "verify_ok".to_string();
    let vok_txt = sh
        .eval_script(&format!("fos anchor verify '{raw_aid}'"))
        .expect("anchor verify ok txt");
    assert_eq!(vok_txt.exit_code, 0, "err={:?}", vok_txt.stderr);
    assert!(
        !has_raw_tricky(&vok_txt.stdout)
            && vok_txt.stdout
                == concat!(r"anchor verified id=anc\u{1b}\u{d}\u{202e}1 ok=true", "\n"),
        "vok_txt stdout={:?}",
        vok_txt.stdout
    );

    // 1d. `fos anchor as-of` (`Unknown` detail & `Verified` table/hashes) + `capture`.
    *mode.lock().unwrap() = "asof_unknown".to_string();
    let asof_u = sh
        .eval_script("fos anchor as-of 1")
        .expect("anchor as-of unknown");
    assert_eq!(
        asof_u.exit_code, 3,
        "out={:?} err={:?}",
        asof_u.stdout, asof_u.stderr
    );
    assert!(
        !has_raw_tricky(&asof_u.stdout)
            && asof_u
                .stdout
                .contains(r"detail=bad\u{1b}[31m\u{d}\u{202e}detail"),
        "asof_u stdout={:?}",
        asof_u.stdout
    );
    let asof_u_js = sh
        .eval_script("fos anchor as-of 1 --json")
        .expect("anchor as-of unknown json");
    let asof_u_env = parse_json(asof_u_js.stdout.trim()).expect("parse asof json");
    assert_eq!(
        asof_u_env
            .get("data")
            .and_then(|d| d.get("detail"))
            .and_then(JsonVal::as_str),
        Some(raw_detail)
    );

    *mode.lock().unwrap() = "asof_verified".to_string();
    let asof_v = sh
        .eval_script("fos anchor as-of 1")
        .expect("anchor as-of verified");
    assert_eq!(asof_v.exit_code, 0, "err={:?}", asof_v.stderr);
    assert!(
        !has_raw_tricky(&asof_v.stdout)
            && asof_v.stdout.contains(r"table=tbl\u{1b}\u{d}\u{202e}x")
            && asof_v.stdout.contains(r"cut_hash=h\u{1b}[31m\u{d}\u{202e}"),
        "asof_v stdout={:?}",
        asof_v.stdout
    );

    let cap_txt = sh
        .eval_script(&format!("fos anchor capture '{raw_aid}' 7"))
        .expect("anchor capture txt");
    assert_eq!(cap_txt.exit_code, 0, "err={:?}", cap_txt.stderr);
    assert!(
        !has_raw_tricky(&cap_txt.stdout)
            && cap_txt.stdout.contains(r"id=anc\u{1b}\u{d}\u{202e}1")
            && cap_txt.stdout.contains(r"digest=h\u{1b}[31m\u{d}\u{202e}"),
        "cap_txt stdout={:?}",
        cap_txt.stdout
    );
    let cap_js = sh
        .eval_script(&format!("fos anchor capture '{raw_aid}' 7 --json"))
        .expect("anchor capture json");
    let cap_env = parse_json(cap_js.stdout.trim()).expect("parse cap json");
    assert_eq!(
        cap_env
            .get("data")
            .and_then(|d| d.get("anchor_digest"))
            .and_then(JsonVal::as_str),
        Some(raw_hash)
    );

    // 1e. `call_hosted_plane_defer` `mail_retry_cmd` arm (`fos mail send` lost reply).
    let mail_txt = sh
        .eval_script("fos mail send bob subj --body hi --actor ann")
        .expect("mail lost txt");
    assert_eq!(mail_txt.exit_code, 11, "err={:?}", mail_txt.stderr);
    assert!(
        !has_raw_tricky(&mail_txt.stderr)
            && mail_txt
                .stderr
                .contains(r"bad\u{1b}[31m\u{d}\u{202e}detail")
            && !mail_txt.stderr.contains(r"\\u{1b}"),
        "mail_txt stderr must escape once: {:?}",
        mail_txt.stderr
    );
    let mail_js = sh
        .eval_script("fos mail send bob subj --body hi --actor ann --json")
        .expect("mail lost json");
    assert_eq!(mail_js.exit_code, 11, "out={:?}", mail_js.stdout);
    let mail_env = parse_json(mail_js.stdout.trim()).expect("parse mail lost json");
    let mail_msg = mail_env
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(JsonVal::as_str)
        .expect("mail error.message");
    assert!(
        mail_msg.contains(raw_detail) && !mail_msg.contains(r"\u{1b}"),
        "mail OUTCOME_UNKNOWN --json must not double-escape: {mail_msg:?}"
    );

    // 1f. `fos situation` partial error (`situation_err_reason` +
    //     `partial_msg`) keeps raw JSON in `--json` and escapes once on `stderr`.
    *mode.lock().unwrap() = "situation_partial".to_string();
    let sitp_txt = sh.eval_script("fos situation").expect("sit partial txt");
    assert_eq!(sitp_txt.exit_code, 10, "err={:?}", sitp_txt.stderr);
    assert!(
        !has_raw_tricky(&sitp_txt.stderr)
            && sitp_txt
                .stderr
                .contains(r"bad\u{1b}[31m\u{d}\u{202e}detail")
            && !sitp_txt.stderr.contains(r"\\u{1b}"),
        "fos situation stderr must escape once: {:?}",
        sitp_txt.stderr
    );
    let sitp_js = sh
        .eval_script("fos situation --json")
        .expect("sit partial json");
    assert_eq!(sitp_js.exit_code, 10, "out={:?}", sitp_js.stdout);
    let sitp_env = parse_json(sitp_js.stdout.trim()).expect("parse sit partial json");
    let run_reason = sitp_env
        .get("data")
        .and_then(|d| d.get("running"))
        .and_then(|r| r.get("reason"))
        .and_then(JsonVal::as_str)
        .expect("running.reason");
    let sitp_err_msg = sitp_env
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(JsonVal::as_str)
        .expect("situation error.message");
    assert!(
        run_reason.contains(raw_detail) && !run_reason.contains(r"\u{1b}"),
        "situation --json data.running.reason must not double-escape: {run_reason:?}"
    );
    assert!(
        sitp_err_msg.contains(raw_detail) && !sitp_err_msg.contains(r"\u{1b}"),
        "situation --json error.message must not double-escape: {sitp_err_msg:?}"
    );

    // 2. Untrusted image filename (with ESC, CR, U+202E) in `ls` / `ls -l`, in
    //    `IMAGE_UNCLEAN` via real `fos-sh` startup, and in `fos fsck` / `fos sync` / `fos situation`.
    let base = std::env::temp_dir().join(format!("fos-sh-escapes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir r3 base");

    let bad_name_bytes = b"x\x1b[31m\r\xe2\x80\xaez!";
    assert_eq!(bad_name_bytes.len(), 12);
    let bad_name_str = std::str::from_utf8(bad_name_bytes).expect("utf8 bad name");

    // 2a. `ls /`, `ls -l /`, and `ls` error on a clean ext4 image with tricky filename.
    let ls_img = base.join("ls_tricky.ext4");
    {
        let mut vol = Ext4Volume::create_file(&ls_img, 64, "lstricky").expect("create ls_img");
        vol.write_file(&format!("/{bad_name_str}"), b"hello")
            .expect("write tricky filename");
    }
    {
        let mut lssh = ShellState::with_ext4_root(ls_img).expect("mount ls_img");
        lssh.set_stdout_is_terminal(true);
        let ls_short = lssh.eval_script("ls /").expect("ls /");
        assert_eq!(ls_short.exit_code, 0, "err={:?}", ls_short.stderr);
        assert!(
            !has_raw_tricky(&ls_short.stdout)
                && ls_short.stdout.contains(r"x\u{1b}[31m\u{d}\u{202e}z!"),
            "ls / must escape entry name: {:?}",
            ls_short.stdout
        );
        let ls_long = lssh.eval_script("ls -l /").expect("ls -l /");
        assert_eq!(ls_long.exit_code, 0, "err={:?}", ls_long.stderr);
        assert!(
            !has_raw_tricky(&ls_long.stdout)
                && ls_long.stdout.contains(r"x\u{1b}[31m\u{d}\u{202e}z!"),
            "ls -l / must escape entry name: {:?}",
            ls_long.stdout
        );
        let ls_err = lssh
            .eval_script(&format!("ls '/missing_{bad_name_str}'"))
            .expect("ls missing");
        assert_eq!(ls_err.exit_code, 1);
        assert!(
            !has_raw_tricky(&ls_err.stderr)
                && ls_err.stderr.contains(r"x\u{1b}[31m\u{d}\u{202e}z!"),
            "ls error must escape path & message: {:?}",
            ls_err.stderr
        );
    }

    let unclean_img = base.join("unclean.ext4");
    {
        let mut vol = Ext4Volume::create_file(&unclean_img, 64, "unclean").expect("create");
        vol.write_file("/aaaa12345678", b"1").expect("write a");
        vol.write_file("/bbbb12345678", b"2").expect("write b");
    }
    let mut raw = std::fs::read(&unclean_img).expect("read unclean");
    let root_off = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
    let root_slice = &mut raw[root_off..root_off + BLOCK_SIZE];
    for needle in [b"aaaa12345678", b"bbbb12345678"] {
        let pos = root_slice
            .windows(12)
            .position(|w| w == needle)
            .expect("find placeholder dir entry name");
        root_slice[pos..pos + 12].copy_from_slice(bad_name_bytes);
    }
    // First test mounted `fos fsck`, `fos sync`, `fos situation` while `EXT4_VALID_FS` is still set.
    std::fs::write(&unclean_img, &raw).expect("write patched valid-flag image");
    {
        let mut msh = ShellState::with_ext4_root(unclean_img.clone()).expect("mount patched");
        let fsck = msh.eval_script("fos fsck").expect("fos fsck");
        assert_eq!(fsck.exit_code, 14, "err={:?}", fsck.stderr);
        assert!(
            !has_raw_tricky(&fsck.stderr),
            "fsck stderr={:?}",
            fsck.stderr
        );
        assert!(
            fsck.stderr.contains(r"x\u{1b}[31m\u{d}\u{202e}z!"),
            "fsck stderr={:?}",
            fsck.stderr
        );

        let sync = msh.eval_script("fos sync").expect("fos sync");
        assert_eq!(sync.exit_code, 14, "err={:?}", sync.stderr);
        assert!(
            !has_raw_tricky(&sync.stderr),
            "sync stderr={:?}",
            sync.stderr
        );
        assert!(
            sync.stderr.contains(r"x\u{1b}[31m\u{d}\u{202e}z!"),
            "sync stderr={:?}",
            sync.stderr
        );

        let sit_txt = msh.eval_script("fos situation").expect("sit txt");
        assert!(
            !has_raw_tricky(&sit_txt.stdout),
            "sit stdout={:?}",
            sit_txt.stdout
        );
        assert!(
            sit_txt.stdout.contains(r"x\u{1b}[31m\u{d}\u{202e}z!"),
            "sit stdout={:?}",
            sit_txt.stdout
        );

        let sit_js = msh.eval_script("fos situation --json").expect("sit json");
        let sit_env = parse_json(sit_js.stdout.trim()).expect("parse sit json");
        let root_fs = sit_env
            .get("data")
            .and_then(|d| d.get("shell_local"))
            .and_then(|l| l.get("root_fs"))
            .and_then(JsonVal::as_str)
            .expect("shell_local.root_fs");
        assert!(
            root_fs.contains(bad_name_str),
            "situation --json must keep raw JSON-escaped filename, got {root_fs:?}"
        );
    }

    // Now clear `EXT4_VALID_FS` and run real `fos-sh --root-image` to exercise `main.rs` stderr.
    let sb_state = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
    raw[sb_state..sb_state + 2].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(&unclean_img, &raw).expect("write unclean image");
    let out = Command::new(bin)
        .args([
            "--root-image",
            unclean_img.to_str().expect("utf8 path"),
            "-c",
            "ls /",
        ])
        .output()
        .expect("spawn fos-sh on unclean image");
    let err_str = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(14), "stderr={err_str:?}");
    assert!(
        err_str.contains("IMAGE_UNCLEAN") && err_str.contains(r"x\u{1b}[31m\u{d}\u{202e}z!"),
        "main.rs IMAGE_UNCLEAN must escape entry name once: {err_str:?}"
    );
    assert!(
        !has_raw_tricky(&err_str),
        "raw control/bidi leaked on main.rs stderr: {err_str:?}"
    );

    // 2b. `main.rs` `--ffsd-sock` and `fos mcp serve` stderr escape control/bidi chars.
    let ffsd_out = Command::new(bin)
        .args([
            "--ffsd-sock",
            &format!("/tmp/nosock-\x1b\r\u{202e}-{}.sock", std::process::id()),
            "-c",
            "true",
        ])
        .output()
        .expect("spawn fos-sh --ffsd-sock");
    let ffsd_err = String::from_utf8_lossy(&ffsd_out.stderr);
    assert_eq!(ffsd_out.status.code(), Some(1), "ffsd_err={ffsd_err:?}");
    assert!(
        !has_raw_tricky(&ffsd_err) && ffsd_err.contains(r"\u{1b}\u{d}\u{202e}"),
        "--ffsd-sock stderr must escape control/bidi: {ffsd_err:?}"
    );

    let mcp_dir = PathBuf::from(format!("/tmp/fos-sh-escape-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&mcp_dir);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&mcp_dir)
        .expect("mkdir mcp_dir");
    let mcp_sock = mcp_dir.join("nerve.sock");
    let mcp_listener = UnixListener::bind(&mcp_sock).expect("bind mcp nerve.sock");
    let mcp_srv = std::thread::spawn(move || {
        let (mut conn, _) = mcp_listener.accept().expect("accept mcp");
        let mut line = String::new();
        let _ = BufReader::new(conn.try_clone().expect("clone mcp")).read_line(&mut line);
        let req = parse_json(line.trim()).expect("parse mcp req");
        let req_id = req
            .get("request_id")
            .and_then(JsonVal::as_str)
            .expect("mcp req_id");
        let wire = JsonVal::obj(vec![
            ("ok", JsonVal::Bool(false)),
            (
                "meta",
                JsonVal::obj(vec![("request_id", JsonVal::s(req_id))]),
            ),
            (
                "error",
                JsonVal::obj(vec![
                    ("code", JsonVal::s("DENIED")),
                    ("class", JsonVal::s("denied")),
                    ("message", JsonVal::s(raw_detail)),
                ]),
            ),
        ])
        .to_json_string()
            + "\n";
        let _ = conn.write_all(wire.as_bytes());
    });
    let mcp_out = Command::new(bin)
        .args([
            "mcp",
            "serve",
            "--profile",
            mcp_dir.to_str().expect("utf8 mcp_dir"),
            "--hosted-plane",
            bin,
            "--actor",
            raw_aid,
        ])
        .output()
        .expect("spawn fos-sh mcp serve");
    mcp_srv.join().expect("join mcp_srv");
    let mcp_err = String::from_utf8_lossy(&mcp_out.stderr);
    assert_eq!(mcp_out.status.code(), Some(5), "mcp_err={mcp_err:?}");
    assert!(
        !has_raw_tricky(&mcp_err)
            && mcp_err.contains(r"anc\u{1b}\u{d}\u{202e}1")
            && mcp_err.contains(r"bad\u{1b}[31m\u{d}\u{202e}detail"),
        "fos mcp serve stderr must escape actor & plane error: {mcp_err:?}"
    );
    let _ = std::fs::remove_dir_all(&mcp_dir);

    // 3. Volume name containing ESC, CR, U+202E in `fos fsck` and `fos situation` (text vs JSON).
    let raw_label = "v\x1b\r\u{202e}z";
    let label_img = base.join("label.ext4");
    drop(Ext4Volume::create_file(&label_img, 64, raw_label).expect("create label img"));
    let mut lsh = ShellState::with_ext4_root(label_img).expect("mount label img");
    let fsck_ok = lsh.eval_script("fos fsck").expect("fsck label");
    assert_eq!(fsck_ok.exit_code, 0, "err={:?}", fsck_ok.stderr);
    assert!(
        !has_raw_tricky(&fsck_ok.stdout),
        "raw control/bidi leaked in fos fsck label: {:?}",
        fsck_ok.stdout
    );
    assert!(
        fsck_ok.stdout.contains(r"label=v\u{1b}\u{d}\u{202e}z"),
        "fos fsck stdout={:?}",
        fsck_ok.stdout
    );

    let sit_label_txt = lsh.eval_script("fos situation").expect("sit label txt");
    assert_eq!(sit_label_txt.exit_code, 0);
    assert!(
        !has_raw_tricky(&sit_label_txt.stdout),
        "raw control/bidi leaked in fos situation label: {:?}",
        sit_label_txt.stdout
    );
    assert!(
        sit_label_txt
            .stdout
            .contains(r"label=v\u{1b}\u{d}\u{202e}z"),
        "fos situation stdout={:?}",
        sit_label_txt.stdout
    );

    let sit_label_js = lsh
        .eval_script("fos situation --json")
        .expect("sit label json");
    assert_eq!(sit_label_js.exit_code, 0);
    let sit_label_env = parse_json(sit_label_js.stdout.trim()).expect("parse sit label json");
    let root_fs_label = sit_label_env
        .get("data")
        .and_then(|d| d.get("shell_local"))
        .and_then(|l| l.get("root_fs"))
        .and_then(JsonVal::as_str)
        .expect("shell_local.root_fs");
    assert!(
        root_fs_label.contains(&format!("label={raw_label}")),
        "fos situation --json must preserve raw label (JSON-escaped): {root_fs_label:?}"
    );
    drop(lsh);

    // 4. The `other =>` arm in `call_hosted_plane_defer`: ESC/CR/U+202E in error message is
    //    escaped once in text stderr and kept raw (JSON-escaped) in `--json`.
    let mut err_sh = ShellState::new();
    let bad_sock = PathBuf::from(format!(
        "/tmp/fos-nosock-\x1b\r\u{202e}-{}.sock",
        std::process::id()
    ));
    err_sh.set_nerve_socket(bad_sock);
    let other_txt = err_sh
        .eval_script("fos service list")
        .expect("other arm txt");
    assert_eq!(other_txt.exit_code, 7, "err={:?}", other_txt.stderr);
    assert!(
        !has_raw_tricky(&other_txt.stderr),
        "raw control/bidi leaked in `other =>` stderr: {:?}",
        other_txt.stderr
    );
    assert!(
        other_txt.stderr.contains(r"\u{1b}\u{d}\u{202e}"),
        "expected escaped bytes in `other =>` stderr: {:?}",
        other_txt.stderr
    );
    let other_js = err_sh
        .eval_script("fos service list --json")
        .expect("other arm json");
    assert_eq!(other_js.exit_code, 7, "out={:?}", other_js.stdout);
    let other_env = parse_json(other_js.stdout.trim()).expect("parse other json");
    let other_msg = other_env
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(JsonVal::as_str)
        .expect("error.message");
    assert!(
        other_msg.contains("\x1b\r\u{202e}"),
        "JSON error.message must keep raw text (JSON-escaped): {other_msg:?}"
    );

    // 5. `fos situation` with unknown doctor `overall_status` and finding `status`: raw in
    //    `--json` (`data.degraded.doctor.reason` and `error.message`), escaped once in terminal.
    for doctor_mode in ["doctor_unknown_overall", "doctor_unknown_finding"] {
        *mode.lock().unwrap() = doctor_mode.to_string();
        let dt = sh.eval_script("fos situation").expect("doctor unknown txt");
        assert_eq!(
            dt.exit_code, 14,
            "{doctor_mode} txt out={:?} err={:?}",
            dt.stdout, dt.stderr
        );
        assert!(
            !has_raw_tricky(&dt.stdout) && !has_raw_tricky(&dt.stderr),
            "{doctor_mode}: raw control/bidi leaked: out={:?} err={:?}",
            dt.stdout,
            dt.stderr
        );
        assert!(
            dt.stderr.contains(r"bad\u{1b}[31m\u{d}\u{202e}detail")
                && !dt.stderr.contains(r"\\u{1b}"),
            "{doctor_mode}: stderr must escape once: {:?}",
            dt.stderr
        );

        let dj = sh
            .eval_script("fos situation --json")
            .expect("doctor unknown json");
        assert_eq!(dj.exit_code, 14, "{doctor_mode} out={:?}", dj.stdout);
        assert!(dj.stderr.is_empty(), "{doctor_mode} err={:?}", dj.stderr);
        let denv = parse_json(dj.stdout.trim()).expect("parse doctor unknown json");
        let dreason = denv
            .get("data")
            .and_then(|d| d.get("degraded"))
            .and_then(|g| g.get("doctor"))
            .and_then(|doc| doc.get("reason"))
            .and_then(JsonVal::as_str)
            .expect("degraded.doctor.reason");
        let derr = denv
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .expect("doctor error.message");
        assert!(
            dreason.contains(raw_detail) && !dreason.contains(r"\u{1b}"),
            "{doctor_mode}: JSON degraded.doctor.reason must not double-escape: {dreason:?}"
        );
        assert!(
            derr.contains(raw_detail) && !derr.contains(r"\u{1b}"),
            "{doctor_mode}: JSON error.message must not double-escape: {derr:?}"
        );
    }

    // 6. `fos mail inbox` and `fos mail events` with unknown subject/body reasons: raw in
    //    `--json` `error.message`, escaped once on terminal `stdout` and `stderr`.
    *mode.lock().unwrap() = "mail_unknown_escape".to_string();
    for cmd in ["fos mail inbox --actor bob", "fos mail events --actor bob"] {
        let mt = sh.eval_script(cmd).expect("mail unknown txt");
        assert_eq!(mt.exit_code, 10, "{cmd} err={:?}", mt.stderr);
        assert!(
            !has_raw_tricky(&mt.stdout) && !has_raw_tricky(&mt.stderr),
            "{cmd}: raw control/bidi leaked: out={:?} err={:?}",
            mt.stdout,
            mt.stderr
        );
        assert!(
            mt.stderr.contains(r"anc\u{1b}\u{d}\u{202e}1")
                && mt.stderr.contains(r"bad\u{1b}[31m\u{d}\u{202e}detail")
                && !mt.stderr.contains(r"\\u{1b}"),
            "{cmd}: stderr must escape once: {:?}",
            mt.stderr
        );

        let mj = sh
            .eval_script(&format!("{cmd} --json"))
            .expect("mail unknown json");
        assert_eq!(mj.exit_code, 10, "{cmd} out={:?}", mj.stdout);
        assert!(mj.stderr.is_empty(), "{cmd} err={:?}", mj.stderr);
        let menv = parse_json(mj.stdout.trim()).expect("parse mail unknown json");
        let mmsg = menv
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .expect("mail partial error.message");
        assert!(
            mmsg.contains(raw_aid) && mmsg.contains(raw_detail) && !mmsg.contains(r"\u{1b}"),
            "{cmd}: JSON error.message must hold raw text without double-escaping: {mmsg:?}"
        );
    }

    // 7. `--dry-run` `EffectPreview` (`fos service stop api --dry-run`): escaped once in terminal
    //    `stdout`, raw in `--json`.
    *mode.lock().unwrap() = "dry_run_preview".to_string();
    let dr_txt = sh
        .eval_script("fos service stop api --dry-run")
        .expect("dry run txt");
    assert_eq!(
        dr_txt.exit_code, 0,
        "out={:?} err={:?}",
        dr_txt.stdout, dr_txt.stderr
    );
    assert!(
        !has_raw_tricky(&dr_txt.stdout)
            && dr_txt.stdout.contains(r"method=anc\u{1b}\u{d}\u{202e}1")
            && dr_txt
                .stdout
                .contains(r"target=bad\u{1b}[31m\u{d}\u{202e}detail")
            && !dr_txt.stdout.contains(r"\\u{1b}"),
        "dry-run stdout must escape once: {:?}",
        dr_txt.stdout
    );
    let dr_js = sh
        .eval_script("fos service stop api --dry-run --json")
        .expect("dry run json");
    assert_eq!(dr_js.exit_code, 0, "out={:?}", dr_js.stdout);
    let dr_env = parse_json(dr_js.stdout.trim()).expect("parse dry run json");
    let eff = dr_env
        .get("data")
        .and_then(|d| d.get("effect"))
        .expect("data.effect");
    assert_eq!(eff.get("method").and_then(JsonVal::as_str), Some(raw_aid));
    assert_eq!(
        eff.get("target").and_then(JsonVal::as_str),
        Some(raw_detail)
    );

    let _ = std::fs::remove_dir_all(&base);
}

/// `open_file_read_only` checks images with
/// `EXT4_VALID_FS` cleared or `EXT4_ERROR_FS`/`EXT4_ORPHAN_FS` set and refuses `IMAGE_UNCLEAN`
/// while changing zero bytes; all mutating volume operations (`mkdir`, `mkdir_p`, `set_mtime`,
/// `unlink`, `rmdir`, `rename`, `write_file`, `append_file`, `sync`) refuse with `EACCES`.
#[test]
fn fos_3a9uy_open_file_read_only_checks_unclean_and_all_five_ensure_writable() {
    use fos_sh::ext4_volume::{
        BLOCK_SIZE, EXT4_ERROR_FS, EXT4_ORPHAN_FS, EXT4_SB_OFFSET, EXT4_SB_STATE_OFFSET,
        EXT4_VALID_FS, Ext4Volume, ext4_error_exit_code,
    };

    let base = std::env::temp_dir().join(format!("fos-sh-read-only-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir r4 base");
    let img = base.join("ro.ext4");
    {
        let mut vol = Ext4Volume::create_file(&img, 64, "rotest").expect("create ro");
        vol.mkdir("/empty_dir").expect("mkdir empty_dir");
        vol.write_file("/seed.txt", b"seed").expect("write seed");
    }
    let clean_bytes = std::fs::read(&img).expect("read clean");
    let sb_state = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;

    // 1. Inconsistent image with cleared `EXT4_VALID_FS`, `EXT4_ERROR_FS`, or `EXT4_ORPHAN_FS`:
    //    `open_file_read_only` must refuse with `IMAGE_UNCLEAN` (exit 14) and write zero bytes.
    for (label, bits) in [
        ("unclean", 0u16),
        ("error", EXT4_VALID_FS | EXT4_ERROR_FS),
        ("orphan", EXT4_VALID_FS | EXT4_ORPHAN_FS),
    ] {
        let mut broken = clean_bytes.clone();
        broken[sb_state..sb_state + 2].copy_from_slice(&bits.to_le_bytes());
        broken[BLOCK_SIZE + 0x10..BLOCK_SIZE + 0x12].copy_from_slice(&99u16.to_le_bytes());
        std::fs::write(&img, &broken).expect("write broken");

        let err = Ext4Volume::open_file_read_only(&img)
            .err()
            .unwrap_or_else(|| panic!("{label}: read-only open must refuse inconsistent image"));
        assert!(
            err.starts_with("IMAGE_UNCLEAN:") && err.contains("bg_used_dirs_count_lo mismatch"),
            "{label}: unexpected err {err:?}"
        );
        assert_eq!(ext4_error_exit_code(&err), Some(14));
        assert_eq!(
            std::fs::read(&img).expect("read after ro refusal"),
            broken,
            "{label}: read-only refusal must change zero bytes"
        );
    }

    // 2. Consistent image with `EXT4_VALID_FS == 0`: read-only open succeeds and leaves flag 0.
    let mut consistent_unclean = clean_bytes.clone();
    consistent_unclean[sb_state..sb_state + 2].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(&img, &consistent_unclean).expect("write consistent unclean");
    {
        let ro = Ext4Volume::open_file_read_only(&img)
            .expect("consistent unclean image must open read-only");
        assert_eq!(ro.read_file("/seed.txt").unwrap(), b"seed");
    }
    assert_eq!(
        std::fs::read(&img).expect("read after consistent ro open"),
        consistent_unclean,
        "read-only open of consistent unclean image must change zero bytes"
    );

    // 3. `ensure_writable` on all five named mutators (`mkdir`, `set_mtime`, `unlink`, `rmdir`,
    //    `rename`) plus `mkdir_p`, `write_file`, `append_file`, and `sync`.
    std::fs::write(&img, &clean_bytes).expect("restore clean");
    let mut ro = Ext4Volume::open_file_read_only(&img).expect("open clean ro");
    let calls: [(&str, Result<(), String>); 10] = [
        ("mkdir", ro.mkdir("/newdir").map(|_| ())),
        ("mkdir_p", ro.mkdir_p("/empty_dir").map(|_| ())),
        ("set_mtime", ro.set_mtime("/seed.txt", 1_770_000_000)),
        ("unlink", ro.unlink("/seed.txt")),
        ("rmdir", ro.rmdir("/empty_dir")),
        ("rename", ro.rename("/seed.txt", "/moved.txt")),
        ("write_file", ro.write_file("/w.txt", b"no").map(|_| ())),
        (
            "append_file",
            ro.append_file("/seed.txt", b"no").map(|_| ()),
        ),
        (
            "append_file_missing_parent",
            ro.append_file("/nonexistent/parent/x", b"no").map(|_| ()),
        ),
        ("sync", ro.sync()),
    ];
    for (name, res) in calls {
        let err = match res {
            Err(err) => err,
            Ok(()) => panic!("{name} on read-only volume must fail"),
        };
        assert!(
            err.contains("EACCES"),
            "{name} expected EACCES, got {err:?}"
        );
    }
    drop(ro);
    assert_eq!(
        std::fs::read(&img).expect("read after ro mutator refusals"),
        clean_bytes,
        "read-only volume must never alter disk bytes"
    );

    // 4. Shared lock enforcement: `open_file_read_only` refuses `IMAGE_BUSY` (exit 4) while a
    //    writer holds the exclusive lock, and `open_file` refuses `IMAGE_BUSY` while a reader
    //    holds the shared lock.
    {
        let _writer = Ext4Volume::open_file(&img).expect("open exclusive writer");
        let ro_busy = Ext4Volume::open_file_read_only(&img)
            .err()
            .expect("open_file_read_only must fail while writer holds exclusive lock");
        assert!(ro_busy.starts_with("IMAGE_BUSY:"), "{ro_busy:?}");
        assert_eq!(ext4_error_exit_code(&ro_busy), Some(4));
    }
    {
        let reader1 = Ext4Volume::open_file_read_only(&img).expect("open first shared reader");
        let reader2 = Ext4Volume::open_file_read_only(&img)
            .expect("two concurrent shared readers must both succeed");
        assert_eq!(reader1.read_file("/seed.txt").unwrap(), b"seed");
        assert_eq!(reader2.read_file("/seed.txt").unwrap(), b"seed");
        let rw_busy = Ext4Volume::open_file(&img)
            .err()
            .expect("open_file must fail while readers hold shared locks");
        assert!(rw_busy.starts_with("IMAGE_BUSY:"), "{rw_busy:?}");
        assert_eq!(ext4_error_exit_code(&rw_busy), Some(4));
        drop(reader1);
        let rw_still_busy = Ext4Volume::open_file(&img)
            .err()
            .expect("open_file must still fail while second reader holds shared lock");
        assert!(
            rw_still_busy.starts_with("IMAGE_BUSY:"),
            "{rw_still_busy:?}"
        );
        assert_eq!(ext4_error_exit_code(&rw_still_busy), Some(4));
        drop(reader2);
    }

    let _ = std::fs::remove_dir_all(&base);
}

/// A crafted 68,518-entry directory does not overflow `u16` link counts or
/// walk duplicate directory links more than once, continues walking after duplicate names, and
/// `open_bytes` refuses `s_rev_level == 0`, `s_first_ino != 11`, and `eh_max > 4`.
#[test]
fn fos_3a9uy_crafted_directory_and_open_bytes_geometry_refusals() {
    use fos_sh::ext4_volume::{
        BLOCK_SIZE, EXT4_FT_DIR, EXT4_FT_REG_FILE, EXT4_INODE_SIZE, EXT4_ROOT_INO, EXT4_SB_OFFSET,
        EXT4_SB_STATE_OFFSET, Ext4Volume, FIRST_DATA_BLOCK_NUM, INODE_TABLE_START_BLOCK,
    };

    // 1. Crafted image with 68,518 entries pointing to file inode `f_ino` (> u16::MAX = 65,535),
    //    20 duplicate entries pointing to subdir `sub_ino`, and a real subdir `after` placed
    //    AFTER all duplicates at the end of block 214.
    let mut vol = Ext4Volume::format_memory(230, "craft68k").expect("format 230");
    let f_ino = vol.write_file("/f", b"").expect("create /f");
    let sub_ino = vol.mkdir("/sub").expect("mkdir /sub");
    let after_ino = vol.mkdir("/after").expect("mkdir /after");
    let tail_ino = vol
        .write_file("/after/tail", b"")
        .expect("create /after/tail");

    let mut raw = vol.to_bytes();
    let write_dir_entry =
        |buf: &mut [u8], off: usize, ino: u32, rec_len: u16, ft: u8, name: &[u8]| {
            buf[off..off + 4].copy_from_slice(&ino.to_le_bytes());
            buf[off + 4..off + 6].copy_from_slice(&rec_len.to_le_bytes());
            buf[off + 6] = name.len() as u8;
            buf[off + 7] = ft;
            buf[off + 8..off + 8 + name.len()].copy_from_slice(name);
            buf[off + 8 + name.len()..off + usize::from(rec_len)].fill(0);
        };

    // Rebuild root block 0 (`FIRST_DATA_BLOCK_NUM = 12`): `.`, `..`, `f`, 20 × `sub`,
    // then 318 × `dup!` -> `f_ino` (317 × 12B + 1 × 16B = 3820B; 36 + 240 + 3820 = 4096).
    let root_blk0 = (FIRST_DATA_BLOCK_NUM as usize) * BLOCK_SIZE;
    {
        let blk = &mut raw[root_blk0..root_blk0 + BLOCK_SIZE];
        blk.fill(0);
        write_dir_entry(blk, 0, EXT4_ROOT_INO, 12, EXT4_FT_DIR, b".");
        write_dir_entry(blk, 12, EXT4_ROOT_INO, 12, EXT4_FT_DIR, b"..");
        write_dir_entry(blk, 24, f_ino, 12, EXT4_FT_REG_FILE, b"f");
        let mut off = 36usize;
        for _ in 0..20 {
            write_dir_entry(blk, off, sub_ino, 12, EXT4_FT_DIR, b"sub");
            off += 12;
        }
        assert_eq!(off, 276);
        for _ in 0..317 {
            write_dir_entry(blk, off, f_ino, 12, EXT4_FT_REG_FILE, b"dup!");
            off += 12;
        }
        write_dir_entry(blk, off, f_ino, 16, EXT4_FT_REG_FILE, b"dup!");
        assert_eq!(off + 16, BLOCK_SIZE);
    }

    // Populate 200 contiguous extra root dir blocks at physical blocks `15..215`.
    let extra_start: u32 = FIRST_DATA_BLOCK_NUM + 3;
    let extra_len: u16 = 200;
    for b_idx in 0..usize::from(extra_len) {
        let phys = (extra_start as usize) + b_idx;
        let blk = &mut raw[phys * BLOCK_SIZE..(phys + 1) * BLOCK_SIZE];
        blk.fill(0);
        for slot in 0..340usize {
            write_dir_entry(blk, slot * 12, f_ino, 12, EXT4_FT_REG_FILE, b"dup!");
        }
        if b_idx + 1 == usize::from(extra_len) {
            // Place real subdir `after` at the very end to prove the walk continues past dups.
            write_dir_entry(blk, 340 * 12, after_ino, 16, EXT4_FT_DIR, b"after");
        } else {
            write_dir_entry(blk, 340 * 12, f_ino, 16, EXT4_FT_REG_FILE, b"dup!");
        }
    }

    // Update root inode (inode 2): size = 201 * 4096, blocks_512 = 201 * 8, eh_entries = 2,
    // extent 1 = (logical=1, len=200, start_hi=0, phys=15).
    let inode_off = |ino: u32| -> usize {
        (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + ((ino as usize) - 1) * EXT4_INODE_SIZE
    };
    let r_off = inode_off(EXT4_ROOT_INO);
    raw[r_off + 0x04..r_off + 0x08].copy_from_slice(&(201u32 * (BLOCK_SIZE as u32)).to_le_bytes());
    raw[r_off + 0x1C..r_off + 0x20]
        .copy_from_slice(&(201u32 * ((BLOCK_SIZE / 512) as u32)).to_le_bytes());
    raw[r_off + 0x2A..r_off + 0x2C].copy_from_slice(&2u16.to_le_bytes());
    raw[r_off + 0x40..r_off + 0x44].copy_from_slice(&1u32.to_le_bytes());
    raw[r_off + 0x44..r_off + 0x46].copy_from_slice(&extra_len.to_le_bytes());
    raw[r_off + 0x46..r_off + 0x48].copy_from_slice(&0u16.to_le_bytes());
    raw[r_off + 0x48..r_off + 0x4C].copy_from_slice(&extra_start.to_le_bytes());

    // Set `f_ino` on-disk `links_count` to `68_518 % 65_536 = 2982` so release-mode u16 wrap
    // would miss the mismatch while u64 counts catch `on-disk=2982 expected=68518`.
    let total_f_links: u64 = 319 + 199 * 341 + 340;
    assert_eq!(total_f_links, 68_518);
    let wrapped_u16 = (total_f_links % 65_536) as u16;
    let f_off = inode_off(f_ino);
    raw[f_off + 0x1A..f_off + 0x1C].copy_from_slice(&wrapped_u16.to_le_bytes());

    let crafted = Ext4Volume::open_bytes(&raw).expect("open crafted 68k-entry volume");
    let findings = crafted.fsck_findings();
    let expected_link_msg = format!(
        "inode {f_ino} link count mismatch: on-disk={wrapped_u16} expected={total_f_links}"
    );
    let expected_cycle_msg = format!("directory cycle detected at inode {sub_ino}");
    let after_bm_msg = format!("inode bitmap mismatch at inode {after_ino}");
    let tail_bm_msg = format!("inode bitmap mismatch at inode {tail_ino}");
    assert!(
        findings.iter().any(|m| m == &expected_link_msg),
        "must detect >u16::MAX link count without panic or wraparound; sample={:?}",
        &findings[..findings.len().min(5)]
    );
    assert!(
        findings
            .iter()
            .any(|m| m == "duplicate directory entry `dup!` in inode 2"),
        "must record duplicate directory entry finding"
    );
    // `sub_ino` appeared 20 times in root dir: walked once, cycle reported once, and
    // `bg_used_dirs_count_lo` (3 = root + sub + after) matches `reachable_dirs` (no mismatch).
    assert_eq!(
        findings
            .iter()
            .filter(|m| m.as_str() == expected_cycle_msg.as_str())
            .count(),
        1,
        "duplicate directory links must report cycle once and walk subdir once"
    );
    assert!(
        !findings
            .iter()
            .any(|m| m.contains("bg_used_dirs_count_lo mismatch")),
        "reachable_dirs must equal 3 (root + sub + after, walking each dir once)"
    );
    // `after` and `/after/tail` were reached after all 68,518 entries -> no inode bitmap mismatch.
    assert!(
        !findings
            .iter()
            .any(|m| m == &after_bm_msg || m == &tail_bm_msg),
        "walk must continue past duplicate entries to reach /after and /after/tail"
    );

    // Writing the crafted unclean image to disk and calling `open_file` refuses `IMAGE_UNCLEAN`
    // cleanly without panicking.
    let crafted_path =
        std::env::temp_dir().join(format!("fos-sh-crafted-{}.ext4", std::process::id()));
    let _ = std::fs::remove_file(&crafted_path);
    let sb_state = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
    raw[sb_state..sb_state + 2].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(&crafted_path, &raw).expect("write crafted unclean image");
    let open_err = Ext4Volume::open_file(&crafted_path)
        .err()
        .expect("crafted unclean image must refuse with IMAGE_UNCLEAN");
    assert!(open_err.starts_with("IMAGE_UNCLEAN:"), "{open_err:?}");
    let _ = std::fs::remove_file(&crafted_path);

    // 2. `open_bytes` refuses `s_rev_level != 1` (both 0 and 2), `s_first_ino != 11`, and `eh_max > 4`.
    let clean = vol.to_bytes();

    for bad_rev in [0u32, 2u32] {
        let mut rev_bad = clean.clone();
        rev_bad[EXT4_SB_OFFSET + 0x4C..EXT4_SB_OFFSET + 0x50]
            .copy_from_slice(&bad_rev.to_le_bytes());
        let rev_err = Ext4Volume::open_bytes(&rev_bad)
            .err()
            .unwrap_or_else(|| panic!("s_rev_level == {bad_rev} must be refused"));
        assert!(
            rev_err.starts_with("unsupported ext4 geometry"),
            "{rev_err:?}"
        );
    }

    // 3. Parent-child directory cycle (`/sub/loop -> root inode 2`) is detected without hanging.
    let mut cycle_raw = clean.clone();
    let sub_off = inode_off(sub_ino);
    let sub_blk = u32::from_le_bytes(
        cycle_raw[sub_off + 0x3C..sub_off + 0x40]
            .try_into()
            .unwrap(),
    ) as usize;
    let sb_off = sub_blk * BLOCK_SIZE;
    // Shrink `..` rec_len from BLOCK_SIZE-12 to 12 and append `loop` -> EXT4_ROOT_INO.
    cycle_raw[sb_off + 16..sb_off + 18].copy_from_slice(&12u16.to_le_bytes());
    write_dir_entry(
        &mut cycle_raw[sb_off..sb_off + BLOCK_SIZE],
        24,
        EXT4_ROOT_INO,
        (BLOCK_SIZE - 24) as u16,
        EXT4_FT_DIR,
        b"loop",
    );
    let cyc_findings = Ext4Volume::open_bytes(&cycle_raw)
        .expect("open cycle image")
        .fsck_findings();
    assert!(
        cyc_findings
            .iter()
            .any(|m| m == "directory cycle detected at inode 2"),
        "parent-child cycle must be detected: {cyc_findings:?}"
    );

    for bad_first_ino in [2u32, 10u32, 12u32, 20u32] {
        let mut bad_fi = clean.clone();
        bad_fi[EXT4_SB_OFFSET + 0x54..EXT4_SB_OFFSET + 0x58]
            .copy_from_slice(&bad_first_ino.to_le_bytes());
        let fi_err = Ext4Volume::open_bytes(&bad_fi)
            .err()
            .unwrap_or_else(|| panic!("s_first_ino={bad_first_ino} must be refused"));
        assert!(
            fi_err.starts_with("unsupported ext4 geometry"),
            "{fi_err:?}"
        );
    }

    for target_ino in [EXT4_ROOT_INO, f_ino] {
        let mut bad_eh = clean.clone();
        let off = inode_off(target_ino);
        bad_eh[off + 0x28 + 4..off + 0x28 + 6].copy_from_slice(&5u16.to_le_bytes());
        let eh_err = Ext4Volume::open_bytes(&bad_eh)
            .err()
            .unwrap_or_else(|| panic!("eh_max=5 on inode {target_ino} must be refused"));
        assert!(eh_err.contains("max=5"), "{eh_err:?}");
    }
}

/// Replacing the image at the mounted path
/// causes `fos sync`, reads, and writes (both via `ShellState` and directly via `Ext4Volume`)
/// to fail closed ("was replaced on disk") without touching a single byte of the replacement.
#[cfg(unix)]
#[test]
fn fos_3a9uy_fos_sync_and_session_detect_replaced_image() {
    use fos_sh::ext4_volume::Ext4Volume;

    let base = std::env::temp_dir().join(format!("fos-sh-replaced-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir r6 base");

    // 1. Shell session: replace `img1` with `img2` on disk -> `fos sync`, `cat`, and `echo >`
    //    must all refuse ("was replaced on disk") and leave `img2` untouched even after Drop.
    let img1 = base.join("img1.ext4");
    let img2 = base.join("img2.ext4");
    {
        let mut v1 = Ext4Volume::create_file(&img1, 64, "one").expect("create img1");
        v1.write_file("/a.txt", b"one\n").expect("write one");
    }
    {
        let mut v2 = Ext4Volume::create_file(&img2, 64, "two").expect("create img2");
        v2.write_file("/a.txt", b"two\n").expect("write two");
    }
    let replacement_bytes = std::fs::read(&img2).expect("snapshot img2");

    let mut sh = ShellState::with_ext4_root(img1.clone()).expect("mount img1");
    let first_write = sh
        .eval_script("echo dirty > /dirty.txt")
        .expect("dirty img1 before replace");
    assert_eq!(first_write.exit_code, 0, "err={:?}", first_write.stderr);
    // Keep an open fd to the original `img1` inode before replacing it so we can verify that
    // `Drop` checks `path_matches_session` and does NOT write `EXT4_VALID_FS = 1` to the unlinked
    // original inode either!
    let mut orig_fd = std::fs::File::open(&img1).expect("open orig img1 fd");
    std::fs::rename(&img2, &img1).expect("atomically replace img1 with img2");

    for (script, expected_exit) in [
        ("fos sync", 14),
        ("cat /a.txt", 1),
        ("echo nope > /nope.txt", 1),
    ] {
        let res = sh.eval_script(script).expect("eval after replace");
        assert_eq!(
            res.exit_code, expected_exit,
            "`{script}` must fail with exit {expected_exit} after image replacement: out={:?} err={:?}",
            res.stdout, res.stderr
        );
        assert!(
            res.stderr.contains("was replaced on disk"),
            "`{script}` stderr must diagnose replacement: {:?}",
            res.stderr
        );
        assert!(
            !res.stdout.contains("ext4_sync=ok"),
            "`{script}` must not claim sync ok: {:?}",
            res.stdout
        );
    }
    drop(sh);
    assert_eq!(
        std::fs::read(&img1).expect("read replacement after drop"),
        replacement_bytes,
        "replacement image must remain untouched (including on session Drop)"
    );
    {
        use fos_sh::ext4_volume::{EXT4_SB_OFFSET, EXT4_SB_STATE_OFFSET, EXT4_VALID_FS};
        use std::io::{Read as _, Seek as _, SeekFrom};
        orig_fd
            .seek(SeekFrom::Start(
                (EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET) as u64,
            ))
            .expect("seek orig_fd s_state");
        let mut st = [0u8; 2];
        orig_fd.read_exact(&mut st).expect("read orig_fd s_state");
        assert_eq!(
            u16::from_le_bytes(st) & EXT4_VALID_FS,
            0,
            "Drop on replaced image must NOT write EXT4_VALID_FS back to the unlinked original inode"
        );
    }

    // 2. Direct `Ext4Volume::open_file`: replacing the image path refuses writes via
    //    `path_matches_session` and ends the session permanently even if the original image is
    //    later moved back to the same path.
    let img3 = base.join("img3.ext4");
    let img3_saved = base.join("img3_saved.ext4");
    let img4 = base.join("img4.ext4");
    {
        let mut v3 = Ext4Volume::create_file(&img3, 64, "three").expect("create img3");
        v3.write_file("/orig.txt", b"orig-3").expect("seed img3");
    }
    drop(Ext4Volume::create_file(&img4, 64, "four").expect("create img4"));
    let img3_bytes = std::fs::read(&img3).expect("snapshot img3");
    let img4_bytes = std::fs::read(&img4).expect("snapshot img4");
    let mut vol = Ext4Volume::open_file(&img3).expect("open img3");
    std::fs::rename(&img3, &img3_saved).expect("move img3 aside");
    std::fs::rename(&img4, &img3).expect("place img4 at img3 path");
    let err = vol
        .write_file("/x.txt", b"x")
        .expect_err("write after path replacement must fail");
    assert!(err.contains("was replaced on disk"), "{err:?}");
    assert_eq!(
        std::fs::read(&img3).expect("read img4 after refusal"),
        img4_bytes
    );
    // Moving the original file back must NOT revive the ended session.
    std::fs::rename(&img3, &img4).expect("move img4 back");
    std::fs::rename(&img3_saved, &img3).expect("restore original img3");
    let err_after_restore = vol
        .write_file("/y.txt", b"y")
        .expect_err("ended session must refuse even after original path returns");
    assert!(
        err_after_restore.starts_with("IMAGE_UNCLEAN:")
            && err_after_restore.contains("earlier write broke off"),
        "{err_after_restore:?}"
    );
    drop(vol);
    assert_eq!(
        std::fs::read(&img3).expect("read restored img3 after drop"),
        img3_bytes
    );
    assert_eq!(
        std::fs::read(&img4).expect("read img4 after drop"),
        img4_bytes
    );

    let _ = std::fs::remove_dir_all(&base);
}

/// EVERY read-only command whose
/// plane reply breaks the interface contract (`MALFORMED_REPLY`, `MISMATCHED_REQUEST_ID`, invalid
/// JSON, unknown `error.class`, bad envelope, or inconsistent swarm/edit receipt — including
/// `fos swarm status`, `fos edit-status`, `fos service list`, `fos situation`, and
/// `fos mcp serve`) fails closed with `integrity` (exit 14, not retryable). Cut lines (transport
/// EOF) stay exit 7 (`retryable: true`); `REQUEST_TOO_LARGE` on `fos mcp serve` exits 2 (`usage`);
/// mutating commands (`fos edit`, `fos service stop`) keep `OUTCOME_UNKNOWN` (exit 11).
#[test]
fn fos_3a9uy_swarm_and_edit_status_contract_violations_exit_14() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::fs::DirBuilderExt as _;
    use std::os::unix::net::UnixListener;
    use std::process::Command;
    use std::sync::{Arc, Mutex};

    fn full_meta(req_id: &str) -> String {
        format!(
            "{{\"request_id\":\"{req_id}\",\"embedding\":\"Hosted\",\"adapter\":\"unix-domain-socket\",\"surface\":\"fos\",\"kernel_fencing\":false,\"posture\":\"COOPERATIVE_GATE\"}}"
        )
    }
    fn empty_reply(_: &str) -> String {
        String::new()
    }
    /// What the stand-in plane answers to the request with this number.
    type Answer = fn(&str) -> String;
    let next_reply: Arc<Mutex<Answer>> = Arc::new(Mutex::new(empty_reply));
    let next_bg = Arc::clone(&next_reply);
    let server = MockPlaneServer::start("bad-status", move |req_id, _method, _req| {
        let f = *next_bg.lock().unwrap();
        f(req_id)
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    let bad_status_cases: [(&str, Answer); 10] = [
        ("empty_posture", |id| {
            format!(
                "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"posture\":\"\"}},\"data\":{{}}}}"
            )
        }),
        ("numeric_posture", |id| {
            format!(
                "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"posture\":123}},\"data\":{{}}}}"
            )
        }),
        ("missing_ok", |id| {
            format!("{{\"meta\":{},\"data\":{{}}}}", full_meta(id))
        }),
        ("missing_data", |id| {
            format!("{{\"ok\":true,\"meta\":{}}}", full_meta(id))
        }),
        ("missing_error_class", |id| {
            format!(
                "{{\"ok\":false,\"meta\":{},\"error\":{{\"code\":\"ANY\",\"message\":\"m\"}}}}",
                full_meta(id)
            )
        }),
        ("unknown_error_class", |id| {
            format!(
                "{{\"ok\":false,\"meta\":{},\"error\":{{\"code\":\"ANY\",\"class\":\"bogus\",\"message\":\"m\"}}}}",
                full_meta(id)
            )
        }),
        ("bad_embedding", |id| {
            format!(
                "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"embedding\":\"Simulated\",\"adapter\":\"unix-domain-socket\",\"surface\":\"fos\",\"kernel_fencing\":false,\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{}}}}"
            )
        }),
        ("bad_kernel_fencing", |id| {
            format!(
                "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"embedding\":\"Hosted\",\"adapter\":\"unix-domain-socket\",\"surface\":\"fos\",\"kernel_fencing\":true,\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{}}}}"
            )
        }),
        ("bad_posture_value", |id| {
            format!(
                "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"embedding\":\"Hosted\",\"adapter\":\"unix-domain-socket\",\"surface\":\"fos\",\"kernel_fencing\":false,\"posture\":\"WRONG\"}},\"data\":{{}}}}"
            )
        }),
        ("invalid_json", |_| "not json".to_string()),
    ];

    for cmd in [
        "fos swarm status --run-id r1 --actor lead",
        "fos edit-status alice --idem k1",
    ] {
        for (label, builder) in bad_status_cases {
            *next_reply.lock().unwrap() = builder;
            let txt = sh.eval_script(cmd).expect("status violation txt");
            assert_eq!(
                (txt.exit_code, txt.stdout.as_str()),
                (14, ""),
                "{cmd} / {label}: must exit 14, err={:?}",
                txt.stderr
            );
            assert!(
                txt.stderr.contains("MALFORMED_REPLY"),
                "{cmd} / {label}: err={:?}",
                txt.stderr
            );

            let js = sh
                .eval_script(&format!("{cmd} --json"))
                .expect("status violation json");
            assert_eq!(
                js.exit_code, 14,
                "{cmd} / {label} --json: out={:?} err={:?}",
                js.stdout, js.stderr
            );
            assert!(js.stderr.is_empty(), "{cmd} / {label}: err={:?}", js.stderr);
            let env = parse_json(js.stdout.trim()).expect("parse status violation json");
            let err = env.get("error").expect("error obj");
            assert_eq!(
                err.get("code").and_then(JsonVal::as_str),
                Some("MALFORMED_REPLY"),
                "{cmd} / {label}"
            );
            assert_eq!(
                err.get("class").and_then(JsonVal::as_str),
                Some("integrity"),
                "{cmd} / {label}"
            );
            assert_eq!(
                err.get("retryable").and_then(JsonVal::as_bool),
                Some(false),
                "{cmd} / {label}"
            );
            assert_eq!(
                err.get("wrote").and_then(JsonVal::as_str),
                Some("none"),
                "{cmd} / {label}"
            );
        }
    }

    // Inconsistent receipts on read-only `fos swarm status` and `fos edit-status`
    // MUST exit 14 (`MALFORMED_REPLY`, `integrity`, `retryable: false`).
    *next_reply.lock().unwrap() = |id| {
        format!(
            "{{\"ok\":true,\"meta\":{},\"data\":{{\"run_id\":\"wrong\",\"principal\":\"lead\",\"replayed\":false}}}}",
            full_meta(id)
        )
    };
    let bad_swarm_st = sh
        .eval_script("fos swarm status --run-id r1 --actor lead --json")
        .expect("bad swarm status receipt");
    assert_eq!(bad_swarm_st.exit_code, 14, "out={:?}", bad_swarm_st.stdout);
    let bs_env = parse_json(bad_swarm_st.stdout.trim()).expect("parse bad swarm status");
    assert_eq!(
        bs_env
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonVal::as_str),
        Some("integrity")
    );

    *next_reply.lock().unwrap() = |id| {
        format!(
            "{{\"ok\":true,\"meta\":{},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"bob\",\"path\":\"src/app.rs\",\"witness_seq\":5,\"cost\":2,\"charged\":2,\"budget_available_after\":98,\"replayed\":false}}}}",
            full_meta(id)
        )
    };
    let bad_edit_st = sh
        .eval_script("fos edit-status alice --idem k1 --json")
        .expect("bad edit status receipt");
    assert_eq!(bad_edit_st.exit_code, 14, "out={:?}", bad_edit_st.stdout);
    let be_env = parse_json(bad_edit_st.stdout.trim()).expect("parse bad edit status");
    assert_eq!(
        be_env
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonVal::as_str),
        Some("integrity")
    );

    // Mutating `fos edit` with a bad envelope, inconsistent receipt, or unknown `error.class`
    // stays exit 11 (`OUTCOME_UNKNOWN`, `wrote: "unknown"`, `retryable: false`).
    let edit_bad_cases: [(&str, Answer); 3] = [
        ("edit_bad_envelope", |id| {
            format!(
                "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"embedding\":\"Simulated\",\"adapter\":\"unix-domain-socket\",\"surface\":\"fos\",\"kernel_fencing\":false,\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{}}}}"
            )
        }),
        ("edit_bad_receipt", |id| {
            format!(
                "{{\"ok\":true,\"meta\":{},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"bob\",\"path\":\"src/app.rs\",\"witness_seq\":5,\"cost\":2,\"charged\":2,\"budget_available_after\":98,\"replayed\":false}}}}",
                full_meta(id)
            )
        }),
        ("edit_unknown_error_class", |id| {
            format!(
                "{{\"ok\":false,\"meta\":{},\"error\":{{\"code\":\"ANY\",\"class\":\"bogus\",\"message\":\"m\"}}}}",
                full_meta(id)
            )
        }),
    ];
    for (label, builder) in edit_bad_cases {
        *next_reply.lock().unwrap() = builder;
        let ed = sh
            .eval_script("fos edit alice src/app.rs body --idem k1 --json")
            .expect("mutating edit");
        assert_eq!(
            ed.exit_code, 11,
            "{label}: mutating fos edit must keep exit 11, out={:?} err={:?}",
            ed.stdout, ed.stderr
        );
        let ed_env = parse_json(ed.stdout.trim()).expect("parse edit outcome_unknown");
        let err = ed_env.get("error").expect("error obj");
        assert_eq!(
            err.get("code").and_then(JsonVal::as_str),
            Some("OUTCOME_UNKNOWN")
        );
        assert_eq!(err.get("wrote").and_then(JsonVal::as_str), Some("unknown"));
        assert_eq!(err.get("retryable").and_then(JsonVal::as_bool), Some(false));
    }

    // Every other read-only command (`fos service list`, `fos situation`) ALSO exits 14
    // (`integrity`, `retryable: false`) on missing/unknown `error.class`, bad JSON, missing `data`,
    // or mismatched `request_id`.
    let other_read_breaks: [(&str, &str, Answer); 4] = [
        ("missing_error_class", "MALFORMED_REPLY", |id| {
            format!(
                "{{\"ok\":false,\"meta\":{{\"request_id\":\"{id}\"}},\"error\":{{\"code\":\"ANY\"}}}}"
            )
        }),
        ("unknown_error_class", "MALFORMED_REPLY", |id| {
            format!(
                "{{\"ok\":false,\"meta\":{{\"request_id\":\"{id}\"}},\"error\":{{\"code\":\"ANY\",\"class\":\"bogus\",\"message\":\"m\"}}}}"
            )
        }),
        ("not_json", "MALFORMED_REPLY", |_| "not json".to_string()),
        ("mismatched_req_id", "MISMATCHED_REQUEST_ID", |_| {
            r#"{"ok":true,"meta":{"request_id":"wrong-id","posture":"COOPERATIVE_GATE"},"data":{}}"#
                .to_string()
        }),
    ];
    for cmd in ["fos service list --json", "fos situation --json"] {
        for (label, want_code, builder) in other_read_breaks {
            *next_reply.lock().unwrap() = builder;
            let res = sh.eval_script(cmd).expect("other read break");
            assert_eq!(
                res.exit_code, 14,
                "{cmd} / {label} must exit 14: out={:?} err={:?}",
                res.stdout, res.stderr
            );
            assert!(
                res.stderr.is_empty(),
                "{cmd} / {label}: err={:?}",
                res.stderr
            );
            let env = parse_json(res.stdout.trim()).expect("parse other read refusal");
            let err = env.get("error").expect("error obj");
            assert_eq!(
                err.get("code").and_then(JsonVal::as_str),
                Some(want_code),
                "{cmd} / {label}"
            );
            assert_eq!(
                err.get("class").and_then(JsonVal::as_str),
                Some("integrity"),
                "{cmd} / {label}"
            );
            assert_eq!(
                err.get("retryable").and_then(JsonVal::as_bool),
                Some(false),
                "{cmd} / {label}"
            );
        }
    }

    // F3c: `fos mcp serve` maps `MalformedReply`, `MismatchedRequestId`, and unknown `error.class`
    // to exit 14 (`integrity`), and `RequestTooLarge` to exit 2 (`usage`).
    let bin = env!("CARGO_BIN_EXE_fos-sh");
    let mcp_dir = PathBuf::from(format!("/tmp/fos-sh-status-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&mcp_dir);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&mcp_dir)
        .expect("mkdir r7 mcp");
    let mcp_sock = mcp_dir.join("nerve.sock");
    let mcp_listener = UnixListener::bind(&mcp_sock).expect("bind r7 mcp sock");
    let mcp_replies: [fn(&str) -> String; 3] = [
        |_| "not json\n".to_string(),
        |_| "{\"ok\":true,\"meta\":{\"request_id\":\"wrong\"},\"data\":{}}\n".to_string(),
        |id| {
            format!(
                "{{\"ok\":false,\"meta\":{{\"request_id\":\"{id}\"}},\"error\":{{\"code\":\"ANY\",\"class\":\"bogus\",\"message\":\"m\"}}}}\n"
            )
        },
    ];
    let mcp_srv = std::thread::spawn(move || {
        for build in mcp_replies {
            let (mut conn, _) = mcp_listener.accept().expect("accept r7 mcp");
            let mut line = String::new();
            let _ = BufReader::new(conn.try_clone().expect("clone r7 mcp")).read_line(&mut line);
            let req = parse_json(line.trim()).expect("parse r7 mcp req");
            let req_id = req
                .get("request_id")
                .and_then(JsonVal::as_str)
                .expect("r7 mcp req_id");
            let wire = build(req_id);
            let _ = conn.write_all(wire.as_bytes());
        }
    });
    for label in ["not_json", "mismatched_id", "unknown_class"] {
        let out = Command::new(bin)
            .args([
                "mcp",
                "serve",
                "--profile",
                mcp_dir.to_str().expect("utf8 mcp_dir"),
                "--hosted-plane",
                bin,
                "--actor",
                "alice",
            ])
            .output()
            .expect("spawn mcp serve contract break");
        assert_eq!(
            out.status.code(),
            Some(14),
            "fos mcp serve ({label}) must exit 14: stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    mcp_srv.join().expect("join r7 mcp_srv");

    // `RequestTooLarge` on `fos mcp serve` exits 2 (`usage`) before connecting.
    let huge_actor = "a".repeat(70_000);
    let big_out = Command::new(bin)
        .args([
            "mcp",
            "serve",
            "--profile",
            mcp_dir.to_str().expect("utf8 mcp_dir"),
            "--hosted-plane",
            bin,
            "--actor",
            &huge_actor,
        ])
        .output()
        .expect("spawn mcp serve oversized actor");
    assert_eq!(
        big_out.status.code(),
        Some(2),
        "fos mcp serve RequestTooLarge must exit 2: stderr={:?}",
        String::from_utf8_lossy(&big_out.stderr)
    );
    let _ = std::fs::remove_dir_all(&mcp_dir);

    // Truncated (cut) line without trailing `\n` on `fos swarm status` and `fos edit-status`
    // stays exit 7 (`TRANSPORT_INTERRUPTED`, `retryable: true`).
    let cut_dir = PathBuf::from(format!("/tmp/fos-sh-status-cut-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cut_dir);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&cut_dir)
        .expect("mkdir cut dir");
    let cut_sock = cut_dir.join("nerve.sock");
    let listener = UnixListener::bind(&cut_sock).expect("bind cut sock");
    let cut_srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut conn, _) = listener.accept().expect("accept cut");
            let mut line = String::new();
            let _ = BufReader::new(conn.try_clone().expect("clone cut")).read_line(&mut line);
            let req = parse_json(line.trim()).expect("parse cut req");
            let req_id = req
                .get("request_id")
                .and_then(JsonVal::as_str)
                .expect("cut req_id");
            // Intentionally omit trailing `\n` to simulate a cut reply.
            let partial = format!(
                "{{\"ok\":true,\"meta\":{{\"request_id\":\"{req_id}\",\"embedding\":\"Hosted\",\"adapter\":\"unix-domain-socket\",\"surface\":\"fos\",\"kernel_fencing\":false,\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{}}}}"
            );
            let _ = conn.write_all(partial.as_bytes());
        }
    });
    let mut cut_sh = ShellState::new();
    cut_sh.set_nerve_socket(cut_sock);
    for cmd in [
        "fos swarm status --run-id r1 --actor lead --json",
        "fos edit-status alice --idem k1 --json",
    ] {
        let res = cut_sh.eval_script(cmd).expect("cut line status");
        assert_eq!(
            res.exit_code, 7,
            "{cmd}: cut line must stay exit 7, out={:?} err={:?}",
            res.stdout, res.stderr
        );
        let env = parse_json(res.stdout.trim()).expect("parse cut refusal");
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("retryable"))
                .and_then(JsonVal::as_bool),
            Some(true)
        );
    }
    cut_srv.join().expect("join cut server");
    let _ = std::fs::remove_dir_all(&cut_dir);
}

/// `fos situation` must escape `"` inside quoted attributes (`reason="..."`),
/// cap foreign text length with a visible cut mark (`...[truncated]`), emit `--json` strings
/// escaped once (decoding back to the exact raw plane text, never double-escaped through
/// `visible()`), and emit zero terminal control or bidi characters in both text and `--json`.
#[test]
fn fos_60584_situation_quotes_length_cap_json_once_and_no_controls() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    let has_terminal_ctrl = |s: &str| {
        s.chars().any(|c| {
            (c != '\n' && c.is_control())
                || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}')
                || matches!(
                    c,
                    '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                )
                || c >= '\u{e0000}'
        })
    };

    let hostile_err = format!(
        "bad \"quote\" \\bs \u{1b}[31m\u{9b}31m\u{202e}mid {} END_OF_REASON",
        "R".repeat(320)
    );
    let long_target = format!(
        "tgt-\u{1b}[2K\u{9b}2K\u{202e}{}END_OF_TARGET",
        "T".repeat(240)
    );
    let unknown_doc_status = "weird\u{1b}[31m\u{9b}31m\"st".to_string();

    #[derive(Clone, Copy)]
    enum SitF5Mode {
        PartialErr,
        UnknownDoc,
        FailedDocIssues,
    }
    let mode = Arc::new(Mutex::new(SitF5Mode::PartialErr));
    let mode_bg = Arc::clone(&mode);
    let err_bg = hostile_err.clone();
    let target_bg = long_target.clone();
    let doc_st_bg = unknown_doc_status.clone();

    let server = MockPlaneServer::start("sit-f5", move |req_id, method, _| {
        let cur = *mode_bg.lock().unwrap();
        if matches!(cur, SitF5Mode::PartialErr) && method == "service.list" {
            return mock_err_envelope(req_id, "DENIED", "denied", &err_bg);
        }
        let payload = match method {
            "service.list" => JsonVal::obj(vec![(
                "services",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("name", JsonVal::s("al\u{1b}[2K\u{202e}pha")),
                    ("state", JsonVal::s("crashed")),
                    ("alive", JsonVal::Bool(false)),
                    ("pid", JsonVal::Null),
                ])]),
            )]),
            "workspace.situation" => JsonVal::obj(vec![
                ("witness_head_seq", JsonVal::Int(5)),
                (
                    "atlas_cut_digest",
                    JsonVal::s("blake3:0123456789abcdef0123456789abcdef"),
                ),
                ("active_leases", JsonVal::Arr(vec![])),
                ("branches", JsonVal::Arr(vec![])),
                ("registered_agents", JsonVal::Int(1)),
                (
                    "root_budget",
                    JsonVal::obj(vec![
                        ("total_grant", JsonVal::Int(100)),
                        ("spent", JsonVal::Int(0)),
                        ("available", JsonVal::Int(100)),
                    ]),
                ),
            ]),
            "crash.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(0)),
                ("harvested_count", JsonVal::Int(0)),
                ("crashes", JsonVal::Arr(vec![])),
            ]),
            "plane.doctor" => {
                let (status, findings) = match cur {
                    SitF5Mode::PartialErr => ("passed", vec![]),
                    SitF5Mode::UnknownDoc => (doc_st_bg.as_str(), vec![]),
                    SitF5Mode::FailedDocIssues => (
                        "failed",
                        vec![JsonVal::obj(vec![
                            ("check_id", JsonVal::s("chk\u{1b}[2K1")),
                            ("invariant", JsonVal::s("INV\u{202e}-1")),
                            ("severity", JsonVal::s("critical")),
                            ("status", JsonVal::s("failed")),
                            ("detail", JsonVal::s("bad\u{9b}detail")),
                            ("repair_action", JsonVal::Null),
                            ("missing_prerequisites", JsonVal::Arr(vec![])),
                        ])],
                    ),
                };
                JsonVal::obj(vec![
                    ("overall_status", JsonVal::s(status)),
                    ("services_ready", JsonVal::Int(1)),
                    ("services_total", JsonVal::Int(1)),
                    ("observed_reads", JsonVal::Int(1)),
                    ("observed_writes", JsonVal::Int(0)),
                    ("tree_unchanged", JsonVal::Bool(true)),
                    ("logs", logs_in_order()),
                    ("findings", JsonVal::Arr(findings)),
                ])
            }
            "plane.confinement" => JsonVal::obj(vec![
                ("os", JsonVal::s("linux")),
                ("achieved_level", JsonVal::s("COOPERATIVE_GATE")),
                ("broker_active", JsonVal::Bool(true)),
                ("kernel_fencing", JsonVal::Bool(false)),
            ]),
            "exposure.status" => JsonVal::obj(vec![
                ("available", JsonVal::Int(100)),
                ("spent", JsonVal::Int(0)),
                ("unsettled_exposure_total", JsonVal::Int(0)),
            ]),
            "capsule.assemble" => JsonVal::obj(vec![
                ("witness_seq", JsonVal::Int(5)),
                ("receipt_verified", JsonVal::Bool(true)),
                ("fields", JsonVal::obj(vec![])),
            ]),
            "approval.list" => JsonVal::obj(vec![
                ("waiting_for_decision", JsonVal::Int(1)),
                ("ready_to_use", JsonVal::Int(0)),
                ("total", JsonVal::Int(1)),
                ("truncated", JsonVal::Bool(false)),
                ("others_count", JsonVal::Int(0)),
                (
                    "entries",
                    JsonVal::Arr(vec![JsonVal::obj(vec![
                        ("operation_id", JsonVal::s("op\u{1b}[2K-long")),
                        ("proposer_id", JsonVal::s("ev\u{202e}e")),
                        ("effect_method", JsonVal::s("svc\u{9b}.stop")),
                        ("effect_identity", JsonVal::s(&target_bg)),
                        ("expires_at_ms", JsonVal::Int(99_999)),
                        ("admitted_count", JsonVal::Int(0)),
                        ("ready_for_execution", JsonVal::Bool(false)),
                    ])]),
                ),
            ]),
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(req_id, payload)
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // 1. Partial situation with quoted `"` + control/bidi chars + long foreign texts.
    let txt = sh.eval_script("fos situation").expect("sit text");
    let js = sh.eval_script("fos situation --json").expect("sit json");
    assert_eq!(txt.exit_code, 10, "stderr={:?}", txt.stderr);
    assert_eq!(js.exit_code, 10, "stderr={:?}", js.stderr);

    assert!(
        !has_terminal_ctrl(&txt.stdout),
        "txt stdout: {:?}",
        txt.stdout
    );
    assert!(
        !has_terminal_ctrl(&txt.stderr),
        "txt stderr: {:?}",
        txt.stderr
    );
    assert!(
        !has_terminal_ctrl(&js.stdout),
        "json stdout: {:?}",
        js.stdout
    );
    assert!(
        !has_terminal_ctrl(&js.stderr),
        "json stderr: {:?}",
        js.stderr
    );

    let running_line = txt
        .stdout
        .lines()
        .find(|line| line.starts_with("running state=unknown "))
        .unwrap_or_else(|| panic!("missing running line: {:?}", txt.stdout));
    assert!(
        running_line
            .contains(r#"reason="DENIED: bad \"quote\" \\bs \u{1b}[31m\u{9b}31m\u{202e}mid "#),
        "quoted reason must escape quotes, backslashes, and controls: {running_line:?}"
    );
    assert!(
        !running_line.contains(r#"bad "quote""#),
        "raw unescaped quote must not appear in quoted reason: {running_line:?}"
    );
    assert!(
        running_line.contains("...[truncated]\"") && !running_line.contains("END_OF_REASON"),
        "overlong reason must be cut with visible mark: {running_line:?}"
    );

    let waiting_line = txt
        .stdout
        .lines()
        .find(|line| line.starts_with("waiting_approvals state=known "))
        .unwrap_or_else(|| panic!("missing waiting line: {:?}", txt.stdout));
    assert!(
        waiting_line.contains(r"op\u{1b}[2K-long(svc\u{9b}.stop:tgt-\u{1b}[2K\u{9b}2K\u{202e}")
            && waiting_line.contains(r"proposer=ev\u{202e}e")
            && waiting_line.contains("...[truncated]")
            && !waiting_line.contains("END_OF_TARGET"),
        "waiting_approvals must escape operation_id, method, proposer, and cap overlong target: {waiting_line:?}"
    );

    // `--json` carries standard single JSON escapes (\u001b, \u009b, \u202e), never double-escaped \u{1b}.
    assert!(
        js.stdout.contains(r"\u001b")
            && js.stdout.contains(r"\u009b")
            && js.stdout.contains(r"\u202e")
            && !js.stdout.contains(r"\\u{1b}"),
        "json output must escape controls once as RFC 8259 escapes: {:?}",
        js.stdout
    );
    let parsed = parse_json(js.stdout.trim()).expect("parse sit json");
    let expected_reason = format!("DENIED: {hostile_err}");
    assert_eq!(
        parsed
            .get("data")
            .and_then(|d| d.get("running"))
            .and_then(|r| r.get("reason"))
            .and_then(JsonVal::as_str),
        Some(expected_reason.as_str()),
        "parsed JSON running.reason must match exact plane text without double-escaping"
    );
    assert!(
        parsed
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .contains(&expected_reason),
        "parsed JSON error.message must contain exact plane text without double-escaping"
    );
    assert_eq!(
        parsed
            .get("data")
            .and_then(|d| d.get("waiting_approvals"))
            .and_then(|w| w.get("items"))
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
            .and_then(|item| item.get("effect_identity"))
            .and_then(JsonVal::as_str),
        Some(long_target.as_str()),
        "parsed JSON waiting_approvals target must preserve exact plane text"
    );

    // 2. Unknown doctor overall_status with control chars and `"`, plus hostile service name.
    *mode.lock().unwrap() = SitF5Mode::UnknownDoc;
    let doc_txt = sh.eval_script("fos situation").expect("doc unknown txt");
    let doc_js = sh
        .eval_script("fos situation --json")
        .expect("doc unknown json");
    assert_eq!(doc_txt.exit_code, 14, "stderr={:?}", doc_txt.stderr);
    assert_eq!(doc_js.exit_code, 14, "stderr={:?}", doc_js.stderr);
    assert!(!has_terminal_ctrl(&doc_txt.stdout), "{:?}", doc_txt.stdout);
    assert!(!has_terminal_ctrl(&doc_txt.stderr), "{:?}", doc_txt.stderr);
    assert!(!has_terminal_ctrl(&doc_js.stdout), "{:?}", doc_js.stdout);
    assert!(!has_terminal_ctrl(&doc_js.stderr), "{:?}", doc_js.stderr);

    assert!(
        doc_txt
            .stdout
            .contains(r"services=[al\u{1b}[2K\u{202e}pha:crashed(pid=-)]")
            && doc_txt
                .stdout
                .contains(r"degraded_services=[al\u{1b}[2K\u{202e}pha:crashed]"),
        "service names in running and degraded must be escaped: {:?}",
        doc_txt.stdout
    );
    let deg_line = doc_txt
        .stdout
        .lines()
        .find(|line| line.starts_with("degraded state=unknown "))
        .unwrap_or_else(|| panic!("missing degraded line: {:?}", doc_txt.stdout));
    assert!(
        deg_line.contains(r#"weird\u{1b}[31m\u{9b}31m\"st"#),
        "degraded reason must escape quote and controls: {deg_line:?}"
    );
    let doc_parsed = parse_json(doc_js.stdout.trim()).expect("parse doc unknown json");
    let expected_doc_err =
        format!("plane.doctor returned unknown overall_status `{unknown_doc_status}`");
    assert_eq!(
        doc_parsed
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str),
        Some(expected_doc_err.as_str()),
        "parsed JSON error.message for unknown doctor status must not double-escape"
    );

    // 3. doctor.issues[*].{check_id,invariant} must also be escaped.
    *mode.lock().unwrap() = SitF5Mode::FailedDocIssues;
    let iss_txt = sh.eval_script("fos situation").expect("doc issues txt");
    let iss_js = sh
        .eval_script("fos situation --json")
        .expect("doc issues json");
    assert_eq!(iss_txt.exit_code, 13, "stderr={:?}", iss_txt.stderr);
    assert_eq!(iss_js.exit_code, 13, "stderr={:?}", iss_js.stderr);
    assert!(!has_terminal_ctrl(&iss_txt.stdout), "{:?}", iss_txt.stdout);
    assert!(!has_terminal_ctrl(&iss_txt.stderr), "{:?}", iss_txt.stderr);
    assert!(!has_terminal_ctrl(&iss_js.stdout), "{:?}", iss_js.stdout);
    assert!(!has_terminal_ctrl(&iss_js.stderr), "{:?}", iss_js.stderr);
    assert!(
        iss_txt
            .stdout
            .contains(r"doctor_issues=[chk\u{1b}[2K1:failed(INV\u{202e}-1)]"),
        "doctor.issues fields must be escaped in text mode: {:?}",
        iss_txt.stdout
    );
}

/// `fos approval vote` ends the status-lookup operator session BEFORE
/// waiting in `Terminal::ask` and opens a fresh unsaved session for `approval.vote`, so:
/// 1. No session stays open while the prompt waits (and Ctrl-C never leaves the reviewer's name taken);
/// 2. A request that changes during the question is refused by the plane, never silently approved.
#[test]
fn fos_3a9uy_vote_ends_session_before_ask_and_refuses_changed_request() {
    use fos_sh::plane_client::{JsonVal, PlaneClient, parse_json};
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // This test is the process of an agent. Nothing that it started is a person to the plane, so
    // both scripts leave it first and send their result back through a pipe.
    const PTY_WAIT_SCRIPT: &str = r#"
import os, pty, signal, sys, time
ready_path, action_path, said_path, program = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
told, tell = os.pipe()
middle = os.fork()
if middle:
    os.close(tell)
    os.waitpid(middle, 0)
    ended = os.read(told, 1)
    sys.exit(ended[0] if ended else 125)
os.close(told)
above = os.getpid()
if os.fork():
    os._exit(0)
while os.getppid() == above:
    time.sleep(0.01)
os.setsid()
def leave(code):
    os.write(tell, bytes([code]))
    os._exit(0)
def become_it():
    fd = os.open(said_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(fd, 1)
    os.dup2(fd, 2)
    os.execv(program[0], program)
child, terminal = pty.fork()
if child == 0:
    become_it()
asked = bytearray()
answered = False
try:
    while more := os.read(terminal, 4096):
        asked.extend(more)
        if not answered and b"leaves it open: " in asked:
            answered = True
            tmp = ready_path + ".tmp"
            with open(tmp, "wb") as f:
                f.write(bytes(asked))
            os.replace(tmp, ready_path)
            deadline = time.monotonic() + 15.0
            while not os.path.exists(action_path):
                if time.monotonic() > deadline:
                    os.kill(child, signal.SIGKILL)
                    leave(124)
                time.sleep(0.01)
            with open(action_path, "r") as f:
                act = f.read().strip()
            if act == "approve":
                os.write(terminal, b"approve\n")
            elif act == "ctrlc":
                os.kill(child, signal.SIGINT)
                os.close(terminal)
                break
            else:
                os.close(terminal)
                break
except OSError:
    pass
_, st = os.waitpid(child, 0)
code = os.waitstatus_to_exitcode(st)
leave(code if code >= 0 else 128 + (-code))
"#;
    // Ends the session of `name` as a person would, and prints what the plane said to it.
    const END_SESSION_SCRIPT: &str = r#"
import fcntl, json, os, pty, secrets, socket, sys, termios, time
sock_path, name = sys.argv[1:]
told, tell = os.pipe()
middle = os.fork()
if middle:
    os.close(tell)
    os.waitpid(middle, 0)
    print(os.read(told, 4096).decode(), end="")
    sys.exit(0)
os.close(told)
above = os.getpid()
if os.fork():
    os._exit(0)
while os.getppid() == above:
    time.sleep(0.01)
os.setsid()
outside, inside = pty.openpty()
fcntl.ioctl(inside, termios.TIOCSCTTY, 0)
secret = "fos-session-" + secrets.token_hex(32)
def ask(step, method, args):
    op = f"auditor-{step}-{secrets.token_hex(8)}"
    frame = {"request_id": op, "surface": "fos", "principal": "auditor", "tool_participating": True,
             "op_id": op, "method": method, "session": secret, "args": args}
    with socket.socket(socket.AF_UNIX) as c:
        c.connect(sock_path)
        c.sendall((json.dumps(frame) + "\n").encode())
        reply = json.loads(c.makefile().readline())
    return "ok" if reply["ok"] else reply["error"]["code"]
said = [ask(1, "session.register", {}), ask(2, "session.end", {"name": name}), ask(3, "session.end", {})]
os.write(tell, " ".join(said).encode())
os._exit(0)
"#;

    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-sh").to_string());
    let wait_for_file = |path: &std::path::Path| -> String {
        let start = Instant::now();
        while !path.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "timed out waiting for {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::read_to_string(path).expect("read ready prompt")
    };

    // Part A: Mock `oper.sock` proves exact session lifecycle and distinct secrets (`s1 != s2`).
    let events = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let active: Arc<Mutex<BTreeSet<String>>> = Arc::default();
    let events_bg = Arc::clone(&events);
    let active_bg = Arc::clone(&active);
    let agents = MockPlaneServer::start("l53-p1", move |id, _method, _req| {
        mock_ok_envelope(id, JsonVal::obj(vec![]))
    });
    let people = agents.beside("oper.sock", move |id, method, req| {
        let sess = req
            .get("session")
            .and_then(JsonVal::as_str)
            .map(String::from);
        events_bg
            .lock()
            .unwrap()
            .push((method.to_string(), sess.clone()));
        if method == "session.end" {
            if let Some(s) = &sess {
                active_bg.lock().unwrap().remove(s);
            }
            return mock_ok_envelope(id, JsonVal::obj(vec![("ended", JsonVal::Bool(true))]));
        }
        if let Some(s) = &sess {
            active_bg.lock().unwrap().insert(s.clone());
        }
        match method {
            "approval.status" => mock_ok_envelope(
                id,
                JsonVal::obj(vec![
                    ("operation_id", JsonVal::s("op-mock-2a")),
                    ("admitted_count", JsonVal::Int(0)),
                    ("consumed", JsonVal::Bool(false)),
                    ("ready_for_execution", JsonVal::Bool(false)),
                    ("proposer_id", JsonVal::s("alice")),
                    (
                        "effect",
                        JsonVal::obj(vec![
                            ("method", JsonVal::s("service.stop")),
                            ("target", JsonVal::s("svc-mock")),
                            (
                                "details",
                                JsonVal::obj(vec![("name", JsonVal::s("svc-mock"))]),
                            ),
                        ]),
                    ),
                    (
                        "compensation_summary",
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Known")),
                            (
                                "value",
                                JsonVal::obj(vec![
                                    ("untrusted", JsonVal::s("restart svc-mock")),
                                    ("origin", JsonVal::s("alice")),
                                    ("label", JsonVal::s("Internal")),
                                ]),
                            ),
                        ]),
                    ),
                    ("effect_identity", JsonVal::s("fos-effect-v1:aa")),
                    ("canonical_digest", JsonVal::s("digest-mock-1")),
                    ("presence_nonce", JsonVal::s("nonce-mock-1")),
                    ("expires_at_ms", JsonVal::s("4000000000000")),
                    ("spent", JsonVal::Null),
                ]),
            ),
            "approval.vote" => mock_ok_envelope(
                id,
                JsonVal::obj(vec![
                    ("admitted_count", JsonVal::Int(1)),
                    ("ready_for_execution", JsonVal::Bool(true)),
                ]),
            ),
            _ => mock_ok_envelope(id, JsonVal::obj(vec![])),
        }
    });

    let ready_a = agents.dir.join("ready_a");
    let action_a = agents.dir.join("action_a");
    let said_a = agents.dir.join("said_a");
    let mut pty_a = Command::new("python3")
        .args(["-IB", "-c", PTY_WAIT_SCRIPT])
        .arg(&ready_a)
        .arg(&action_a)
        .arg(&said_a)
        .arg(&bin)
        .arg("--nerve-sock")
        .arg(&agents.sock)
        .args(["-c", "fos approval vote op-mock-2a --reviewer bob"])
        .env_remove("FOS_NERVE_SOCK")
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn pty_a");
    let prompt_a = wait_for_file(&ready_a);
    assert!(
        prompt_a.contains("restart svc-mock"),
        "prompt must display undo text: {prompt_a:?}"
    );
    // WHILE `Terminal::ask` is blocked waiting: session 1 MUST already be ended!
    assert!(
        active.lock().unwrap().is_empty(),
        "operator session must already be ended while Terminal::ask waits: active={:?} events={:?}",
        active.lock().unwrap(),
        events.lock().unwrap()
    );
    {
        let ev = events.lock().unwrap();
        assert_eq!(
            ev.len(),
            2,
            "expected [approval.status, session.end] before ask: {ev:?}"
        );
        assert_eq!(ev[0].0, "approval.status");
        assert_eq!(ev[1].0, "session.end");
        assert!(
            ev[0].1.is_some() && ev[0].1 == ev[1].1,
            "must end the same session s1: {ev:?}"
        );
    }
    std::fs::write(&action_a, "approve\n").expect("write action_a");
    let st_a = pty_a.wait().expect("wait pty_a");
    assert_eq!(
        st_a.code(),
        Some(0),
        "vote must succeed: said={:?}",
        std::fs::read_to_string(&said_a)
    );
    assert!(
        active.lock().unwrap().is_empty(),
        "session 2 must end after vote"
    );
    {
        let ev = events.lock().unwrap();
        assert_eq!(ev.len(), 4, "expected 4 calls across 2 sessions: {ev:?}");
        assert_eq!(ev[2].0, "approval.vote");
        assert_eq!(ev[3].0, "session.end");
        assert!(
            ev[2].1.is_some() && ev[2].1 == ev[3].1,
            "must end session s2: {ev:?}"
        );
        assert_ne!(
            ev[0].1, ev[2].1,
            "vote must open a fresh session secret (s2 != s1): {ev:?}"
        );
    }
    drop(people);
    drop(agents);

    // Part B: Live `hosted-plane` proves BOTH:
    //  1. `bob` has NO open session (`SESSION_NOT_FOUND`) while waiting in `Terminal::ask`
    //     and after Ctrl-C interruption;
    //  2. Re-issuing `op-2a-live` with changed terms while `Terminal::ask` waits causes
    //     `fos approval vote` to be refused (not approved), leaving `admitted_count == 0`.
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
        "fp-l53-p1-{}-{:08x}",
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

    let mut srv = Command::new(&plane_bin)
        .args(["workspace-serve", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--timeout-secs", "60"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workspace-serve");
    let srv_stdout = srv.stdout.take().expect("srv stdout");
    let _srv_guard = ChildGuard(srv);
    let mut ready_line = String::new();
    BufReader::new(srv_stdout)
        .read_line(&mut ready_line)
        .expect("read ready line");
    let nerve_sock = PathBuf::from(
        parse_json(ready_line.trim())
            .expect("parse ready json")
            .get("nerve_sock")
            .and_then(JsonVal::as_str)
            .expect("nerve_sock"),
    );

    let mut sh = ShellState::new();
    sh.set_nerve_socket(nerve_sock.clone());
    let started = sh
        .eval_script("fos service start svc-2a")
        .expect("start svc-2a");
    assert_eq!(
        started.exit_code, 0,
        "start svc-2a err={:?}",
        started.stderr
    );

    let mut alice = PlaneClient::new(nerve_sock.clone());
    let issue = |client: &mut PlaneClient, undo: &str, nonce: &str| {
        client
            .call(
                "alice",
                "approval.challenge",
                JsonVal::obj(vec![
                    ("operation_id", JsonVal::s("op-2a-live")),
                    ("effect_method", JsonVal::s("service.stop")),
                    ("effect_args", JsonVal::s(r#"{"name":"svc-2a"}"#)),
                    ("compensation_summary", JsonVal::s(undo)),
                    ("presence_nonce", JsonVal::s(nonce)),
                    ("ttl_ms", JsonVal::wide(600_000)),
                ]),
            )
            .expect("issue approval.challenge")
    };
    let _ = issue(&mut alice, "restart svc-2a v1", "nonce-2a-v1");

    let end_session_of = |name: &str| -> String {
        let asked = Command::new("python3")
            .args(["-IB", "-c", END_SESSION_SCRIPT])
            .arg(nerve_sock.with_file_name("oper.sock"))
            .arg(name)
            .output()
            .expect("ask as a person");
        let errors = String::from_utf8_lossy(&asked.stderr);
        assert!(asked.status.success(), "{errors}");
        String::from_utf8(asked.stdout).expect("what the plane said")
    };
    let assert_bob_has_no_session = |label: &str| {
        assert_eq!(
            end_session_of("bob"),
            "ok SESSION_NOT_FOUND ok",
            "{label}: bob must have no open session on live hosted-plane"
        );
    };
    // The question finds a session that is there.
    PlaneClient::new(nerve_sock.clone())
        .call("carl", "approval.list", JsonVal::obj(vec![]))
        .expect("carl has a session");
    assert_eq!(end_session_of("carl"), "ok ok ok");

    // Live check 1: while paused at prompt AND after Ctrl-C, `bob` has NO open session!
    let ready_1 = root.join("ready_1");
    let action_1 = root.join("action_1");
    let said_1 = root.join("said_1");
    let mut pty_1 = Command::new("python3")
        .args(["-IB", "-c", PTY_WAIT_SCRIPT])
        .arg(&ready_1)
        .arg(&action_1)
        .arg(&said_1)
        .arg(&bin)
        .arg("--nerve-sock")
        .arg(&nerve_sock)
        .args(["-c", "fos approval vote op-2a-live --reviewer bob"])
        .env_remove("FOS_NERVE_SOCK")
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn live pty_1");
    let prompt_1 = wait_for_file(&ready_1);
    assert!(prompt_1.contains("restart svc-2a v1"), "{prompt_1:?}");
    assert_bob_has_no_session("while Terminal::ask is waiting");
    std::fs::write(&action_1, "ctrlc\n").expect("write ctrlc");
    let st_1 = pty_1.wait().expect("wait pty_1");
    assert_ne!(st_1.code(), Some(0), "Ctrl-C vote must not succeed");
    assert_bob_has_no_session("after Ctrl-C during Terminal::ask");

    // Live check 2: request changed while waiting in `Terminal::ask` -> REFUSED, NOT approved!
    let ready_2 = root.join("ready_2");
    let action_2 = root.join("action_2");
    let said_2 = root.join("said_2");
    let mut pty_2 = Command::new("python3")
        .args(["-IB", "-c", PTY_WAIT_SCRIPT])
        .arg(&ready_2)
        .arg(&action_2)
        .arg(&said_2)
        .arg(&bin)
        .arg("--nerve-sock")
        .arg(&nerve_sock)
        .args(["-c", "fos approval vote op-2a-live --reviewer bob"])
        .env_remove("FOS_NERVE_SOCK")
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn live pty_2");
    let prompt_2 = wait_for_file(&ready_2);
    assert!(prompt_2.contains("restart svc-2a v1"), "{prompt_2:?}");
    // Mutate the challenge under the same `operation_id` while the reviewer is deciding.
    let _ = issue(&mut alice, "restart svc-2a v2", "nonce-2a-v2");
    std::fs::write(&action_2, "approve\n").expect("write approve for stale vote");
    let st_2 = pty_2.wait().expect("wait pty_2");
    let said_2_txt = std::fs::read_to_string(&said_2).expect("read said_2");
    assert_ne!(
        st_2.code(),
        Some(0),
        "vote on changed request must be refused, not approved: {said_2_txt:?}"
    );
    assert!(
        said_2_txt.contains("STALE_PRESENCE_REPLAY")
            || said_2_txt.contains("CHALLENGE_SUMMARY_MISMATCH"),
        "expected stale/mismatch refusal on changed request: {said_2_txt:?}"
    );
    let status_after_change = sh
        .eval_script("fos approval status op-2a-live --json")
        .expect("status after stale vote");
    assert_eq!(status_after_change.exit_code, 0);
    let st_env = parse_json(status_after_change.stdout.trim()).expect("parse status json");
    assert_eq!(
        st_env
            .get("data")
            .and_then(|d| d.get("admitted_count"))
            .and_then(JsonVal::as_i64),
        Some(0),
        "changed request must remain unapproved: {st_env:?}"
    );
    assert_eq!(
        st_env
            .get("data")
            .and_then(|d| d.get("ready_for_execution"))
            .and_then(JsonVal::as_bool),
        Some(false)
    );
    assert_bob_has_no_session("after refused vote");

    // Positive control: voting on the unchanged v2 challenge approves cleanly on a fresh session.
    let ready_3 = root.join("ready_3");
    let action_3 = root.join("action_3");
    let said_3 = root.join("said_3");
    let mut pty_3 = Command::new("python3")
        .args(["-IB", "-c", PTY_WAIT_SCRIPT])
        .arg(&ready_3)
        .arg(&action_3)
        .arg(&said_3)
        .arg(&bin)
        .arg("--nerve-sock")
        .arg(&nerve_sock)
        .args(["-c", "fos approval vote op-2a-live --reviewer bob"])
        .env_remove("FOS_NERVE_SOCK")
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn live pty_3");
    let prompt_3 = wait_for_file(&ready_3);
    assert!(prompt_3.contains("restart svc-2a v2"), "{prompt_3:?}");
    std::fs::write(&action_3, "approve\n").expect("write approve for v2");
    let st_3 = pty_3.wait().expect("wait pty_3");
    let said_3_txt = std::fs::read_to_string(&said_3).expect("read said_3");
    assert_eq!(
        st_3.code(),
        Some(0),
        "unchanged v2 vote must succeed: {said_3_txt:?}"
    );
    let status_ok = sh
        .eval_script("fos approval status op-2a-live --json")
        .expect("status after v2 vote");
    let ok_env = parse_json(status_ok.stdout.trim()).expect("parse ok status json");
    assert_eq!(
        ok_env
            .get("data")
            .and_then(|d| d.get("admitted_count"))
            .and_then(JsonVal::as_i64),
        Some(1)
    );
    assert_eq!(
        ok_env
            .get("data")
            .and_then(|d| d.get("ready_for_execution"))
            .and_then(JsonVal::as_bool),
        Some(true)
    );
    assert_bob_has_no_session("after completed vote");

    drop(_srv_guard);
    let _ = std::fs::remove_dir_all(&root);
}

/// A read hitting `deadline.patience()` (`TimedOut`/`WouldBlock`)
/// exits `8` (`DEADLINE_EXCEEDED`, class `deadline`), while a mutating command whose reply
/// times out stays exit `11` (`OUTCOME_UNKNOWN`) with its recovery queries intact.
#[test]
fn fos_3a9uy_deadline_timeout_read_exits_8_change_exits_11() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    let dir = PathBuf::from(format!("/tmp/fos-l53-p2-dl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("mkdir deadline test dir");
    let sock = dir.join("nerve.sock");
    let listener = UnixListener::bind(&sock).expect("bind silent nerve.sock");
    let (done_tx, done_rx) = mpsc::channel::<()>();

    // Silent server: consumes each request line and holds the connection open without replying
    // so every client read hits `deadline.patience()` (`TimedOut`/`WouldBlock`).
    let srv = std::thread::spawn(move || {
        let mut held = Vec::new();
        for _ in 0..4 {
            let (stream, _) = listener.accept().expect("accept silent client");
            let mut line = String::new();
            let _ = BufReader::new(stream.try_clone().expect("clone silent stream"))
                .read_line(&mut line);
            held.push(stream);
        }
        let _ = done_rx.recv();
        drop(held);
    });

    // Run all 4 calls concurrently so all 4 patience windows (~5.01s) overlap in wall time.
    let run_one = |cmd: &'static str| {
        let sock_c = sock.clone();
        std::thread::spawn(move || {
            let mut sh = ShellState::new();
            sh.set_nerve_socket(sock_c);
            sh.eval_script(cmd).expect("eval timed-out cmd")
        })
    };
    let h_read_txt = run_one("fos service list --deadline 10ms");
    let h_read_js = run_one("fos service list --deadline 10ms --json");
    let h_mut_txt = run_one("fos service stop api --deadline 10ms");
    let h_mut_js = run_one("fos service stop api --deadline 10ms --json");

    let read_txt = h_read_txt.join().expect("join read_txt");
    let read_js = h_read_js.join().expect("join read_js");
    let mut_txt = h_mut_txt.join().expect("join mut_txt");
    let mut_js = h_mut_js.join().expect("join mut_js");
    drop(done_tx);
    srv.join().expect("join silent srv");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        (read_txt.exit_code, read_txt.stdout.as_str()),
        (8, ""),
        "read timeout text must exit 8: stderr={:?}",
        read_txt.stderr
    );
    assert!(
        read_txt.stderr.contains("DEADLINE_EXCEEDED")
            && read_txt.stderr.contains("deadline exceeded"),
        "read timeout stderr={:?}",
        read_txt.stderr
    );

    assert_eq!(
        (read_js.exit_code, read_js.stderr.as_str()),
        (8, ""),
        "read timeout --json must exit 8: stdout={:?}",
        read_js.stdout
    );
    let r_env = parse_json(read_js.stdout.trim()).expect("parse read timeout json");
    assert_eq!(r_env.get("ok"), Some(&JsonVal::Bool(false)));
    assert_eq!(
        r_env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("DEADLINE_EXCEEDED")
    );
    assert_eq!(
        r_env
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonVal::as_str),
        Some("deadline")
    );
    assert_eq!(
        r_env
            .get("error")
            .and_then(|e| e.get("wrote"))
            .and_then(JsonVal::as_str),
        Some("none")
    );

    assert_eq!(
        (mut_txt.exit_code, mut_txt.stdout.as_str()),
        (11, ""),
        "mutating timeout text must stay exit 11 OUTCOME_UNKNOWN: stderr={:?}",
        mut_txt.stderr
    );
    assert!(
        mut_txt.stderr.contains("OUTCOME_UNKNOWN")
            && mut_txt.stderr.contains("deadline exceeded")
            && mut_txt.stderr.contains("fos op status "),
        "mutating timeout stderr must preserve recovery query: {:?}",
        mut_txt.stderr
    );

    assert_eq!(
        (mut_js.exit_code, mut_js.stderr.as_str()),
        (11, ""),
        "mutating timeout --json must stay exit 11: stdout={:?}",
        mut_js.stdout
    );
    let m_env = parse_json(mut_js.stdout.trim()).expect("parse mutating timeout json");
    assert_eq!(m_env.get("ok"), Some(&JsonVal::Bool(false)));
    assert_eq!(
        m_env
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some("OUTCOME_UNKNOWN")
    );
    assert_eq!(
        m_env
            .get("error")
            .and_then(|e| e.get("class"))
            .and_then(JsonVal::as_str),
        Some("unknown_outcome")
    );
    assert_eq!(
        m_env
            .get("error")
            .and_then(|e| e.get("wrote"))
            .and_then(JsonVal::as_str),
        Some("unknown")
    );
    assert_eq!(
        m_env
            .get("error")
            .and_then(|e| e.get("retryable"))
            .and_then(JsonVal::as_bool),
        Some(false)
    );
    let fixes = m_env
        .get("error")
        .and_then(|e| e.get("fix"))
        .and_then(JsonVal::as_array)
        .expect("mutating timeout error.fix array");
    assert!(
        fixes.iter().any(|f| {
            f.get("command")
                .and_then(JsonVal::as_str)
                .is_some_and(|c| c.contains("fos op status "))
        }),
        "mutating timeout --json must keep recovery query in error.fix: {fixes:?}"
    );
}

/// `fos` never exits with `1` (Appendix D.2). Verify `fos-sh mcp serve`
/// exits `7` (`unavailable`) on spawn failure, `16` (`internal`) if a child gateway returns `1`,
/// and `143` (`128 + SIGTERM`) if the child gateway is killed by a signal.
#[test]
fn fos_3a9uy_mcp_serve_never_exits_1() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-sh").to_string());
    let base = PathBuf::from(format!("/tmp/fos-l53-p3-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let prof = base.join("profile");
    std::fs::create_dir_all(&prof).expect("mkdir mcp profile");

    // 1. Missing `--hosted-plane` binary -> exit 7 (`unavailable`), never 1.
    let missing_bin = base.join("no-such-hosted-plane");
    let out_missing = Command::new(&bin)
        .args(["mcp", "serve", "--profile"])
        .arg(&prof)
        .arg("--hosted-plane")
        .arg(&missing_bin)
        .output()
        .expect("run mcp serve missing bin");
    assert_eq!(
        out_missing.status.code(),
        Some(7),
        "missing hosted-plane must exit 7, stderr={:?}",
        String::from_utf8_lossy(&out_missing.stderr)
    );

    // 2. Child exiting `1` -> mapped to `16` (`internal`), never 1.
    let exit1 = base.join("exit1.sh");
    std::fs::write(&exit1, "#!/bin/sh\nexit 1\n").expect("write exit1.sh");
    std::fs::set_permissions(&exit1, std::fs::Permissions::from_mode(0o755))
        .expect("chmod exit1.sh");
    let out_exit1 = Command::new(&bin)
        .args(["mcp", "serve", "--profile"])
        .arg(&prof)
        .arg("--hosted-plane")
        .arg(&exit1)
        .output()
        .expect("run mcp serve exit1");
    assert_eq!(
        out_exit1.status.code(),
        Some(16),
        "child exit 1 must map to 16, stderr={:?}",
        String::from_utf8_lossy(&out_exit1.stderr)
    );

    // 3. Child terminated by SIGTERM (15) -> `128 + 15 = 143`, never 1.
    let sigterm = base.join("sigterm.sh");
    std::fs::write(&sigterm, "#!/bin/sh\nkill -TERM $$\n").expect("write sigterm.sh");
    std::fs::set_permissions(&sigterm, std::fs::Permissions::from_mode(0o755))
        .expect("chmod sigterm.sh");
    let out_sig = Command::new(&bin)
        .args(["mcp", "serve", "--profile"])
        .arg(&prof)
        .arg("--hosted-plane")
        .arg(&sigterm)
        .output()
        .expect("run mcp serve sigterm");
    assert_eq!(
        out_sig.status.code(),
        Some(143),
        "child SIGTERM must map to 143, stderr={:?}",
        String::from_utf8_lossy(&out_sig.stderr)
    );

    // 4. Valid D.2 exit codes (0, 2, 14, 94) pass through unchanged.
    for expected_code in [0i32, 2, 14, 94] {
        let script = base.join(format!("exit_{expected_code}.sh"));
        std::fs::write(&script, format!("#!/bin/sh\nexit {expected_code}\n"))
            .expect("write exit script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("chmod exit script");
        let out_pass = Command::new(&bin)
            .args(["mcp", "serve", "--profile"])
            .arg(&prof)
            .arg("--hosted-plane")
            .arg(&script)
            .output()
            .expect("run mcp serve pass-through");
        assert_eq!(
            out_pass.status.code(),
            Some(expected_code),
            "valid D.2 child exit {expected_code} must pass through unchanged, stderr={:?}",
            String::from_utf8_lossy(&out_pass.stderr)
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

/// `ls` writes entry names through `visible()` ONLY when stdout goes
/// directly to a terminal; in a pipe, file redirection, `$(...)`, or non-TTY stdout, names
/// go out raw so `cat $(ls)` finds files whose names contain U+200D (emoji joiner).
#[test]
fn fos_3a9uy_ls_raw_in_pipe_file_cmdsubst_and_escaped_on_terminal() {
    use fos_sh::ext4_volume::Ext4Volume;
    use std::process::{Command, Stdio};

    let base = std::env::temp_dir().join(format!("fos-l53-p4-ls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir ls base");
    let img = base.join("ls_pipe.ext4");

    let zwj_name = "a\u{200d}b.txt";
    let esc_name = "x\x1b[31m\r\u{202e}z.txt";
    {
        let mut vol = Ext4Volume::create_file(&img, 64, "lspipe").expect("create img");
        vol.mkdir("/d").expect("mkdir /d");
        vol.write_file(&format!("/d/{zwj_name}"), b"joined-ok")
            .expect("write zwj file");
        vol.mkdir("/e").expect("mkdir /e");
        vol.write_file(&format!("/e/{esc_name}"), b"esc-ok")
            .expect("write esc file");
    }

    {
        let mut sh = ShellState::with_ext4_root(img.clone()).expect("mount img");
        sh.set_stdout_is_terminal(true);

        // Terminal stdout: names are passed through `visible()`.
        let tty_short = sh.eval_script("ls /d").expect("tty ls /d");
        assert_eq!(tty_short.exit_code, 0);
        assert_eq!(tty_short.stdout, "a\\u{200d}b.txt\n");

        let tty_long = sh.eval_script("ls -l /d").expect("tty ls -l /d");
        assert_eq!(tty_long.exit_code, 0);
        assert!(
            tty_long.stdout.contains(r"a\u{200d}b.txt") && !tty_long.stdout.contains('\u{200d}'),
            "tty ls -l must escape: {:?}",
            tty_long.stdout
        );

        let tty_esc = sh.eval_script("ls /e").expect("tty ls /e");
        assert_eq!(tty_esc.exit_code, 0);
        assert_eq!(tty_esc.stdout, "x\\u{1b}[31m\\u{d}\\u{202e}z.txt\n");

        // Pipe: names go out RAW even when the shell's own stdout is a terminal.
        let piped = sh.eval_script("ls /d | cat").expect("piped ls");
        assert_eq!(piped.exit_code, 0, "err={:?}", piped.stderr);
        assert_eq!(piped.stdout, format!("{zwj_name}\n"));

        // A command AFTER a pipeline sees stdout_captured restored to false and escapes again.
        let after_pipe = sh
            .eval_script("ls /d | cat; ls /d")
            .expect("ls after pipeline");
        assert_eq!(after_pipe.exit_code, 0, "err={:?}", after_pipe.stderr);
        assert_eq!(
            after_pipe.stdout,
            format!("{zwj_name}\na\\u{{200d}}b.txt\n")
        );

        // File redirection: names go out RAW, and the next command restores terminal escaping.
        let redir = sh
            .eval_script("ls /d > /out.txt && cat /out.txt")
            .expect("redir ls");
        assert_eq!(redir.exit_code, 0, "err={:?}", redir.stderr);
        assert_eq!(redir.stdout, format!("{zwj_name}\n"));

        let after_redir = sh
            .eval_script("ls /d > /out.txt; ls /d")
            .expect("ls after file redirection");
        assert_eq!(after_redir.exit_code, 0, "err={:?}", after_redir.stderr);
        assert_eq!(after_redir.stdout, "a\\u{200d}b.txt\n");

        // Command substitution `cat $(ls)` finds the U+200D file directly!
        let subst = sh
            .eval_script("cd /d && cat $(ls)")
            .expect("cmdsubst cat $(ls)");
        assert_eq!(subst.exit_code, 0, "err={:?}", subst.stderr);
        assert_eq!(subst.stdout, "joined-ok");

        // Shell function inside a pipe or `$(...)` inherits captured stdout too.
        let fn_subst = sh
            .eval_script("f() { ls /d; }; cd /d && cat $(f)")
            .expect("fn cmdsubst");
        assert_eq!(fn_subst.exit_code, 0, "err={:?}", fn_subst.stderr);
        assert_eq!(fn_subst.stdout, "joined-ok");

        // Errors on stderr remain filtered through `visible()`.
        let err_res = sh
            .eval_script(&format!("ls '/missing_{zwj_name}'"))
            .expect("ls err");
        assert_eq!(err_res.exit_code, 1);
        assert!(
            err_res.stderr.contains(r"\u{200d}") && !err_res.stderr.contains('\u{200d}'),
            "stderr error must stay escaped: {:?}",
            err_res.stderr
        );

        // Non-terminal stdout: plain `ls` emits raw names.
        sh.set_stdout_is_terminal(false);
        let non_tty = sh.eval_script("ls /d").expect("non-tty ls");
        assert_eq!(non_tty.exit_code, 0);
        assert_eq!(non_tty.stdout, format!("{zwj_name}\n"));
    }

    // Real `fos-sh` binary: piped stdout is RAW, PTY stdout is `visible()`-escaped.
    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-sh").to_string());
    let piped_bin = Command::new(&bin)
        .arg("--root-image")
        .arg(&img)
        .args(["-c", "ls /d"])
        .output()
        .expect("spawn fos-sh piped ls");
    assert_eq!(piped_bin.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&piped_bin.stdout),
        format!("{zwj_name}\n"),
        "piped fos-sh stdout must emit raw U+200D name"
    );

    const PTY_CAPTURE: &str = r#"
import os, pty, sys
out_path, program = sys.argv[1], sys.argv[2:]
child, terminal = pty.fork()
if child == 0:
    os.execv(program[0], program)
buf = bytearray()
try:
    while more := os.read(terminal, 4096):
        buf.extend(more)
except OSError:
    pass
_, st = os.waitpid(child, 0)
with open(out_path, "wb") as f:
    f.write(bytes(buf))
code = os.waitstatus_to_exitcode(st)
sys.exit(code if code >= 0 else 128 + (-code))
"#;
    let pty_out_path = base.join("pty_ls.txt");
    let pty_st = Command::new("python3")
        .args(["-IB", "-c", PTY_CAPTURE])
        .arg(&pty_out_path)
        .arg(&bin)
        .arg("--root-image")
        .arg(&img)
        .args(["-c", "ls /d"])
        .stdin(Stdio::null())
        .status()
        .expect("run pty ls");
    assert_eq!(pty_st.code(), Some(0));
    let pty_txt = std::fs::read_to_string(&pty_out_path).expect("read pty ls");
    assert!(
        pty_txt.contains(r"a\u{200d}b.txt") && !pty_txt.contains('\u{200d}'),
        "PTY fos-sh stdout must escape U+200D: {pty_txt:?}"
    );

    let _ = std::fs::remove_dir_all(&base);
}

/// Malformed replies exit `14` (`MALFORMED_REPLY`) for:
/// - `approval.status` mismatched/missing `operation_id`, missing/non-object `effect.details`,
///   missing/negative `spent.witness_seq`, invalid `spent.outcome` (while `effect: null` in an
///   old log stays exit `0`);
/// - `text_of` rejecting epistemic objects whose `state` is not `"Known"` (including in
///   `fos approval vote`, refusing exit `14` before prompting);
/// - negative counters in `plane.doctor`, `approval.list`, and `approval.status`.
#[test]
fn fos_3a9uy_malformed_approval_text_of_and_negative_counters() {
    use fos_sh::plane_client::JsonVal;
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};

    let mode = Arc::new(Mutex::new(String::from("ok_null_effect")));
    let mode_bg = Arc::clone(&mode);
    let agents = MockPlaneServer::start("l53-p5", move |id, method, _req| {
        let m = mode_bg.lock().unwrap().clone();
        let data = match (method, m.as_str()) {
            ("approval.status", "ok_null_effect") => JsonVal::obj(vec![
                ("operation_id", JsonVal::s("op-1")),
                ("admitted_count", JsonVal::Int(1)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(true)),
                ("effect", JsonVal::Null),
                ("spent", JsonVal::Null),
            ]),
            ("approval.status", "wrong_op_id") => JsonVal::obj(vec![
                ("operation_id", JsonVal::s("op-other")),
                ("admitted_count", JsonVal::Int(1)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(true)),
                ("effect", JsonVal::Null),
                ("spent", JsonVal::Null),
            ]),
            ("approval.status", "missing_effect_details") => JsonVal::obj(vec![
                ("operation_id", JsonVal::s("op-1")),
                ("admitted_count", JsonVal::Int(1)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(true)),
                (
                    "effect",
                    JsonVal::obj(vec![
                        ("method", JsonVal::s("service.stop")),
                        ("target", JsonVal::s("api")),
                    ]),
                ),
                ("spent", JsonVal::Null),
            ]),
            ("approval.status", "missing_spent_seq") => JsonVal::obj(vec![
                ("operation_id", JsonVal::s("op-1")),
                ("admitted_count", JsonVal::Int(1)),
                ("consumed", JsonVal::Bool(true)),
                ("ready_for_execution", JsonVal::Bool(false)),
                ("effect", JsonVal::Null),
                (
                    "spent",
                    JsonVal::obj(vec![
                        ("op_id", JsonVal::s("op-use")),
                        ("principal", JsonVal::s("ann")),
                        ("method", JsonVal::s("service.stop")),
                        ("target", JsonVal::s("api")),
                        ("outcome", JsonVal::s("COMMITTED")),
                    ]),
                ),
            ]),
            ("approval.status", "bad_spent_outcome") => JsonVal::obj(vec![
                ("operation_id", JsonVal::s("op-1")),
                ("admitted_count", JsonVal::Int(1)),
                ("consumed", JsonVal::Bool(true)),
                ("ready_for_execution", JsonVal::Bool(false)),
                ("effect", JsonVal::Null),
                (
                    "spent",
                    JsonVal::obj(vec![
                        ("op_id", JsonVal::s("op-use")),
                        ("principal", JsonVal::s("ann")),
                        ("method", JsonVal::s("service.stop")),
                        ("target", JsonVal::s("api")),
                        ("witness_seq", JsonVal::Int(5)),
                        ("outcome", JsonVal::s("MAYBE")),
                    ]),
                ),
            ]),
            ("approval.status", "neg_admitted") => JsonVal::obj(vec![
                ("operation_id", JsonVal::s("op-1")),
                ("admitted_count", JsonVal::Int(-1)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(false)),
                ("effect", JsonVal::Null),
                ("spent", JsonVal::Null),
            ]),
            ("approval.list", "neg_list_counter") => JsonVal::obj(vec![
                ("waiting_for_decision", JsonVal::Int(-1)),
                ("ready_to_use", JsonVal::Int(0)),
                ("total", JsonVal::Int(0)),
                ("others_count", JsonVal::Int(0)),
                ("truncated", JsonVal::Bool(false)),
                ("entries", JsonVal::Arr(vec![])),
            ]),
            ("plane.doctor", "neg_doctor_counter") => JsonVal::obj(vec![
                ("overall_status", JsonVal::s("passed")),
                ("services_ready", JsonVal::Int(-1)),
                ("services_total", JsonVal::Int(1)),
                ("observed_writes", JsonVal::Int(0)),
                ("tree_unchanged", JsonVal::Bool(true)),
                ("findings", JsonVal::Arr(vec![])),
                ("logs", logs_in_order()),
            ]),
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(id, data)
    });
    let people = agents.beside("oper.sock", move |id, method, _req| {
        if method == "session.end" {
            return mock_ok_envelope(id, JsonVal::obj(vec![("ended", JsonVal::Bool(true))]));
        }
        // `compensation_summary` with `state: "Unknown"` must be refused by `text_of` (exit 14).
        mock_ok_envelope(
            id,
            JsonVal::obj(vec![
                ("operation_id", JsonVal::s("op-unknown-text")),
                ("admitted_count", JsonVal::Int(0)),
                ("consumed", JsonVal::Bool(false)),
                ("ready_for_execution", JsonVal::Bool(false)),
                ("proposer_id", JsonVal::s("alice")),
                ("effect", JsonVal::Null),
                (
                    "compensation_summary",
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("Unknown")),
                        (
                            "value",
                            JsonVal::obj(vec![("untrusted", JsonVal::s("spoofed undo"))]),
                        ),
                    ]),
                ),
                ("effect_identity", JsonVal::s("fos-effect-v1:1")),
                ("canonical_digest", JsonVal::s("digest-1")),
                ("presence_nonce", JsonVal::s("nonce-1")),
                ("expires_at_ms", JsonVal::s("4000000000000")),
                ("spent", JsonVal::Null),
            ]),
        )
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(agents.sock.clone());

    // Old-log request with `effect: null` stays allowed (exit 0).
    let ok_old = sh.eval_script("fos approval status op-1").expect("old log");
    assert_eq!(ok_old.exit_code, 0, "err={:?}", ok_old.stderr);
    assert!(
        ok_old.stdout.contains("method=- target=-"),
        "{:?}",
        ok_old.stdout
    );

    for (case_mode, cmd, field_hint) in [
        ("wrong_op_id", "fos approval status op-1", "operation_id"),
        (
            "missing_effect_details",
            "fos approval status op-1",
            "effect.details",
        ),
        (
            "missing_spent_seq",
            "fos approval status op-1",
            "spent.witness_seq",
        ),
        (
            "bad_spent_outcome",
            "fos approval status op-1",
            "spent.outcome",
        ),
        ("neg_admitted", "fos approval status op-1", "admitted_count"),
        (
            "neg_list_counter",
            "fos approval list",
            "waiting_for_decision",
        ),
        ("neg_doctor_counter", "fos doctor", "services_ready"),
    ] {
        *mode.lock().unwrap() = case_mode.to_string();
        let res = sh.eval_script(cmd).expect("eval malformed case");
        assert_eq!(
            (res.exit_code, res.stdout.as_str()),
            (14, ""),
            "{case_mode} (`{cmd}`) must exit 14: stderr={:?}",
            res.stderr
        );
        assert!(
            res.stderr.contains("MALFORMED_REPLY") && res.stderr.contains(field_hint),
            "{case_mode}: expected MALFORMED_REPLY naming `{field_hint}`, got {:?}",
            res.stderr
        );
    }

    // `text_of` non-`Known` epistemic state in `fos approval vote` and `fos approval status --full`
    // refuses with exit 14 BEFORE prompting anyone.
    const PTY_RUN: &str = r#"
import os, pty, sys
said, program = sys.argv[1], sys.argv[2:]
def become_it():
    fd = os.open(said, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(fd, 1)
    os.dup2(fd, 2)
    os.execv(program[0], program)
child, terminal = pty.fork()
if child == 0:
    become_it()
try:
    while os.read(terminal, 4096):
        pass
except OSError:
    pass
_, st = os.waitpid(child, 0)
code = os.waitstatus_to_exitcode(st)
sys.exit(code if code >= 0 else 128 + (-code))
"#;
    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-sh").to_string());
    let said_path = agents.dir.join("p5_said");
    for cmd in [
        "fos approval vote op-unknown-text --reviewer bob",
        "fos approval status op-unknown-text --full",
    ] {
        let st = Command::new("python3")
            .args(["-IB", "-c", PTY_RUN])
            .arg(&said_path)
            .arg(&bin)
            .arg("--nerve-sock")
            .arg(&agents.sock)
            .args(["-c", cmd])
            .env_remove("FOS_NERVE_SOCK")
            .stdin(Stdio::null())
            .status()
            .expect("run pty malformed text_of");
        let said = std::fs::read_to_string(&said_path).expect("read p5 said");
        assert_eq!(
            st.code(),
            Some(14),
            "`{cmd}` with Unknown compensation_summary must exit 14: {said:?}"
        );
        assert!(
            said.contains("MALFORMED_REPLY") && said.contains("compensation_summary"),
            "`{cmd}` must name compensation_summary: {said:?}"
        );
    }
    drop(people);
    drop(agents);
}

/// `fos situation` must show a real `atlas_cut_digest` whole (never silently cutting at 16
/// bytes), escape control characters without splitting `\u{...}` escapes, and mark overlong
/// digests with `...[truncated]` (`fos-zckc7.5`).
#[test]
fn fos_zckc7_5_situation_shows_whole_atlas_cut_and_marks_overlong_cut() {
    use fos_sh::plane_client::JsonVal;
    use std::sync::{Arc, Mutex};

    let real_digest = format!("blake3:{}", "0123456789abcdef".repeat(4));
    let ctrl_across_16 = "blake3:12345\u{1b}[2Krest".to_string();
    let overlong_digest = format!("blake3:{}END_OF_CUT", "a".repeat(200));

    let current_cut: Arc<Mutex<Option<JsonVal>>> =
        Arc::new(Mutex::new(Some(JsonVal::s(&real_digest))));
    let cut_bg = Arc::clone(&current_cut);

    let server = MockPlaneServer::start("sit-cut", move |req_id, method, _| {
        let payload = match method {
            "service.list" => JsonVal::obj(vec![("services", JsonVal::Arr(vec![]))]),
            "workspace.situation" => {
                let mut fields = vec![
                    ("witness_head_seq", JsonVal::Int(5)),
                    ("active_leases", JsonVal::Arr(vec![])),
                    ("branches", JsonVal::Arr(vec![])),
                    ("registered_agents", JsonVal::Int(1)),
                    (
                        "root_budget",
                        JsonVal::obj(vec![
                            ("total_grant", JsonVal::Int(100)),
                            ("spent", JsonVal::Int(0)),
                            ("available", JsonVal::Int(100)),
                        ]),
                    ),
                ];
                if let Some(val) = cut_bg.lock().unwrap().clone() {
                    fields.push(("atlas_cut_digest", val));
                }
                JsonVal::obj(fields)
            }
            "crash.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(0)),
                ("harvested_count", JsonVal::Int(0)),
                ("crashes", JsonVal::Arr(vec![])),
            ]),
            "plane.doctor" => JsonVal::obj(vec![
                ("overall_status", JsonVal::s("passed")),
                ("services_ready", JsonVal::Int(0)),
                ("services_total", JsonVal::Int(0)),
                ("observed_reads", JsonVal::Int(0)),
                ("observed_writes", JsonVal::Int(0)),
                ("tree_unchanged", JsonVal::Bool(true)),
                ("logs", logs_in_order()),
                ("findings", JsonVal::Arr(vec![])),
            ]),
            "plane.confinement" => JsonVal::obj(vec![
                ("os", JsonVal::s("linux")),
                ("achieved_level", JsonVal::s("COOPERATIVE_GATE")),
                ("broker_active", JsonVal::Bool(true)),
                ("kernel_fencing", JsonVal::Bool(false)),
            ]),
            "exposure.status" => JsonVal::obj(vec![
                ("available", JsonVal::Int(100)),
                ("spent", JsonVal::Int(0)),
                ("unsettled_exposure_total", JsonVal::Int(0)),
            ]),
            "capsule.assemble" => JsonVal::obj(vec![
                ("witness_seq", JsonVal::Int(5)),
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
            _ => JsonVal::obj(vec![]),
        };
        mock_ok_envelope(req_id, payload)
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    // 1. Real 71-byte BLAKE3 digest is shown whole (never silently truncated to 16 bytes).
    let whole = sh.eval_script("fos situation").expect("whole digest");
    assert_eq!(whole.exit_code, 0, "stderr={:?}", whole.stderr);
    assert!(
        whole.stdout.contains(&format!("atlas_cut={real_digest}\n")),
        "real 71-byte atlas_cut_digest must appear whole: {:?}",
        whole.stdout
    );

    // 2. Control char straddling byte 16 stays an intact escape, never sliced mid-escape.
    *current_cut.lock().unwrap() = Some(JsonVal::s(&ctrl_across_16));
    let ctrl = sh.eval_script("fos situation").expect("ctrl digest");
    assert_eq!(ctrl.exit_code, 0, "stderr={:?}", ctrl.stderr);
    assert!(
        ctrl.stdout
            .contains("atlas_cut=blake3:12345\\u{1b}[2Krest\n")
            && !ctrl.stdout.contains('\x1b'),
        "control char across byte 16 must stay escaped and intact: {:?}",
        ctrl.stdout
    );

    // 3. Overlong digest (>160 bytes) is cut with the visible truncation mark.
    *current_cut.lock().unwrap() = Some(JsonVal::s(&overlong_digest));
    let long = sh.eval_script("fos situation").expect("overlong digest");
    assert_eq!(long.exit_code, 0, "stderr={:?}", long.stderr);
    assert!(
        long.stdout.contains("...[truncated]\n") && !long.stdout.contains("END_OF_CUT"),
        "overlong atlas_cut_digest must end with ...[truncated]: {:?}",
        long.stdout
    );

    // 4. Control char straddling the 160-byte cap (157 ASCII + 6-byte `\u{1b}` = 163 > 160)
    //    must stop before `\u{1b}` instead of slicing mid-escape.
    let prefix157 = format!("{}X", "a".repeat(156));
    *current_cut.lock().unwrap() = Some(JsonVal::s(&format!("{prefix157}\u{1b}Z")));
    let edge = sh.eval_script("fos situation").expect("ctrl across 160");
    assert_eq!(edge.exit_code, 0, "stderr={:?}", edge.stderr);
    assert!(
        edge.stdout
            .contains(&format!("atlas_cut={prefix157}...[truncated]\n"))
            && !edge.stdout.contains('\x1b'),
        "control char across byte 160 must not split escape: {:?}",
        edge.stdout
    );

    // 5. The digest is a required field. Without it, or with `null`, the report is an incomplete
    //    one (exit 10) that names the field, and it says `atlas_cut=unknown`.
    for (tag, val) in [("null", Some(JsonVal::Null)), ("missing", None)] {
        *current_cut.lock().unwrap() = val;
        let unk = sh.eval_script("fos situation").expect("unknown cut");
        assert_eq!(unk.exit_code, 10, "{tag}: stderr={:?}", unk.stderr);
        assert!(
            unk.stderr.contains("PARTIAL_SITUATION") && unk.stderr.contains("`atlas_cut_digest`"),
            "{tag}: {:?}",
            unk.stderr
        );
        assert!(
            unk.stdout.contains(
                " workspace_state=unknown witness_head_seq=5 active_leases=0 active_forks=0 budget=100/100 atlas_cut=unknown\n"
            ),
            "{tag}: {:?}",
            unk.stdout
        );
    }
}

/// `fos doctor` must refuse wrong-typed `observed_reads` with exit 14 (`MALFORMED_REPLY`)
/// instead of printing `reads=withheld`, while valid integers and omitted `observed_reads`
/// keep working (`fos-zckc7.5`).
#[test]
fn fos_zckc7_5_doctor_rejects_wrong_type_observed_reads_with_exit_14() {
    use fos_sh::plane_client::JsonVal;
    use std::sync::{Arc, Mutex};

    let reads_val: Arc<Mutex<Option<JsonVal>>> = Arc::new(Mutex::new(Some(JsonVal::s("bad"))));
    let reads_bg = Arc::clone(&reads_val);

    let server = MockPlaneServer::start("doc-reads-type", move |req_id, method, _| {
        assert_eq!(method, "plane.doctor");
        let mut fields = vec![
            ("overall_status", JsonVal::s("passed")),
            ("services_ready", JsonVal::Int(1)),
            ("services_total", JsonVal::Int(1)),
            ("observed_writes", JsonVal::Int(0)),
            ("tree_unchanged", JsonVal::Bool(true)),
            ("findings", JsonVal::Arr(vec![])),
            ("logs", logs_in_order()),
        ];
        if let Some(v) = reads_bg.lock().unwrap().clone() {
            fields.push(("observed_reads", v));
        }
        mock_ok_envelope(req_id, JsonVal::obj(fields))
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(server.sock.clone());

    for (label, bad) in [
        ("string", JsonVal::s("bad")),
        ("bool", JsonVal::Bool(true)),
        ("negative", JsonVal::Int(-1)),
    ] {
        *reads_val.lock().unwrap() = Some(bad);
        let res = sh.eval_script("fos doctor").expect("bad observed_reads");
        assert_eq!(
            (res.exit_code, res.stdout.as_str()),
            (14, ""),
            "{label}: expected exit 14 with empty stdout, stderr={:?}",
            res.stderr
        );
        assert!(
            res.stderr.contains("MALFORMED_REPLY") && res.stderr.contains("observed_reads"),
            "{label}: expected MALFORMED_REPLY naming observed_reads, got {:?}",
            res.stderr
        );
    }

    // Positive controls: integer prints the real count; omitted prints `reads=withheld`.
    *reads_val.lock().unwrap() = Some(JsonVal::Int(7));
    let ok_int = sh.eval_script("fos doctor").expect("int observed_reads");
    assert_eq!(ok_int.exit_code, 0, "stderr={:?}", ok_int.stderr);
    assert!(
        ok_int.stdout.contains("reads=7 writes=0"),
        "out={:?}",
        ok_int.stdout
    );

    *reads_val.lock().unwrap() = None;
    let ok_none = sh
        .eval_script("fos doctor")
        .expect("omitted observed_reads");
    assert_eq!(ok_none.exit_code, 0, "stderr={:?}", ok_none.stderr);
    assert!(
        ok_none.stdout.contains("reads=withheld writes=0"),
        "out={:?}",
        ok_none.stdout
    );

    *reads_val.lock().unwrap() = Some(JsonVal::Null);
    let ok_null = sh.eval_script("fos doctor").expect("null observed_reads");
    assert_eq!(ok_null.exit_code, 0, "stderr={:?}", ok_null.stderr);
    assert!(
        ok_null.stdout.contains("reads=withheld writes=0"),
        "out={:?}",
        ok_null.stdout
    );
}

/// End-to-end live-plane doctor and situation verification (`fos-3yqs`, `fos-bmkt`):
/// - Healthy profiles (fresh, one stopped service, busy healthy) all pass with
///   `fos doctor` exiting 0 (`issues=0`) and `fos situation` reporting `degraded.count == 0`.
/// - Three damage tables (vault/identity/depot journals/online log faults, published Depot
///   roots, and Atlas/projection integrity), each row starting from a passing profile,
///   asserting `(damage, check_id, status, fos doctor exit_code)`.
#[test]
fn fos_3yqs_fos_bmkt_doctor_tables_and_healthy_profiles() {
    use fos_sh::plane_client::{JsonVal, PlaneClient, parse_json};
    use std::io::{BufRead, BufReader, Write};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    struct PlaneGuard {
        child: Option<Child>,
        dir: Option<PathBuf>,
    }
    impl PlaneGuard {
        fn stop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
    impl Drop for PlaneGuard {
        fn drop(&mut self) {
            self.stop();
            if let Some(dir) = self.dir.take() {
                let _ = std::fs::remove_dir_all(&dir);
            }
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
    static NEXT_CASE: AtomicU64 = AtomicU64::new(1);
    const VAULT_PASS: &str = "doc-live-vault-passphrase-v1";

    let spawn_serve =
        |profile: &Path, workspace: &Path, pass: Option<&str>| -> (Child, PathBuf, PathBuf) {
            let mut cmd = Command::new(&plane_bin);
            cmd.args(["workspace-serve", "--profile"])
                .arg(profile)
                .arg("--workspace")
                .arg(workspace)
                .args(["--timeout-secs", "120"])
                .env_remove("FOS_VAULT_PASSPHRASE")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if pass.is_some() {
                cmd.args(["--vault-passphrase-file", "/dev/stdin"])
                    .stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }
            let mut child = cmd.spawn().expect("spawn workspace-serve");
            if let Some(pw) = pass {
                let mut stdin = child.stdin.take().expect("stdin pipe");
                writeln!(stdin, "{pw}").expect("write vault passphrase");
                drop(stdin);
            }
            let stdout = child.stdout.take().expect("stdout pipe");
            let mut ready_line = String::new();
            BufReader::new(stdout)
                .read_line(&mut ready_line)
                .expect("read ready line");
            let ready = parse_json(ready_line.trim())
                .unwrap_or_else(|e| panic!("parse ready line `{ready_line}`: {e}"));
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
            (child, nerve_sock, operator_sock)
        };

    let init_case =
        |tag: &str, pass: Option<&str>| -> (PlaneGuard, PathBuf, PathBuf, PathBuf, PathBuf) {
            let n = NEXT_CASE.fetch_add(1, Ordering::Relaxed);
            let root = PathBuf::from(format!("/tmp/fos-doc-sh-{}-{n}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let profile = root.join("p");
            let workspace = root.join("w");
            std::fs::create_dir_all(&profile).expect("mkdir profile");
            std::fs::create_dir_all(workspace.join("src")).expect("mkdir workspace/src");
            std::fs::write(workspace.join("src/a.txt"), "hello\n").expect("seed file");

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
            let (child, nerve_sock, operator_sock) = spawn_serve(&profile, &workspace, pass);
            let guard = PlaneGuard {
                child: Some(child),
                dir: Some(root),
            };
            (guard, profile, workspace, nerve_sock, operator_sock)
        };

    let vote_seq = AtomicU64::new(1);
    let approve_cmd =
        |sh: &mut ShellState, operator_sock: &Path, work_dir: &Path, plain_cmd: &str| -> String {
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
                .unwrap_or_else(|| panic!("missing `1. ask:` for `{plain_cmd}`:\n{}", first.stderr))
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
            let get_str = |key: &str| -> String {
                data.get(key)
                    .and_then(JsonVal::as_str)
                    .unwrap_or_else(|| panic!("missing {key} in {data:?}"))
                    .to_string()
            };
            let ap_id = get_str("operation_id");
            let digest = get_str("canonical_digest");
            let undo = get_str("compensation_summary");
            let nonce = get_str("presence_nonce");
            let vote_args = JsonVal::obj(vec![
                ("operation_id", JsonVal::s(&ap_id)),
                ("signed_challenge_digest", JsonVal::s(&digest)),
                ("presented_compensation_summary", JsonVal::s(&undo)),
                ("presence_nonce", JsonVal::s(&nonce)),
                ("approved", JsonVal::Bool(true)),
            ])
            .to_json_string();
            let seq = vote_seq.fetch_add(1, Ordering::Relaxed);
            let out_file = work_dir.join(format!("vote-{seq}.json"));
            let py = r#"
import fcntl, json, os, pty, secrets, socket, sys, termios, time
sock_path, out_path, op_id, args_raw = sys.argv[1:5]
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
    "request_id": f"doc-reg-{op_id}",
    "surface": "fos",
    "principal": "human-reviewer",
    "tool_participating": True,
    "op_id": f"doc-reg-{op_id}",
    "method": "session.register",
    "session": sec,
    "args": {},
})
if not reg.get("ok"):
    with open(out_path, "w") as f:
        json.dump(reg, f)
    os._exit(0)
rep = rpc({
    "request_id": f"doc-vote-{op_id}",
    "surface": "fos",
    "principal": "human-reviewer",
    "tool_participating": True,
    "op_id": op_id,
    "method": "approval.vote",
    "session": sec,
    "args": json.loads(args_raw),
})
rpc({
    "request_id": f"doc-end-{op_id}",
    "surface": "fos",
    "principal": "human-reviewer",
    "tool_participating": True,
    "op_id": f"doc-end-{op_id}",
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
                .args(["-IB", "-c", py])
                .arg(operator_sock)
                .arg(&out_file)
                .arg(format!("doc-vote-{seq}"))
                .arg(&vote_args)
                .status()
                .expect("spawn detached operator vote");
            assert!(st.success(), "detached operator vote failed: {st}");
            let deadline = Instant::now() + Duration::from_secs(15);
            while !out_file.exists() {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for vote reply"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            let raw = std::fs::read_to_string(&out_file).expect("read vote reply");
            let _ = std::fs::remove_file(&out_file);
            let parsed = parse_json(raw.trim()).expect("parse vote reply");
            assert_eq!(
                parsed.get("ok").and_then(JsonVal::as_bool),
                Some(true),
                "operator vote failed: {raw}"
            );
            ap_id
        };

    let assert_healthy = |sh: &mut ShellState, label: &str| {
        let doc_txt = sh.eval_script("fos doctor").expect("fos doctor");
        assert_eq!(
            doc_txt.exit_code, 0,
            "{label}: fos doctor must exit 0: out={:?} err={:?}",
            doc_txt.stdout, doc_txt.stderr
        );
        assert!(
            doc_txt.stderr.is_empty(),
            "{label}: unexpected stderr: {:?}",
            doc_txt.stderr
        );
        assert!(
            doc_txt.stdout.contains("doctor status=passed")
                && doc_txt.stdout.contains("issues=0")
                && !doc_txt.stdout.contains("finding check="),
            "{label}: healthy doctor must show passed with issues=0:\n{}",
            doc_txt.stdout
        );
        let doc_js = sh
            .eval_script("fos doctor --json")
            .expect("fos doctor --json");
        assert_eq!(doc_js.exit_code, 0, "{label}: err={:?}", doc_js.stderr);
        let doc_env = parse_json(doc_js.stdout.trim()).expect("parse doctor json");
        let doc_data = doc_env.get("data").expect("doctor data");
        assert_eq!(
            doc_data.get("overall_status").and_then(JsonVal::as_str),
            Some("passed"),
            "{label}: {doc_data:?}"
        );
        assert_eq!(
            doc_data.get("observed_writes").and_then(JsonVal::as_i64),
            Some(0),
            "{label}"
        );
        assert_eq!(
            doc_data.get("tree_unchanged").and_then(JsonVal::as_bool),
            Some(true),
            "{label}"
        );

        let sit_js = sh
            .eval_script("fos situation --json")
            .expect("fos situation --json");
        assert_eq!(
            sit_js.exit_code, 0,
            "{label}: healthy fos situation must exit 0: out={:?} err={:?}",
            sit_js.stdout, sit_js.stderr
        );
        let sit_env = parse_json(sit_js.stdout.trim()).expect("parse situation json");
        let degraded = sit_env
            .get("data")
            .and_then(|d| d.get("degraded"))
            .expect("degraded section");
        assert_eq!(
            degraded.get("state").and_then(JsonVal::as_str),
            Some("known"),
            "{label}: {degraded:?}"
        );
        assert_eq!(
            degraded.get("count").and_then(JsonVal::as_i64),
            Some(0),
            "{label}: healthy profile must have degraded.count == 0: {degraded:?}"
        );
        assert_eq!(
            degraded
                .get("services")
                .and_then(JsonVal::as_array)
                .map(<[JsonVal]>::len),
            Some(0),
            "{label}: healthy profile must have 0 degraded services: {degraded:?}"
        );
        assert_eq!(
            degraded
                .get("doctor")
                .and_then(|d| d.get("issues_count"))
                .and_then(JsonVal::as_i64),
            Some(0),
            "{label}: healthy profile must have 0 doctor issues: {degraded:?}"
        );
    };

    let check_status_of = |doc_json: &JsonVal, check_id: &str| -> String {
        doc_json
            .get("data")
            .and_then(|d| d.get("findings"))
            .and_then(JsonVal::as_array)
            .expect("findings array")
            .iter()
            .find(|f| f.get("check_id").and_then(JsonVal::as_str) == Some(check_id))
            .unwrap_or_else(|| panic!("missing check `{check_id}` in {doc_json:?}"))
            .get("status")
            .and_then(JsonVal::as_str)
            .expect("status str")
            .to_string()
    };

    // ------------------------------------------------------------------
    // 1. Healthy profiles: fresh, one stopped service, and busy healthy.
    // ------------------------------------------------------------------
    {
        let (_guard, _profile, workspace, nerve_sock, operator_sock) =
            init_case("healthy", Some(VAULT_PASS));
        let mut sh = ShellState::new();
        sh.set_nerve_socket(nerve_sock.clone());

        // (a) Fresh profile passes with 0 issues (`service_process_liveness` = did-not-run/info).
        assert_healthy(&mut sh, "fresh-profile");
        let fresh_js = parse_json(
            sh.eval_script("fos doctor --json")
                .expect("fresh json")
                .stdout
                .trim(),
        )
        .unwrap();
        assert_eq!(
            check_status_of(&fresh_js, "service_process_liveness"),
            "did-not-run"
        );
        assert_eq!(
            check_status_of(&fresh_js, "depot_object_integrity"),
            "did-not-run"
        );

        // (b) One stopped service passes with 0 issues and is NOT degraded in `fos situation`.
        let st = sh
            .eval_script("fos service start helper --json")
            .expect("start helper");
        assert_eq!(st.exit_code, 0, "start helper err={:?}", st.stderr);
        let stopped = sh
            .eval_script("fos service stop helper")
            .expect("stop helper");
        assert_eq!(stopped.exit_code, 0, "stop helper err={:?}", stopped.stderr);
        assert_healthy(&mut sh, "stopped-service-profile");
        let stop_js = parse_json(
            sh.eval_script("fos doctor --json")
                .expect("stopped json")
                .stdout
                .trim(),
        )
        .unwrap();
        assert_eq!(
            check_status_of(&stop_js, "service_process_liveness"),
            "did-not-run"
        );

        // (c) Busy healthy profile: running service + published Depot root + vault secret + edit.
        let s_alpha = sh
            .eval_script("fos service start alpha --json")
            .expect("start alpha");
        assert_eq!(s_alpha.exit_code, 0, "start alpha err={:?}", s_alpha.stderr);

        let mut pcli = PlaneClient::new(nerve_sock.clone());
        let pub_rep = pcli
            .call(
                "ann",
                "depot.publish",
                JsonVal::obj(vec![
                    ("root_name", JsonVal::s("busy-root")),
                    ("content", JsonVal::s("busy-depot-payload")),
                ]),
            )
            .expect("depot.publish");
        assert!(pub_rep.data.get("digest").is_some(), "{:?}", pub_rep.data);

        let unlock_base = format!("echo {VAULT_PASS} | fos secret unlock");
        let ap_unlock = approve_cmd(&mut sh, &operator_sock, &workspace, &unlock_base);
        let unlocked = sh
            .eval_script(&format!("{unlock_base} --require-approval {ap_unlock}"))
            .expect("secret unlock");
        assert_eq!(unlocked.exit_code, 0, "unlock err={:?}", unlocked.stderr);

        let add_base = "echo busy-secret-value | fos secret add busy-key";
        let ap_add = approve_cmd(&mut sh, &operator_sock, &workspace, add_base);
        let added = sh
            .eval_script(&format!("{add_base} --require-approval {ap_add}"))
            .expect("secret add");
        assert_eq!(added.exit_code, 0, "secret add err={:?}", added.stderr);

        assert_healthy(&mut sh, "busy-healthy-profile");
        let busy_js = parse_json(
            sh.eval_script("fos doctor --json")
                .expect("busy json")
                .stdout
                .trim(),
        )
        .unwrap();
        assert_eq!(
            check_status_of(&busy_js, "service_process_liveness"),
            "passed"
        );
        assert_eq!(
            check_status_of(&busy_js, "depot_object_integrity"),
            "passed"
        );
        assert_eq!(
            check_status_of(&busy_js, "vault_custody_integrity"),
            "passed"
        );
    }

    // Helper: seed a passing profile with vault secret + published Depot root, returning
    // the published object's path on disk.
    let seed_busy_passing =
        |tag: &str| -> (PlaneGuard, PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
            let (guard, profile, workspace, nerve_sock, operator_sock) =
                init_case(tag, Some(VAULT_PASS));
            let mut sh = ShellState::new();
            sh.set_nerve_socket(nerve_sock.clone());

            let mut pcli = PlaneClient::new(nerve_sock.clone());
            let pub_rep = pcli
                .call(
                    "ann",
                    "depot.publish",
                    JsonVal::obj(vec![
                        ("root_name", JsonVal::s("tbl-root")),
                        ("content", JsonVal::s("tbl-payload-v1")),
                    ]),
                )
                .expect("depot.publish");
            let domain = pub_rep
                .data
                .get("domain")
                .and_then(JsonVal::as_str)
                .expect("domain");
            let digest = pub_rep
                .data
                .get("digest")
                .and_then(JsonVal::as_str)
                .expect("digest");
            let hex = digest.strip_prefix("blake3:").expect("blake3 prefix");
            let obj_path = profile
                .join("depot/domains")
                .join(domain)
                .join("objects")
                .join(&hex[..2])
                .join(hex);

            let unlock_base = format!("echo {VAULT_PASS} | fos secret unlock");
            let ap_unlock = approve_cmd(&mut sh, &operator_sock, &workspace, &unlock_base);
            let r1 = sh
                .eval_script(&format!("{unlock_base} --require-approval {ap_unlock}"))
                .expect("unlock");
            assert_eq!(r1.exit_code, 0, "unlock err={:?}", r1.stderr);

            let add_base = "echo tbl-secret-v1 | fos secret add tbl-sec";
            let ap_add = approve_cmd(&mut sh, &operator_sock, &workspace, add_base);
            let r2 = sh
                .eval_script(&format!("{add_base} --require-approval {ap_add}"))
                .expect("add secret");
            assert_eq!(r2.exit_code, 0, "add secret err={:?}", r2.stderr);

            assert_healthy(&mut sh, &format!("{tag}-baseline"));
            (
                guard,
                profile,
                workspace,
                nerve_sock,
                operator_sock,
                obj_path,
            )
        };

    // ------------------------------------------------------------------
    // 2. Table: other stores and online store health (`fos-bmkt`).
    //    Each row starts from a passing profile and asserts
    //    `(damage, check_id, status, fos doctor exit_code)`.
    // ------------------------------------------------------------------
    enum StoreRow {
        CorruptSecretsWitness,
        DeleteSealedCustody,
        CorruptIdentityWitness,
        CorruptPinWal,
        CorruptRootsLog,
        ZonesNotWritable,
        UncopiedCutSecretsWitness,
        CopiedCutWitnessOk,
    }
    let store_table = [
        (
            "corrupt-sec-log",
            StoreRow::CorruptSecretsWitness,
            "vault_custody_integrity",
            "failed",
            13,
        ),
        (
            "del-sealed",
            StoreRow::DeleteSealedCustody,
            "vault_custody_integrity",
            "failed",
            13,
        ),
        (
            "corrupt-id-log",
            StoreRow::CorruptIdentityWitness,
            "identity_authority_integrity",
            "failed",
            13,
        ),
        (
            "corrupt-pin-wal",
            StoreRow::CorruptPinWal,
            "depot_object_integrity",
            "failed",
            13,
        ),
        (
            "corrupt-roots",
            StoreRow::CorruptRootsLog,
            "depot_object_integrity",
            "failed",
            13,
        ),
        (
            "zones-unsettled",
            StoreRow::ZonesNotWritable,
            "workspace_zones_integrity",
            "failed",
            13,
        ),
        (
            "uncopied-sec-cut",
            StoreRow::UncopiedCutSecretsWitness,
            "vault_custody_integrity",
            "failed",
            13,
        ),
        (
            "copied-wit-cut",
            StoreRow::CopiedCutWitnessOk,
            "witness_chain_integrity",
            "passed",
            0,
        ),
    ];

    for (tag, row, want_check, want_status, want_exit) in store_table {
        let (mut guard, profile, workspace, mut nerve_sock, _op_sock, _obj_path) =
            seed_busy_passing(tag);
        match row {
            StoreRow::CorruptSecretsWitness => {
                let p = profile.join("secrets-witness.log");
                let mut raw = std::fs::read(&p).unwrap();
                raw[10] ^= 0x01;
                std::fs::write(&p, raw).unwrap();
            }
            StoreRow::DeleteSealedCustody => {
                std::fs::remove_file(profile.join("secrets-custody.sealed")).unwrap();
            }
            StoreRow::CorruptIdentityWitness => {
                std::fs::write(profile.join("identity-witness.log"), b"corrupt-id\n").unwrap();
            }
            StoreRow::CorruptPinWal => {
                let p = profile.join("depot/pin_wal.log");
                let mut raw = std::fs::read(&p).unwrap();
                raw[0] = if raw[0] == b'a' { b'b' } else { b'a' };
                std::fs::write(&p, raw).unwrap();
            }
            StoreRow::CorruptRootsLog => {
                let p = profile.join("depot/roots.log");
                let mut raw = std::fs::read(&p).unwrap();
                raw[0] = if raw[0] == b'a' { b'b' } else { b'a' };
                std::fs::write(&p, raw).unwrap();
            }
            StoreRow::ZonesNotWritable => {
                guard.stop();
                let zones = workspace.join("zones");
                std::fs::create_dir_all(zones.join(".old-z1-100-1")).unwrap();
                std::fs::write(zones.join(".old-z1-100-1/v"), "a").unwrap();
                std::fs::create_dir_all(zones.join(".old-z1-200-2")).unwrap();
                std::fs::write(zones.join(".old-z1-200-2/v"), "b").unwrap();
                let (child, ns, _os) = spawn_serve(&profile, &workspace, Some(VAULT_PASS));
                guard.child = Some(child);
                nerve_sock = ns;
            }
            StoreRow::UncopiedCutSecretsWitness => {
                // Append a trailing refusal to `secrets-witness.log` so truncating it leaves
                // `secrets-custody.sealed` intact and isolates the `copied=false` cut fault.
                let mut pcli = PlaneClient::new(nerve_sock.clone());
                assert!(
                    pcli.call(
                        "ann",
                        "secret.export-raw",
                        JsonVal::obj(vec![("secret_id", JsonVal::s("tbl-sec"))]),
                    )
                    .is_err(),
                    "secret.export-raw must refuse and append to secrets-witness.log"
                );
                guard.stop();
                let p = profile.join("secrets-witness.log");
                let mut raw = std::fs::read(&p).unwrap();
                assert!(raw.len() > 20);
                raw.truncate(raw.len() - 5);
                std::fs::write(&p, raw).unwrap();
                std::fs::create_dir(profile.join("secrets-witness.log.cut")).unwrap();
                let (child, ns, _os) = spawn_serve(&profile, &workspace, Some(VAULT_PASS));
                guard.child = Some(child);
                nerve_sock = ns;
            }
            StoreRow::CopiedCutWitnessOk => {
                let mut sh0 = ShellState::new();
                sh0.set_nerve_socket(nerve_sock.clone());
                let r = sh0
                    .eval_script("fos exposure reserve exp-cut-1 5")
                    .expect("reserve exposure");
                assert_eq!(r.exit_code, 0, "reserve err={:?}", r.stderr);
                guard.stop();
                let p = profile.join("witness.log");
                let mut raw = std::fs::read(&p).unwrap();
                assert!(raw.len() > 20);
                raw.truncate(raw.len() - 5);
                std::fs::write(&p, raw).unwrap();
                let (child, ns, _os) = spawn_serve(&profile, &workspace, Some(VAULT_PASS));
                guard.child = Some(child);
                nerve_sock = ns;
            }
        }

        let mut sh = ShellState::new();
        sh.set_nerve_socket(nerve_sock);
        let txt = sh.eval_script("fos doctor").expect("fos doctor");
        let js = sh
            .eval_script("fos doctor --json")
            .expect("fos doctor --json");
        assert_eq!(
            (txt.exit_code, js.exit_code),
            (want_exit, want_exit),
            "{tag}: unexpected fos doctor exit code: txt={:?} err={:?}",
            txt.stdout,
            txt.stderr
        );
        let parsed = parse_json(js.stdout.trim()).expect("parse doctor json");
        assert_eq!(
            check_status_of(&parsed, want_check),
            want_status,
            "{tag}: check `{want_check}` status mismatch: {parsed:?}"
        );
        if want_exit == 0 {
            assert!(
                txt.stdout.contains("issues=0"),
                "{tag}: copied cut line must report issues=0: {:?}",
                txt.stdout
            );
        }
    }

    // ------------------------------------------------------------------
    // 3. Table: published Depot roots (`fos-bmkt`).
    // ------------------------------------------------------------------
    enum RootRow {
        MissingPublishedObject,
        CorruptPublishedObject,
    }
    for (tag, row, want_check, want_status, want_exit) in [
        (
            "root-missing",
            RootRow::MissingPublishedObject,
            "depot_object_integrity",
            "failed",
            13,
        ),
        (
            "root-corrupt",
            RootRow::CorruptPublishedObject,
            "depot_object_integrity",
            "failed",
            13,
        ),
    ] {
        let (_guard, _profile, _workspace, nerve_sock, _op_sock, obj_path) = seed_busy_passing(tag);
        match row {
            RootRow::MissingPublishedObject => {
                std::fs::remove_file(&obj_path).unwrap();
            }
            RootRow::CorruptPublishedObject => {
                std::fs::write(&obj_path, b"CORRUPTED-PUBLISHED-OBJECT").unwrap();
            }
        }
        let mut sh = ShellState::new();
        sh.set_nerve_socket(nerve_sock);
        let txt = sh.eval_script("fos doctor").expect("fos doctor");
        let js = sh
            .eval_script("fos doctor --json")
            .expect("fos doctor --json");
        assert_eq!(
            (txt.exit_code, js.exit_code),
            (want_exit, want_exit),
            "{tag}: txt={:?} err={:?}",
            txt.stdout,
            txt.stderr
        );
        let parsed = parse_json(js.stdout.trim()).expect("parse doctor json");
        assert_eq!(
            check_status_of(&parsed, want_check),
            want_status,
            "{tag}: {parsed:?}"
        );
    }

    // ------------------------------------------------------------------
    // 4. Table: projection whole-object comparison and Atlas agreement (`fos-bmkt`).
    // ------------------------------------------------------------------
    enum AtlasRow {
        ProjectionExtraKey,
        CorruptAtlasView,
    }
    for (tag, row, want_check, want_status, want_exit) in [
        (
            "proj-extra-key",
            AtlasRow::ProjectionExtraKey,
            "atlas_witness_agreement",
            "failed",
            13,
        ),
        (
            "corrupt-view",
            AtlasRow::CorruptAtlasView,
            "atlas_witness_agreement",
            "failed",
            13,
        ),
    ] {
        let (mut guard, profile, workspace, nerve_sock, _op_sock) = init_case(tag, None);
        let mut sh = ShellState::new();
        sh.set_nerve_socket(nerve_sock.clone());
        assert_healthy(&mut sh, &format!("{tag}-baseline"));

        match row {
            AtlasRow::ProjectionExtraKey => {
                // Restart once without resetting `sh` so `HostedState::open` saves `atlas.view`
                // at the exact head of `witness.log` (including `sh`'s already-registered session),
                // then verify the exact 4-key `atlas/projection.json` passes before adding a 5th key.
                guard.stop();
                let (child, ns, _os) = spawn_serve(&profile, &workspace, None);
                assert_eq!(ns, nerve_sock, "restarted nerve_sock path must match");
                guard.child = Some(child);

                let view_raw = std::fs::read_to_string(profile.join("atlas.view")).unwrap();
                let view = parse_json(view_raw.trim()).expect("parse atlas.view");
                let applied = view
                    .get("applied_seq")
                    .and_then(JsonVal::as_i64)
                    .expect("applied_seq");
                let head = view
                    .get("witness_head_hash")
                    .and_then(JsonVal::as_str)
                    .expect("witness_head_hash");
                let cut = view
                    .get("cut_digest")
                    .and_then(JsonVal::as_str)
                    .expect("cut_digest");
                std::fs::create_dir_all(profile.join("atlas")).unwrap();
                let valid_proj = JsonVal::obj(vec![
                    ("applied_seq", JsonVal::Int(applied)),
                    ("cut_digest", JsonVal::s(cut)),
                    ("record_count", JsonVal::Int(applied)),
                    ("witness_head", JsonVal::s(head)),
                ]);
                std::fs::write(
                    profile.join("atlas/projection.json"),
                    valid_proj.to_json_string(),
                )
                .unwrap();
                assert_healthy(&mut sh, &format!("{tag}-valid-proj"));

                let tampered_proj = JsonVal::obj(vec![
                    ("applied_seq", JsonVal::Int(applied)),
                    ("cut_digest", JsonVal::s(cut)),
                    ("forged", JsonVal::Bool(true)),
                    ("record_count", JsonVal::Int(applied)),
                    ("witness_head", JsonVal::s(head)),
                ]);
                std::fs::write(
                    profile.join("atlas/projection.json"),
                    tampered_proj.to_json_string(),
                )
                .unwrap();
            }
            AtlasRow::CorruptAtlasView => {
                std::fs::write(profile.join("atlas.view"), b"{corrupt-view").unwrap();
            }
        }

        let txt = sh.eval_script("fos doctor").expect("fos doctor");
        let js = sh
            .eval_script("fos doctor --json")
            .expect("fos doctor --json");
        assert_eq!(
            (txt.exit_code, js.exit_code),
            (want_exit, want_exit),
            "{tag}: txt={:?} err={:?}",
            txt.stdout,
            txt.stderr
        );
        let parsed = parse_json(js.stdout.trim()).expect("parse doctor json");
        assert_eq!(
            check_status_of(&parsed, want_check),
            want_status,
            "{tag}: {parsed:?}"
        );
    }
}

/// Second session of `fos approval vote`:
/// - `session.register` timing out exits `8` (`DEADLINE_EXCEEDED`, `wrote="none"`, saying nothing
///   was changed, never `OUTCOME_UNKNOWN`) and bounds cleanup `session.end` to the caller's
///   deadline instead of the default 25s (+ 5s patience);
/// - `session.register` refused remotely leaves `was_heard() == false`, so cleanup sends neither
///   `session.end` nor a second `session.register`;
/// - `approval.vote` timing out after a live `session.register` exits `11` (`OUTCOME_UNKNOWN`)
///   and bounds cleanup `session.end` to the caller's deadline rather than 30 seconds.
#[test]
fn vote_second_session_register_timeout_and_refusal() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::collections::BTreeSet;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::fs::DirBuilderExt as _;
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const PTY_APPROVE: &str = r#"
import os, pty, sys
said, program = sys.argv[1], sys.argv[2:]
def become_it():
    file = os.open(said, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(file, 1)
    os.dup2(file, 2)
    os.execv(program[0], program)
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

    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-sh").to_string());

    #[derive(Clone, Debug)]
    struct RecordedCall {
        method: String,
        session: Option<String>,
        deadline_ms: Option<i64>,
    }

    struct CaseOut {
        code: Option<i32>,
        said: String,
        elapsed: Duration,
        calls: Vec<RecordedCall>,
    }

    let run_case = |tag: &'static str, mode: &'static str, cmd: &'static str| {
        let bin_c = bin.clone();
        std::thread::spawn(move || {
            let dir = PathBuf::from(format!("/tmp/fos-vote-s2-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .expect("mkdir vote s2 dir");
            let nerve_sock = dir.join("nerve.sock");
            let oper_sock = dir.join("oper.sock");
            let _nerve_listener = UnixListener::bind(&nerve_sock).expect("bind nerve.sock");
            let oper_listener = UnixListener::bind(&oper_sock).expect("bind oper.sock");

            let stop = Arc::new(AtomicBool::new(false));
            let calls: Arc<Mutex<Vec<RecordedCall>>> = Arc::default();
            let stop_bg = Arc::clone(&stop);
            let calls_bg = Arc::clone(&calls);

            let srv = std::thread::spawn(move || {
                let mut known_sessions: BTreeSet<String> = BTreeSet::new();
                let mut seen_order: Vec<String> = Vec::new();
                let mut held = Vec::new();
                for conn in oper_listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = conn else { break };
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().expect("clone oper"));
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let req = parse_json(line.trim()).expect("parse oper request");
                    let req_id = req
                        .get("request_id")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("req");
                    let method = req.get("method").and_then(JsonVal::as_str).unwrap_or("");
                    let sess = req
                        .get("session")
                        .and_then(JsonVal::as_str)
                        .map(String::from);
                    let dl = req.get("deadline_ms").and_then(JsonVal::as_i64);
                    calls_bg.lock().unwrap().push(RecordedCall {
                        method: method.to_string(),
                        session: sess.clone(),
                        deadline_ms: dl,
                    });
                    if let Some(s) = &sess
                        && !seen_order.contains(s)
                    {
                        seen_order.push(s.clone());
                    }
                    let is_second = sess
                        .as_deref()
                        .is_some_and(|s| seen_order.get(1).map(String::as_str) == Some(s));

                    if method == "session.register" {
                        if is_second && mode == "register_timeout" {
                            held.push(stream);
                            continue;
                        }
                        if is_second && mode == "register_eof" {
                            drop(stream);
                            continue;
                        }
                        if is_second && mode == "register_malformed" {
                            drop(stream.write_all(b"not-valid-json\n"));
                            drop(stream.flush());
                            continue;
                        }
                        if is_second && mode == "register_refused" {
                            let reply = mock_err_envelope(
                                req_id,
                                "SESSION_TAKEN",
                                "conflict",
                                "another terminal holds bob",
                            );
                            let _ = stream.write_all(reply.as_bytes());
                            let _ = stream.write_all(b"\n");
                            let _ = stream.flush();
                            continue;
                        }
                        if let Some(s) = sess {
                            known_sessions.insert(s);
                        }
                        let reply = mock_ok_envelope(
                            req_id,
                            JsonVal::obj(vec![
                                ("session_id", JsonVal::s("sess-ok")),
                                ("zone_id", JsonVal::s("host")),
                            ]),
                        );
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = stream.write_all(b"\n");
                        let _ = stream.flush();
                        continue;
                    }

                    if method == "session.end" {
                        if let Some(s) = &sess {
                            known_sessions.remove(s);
                        }
                        let reply = mock_ok_envelope(
                            req_id,
                            JsonVal::obj(vec![("ended", JsonVal::Bool(true))]),
                        );
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = stream.write_all(b"\n");
                        let _ = stream.flush();
                        continue;
                    }

                    let registered = sess.as_deref().is_some_and(|s| known_sessions.contains(s));
                    if !registered {
                        if is_second && method == "approval.vote" {
                            if mode == "iter1_timeout" {
                                held.push(stream);
                                continue;
                            }
                            if mode == "iter1_eof" {
                                drop(stream);
                                continue;
                            }
                            if mode == "iter1_malformed" {
                                drop(stream.write_all(b"not-valid-json\n"));
                                drop(stream.flush());
                                continue;
                            }
                        }
                        let reply = mock_err_envelope(
                            req_id,
                            "SESSION_UNKNOWN",
                            "denied",
                            "introduce this session first",
                        );
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = stream.write_all(b"\n");
                        let _ = stream.flush();
                        continue;
                    }

                    if is_second && method == "approval.vote" && mode == "vote_timeout" {
                        held.push(stream);
                        continue;
                    }

                    let reply = match method {
                        "approval.status" => mock_ok_envelope(
                            req_id,
                            JsonVal::obj(vec![
                                ("operation_id", JsonVal::s("op-v")),
                                ("admitted_count", JsonVal::Int(0)),
                                ("consumed", JsonVal::Bool(false)),
                                ("ready_for_execution", JsonVal::Bool(false)),
                                ("proposer_id", JsonVal::s("alice")),
                                (
                                    "effect",
                                    JsonVal::obj(vec![
                                        ("method", JsonVal::s("service.stop")),
                                        ("target", JsonVal::s("svc-v")),
                                        (
                                            "details",
                                            JsonVal::obj(vec![("name", JsonVal::s("svc-v"))]),
                                        ),
                                    ]),
                                ),
                                (
                                    "compensation_summary",
                                    JsonVal::obj(vec![
                                        ("state", JsonVal::s("Known")),
                                        (
                                            "value",
                                            JsonVal::obj(vec![
                                                ("untrusted", JsonVal::s("restart svc-v")),
                                                ("origin", JsonVal::s("alice")),
                                                ("label", JsonVal::s("Internal")),
                                            ]),
                                        ),
                                    ]),
                                ),
                                ("effect_identity", JsonVal::s("fos-effect-v1:bb")),
                                ("canonical_digest", JsonVal::s("digest-v1")),
                                ("presence_nonce", JsonVal::s("nonce-v1")),
                                ("expires_at_ms", JsonVal::s("4000000000000")),
                                ("spent", JsonVal::Null),
                            ]),
                        ),
                        _ => mock_ok_envelope(req_id, JsonVal::obj(vec![])),
                    };
                    let _ = stream.write_all(reply.as_bytes());
                    let _ = stream.write_all(b"\n");
                    let _ = stream.flush();
                }
                drop(held);
            });

            let said_path = dir.join("said");
            let start = Instant::now();
            let status = Command::new("python3")
                .args(["-IB", "-c", PTY_APPROVE])
                .arg(&said_path)
                .arg(&bin_c)
                .arg("--nerve-sock")
                .arg(&nerve_sock)
                .args(["-c", cmd])
                .env_remove("FOS_NERVE_SOCK")
                .stdin(Stdio::null())
                .status()
                .expect("run vote case");
            let elapsed = start.elapsed();
            let said = std::fs::read_to_string(&said_path).unwrap_or_default();

            stop.store(true, Ordering::Release);
            let _ = std::os::unix::net::UnixStream::connect(&oper_sock);
            srv.join().expect("join oper srv");
            let recorded = calls.lock().unwrap().clone();
            let _ = std::fs::remove_dir_all(&dir);

            CaseOut {
                code: status.code(),
                said,
                elapsed,
                calls: recorded,
            }
        })
    };

    let h_reg_to_txt = run_case(
        "reg-to-txt",
        "register_timeout",
        "fos approval vote op-v --reviewer bob --deadline 10ms",
    );
    let h_reg_to_json = run_case(
        "reg-to-json",
        "register_timeout",
        "fos approval vote op-v --reviewer bob --deadline 10ms --json",
    );
    let h_reg_eof_json = run_case(
        "reg-eof-json",
        "register_eof",
        "fos approval vote op-v --reviewer bob --deadline 10ms --json",
    );
    let h_reg_mal_json = run_case(
        "reg-mal-json",
        "register_malformed",
        "fos approval vote op-v --reviewer bob --deadline 10ms --json",
    );
    let h_reg_ref = run_case(
        "reg-ref",
        "register_refused",
        "fos approval vote op-v --reviewer bob --deadline 10ms",
    );
    let h_iter1_to_txt = run_case(
        "iter1-to-txt",
        "iter1_timeout",
        "fos approval vote op-v --reviewer bob --deadline 10ms",
    );
    let h_iter1_to_json = run_case(
        "iter1-to-json",
        "iter1_timeout",
        "fos approval vote op-v --reviewer bob --deadline 10ms --json",
    );
    let h_iter1_eof_json = run_case(
        "iter1-eof-json",
        "iter1_eof",
        "fos approval vote op-v --reviewer bob --deadline 10ms --json",
    );
    let h_iter1_mal_json = run_case(
        "iter1-mal-json",
        "iter1_malformed",
        "fos approval vote op-v --reviewer bob --deadline 10ms --json",
    );
    let h_vote_to = run_case(
        "vote-to",
        "vote_timeout",
        "fos approval vote op-v --reviewer bob --deadline 10ms",
    );

    let reg_to_txt = h_reg_to_txt.join().expect("join reg_to_txt");
    let reg_to_json = h_reg_to_json.join().expect("join reg_to_json");
    let reg_eof_json = h_reg_eof_json.join().expect("join reg_eof_json");
    let reg_mal_json = h_reg_mal_json.join().expect("join reg_mal_json");
    let reg_ref = h_reg_ref.join().expect("join reg_ref");
    let iter1_to_txt = h_iter1_to_txt.join().expect("join iter1_to_txt");
    let iter1_to_json = h_iter1_to_json.join().expect("join iter1_to_json");
    let iter1_eof_json = h_iter1_eof_json.join().expect("join iter1_eof_json");
    let iter1_mal_json = h_iter1_mal_json.join().expect("join iter1_mal_json");
    let vote_to = h_vote_to.join().expect("join vote_to");

    let session_calls = |calls: &[RecordedCall], idx: usize| -> Vec<(String, Option<i64>)> {
        let mut distinct: Vec<String> = Vec::new();
        for call in calls {
            if let Some(s) = &call.session
                && !distinct.contains(s)
            {
                distinct.push(s.clone());
            }
        }
        assert_eq!(distinct.len(), 2, "expected 2 sessions: {calls:?}");
        let target = &distinct[idx];
        calls
            .iter()
            .filter(|call| call.session.as_deref() == Some(target.as_str()))
            .map(|call| (call.method.clone(), call.deadline_ms))
            .collect()
    };
    let s1_calls = |calls: &[RecordedCall]| session_calls(calls, 0);
    let s2_calls = |calls: &[RecordedCall]| session_calls(calls, 1);

    // Session #1 answered normally, so its cleanup `session.end` restores the 25s default deadline.
    assert_eq!(
        s1_calls(&reg_to_txt.calls).last(),
        Some(&("session.end".to_string(), Some(25_000))),
        "answered session 1 cleanup must restore default 25s deadline: {:?}",
        reg_to_txt.calls
    );

    // 1. Second-session `session.register` timeout (text): exit 11 (`OUTCOME_UNKNOWN`), names
    //    `DEADLINE_EXCEEDED`, says the request was not sent and a session may remain open (never
    //    "nothing was changed"), offers an existing read-only query, and cleanup keeps 10ms deadline.
    assert_eq!(
        reg_to_txt.code,
        Some(11),
        "register timeout text must exit 11: {:?}",
        reg_to_txt.said
    );
    assert!(
        reg_to_txt.said.contains("OUTCOME_UNKNOWN")
            && reg_to_txt.said.contains("DEADLINE_EXCEEDED")
            && reg_to_txt.said.contains("the request was not sent")
            && reg_to_txt.said.contains("session may remain open")
            && reg_to_txt
                .said
                .contains("fos atlas query --agent bob --json")
            && !reg_to_txt.said.contains("nothing was changed"),
        "unexpected register timeout text: {:?}",
        reg_to_txt.said
    );
    assert!(
        reg_to_txt.elapsed < Duration::from_secs(20),
        "cleanup must not wait 30s: {:?}",
        reg_to_txt.elapsed
    );
    assert_eq!(
        s2_calls(&reg_to_txt.calls),
        vec![
            ("approval.vote".to_string(), Some(10)),
            ("session.register".to_string(), Some(10)),
            ("session.end".to_string(), Some(10)),
        ],
        "session 2 register timeout calls: {:?}",
        reg_to_txt.calls
    );

    // 2. Second-session `session.register` timeout, EOF, and malformed reply (`--json`):
    //    exit 11 (`OUTCOME_UNKNOWN`, `unknown_outcome`, `wrote="unknown"`, `retryable=false`),
    //    message names the underlying error and says the request was not sent though a session
    //    may remain open (never "nothing was changed"), `error.fix` offers an existing read-only
    //    command, and cleanup `session.end` keeps caller's 10ms deadline.
    for (label, case, exp_cause) in [
        ("reg_to_json", &reg_to_json, "DEADLINE_EXCEEDED"),
        ("reg_eof_json", &reg_eof_json, "TRANSPORT_INTERRUPTED"),
        ("reg_mal_json", &reg_mal_json, "MALFORMED_REPLY"),
    ] {
        assert_eq!(
            case.code,
            Some(11),
            "{label}: expected exit 11: {:?}",
            case.said
        );
        let env = parse_json(case.said.trim()).expect("parse register json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)), "{label}");
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some("OUTCOME_UNKNOWN"),
            "{label}: {env:?}"
        );
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("class"))
                .and_then(JsonVal::as_str),
            Some("unknown_outcome"),
            "{label}: {env:?}"
        );
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("wrote"))
                .and_then(JsonVal::as_str),
            Some("unknown"),
            "{label}: dispatched session.register may leave session open: {env:?}"
        );
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("retryable"))
                .and_then(JsonVal::as_bool),
            Some(false),
            "{label}: unknown_outcome must not be retryable: {env:?}"
        );
        let msg = env
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .unwrap_or("");
        assert!(
            msg.contains(exp_cause)
                && msg.contains("the request was not sent")
                && msg.contains("session may remain open")
                && !msg.contains("nothing was changed"),
            "{label}: unexpected message: {msg:?}"
        );
        let fix = env
            .get("error")
            .and_then(|e| e.get("fix"))
            .and_then(JsonVal::as_array)
            .and_then(|arr| arr.first())
            .expect("register unknown_outcome must include read-only fix");
        assert_eq!(
            fix.get("command").and_then(JsonVal::as_str),
            Some("fos atlas query --agent bob --json"),
            "{label}: unexpected fix: {fix:?}"
        );
        assert_eq!(
            fix.get("effect").and_then(JsonVal::as_str),
            Some("R0"),
            "{label}: fix must be R0: {fix:?}"
        );
        assert_eq!(
            fix.get("destructive").and_then(JsonVal::as_bool),
            Some(false),
            "{label}: fix must not be destructive: {fix:?}"
        );
        assert_eq!(
            s2_calls(&case.calls),
            vec![
                ("approval.vote".to_string(), Some(10)),
                ("session.register".to_string(), Some(10)),
                ("session.end".to_string(), Some(10)),
            ],
            "{label}: calls={:?}",
            case.calls
        );
    }

    // 3. Second-session `session.register` refused remotely: plane refusal returned directly,
    //    and NO `session.end` or second `session.register` is sent.
    assert_eq!(
        reg_ref.code,
        Some(4),
        "register refusal must return conflict exit 4: {:?}",
        reg_ref.said
    );
    assert!(
        reg_ref.said.contains("SESSION_TAKEN") && !reg_ref.said.contains("OUTCOME_UNKNOWN"),
        "unexpected register refusal output: {:?}",
        reg_ref.said
    );
    assert_eq!(
        s2_calls(&reg_ref.calls),
        vec![
            ("approval.vote".to_string(), Some(10)),
            ("session.register".to_string(), Some(10)),
        ],
        "refused register must open no session and trigger no cleanup call: {:?}",
        reg_ref.calls
    );

    // 4. Iteration-1 lost reply on an un-introduced second session (before `session.register`):
    //    neither the vote nor any session could have changed -> never OUTCOME_UNKNOWN, says
    //    "nothing was changed", JSON `wrote == "none"`, and NO `session.end` is sent.
    assert_eq!(
        iter1_to_txt.code,
        Some(8),
        "iter1 timeout text must exit 8: {:?}",
        iter1_to_txt.said
    );
    assert!(
        iter1_to_txt.said.contains("DEADLINE_EXCEEDED")
            && iter1_to_txt.said.contains("nothing was changed")
            && !iter1_to_txt.said.contains("OUTCOME_UNKNOWN"),
        "unexpected iter1 timeout text: {:?}",
        iter1_to_txt.said
    );
    assert_eq!(
        s2_calls(&iter1_to_txt.calls),
        vec![("approval.vote".to_string(), Some(10))],
        "un-introduced iter1 timeout must send neither session.register nor session.end: {:?}",
        iter1_to_txt.calls
    );
    for (label, case, exp_exit, exp_code, exp_class) in [
        (
            "iter1_to_json",
            &iter1_to_json,
            8,
            "DEADLINE_EXCEEDED",
            "deadline",
        ),
        (
            "iter1_eof_json",
            &iter1_eof_json,
            7,
            "TRANSPORT_INTERRUPTED",
            "unavailable",
        ),
        (
            "iter1_mal_json",
            &iter1_mal_json,
            14,
            "MALFORMED_REPLY",
            "integrity",
        ),
    ] {
        assert_eq!(
            case.code,
            Some(exp_exit),
            "{label}: expected exit {exp_exit}: {:?}",
            case.said
        );
        let env = parse_json(case.said.trim()).expect("parse iter1 json");
        assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)), "{label}");
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str),
            Some(exp_code),
            "{label}: {env:?}"
        );
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("class"))
                .and_then(JsonVal::as_str),
            Some(exp_class),
            "{label}: {env:?}"
        );
        assert_eq!(
            env.get("error")
                .and_then(|e| e.get("wrote"))
                .and_then(JsonVal::as_str),
            Some("none"),
            "{label}: un-introduced session wrote must be none: {env:?}"
        );
        let msg = env
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonVal::as_str)
            .unwrap_or("");
        assert!(
            msg.contains("nothing was changed"),
            "{label}: expected 'nothing was changed' in {msg:?}"
        );
        assert_eq!(
            s2_calls(&case.calls),
            vec![("approval.vote".to_string(), Some(10))],
            "{label}: un-introduced session must send no cleanup call: {:?}",
            case.calls
        );
    }

    // 5. `approval.vote` itself times out after a live introduction: exit 11 OUTCOME_UNKNOWN,
    //    and cleanup `session.end` keeps the caller's 10ms deadline instead of 25s.
    assert_eq!(
        vote_to.code,
        Some(11),
        "dispatched vote timeout must exit 11: {:?}",
        vote_to.said
    );
    assert!(
        vote_to.said.contains("OUTCOME_UNKNOWN"),
        "unexpected vote timeout output: {:?}",
        vote_to.said
    );
    assert!(
        vote_to.elapsed < Duration::from_secs(20),
        "cleanup after lost vote answer must not wait 30s: {:?}",
        vote_to.elapsed
    );
    assert_eq!(
        s2_calls(&vote_to.calls),
        vec![
            ("approval.vote".to_string(), Some(10)),
            ("session.register".to_string(), Some(10)),
            ("approval.vote".to_string(), Some(10)),
            ("session.end".to_string(), Some(10)),
        ],
        "vote timeout cleanup must keep caller deadline: {:?}",
        vote_to.calls
    );
}

/// Foreign text containing C0, C1, carriage return, and bidi controls must be filtered through
/// `visible()` once in text output while `--json` escapes them centrally as RFC 8259 `\uXXXX`
/// sequences so parsed JSON values stay identical; `stat` and `find` follow the same TTY/pipe
/// rule as `ls`; `fos lease list` requires `state == "Known"` on `path`; and `fos config get`
/// still displays negative integers.
#[test]
fn foreign_text_escaped_once_in_terminal_and_raw_in_json() {
    use fos_sh::ext4_volume::Ext4Volume;
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::sync::{Arc, Mutex};

    // 12 UTF-8 bytes so even 16-byte `prefix_utf8` digests keep all four control hazards intact.
    let poison = "b\x1b[3m\u{9b}\r\u{202e}e";
    let escaped = "b\\u{1b}[3m\\u{9b}\\u{d}\\u{202e}e";
    let zone_root_poison = "/tmp/\u{9b}31m\u{202e}evil";
    let zone_root_escaped = "/tmp/\\u{9b}31m\\u{202e}evil";

    let assert_text_filtered = |label: &str, text: &str| {
        assert!(
            !text.contains('\x1b')
                && !text.contains('\u{9b}')
                && !text.contains('\r')
                && !text.contains('\u{202e}'),
            "{label}: raw control/bidi byte leaked into text output: {text:?}"
        );
        assert!(
            text.contains(escaped),
            "{label}: expected escaped form `{escaped}` in text output: {text:?}"
        );
    };

    fn json_contains_raw(val: &JsonVal, needle: &str) -> bool {
        match val {
            JsonVal::Str(s) => s.contains(needle),
            JsonVal::Arr(items) => items.iter().any(|v| json_contains_raw(v, needle)),
            JsonVal::Obj(fields) => fields
                .iter()
                .any(|(k, v)| k.contains(needle) || json_contains_raw(v, needle)),
            _ => false,
        }
    }

    let assert_json_escaped_and_intact = |label: &str, raw_json: &str| -> JsonVal {
        assert!(
            !raw_json.contains('\x1b')
                && !raw_json.contains('\u{9b}')
                && !raw_json.contains('\r')
                && !raw_json.contains('\u{202e}'),
            "{label}: raw control/bidi byte leaked into --json stdout: {raw_json:?}"
        );
        assert!(
            raw_json.contains(r"\u001b")
                && raw_json.contains(r"\u009b")
                && raw_json.contains(r"\u202e")
                && !raw_json.contains(r"\u{1b}"),
            "{label}: --json must use RFC 8259 \\uXXXX escapes once: {raw_json:?}"
        );
        let parsed = parse_json(raw_json.trim()).expect("parse --json output");
        assert!(
            json_contains_raw(&parsed, poison),
            "{label}: parsed --json value must preserve original poison: {raw_json:?}"
        );
        parsed
    };

    // 1. Table over plane commands that render foreign strings.
    let lease_path_state: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(Some("Known")));
    let lease_state_bg = Arc::clone(&lease_path_state);
    let srv = MockPlaneServer::start("foreign-vis", move |req_id, method, _req| {
        if method == "workspace.atlas" {
            return JsonVal::obj(vec![
                ("ok", JsonVal::Bool(true)),
                ("tool_version", JsonVal::s("0.1.0")),
                (
                    "data",
                    JsonVal::obj(vec![
                        ("matched_records", JsonVal::Int(1)),
                        (
                            "atlas",
                            JsonVal::obj(vec![("cut_digest", JsonVal::s(poison))]),
                        ),
                    ]),
                ),
                (
                    "meta",
                    JsonVal::obj(vec![
                        ("request_id", JsonVal::s(req_id)),
                        ("embedding", JsonVal::s("Hosted")),
                        ("posture", JsonVal::s(poison)),
                    ]),
                ),
                ("warnings", JsonVal::Arr(vec![])),
                ("commands", JsonVal::Arr(vec![])),
            ])
            .to_json_string();
        }
        let data = match method {
            "service.list" => JsonVal::obj(vec![(
                "services",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("name", JsonVal::s(poison)),
                    ("state", JsonVal::s(poison)),
                    ("region_id", JsonVal::Int(1)),
                    ("generation", JsonVal::Int(1)),
                    ("restarts", JsonVal::Int(0)),
                    ("pid", JsonVal::Int(42)),
                ])]),
            )]),
            "service.status" => JsonVal::obj(vec![
                ("state", JsonVal::s(poison)),
                ("region_id", JsonVal::Int(1)),
                ("generation", JsonVal::Int(1)),
                ("restarts", JsonVal::Int(0)),
                ("pid", JsonVal::Int(42)),
                ("revoked_total", JsonVal::Int(0)),
            ]),
            "service.token" => JsonVal::obj(vec![("token", JsonVal::s(poison))]),
            "oci.list" => JsonVal::obj(vec![(
                "images",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("image", JsonVal::s(poison)),
                    ("layer_count", JsonVal::Int(1)),
                    ("generation", JsonVal::Int(1)),
                    ("digest", JsonVal::s(poison)),
                ])]),
            )]),
            "oci.import" => JsonVal::obj(vec![
                ("layer_count", JsonVal::Int(1)),
                ("entry_count", JsonVal::Int(1)),
                ("file_count", JsonVal::Int(1)),
                ("dir_count", JsonVal::Int(0)),
                ("elf_entries", JsonVal::Arr(vec![])),
                ("digest", JsonVal::s(poison)),
            ]),
            "oci.materialize" => JsonVal::obj(vec![
                ("zone_root", JsonVal::s(zone_root_poison)),
                (
                    "tree_digest",
                    JsonVal::s(&format!("blake3:{}", "ab".repeat(32))),
                ),
            ]),
            "op.reconcile" => JsonVal::obj(vec![
                ("status", JsonVal::s(poison)),
                ("method", JsonVal::s(poison)),
            ]),
            "workspace.budget.carve" => JsonVal::obj(vec![
                ("agent", JsonVal::s(poison)),
                (
                    "child_budget",
                    JsonVal::obj(vec![
                        ("total_grant", JsonVal::Int(10)),
                        ("cleanup_reserve", JsonVal::Int(2)),
                        ("final_turn_reserve", JsonVal::Int(1)),
                    ]),
                ),
                ("root_available_after", JsonVal::Int(90)),
                ("witness_seq", JsonVal::Int(1)),
            ]),
            "workspace.fork" => JsonVal::obj(vec![
                ("branch", JsonVal::s(poison)),
                ("status", JsonVal::s("open")),
                ("witness_seq", JsonVal::Int(1)),
            ]),
            "workspace.lease.list" => {
                let mut path_fields = vec![(
                    "value",
                    JsonVal::obj(vec![("untrusted", JsonVal::s(poison))]),
                )];
                if let Some(st) = *lease_state_bg.lock().unwrap() {
                    path_fields.push(("state", JsonVal::s(st)));
                }
                JsonVal::obj(vec![(
                    "leases",
                    JsonVal::Arr(vec![JsonVal::obj(vec![
                        ("path", JsonVal::obj(path_fields)),
                        ("holder", JsonVal::s(poison)),
                        ("fence_token", JsonVal::Int(7)),
                    ])]),
                )])
            }
            "secret.list" => JsonVal::obj(vec![(
                "secrets",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("secret_id", JsonVal::s(poison)),
                    ("version", JsonVal::Int(1)),
                    ("revoked", JsonVal::Bool(false)),
                    ("fingerprint_prefix", JsonVal::s(poison)),
                ])]),
            )]),
            "plane.confinement" => JsonVal::obj(vec![
                ("os", JsonVal::s(poison)),
                ("achieved_level", JsonVal::s(poison)),
                ("kernel_fencing", JsonVal::Bool(true)),
            ]),
            "config.get" => JsonVal::obj(vec![
                ("revision", JsonVal::Int(3)),
                ("authority_head", JsonVal::s(poison)),
                (
                    "entries",
                    JsonVal::Arr(vec![
                        JsonVal::obj(vec![
                            ("key", JsonVal::s(poison)),
                            ("value", JsonVal::s(poison)),
                            ("owner", JsonVal::s(poison)),
                        ]),
                        JsonVal::obj(vec![
                            ("key", JsonVal::s("offset")),
                            ("value", JsonVal::Int(-42)),
                            ("owner", JsonVal::s("op")),
                        ]),
                    ]),
                ),
            ]),
            "config.views" => JsonVal::obj(vec![
                ("revision", JsonVal::Int(3)),
                ("synced_zone", JsonVal::s(poison)),
                ("views_digest", JsonVal::s(poison)),
            ]),
            "audit.record" => JsonVal::obj(vec![
                ("seq", JsonVal::Int(9)),
                ("merkle_root", JsonVal::s(poison)),
            ]),
            "audit.checkpoint" => JsonVal::obj(vec![
                ("start_seq", JsonVal::Int(1)),
                ("end_seq", JsonVal::Int(2)),
                ("merkle_root", JsonVal::s(poison)),
                ("retired_handles", JsonVal::Arr(vec![])),
            ]),
            "audit.cert.use" => JsonVal::obj(vec![
                ("verdict", JsonVal::s("Verified")),
                ("receipt_count", JsonVal::Int(1)),
                ("reason", JsonVal::s(poison)),
                (
                    "covers",
                    JsonVal::obj(vec![
                        ("reads", JsonVal::Bool(true)),
                        ("network_sends", JsonVal::Bool(false)),
                        ("changes_past_this_server", JsonVal::Bool(false)),
                        (
                            "changes_through_this_server_under",
                            JsonVal::Arr(vec![JsonVal::s(poison)]),
                        ),
                    ]),
                ),
            ]),
            "crash.list" => JsonVal::obj(vec![
                ("count", JsonVal::Int(1)),
                ("harvested_count", JsonVal::Int(0)),
                ("vault_unlocked", JsonVal::Bool(false)),
                ("external_egress_bytes", JsonVal::Int(0)),
                (
                    "crashes",
                    JsonVal::Arr(vec![JsonVal::obj(vec![
                        ("crash_id", JsonVal::s(poison)),
                        ("kind", JsonVal::s(poison)),
                        ("component", JsonVal::s(poison)),
                        ("trap_or_signal", JsonVal::s(poison)),
                    ])]),
                ),
            ]),
            "crash.view" => JsonVal::obj(vec![
                ("component", JsonVal::s(poison)),
                ("trap_or_signal", JsonVal::s(poison)),
                ("region_id", JsonVal::Int(1)),
                ("backtrace_state", JsonVal::s(poison)),
            ]),
            "crash.harvest" => JsonVal::obj(vec![
                ("crash_id", JsonVal::s(poison)),
                ("active_slot", JsonVal::s(poison)),
                ("harvested_count", JsonVal::Int(1)),
                ("external_egress_bytes", JsonVal::Int(0)),
            ]),
            "crash.open-harvest" => JsonVal::obj(vec![
                ("component", JsonVal::s(poison)),
                ("trap_or_signal", JsonVal::s(poison)),
                ("region_id", JsonVal::Int(1)),
            ]),
            "graph.query" => JsonVal::obj(vec![
                ("reachable_nodes", JsonVal::Arr(vec![])),
                ("reachable_edges", JsonVal::Arr(vec![])),
                ("fuel_units", JsonVal::Int(1)),
                ("reference_equivalent", JsonVal::Bool(true)),
                ("digest", JsonVal::s(poison)),
            ]),
            "identity.delegate" => JsonVal::obj(vec![
                ("key_id", JsonVal::s(poison)),
                ("agent_principal", JsonVal::s(poison)),
                ("auth_epoch", JsonVal::Int(1)),
            ]),
            "identity.bind-agent" => JsonVal::obj(vec![("session_id", JsonVal::s(poison))]),
            other => panic!("unexpected method in foreign text table: {other}"),
        };
        mock_ok_envelope(req_id, data)
    });

    let mut sh = ShellState::new();
    sh.set_nerve_socket(srv.sock.clone());

    let plane_cmds = [
        "fos service list",
        "fos service status svc",
        "fos service token svc",
        "fos image list",
        "fos image import demo layer.tar@0123456789abcdef",
        "fos op status operator op1",
        "fos atlas query",
        "fos budget carve ag 10",
        "fos fork br",
        "fos lease list",
        "fos secret list",
        "fos confinement",
        "fos config get",
        "fos config views",
        "fos audit record operator read h1 /a",
        "fos audit checkpoint",
        "fos audit use-cert p1",
        "fos crash list",
        "fos crash view c1",
        "fos crash harvest",
        "fos crash open-harvest c1",
        "fos graph query r1 --scope s1",
        "fos identity delegate dk nk ag fp",
        "fos identity bind-agent k1 d1 m1",
    ];
    for cmd in plane_cmds {
        let txt = sh.eval_script(cmd).expect("eval text cmd");
        assert_eq!(
            txt.exit_code, 0,
            "{cmd}: unexpected exit {} err={:?}",
            txt.exit_code, txt.stderr
        );
        assert_text_filtered(cmd, &txt.stdout);
        if cmd == "fos config get" {
            assert!(
                txt.stdout.contains("offset=-42 owner=op"),
                "fos config get must keep negative integers: {:?}",
                txt.stdout
            );
        }

        let js = sh
            .eval_script(&format!("{cmd} --json"))
            .expect("eval json cmd");
        assert_eq!(
            js.exit_code, 0,
            "{cmd} --json: unexpected exit {} err={:?}",
            js.exit_code, js.stderr
        );
        let parsed = assert_json_escaped_and_intact(&format!("{cmd} --json"), &js.stdout);
        if cmd == "fos config get" {
            let entries = parsed
                .get("data")
                .and_then(|d| d.get("entries"))
                .and_then(JsonVal::as_array)
                .expect("config entries");
            assert_eq!(
                entries[1].get("value"),
                Some(&JsonVal::Int(-42)),
                "config get --json must preserve negative integer"
            );
        }
    }

    // `fos zone create/list/status` escape C1/bidi bytes from plane-returned `zone_root`.
    let zc = sh
        .eval_script("fos zone create zvis --image demo:v1")
        .expect("eval zone create");
    assert_eq!(zc.exit_code, 0, "stderr={:?}", zc.stderr);
    assert!(
        !zc.stdout.contains('\u{9b}')
            && !zc.stdout.contains('\u{202e}')
            && zc.stdout.contains(zone_root_escaped),
        "zone create stdout leaked raw C1/bidi: {:?}",
        zc.stdout
    );
    let zs = sh
        .eval_script("fos zone status zvis")
        .expect("eval zone status");
    assert_eq!(zs.exit_code, 0, "stderr={:?}", zs.stderr);
    assert!(
        !zs.stdout.contains('\u{9b}')
            && !zs.stdout.contains('\u{202e}')
            && zs.stdout.contains(zone_root_escaped),
        "zone status stdout leaked raw C1/bidi: {:?}",
        zs.stdout
    );

    // `fos lease list` reads its path like `text_of` (`Known` only).
    for bad_state in [Some("Withheld"), Some("Unknown"), None] {
        *lease_path_state.lock().unwrap() = bad_state;
        let bad = sh
            .eval_script("fos lease list")
            .expect("eval bad lease state");
        assert_eq!(
            (bad.exit_code, bad.stdout.as_str()),
            (14, ""),
            "lease state={bad_state:?} must exit 14 with empty stdout, err={:?}",
            bad.stderr
        );
        assert!(
            bad.stderr.contains("MALFORMED_REPLY") && bad.stderr.contains("path"),
            "lease state={bad_state:?} err={:?}",
            bad.stderr
        );
    }

    // 2. `ffsd` commands (`fos watch register/poll/close` and `fos fs-lease acquire/release/list`).
    let ffsd = FakeFfsd::start("foreign-vis", move |op| match op {
        "cat" => r#"{"ok":false,"code":"NOT_FOUND","message":"no such file"}"#.to_string(),
        "watch_register" => JsonVal::obj(vec![
            ("ok", JsonVal::Bool(true)),
            ("op", JsonVal::s("watch_register")),
            ("mount_gen", JsonVal::Int(7)),
            ("durable_seq", JsonVal::Int(1)),
            ("watch_id", JsonVal::Int(1)),
            ("path", JsonVal::s(poison)),
            ("recursive", JsonVal::Bool(false)),
            ("capacity", JsonVal::Int(64)),
            ("head_seq", JsonVal::Int(1)),
        ])
        .to_json_string(),
        "watch_poll" => JsonVal::obj(vec![
            ("ok", JsonVal::Bool(true)),
            ("op", JsonVal::s("watch_poll")),
            ("mount_gen", JsonVal::Int(7)),
            ("durable_seq", JsonVal::Int(1)),
            ("watch_id", JsonVal::Int(1)),
            ("delivery", JsonVal::s("events")),
            ("head_seq", JsonVal::Int(3)),
            ("remaining", JsonVal::Int(0)),
            (
                "events",
                JsonVal::Arr(vec![
                    JsonVal::obj(vec![
                        ("seq", JsonVal::Int(1)),
                        ("mount_gen", JsonVal::Int(7)),
                        ("inode", JsonVal::Int(11)),
                        ("kind", JsonVal::s("created")),
                        ("path", JsonVal::s(poison)),
                    ]),
                    JsonVal::obj(vec![
                        ("seq", JsonVal::Int(2)),
                        ("mount_gen", JsonVal::Int(7)),
                        ("inode", JsonVal::Int(12)),
                        ("kind", JsonVal::s("modified")),
                        ("path", JsonVal::s(poison)),
                        ("content_digest", JsonVal::s(poison)),
                    ]),
                    JsonVal::obj(vec![
                        ("seq", JsonVal::Int(3)),
                        ("mount_gen", JsonVal::Int(7)),
                        ("inode", JsonVal::Int(13)),
                        ("kind", JsonVal::s("renamed")),
                        ("old_path", JsonVal::s(poison)),
                        ("new_path", JsonVal::s(poison)),
                    ]),
                ]),
            ),
        ])
        .to_json_string(),
        "watch_close" | "lease_release" => JsonVal::obj(vec![
            ("ok", JsonVal::Bool(false)),
            ("code", JsonVal::s("IO_ERROR")),
            ("message", JsonVal::s(poison)),
        ])
        .to_json_string(),
        "lease_acquire" => JsonVal::obj(vec![
            ("ok", JsonVal::Bool(true)),
            ("op", JsonVal::s("lease_acquire")),
            ("mount_gen", JsonVal::Int(7)),
            ("durable_seq", JsonVal::Int(1)),
            ("lease_id", JsonVal::Int(1)),
            ("token", JsonVal::s(poison)),
            ("holder", JsonVal::s("t-client")),
            ("path", JsonVal::s(poison)),
            ("reason", JsonVal::s("r")),
        ])
        .to_json_string(),
        "lease_list" => JsonVal::obj(vec![
            ("ok", JsonVal::Bool(true)),
            ("op", JsonVal::s("lease_list")),
            ("mount_gen", JsonVal::Int(7)),
            ("durable_seq", JsonVal::Int(1)),
            (
                "leases",
                JsonVal::Arr(vec![JsonVal::obj(vec![
                    ("lease_id", JsonVal::Int(1)),
                    ("token", JsonVal::s(poison)),
                    ("holder", JsonVal::s(poison)),
                    ("path", JsonVal::s(poison)),
                    ("reason", JsonVal::s("r")),
                ])]),
            ),
        ])
        .to_json_string(),
        other => panic!("unexpected ffsd op: {other}"),
    });
    let mut ffsd_sh = ffsd.shell().expect("connect fake ffsd");
    for cmd in [
        "fos watch register /d",
        "fos watch poll 1",
        "fos fs-lease acquire /d",
        "fos fs-lease list",
    ] {
        let txt = ffsd_sh.eval_script(cmd).expect("eval ffsd text");
        assert_eq!(
            txt.exit_code, 0,
            "{cmd}: exit={} err={:?}",
            txt.exit_code, txt.stderr
        );
        assert_text_filtered(cmd, &txt.stdout);

        let js = ffsd_sh
            .eval_script(&format!("{cmd} --json"))
            .expect("eval ffsd json");
        assert_eq!(
            js.exit_code, 0,
            "{cmd} --json: exit={} err={:?}",
            js.exit_code, js.stderr
        );
        drop(assert_json_escaped_and_intact(
            &format!("{cmd} --json"),
            &js.stdout,
        ));
    }
    for err_cmd in ["fos watch close 1", "fos fs-lease release 1"] {
        let err_res = ffsd_sh.eval_script(err_cmd).expect("eval ffsd err");
        assert_ne!(err_res.exit_code, 0);
        assert_text_filtered(err_cmd, &err_res.stderr);
    }

    // 3. `stat` and `find` follow the same terminal/pipe rule as `ls`, and escape errors on stderr.
    let base = std::env::temp_dir().join(format!("fos-stat-vis-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir stat base");
    let img = base.join("stat_vis.ext4");
    {
        let mut vol = Ext4Volume::create_file(&img, 64, "statvis").expect("create stat img");
        vol.mkdir("/d").expect("mkdir /d");
        vol.write_file(&format!("/d/{poison}"), b"ok")
            .expect("write poisoned file");
    }
    {
        let mut ext_sh = ShellState::with_ext4_root(img.clone()).expect("mount stat img");
        ext_sh.set_stdout_is_terminal(true);
        let tty = ext_sh
            .eval_script(&format!("stat '/d/{poison}'"))
            .expect("stat tty");
        assert_eq!(tty.exit_code, 0, "err={:?}", tty.stderr);
        assert_text_filtered("stat tty", &tty.stdout);

        let piped = ext_sh
            .eval_script(&format!("stat '/d/{poison}' | cat"))
            .expect("stat pipe");
        assert_eq!(piped.exit_code, 0, "err={:?}", piped.stderr);
        assert!(
            piped.stdout.contains(&format!("path=/d/{poison} ")),
            "piped stat must emit raw name: {:?}",
            piped.stdout
        );

        let after_pipe = ext_sh
            .eval_script(&format!("stat '/d/{poison}' | cat; stat '/d/{poison}'"))
            .expect("stat after pipe");
        assert_eq!(after_pipe.exit_code, 0, "err={:?}", after_pipe.stderr);
        let mut lines = after_pipe.stdout.split('\n');
        let first_line = lines.next().expect("first line");
        let second_line = lines.next().expect("second line");
        assert!(
            first_line.contains(poison),
            "piped first line must be raw: {first_line:?}"
        );
        assert_text_filtered("stat after pipe second line", second_line);

        let missing = ext_sh
            .eval_script(&format!("stat '/missing/{poison}'"))
            .expect("stat missing");
        assert_ne!(missing.exit_code, 0);
        assert_text_filtered("stat stderr", &missing.stderr);

        let find_tty = ext_sh.eval_script("find /d").expect("find tty");
        assert_eq!(find_tty.exit_code, 0, "err={:?}", find_tty.stderr);
        assert_text_filtered("find tty", &find_tty.stdout);

        let find_piped = ext_sh.eval_script("find /d | cat").expect("find pipe");
        assert_eq!(find_piped.exit_code, 0, "err={:?}", find_piped.stderr);
        assert!(
            find_piped.stdout.contains(&format!("/d/{poison}\n")),
            "piped find must emit raw name: {:?}",
            find_piped.stdout
        );

        let find_after = ext_sh
            .eval_script("find /d -type f | cat; find /d -type f")
            .expect("find after pipe");
        assert_eq!(find_after.exit_code, 0, "err={:?}", find_after.stderr);
        let mut flines = find_after.stdout.split('\n');
        assert_eq!(flines.next(), Some(format!("/d/{poison}").as_str()));
        assert_text_filtered(
            "find after pipe second line",
            flines.next().expect("second find line"),
        );

        let find_missing = ext_sh
            .eval_script(&format!("find '/missing/{poison}'"))
            .expect("find missing");
        assert_ne!(find_missing.exit_code, 0);
        assert_text_filtered("find stderr", &find_missing.stderr);

        ext_sh.set_stdout_is_terminal(false);
        let non_tty = ext_sh
            .eval_script(&format!("stat '/d/{poison}'"))
            .expect("stat non-tty");
        assert_eq!(non_tty.exit_code, 0, "err={:?}", non_tty.stderr);
        assert!(
            non_tty.stdout.contains(&format!("path=/d/{poison} ")),
            "non-tty stat must emit raw name: {:?}",
            non_tty.stdout
        );
        let find_non_tty = ext_sh.eval_script("find /d").expect("find non-tty");
        assert_eq!(find_non_tty.exit_code, 0, "err={:?}", find_non_tty.stderr);
        assert!(
            find_non_tty.stdout.contains(&format!("/d/{poison}\n")),
            "non-tty find must emit raw name: {:?}",
            find_non_tty.stdout
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fos_sh_refuses_loose_or_symlinked_session_store_and_overlong_real_socket() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use nervec::plane_session::{
        Next, PlaneSession, SESSION_STORE_REFUSED_CODE, UNIX_SOCKET_PATH_MAX_BYTES,
    };
    use std::io::{self, BufRead, BufReader, Write as _};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    let base = PathBuf::from(format!("/tmp/fos-sh-sstore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("create base");
    let sock = base.join("nerve.sock");
    let listener = UnixListener::bind(&sock).expect("bind mock nerve.sock");
    listener
        .set_nonblocking(true)
        .expect("set listener nonblocking");

    let bin = env!("CARGO_BIN_EXE_fos-sh");
    let run_shell = |session_dir: &Path, target_sock: &Path, script: &str| {
        Command::new(bin)
            .env_remove("FOS_NERVE_SOCK")
            .env_remove("FOS_FFSD_SOCK")
            .env("FOS_SESSION_DIR", session_dir)
            .arg("--nerve-sock")
            .arg(target_sock)
            .args(["-c", script])
            .output()
            .expect("invoke fos-sh")
    };

    let assert_store_refused = |label: &str, out: &std::process::Output, want_fix: &str| {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(5),
            "{label}: expected exit 5, got {:?}\nstdout={stdout}\nstderr={stderr}",
            out.status.code()
        );
        let env = parse_json(stdout.trim())
            .unwrap_or_else(|e| panic!("{label}: invalid json ({e}): {stdout}"));
        assert_eq!(
            env.get("ok"),
            Some(&JsonVal::Bool(false)),
            "{label}: {stdout}"
        );
        let err = env.get("error").expect("error object");
        assert_eq!(
            err.get("code").and_then(JsonVal::as_str),
            Some(SESSION_STORE_REFUSED_CODE),
            "{label}: {stdout}"
        );
        assert_eq!(
            err.get("class").and_then(JsonVal::as_str),
            Some("denied"),
            "{label}: {stdout}"
        );
        assert_eq!(
            err.get("wrote").and_then(JsonVal::as_str),
            Some("none"),
            "{label}: {stdout}"
        );
        assert_eq!(
            err.get("retryable").and_then(JsonVal::as_bool),
            Some(false),
            "{label}: {stdout}"
        );
        let fix_cmd = err
            .get("fix")
            .and_then(JsonVal::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("command"))
            .and_then(JsonVal::as_str);
        assert_eq!(fix_cmd, Some(want_fix), "{label}: {stdout}");
    };

    // 1. Group-writable session folder (0o770): exit 5, denied, wrote=none, retryable=false, chmod 700.
    let loose_dir = base.join("loose-dir");
    std::fs::create_dir_all(&loose_dir).expect("create loose dir");
    std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o770))
        .expect("chmod 0770");
    let want_dir_fix = format!("chmod 700 {}", loose_dir.display());
    assert_store_refused(
        "group-writable folder (--json)",
        &run_shell(&loose_dir, &sock, "fos exposure status --json"),
        &want_dir_fix,
    );
    let txt_out = run_shell(&loose_dir, &sock, "fos exposure status");
    assert_eq!(txt_out.status.code(), Some(5));
    let txt_err = String::from_utf8_lossy(&txt_out.stderr);
    assert!(
        txt_err.contains(SESSION_STORE_REFUSED_CODE) && txt_err.contains(&want_dir_fix),
        "text refusal must name code and chmod 700 fix: {txt_err}"
    );
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
        "loose folder must fail before connecting"
    );

    // `fos mcp serve --actor` also maps SessionStoreRefused to exit 5 (denied).
    let mcp_out = Command::new(bin)
        .env("FOS_SESSION_DIR", &loose_dir)
        .args([
            "mcp",
            "serve",
            "--profile",
            base.to_str().expect("base utf8"),
            "--hosted-plane",
            bin,
            "--actor",
            "alice",
        ])
        .output()
        .expect("invoke fos-sh mcp serve with loose session dir");
    assert_eq!(
        mcp_out.status.code(),
        Some(5),
        "mcp serve with loose session dir must exit 5: stderr={}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let mcp_err = String::from_utf8_lossy(&mcp_out.stderr);
    assert!(
        mcp_err.contains(SESSION_STORE_REFUSED_CODE) && mcp_err.contains(&want_dir_fix),
        "mcp serve stderr must name code and chmod 700 fix: {mcp_err}"
    );

    // 2. Group-writable session file (0o660): exit 5 + chmod 600, 0 connections.
    let good_dir = base.join("good-dir");
    std::fs::create_dir_all(&good_dir).expect("create good dir");
    std::fs::set_permissions(&good_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let mut sess =
        PlaneSession::kept_in(Some(good_dir.clone()), &sock, "operator").expect("seed session");
    assert_eq!(
        sess.after(Some("SESSION_REQUIRED")).expect("create file"),
        Next::Introduce
    );
    let sock_dir = std::fs::read_dir(&good_dir)
        .expect("read good_dir")
        .next()
        .expect("sock subdir")
        .expect("entry")
        .path();
    let op_file = sock_dir.join("operator");
    let lock_file = sock_dir.join(".lock");
    std::fs::set_permissions(&op_file, std::fs::Permissions::from_mode(0o660)).expect("chmod 0660");
    let want_file_fix = format!("chmod 600 {}", op_file.display());
    assert_store_refused(
        "group-writable session file",
        &run_shell(&good_dir, &sock, "fos exposure status --json"),
        &want_file_fix,
    );
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
        "loose session file must fail before connecting"
    );

    // 3. Symlink in place of session folder: exit 5 + rm, 0 connections.
    let link_dir = base.join("link-dir");
    symlink(&good_dir, &link_dir).expect("symlink session dir");
    let want_link_fix = format!("rm {}", link_dir.display());
    assert_store_refused(
        "symlink session folder",
        &run_shell(&link_dir, &sock, "fos exposure status --json"),
        &want_link_fix,
    );
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
        "symlink folder must fail before connecting"
    );

    // 4. Group-writable `.lock` hit via `session.after`: also exit 5 + chmod 600.
    std::fs::remove_file(&op_file).expect("remove operator file");
    std::fs::set_permissions(&lock_file, std::fs::Permissions::from_mode(0o660))
        .expect("chmod .lock 0660");
    listener
        .set_nonblocking(false)
        .expect("set listener blocking");
    let srv = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept for session.after check");
        let mut line = String::new();
        BufReader::new(&conn).read_line(&mut line).expect("read");
        let req = parse_json(line.trim()).expect("parse req");
        let req_id = req
            .get("request_id")
            .and_then(JsonVal::as_str)
            .expect("request_id");
        writeln!(
            conn,
            r#"{{"ok":false,"meta":{{"request_id":"{req_id}","posture":"COOPERATIVE_GATE"}},"error":{{"code":"SESSION_REQUIRED","class":"denied","message":"register first","wrote":"none","retryable":false}}}}"#
        )
        .expect("write SESSION_REQUIRED");
    });
    let want_lock_fix = format!("chmod 600 {}", lock_file.display());
    assert_store_refused(
        "group-writable lock file via session.after",
        &run_shell(&good_dir, &sock, "fos exposure status --json"),
        &want_lock_fix,
    );
    srv.join().expect("join session.after server");

    // 5. Absent plane with clean 0o700 session folder keeps TRANSPORT_INTERRUPTED (exit 7, retryable).
    let missing_sock = base.join("missing.sock");
    let absent_out = run_shell(&good_dir, &missing_sock, "fos exposure status --json");
    let absent_stdout = String::from_utf8_lossy(&absent_out.stdout);
    assert_eq!(
        absent_out.status.code(),
        Some(7),
        "absent plane must keep exit 7: {absent_stdout}"
    );
    let absent_env = parse_json(absent_stdout.trim()).expect("parse absent json");
    let absent_err = absent_env.get("error").expect("absent error");
    assert_eq!(
        absent_err.get("code").and_then(JsonVal::as_str),
        Some("TRANSPORT_INTERRUPTED")
    );
    assert_eq!(
        absent_err.get("class").and_then(JsonVal::as_str),
        Some("unavailable")
    );
    assert_eq!(
        absent_err.get("retryable").and_then(JsonVal::as_bool),
        Some(true)
    );

    // 6. Short symlink to overlong real socket path refuses with SOCKET_PATH_TOO_LONG naming real path & len.
    let long_dir = base.join("l".repeat(UNIX_SOCKET_PATH_MAX_BYTES + 20));
    std::fs::create_dir_all(&long_dir).expect("create long dir");
    let real_sock = long_dir.join("nerve.sock");
    std::fs::write(&real_sock, "").expect("create real target");
    let canon_real = std::fs::canonicalize(&real_sock).expect("canon real target");
    let real_len = canon_real.as_os_str().as_bytes().len();
    assert!(real_len > UNIX_SOCKET_PATH_MAX_BYTES);
    let short_link = base.join("n.sock");
    symlink(&real_sock, &short_link).expect("symlink n.sock -> overlong target");
    let long_out = run_shell(&good_dir, &short_link, "fos exposure status --json");
    let long_stdout = String::from_utf8_lossy(&long_out.stdout);
    assert_eq!(
        long_out.status.code(),
        Some(2),
        "short symlink to overlong real path must exit 2: {long_stdout}"
    );
    let long_env = parse_json(long_stdout.trim()).expect("parse long error json");
    let long_err = long_env.get("error").expect("long error");
    assert_eq!(
        long_err.get("code").and_then(JsonVal::as_str),
        Some("SOCKET_PATH_TOO_LONG")
    );
    assert_eq!(
        long_err.get("class").and_then(JsonVal::as_str),
        Some("usage")
    );
    assert_eq!(
        long_err.get("wrote").and_then(JsonVal::as_str),
        Some("none")
    );
    assert_eq!(
        long_err.get("retryable").and_then(JsonVal::as_bool),
        Some(false)
    );
    let long_msg = long_err
        .get("message")
        .and_then(JsonVal::as_str)
        .expect("long error message");
    assert!(
        long_msg.contains(&canon_real.display().to_string()),
        "refusal must name real path: {long_msg}"
    );
    assert!(
        long_msg.contains(&real_len.to_string()),
        "refusal must name real length: {long_msg}"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fos_situation_refuses_unsafe_session_store_and_read_only_malformed_reply_reports_wrote_none() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use nervec::plane_session::{Next, PlaneSession, SESSION_STORE_REFUSED_CODE};
    use std::io::{self, BufRead, BufReader, Write as _};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::process::Command;

    let base = PathBuf::from(format!("/tmp/fos-sh-sit-ro-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&base));
    std::fs::create_dir_all(&base).expect("create base");
    let sock = base.join("nerve.sock");
    let listener = UnixListener::bind(&sock).expect("bind mock sock");
    listener.set_nonblocking(true).expect("set nonblocking");

    let bin = env!("CARGO_BIN_EXE_fos-sh");
    let run_shell = |session_dir: &Path, script: &str| {
        Command::new(bin)
            .env_remove("FOS_NERVE_SOCK")
            .env_remove("FOS_FFSD_SOCK")
            .env("FOS_SESSION_DIR", session_dir)
            .arg("--nerve-sock")
            .arg(&sock)
            .args(["-c", script])
            .output()
            .expect("invoke fos-sh")
    };

    // 1. `fos situation` (text and `--json`) refuses 0755 dir, 0644 file, and symlinked dir
    //    with exit 5 (`SESSION_STORE_REFUSED`, `denied`, `wrote="none"`, `retryable=false`)
    //    and makes zero connections to the plane.
    let dir_755 = base.join("dir-755");
    std::fs::create_dir(&dir_755).expect("mkdir 755");
    std::fs::set_permissions(&dir_755, std::fs::Permissions::from_mode(0o755)).expect("chmod 755");
    let want_755_fix = format!("chmod 700 {}", dir_755.display());

    let sit_json = run_shell(&dir_755, "fos situation --json");
    assert_eq!(
        sit_json.status.code(),
        Some(5),
        "fos situation --json on 0755 store must exit 5: out={} err={}",
        String::from_utf8_lossy(&sit_json.stdout),
        String::from_utf8_lossy(&sit_json.stderr)
    );
    let env = parse_json(String::from_utf8_lossy(&sit_json.stdout).trim()).expect("parse json");
    let err = env.get("error").expect("error object");
    assert_eq!(
        err.get("code").and_then(JsonVal::as_str),
        Some(SESSION_STORE_REFUSED_CODE)
    );
    assert_eq!(err.get("class").and_then(JsonVal::as_str), Some("denied"));
    assert_eq!(err.get("wrote").and_then(JsonVal::as_str), Some("none"));
    assert_eq!(err.get("retryable").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        err.get("fix")
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
            .and_then(|f| f.get("command"))
            .and_then(JsonVal::as_str),
        Some(want_755_fix.as_str())
    );

    let sit_txt = run_shell(&dir_755, "fos situation");
    assert_eq!(sit_txt.status.code(), Some(5));
    let sit_err = String::from_utf8_lossy(&sit_txt.stderr);
    assert!(
        sit_err.contains(SESSION_STORE_REFUSED_CODE) && sit_err.contains(&want_755_fix),
        "fos situation text refusal missing code/fix: {sit_err}"
    );

    let good_dir = base.join("good-dir");
    std::fs::create_dir(&good_dir).expect("mkdir good");
    std::fs::set_permissions(&good_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let mut sess =
        PlaneSession::kept_in(Some(good_dir.clone()), &sock, "operator").expect("seed session");
    assert_eq!(
        sess.after(Some("SESSION_REQUIRED")).expect("write secret"),
        Next::Introduce
    );
    let sock_dir = std::fs::read_dir(&good_dir)
        .expect("read good")
        .next()
        .expect("sock_dir")
        .expect("entry")
        .path();
    let op_file = sock_dir.join("operator");
    std::fs::set_permissions(&op_file, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let sit_644 = run_shell(&good_dir, "fos situation --json");
    assert_eq!(sit_644.status.code(), Some(5));
    let env_644 = parse_json(String::from_utf8_lossy(&sit_644.stdout).trim()).expect("parse 644");
    assert_eq!(
        env_644
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonVal::as_str),
        Some(SESSION_STORE_REFUSED_CODE)
    );
    assert_eq!(
        env_644
            .get("error")
            .and_then(|e| e.get("fix"))
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
            .and_then(|f| f.get("command"))
            .and_then(JsonVal::as_str),
        Some(format!("chmod 600 {}", op_file.display()).as_str())
    );
    std::fs::set_permissions(&op_file, std::fs::Permissions::from_mode(0o600)).expect("restore");

    let link_dir = base.join("link-dir");
    symlink(&good_dir, &link_dir).expect("symlink dir");
    let sit_sym = run_shell(&link_dir, "fos situation --json");
    assert_eq!(sit_sym.status.code(), Some(5));
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
        "unsafe session store must fail before connecting"
    );

    // 2. Read-only malformed replies emit exit 14 with `wrote == "none"`, and `fos situation`
    //    on lost `session.register` reply exits 11 (`OUTCOME_UNKNOWN`, `wrote == "unknown"`).
    listener.set_nonblocking(false).expect("set blocking");
    let srv = std::thread::spawn(move || {
        // 4 read-only malformed replies: exposure.status, mail.inbox, secret.list (before rotate),
        // and dry-run service.stop; then 2 connections for situation's SESSION_REQUIRED + EOF on session.register.
        for step in 0..6 {
            let (mut conn, _) = listener.accept().expect("accept client");
            let mut line = String::new();
            BufReader::new(conn.try_clone().expect("clone"))
                .read_line(&mut line)
                .expect("read req");
            let req = parse_json(line.trim()).expect("parse req");
            let req_id = req
                .get("request_id")
                .and_then(JsonVal::as_str)
                .expect("request_id");
            let method = req.get("method").and_then(JsonVal::as_str).expect("method");
            match step {
                0..=3 => {
                    writeln!(
                        conn,
                        r#"{{"ok":true,"meta":{{"request_id":"{req_id}","posture":"COOPERATIVE_GATE"}},"data":{{}}}}"#
                    )
                    .expect("write empty malformed data");
                }
                4 => {
                    assert_eq!(method, "service.list");
                    writeln!(
                        conn,
                        r#"{{"ok":false,"meta":{{"request_id":"{req_id}","posture":"COOPERATIVE_GATE"}},"error":{{"code":"SESSION_REQUIRED","class":"denied","message":"register first","wrote":"none","retryable":false}}}}"#
                    )
                    .expect("write SESSION_REQUIRED");
                }
                _ => {
                    assert_eq!(method, "session.register");
                    drop(conn);
                }
            }
        }
    });

    for cmd in [
        "fos exposure status --json",
        "fos mail inbox --json",
        "echo nextsecret | fos secret rotate s1 --json",
        "fos service stop svc1 --dry-run --json",
    ] {
        let out = run_shell(&good_dir, cmd);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(14),
            "`{cmd}` malformed reply must exit 14: out={stdout} err={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rep = parse_json(stdout.trim()).expect("parse malformed json");
        let e = rep.get("error").expect("error");
        assert_eq!(
            e.get("code").and_then(JsonVal::as_str),
            Some("MALFORMED_REPLY"),
            "{cmd}: {stdout}"
        );
        assert_eq!(
            e.get("class").and_then(JsonVal::as_str),
            Some("integrity"),
            "{cmd}: {stdout}"
        );
        assert_eq!(
            e.get("wrote").and_then(JsonVal::as_str),
            Some("none"),
            "read-only `{cmd}` malformed reply must report wrote=none: {stdout}"
        );
        assert_eq!(
            e.get("retryable").and_then(JsonVal::as_bool),
            Some(false),
            "{cmd}: {stdout}"
        );
    }

    let fresh_dir = base.join("fresh-sit");
    let sit_lost = run_shell(&fresh_dir, "fos situation --json");
    let sit_lost_out = String::from_utf8_lossy(&sit_lost.stdout);
    assert_eq!(
        sit_lost.status.code(),
        Some(11),
        "fos situation with lost session.register must exit 11: out={sit_lost_out} err={}",
        String::from_utf8_lossy(&sit_lost.stderr)
    );
    let sit_lost_env = parse_json(sit_lost_out.trim()).expect("parse sit_lost json");
    let sit_lost_err = sit_lost_env.get("error").expect("error");
    assert_eq!(
        sit_lost_err.get("code").and_then(JsonVal::as_str),
        Some("OUTCOME_UNKNOWN")
    );
    assert_eq!(
        sit_lost_err.get("class").and_then(JsonVal::as_str),
        Some("unknown_outcome")
    );
    assert_eq!(
        sit_lost_err.get("wrote").and_then(JsonVal::as_str),
        Some("unknown")
    );
    assert_eq!(
        sit_lost_err.get("retryable").and_then(JsonVal::as_bool),
        Some(false)
    );
    let sit_lost_msg = sit_lost_err
        .get("message")
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    assert!(
        sit_lost_msg.contains("TRANSPORT_INTERRUPTED")
            && sit_lost_msg.contains("the request was not sent")
            && sit_lost_msg.contains("session may remain open"),
        "unexpected sit_lost message: {sit_lost_msg:?}"
    );
    assert_eq!(
        sit_lost_err
            .get("fix")
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
            .and_then(|f| f.get("command"))
            .and_then(JsonVal::as_str),
        Some("fos atlas query --agent operator --json")
    );
    srv.join().expect("join server");

    drop(std::fs::remove_dir_all(&base));
}

#[test]
fn fos_sh_connects_to_pinned_canonical_socket_and_creates_private_store_under_umask() {
    use fos_sh::plane_client::{JsonVal, parse_json};
    use std::io::{self, BufRead, BufReader, Write as _};
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::process::Command;

    let base = PathBuf::from(format!("/tmp/fos-sh-pin-umask-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&base));
    let dir_a = base.join("a");
    let dir_b = base.join("b");
    std::fs::create_dir_all(&dir_a).expect("mkdir a");
    std::fs::create_dir_all(&dir_b).expect("mkdir b");
    let sock_a = dir_a.join("nerve.sock");
    let sock_b = dir_b.join("nerve.sock");
    let listener_a = UnixListener::bind(&sock_a).expect("bind sock_a");
    let listener_b = UnixListener::bind(&sock_b).expect("bind sock_b");
    listener_b.set_nonblocking(true).expect("b nonblocking");

    let link = base.join("link.sock");
    symlink(&sock_a, &link).expect("symlink link -> sock_a");
    let link_for_srv = link.clone();
    let sock_b_for_srv = sock_b.clone();

    let srv = std::thread::spawn(move || {
        let mut registered: Option<String> = None;
        for step in 0..3 {
            let (mut conn, _) = listener_a.accept().expect("accept on sock_a");
            let mut line = String::new();
            BufReader::new(conn.try_clone().expect("clone"))
                .read_line(&mut line)
                .expect("read req");
            let req = parse_json(line.trim()).expect("parse req");
            let req_id = req
                .get("request_id")
                .and_then(JsonVal::as_str)
                .expect("request_id");
            let method = req.get("method").and_then(JsonVal::as_str).expect("method");
            let sess = req
                .get("session")
                .and_then(JsonVal::as_str)
                .map(str::to_string);
            let reply = match step {
                0 => {
                    assert_eq!(method, "exposure.status");
                    std::fs::remove_file(&link_for_srv).expect("unlink link");
                    symlink(&sock_b_for_srv, &link_for_srv).expect("repoint link -> sock_b");
                    format!(
                        r#"{{"ok":false,"meta":{{"request_id":"{req_id}","posture":"COOPERATIVE_GATE"}},"error":{{"code":"SESSION_REQUIRED","class":"denied","message":"register first","wrote":"none","retryable":false}}}}"#
                    )
                }
                1 => {
                    assert_eq!(method, "session.register");
                    registered = sess;
                    assert!(registered.is_some());
                    format!(
                        r#"{{"ok":true,"meta":{{"request_id":"{req_id}","posture":"COOPERATIVE_GATE"}},"data":{{"session_id":"s1"}}}}"#
                    )
                }
                _ => {
                    assert_eq!(method, "exposure.status");
                    assert_eq!(sess, registered);
                    format!(
                        r#"{{"ok":true,"meta":{{"request_id":"{req_id}","posture":"COOPERATIVE_GATE"}},"data":{{"available":200,"spent":0,"unsettled_exposure_total":0,"conserved":true,"live_capture_seq":1}}}}"#
                    )
                }
            };
            writeln!(conn, "{reply}").expect("write reply");
        }
    });

    let bin = env!("CARGO_BIN_EXE_fos-sh");
    let store = base.join("umask-store");
    let out = Command::new("sh")
        .args([
            "-c",
            "umask 0277; exec \"$@\"",
            "_",
            bin,
            "--nerve-sock",
            link.to_str().expect("link utf8"),
            "-c",
            "fos exposure status --json",
        ])
        .env_remove("FOS_NERVE_SOCK")
        .env_remove("FOS_FFSD_SOCK")
        .env("FOS_SESSION_DIR", &store)
        .output()
        .expect("run fos-sh under umask 0277");
    assert_eq!(
        out.status.code(),
        Some(0),
        "fos-sh under umask 0277 on pinned socket must succeed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    srv.join().expect("join sock_a server");
    assert!(
        matches!(listener_b.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
        "sock_b must receive zero connections after link repoint"
    );

    assert_eq!(
        std::fs::symlink_metadata(&store)
            .expect("stat store")
            .mode()
            & 0o777,
        0o700
    );
    let sock_dir = std::fs::read_dir(&store)
        .expect("read store")
        .next()
        .expect("sock_dir")
        .expect("entry")
        .path();
    assert_eq!(
        std::fs::symlink_metadata(&sock_dir)
            .expect("stat sock_dir")
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(sock_dir.join(".lock"))
            .expect("stat .lock")
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::symlink_metadata(sock_dir.join("operator"))
            .expect("stat operator")
            .mode()
            & 0o777,
        0o600
    );

    drop(std::fs::remove_dir_all(&base));
}
