//! `RUN.01 G3` (`fos-2bgmd`: `fos-b9yp`, `fos-owp7`, `fos-jqm8`, `fos-46tm`, `fos-x1v6`):
//! Native FrankenOS shell (`fos-sh`) with POSIX parser, funded job regions, `.nerve`-driven
//! completion with injection-safe quoting, and `FOS-INV-04` quiescence.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod completion;
pub mod exec;
pub mod ext4_volume;
pub mod ffsd_client;
pub mod guest;
pub mod job_region;
pub mod parser;
pub mod plane_client;

use crate::completion::{
    LineEditor, complete_line, load_nerve_dir, parse_nerve_schema,
    verify_completion_no_substitution,
};
use crate::exec::ShellState;
use crate::job_region::{
    JobBudget, JobError, JobRegion, ReversibilityClass, SIGINT_EXIT_CODE, StageSpec,
};
use std::path::Path;

/// Run all four `RUN.01` unit contracts (`fos-b9yp`, `fos-owp7`, `fos-jqm8`, `fos-46tm`)
/// and return a canonical JSON report string with zero leaked canary material.
pub fn run_run01_self_test(nerve_dir: Option<&Path>, canary: &str) -> String {
    // 1. fos-b9yp: nested command substitutions with quoted delimiters & exact argument boundaries
    let mut sh = ShellState::new();
    let nested_script = r#"printf '<%s>\n' "alpha $(printf '%s' 'b | c; d')" "" "outer $(printf '%s' "mid $(printf '%s' 'inner | ) x')")""#;
    let b9yp_res = sh.eval_script(nested_script);
    let expected_b9yp = "<alpha b | c; d>\n<>\n<outer mid inner | ) x>\n";
    let fos_b9yp = matches!(
        b9yp_res,
        Ok(ref r) if r.exit_code == 0 && r.stdout == expected_b9yp
    );

    // 2. fos-owp7: mid-pipeline admission failure retires EVERY started stage, pipe, and reservation
    let mut region_fail = JobRegion::new(
        100,
        JobBudget {
            max_stages: 4,
            max_pipes: 4,
            max_memory_bytes: 256,
            cancel_cleanup_steps: 16,
        },
    );
    let stages_fail = vec![
        StageSpec {
            name: "cat".into(),
            memory_bytes: 100,
            reversibility: ReversibilityClass::R0Read,
            warden_approved: true,
            blocked_reader: false,
            dry_run: false,
        },
        StageSpec {
            name: "grep".into(),
            memory_bytes: 100,
            reversibility: ReversibilityClass::R0Read,
            warden_approved: true,
            blocked_reader: false,
            dry_run: false,
        },
        StageSpec {
            name: "wc".into(),
            memory_bytes: 100, // exceeds remaining 56 bytes!
            reversibility: ReversibilityClass::R0Read,
            warden_approved: true,
            blocked_reader: false,
            dry_run: false,
        },
    ];
    let admit_err = region_fail.start_pipeline(&stages_fail);
    let fos_owp7 = matches!(
        admit_err,
        Err(JobError::MemoryBudgetExceeded { stage: 2, .. })
    ) && region_fail.assert_quiescent().is_ok()
        && region_fail.active_stages() == 0
        && region_fail.open_pipes() == 0
        && region_fail.active_reservations() == 0
        && region_fail.reserved_bytes() == 0
        && matches!(
            region_fail.reject_disown(),
            Err(JobError::DisownForbiddenUsePersistRegion)
        );

    // 3. fos-jqm8: .nerve completion + whitespace/substitution path completion stays ONE safe arg + redacts history
    let (nerve_load_ok, nerve_specs) = match nerve_dir {
        Some(d) => match load_nerve_dir(d) {
            Ok(specs) => (!specs.is_empty(), specs),
            Err(_) => (false, Vec::new()),
        },
        None => (
            true,
            parse_nerve_schema(
                "interface fos.lease@1;\nservice Lease {\n  /// Acquire lease\n  method acquire(dir: DirHandle, rel_path: RelPath) -> Lease {\n    effect R1;\n    dry_run;\n  }\n}\n",
            ),
        ),
    };
    let nerve_cands = complete_line("fos lease acq", &nerve_specs, &[]);
    let nerve_ok = nerve_load_ok && nerve_cands.iter().any(|c| c.display == "acquire");

    let evil_path = "my notes $(echo PWNED) 'quoted'.txt";
    let path_cands = complete_line("printf '<%s>' my", &nerve_specs, &[evil_path]);
    let mut editor = LineEditor::new("printf '<%s>' my");
    let accepted = path_cands
        .first()
        .map(|c| editor.accept_completion(c))
        .unwrap_or_default();
    let parsed_argc = verify_completion_no_substitution(&accepted).ok();
    let mut sh_comp = ShellState::new();
    let comp_exec = sh_comp.eval_script(&accepted).ok();
    let expected_comp_out = format!("<{evil_path}>");
    let mut hist_editor = LineEditor::new(&format!("TOKEN={canary} fos lease list"));
    let redacted_hist = hist_editor.commit_history(&[canary]);
    let fos_jqm8 = nerve_ok
        && parsed_argc == Some(3)
        && comp_exec
            .as_ref()
            .is_some_and(|r| r.exit_code == 0 && r.stdout == expected_comp_out)
        && !redacted_hist.contains(canary);

    // 4. fos-46tm: interrupt pipeline with blocked reader -> exit 130 (128+SIGINT) + full job region quiescence
    let mut region_int = JobRegion::new(
        200,
        JobBudget {
            max_stages: 4,
            max_pipes: 4,
            max_memory_bytes: 1024,
            cancel_cleanup_steps: 16,
        },
    );
    let stages_int = vec![
        StageSpec {
            name: "producer".into(),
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
    let int_started = region_int.start_pipeline(&stages_int).is_ok();
    let int_outcome = region_int.finish_pipeline(true, &[0, 0], true);
    let fos_46tm = int_started
        && int_outcome.exit_code == SIGINT_EXIT_CODE
        && int_outcome.interrupted
        && int_outcome.quiescent
        && int_outcome.stages_retired == 2
        && int_outcome.pipes_closed == 1
        && int_outcome.reservations_retired == 2;

    let all_passed = fos_b9yp && fos_owp7 && fos_jqm8 && fos_46tm;
    format!(
        "{{\"all_passed\":{all_passed},\"embedding\":\"Hosted\",\"fos_46tm\":{fos_46tm},\"fos_b9yp\":{fos_b9yp},\"fos_jqm8\":{fos_jqm8},\"fos_owp7\":{fos_owp7},\"nerve_methods\":{},\"sigint_exit_code\":{SIGINT_EXIT_CODE}}}",
        nerve_specs.len()
    )
}
