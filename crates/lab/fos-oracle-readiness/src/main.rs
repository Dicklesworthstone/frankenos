//! `fos-oracle-readiness` CLI entrypoint (`LAB.11` `fos-t6oo6`, `LAB.04` `fos-3iml4` / `fos-wse`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use fos_oracle_readiness::g1::{G1OracleReport, run_g1_case};
use fos_oracle_readiness::{
    HandWorkedReport, SeededFaultReport, VALID_PAGE_SIZES, run_fos_1iq_double_refund,
    run_fos_lt0_controls, run_fos_ofj_controls, run_fos_vfw_foreign_reference_survival,
    run_fos_vfw_omitted_retained_mapping, run_hand_worked_12_unit_trace,
};
use std::env;
use std::process::ExitCode;

fn jesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_hand_worked(rep: &HandWorkedReport) -> String {
    let steps_json: Vec<String> = rep
        .steps
        .iter()
        .map(|s| {
            format!(
                "{{\"step\":{},\"op\":{},\"reply\":{},\"root_free\":{},\"root_spent\":{},\"child_phase\":{},\"oracle\":{}}}",
                s.step,
                jesc(&s.op_name),
                jesc(&s.reply_name),
                s.root_free,
                s.root_spent,
                jesc(&s.child_phase),
                jesc(&s.oracle_verdict)
            )
        })
        .collect();
    format!(
        "{{\"status\":{},\"evidence_class\":\"Simulated\",\"page_size\":{},\"root_free\":{},\"root_spent\":{},\"root_escrow\":{},\"child_live_resources\":{},\"child_tombstone_verified\":{},\"closed_tombstones\":{},\"step_count\":{},\"trace_sha256\":{},\"steps\":[{}]}}",
        jesc(rep.status),
        rep.page_size,
        rep.root_free,
        rep.root_spent,
        rep.root_escrow,
        rep.child_live_resources,
        rep.child_tombstone_verified,
        rep.closed_tombstones,
        rep.steps.len(),
        jesc(&rep.trace_sha256),
        steps_json.join(",")
    )
}

fn format_seeded_fault(rep: &SeededFaultReport) -> String {
    let owner = match rep.missing_owner {
        Some(id) => id.to_string(),
        None => "null".to_string(),
    };
    format!(
        "{{\"status\":{},\"evidence_class\":\"Simulated\",\"unit\":{},\"control\":{},\"page_size\":{},\"detected\":{},\"failing_step\":{},\"expected_fault\":{},\"observed_fault\":{},\"missing_owner\":{},\"trace_sha256\":{}}}",
        jesc(if rep.detected { "passed" } else { "failed" }),
        jesc(rep.unit),
        jesc(rep.control_id),
        rep.page_size,
        rep.detected,
        rep.failing_step,
        jesc(rep.expected_fault),
        jesc(&rep.observed_fault),
        owner,
        jesc(&rep.trace_sha256),
    )
}

fn parse_page_size_arg(args: &[String]) -> Result<u32, String> {
    if args.is_empty() {
        return Ok(4096);
    }
    if args.len() == 2 && args[0] == "--page-size" {
        let val = args[1]
            .parse::<u32>()
            .map_err(|_| format!("invalid --page-size `{}`", args[1]))?;
        if VALID_PAGE_SIZES.contains(&val) {
            return Ok(val);
        }
        return Err(format!(
            "unsupported --page-size `{val}` (expected 4096 or 16384)"
        ));
    }
    Err(format!("unexpected arguments: {args:?}"))
}

fn cmd_lab11_trace(args: &[String]) -> ExitCode {
    let page_size = match parse_page_size_arg(args) {
        Ok(ps) => ps,
        Err(msg) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                jesc(&msg)
            );
            return ExitCode::from(2);
        }
    };
    match run_hand_worked_12_unit_trace(page_size) {
        Ok(rep) => {
            println!("{}", format_hand_worked(&rep));
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!(
                "{{\"status\":\"failed\",\"evidence_class\":\"Simulated\",\"page_size\":{page_size},\"message\":{}}}",
                jesc(&e)
            );
            ExitCode::from(1)
        }
    }
}

fn cmd_lab04_row(args: &[String]) -> ExitCode {
    let Some((row, rest)) = args.split_first() else {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"usage: fos-oracle-readiness lab04-row <fos-vfw|fos-vfw-pos|fos-1iq|fos-lt0|fos-ofj> [--page-size 4096|16384]\"}}"
        );
        return ExitCode::from(2);
    };
    let page_size = match parse_page_size_arg(rest) {
        Ok(ps) => ps,
        Err(msg) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                jesc(&msg)
            );
            return ExitCode::from(2);
        }
    };

    match row.as_str() {
        "fos-vfw-pos" => match run_fos_vfw_foreign_reference_survival() {
            Ok(()) => {
                println!(
                    "{{\"status\":\"passed\",\"evidence_class\":\"Simulated\",\"unit\":\"fos-vfw\",\"control\":\"foreign-reference-survival\",\"page_size\":{page_size}}}"
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!(
                    "{{\"status\":\"failed\",\"evidence_class\":\"Simulated\",\"unit\":\"fos-vfw\",\"message\":{}}}",
                    jesc(&e)
                );
                ExitCode::from(1)
            }
        },
        "fos-vfw" => match run_fos_vfw_omitted_retained_mapping(page_size) {
            Ok(rep) => {
                let ok = rep.detected;
                println!("{}", format_seeded_fault(&rep));
                if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(e) => {
                println!(
                    "{{\"status\":\"failed\",\"evidence_class\":\"Simulated\",\"unit\":\"fos-vfw\",\"message\":{}}}",
                    jesc(&e)
                );
                ExitCode::from(1)
            }
        },
        "fos-1iq" => match run_fos_1iq_double_refund(page_size) {
            Ok(rep) => {
                let ok = rep.detected;
                println!("{}", format_seeded_fault(&rep));
                if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(e) => {
                println!(
                    "{{\"status\":\"failed\",\"evidence_class\":\"Simulated\",\"unit\":\"fos-1iq\",\"message\":{}}}",
                    jesc(&e)
                );
                ExitCode::from(1)
            }
        },
        "fos-lt0" => match run_fos_lt0_controls(page_size) {
            Ok((a, b)) => {
                let ok = a.detected && b.detected;
                println!(
                    "{{\"status\":{},\"evidence_class\":\"Simulated\",\"unit\":\"fos-lt0\",\"page_size\":{page_size},\"controls\":[{},{}]}}",
                    jesc(if ok { "passed" } else { "failed" }),
                    format_seeded_fault(&a),
                    format_seeded_fault(&b)
                );
                if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(e) => {
                println!(
                    "{{\"status\":\"failed\",\"evidence_class\":\"Simulated\",\"unit\":\"fos-lt0\",\"message\":{}}}",
                    jesc(&e)
                );
                ExitCode::from(1)
            }
        },
        "fos-ofj" => match run_fos_ofj_controls(page_size) {
            Ok((a, b, c)) => {
                let ok = a.detected && b.detected && c.detected;
                println!(
                    "{{\"status\":{},\"evidence_class\":\"Simulated\",\"unit\":\"fos-ofj\",\"page_size\":{page_size},\"controls\":[{},{},{}]}}",
                    jesc(if ok { "passed" } else { "failed" }),
                    format_seeded_fault(&a),
                    format_seeded_fault(&b),
                    format_seeded_fault(&c)
                );
                if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(e) => {
                println!(
                    "{{\"status\":\"failed\",\"evidence_class\":\"Simulated\",\"unit\":\"fos-ofj\",\"message\":{}}}",
                    jesc(&e)
                );
                ExitCode::from(1)
            }
        },
        other => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                jesc(&format!("unknown LAB.04 unit row `{other}`"))
            );
            ExitCode::from(2)
        }
    }
}

fn format_g1_report(rep: &G1OracleReport) -> String {
    let fail_step = match rep.failing_step {
        Some(s) => s.to_string(),
        None => "null".to_string(),
    };
    let exp_fault = match rep.expected_fault {
        Some(f) => jesc(f),
        None => "null".to_string(),
    };
    let obs_fault = match &rep.observed_fault {
        Some(f) => jesc(f),
        None => "null".to_string(),
    };
    format!(
        "{{\"status\":{},\"evidence_class\":\"FixtureReadiness\",\"unit\":{},\"case_id\":{},\"page_size\":{},\"expects_fault\":{},\"passed\":{},\"failing_step\":{},\"expected_fault\":{},\"observed_fault\":{},\"expected_state\":{},\"observed_state\":{},\"step_count\":{},\"trace_sha256\":{}}}",
        jesc(if rep.passed { "passed" } else { "failed" }),
        jesc(rep.unit),
        jesc(rep.case_id),
        rep.page_size,
        rep.expects_fault,
        rep.passed,
        fail_step,
        exp_fault,
        obs_fault,
        jesc(&rep.expected_state),
        jesc(&rep.observed_state),
        rep.step_count,
        jesc(&rep.trace_sha256),
    )
}

fn cmd_lab04_g1(args: &[String]) -> ExitCode {
    let Some(case_id) = args.first() else {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"usage: fos-oracle-readiness lab04-g1 <case-id>\"}}"
        );
        return ExitCode::from(2);
    };
    if args.len() != 1 {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"unexpected trailing args for lab04-g1\"}}"
        );
        return ExitCode::from(2);
    }
    match run_g1_case(case_id) {
        Ok(rep) => {
            println!("{}", format_g1_report(&rep));
            if rep.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(msg) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                jesc(&msg)
            );
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"arguments must be valid UTF-8\"}}"
                );
                return ExitCode::from(2);
            }
        }
    }
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: fos-oracle-readiness <lab11-trace|lab04-row|lab04-g1> ...");
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "lab11-trace" => cmd_lab11_trace(rest),
        "lab04-row" => cmd_lab04_row(rest),
        "lab04-g1" => cmd_lab04_g1(rest),
        other => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                jesc(&format!("unknown subcommand `{other}`"))
            );
            ExitCode::from(2)
        }
    }
}
