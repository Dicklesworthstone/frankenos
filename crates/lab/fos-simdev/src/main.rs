//! `fos-simdev` CLI entrypoint (`LAB.03` G0: `fos-e26jf`, `fos-8x4`, `fos-f7f`, `fos-beg`).
#![forbid(unsafe_code)]

use fos_simdev::faults::{
    CompletionSide, FAULT_RESPONSE_TABLE, FaultClass, FaultPlan, FaultRule, execute_boot_plan,
};
use std::env;
use std::fs;
use std::path::PathBuf;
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

fn print_report(rep: &fos_simdev::faults::BootTraceReport) {
    let evs: Vec<String> = rep.events.iter().map(|e| jesc(e)).collect();
    let miss: Vec<String> = rep
        .missing_completions
        .iter()
        .map(ToString::to_string)
        .collect();
    let ef = match &rep.earliest_fault {
        Some(f) => jesc(f),
        None => "null".to_string(),
    };
    println!(
        "{{\"status\":{},\"evidence_class\":\"Simulated\",\"plan_sha256\":{},\"trace_sha256\":{},\"earliest_fault\":{},\"missing_completions\":[{}],\"event_count\":{},\"events\":[{}]}}",
        jesc(rep.status),
        jesc(&rep.plan_sha256),
        jesc(&rep.trace_sha256),
        ef,
        miss.join(","),
        rep.events.len(),
        evs.join(","),
    );
}

fn clean_boot_plan() -> FaultPlan {
    FaultPlan {
        schema: 1,
        seed: 0x4c41_4233,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: Vec::new(),
    }
}

fn entropy_exhaust_plan() -> FaultPlan {
    FaultPlan {
        schema: 1,
        seed: 0x4c41_4233,
        // Only 8 bytes supplied while scheduled IRQ 0x30 requests 16 bytes -> EntropyExhausted.
        entropy_hex: "0011223344556677".to_string(),
        deadline_tick: 20,
        rules: Vec::new(),
    }
}

fn drop_boot_response_plan() -> FaultPlan {
    FaultPlan {
        schema: 1,
        seed: 0x4c41_4233,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: vec![FaultRule {
            device: "boot-block".to_string(),
            request_id: 1,
            class: FaultClass::LostCompletion,
            side: CompletionSide::PreCompletion,
            delay_ticks: 0,
        }],
    }
}

fn post_completion_torn_write_plan() -> FaultPlan {
    FaultPlan {
        schema: 1,
        seed: 0x4c41_4233,
        entropy_hex: "00112233445566778899aabbccddeeff".to_string(),
        deadline_tick: 20,
        rules: vec![FaultRule {
            device: "boot-block".to_string(),
            request_id: 1,
            class: FaultClass::TornWrite,
            side: CompletionSide::PostCompletion,
            delay_ticks: 0,
        }],
    }
}

fn parse_save_plan_flag(args: &[String]) -> Result<Option<PathBuf>, String> {
    if args.is_empty() {
        return Ok(None);
    }
    if args.len() == 2 && args[0] == "--save-plan" {
        return Ok(Some(PathBuf::from(&args[1])));
    }
    Err(format!("unexpected arguments: {args:?}"))
}

fn cmd_run_plan(plan: &FaultPlan, save_path: Option<PathBuf>) -> ExitCode {
    if let Some(dest) = save_path
        && let Err(e) = fs::write(&dest, plan.to_canonical_text().as_bytes())
    {
        println!(
            "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
            jesc(&format!(
                "failed to save fault plan {}: {e}",
                dest.display()
            ))
        );
        return ExitCode::from(2);
    }
    match execute_boot_plan(plan) {
        Ok(rep) => {
            print_report(&rep);
            if rep.status == "passed" {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"PLAN_ERROR\",\"message\":{}}}",
                jesc(&e)
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_replay_plan(args: &[String]) -> ExitCode {
    let Some(path) = args.first().map(PathBuf::from) else {
        eprintln!("usage: fos-simdev replay-fault-plan <plan.txt>");
        return ExitCode::from(2);
    };
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"IO_ERROR\",\"message\":{}}}",
                jesc(&format!("failed to read {}: {e}", path.display()))
            );
            return ExitCode::from(2);
        }
    };
    let plan = match FaultPlan::from_canonical_text(&text) {
        Ok(p) => p,
        Err(e) => {
            println!(
                "{{\"status\":\"unavailable\",\"code\":\"INVALID_PLAN\",\"message\":{}}}",
                jesc(&e)
            );
            return ExitCode::from(2);
        }
    };
    cmd_run_plan(&plan, None)
}

fn cmd_fault_table() -> ExitCode {
    let rows: Vec<String> = FAULT_RESPONSE_TABLE
        .iter()
        .map(|r| {
            format!(
                "{{\"class\":{},\"side\":{},\"typed_error\":{},\"earliest_visible_response\":{}}}",
                jesc(r.class.as_str()),
                jesc(r.side.as_str()),
                jesc(r.typed_error),
                jesc(r.earliest_visible_response),
            )
        })
        .collect();
    let pre = FAULT_RESPONSE_TABLE
        .iter()
        .filter(|r| r.side == CompletionSide::PreCompletion)
        .count();
    let post = FAULT_RESPONSE_TABLE
        .iter()
        .filter(|r| r.side == CompletionSide::PostCompletion)
        .count();
    println!(
        "{{\"status\":\"passed\",\"row_count\":{},\"pre_completion\":{},\"post_completion\":{},\"rows\":[{}]}}",
        FAULT_RESPONSE_TABLE.len(),
        pre,
        post,
        rows.join(",")
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: fos-simdev <boot-clean|entropy-exhaust|drop-boot-response|post-completion-fault|replay-fault-plan|fault-table> ..."
        );
        return ExitCode::from(2);
    };

    match cmd.as_str() {
        "boot-clean" | "entropy-exhaust" | "drop-boot-response" | "post-completion-fault" => {
            let save_path = match parse_save_plan_flag(rest) {
                Ok(p) => p,
                Err(msg) => {
                    println!(
                        "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":{}}}",
                        jesc(&msg)
                    );
                    return ExitCode::from(2);
                }
            };
            let plan = match cmd.as_str() {
                "boot-clean" => clean_boot_plan(),
                "entropy-exhaust" => entropy_exhaust_plan(),
                "drop-boot-response" => drop_boot_response_plan(),
                _ => post_completion_torn_write_plan(),
            };
            cmd_run_plan(&plan, save_path)
        }
        "replay-fault-plan" => {
            if rest.len() != 1 {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"replay-fault-plan takes exactly one <plan.txt> path\"}}"
                );
                return ExitCode::from(2);
            }
            cmd_replay_plan(rest)
        }
        "fault-table" => {
            if !rest.is_empty() {
                println!(
                    "{{\"status\":\"unavailable\",\"code\":\"INVALID_ARG\",\"message\":\"fault-table accepts no extra arguments\"}}"
                );
                return ExitCode::from(2);
            }
            cmd_fault_table()
        }
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
